"""End-to-end Continental J533 live Diagnosis CAN bench workflows with real-time progress.

Provides complete bench-programmer replacement over Diagnosis CAN (500 kbit/s):
0x6F0 service RAM-loader entry, arbitrary memory reader, live RSA-1024 probe,
FACI Uflash (32 KB), FACI DataFlash (64 KB), FACI CodeFlash boot/raw blocks + UDS FD_0DATA (1.5 MB),
and gateway health/DTC diagnostics.
"""

from __future__ import annotations

import contextlib
import datetime
import functools
import hashlib
import json
import struct
import time
from pathlib import Path
from typing import Any

import can

from contitool.can.bridge import bridge_bus_ok
from contitool.can.fpke import (
    FPKE_KEEPALIVE_PATTERN,
    FPKE_NATIVE_INTERFACES,
    FPKE_UDS_RX_ID,
    FPKE_UDS_TX_ID,
)
from contitool.can.hw_applets import EEPROM_PAGE_SIZE
from contitool.can.payloads import (
    BEACON_ASCII,
    BEACON_PAYLOAD,
    DFLASH_BLOCK_SIZE,
    DFLASH_ICUS_RESERVED_OFFSET,
    EEPROM_M95640_READER_STUB,
    EXPECTED_BEACON_SHA256,
    EXPECTED_EEPROM_READER_STUB_SHA256,
    EXPECTED_OPBT_READER_STUB_SHA256,
    EXPECTED_RSA_PROBE_SHA256,
    FBL_TESTER_SERIAL,
    LOADER_RESET_PAYLOAD,
    OPBT_READER_STUB,
    RSA_PROBE_PAYLOAD,
    STAGE1_OVERRUN,
    STAGE1_TOTAL,
    build_cflash_faci_block_payloads,
    build_dflash_faci_payloads,
    build_dflash_reader_payload,
    build_fed_reader_payload,
    build_m95640_writer_payload,
    build_reader_payload,
    build_rsa_probe_payload,
    build_service_loader_uds_steps,
    build_uflash_faci_payloads,
    cflash_block_ranges,
    dflash_needs_full_program,
    FBL_SA2_DEFAULT_ROUNDS,
    fbl_sa2,
    fbl_sa2_rounds,
    fbl_sa2_rounds_by_sw,
    verify_payload_self_tests,
)
from contitool.can.transport import (
    LOADER_ERR_FRAMES,
    TRANSPORT_ERRORS,
    IsoTpConsecutiveFrameError,
    J533CanLink,
    UdsNegativeResponse,
    describe_loader_error,
)
from contitool.core.analyzer import (
    FBL_LIBRARY_ID,
    UnrecognisedUflashError,
    analyze_cflash,
    analyze_dflash_swap,
    analyze_uflash,
    fbl_app_valid,
    find_uflash_rsa_sites,
    split_cflash_or_app,
    validate_dflash_bytes,
    validate_uflash_bytes,
)
from contitool.core.ars4b import ars4b_support_info, is_ars4b_ident
from contitool.core.bcm import bcm_support_info
from contitool.core.checksums import app_crc
from contitool.core.constants import (
    APP_BASE,
    APP_SIZE,
    CFLASH_ADDR_START,
    CFLASH_IDCODE_OFFSET,
    CFLASH_SIZE,
    CHIP_ID_ADDR,
    CHIP_ID_SIZE,
    DEFAULT_UFLASH_RSA_FN_VADDR,
    DFLASH_ADDR_START,
    DFLASH_SIZE,
    DFLASH_SWAP_NVM_OFF,
    EEPROM_SIZE,
    EXTRA_AREA_IDCODE_OFFSET,
    EXTRA_AREA_OTP_CFL0_OFFSET,
    EXTRA_AREA_OTP_CFL1_OFFSET,
    EXTRA_AREA_OTP_EUA_OFFSET,
    EXTRA_AREA_SECURITY_OFFSET,
    EXTRA_AREA_SIZE,
    FBL_PRESENCE_MAGIC,
    IDCODE_SIZE,
    OPBT_SIZE,
    UFLASH_ADDR_START,
    UFLASH_RSA_CMP_OFFSET,
    UFLASH_RSA_FN_HEAD_DELTA,
    UFLASH_SIZE,
    ZDC_DATASET_SPECS,
    ZDC_UDS_UPLOAD_MAP,
)
from contitool.core.elv import (
    ELV_KN_STATUS_ID,
    ELV_NM_OWN_ID,
    ELV_NM_WAKE_ID,
    ELV_NM_WAKE_PAYLOAD,
    ELV_UDS_EXT_RX_ID,
    ELV_UDS_EXT_TX_ID,
    ELV_UDS_RX_ID,
    ELV_UDS_TX_ID,
    elv_detect_profile,
    is_elv_ident,
)
from contitool.core.fpke import (
    _ASCII_ECU_IDENT_DIDS,
    fpke_support_info,
    is_fpke_ident,
    is_uninitialized_ascii_did_bytes,
)
from contitool.core.frf import FrfImage, frf_ident_problems, frf_signature_problem
from contitool.core.hw_extra import (
    OPBT_EXTRA_AREA_OFFSET,
    analyze_eeprom,
    clear_diag_filter_records,
    analyze_opbt,
    decode_m95640_rdsr,
    is_plausible_eeprom_bytes,
    is_plausible_opbt_bytes,
)
from contitool.core.mrr import mrr_support_info
from contitool.core.patcher import (
    apply_dflash_swap_fecs,
    apply_engineering_patch,
    apply_uflash_rsa_patch,
    write_dflash_slots,
)
from contitool.core.zdc import (
    MFL_KEYCODE_PRESETS,
    export_zdc_block,
    parse_cflash_zdc_upload_map,
    parse_zdc_passport,
    sync_gateway_coding_for_zdc,
    zdc_crc32_le,
    zdc_ver_ok,
)
from contitool.i18n import localized, source_pair, tr
from contitool.progress import NULL_REPORTER, OperationCancelledError, OperationReporter

# One native-reader request streams without returning to the loader, and the loader kicks the watchdog only
# before it runs a payload, so a request must finish inside the WDTA window. The FBL (identical Uflash on the
# 3Q0907530C, E and G seen so far) sets WDTA0/1 MD = 0x77: 2^16 counts, 100 % open window. A 16 KB request
# reset the ECU after 269.6 ms of streaming: 2^16 / 240 kHz = 0.273 s. At ~0.25 ms per
# 8-byte frame, 4 KB streams for ~0.13 s. Do not raise this without kicking the watchdog inside the payload
# (the FBL's own service routine is at 0x01000EF0).
READ_CHUNK_BYTES = 4096
# What a flaky link raises: our own timeouts / protocol errors, and python-can errors from the D-PDU and J2534 buses
# (can.CanOperationError is not a RuntimeError). Every retry and recovery path catches all of them.
LINK_ERRORS = (TimeoutError, RuntimeError, can.CanError)


def _uninterruptible(fn):  # noqa: ANN001, ANN202
    """A flash write: a cancel request waits until it is done (OperationReporter.uninterruptible)."""

    @functools.wraps(fn)
    def run(*args: Any, reporter: OperationReporter = NULL_REPORTER, **kwargs: Any) -> Any:
        with reporter.uninterruptible():
            return fn(*args, reporter=reporter, **kwargs)

    return run
FED_READS_PER_PAYLOAD = 16  # 64 KB per upload outside DataFlash; verified: full CodeFlash over a CANable2, 0 retries
# On D-PDU VCIs (VAS 6154A / VNCI over TCP, #28) an unpaused 8,192-frame (2.6 s) burst lets PDUAPI_VW.dll's monitor
# queue fall seconds behind past ~1 MB; 4 x 4 KB (16 KB = 2,048 frames, ~0.65 s) drains the queue cleanly between bursts.
DPDU_FED_READS_PER_PAYLOAD = 4
# J2534 drivers (e.g. Scanmatik SM2 USB, #45) often have a finite RX ring buffer that overflows (ERR_BUFFER_OVERFLOW
# 0x12) on an unpaused 8,192-frame (64 KB) burst; 16 KB (2,048 frames) drains cleanly and steps down to 4 KB on 0x12.
J2534_FED_READS_PER_PAYLOAD = 4
AREA_READ_RETRIES = 2
SELFID_OFFSET = CFLASH_IDCODE_OFFSET
SELFID_SIZE = IDCODE_SIZE
FBL_META_START = 0x0000C000  # FBL logistic block up to APP_BASE: presence magic, programming data
FAZIT_OFFSET = 0x0000A240  # CodeFlash boot area: the same string the ECU answers on UDS 22 F17C
FAZIT_SIZE = 23

DTC_STATUS_NAMES: tuple[str, ...] = (
    "testFailed",
    "testFailedThisOperationCycle",
    "pendingDTC",
    "confirmedDTC",
    "testNotCompletedSinceLastClear",
    "testFailedSinceLastClear",
    "testNotCompletedThisOperationCycle",
    "warningIndicatorRequested",
)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def default_session_dir(base_dir: Path | None, prefix: str) -> Path:
    """Create a fresh timestamped session folder so runs never overwrite or mix evidence."""
    from contitool.storage import runs_root  # noqa: PLC0415 - the folder next to the program

    root = base_dir if base_dir is not None else runs_root()
    stamp = time.strftime("%Y%m%d_%H%M%S")
    cand = root / f"{prefix}_{stamp}"
    idx = 1
    while cand.exists() and any(cand.iterdir()):
        idx += 1
        cand = root / f"{prefix}_{stamp}_{idx}"
    cand.mkdir(parents=True, exist_ok=True)
    return cand


def _consume_loader_end_frame(
    link: J533CanLink,
    *,
    timeout: float = 1.5,
    label: str = "RAM-loader",
) -> bytes:
    """Consume the mandatory exact 2-byte `00 00` status frame emitted by `0x0100120E` after every RAM applet."""
    resp = bytes(link.receive_frame(link.LOADER_RX_ID, timeout=timeout).data)
    if resp != b"\x00\x00":
        raise RuntimeError(f"Unexpected {label} closing frame on 0x6F1: {resp.hex()}")
    return resp


def _probe_beacon_in_loader(link: J533CanLink, reporter: OperationReporter) -> str:
    """Send 35-byte readiness beacon to an active 0x6F0 RAM-loader, verify reply, and consume closing `00 00`."""
    link.send_loader_payload(BEACON_PAYLOAD, reporter=reporter)
    received = bytearray()
    deadline = time.monotonic() + 5.0
    while len(received) < len(BEACON_ASCII) and time.monotonic() < deadline:
        frame = link.receive_frame(link.LOADER_RX_ID, timeout=1.0)
        chunk = bytes(frame.data)
        received.extend(chunk)
        if not received.startswith(BEACON_ASCII[: len(received)]) and chunk in LOADER_ERR_FRAMES:
            break
    beacon_bytes = bytes(received[: len(BEACON_ASCII)])
    if beacon_bytes != BEACON_ASCII:
        detail = describe_loader_error(bytes(received))
        if detail:
            raise RuntimeError(f"Unexpected RAM-loader beacon reply: {received.hex()} ({detail})")
        raise RuntimeError(f"Unexpected RAM-loader beacon reply: {received.hex()}")
    _consume_loader_end_frame(link, timeout=1.5, label="beacon")
    return beacon_bytes.decode("ascii")


STAGE1_SILENT = source_pair("labels.can.workflows.ecu_did_not_answer_stage_1_factory")


def _note_silent_stage1(link: J533CanLink, reporter: OperationReporter, info: dict[str, Any]) -> None:
    """Stage 1 went unanswered; the entry stops there (Stage1SilentError). F15B is read for the report: its last
    record is what decides the answer.

    The read sits between `27 11` and the trigger. That is safe: the seed state (0xFEDE0AF3 = 3) is written only
    by the 27 handler itself and by the attempt-delay timer, which only moves 1 -> 2 — a 22 never touches it and
    it does not expire (bench AA Uflash 0x01002F08..0x010031B4). Its short answer stays inside the buffer."""
    info["stage1_response"] = "suppressed"
    reporter.info(tr("can.workflows.ecu_did_not_answer_stage_1_happens"))
    try:
        resp = link.request_uds(b"\x22\xf1\x5b", 0x62, timeout=1.0)
    except LINK_ERRORS:
        return
    if resp[1:3] == b"\xf1\x5b":  # a late stage-1 answer also starts with 62
        info["f15b"] = resp[3:].hex(" ")


def _hand_back_after_cancel(link: J533CanLink, reporter: OperationReporter) -> None:
    """Cancelled outside a write (a read, a backup, before the first erase): do not leave the gateway in the
    RAM-loader with no application running. NULL_REPORTER: the user's cancel must not stop this reset too."""
    reporter.info(tr("can.workflows.cancelled_returning_gateway_its_application"))
    with contextlib.suppress(*LINK_ERRORS):
        _reset_to_application(link, allow_fbl=True)


def _hand_back_after_read_error(
    link: J533CanLink,
    reporter: OperationReporter,
    *,
    active_loader: bool,
    return_to_app: bool,
) -> None:
    """Read-only workflow failed after entering RAM-Loader (#28): return J533 to Application so vehicle CAN / fans recover."""
    if not active_loader or not return_to_app:
        return
    reporter.info(
        tr("can.workflows.read_failed_returning_gateway_ram_loader")
    )
    drain_quiet = getattr(link, "drain_until_quiet", None)
    if callable(drain_quiet):
        with contextlib.suppress(*LINK_ERRORS):
            drain_quiet(link.LOADER_RX_ID, quiet_window=0.15, max_wait=2.5)
    with contextlib.suppress(*LINK_ERRORS):
        _reset_to_application(link, allow_fbl=True)


def _is_fbl_session_nrc(exc: BaseException) -> bool:
    """True when `10 03` returned NRC 0x7E / 0x12 because the gateway is in FBL Programming Session."""
    return isinstance(exc, UdsNegativeResponse) and exc.sid == 0x10 and exc.nrc in (0x7E, 0x12)


def _is_fbl_precondition_nrc(exc: BaseException) -> bool:
    """True when `27 03` returned NRC 0x7F / 0x12 after `10 03` succeeded in cold-boot FBL Extended Session."""
    return isinstance(exc, UdsNegativeResponse) and exc.sid == 0x27 and exc.nrc in (0x7F, 0x12)


POWER_CYCLE_WAIT = 300.0  # how long a refused key may wait for the user to switch the ECU off and on again


class FblKeyLockedError(RuntimeError):
    """The FBL kept refusing `27 11` (NRC 0x37) even through a reset and the wait for a power cycle."""


class FblRejectedAppError(RuntimeError):
    """`31 01 02 02` did not pass: the factory bootloader wants a signature we do not have."""


class FblEraseFailedError(RuntimeError):
    """`31 01 FF 00` returned a non-zero routine status (e.g. `71 01 FF 00 01` on `R_FCL_ERR_PROTECTION`)."""


class Stage1SilentError(TimeoutError):
    """Stage 1 of the RAM-loader entry went unanswered, so the entry stopped before its key (STAGE1_SILENT).
    A retry would be just as silent; can_cure_fbl_fingerprint is the cure."""


class ProgrammingConditionsError(UdsNegativeResponse):
    """The ECU refused `10 02` (Programming Session) with NRC 0x22 (`conditionsNotCorrect`, #52)."""

    def __init__(self, exc: UdsNegativeResponse, precondition_codes: bytes = b"") -> None:
        self.precondition_codes = bytes(precondition_codes)
        code_details = (
            tr(
                "can.workflows.precondition_codes_31_01_02_03_precondition",
                precondition_codes=self.precondition_codes.hex(' ').upper(),
            )
            if self.precondition_codes
            else ''
        )
        msg = tr(
            "can.workflows.session_declined",
            codes=code_details,
        )
        RuntimeError.__init__(self, msg)
        self.sid, self.nrc, self.resp = exc.sid, exc.nrc, exc.resp


def _precondition_codes(resp: bytes) -> bytes:
    """Return non-zero precondition failure bytes from a `31 01 02 03` (`71 01 02 03 ...`) reply, or b'' if clear."""
    if len(resp) <= 4 or resp[:4] != bytes.fromhex("71010203"):
        return b""
    tail = resp[4:]
    return b"" if all(b == 0 for b in tail) else tail


def _is_rx_overflow(exc: BaseException) -> bool:
    from contitool.can.j2534 import J2534BufferOverflowError

    return isinstance(exc, J2534BufferOverflowError)


def _is_sa_delay_nrc(exc: BaseException) -> bool:
    """True when SecurityAccess answered NRC 0x37 `requiredTimeDelayNotExpired`."""
    return isinstance(exc, UdsNegativeResponse) and exc.sid == 0x27 and exc.nrc == 0x37


def _fbl_seed(link: J533CanLink, reporter: OperationReporter) -> bytes:
    """`27 11` in the FBL Programming Session; on NRC 0x37 one reset, then a power cycle.

    Seen on a gateway stuck in its bootloader (2026-11-09): after a RAM-loader session and its `FE FF` reset
    the FBL refused every `27 11` with 0x37 — through `11 01` resets too — until the ECU's power was switched
    off; the first request after power-on got its seed. A gateway with a running application never shows it:
    it reaches the FBL through `10 02` from the application. So: answer 0x37 with one reset, and if that does not
    help, ask for the power cycle and carry on by ourselves once the ECU is back."""
    try:
        return link.request_uds(b"\x27\x11", 0x67, timeout=2.0)
    except RuntimeError as exc:
        if not _is_sa_delay_nrc(exc):
            raise
    reporter.info(tr("can.workflows.bootloader_refuses_seed_nrc_0x37_resetting_ecu"))
    with contextlib.suppress(*LINK_ERRORS):
        link.request_uds(b"\x11\x01", 0x51, timeout=1.5, allow_pending=True)
    time.sleep(2.5)
    try:
        _enter_fbl_uds_programming(link, reporter)
        return link.request_uds(b"\x27\x11", 0x67, timeout=2.0)
    except RuntimeError as exc:
        if not _is_sa_delay_nrc(exc):
            raise
    reporter.warning(
        tr("can.workflows.bootloader_keeps_access_closed_until_power_removed")
    )
    deadline = time.monotonic() + POWER_CYCLE_WAIT
    while time.monotonic() < deadline:
        reporter.check_cancelled()
        time.sleep(2.0)
        try:
            # the ECU is off for a while here: its silence must not take the adapter off its hardware ISO-TP,
            # or the whole 1.5 MB then goes frame by frame (issue #18: the VNCI gave up at block ~1650)
            _enter_fbl_uds_programming(link, reporter, resend=False)
            seed = link.request_uds(b"\x27\x11", 0x67, timeout=2.0, resend=False)
        except (TimeoutError, can.CanError):
            continue  # the ECU is off or still starting
        except RuntimeError as exc:
            if isinstance(exc, UdsNegativeResponse) and exc.sid in (0x10, 0x27):
                continue  # not switched off yet, or caught while it starts up
            raise
        reporter.success(tr("can.workflows.ecu_gives_seed_again_carrying"))
        return seed
    raise FblKeyLockedError(
        tr("can.workflows.bootloader_never_gave_seed_nrc_0x37_switch")
    )


def _enter_ram_loader_once(link: J533CanLink, reporter: OperationReporter) -> dict[str, Any]:
    """Execute the verified multi-DID UDS staging sequence to enter the 0x6F0 RAM-loader."""
    stage1, stage2, trigger = build_service_loader_uds_steps()
    info: dict[str, Any] = {
        "payload_sha256": EXPECTED_BEACON_SHA256,
        "flash_commands_sent": False,
    }
    precond_codes = b""
    reporter.can_log(tr("can.workflows.uds_10_03_extended_diagnostic_session"))
    try:
        info["session_1003"] = link.request_uds(b"\x10\x03", 0x50, timeout=2.0).hex()
    except RuntimeError as exc:
        if not _is_fbl_session_nrc(exc):
            raise
        info["already_in_fbl"] = True
        reporter.can_log(
            tr("can.workflows.gateway_already_fbl_bootloader_nrc_0x7e_10")
        )
    else:
        reporter.can_log(tr("can.workflows.uds_27_03_27_04_precondition_securityaccess"))
        try:
            info["security_2703"] = link.request_uds(b"\x27\x03", 0x67, timeout=2.0).hex()
        except RuntimeError as exc:
            if not _is_fbl_precondition_nrc(exc):
                raise
            info["already_in_fbl"] = True
            reporter.can_log(
                tr("can.workflows.gateway_fbl_bootloader_after_reset_nrc_27")
            )
        else:
            info["security_2704"] = link.request_uds(bytes.fromhex("2704caffe012"), 0x67, timeout=2.0).hex()
            precond_resp = link.request_uds(bytes.fromhex("31010203"), 0x71, timeout=2.0)
            info["preconditions"] = precond_resp.hex()
            precond_codes = _precondition_codes(precond_resp)
            if precond_codes:
                info["precondition_codes"] = precond_codes.hex(" ").upper()
                reporter.warning(tr(
                    "can.workflows.preconditions_report",
                    precondition_codes=info['precondition_codes'],
                ))

    reporter.can_log(tr("can.workflows.uds_10_02_entering_fbl_programming_session"))
    try:
        info["session_1002"] = link.request_uds(b"\x10\x02", 0x50, timeout=5.0, allow_pending=True).hex()
    except UdsNegativeResponse as exc:
        if exc.sid == 0x10 and exc.nrc == 0x22:
            raise ProgrammingConditionsError(exc, precond_codes) from exc
        raise
    time.sleep(1.0)

    reporter.can_log(tr("can.workflows.uds_27_11_multi_did_0x22_stage"))
    with link.no_link_recycle():  # from here to the beacon the entry must not pause for a TX link reopen
        return _stage_and_trigger_loader(link, reporter, info, stage1, stage2, trigger)


def _stage_and_trigger_loader(
    link: J533CanLink,
    reporter: OperationReporter,
    info: dict[str, Any],
    stage1: bytes,
    stage2: bytes,
    trigger: bytes,
) -> dict[str, Any]:
    """`27 11`, both staged DID reads and the trigger, then the beacon: the timing-critical half of the entry."""
    resp1: bytes | None = None
    last_cf_err: IsoTpConsecutiveFrameError | None = None
    for attempt in range(3):
        if attempt > 0:
            link.drain_rx(max_frames=64, max_time=0.15)
            reporter.can_log(
                tr("can.workflows.retrying_stage_1_attempt_3_after_dropped", attempt=attempt + 1)
            )
            info["session_1002_retry"] = link.request_uds(b"\x10\x02", 0x50, timeout=5.0, allow_pending=True).hex()
            time.sleep(0.2)
        info["seed"] = _fbl_seed(link, reporter).hex()
        info["write_0410_05"] = link.request_uds(bytes.fromhex("2e041005"), 0x6E, timeout=2.0).hex()
        try:
            resp1 = link.request_uds(stage1, 0x62, timeout=1.0)  # the answer starts within 60 ms on every log
            break
        except IsoTpConsecutiveFrameError as exc:
            last_cf_err = exc
            continue
        except TimeoutError:
            # Stop here, and do not send the trigger. The trigger is a `27 12` whose key is deliberately wrong: it
            # only works because the staged overrun diverts the bootloader before the key is ever checked. On a
            # gateway that did not answer stage 1 there is no evidence the overrun landed, and if it did not, the
            # bootloader takes it as a wrong key and answers 0x37 to `27 11` from then on (see _fbl_seed).
            _note_silent_stage1(link, reporter, info)
            f15b = f" F15B: {info['f15b']}." if "f15b" in info else ""
            raise Stage1SilentError(localized(*STAGE1_SILENT) + f15b) from None
    if resp1 is None:
        raise RuntimeError(
            tr("can.workflows.can_adapter_dropped_iso_tp_consecutiveframe_during", last_cf_err=last_cf_err)
        ) from last_cf_err
    if len(resp1) != STAGE1_TOTAL or resp1[-3:] != bytes.fromhex("041005"):
        raise RuntimeError(f"Unexpected multi-DID stage 1 response ({len(resp1)} bytes)")
    info["stage1_length"] = len(resp1)
    info["stage1_overrun"] = resp1[STAGE1_OVERRUN:].hex(" ")  # 0xFEDE0C62..69 as sent (0C63 reads 0C by then)
    beacon = _stage2_and_trigger(link, reporter, info, stage2, trigger)
    info["beacon"] = beacon
    info["loader_ready"] = True
    reporter.success(
        tr("can.workflows.service_ram_loader_active_confirmed_beacon_beacon", beacon=beacon)
    )
    return info


def _stage2_and_trigger(
    link: J533CanLink, reporter: OperationReporter, info: dict[str, Any], stage2: bytes, trigger: bytes
) -> str:
    """`2E 0410 48`, stage 2 (never answered: it lands FAZIT digits on the suppress flag), the trigger, the beacon."""
    info["write_0410_48"] = link.request_uds(bytes.fromhex("2e041048"), 0x6E, timeout=2.0).hex()

    link.send_uds(stage2)
    try:
        info["stage2_response"] = link.receive_uds(timeout=0.2).hex()
    except TimeoutError:
        info["stage2_response"] = "suppressed"

    reporter.can_log(tr("can.workflows.uds_27_12_trigger_jumping_factory_ram"))
    link.send_uds(trigger)
    try:
        trig_resp = link.receive_uds(timeout=0.2)
        if trig_resp and trig_resp[0] == 0x7F:
            raise RuntimeError(f"Service loader trigger rejected with NRC: {trig_resp.hex()}")
        info["trigger_response"] = trig_resp.hex()
    except TimeoutError:
        info["trigger_response"] = "loader"
    try:
        return _probe_beacon_in_loader(link, reporter)
    except LINK_ERRORS as exc:
        raise RuntimeError(tr("can.workflows.factory_ram_loader_readiness_check_failed_after", exc=exc)) from exc


def _j2534_wrapper_bus(link: Any) -> Any:
    """The D-PDU bus when it runs on another vendor's J2534 driver through the VW driver without raw CAN, else None."""
    bus = getattr(link, "bus", None)
    wrapped = getattr(link, "interface", "") == "dpdu" and getattr(bus, "j2534_wrapper", False)
    return bus if wrapped and getattr(bus, "nonraw", None) else None


def _j2534_wrapper_problem(bus: Any) -> str:
    """Why memory cannot be read this way, and what to pick instead. Only 64-bit J2534 drivers load into ContiTool."""
    from contitool.can.j2534 import discover_j2534

    keys = {k.lower() for k in (bus.module_vendor, bus.module_label) if len(k) >= 3}
    dev = next((d for d in discover_j2534()
                if any(k in f"{d.name} {d.vendor} {Path(d.dll).stem}".lower() for k in keys)), None)
    head = tr(
        "can.workflows.adapter_module_label_module_vendor_not_vas",
        module_label=bus.module_label,
        module_vendor=bus.module_vendor or '?',
    )
    if dev is not None and dev.usable:
        tail = tr("can.workflows.pick_j2534_adapter_dev_name_directly_connection", dev_name=dev.name)
    elif dev is not None:
        tail = tr("can.workflows.its_j2534_driver_dev_name_bits_bit", dev_name=dev.name, bits=dev.bits)
    else:
        tail = ""
    return head + tail + tr("can.workflows.canable_candlelight_vas_6154_vnci_raw_can")


def _refuse_memory_via_j2534_wrapper(link: Any) -> None:
    """Before the RAM-Loader: a read through such a link fails after ~20 s of retries and tells the user nothing."""
    bus = _j2534_wrapper_bus(link)
    if bus is not None:
        raise RuntimeError(_j2534_wrapper_problem(bus))
    raw_bus = getattr(link, "bus", None)
    nonraw = getattr(raw_bus, "nonraw", None)
    if getattr(raw_bus, "uds_only", False) or (nonraw and 0x6F0 not in nonraw):
        raise RuntimeError(tr("can.workflows.d_pdu_adapter_works_only_over_uds"))


def _abort_if_unsupported_ecu(link: J533CanLink) -> None:
    """When RAM-Loader entry gets an NRC (e.g. `7F 22 31` at Stage 1 on a 5Q0 or Lear gateway), probe standard VAG
    identification DIDs so CLI and direct callers report the exact unsupported hardware instead of a bare NRC."""
    ident: list[dict[str, str]] = []
    for did, ru, en in ECU_IDENT_DIDS:
        if did not in (0xF187, 0xF191, 0xF189, 0xF1A3, 0xF17C, 0xF19E):
            continue
        try:
            raw = link.request_uds(bytes([0x22, did >> 8, did & 0xFF]), 0x62, timeout=0.6)[3:]
        except LINK_ERRORS:
            continue
        text = raw.rstrip(b"\x00 ").decode("latin-1")
        value = text.strip() if text and all(32 <= ord(ch) < 127 for ch in text) else raw.hex().upper()
        ident.append({"did": f"{did:04X}", "label_ru": ru, "label_en": en, "value": value})
    reason = unsupported_ecu_reason(ident) if ident else None
    if reason:
        try:
            link.request_uds(b"\x11\x01", 0x51, timeout=0.5, resend=False)
        except LINK_ERRORS:
            pass
        raise RuntimeError(reason)


def enter_ram_loader(
    link: J533CanLink,
    *,
    allow_already_active: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Enter factory 0x6F0 RAM-loader over UDS, automatically recovering if already inside loader."""
    _refuse_memory_via_j2534_wrapper(link)
    try:
        return _enter_ram_loader_once(link, reporter)
    except LINK_ERRORS as first_err:
        if isinstance(first_err, (FblKeyLockedError, Stage1SilentError)):
            with contextlib.suppress(*LINK_ERRORS):
                link.request_uds(b"\x11\x01", 0x51, timeout=1.5, resend=False)
            raise  # a retry would only stage another entry: another key attempt, or the same silence
        if isinstance(first_err, UdsNegativeResponse):
            _abort_if_unsupported_ecu(link)
        if isinstance(first_err, ProgrammingConditionsError):
            raise  # ECU explicitly refused 10 02 (conditionsNotCorrect): probing 0x6F0 or resetting will not cure it
        if allow_already_active:
            try:
                reporter.info(
                    tr("can.workflows.checking_whether_factory_ram_loader_0x6f0_already")
                )
                beacon = _probe_beacon_in_loader(link, reporter)
                reporter.success(
                    tr("can.workflows.factory_ram_loader_already_active_beacon", beacon=beacon)
                )
                return {
                    "payload_sha256": EXPECTED_BEACON_SHA256,
                    "flash_commands_sent": False,
                    "already_in_loader": True,
                    "beacon": beacon,
                    "loader_ready": True,
                }
            except Exception:
                pass
        reporter.warning(
            tr("can.workflows.initial_entry_failed_first_err_trying_restore", first_err=first_err)
        )
        try:
            _reset_to_application(link, reporter=reporter, allow_fbl=True, loader_reset_attempts=1)
        except LINK_ERRORS as recovery_err:
            # Keep the entry failure in the GUI and manifest: the recovery timeout alone hides which step failed.
            raise RuntimeError(tr(
                "can.workflows.factory_ram_loader_entry_failed_first_err",
                first_err=first_err,
                recovery_err=recovery_err,
            )) from recovery_err
        try:
            return _enter_ram_loader_once(link, reporter)
        except LINK_ERRORS:
            with contextlib.suppress(*LINK_ERRORS):
                _reset_to_application(link, reporter=reporter, allow_fbl=True, loader_reset_attempts=1)
            raise


def _stream_loader_read_payload(
    link: J533CanLink,
    payload: bytes,
    address: int,
    length: int,
    *,
    frame_timeout: float = 1.5,
) -> bytes:
    """Execute one reader RAM applet, collect `length` data bytes from 0x6F1, and consume closing `00 00`."""
    link.send_loader_payload(payload)
    data = bytearray()
    frames = 0
    suspend_trace = getattr(link, "suspend_rx_trace", contextlib.nullcontext)
    write_summary = getattr(link, "write_stream_summary", None)
    deadline = time.monotonic() + max(10.0, length / 1000.0, frame_timeout + 1.0)
    with suspend_trace():
        while len(data) < length and time.monotonic() < deadline:
            try:
                frame = link.receive_frame(link.LOADER_RX_ID, timeout=frame_timeout)
            except TimeoutError:
                if callable(write_summary):
                    write_summary(address, length, len(data), frames)
                if not data:
                    raise
                # the ECU streams at full bus speed; an adapter that cannot keep up drops frames and the stream "stops"
                raise TimeoutError(
                    f"Stream from 0x6F1 at 0x{address:08X} stopped after {len(data)}/{length} bytes (frames lost by the adapter?)"
                ) from None
            raw = bytes(frame.data)
            frames += 1
            if length - len(data) >= 8 and len(raw) != 8:
                if callable(write_summary):
                    write_summary(address, length, len(data), frames)
                raise TimeoutError(
                    f"Stream from 0x6F1 at 0x{address:08X} stopped after {len(data)}/{length} bytes (frames lost by the adapter?)"
                )
            data.extend(raw)
    if callable(write_summary):
        write_summary(address, length, len(data), frames)
    out = bytes(data[:length])
    if len(out) != length:
        raise RuntimeError(f"Short memory read at 0x{address:08X}: got {len(out)}/{length} bytes")
    _consume_loader_end_frame(link, timeout=frame_timeout, label=f"reader @ 0x{address:08X}")
    return out


def _read_dflash_bytes(link: J533CanLink, address: int, length: int, frame_timeout: float) -> bytes:
    aligned_start = address & ~0x3
    aligned_end = (address + length + 3) & ~0x3
    collected = bytearray()
    cur = aligned_start
    while cur < aligned_end:
        step = min(READ_CHUNK_BYTES, aligned_end - cur)
        payload = build_dflash_reader_payload(cur, step, calls=1, feed=True)
        collected.extend(_stream_loader_read_payload(link, payload, cur, step, frame_timeout=frame_timeout))
        cur += step
    head = address - aligned_start
    return bytes(collected[head : head + length])


def read_memory_bytes(
    link: J533CanLink,
    address: int,
    length: int,
    *,
    frame_timeout: float = 1.5,
) -> bytes:
    """Read `length` bytes (1..65535) from `address`, using FACI Blank Check (`0x71`) for DataFlash.

    The range is cut at the DataFlash limits and into 4 KB requests: the stock reader 0x010010F0 does not kick
    the 0.273 s watchdog while it streams (a single 16 KB request resets the ECU)."""
    if not 1 <= length <= 0xFFFF:
        raise ValueError(f"Memory read length must be 1..65535, got {length}")
    dflash_end = DFLASH_ADDR_START + DFLASH_SIZE
    out = bytearray()
    cur, end = address, address + length
    while cur < end:
        in_dflash = DFLASH_ADDR_START <= cur < dflash_end
        limit = dflash_end if in_dflash else (DFLASH_ADDR_START if cur < DFLASH_ADDR_START else end)
        step = min(READ_CHUNK_BYTES, end - cur, limit - cur)
        if in_dflash:
            out += _read_dflash_bytes(link, cur, step, frame_timeout)
        else:
            out += _stream_loader_read_payload(link, build_reader_payload(cur, step), cur, step, frame_timeout=frame_timeout)
        cur += step
    return bytes(out)


SLOW_ADAPTER_HINT = source_pair("labels.can.workflows.adapter_loses_frames_while_ecu_streams_memory")


NONRAW_ADAPTER_HINT = source_pair("labels.can.workflows.adapter_refused_raw_can_rawmode_through_plain")


def read_memory_area(
    link: J533CanLink,
    start: int,
    end: int,
    output_path: Path,
    *,
    label: str = "",
    reference: bytes | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Stream a whole region with live KB/s & ETA: DataFlash through the blank-check reader (4 KB per payload),
    everything else through the watchdog-fed reader (16 x 4 KB per payload). A failed payload is retried."""
    if start % 256 or end % 256 or end <= start or (end - start) % READ_CHUNK_BYTES:
        raise ValueError(f"Invalid aligned area range: 0x{start:08X}..0x{end:08X}")
    total = end - start
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        output_path.unlink()

    reporter.reset_stage_timer()
    reporter.progress(0, total, unit="B", detail=label)
    collected = bytearray()
    offset = 0
    in_dflash = start < DFLASH_ADDR_START + DFLASH_SIZE and end > DFLASH_ADDR_START
    bus_obj = getattr(link, "bus", None)
    is_dpdu_raw = (
        getattr(link, "interface", "") == "dpdu"
        and type(bus_obj).__name__ == "DPduBus"
        and not getattr(bus_obj, "nonraw", None)
    )
    is_j2534 = getattr(link, "interface", "") == "j2534" or type(bus_obj).__name__ == "J2534Bus"
    if is_dpdu_raw:
        max_reads = DPDU_FED_READS_PER_PAYLOAD
    elif is_j2534:
        max_reads = J2534_FED_READS_PER_PAYLOAD
    else:
        max_reads = FED_READS_PER_PAYLOAD
    while offset < total:
        reporter.check_cancelled()
        addr = start + offset
        chunk = b""
        size = 0
        for attempt in range(AREA_READ_RETRIES + 1):
            reads = 1 if in_dflash else min(max_reads, (total - offset) // READ_CHUNK_BYTES)
            size = reads * READ_CHUNK_BYTES
            try:
                if in_dflash:  # FACI blank-check reader: erased words come back as FF
                    chunk = read_memory_bytes(link, addr, size)
                else:
                    payload = build_fed_reader_payload(addr, READ_CHUNK_BYTES, reads)
                    chunk = _stream_loader_read_payload(link, payload, addr, size)
                break
            except LINK_ERRORS as exc:
                if attempt == AREA_READ_RETRIES:
                    if "stopped after" in str(exc):
                        if link.interface == "slcan":
                            reporter.error(localized(*SLOW_ADAPTER_HINT))
                        elif getattr(getattr(link, "bus", None), "nonraw", None):
                            reporter.error(localized(*NONRAW_ADAPTER_HINT))
                    raise
                if not in_dflash and max_reads > 1 and _is_rx_overflow(exc):
                    next_reads = max(1, max_reads // 4)
                    reporter.warning(
                        tr(
                            "can.workflows.label_rx_buffer_overflow_0x_addr_exc",
                            label=label,
                            addr=f'{addr:08X}',
                            exc=exc,
                            max_reads=max_reads * 4,
                            next_reads=next_reads * 4,
                            attempt=attempt + 1,
                            area_read_retries=AREA_READ_RETRIES,
                        )
                    )
                    max_reads = next_reads
                else:
                    reporter.warning(
                        tr(
                            "can.workflows.label_read_failed_0x_addr_exc_retry",
                            label=label,
                            addr=f'{addr:08X}',
                            exc=exc,
                            attempt=attempt + 1,
                            area_read_retries=AREA_READ_RETRIES,
                        )
                    )
                time.sleep(2.5)  # a 64 KB stream lasts ~2.1 s: let a broken one run out before the next sync
                clear_rx = getattr(getattr(link, "bus", None), "clear_rx_buffer", None)
                if callable(clear_rx):
                    with contextlib.suppress(*LINK_ERRORS):
                        clear_rx()
                with contextlib.suppress(*LINK_ERRORS):
                    link.drain_rx(max_frames=100_000)
                drain_quiet = getattr(link, "drain_until_quiet", None)
                if callable(drain_quiet):
                    with contextlib.suppress(*LINK_ERRORS):
                        drain_quiet(link.LOADER_RX_ID, quiet_window=0.15, max_wait=2.0)
        if len(chunk) != size:
            raise RuntimeError(f"Short chunk at 0x{addr:08X}: {len(chunk)}")
        with output_path.open("ab") as fh:
            fh.write(chunk)
        collected.extend(chunk)
        offset += len(chunk)
        reporter.progress(
            offset,
            total,
            unit="B",
            detail=f"{label} @ 0x{addr:08X}",
        )
        if offset % (64 * 1024) == 0 or offset == total:
            reporter.can_log(
                tr(
                    "can.workflows.label_read_offset_total_bytes_offset_2",
                    label=label,
                    offset=f'{offset:,}',
                    total=f'{total:,}',
                    offset_2=f'{offset * 100.0 / total:.1f}',
                )
            )

    raw = bytes(collected)
    sha = _digest(raw)
    result: dict[str, Any] = {
        "start": start,
        "end": end,
        "bytes": len(raw),
        "complete": len(raw) == total,
        "sha256": sha,
        "output_file": str(output_path),
        "flash_commands_sent": False,
    }
    if reference is not None:
        mismatch = next((i for i, (a, b) in enumerate(zip(raw, reference)) if a != b), None)
        result["reference_sha256"] = _digest(reference)
        result["reference_match"] = raw == reference
        result["first_mismatch"] = mismatch
        result["first_mismatch_address"] = (start + mismatch) if mismatch is not None else None
    reporter.success(
        tr(
            "can.workflows.label_read_complete_raw_count_b_sha",
            label=label,
            raw_count=f'{len(raw):,}',
            sha=sha[:16],
        )
    )
    return result


def run_rsa_probe(
    link: J533CanLink,
    *,
    uflash_bytes: bytes | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Execute live 92-byte RSA probe in RAM-loader (`0` = Engineering RSA-Free FBL, `2` = Stock RSA)."""
    rsa_fn_vaddr = DEFAULT_UFLASH_RSA_FN_VADDR
    if uflash_bytes is not None:
        uinfo = analyze_uflash(uflash_bytes)
        if uinfo.rsa_probe_vaddr is not None:
            rsa_fn_vaddr = uinfo.rsa_probe_vaddr
    else:
        with contextlib.suppress(*LINK_ERRORS, ValueError):
            win = read_memory_bytes(link, UFLASH_ADDR_START + 0x3000, 0x0800)
            hits = find_uflash_rsa_sites(win, base_offset=0x3000)
            if len(hits) == 1:
                rsa_fn_vaddr = UFLASH_ADDR_START + hits[0] - UFLASH_RSA_FN_HEAD_DELTA

    probe_payload = build_rsa_probe_payload(rsa_fn_vaddr)
    reporter.can_log(
        tr("can.workflows.running_live_rsa_probe_calling_0x_rsa", rsa_fn_vaddr=f'{rsa_fn_vaddr:08X}')
    )
    link.send_loader_payload(probe_payload, reporter=reporter)
    _consume_loader_end_frame(link, timeout=5.0, label="RSA probe")
    status_bytes = read_memory_bytes(link, 0xFEDE9000, 4)
    rsa_status = int.from_bytes(status_bytes, "little")
    return {
        "complete": True,
        "payload_sha256": _digest(probe_payload),
        "rsa_fn_vaddr": f"0x{rsa_fn_vaddr:08X}",
        "rsa_status": rsa_status,
        "engineering_active": rsa_status == 0,
        "flash_commands_sent": False,
    }


def _loader_reset_command(link: J533CanLink, *, attempts: int = 3) -> str:
    last_exc: BaseException | None = None
    tries = max(1, attempts)
    for attempt in range(tries):
        try:
            link.send_loader_payload(LOADER_RESET_PAYLOAD)
            last_exc = None
            break
        except LINK_ERRORS as exc:
            last_exc = exc
            if attempt + 1 >= tries or getattr(getattr(link, "bus", None), "spent", False):
                break
            drain_quiet = getattr(link, "drain_until_quiet", None)
            if callable(drain_quiet):
                with contextlib.suppress(*LINK_ERRORS):
                    drain_quiet(link.LOADER_RX_ID, quiet_window=0.05, max_wait=0.5)
            time.sleep(0.1)
    if last_exc is not None:
        return f"sync-error:{last_exc}"
    try:
        return bytes(link.receive_frame(link.LOADER_RX_ID, timeout=1.0).data).hex()
    except TimeoutError:
        return "no response after reset"


# In the application's DID tables and absent from the bootloader's read table (bench AA CodeFlash 0x1B24..0x1BC3),
# so an answer to either can only come from a running application. Both answer on every build in the reports
# (5366, 5388, 5502, 5504).
APP_ONLY_DIDS = (0xF197, 0x0600)


def _application_answers(link: J533CanLink) -> BaseException | None:
    """None if the running application answered one of APP_ONLY_DIDS, otherwise the last failure."""
    last: BaseException | None = None
    for did in APP_ONLY_DIDS:
        try:
            link.request_uds(bytes([0x22, did >> 8, did & 0xFF]), 0x62, timeout=1.0)
            return None
        except LINK_ERRORS as exc:
            last = exc
    return last


def _probe_app_or_fbl(link: J533CanLink, *, attempts: int, allow_fbl: bool) -> tuple[str, bool]:
    last_err: Exception | None = None
    for _ in range(attempts):
        try:
            sess = link.request_uds(b"\x10\x03", 0x50, timeout=1.2, allow_pending=True).hex()
        except LINK_ERRORS as exc:
            if allow_fbl and _is_fbl_session_nrc(exc):
                try:
                    return link.request_uds(b"\x10\x02", 0x50, timeout=2.5, allow_pending=True).hex(), True
                except LINK_ERRORS as fbl_exc:
                    last_err = fbl_exc
            else:
                last_err = exc
            time.sleep(0.5)
            continue

        # Cold-boot FBL Default Session also accepts `10 03 -> 50 03` when Application is erased/invalid, so a
        # positive 10 03 alone does not prove the application runs. An application-only DID does.
        exc = _application_answers(link)
        if exc is None:
            return sess, False
        if not allow_fbl:
            # Where FBL is no acceptable landing nothing short of that proof counts: F1DF bit 2 is only the result
            # of a check whose code lies outside the dump, and a clear bit is no evidence the application started.
            last_err = RuntimeError(tr("can.workflows.10_03_answered_but_f197_0600_did", exc=exc))
            time.sleep(0.5)
            continue
        # Where landing in FBL is acceptable, a running application mistaken for FBL is the costlier error (the
        # entry then skips its preconditions), so a clear "application invalid" bit keeps treating it as one.
        f1df_val: int | None = None
        try:
            f1df = link.request_uds(b"\x22\xf1\xdf", 0x62, timeout=1.0)
            if len(f1df) >= 4:
                f1df_val = f1df[3]
        except LINK_ERRORS:
            pass
        return sess, f1df_val is not None and bool(f1df_val & 0x04)
    raise RuntimeError(tr("can.workflows.application_did_not_come_up_last_err", last_err=last_err))


def _return_to_application(
    link: J533CanLink,
    session: dict[str, Any] | None,
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Bring the gateway back to its Application at the end of an operation, and refuse to call it done if not.

    A gateway that was already stuck in FBL when we started cannot be expected to leave it, so for that one FBL is
    an acceptable landing — and so it is when the start is unknown (`session` None: the loader was entered by an
    earlier run). For every other gateway staying in FBL means the operation left it without a running
    application, and reporting that as "done" is how a user learns about it only when the car will not start."""
    started_in_fbl = session is None or bool(session.get("already_in_fbl"))
    info = _reset_to_application(link, reporter=reporter, allow_fbl=started_in_fbl)
    if info.get("in_fbl"):
        reporter.warning(
            tr("can.workflows.gateway_was_already_its_fbl_bootloader_before")
        )
    return info


def _reset_to_application(
    link: J533CanLink,
    *,
    reporter: OperationReporter = NULL_REPORTER,
    allow_fbl: bool = False,
    loader_reset_attempts: int = 3,
) -> dict[str, Any]:
    info: dict[str, Any] = {}
    try:
        info["uds_reset"] = link.request_uds(b"\x11\x01", 0x51, timeout=1.2, allow_pending=True).hex()
        info["reset_method"] = "uds"
    except LINK_ERRORS as exc:
        info["uds_reset_error"] = str(exc)
    time.sleep(2.0)
    try:
        sess, in_fbl = _probe_app_or_fbl(link, attempts=2, allow_fbl=allow_fbl)
        info["reset_method"] = info.get("reset_method", "uds")
    except LINK_ERRORS:
        reporter.can_log(
            tr("can.workflows.trying_fe_ff_mcu_reset_via_factory")
        )
        info["loader_reset"] = _loader_reset_command(link, attempts=loader_reset_attempts)
        if info["loader_reset"].startswith("sync-error:"):
            reporter.warning(tr(
                "can.workflows.factory_ram_loader_reset_could_not_be",
                loader_reset=info['loader_reset'],
            ))
        info["reset_method"] = "factory-loader"
        time.sleep(2.0)
        sess, in_fbl = _probe_app_or_fbl(link, attempts=10, allow_fbl=allow_fbl)
    if in_fbl:
        info["fbl_session"] = sess
        info["in_fbl"] = True
    else:
        info["application_session"] = sess
    return info


FPKE_ONDEMAND_EEL_IDENT_DIDS: frozenset[int] = frozenset({0xF187, 0xF191, 0xF1A3, 0xF18C, 0xF17C})


def _recover_cluster_dcm_after_ondemand_did(
    link: J533CanLink,
    did_exc: BaseException,
    *,
    send_keepalive: bool,
    fast_bus: bool,
    reporter: OperationReporter = NULL_REPORTER,
) -> bool:
    """Wait for cluster AUTOSAR Dcm (`0x714 -> 0x77E`) to release an active `0x78` window; return True if EEL/NvM was wedged."""
    explicit_pending = bool(getattr(did_exc, "was_pending", False)) or (
        isinstance(did_exc, UdsNegativeResponse) and did_exc.nrc in (0x78, 0x21)
    )
    if not explicit_pending and not isinstance(did_exc, TimeoutError):
        return False
    idle_dl = time.monotonic() + (0.15 if fast_bus else 5.6)
    poll_idx = 0
    saw_busy_on_tp = False
    while time.monotonic() < idle_dl:
        reporter.check_cancelled()
        if send_keepalive:
            for arb_id, ka_data in FPKE_KEEPALIVE_PATTERN:
                with contextlib.suppress(*LINK_ERRORS):
                    link.send_frame(arb_id, ka_data)
        try:
            try:
                link.request_uds(b"\x3e\x00", 0x7E, timeout=0.4, allow_pending=False, resend=False)
            except TypeError:
                link.request_uds(b"\x3e\x00", 0x7E, timeout=0.4)
            break
        except LINK_ERRORS as tp_exc:
            if isinstance(tp_exc, UdsNegativeResponse) and tp_exc.nrc not in (0x21, 0x78):
                break
            saw_busy_on_tp = True
        poll_idx += 1
        rem_idle = idle_dl - time.monotonic()
        if rem_idle > 0:
            time.sleep(min(0.25, rem_idle))
    return explicit_pending or saw_busy_on_tp or poll_idx > 0


# Identification the gateway answers in the extended session (checked on 3Q0907530AA / HW 3Q0907530C / SW 5366)
ECU_IDENT_DIDS: tuple[tuple[int, str, str], ...] = (
    (0xF187, *source_pair("labels.can.fpke.part_number")),
    (0xF191, *source_pair("labels.can.workflows.hardware_number")),
    (0xF189, *source_pair("labels.can.workflows.software_version")),
    # Boot software (FBL) identification: the RAM-loader entry is staged inside the FBL, so this is the version
    # that decides whether it works. An ODIS recovery flash can change it without touching F189.
    (0xF180, *source_pair("labels.can.workflows.boot_software_version")),
    (0xF1A3, *source_pair("labels.can.workflows.hardware_version")),
    (0xF197, *source_pair("labels.can.workflows.system_name")),
    (0xF190, "VIN", "VIN"),
    (0xF18C, *source_pair("labels.can.workflows.serial_number")),
    (0xF17C, "FAZIT", "FAZIT"),
    (0xF19E, *source_pair("labels.can.workflows.odx_variant")),
    (0xF1A2, *source_pair("labels.can.workflows.odx_version")),
    (0x0600, *source_pair("labels.can.fpke.coding")),
)


def _is_vag_part_number(value: str) -> bool:
    return 9 <= len(value) <= 12 and value.isalnum() and any(c.isalpha() for c in value[:3]) and value[3:9].isdigit()


def unsupported_ecu_reason(ident: list[dict[str, str]]) -> str | None:
    """Explain why an identified gateway is not a supported Continental 3Q0 RH850/F1L unit, or None if supported."""
    if is_fpke_ident(ident):
        return None
    vals = {item["did"]: item["value"].strip() for item in ident}
    part = "".join(vals.get("F187", "").split()).upper()
    hw_part = "".join(vals.get("F191", "").split()).upper()
    sw_ver = vals.get("F189", "").strip().upper()
    hw_ver = vals.get("F1A3", "").strip().upper()
    fazit = vals.get("F17C", "").strip().upper()
    odx_var = vals.get("F19E", "").strip()

    # 1. Lear MQB Gen 1 (5Q0, MPC5607B) & Gen 2 (3Q0, MPC5748G) — shares 3Q0907530* part numbers with Continental!
    is_lear = (
        "lear" in odx_var.lower()
        or fazit.startswith(("LG", "LCE"))
        or (len(hw_ver) == 3 and hw_ver.isdigit() and hw_ver[0] in ("1", "4"))
        or hw_ver.startswith(("X2", "H4"))
        or (len(sw_ver) == 4 and ((sw_ver.isdigit() and sw_ver[0] in ("1", "4")) or sw_ver.startswith(("1A", "1B", "91"))))
    )
    if is_lear:
        return tr("can.workflows.lear_gateway_based_nxp_powerpc_mpc5607b_mpc5748g")

    # 2. First-generation MQB gateways (5Q0 / 8V0 / 5QE / 8S0, or early HW 2xx / SW 2xxx) on NXP MPC5607B PowerPC
    is_conti_gen1 = (
        "conti" in odx_var.lower()
        or fazit.startswith("SJ8")
        or (len(hw_ver) == 3 and hw_ver.isdigit() and hw_ver.startswith("2"))
        or (len(sw_ver) == 4 and sw_ver.isdigit() and sw_ver.startswith("2"))
    )
    is_gen1_part = any(p.startswith(("5Q0", "8V0", "5QE", "8S0")) for p in (part, hw_part) if p)
    if is_gen1_part or (len(hw_ver) == 3 and hw_ver.isdigit() and hw_ver.startswith("2")) or (
        len(sw_ver) == 4 and sw_ver.isdigit() and sw_ver.startswith("2")
    ):
        if is_conti_gen1:
            return tr("can.workflows.first_generation_continental_5q0_gateway_hw_2xx")
        return tr("can.workflows.first_generation_mqb_gateway_5q0_8v0_based")

    # 3. Other VAG gateway/ECU families (e.g. MQB-A0 2Q0 907 530, MQB-Evo 5WA 907 530)
    if any(_is_vag_part_number(p) and not p.startswith(("3Q0", "V03")) for p in (part, hw_part) if p):
        return tr("can.workflows.ecu_not_continental_3q0_907_530_gateway")

    return None


BCM_UDS_TX_ID = 0x70E
BCM_UDS_RX_ID = 0x778
MRR_UDS_TX_ID = 0x757
MRR_UDS_RX_ID = 0x7C1


def _send_fpke_keepalive_burst(link: J533CanLink) -> None:
    for arb_id, ka_data in FPKE_KEEPALIVE_PATTERN:
        with contextlib.suppress(*LINK_ERRORS):
            link.send_frame(arb_id, ka_data)
        time.sleep(0.002)


def _probe_mrr_uds_once(link: J533CanLink, *, timeout: float) -> tuple[bool, bool]:
    """Single UDS probe on `13` ACC Radar (`0x757 -> 0x7C1`), tolerating NRC `0x22` via `10 01`."""
    link.UDS_TX_ID = MRR_UDS_TX_ID
    link.UDS_RX_ID = MRR_UDS_RX_ID
    link.UDS_FC_PAD = J533CanLink.UDS_FC_PAD
    try:
        link.request_uds(b"\x10\x03", 0x50, timeout=timeout)
        with contextlib.suppress(*LINK_ERRORS):
            link.request_uds(b"\x3e\x00", 0x7E, timeout=min(0.4, timeout))
        return True, False
    except UdsNegativeResponse as exc:
        if _is_fbl_session_nrc(exc):
            return True, True
        with contextlib.suppress(*LINK_ERRORS):
            link.request_uds(b"\x10\x01", 0x50, timeout=min(0.5, timeout))
        return True, False
    except LINK_ERRORS:
        return False, False


_ELV_LIVE_WAKE_IDS = (ELV_NM_OWN_ID, ELV_KN_STATUS_ID, 0x0656)


def _probe_elv_uds_once(
    link: J533CanLink,
    *,
    timeout: float,
    tx_id: int = ELV_UDS_TX_ID,
    rx_id: int = ELV_UDS_RX_ID,
) -> tuple[bool, bool]:
    """Single UDS probe on `2B` ELV (`0x731 -> 0x79B` or 29-bit `0x17FC0231 -> 0x17FE0231`), tolerating bootloader / NRC `0x22` via `10 01`."""
    link.UDS_TX_ID = tx_id
    link.UDS_RX_ID = rx_id
    link.UDS_FC_PAD = 0x55
    try:
        link.request_uds(b"\x10\x03", 0x50, timeout=timeout)
        return True, False
    except UdsNegativeResponse as exc:
        if _is_fbl_session_nrc(exc):
            return True, True
        with contextlib.suppress(*LINK_ERRORS):
            link.request_uds(b"\x10\x01", 0x50, timeout=min(0.5, timeout))
        return True, False
    except LINK_ERRORS:
        return False, False


def _send_elv_nm_wake(
    link: J533CanLink,
    *,
    max_wait: float = 0.26,
    settle: float = 0.03,
) -> bool:
    """Send Komfort CAN OSEK-NM wakeup (`0x1B000010`) and wait for live ELV frames (`0x1B000031` / `0x17F00031` / `0x0656`)."""
    import can

    tx_interval = 0.04
    poll_slice = 0.015
    start = time.monotonic()
    deadline = start + max(0.0, max_wait)
    next_tx = start
    sent = 0
    send_timeout = min(0.2, max(0.05, max_wait)) if max_wait > 0 else 0.2

    def _tx_once() -> None:
        nonlocal sent
        with contextlib.suppress(*LINK_ERRORS):
            link.bus.send(
                can.Message(arbitration_id=ELV_NM_WAKE_ID, data=ELV_NM_WAKE_PAYLOAD, is_extended_id=True),
                timeout=send_timeout,
            )
        sent += 1

    while True:
        if getattr(link.bus, "spent", False):
            return False
        now = time.monotonic()
        if now >= next_tx:
            _tx_once()
            now = time.monotonic()
            next_tx = now + tx_interval
        remaining = deadline - now
        if remaining <= 0:
            break
        wait = min(poll_slice, remaining, max(0.001, next_tx - now))
        before_recv = time.monotonic()
        try:
            msg = link.bus.recv(timeout=wait)
        except LINK_ERRORS:
            msg = None
        after_recv = time.monotonic()
        if msg is not None:
            if msg.arbitration_id in _ELV_LIVE_WAKE_IDS:
                if settle > 0:
                    time.sleep(settle)
                return True
            continue
        if after_recv - before_recv < 0.001:
            sleep_for = min(wait, max(0.0, deadline - after_recv))
            if sleep_for > 0:
                time.sleep(sleep_for)

    while sent < 3 and not getattr(link.bus, "spent", False):
        _tx_once()
    return False


def _can_send_direct_wake(link: J533CanLink, interface: str, *, bus: Any | None) -> bool:
    """True when direct bench wake/keepalive raw CAN frames can be sent on this live adapter."""
    if bus is not None:
        return False
    if interface in FPKE_NATIVE_INTERFACES or interface == "j2534" or bridge_bus_ok(interface, link.bus):
        return True
    if interface == "dpdu":
        raw_bus = link.bus
        return (
            bool(getattr(raw_bus, "h_tx", 0))
            and not getattr(raw_bus, "spent", False)
            and not getattr(raw_bus, "nonraw", None)
            and not getattr(raw_bus, "uds_only", False)
        )
    return False


def _probe_elv_uds_with_wake(
    link: J533CanLink,
    *,
    bus: Any | None,
    interface: str,
    reporter: OperationReporter,
) -> tuple[bool, bool]:
    """Probe `2B` ELV (`0x731 -> 0x79B`, falling back to 29-bit `0x17FC0231 -> 0x17FE0231`), sending OSEK-NM wakeup on direct raw CAN if needed."""
    ok, fbl = _probe_elv_uds_once(link, timeout=0.35 if bus is not None else 0.7)
    if ok:
        return ok, fbl

    can_ext = not getattr(link.bus, "uds_only", False) and not getattr(link.bus, "nonraw", None)
    if _can_send_direct_wake(link, interface, bus=bus):
        reporter.can_log(
            tr("can.workflows.elv_2b_did_not_reply_immediately_sending")
        )
        _send_elv_nm_wake(link)
        with contextlib.suppress(*LINK_ERRORS):
            link.drain_rx(quick=True)
        ok, fbl = _probe_elv_uds_once(link, timeout=0.8)
        if ok:
            return ok, fbl
        if can_ext:
            reporter.can_log(
                tr("can.workflows.elv_2b_did_not_reply_11_bit")
            )
            ok, fbl = _probe_elv_uds_once(
                link,
                timeout=0.7,
                tx_id=ELV_UDS_EXT_TX_ID,
                rx_id=ELV_UDS_EXT_RX_ID,
            )
            if ok:
                return ok, fbl
            link.UDS_TX_ID = ELV_UDS_TX_ID
            link.UDS_RX_ID = ELV_UDS_RX_ID
        return False, False

    if can_ext:
        ok, fbl = _probe_elv_uds_once(
            link,
            timeout=0.25 if bus is not None else 0.7,
            tx_id=ELV_UDS_EXT_TX_ID,
            rx_id=ELV_UDS_EXT_RX_ID,
        )
        if ok:
            return ok, fbl
        link.UDS_TX_ID = ELV_UDS_TX_ID
        link.UDS_RX_ID = ELV_UDS_RX_ID
    return False, False


def _probe_bcm_uds_once(link: J533CanLink, *, timeout: float) -> tuple[bool, bool]:
    """Single UDS probe on `09` BCM (`0x70E -> 0x778`), tolerating NRC `0x22` (e.g. KL15 off) via `10 01`."""
    link.UDS_TX_ID = BCM_UDS_TX_ID
    link.UDS_RX_ID = BCM_UDS_RX_ID
    link.UDS_FC_PAD = 0xAA
    try:
        link.request_uds(b"\x10\x03", 0x50, timeout=timeout)
        with contextlib.suppress(*LINK_ERRORS):
            link.request_uds(b"\x3e\x00", 0x7E, timeout=min(0.4, timeout))
        return True, False
    except UdsNegativeResponse as exc:
        if _is_fbl_session_nrc(exc):
            return True, True
        with contextlib.suppress(*LINK_ERRORS):
            link.request_uds(b"\x10\x01", 0x50, timeout=min(0.5, timeout))
        return True, False
    except LINK_ERRORS:
        return False, False


def _send_bcm_nm_wake(link: J533CanLink) -> None:
    """Send one MQB Komfort CAN AUTOSAR NM wake frame (`0x1B000010`) + KL15 (`0x3C0`) on direct native CAN."""
    import can

    with contextlib.suppress(*LINK_ERRORS):
        link.bus.send(
            can.Message(arbitration_id=0x1B000010, data=b"\x10\x40\x00\x00\x00\x00\x00\x00", is_extended_id=True),
            timeout=0.2,
        )
    _send_fpke_keepalive_burst(link)


def _probe_bcm_uds_with_wake(
    link: J533CanLink,
    *,
    bus: Any | None,
    interface: str,
    reporter: OperationReporter,
) -> tuple[bool, bool]:
    """Probe `09` BCM (`0x70E -> 0x778`), sending short NM + KL15 wake pulses on direct raw CAN if needed."""
    ok, fbl = _probe_bcm_uds_once(link, timeout=0.35 if bus is not None else 0.7)
    if ok or not _can_send_direct_wake(link, interface, bus=bus):
        return ok, fbl
    reporter.info(
        tr("can.workflows.waking_probing_central_electrics_bcm_09_0x70e")
    )
    for _ in range(3):
        reporter.check_cancelled()
        _send_bcm_nm_wake(link)
        ok, fbl = _probe_bcm_uds_once(link, timeout=0.35)
        if ok:
            return True, fbl
        time.sleep(0.15)
    return False, False


def _probe_fpke_uds_with_wake(
    link: J533CanLink,
    *,
    bus: Any | None,
    interface: str,
    reporter: OperationReporter,
) -> tuple[bool, bool]:
    """Wake and probe Kombi / FPK_E on `0x714 -> 0x77E` without breaking the 200 ms keepalive cadence."""
    link.UDS_TX_ID = FPKE_UDS_TX_ID
    link.UDS_RX_ID = FPKE_UDS_RX_ID
    link.UDS_FC_PAD = J533CanLink.UDS_FC_PAD
    if not _can_send_direct_wake(link, interface, bus=bus):
        try:
            link.request_uds(b"\x10\x03", 0x50, timeout=0.4 if bus is not None else 1.0)
            return True, False
        except LINK_ERRORS as fpke_exc:
            if _is_fbl_session_nrc(fpke_exc):
                return True, True
            return False, False

    # Fast check first in case the cluster is already awake on the bus
    _send_fpke_keepalive_burst(link)
    try:
        link.request_uds(b"\x10\x03", 0x50, timeout=0.18)
        with contextlib.suppress(*LINK_ERRORS):
            link.request_uds(b"\x3e\x00", 0x7E, timeout=0.18)
        return True, False
    except LINK_ERRORS as fpke_exc:
        if _is_fbl_session_nrc(fpke_exc):
            return True, True

    reporter.info(
        tr("can.workflows.waking_probing_kombi_fpk_e_instrument_cluster")
    )
    # Maintain uninterrupted ~200 ms keepalive cycles for 4.2 s while polling `10 03` inside the 180 ms window
    for cycle in range(21):
        reporter.check_cancelled()
        _send_fpke_keepalive_burst(link)
        if cycle in (4, 9, 14, 20):
            try:
                link.request_uds(b"\x10\x03", 0x50, timeout=0.18)
                with contextlib.suppress(*LINK_ERRORS):
                    link.request_uds(b"\x3e\x00", 0x7E, timeout=0.18)
                return True, False
            except LINK_ERRORS as fpke_exc:
                if _is_fbl_session_nrc(fpke_exc):
                    return True, True
        else:
            time.sleep(0.19)
    return False, False


def can_identify(
    port: str,
    *,
    interface: str = "slcan",
    target: str = "auto",
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Check that the gateway or Kombi answers on Diagnosis CAN and read its identification (UDS 10 03 + 22 xx xx).

    Read-only: no reset, no RAM-Loader. Identifiers the ECU rejects are left out. `bus` is for tests."""
    from contitool.can.fpke import close_active_fpke_link, open_or_reuse_fpke_link
    from contitool.core.kombi import is_kombi_ident, kombi_support_info

    if bus is None:
        close_active_fpke_link()
    norm_target = (target or "auto").strip().lower()
    result: dict[str, Any] = {
        "responding": False,
        "ident": [],
        "ecu_kind": norm_target if norm_target in ("fpke", "kombi", "bcm", "mrr", "ars4b", "elv", "rvc") else "j533",
    }
    in_fbl = False
    probed_fpke = False
    probed_bcm = False
    probed_mrr = False
    probed_elv = False
    keep_fpke_alive = False
    with J533CanLink(port, interface=interface, bus=bus) as link:
        if link.interface == "dpdu" and callable(getattr(link.bus, "describe", None)):
            reporter.info(tr("common.d_pdu_module") + link.bus.describe())
            if (wrapped := _j2534_wrapper_bus(link)) is not None:
                result["adapter_warning"] = _j2534_wrapper_problem(wrapped)
                reporter.warning(result["adapter_warning"])
        reporter.step(1, 2, tr("can.workflows.checking_link_ecu_uds_10_03"))
        if norm_target in ("fpke", "kombi"):
            ok_fpke, in_fbl = _probe_fpke_uds_with_wake(link, bus=bus, interface=interface, reporter=reporter)
            if not ok_fpke:
                raise RuntimeError(
                    tr("can.workflows.kombi_fpk_e_instrument_cluster_0x714_0x77e")
                )
            probed_fpke = True
        elif norm_target == "bcm":
            ok_bcm, in_fbl = _probe_bcm_uds_with_wake(link, bus=bus, interface=interface, reporter=reporter)
            if not ok_bcm:
                raise RuntimeError(
                    tr("can.workflows.central_electrics_bcm_09_0x70e_0x778_does")
                )
            probed_bcm = True
        elif norm_target in ("mrr", "ars4b"):
            # Both radars answer on 0x757 -> 0x7C1; the passport decides which platform this is.
            ok_mrr, in_fbl = _probe_mrr_uds_once(link, timeout=0.35 if bus is not None else 0.7)
            if not ok_mrr:
                raise RuntimeError(
                    tr("can.workflows.adaptive_cruise_control_radar_13_acc_0x757")
                )
            probed_mrr = True
        elif norm_target == "elv":
            ok_elv, in_fbl = _probe_elv_uds_with_wake(link, bus=bus, interface=interface, reporter=reporter)
            if not ok_elv:
                raise RuntimeError(
                    tr("can.workflows.steering_column_lock_elv_2b_0x731_0x79b")
                )
            probed_elv = True
        elif norm_target == "j533":
            link.UDS_TX_ID = J533CanLink.UDS_TX_ID
            link.UDS_RX_ID = J533CanLink.UDS_RX_ID
            link.UDS_FC_PAD = J533CanLink.UDS_FC_PAD
            try:
                link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
                with contextlib.suppress(*LINK_ERRORS):
                    link.request_uds(b"\x3e\x00", 0x7E, timeout=0.5)
            except LINK_ERRORS as exc:
                if _is_fbl_session_nrc(exc):
                    in_fbl = True
                elif isinstance(exc, UdsNegativeResponse) and exc.sid == 0x10 and exc.nrc == 0x22:
                    reporter.can_log(
                        tr("can.workflows.j533_gateway_refused_10_03_nrc_0x22")
                    )
                    with contextlib.suppress(*LINK_ERRORS):
                        link.request_uds(b"\x10\x01", 0x50, timeout=0.6)
                else:
                    raise RuntimeError(
                        tr("can.workflows.j533_gateway_19_0x710_0x77a_does_not", exc=exc)
                    ) from exc
        else:
            link.UDS_TX_ID = J533CanLink.UDS_TX_ID
            link.UDS_RX_ID = J533CanLink.UDS_RX_ID
            link.UDS_FC_PAD = J533CanLink.UDS_FC_PAD
            try:
                link.request_uds(b"\x10\x03", 0x50, timeout=1.2)
                with contextlib.suppress(*LINK_ERRORS):
                    link.request_uds(b"\x3e\x00", 0x7E, timeout=0.5)
            except LINK_ERRORS as exc:
                if _is_fbl_session_nrc(exc):
                    in_fbl = True
                elif isinstance(exc, UdsNegativeResponse) and exc.sid == 0x10 and exc.nrc == 0x22:
                    reporter.can_log(
                        tr("can.workflows.j533_gateway_refused_10_03_nrc_0x22")
                    )
                    with contextlib.suppress(*LINK_ERRORS):
                        link.request_uds(b"\x10\x01", 0x50, timeout=0.6)
                else:
                    # Fast check for an already-awake 09 BCM or 13 ACC Radar before spending ~4 s waking a Kombi
                    ok_bcm, fbl_bcm = _probe_bcm_uds_once(link, timeout=0.2 if bus is not None else 0.35)
                    if ok_bcm:
                        probed_bcm = True
                        in_fbl = fbl_bcm
                    else:
                        ok_mrr, fbl_mrr = _probe_mrr_uds_once(link, timeout=0.2 if bus is not None else 0.35)
                        if ok_mrr:
                            probed_mrr = True
                            in_fbl = fbl_mrr
                        else:
                            ok_elv, fbl_elv = _probe_elv_uds_once(link, timeout=0.2 if bus is not None else 0.35)
                            if ok_elv:
                                probed_elv = True
                                in_fbl = fbl_elv
                            else:
                                ok_fpke, fbl_fpke = _probe_fpke_uds_with_wake(link, bus=bus, interface=interface, reporter=reporter)
                                if ok_fpke:
                                    probed_fpke = True
                                    in_fbl = fbl_fpke
                                else:
                                    # Retry 09 BCM / 2B ELV once after NM wake pulses in case asleep on direct bench CAN
                                    if _can_send_direct_wake(link, interface, bus=bus):
                                        _send_bcm_nm_wake(link)
                                        _send_elv_nm_wake(link)
                                        with contextlib.suppress(*LINK_ERRORS):
                                            link.drain_rx(quick=True)
                                    ok_bcm, fbl_bcm = _probe_bcm_uds_once(link, timeout=0.2 if bus is not None else 0.45)
                                    if ok_bcm:
                                        probed_bcm = True
                                        in_fbl = fbl_bcm
                                    else:
                                        ok_elv, fbl_elv = _probe_elv_uds_once(link, timeout=0.2 if bus is not None else 0.45)
                                        if (
                                            not ok_elv
                                            and not getattr(link.bus, "uds_only", False)
                                            and not getattr(link.bus, "nonraw", None)
                                        ):
                                            ok_elv, fbl_elv = _probe_elv_uds_once(
                                                link,
                                                timeout=0.2 if bus is not None else 0.45,
                                                tx_id=ELV_UDS_EXT_TX_ID,
                                                rx_id=ELV_UDS_EXT_RX_ID,
                                            )
                                        if ok_elv:
                                            probed_elv = True
                                            in_fbl = fbl_elv
                                        else:
                                            link.UDS_TX_ID = J533CanLink.UDS_TX_ID
                                            link.UDS_RX_ID = J533CanLink.UDS_RX_ID
                                            link.UDS_FC_PAD = J533CanLink.UDS_FC_PAD
                                            raise RuntimeError(
                                                tr(
                                                    "can.workflows.ecu_does_not_answer_basic_uds_diagnostic",
                                                    exc=exc,
                                                )
                                            ) from exc
        result["responding"] = True
        reporter.step(2, 2, tr("can.workflows.reading_ecu_identification"))
        send_fpke_ka = probed_fpke and _can_send_direct_wake(link, interface, bus=bus)
        fpke_eel_wedged = False
        for did, ru, en in ECU_IDENT_DIDS:
            if probed_fpke and fpke_eel_wedged and did in FPKE_ONDEMAND_EEL_IDENT_DIDS:
                continue
            if send_fpke_ka:
                for arb_id, ka_data in FPKE_KEEPALIVE_PATTERN:
                    with contextlib.suppress(*LINK_ERRORS):
                        link.send_frame(arb_id, ka_data)
            try:
                did_timeout = 1.2 if (probed_fpke and did in FPKE_ONDEMAND_EEL_IDENT_DIDS) else 2.0
                raw = link.request_uds(bytes([0x22, did >> 8, did & 0xFF]), 0x62, timeout=did_timeout)[3:]
            except LINK_ERRORS as did_exc:
                if probed_fpke and did in FPKE_ONDEMAND_EEL_IDENT_DIDS:
                    if _recover_cluster_dcm_after_ondemand_did(
                        link,
                        did_exc,
                        send_keepalive=send_fpke_ka,
                        fast_bus=(bus is not None),
                        reporter=reporter,
                    ):
                        fpke_eel_wedged = True
                continue  # this ECU variant does not support the identifier
            if did in _ASCII_ECU_IDENT_DIDS and is_uninitialized_ascii_did_bytes(raw, did=did):
                continue
            text = raw.rstrip(b"\x00 ").decode("latin-1")
            value = text.strip() if text and all(32 <= ord(ch) < 127 for ch in text) else raw.hex().upper()
            result["ident"].append({"did": f"{did:04X}", "label_ru": ru, "label_en": en, "value": value})
            reporter.info(f"{did:04X} {localized(ru, en)}: {value}")

        direct_raw_ok = (
            bridge_bus_ok(interface, link.bus)
            if (bus is None or hasattr(link.bus, "every_id_raw"))
            else True
        )
        if probed_bcm:
            result["ecu_kind"] = "bcm"
            result["diag_addr"] = "09"
            result["uds_tx_id"] = f"0x{BCM_UDS_TX_ID:03X}"
            result["uds_rx_id"] = f"0x{BCM_UDS_RX_ID:03X}"
            if not direct_raw_ok:
                result["capabilities"] = ["uds", "dtc", "terminal"]
                result["memory_unavailable_reason"] = tr("can.workflows.29_bit_bcm_protocols_xcp_wfs_channel")
            else:
                result["capabilities"] = ["uds", "memory", "dtc", "terminal"]
            sup = bcm_support_info(result["ident"])
            result["officially_supported"] = bool(sup["verified"])
            if sup["warning"]:
                result["support_warning"] = sup["warning"]
                result["support_warning_tone"] = sup["tone"]
                reporter.warning(sup["warning"])
            skip_gateway_checks = True
        elif probed_mrr:
            # Both radars answer on 0x757 -> 0x7C1: the passport decides which platform this is.
            is_ars4b = is_ars4b_ident(result["ident"])
            result["ecu_kind"] = "ars4b" if is_ars4b else "mrr"
            result["diag_addr"] = "13"
            result["uds_tx_id"] = f"0x{MRR_UDS_TX_ID:03X}"
            result["uds_rx_id"] = f"0x{MRR_UDS_RX_ID:03X}"
            sup = ars4b_support_info(result["ident"]) if is_ars4b else mrr_support_info(result["ident"])
            if not is_ars4b and sup.get("xcp_supported") is False:
                result["capabilities"] = ["uds", "dtc", "terminal"]
                result["memory_unavailable_reason"] = sup["warning"]
            elif not direct_raw_ok:
                result["capabilities"] = ["uds", "dtc", "terminal"]
                result["memory_unavailable_reason"] = (
                    tr("can.workflows.29_bit_continental_ars4b_radar_xcp_operations")
                    if is_ars4b
                    else tr("can.workflows.29_bit_13_acc_radar_xcp_operations")
                )
            else:
                result["capabilities"] = ["uds", "memory", "dtc", "terminal"]
            result["officially_supported"] = bool(sup["verified"])
            if sup["warning"]:
                result["support_warning"] = sup["warning"]
                result["support_warning_tone"] = sup["tone"]
                reporter.warning(sup["warning"])
            skip_gateway_checks = True
        elif probed_elv or is_elv_ident(result["ident"]):
            elv_tx = link.UDS_TX_ID if probed_elv else ELV_UDS_TX_ID
            elv_rx = link.UDS_RX_ID if probed_elv else ELV_UDS_RX_ID
            result["ecu_kind"] = "elv"
            result["diag_addr"] = "2B"
            result["uds_tx_id"] = f"0x{elv_tx:03X}"
            result["uds_rx_id"] = f"0x{elv_rx:03X}"
            if not direct_raw_ok:
                result["capabilities"] = ["uds", "dtc", "terminal"]
                result["memory_unavailable_reason"] = tr("can.workflows.reading_32_kb_elv_data_flash_29")
            else:
                result["capabilities"] = ["uds", "memory", "dtc", "terminal"]
            sup = elv_detect_profile(result["ident"])
            result["officially_supported"] = bool(sup["verified"])
            if sup["warning"]:
                result["support_warning"] = sup["warning"]
                result["support_warning_tone"] = sup["tone"]
                reporter.warning(sup["warning"])
            skip_gateway_checks = True
        elif is_kombi_ident(result["ident"]) or (norm_target == "kombi" and probed_fpke and not is_fpke_ident(result["ident"])):
            result["ecu_kind"] = "kombi"
            result["diag_addr"] = "17"
            result["uds_tx_id"] = f"0x{FPKE_UDS_TX_ID:03X}"
            result["uds_rx_id"] = f"0x{FPKE_UDS_RX_ID:03X}"
            sup = kombi_support_info(result["ident"])
            result["officially_supported"] = bool(sup["verified"])
            if sup["warning"]:
                result["support_warning"] = sup["warning"]
                result["support_warning_tone"] = sup["tone"]
            if not (direct_raw_ok or interface == "j2534"):
                kombi_unsupported = tr("can.ecus.direct_bench_access_kombi_vdd_requires_raw")
                result["unsupported"] = kombi_unsupported
                reporter.warning(kombi_unsupported)
            else:
                if sup["warning"]:
                    reporter.warning(sup["warning"])
                keep_fpke_alive = bus is None
            skip_gateway_checks = True
        elif probed_fpke or is_fpke_ident(result["ident"]):
            result["ecu_kind"] = "fpke"
            result["uds_tx_id"] = f"0x{FPKE_UDS_TX_ID:03X}"
            result["uds_rx_id"] = f"0x{FPKE_UDS_RX_ID:03X}"
            sup = fpke_support_info(result["ident"])
            result["officially_supported"] = bool(sup["verified"])
            if sup["warning"]:
                result["support_warning"] = sup["warning"]
                result["support_warning_tone"] = sup["tone"]
            if sup.get("non_continental") or sup.get("fpk_basic_entry"):
                result["capabilities"] = ["uds", "dtc", "terminal"]
                result["memory_unavailable_reason"] = sup["warning"]
            if interface not in FPKE_NATIVE_INTERFACES:
                fpke_unsupported = tr("can.workflows.direct_fpk_e_operations_without_j533_gateway")
                result["unsupported"] = fpke_unsupported
                reporter.warning(fpke_unsupported)
            else:
                if sup["warning"]:
                    reporter.warning(sup["warning"])
                keep_fpke_alive = bus is None
            skip_gateway_checks = True
        else:
            skip_gateway_checks = False
        if not skip_gateway_checks:
            # Cold-boot FBL Default Session answers `10 03 -> 50 03`, omits Application-only DIDs (`F197`, `0600`),
            # and reports bit 2 (`0x04`, e.g. `0x44`) in `22 F1 DF` when the Application is erased or invalid.
            answered = {item["did"] for item in result["ident"]}
            if in_fbl or not ({f"{did:04X}" for did in APP_ONLY_DIDS} & answered):
                try:
                    raw_df = link.request_uds(b"\x22\xf1\xdf", 0x62, timeout=1.0)
                    if len(raw_df) >= 4:
                        f1df_val = raw_df[3]
                        result["f1df"] = f"{f1df_val:02X}"
                        if f1df_val & 0x04:
                            in_fbl = True
                            result["app_valid"] = False
                except LINK_ERRORS:
                    pass
            unsupported = unsupported_ecu_reason(result["ident"])
            if unsupported:
                result["unsupported"] = unsupported
                reporter.warning(unsupported)
            if in_fbl:
                result["in_fbl"] = True
                reporter.warning(
                    tr("can.workflows.ecu_answered_fbl_bootloader_main_application_not")
                )
    if keep_fpke_alive:
        with contextlib.suppress(Exception):
            fpke_link = open_or_reuse_fpke_link(port, interface=interface, ecu_kind=result["ecu_kind"])
            fpke_link.start_keepalive()
    return result


# "Status_of_all_existing_FS-IDs_in_the_ECU" (ODIS): [FS-ID 4 B big-endian, status bits] per feature. In the
# 3Q0907530AR SW 5504 DID table @ 0x1FE7C with at most 75 bytes = 15 features.
SWAP_STATUS_DID = 0x3C00
# The gateway's own rule (IsFecActive, 5388 0x7A2E0 / 5504 0x7BA62): bits 0, 1, 2, 3 and 6 = certificate, not
# cancelled, VCRN, validity, signature. Bits 4/5 (configuration, function) do not take part.
SWAP_STATUS_ACTIVE = 0x4F


def can_swap_status(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Which SWaP features the gateway itself reports as active (UDS 22 3C 00). Read-only."""
    with J533CanLink(port, interface=interface, bus=bus) as link:
        reporter.step(1, 1, tr("can.workflows.reading_swap_feature_states_uds_22_3c"))
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        features: list[dict[str, int]] = []
        for attempt in range(5):
            try:
                raw = link.request_uds(bytes([0x22, SWAP_STATUS_DID >> 8, SWAP_STATUS_DID & 0xFF]), 0x62, timeout=2.0)[3:]
            except UdsNegativeResponse as exc:
                if exc.sid == 0x22 and exc.nrc == 0x21 and attempt < 4:
                    time.sleep(0.4)  # NRC 0x21 busyRepeatRequest right after ZDC commit / ECU reset (#217)
                    continue
                raise
            if len(raw) % 5:
                raise RuntimeError(
                    tr("can.workflows.unexpected_22_3c_00_answer_raw", raw=raw.hex().upper())
                )
            features = [
                {"fsid": int.from_bytes(raw[i : i + 4], "big"), "status": raw[i + 4]}
                for i in range(0, len(raw), 5)
                if raw[i : i + 4] not in (b"\x00" * 4, b"\xff" * 4)
            ]
            checking = [f for f in features if f["status"] & 1 and f["status"] & SWAP_STATUS_ACTIVE != SWAP_STATUS_ACTIVE]
            if not checking or attempt >= 2:
                break
            time.sleep(1.0)  # right after a reset the gateway may still be checking its certificates
    for f in features:
        reporter.info(f"FS-ID {f['fsid']:08X}: {f['status']:02X}")
    return {"features": features}


def can_health_check(
    port: str,
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    clear_dtc: bool = False,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Reset gateway into normal Application mode, verify UDS 10 03 & TesterPresent, and read/clear DTCs."""
    verify_payload_self_tests()
    out_dir = session_dir or default_session_dir(None, "health")
    out_dir.mkdir(parents=True, exist_ok=True)
    total_steps = 4 if clear_dtc else 3
    result: dict[str, Any] = {
        "complete": False,
        "session_dir": str(out_dir),
        "flash_commands_sent": False,
        "clear_dtc_requested": clear_dtc,
    }
    with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link:
        try:
            reporter.step(1, total_steps, tr("can.workflows.resetting_gateway_into_normal_application_mode_10"))
            reporter.progress(15, 100)
            result.update(_reset_to_application(link, reporter=reporter))

            reporter.step(2, total_steps, tr("can.workflows.verifying_application_communication_testerpresent"))
            result["tester_present"] = link.request_uds(b"\x3e\x00", 0x7E, timeout=2.0).hex()
            result["application_communication_ok"] = True
            reporter.progress(50, 100)
            reporter.success(tr("can.workflows.gateway_application_alive_responding_50_03_7e"))

            step_idx = 3
            if clear_dtc:
                reporter.step(3, total_steps, tr("can.workflows.clearing_diagnostic_trouble_codes_uds_14_ff"))
                result["clear_dtc_response"] = link.request_uds(
                    bytes.fromhex("14ffffff"), 0x54, timeout=5.0, allow_pending=True
                ).hex()
                time.sleep(0.5)
                reporter.info(tr("can.workflows.cleardiagnosticinformation_accepted_0x54"))
                step_idx = 4

            reporter.step(step_idx, total_steps, tr("can.workflows.reading_diagnostic_trouble_codes_uds_19_02"))
            try:
                resp = link.request_uds(bytes.fromhex("1902ff"), 0x59, timeout=3.0)
                result["dtc_supported"] = True
                result["dtc_response"] = resp.hex()
                if len(resp) < 3 or resp[1] != 0x02 or (len(resp) - 3) % 4 != 0:
                    raise RuntimeError(f"Malformed UDS 19 02 response: {resp.hex()}")
                result["dtc_status_availability_mask"] = f"{resp[2]:02x}"
                records_raw = resp[3:]
                dtc_list: list[dict[str, Any]] = []
                for idx in range(0, len(records_raw), 4):
                    code_hex = records_raw[idx : idx + 3].hex().upper()
                    st_byte = records_raw[idx + 3]
                    flags = [name for bit, name in enumerate(DTC_STATUS_NAMES) if st_byte & (1 << bit)]
                    dtc_list.append({"dtc": code_hex, "status": f"{st_byte:02X}", "flags": flags})
                result["dtc_records"] = dtc_list
                result["dtc_record_count"] = len(dtc_list)
                active_cnt = sum(1 for r in dtc_list if int(r["status"], 16) & 0x09)
                reporter.success(
                    tr(
                        "can.workflows.read_dtc_list_count_dtc_records_active",
                        dtc_list_count=len(dtc_list),
                        active_cnt=active_cnt,
                    )
                )
            except RuntimeError as dtc_err:
                result["dtc_supported"] = False
                result["dtc_error"] = str(dtc_err)
                reporter.warning(f"DTC read warning: {dtc_err}")

            result["complete"] = True
            reporter.progress(100, 100)
            return result
        except Exception as exc:
            result["error"] = str(exc)
            raise
        finally:
            _write_json(out_dir / "health_result.json", result)


def can_verify(
    port: str,
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    no_enter: bool = False,
    return_to_app: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Enter 0x6F0 RAM-loader (read-only), dump 32 KB Uflash, inspect RSA state, and run live RSA-1024 probe."""
    verify_payload_self_tests()
    out_dir = session_dir or default_session_dir(None, "verify")
    out_dir.mkdir(parents=True, exist_ok=True)
    total_steps = 4 if return_to_app else 3
    report: dict[str, Any] = {
        "complete": False,
        "session_dir": str(out_dir),
        "flash_commands_sent": False,
    }
    with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link:
        try:
            if not no_enter:
                reporter.step(1, total_steps, tr(
                    "can.workflows.entering_factory_ram_loader_over_diagnosis_can_2",
                ))
                report["loader_session"] = enter_ram_loader(link, reporter=reporter)
            else:
                reporter.step(1, total_steps, tr("can.workflows.checking_active_factory_ram_loader_0x6f0"))
                report["beacon"] = _probe_beacon_in_loader(link, reporter)

            reporter.step(2, total_steps, tr("can.workflows.reading_uflash_bootloader_32_kb_0x01000000"))
            uf_path = out_dir / "Uflash.bin"
            uf_read = read_memory_area(
                link,
                UFLASH_ADDR_START,
                UFLASH_ADDR_START + UFLASH_SIZE,
                uf_path,
                label="Uflash (32 KB)",
                reporter=reporter,
            )
            uf_bytes = uf_path.read_bytes()
            uf_info = analyze_uflash(uf_bytes)
            report["uflash_read"] = uf_read
            report["physical_uflash_sha256"] = uf_info.sha256
            report["uflash_signature_found"] = uf_info.signature_found
            report["uflash_rsa_bypassed"] = uf_info.rsa_bypassed

            probe_addr = uf_info.rsa_probe_vaddr or DEFAULT_UFLASH_RSA_FN_VADDR
            reporter.step(
                3,
                total_steps,
                tr("can.workflows.running_live_rsa_verification_probe_ram_0x", probe_addr=f'{probe_addr:08X}'),
            )
            if uf_info.signature_found:
                rsa_res = run_rsa_probe(link, uflash_bytes=uf_bytes, reporter=reporter)
                report["rsa_probe"] = rsa_res
                report["rsa_status"] = rsa_res["rsa_status"]
                if rsa_res["rsa_status"] == 0:
                    reporter.success(
                        tr("can.workflows.bootloader_status_engineering_rsa_free_fbl_active")
                    )
                else:
                    reporter.info(
                        tr(
                            "can.workflows.bootloader_status_stock_rsa_1024_check_active",
                            rsa_status=rsa_res['rsa_status'],
                        )
                    )
            else:
                reporter.warning(
                    tr("can.workflows.unrecognised_fbl_build_skipping_live_rsa_probe")
                )
                report["rsa_probe"] = {"skipped": True, "reason": "unrecognised_fbl"}
                report["rsa_status"] = None

            if return_to_app:
                reporter.step(4, total_steps, tr(
                    "can.workflows.returning_gateway_normal_application_mode_10_03",
                ))
                report["return_to_app"] = _return_to_application(link, report.get("loader_session"), reporter=reporter)

            report["complete"] = True
            reporter.progress(100, 100)
            return report
        except OperationCancelledError:
            _hand_back_after_cancel(link, reporter)
            raise
        except Exception as exc:
            report["error"] = str(exc)
            _hand_back_after_read_error(
                link,
                reporter,
                active_loader=bool(report.get("loader_session") or report.get("beacon")),
                return_to_app=return_to_app,
            )
            raise
        finally:
            _write_json(out_dir / "verification.json", report)


class UflashProtectedError(RuntimeError):
    """Raised when the ECU's Extended User Area (`Uflash` @ `0x01000000`) is hardware OTP/write-protected."""


def _uflash_protected_message(detail: str = "") -> str:
    suffix = f" [{detail}]" if detail else ""
    return tr("can.workflows.uflash_bootloader_0x01000000_ecu_permanently_write", suffix=suffix)


def probe_extra_area_protection(
    link: J533CanLink,
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any] | None:
    """Read 256-byte Extra Area (`0xFF300000..0xFF3000FF`) via `OPBT_READER_STUB` to inspect OTP, Security & IDCODE."""
    if link is None or not hasattr(link, "send_loader_payload"):
        return None
    try:
        link.send_loader_payload(OPBT_READER_STUB, reporter=reporter)
        _consume_loader_end_frame(link, timeout=5.0, label="Extra Area probe")
        hdr = read_memory_bytes(link, 0xFEDE9000, 512)
    except (*LINK_ERRORS, ValueError):
        return None
    status = int.from_bytes(hdr[0:4], "little")
    bfaselr_final = int.from_bytes(hdr[8:12], "little")
    if status != 1 or bfaselr_final != 0:
        return None
    extra_area = hdr[0x100 : 0x100 + EXTRA_AREA_SIZE]
    opbt_bytes = extra_area[OPBT_EXTRA_AREA_OFFSET : OPBT_EXTRA_AREA_OFFSET + OPBT_SIZE]
    if not is_plausible_opbt_bytes(opbt_bytes):
        return None
    otp_cfl0 = int.from_bytes(extra_area[EXTRA_AREA_OTP_CFL0_OFFSET : EXTRA_AREA_OTP_CFL0_OFFSET + 4], "little")
    otp_cfl1 = int.from_bytes(extra_area[EXTRA_AREA_OTP_CFL1_OFFSET : EXTRA_AREA_OTP_CFL1_OFFSET + 4], "little")
    otp_eua = int.from_bytes(extra_area[EXTRA_AREA_OTP_EUA_OFFSET : EXTRA_AREA_OTP_EUA_OFFSET + 4], "little")
    sec_flags = int.from_bytes(extra_area[EXTRA_AREA_SECURITY_OFFSET : EXTRA_AREA_SECURITY_OFFSET + 4], "little")
    raw_idcode = bytes(extra_area[EXTRA_AREA_IDCODE_OFFSET : EXTRA_AREA_IDCODE_OFFSET + IDCODE_SIZE])
    return {
        "otp_cfl0": f"0x{otp_cfl0:08X}",
        "otp_cfl1": f"0x{otp_cfl1:08X}",
        "otp_eua": f"0x{otp_eua:08X}",
        "security_flags": f"0x{sec_flags:08X}",
        "uflash_otp_locked": (otp_eua & 1) == 0,
        "block_erase_disabled": ((sec_flags >> 30) & 1) == 0,
        "write_disabled": ((sec_flags >> 29) & 1) == 0,
        "idcode_hex": raw_idcode.hex().upper(),
        "idcode_bytes": raw_idcode,
    }


def _resolve_live_selfid(
    link: J533CanLink,
    cflash_ab00: bytes,
    *,
    extra_prot: dict[str, Any] | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> bytes:
    """Return the MCU's authoritative 16-byte `SELFID` from `Extra Area + 0x50` when available, else `Cflash+0xAB00`."""
    prot = extra_prot if extra_prot is not None else probe_extra_area_protection(link, reporter=reporter)
    if prot is not None:
        raw_id = prot.get("idcode_bytes")
        if isinstance(raw_id, bytes) and len(raw_id) == SELFID_SIZE and raw_id != b"\x00" * SELFID_SIZE:
            return raw_id
    return cflash_ab00


def read_opbt_in_loader(
    link: J533CanLink,
    output_path: Path,
    *,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read 36-byte RH850/F1L Option Bytes (`OPBT0..OPBT8 @ 0xFF300070..0xFF300093`) in active RAM-loader."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        output_path.unlink()

    reporter.reset_stage_timer()
    reporter.progress(0, OPBT_SIZE, unit="B", detail="Opbt.bin")
    reporter.can_log(
        tr("can.workflows.reading_extra_area_opbt0_opbt8_0xff300070")
    )
    link.send_loader_payload(OPBT_READER_STUB, reporter=reporter)
    _consume_loader_end_frame(link, timeout=5.0, label="OPBT reader")
    hdr = read_memory_bytes(link, 0xFEDE9000, 512)
    status = int.from_bytes(hdr[0:4], "little")
    bfaselr_initial = int.from_bytes(hdr[4:8], "little")
    bfaselr_final = int.from_bytes(hdr[8:12], "little")
    if status != 1 or bfaselr_final != 0:
        raise RuntimeError(
            tr(
                "can.workflows.opbt_reader_applet_reported_failure_status_status",
                status=status,
                bfaselr_final=bfaselr_final,
            )
        )

    extra_area = hdr[0x100 : 0x100 + EXTRA_AREA_SIZE]
    opbt_bytes = extra_area[OPBT_EXTRA_AREA_OFFSET : OPBT_EXTRA_AREA_OFFSET + OPBT_SIZE]
    extra_idcode = extra_area[EXTRA_AREA_IDCODE_OFFSET : EXTRA_AREA_IDCODE_OFFSET + IDCODE_SIZE]
    otp_cfl0 = int.from_bytes(extra_area[EXTRA_AREA_OTP_CFL0_OFFSET : EXTRA_AREA_OTP_CFL0_OFFSET + 4], "little")
    otp_cfl1 = int.from_bytes(extra_area[EXTRA_AREA_OTP_CFL1_OFFSET : EXTRA_AREA_OTP_CFL1_OFFSET + 4], "little")
    otp_eua = int.from_bytes(extra_area[EXTRA_AREA_OTP_EUA_OFFSET : EXTRA_AREA_OTP_EUA_OFFSET + 4], "little")
    sec_flags = int.from_bytes(extra_area[EXTRA_AREA_SECURITY_OFFSET : EXTRA_AREA_SECURITY_OFFSET + 4], "little")
    if not is_plausible_opbt_bytes(opbt_bytes):
        raise RuntimeError(
            tr(
                "can.workflows.read_opbt_words_failed_rh850_f1l_plausibility",
                from_bytes=f"{int.from_bytes(opbt_bytes[:4], 'little'):08X}",
            )
        )

    chip_id = b""
    try:
        chip_id = read_memory_bytes(link, CHIP_ID_ADDR, CHIP_ID_SIZE)
    except (*LINK_ERRORS, RuntimeError, ValueError):
        with contextlib.suppress(*LINK_ERRORS):
            link.drain_rx(quick=True)

    oinfo = analyze_opbt(
        opbt_bytes,
        extra_idcode=extra_idcode,
        chip_id=chip_id,
        otp_cfl0=otp_cfl0,
        otp_cfl1=otp_cfl1,
        otp_eua=otp_eua,
        security_flags=sec_flags,
    )
    output_path.write_bytes(opbt_bytes)
    sha = _digest(opbt_bytes)
    reporter.progress(OPBT_SIZE, OPBT_SIZE, unit="B", detail="Opbt.bin")
    reporter.success(
        tr(
            "can.workflows.opbt_bin_read_complete_opbt_bytes_count",
            opbt_bytes_count=len(opbt_bytes),
            opbt0=f'{oinfo.opbt0:08X}',
            state='0x' + format(oinfo.opbt8, '08X') if oinfo.opbt8 is not None else '—',
        )
    )
    return {
        "bytes": len(opbt_bytes),
        "complete": True,
        "sha256": sha,
        "output_file": str(output_path),
        "payload_sha256": EXPECTED_OPBT_READER_STUB_SHA256,
        "opbt0": f"0x{oinfo.opbt0:08X}",
        "opbt8": f"0x{oinfo.opbt8:08X}" if oinfo.opbt8 is not None else None,
        "idcode": oinfo.idcode.hex().upper() if oinfo.idcode else None,
        "chip_id": oinfo.chip_id.hex().upper() if oinfo.chip_id else None,
        "jtag_enabled": oinfo.jtag_enabled,
        "icus_activated": oinfo.icus_activated,
        "otp_cfl0": f"0x{otp_cfl0:08X}",
        "otp_cfl1": f"0x{otp_cfl1:08X}",
        "otp_eua": f"0x{otp_eua:08X}",
        "security_flags": f"0x{sec_flags:08X}",
        "uflash_otp_locked": oinfo.uflash_otp_locked,
        "bfaselr_initial": bfaselr_initial,
        "bfaselr_final": bfaselr_final,
        "flash_commands_sent": False,
    }


def read_eeprom_in_loader(
    link: J533CanLink,
    output_path: Path,
    *,
    cflash_bytes: bytes | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read external 8 KB ST M95640 SPI EEPROM (`CSIH1` / `P10.11`) in active RAM-loader (strictly read-only)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        output_path.unlink()

    reporter.can_log(
        tr("can.workflows.running_st_m95640_external_spi_eeprom_reader")
    )
    link.send_loader_payload(EEPROM_M95640_READER_STUB, reporter=reporter)
    _consume_loader_end_frame(link, timeout=8.0, label="M95640 EEPROM reader")
    hdr = read_memory_bytes(link, 0xFEDE9000, 512)
    status = int.from_bytes(hdr[0:4], "little")
    rdsr_val = int.from_bytes(hdr[4:8], "little") & 0xFF
    bytes_read = int.from_bytes(hdr[8:12], "little")
    if status != 1 or bytes_read != EEPROM_SIZE:
        raise RuntimeError(
            tr(
                "can.workflows.csih1_m95640_reader_applet_failed_status_status",
                status=status,
                bytes_read=bytes_read,
            )
        )

    area_res = read_memory_area(
        link,
        0xFEDEA000,
        0xFEDEA000 + EEPROM_SIZE,
        output_path,
        label=output_path.name,
        reporter=reporter,
    )
    ee_bytes = output_path.read_bytes()
    if ee_bytes == b"\x00" * EEPROM_SIZE:
        output_path.unlink(missing_ok=True)
        raise RuntimeError(
            tr("can.workflows.m95640_external_eeprom_miso_line_returned_all")
        )

    einfo = analyze_eeprom(ee_bytes, cflash_bytes, rdsr=rdsr_val)
    port10_restored = hdr[0x100:0x128] == hdr[0x180:0x1A8]
    return {
        "bytes": len(ee_bytes),
        "complete": True,
        "sha256": area_res["sha256"],
        "output_file": str(output_path),
        "payload_sha256": EXPECTED_EEPROM_READER_STUB_SHA256,
        "rdsr": f"0x{rdsr_val:02X}",
        "part_number": einfo.part_number,
        "sw_version": einfo.sw_version,
        "crc_ok_count": einfo.crc_ok_count,
        "crc_bad_count": einfo.crc_bad_count,
        "learned_cp_mask": f"0x{einfo.learned_cp_mask:03X}" if einfo.learned_cp_mask is not None else None,
        "port10_restored": port10_restored,
        "flash_commands_sent": False,
    }


def can_backup(
    port: str,
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    areas: tuple[str, ...] = ("cflash", "uflash", "dflash"),
    include_extras: bool | None = None,
    no_enter: bool = False,
    return_to_app: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read full Cflash (1.5 MB), Uflash (32 KB), Dflash (64 KB), plus optional external M95640 EEPROM & OPBT."""
    verify_payload_self_tests()
    out_dir = session_dir or default_session_dir(None, "backup")
    out_dir.mkdir(parents=True, exist_ok=True)
    flash_area_map: dict[str, tuple[str, int, int]] = {
        "cflash": ("Cflash.bin", CFLASH_ADDR_START, CFLASH_ADDR_START + CFLASH_SIZE),
        "uflash": ("Uflash.bin", UFLASH_ADDR_START, UFLASH_ADDR_START + UFLASH_SIZE),
        "dflash": ("Dflash.bin", DFLASH_ADDR_START, DFLASH_ADDR_START + DFLASH_SIZE),
    }
    extra_names = {"opbt": "Opbt.bin", "eeprom": "Eeprom.bin"}
    selected = [a.lower() for a in areas]
    for a in selected:
        if a not in flash_area_map and a not in extra_names:
            raise ValueError(f"Unknown backup area: {a}")

    if include_extras is None:
        include_extras = set(selected) == {"cflash", "uflash", "dflash"}
    if include_extras:
        for extra_key in ("opbt", "eeprom"):
            if extra_key not in selected:
                selected.append(extra_key)

    has_core_flash = any(a in flash_area_map for a in selected)
    total_steps = 1 + len(selected) + (1 if return_to_app else 0)
    manifest: dict[str, Any] = {
        "complete": False,
        "session_dir": str(out_dir),
        "flash_commands_sent": False,
        "areas": {},
    }
    with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link:
        try:
            if not no_enter:
                reporter.step(1, total_steps, tr("can.workflows.entering_factory_ram_loader_over_can_read"))
                manifest["loader_session"] = enter_ram_loader(link, reporter=reporter)
            else:
                reporter.step(1, total_steps, tr("can.workflows.checking_active_ram_loader_0x6f0"))
                manifest["beacon"] = _probe_beacon_in_loader(link, reporter)

            cflash_cache: bytes | None = None
            for idx, area_key in enumerate(selected, start=2):
                if area_key in flash_area_map:
                    fname, start_addr, end_addr = flash_area_map[area_key]
                    size_kb = (end_addr - start_addr) // 1024
                    reporter.step(
                        idx,
                        total_steps,
                        tr(
                            "can.workflows.reading_fname_size_kb_kb_0x_start",
                            fname=fname,
                            size_kb=f'{size_kb:,}',
                            start_addr=f'{start_addr:08X}',
                            end_addr=f'{end_addr - 1:08X}',
                        ),
                    )
                    file_path = out_dir / fname
                    res = read_memory_area(
                        link,
                        start_addr,
                        end_addr,
                        file_path,
                        label=fname,
                        reporter=reporter,
                    )
                    manifest["areas"][area_key] = res
                    if area_key == "cflash":
                        cflash_cache = file_path.read_bytes()
                    continue

                fname = extra_names[area_key]
                file_path = out_dir / fname
                step_title = (
                    tr("can.workflows.reading_opbt_bin_36_b_opbt0_opbt8")
                    if area_key == "opbt"
                    else tr("can.workflows.reading_external_m95640_eeprom_8_kb_via")
                )
                reporter.step(idx, total_steps, step_title)
                try:
                    if area_key == "opbt":
                        res = read_opbt_in_loader(link, file_path, reporter=reporter)
                    else:
                        res = read_eeprom_in_loader(link, file_path, cflash_bytes=cflash_cache, reporter=reporter)
                    manifest["areas"][area_key] = res
                except OperationCancelledError:
                    raise
                except Exception as exc:
                    file_path.unlink(missing_ok=True)
                    if not has_core_flash and not manifest["areas"] and area_key == selected[-1]:
                        raise
                    time.sleep(0.2)
                    with contextlib.suppress(*LINK_ERRORS):
                        link.drain_rx(max_frames=100_000)
                    warn_msg = (
                        tr("can.workflows.contitool_could_not_read_opbt_rh850_option", exc=exc)
                        if area_key == "opbt"
                        else tr("can.workflows.contitool_could_not_read_external_m95640_eeprom", exc=exc)
                    )
                    reporter.warning(warn_msg)
                    manifest.setdefault("warnings", []).append(warn_msg)
                    manifest.setdefault("area_warnings", {})[area_key] = warn_msg
                    manifest["areas"][area_key] = {
                        "complete": False,
                        "optional": True,
                        "error": str(exc),
                        "flash_commands_sent": False,
                    }

            if "cflash" in manifest["areas"] and manifest["areas"]["cflash"].get("complete"):
                cf_raw = cflash_cache if cflash_cache is not None else (out_dir / "Cflash.bin").read_bytes()
                cf_info = analyze_cflash(cf_raw)
                opbt_area = manifest["areas"].get("opbt") if isinstance(manifest["areas"].get("opbt"), dict) else {}
                manifest["gateway_identity"] = {
                    "sw_pn": cf_info.sw_pn,
                    "sw_ver": cf_info.sw_ver,
                    "system_name": cf_info.system_name,
                    "hw_pn": cf_info.hw_pn,
                    "hw_ver": cf_info.hw_ver,
                    "fazit": cf_info.fazit,
                    "idcode": cf_info.idcode.hex().upper() if cf_info.idcode else opbt_area.get("idcode"),
                    "chip_id": opbt_area.get("chip_id"),
                    "crc_ok": cf_info.crc_ok,
                    "cp_mode": cf_info.hook_mode,
                }

            if return_to_app:
                reporter.step(total_steps, total_steps, tr("can.workflows.returning_gateway_normal_application_mode"))
                manifest["return_to_app"] = _return_to_application(link, manifest.get("loader_session"), reporter=reporter)

            manifest["complete"] = True
            reporter.progress(100, 100)
            reporter.success(
                tr("can.workflows.full_backup_saved_folder_out_dir", out_dir=out_dir)
            )
            return manifest
        except OperationCancelledError:
            _hand_back_after_cancel(link, reporter)
            raise
        except Exception as exc:
            manifest["error"] = str(exc)
            _hand_back_after_read_error(
                link,
                reporter,
                active_loader=bool(manifest.get("loader_session") or manifest.get("beacon")),
                return_to_app=return_to_app,
            )
            raise
        finally:
            _write_json(out_dir / "manifest.json", manifest)


def can_read_opbt(
    port: str,
    output_file: Path,
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    no_enter: bool = False,
    return_to_app: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Standalone read-only dump of 36-byte RH850 Option Bytes (`OPBT0..OPBT8`) over Diagnosis CAN."""
    verify_payload_self_tests()
    out_dir = session_dir or default_session_dir(None, "read_opbt")
    out_dir.mkdir(parents=True, exist_ok=True)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    total_steps = 3 if return_to_app else 2
    report: dict[str, Any] = {
        "complete": False,
        "session_dir": str(out_dir),
        "output_file": str(output_file),
        "flash_commands_sent": False,
    }
    with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link:
        try:
            if not no_enter:
                reporter.step(1, total_steps, tr("can.workflows.entering_factory_ram_loader_over_can_opbt"))
                report["loader_session"] = enter_ram_loader(link, reporter=reporter)
            else:
                reporter.step(1, total_steps, tr("can.workflows.checking_active_ram_loader_0x6f0"))
                report["beacon"] = _probe_beacon_in_loader(link, reporter)

            reporter.step(2, total_steps, tr("can.workflows.reading_option_bytes_opbt0_opbt8_36_b"))
            report["opbt"] = read_opbt_in_loader(link, output_file, reporter=reporter)

            if return_to_app:
                reporter.step(3, total_steps, tr(
                    "can.workflows.returning_gateway_normal_application_mode_10_03_2",
                ))
                report["return_to_app"] = _return_to_application(link, report.get("loader_session"), reporter=reporter)

            report["complete"] = True
            reporter.progress(100, 100)
            return report
        except OperationCancelledError:
            _hand_back_after_cancel(link, reporter)
            raise
        except Exception as exc:
            report["error"] = str(exc)
            _hand_back_after_read_error(
                link,
                reporter,
                active_loader=bool(report.get("loader_session") or report.get("beacon")),
                return_to_app=return_to_app,
            )
            raise
        finally:
            _write_json(out_dir / "read_opbt.json", report)


def can_read_eeprom(
    port: str,
    output_file: Path,
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    cflash_bytes: bytes | None = None,
    no_enter: bool = False,
    return_to_app: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Standalone read-only dump of external 8 KB ST M95640 SPI EEPROM over Diagnosis CAN."""
    verify_payload_self_tests()
    out_dir = session_dir or default_session_dir(None, "read_eeprom")
    out_dir.mkdir(parents=True, exist_ok=True)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    total_steps = 3 if return_to_app else 2
    report: dict[str, Any] = {
        "complete": False,
        "session_dir": str(out_dir),
        "output_file": str(output_file),
        "flash_commands_sent": False,
    }
    with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link:
        try:
            if not no_enter:
                reporter.step(1, total_steps, tr("can.workflows.entering_factory_ram_loader_over_can_m95640"))
                report["loader_session"] = enter_ram_loader(link, reporter=reporter)
            else:
                reporter.step(1, total_steps, tr("can.workflows.checking_active_ram_loader_0x6f0"))
                report["beacon"] = _probe_beacon_in_loader(link, reporter)

            reporter.step(2, total_steps, tr("can.workflows.reading_external_st_m95640_spi_eeprom_8"))
            report["eeprom"] = read_eeprom_in_loader(
                link,
                output_file,
                cflash_bytes=cflash_bytes,
                reporter=reporter,
            )

            if return_to_app:
                reporter.step(3, total_steps, tr(
                    "can.workflows.returning_gateway_normal_application_mode_10_03_2",
                ))
                report["return_to_app"] = _return_to_application(link, report.get("loader_session"), reporter=reporter)

            report["complete"] = True
            reporter.progress(100, 100)
            return report
        except OperationCancelledError:
            _hand_back_after_cancel(link, reporter)
            raise
        except Exception as exc:
            report["error"] = str(exc)
            _hand_back_after_read_error(
                link,
                reporter,
                active_loader=bool(report.get("loader_session") or report.get("beacon")),
                return_to_app=return_to_app,
            )
            raise
        finally:
            _write_json(out_dir / "read_eeprom.json", report)


def can_read_memory(
    port: str,
    address: int,
    length: int,
    output_file: Path,
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    no_enter: bool = False,
    return_to_app: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read an arbitrary memory range (`address .. address + length - 1`) over the 0x6F0 RAM-loader."""
    verify_payload_self_tests()
    if length <= 0 or length > 0x01000000:
        raise ValueError(f"Memory read length must be between 1 and 16,777,216 bytes, got {length}")
    if address < 0 or address > 0xFFFFFFFF or (address + length) > 0x100000000:
        raise ValueError(f"Invalid 32-bit address range: start=0x{address:08X}, length={length}")

    out_dir = session_dir or default_session_dir(None, "read_mem")
    out_dir.mkdir(parents=True, exist_ok=True)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    total_steps = 3 if return_to_app else 2
    report: dict[str, Any] = {
        "complete": False,
        "session_dir": str(out_dir),
        "address": address,
        "length": length,
        "output_file": str(output_file),
        "flash_commands_sent": False,
    }
    with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link:
        try:
            if not no_enter:
                reporter.step(1, total_steps, tr("can.workflows.entering_factory_ram_loader_over_can_memory"))
                report["loader_session"] = enter_ram_loader(link, reporter=reporter)
            else:
                reporter.step(1, total_steps, tr("can.workflows.checking_active_ram_loader_0x6f0"))
                report["beacon"] = _probe_beacon_in_loader(link, reporter)

            reporter.step(
                2,
                total_steps,
                tr(
                    "can.workflows.reading_memory_0x_address_0x_address_2",
                    address=f'{address:08X}',
                    address_2=f'{address + length - 1:08X}',
                    length=f'{length:,}',
                ),
            )
            if output_file.exists():
                output_file.unlink()
            reporter.reset_stage_timer()
            reporter.progress(0, length, unit="B", detail=f"0x{address:08X}")
            collected = bytearray()
            offset = 0
            while offset < length:
                reporter.check_cancelled()
                cur_addr = address + offset
                step = min(READ_CHUNK_BYTES, length - offset)
                chunk = read_memory_bytes(link, cur_addr, step)
                with output_file.open("ab") as fh:
                    fh.write(chunk)
                collected.extend(chunk)
                offset += len(chunk)
                reporter.progress(offset, length, unit="B", detail=f"0x{cur_addr:08X}")

            raw = bytes(collected)
            report["bytes"] = len(raw)
            report["sha256"] = _digest(raw)
            reporter.success(
                tr(
                    "can.workflows.read_raw_count_b_output_file_sha",
                    raw_count=f'{len(raw):,}',
                    output_file=output_file,
                    sha256=report['sha256'][:16],
                )
            )

            if return_to_app:
                reporter.step(3, total_steps, tr(
                    "can.workflows.returning_gateway_normal_application_mode_10_03_2",
                ))
                report["return_to_app"] = _return_to_application(link, report.get("loader_session"), reporter=reporter)

            report["complete"] = True
            reporter.progress(100, 100)
            return report
        except OperationCancelledError:
            _hand_back_after_cancel(link, reporter)
            raise
        except Exception as exc:
            report["error"] = str(exc)
            _hand_back_after_read_error(
                link,
                reporter,
                active_loader=bool(report.get("loader_session") or report.get("beacon")),
                return_to_app=return_to_app,
            )
            raise
        finally:
            _write_json(out_dir / "read_mem_result.json", report)


@_uninterruptible
def _execute_faci_payloads(
    link: J533CanLink,
    payloads: list[bytes],
    *,
    label: str,
    status_words: int = 3,
    has_faci_diag: bool = False,
    packets_out: list[dict[str, Any]] | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> list[dict[str, Any]]:
    """Send 1..N FACI RAM-loader packets, verify 00 00 reply and FSTATR status at 0xFEDE9000."""
    packets_log: list[dict[str, Any]] = packets_out if packets_out is not None else []
    total = len(payloads)
    for idx, payload in enumerate(payloads, start=1):
        reporter.check_cancelled()
        pkt_label = f"{label} ({idx}/{total})" if total > 1 else label
        resp_frame = b""
        for pkt_try in range(3):
            link.send_loader_payload(payload, reporter=reporter, progress_label=pkt_label)
            resp_frame = bytes(link.receive_frame(link.LOADER_RX_ID, timeout=60.0).data)
            if resp_frame[:2] == b"\x00\x00":
                break
            if resp_frame in LOADER_ERR_FRAMES and pkt_try < 2:
                detail = describe_loader_error(resp_frame)
                suffix = f" ({detail})" if detail else ""
                reporter.warning(
                    tr(
                        "can.workflows.pkt_label_loader_aborted_packet_transfer_resp",
                        pkt_label=pkt_label,
                        resp_frame=resp_frame.hex(),
                        suffix=suffix,
                        pkt_try=pkt_try + 2,
                    )
                )
                continue
            break
        if resp_frame[:2] != b"\x00\x00":
            detail = describe_loader_error(resp_frame)
            if detail:
                raise RuntimeError(f"{pkt_label} returned loader error frame: {resp_frame.hex()} ({detail})")
            raise RuntimeError(f"{pkt_label} returned loader error frame: {resp_frame.hex()}")

        status_raw = read_memory_bytes(link, 0xFEDE9000, status_words * 4)
        marker = int.from_bytes(status_raw[0:4], "little")
        fstatr = int.from_bytes(status_raw[4:8], "little")
        last_offset = int.from_bytes(status_raw[8:12], "little") if status_words >= 3 else 0
        entry: dict[str, Any] = {
            "packet_index": idx,
            "payload_bytes": len(payload),
            "payload_sha256": _digest(payload),
            "loader_response": resp_frame.hex(),
            "marker": marker,
            "fstatr": fstatr,
            "last_offset": last_offset,
        }
        packets_log.append(entry)
        if marker != 1 or (fstatr & 0x7000) != 0:
            diag_suffix = ""
            if has_faci_diag:
                diag_raw = read_memory_bytes(link, 0xFEDE900C, 8)
                fpmon = diag_raw[0]
                flmdps = diag_raw[1]
                fastat = diag_raw[2]
                idst = diag_raw[3]
                fentryr = int.from_bytes(diag_raw[4:6], "little")
                fpckar = int.from_bytes(diag_raw[6:8], "little")
                diag_dict: dict[str, Any] = {
                    "fpmon": fpmon,
                    "flmdps": flmdps,
                    "fastat": fastat,
                    "fentryr": fentryr,
                    "fpckar": fpckar,
                }
                idst_part = ""
                if idst != 0:
                    diag_dict["idst"] = idst
                    idst_part = f", IDST=0x{idst:02X}"
                entry["faci_diag"] = diag_dict
                diag_suffix = (
                    f" (FPMON=0x{fpmon:02X}, FENTRYR=0x{fentryr:04X}, "
                    f"FASTAT=0x{fastat:02X}, FPCKAR=0x{fpckar:04X}, FLMDPS=0x{flmdps:02X}{idst_part})"
                )
            raise RuntimeError(
                tr(
                    "can.workflows.pkt_label_faci_status_error_marker_marker",
                    pkt_label=pkt_label,
                    marker=marker,
                    fstatr=f'{fstatr:08X}',
                    last_offset=f'{last_offset:08X}',
                    diag_suffix=diag_suffix,
                )
            )
    return packets_log


def can_write_uflash(
    port: str,
    *,
    input_uflash: bytes | Path | None = None,
    restore_stock: bool = False,
    raw_image: bool = False,
    interface: str = "slcan",
    session_dir: Path | None = None,
    skip_full_backup: bool = False,
    return_to_app: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Safely back up gateway, patch (or validate) 32 KB Uflash, program via FACI RAM payload, and verify."""
    verify_payload_self_tests()
    out_dir = session_dir or default_session_dir(None, "write_uflash")
    out_dir.mkdir(parents=True, exist_ok=True)
    result: dict[str, Any] = {
        "complete": False,
        "session_dir": str(out_dir),
        "write_performed": False,
        "flash_commands_sent": False,
    }
    total_steps = 6 if return_to_app else 5

    with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link:
        try:
            reporter.step(1, total_steps, tr("can.workflows.entering_factory_ram_loader_over_diagnosis_can"))
            result["loader_session"] = enter_ram_loader(link, reporter=reporter)

            reporter.step(2, total_steps, tr("can.workflows.reading_current_physical_uflash_gateway_32_kb"))
            backup_dir = out_dir / "backup"
            backup_dir.mkdir(parents=True, exist_ok=True)
            cur_uf_path = backup_dir / "Uflash_before.bin"
            read_memory_area(
                link,
                UFLASH_ADDR_START,
                UFLASH_ADDR_START + UFLASH_SIZE,
                cur_uf_path,
                label="Uflash (before)",
                reporter=reporter,
            )
            current_uf = cur_uf_path.read_bytes()
            result["before_uflash_sha256"] = _digest(current_uf)

            if input_uflash is None:
                source_uf = current_uf
            elif isinstance(input_uflash, Path):
                source_uf = input_uflash.read_bytes()
            else:
                source_uf = bytes(input_uflash)

            same_unrecognised_fbl = (
                raw_image
                and len(current_uf) == UFLASH_SIZE
                and current_uf == source_uf
                and not find_uflash_rsa_sites(current_uf)
                and FBL_LIBRARY_ID in current_uf
            )
            if same_unrecognised_fbl:
                candidate = source_uf
                mod_desc = "raw matching unrecognised FBL Uflash image"
                cur_uinfo = analyze_uflash(current_uf)
            else:
                validate_uflash_bytes(current_uf)
                cur_uinfo = analyze_uflash(current_uf)
                if raw_image:
                    validate_uflash_bytes(source_uf)
                    candidate = source_uf
                    mod_desc = "raw validated Uflash image"
                else:
                    candidate, mod_desc = apply_uflash_rsa_patch(source_uf, restore_stock=restore_stock)

            cmp_off = cur_uinfo.rsa_cmp_offset if cur_uinfo.rsa_cmp_offset is not None else UFLASH_RSA_CMP_OFFSET
            # Safety guard: unless raw_image is explicitly requested, candidate and physical Uflash
            # may ONLY differ in the 4-byte RSA comparison instruction at cmp_off..cmp_off+3!
            diffs = [i for i in range(UFLASH_SIZE) if current_uf[i] != candidate[i]]
            if not raw_image and any(not (cmp_off <= i < cmp_off + 4) for i in diffs):
                raise RuntimeError(
                    tr("can.workflows.input_uflash_does_not_match_physical_uflash", cmp_off=f'{cmp_off:04X}')
                )

            cand_path = out_dir / ("Uflash_stock_candidate.bin" if restore_stock else "Uflash_engineering_candidate.bin")
            cand_path.write_bytes(candidate)
            result["candidate_path"] = str(cand_path)
            result["candidate_sha256"] = _digest(candidate)
            result["modification"] = mod_desc

            if current_uf == candidate:
                reporter.success(
                    tr("can.workflows.target_uflash_image_already_programmed_gateway")
                )
                result["already_matching"] = True
                result["step3_skipped_backup"] = True
            else:
                prot = probe_extra_area_protection(link, reporter=reporter)
                custom_flid: bytes | None = None
                if prot is not None:
                    result["extra_area_protection"] = {k: v for k, v in prot.items() if k != "idcode_bytes"}
                    if prot.get("uflash_otp_locked") or prot.get("block_erase_disabled") or prot.get("write_disabled"):
                        otp_detail = f"OTPEUA={prot['otp_eua']}, SECF={prot['security_flags']}"
                        raise UflashProtectedError(_uflash_protected_message(otp_detail))
                    id_bytes = prot.get("idcode_bytes")
                    if (
                        isinstance(id_bytes, bytes)
                        and len(id_bytes) == SELFID_SIZE
                        and not all(x == 0xFF for x in id_bytes)
                        and not all(x == 0x00 for x in id_bytes)
                    ):
                        with contextlib.suppress(*LINK_ERRORS, ValueError):
                            ab00_id = read_memory_bytes(link, SELFID_OFFSET, SELFID_SIZE)
                            if ab00_id != id_bytes:
                                custom_flid = id_bytes

                if not skip_full_backup:
                    reporter.step(3, total_steps, tr(
                        "can.workflows.mandatory_full_cflash_dflash_backup_before_erasing",
                    ))
                    read_memory_area(
                        link,
                        CFLASH_ADDR_START,
                        CFLASH_ADDR_START + CFLASH_SIZE,
                        backup_dir / "Cflash_before.bin",
                        label="Cflash Backup (1.5 MB)",
                        reporter=reporter,
                    )
                    read_memory_area(
                        link,
                        DFLASH_ADDR_START,
                        DFLASH_ADDR_START + DFLASH_SIZE,
                        backup_dir / "Dflash_before.bin",
                        label="Dflash Backup (64 KB)",
                        reporter=reporter,
                    )
                else:
                    reporter.step(3, total_steps, tr("can.workflows.complete_read_ecu_file_other_areas_not"))

                payloads, pages = build_uflash_faci_payloads(candidate, flid_16b=custom_flid)
                result["payload_sha256"] = _digest(payloads[0])
                result["pages_written"] = pages
                result["packet_count"] = len(payloads)

                reporter.step(
                    4,
                    total_steps,
                    tr(
                        "can.workflows.faci_uflash_programming_ram_pages_pages_pages",
                        pages=pages,
                        pages_2=f'{pages * 256:,}',
                    ),
                )
                result["flash_commands_sent"] = True
                result["packets"] = []
                try:
                    with reporter.uninterruptible():  # a cancel held back by the write must not skip its record
                        pkt_logs = _execute_faci_payloads(
                            link,
                            payloads,
                            label="FACI Uflash Packet",
                            status_words=3,
                            has_faci_diag=True,
                            packets_out=result["packets"],
                            reporter=reporter,
                        )
                        result["loader_response"] = pkt_logs[-1]["loader_response"]
                        result["marker"] = pkt_logs[-1]["marker"]
                        result["fstatr"] = pkt_logs[-1]["fstatr"]
                        result["write_performed"] = True
                except RuntimeError as faci_err:
                    last_pkt = result["packets"][-1] if result.get("packets") else {}
                    if (
                        last_pkt.get("marker") == 3
                        and (int(last_pkt.get("fstatr", 0)) & 0x7000) == 0x4000
                        and last_pkt.get("last_offset") == UFLASH_ADDR_START
                    ):
                        intact = False
                        with contextlib.suppress(*LINK_ERRORS, ValueError):
                            chk_path = out_dir / "Uflash_after_error.bin"
                            chk = read_memory_area(
                                link,
                                UFLASH_ADDR_START,
                                UFLASH_ADDR_START + UFLASH_SIZE,
                                chk_path,
                                label="Uflash Integrity Check",
                                reference=current_uf,
                                reporter=reporter,
                            )
                            intact = bool(chk.get("reference_match"))
                            result["uflash_intact_after_error"] = intact
                        if intact:
                            raise UflashProtectedError(_uflash_protected_message(str(faci_err))) from faci_err
                    raise
                reporter.success(
                    tr(
                        "can.workflows.faci_programming_completed_cleanly_marker_1_fstatr",
                        fstatr=f"{result['fstatr']:04X}",
                    )
                )

            reporter.step(5, total_steps, tr("can.workflows.full_32_kb_uflash_readback_verification_rsa"))
            rb_path = out_dir / "Uflash_readback.bin"
            rb = read_memory_area(
                link,
                UFLASH_ADDR_START,
                UFLASH_ADDR_START + UFLASH_SIZE,
                rb_path,
                label="Uflash Readback",
                reference=candidate,
                reporter=reporter,
            )
            result["readback"] = rb
            if not rb.get("reference_match"):
                raise RuntimeError(f"Uflash readback mismatch at {rb.get('first_mismatch_address')!r}")

            cand_uinfo = analyze_uflash(candidate)
            if cand_uinfo.signature_found:
                rsa_res = run_rsa_probe(link, uflash_bytes=candidate, reporter=reporter)
                result["rsa_probe"] = rsa_res
                if cand_uinfo.rsa_bypassed and rsa_res["rsa_status"] != 0:
                    raise RuntimeError(f"Engineering RSA bypass did not activate: {rsa_res}")
                if not cand_uinfo.rsa_bypassed and rsa_res["rsa_status"] == 0:
                    raise RuntimeError("Stock RSA verification was requested, but rsa_status is still 0")
            else:
                result["rsa_probe"] = {"skipped": True, "reason": "unrecognised_fbl"}

            if return_to_app:
                reporter.step(6, total_steps, tr("can.workflows.resetting_gateway_verifying_normal_application"))
                result["return_to_app"] = _return_to_application(
                    link, result.get("loader_session"), reporter=reporter
                )
                result["tester_present"] = link.request_uds(b"\x3e\x00", 0x7E, timeout=2.0).hex()

            result["complete"] = True
            reporter.progress(100, 100)
            if result.get("already_matching"):
                reporter.success(tr("can.workflows.uflash_bootloader_left_as_gateway_already_had"))
            else:
                reporter.success(tr("can.workflows.uflash_bootloader_successfully_programmed_verified"))
            return result
        except OperationCancelledError:
            _hand_back_after_cancel(link, reporter)
            raise
        except Exception as exc:
            result["error"] = str(exc)
            if not result.get("flash_commands_sent") or result.get("uflash_intact_after_error"):
                _hand_back_after_read_error(
                    link,
                    reporter,
                    active_loader=bool(result.get("loader_session") or result.get("beacon")),
                    return_to_app=return_to_app,
                )
            raise
        finally:
            _write_json(out_dir / "uflash_write_result.json", result)


def _validate_dflash_candidate_blank_state(raw_cand: bytes) -> None:
    """Reject legacy un-blank-checked DataFlash dumps containing RV40F floating-gate read noise."""
    noisy_cp_slots = 0
    for off in range(0xC000, 0xCC00, 0x80):
        slot = raw_cand[off : off + 0x80]
        if slot != b"\xff" * 0x80 and slot[:4] != b"\x55\x55\x55\x55":
            noisy_cp_slots += 1
    if noisy_cp_slots >= 2:
        raise ValueError(
            tr("can.workflows.candidate_dataflash_contains_rv40f_erased_cell_read")
        )


def merge_dflash_edits(current: bytes, base: bytes, edited: bytes) -> tuple[bytes, list[int], list[int]]:
    """Put only the blocks the user changed (`edited` vs the `base` backup they were made on) onto what the ECU holds now.

    The gateway keeps some DataFlash records up to date itself (seen: 0xF040/0xF080 changed between a backup and a
    write 12 minutes later). Writing the whole edited copy rolled those back to the backup's state.
    Returns (image to write, blocks the ECU changed itself and that stay as they are, blocks both changed)."""
    out = bytearray(current)
    kept: list[int] = []
    conflicts: list[int] = []
    for off in range(0, DFLASH_SIZE, DFLASH_BLOCK_SIZE):
        blk = slice(off, off + DFLASH_BLOCK_SIZE)
        user, ecu = edited[blk] != base[blk], current[blk] != base[blk]
        if user and ecu and edited[blk] != current[blk]:
            conflicts.append(off)
        elif user:
            out[blk] = edited[blk]
        elif ecu:
            kept.append(off)
    return bytes(out), kept, conflicts


def can_write_dflash(
    port: str,
    candidate_dflash: bytes | Path,
    *,
    expected_before_dflash: bytes | None = None,
    base_dflash: bytes | None = None,
    full_rewrite: bool = False,
    allow_icus_tail: bool = False,
    interface: str = "slcan",
    session_dir: Path | None = None,
    skip_full_backup: bool = False,
    no_enter: bool = False,
    return_to_app: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Program 64 KB DataFlash (`0xFF200000..0xFF20FFFF`) over CAN via RH850 FACI DataFlash P/E stub and verify."""
    verify_payload_self_tests()
    out_dir = session_dir or default_session_dir(None, "write_dflash")
    out_dir.mkdir(parents=True, exist_ok=True)

    raw_cand = candidate_dflash.read_bytes() if isinstance(candidate_dflash, Path) else bytes(candidate_dflash)
    if len(raw_cand) != DFLASH_SIZE:
        raise ValueError(
            tr(
                "can.workflows.expected_full_64_kb_dataflash_image_dflash",
                dflash_size=f'{DFLASH_SIZE:,}',
                raw_cand_count=f'{len(raw_cand):,}',
            )
        )
    if not allow_icus_tail and raw_cand[DFLASH_ICUS_RESERVED_OFFSET:] != b"\xff" * (DFLASH_SIZE - DFLASH_ICUS_RESERVED_OFFSET):
        raise ValueError(
            tr(
                "can.workflows.dataflash_tail_0x_dflash_icus_reserved_offset",
                dflash_icus_reserved_offset=f'{DFLASH_ICUS_RESERVED_OFFSET:04X}',
            )
        )
    _validate_dflash_candidate_blank_state(raw_cand)

    result: dict[str, Any] = {
        "complete": False,
        "session_dir": str(out_dir),
        "write_performed": False,
        "flash_commands_sent": False,
        "full_rewrite": full_rewrite,
    }
    total_steps = 6 if return_to_app else 5

    with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link:
        try:
            if not no_enter:
                reporter.step(1, total_steps, tr("can.workflows.entering_factory_ram_loader_over_diagnosis_can"))
                result["loader_session"] = enter_ram_loader(link, reporter=reporter)
            else:
                reporter.step(1, total_steps, tr("can.workflows.checking_active_ram_loader_0x6f0"))
                result["beacon"] = _probe_beacon_in_loader(link, reporter)

            reporter.step(2, total_steps, tr("can.workflows.reading_current_physical_dataflash_gateway_64_kb"))
            backup_dir = out_dir / "backup"
            backup_dir.mkdir(parents=True, exist_ok=True)
            cur_df_path = backup_dir / "Dflash_before.bin"
            read_memory_area(
                link,
                DFLASH_ADDR_START,
                DFLASH_ADDR_START + DFLASH_SIZE,
                cur_df_path,
                label="Dflash (before)",
                reporter=reporter,
            )
            current_df = cur_df_path.read_bytes()
            result["before_dflash_sha256"] = _digest(current_df)
            if expected_before_dflash is not None and current_df != expected_before_dflash:
                raise RuntimeError(
                    tr("can.workflows.input_base_dataflash_differs_physical_gateway")
                )

            if base_dflash is not None:  # an edited copy of a backup: write the edits, keep what the ECU changed since
                raw_cand, kept, conflicts = merge_dflash_edits(current_df, base_dflash, raw_cand)
                result["kept_ecu_blocks"] = [f"0x{off:04X}" for off in kept]
                if conflicts:
                    raise RuntimeError(tr(
                        "can.workflows.since_backup_ecu_itself_changed_same_dataflash",
                        items=', '.join(f'0x{o:04X}' for o in conflicts),
                    ))
                if kept:
                    reporter.info(tr(
                        "can.workflows.ecu_changed_items_itself_since_backup_these",
                        items=', '.join(result['kept_ecu_blocks']),
                    ))

            tail = slice(DFLASH_ICUS_RESERVED_OFFSET, DFLASH_SIZE)
            if not allow_icus_tail and current_df[tail] != raw_cand[tail]:
                # Never programmed by us, but verified: a unit holding ICU-S data there would fail the readback after
                # every block was written. Read with the blank-check reader the tail is FF on every unit read so far.
                raise RuntimeError(
                    tr(
                        "can.workflows.ecu_holds_data_icu_s_keys_protected",
                        dflash_icus_reserved_offset=f'{DFLASH_ICUS_RESERVED_OFFSET:04X}',
                    )
                )

            cand_path = out_dir / "Dflash_candidate.bin"
            cand_path.write_bytes(raw_cand)
            result["candidate_path"] = str(cand_path)
            result["candidate_sha256"] = _digest(raw_cand)

            limit = DFLASH_SIZE if allow_icus_tail else DFLASH_ICUS_RESERVED_OFFSET
            blocks_to_write: list[tuple[int, bytes]] = []
            for off in range(0, limit, DFLASH_BLOCK_SIZE):
                cand_blk = raw_cand[off : off + DFLASH_BLOCK_SIZE]
                # A ZDC block whose trailing FF words an earlier write left blank reads FF here (blank-check reader)
                # but noise in the gateway: rewrite it whole even when it looks unchanged.
                if (full_rewrite or current_df[off : off + DFLASH_BLOCK_SIZE] != cand_blk
                        or dflash_needs_full_program(cand_blk, off)):
                    blocks_to_write.append((off, cand_blk))

            result["blocks_changed"] = len(blocks_to_write)
            result["block_offsets"] = [f"0x{off:04X}" for off, _ in blocks_to_write]

            if not blocks_to_write:
                reporter.success(
                    tr("can.workflows.candidate_dataflash_already_matches_physical")
                )
                result["already_matching"] = True
            else:
                if not skip_full_backup:
                    reporter.step(3, total_steps, tr(
                        "can.workflows.mandatory_full_cflash_uflash_backup_before_writing",
                    ))
                    read_memory_area(
                        link,
                        CFLASH_ADDR_START,
                        CFLASH_ADDR_START + CFLASH_SIZE,
                        backup_dir / "Cflash_before.bin",
                        label="Cflash Backup (1.5 MB)",
                        reporter=reporter,
                    )
                    read_memory_area(
                        link,
                        UFLASH_ADDR_START,
                        UFLASH_ADDR_START + UFLASH_SIZE,
                        backup_dir / "Uflash_before.bin",
                        label="Uflash Backup (32 KB)",
                        reporter=reporter,
                    )
                else:
                    reporter.step(3, total_steps, tr("can.workflows.complete_read_ecu_file_other_areas_not"))

                selfid_16b = _resolve_live_selfid(
                    link,
                    read_memory_bytes(link, SELFID_OFFSET, SELFID_SIZE),
                    reporter=reporter,
                )
                payloads = build_dflash_faci_payloads(
                    blocks_to_write,
                    flid_16b=selfid_16b,
                    allow_icus_tail=allow_icus_tail,
                )
                result["packet_count"] = len(payloads)

                reporter.step(
                    4,
                    total_steps,
                    tr(
                        "can.workflows.programming_dataflash_via_faci_blocks_write_count",
                        blocks_to_write_count=len(blocks_to_write),
                        blocks_to_write_count_2=f'{len(blocks_to_write) * 64:,}',
                    ),
                )
                result["flash_commands_sent"] = True
                with reporter.uninterruptible():  # a cancel held back by the write must not skip its record
                    pkt_logs = _execute_faci_payloads(
                        link,
                        payloads,
                        label="FACI DataFlash Packet",
                        status_words=3,
                        reporter=reporter,
                    )
                    result["packets"] = pkt_logs
                    result["marker"] = pkt_logs[-1]["marker"]
                    result["fstatr"] = pkt_logs[-1]["fstatr"]
                    result["write_performed"] = True
                reporter.success(
                    tr(
                        "can.workflows.dataflash_blocks_programmed_cleanly_via_faci_blocks",
                        blocks_to_write_count=len(blocks_to_write),
                        fstatr=f"{result['fstatr']:04X}",
                    )
                )

            reporter.step(5, total_steps, tr("can.workflows.full_64_kb_dataflash_readback_verification"))
            rb_path = out_dir / "Dflash_readback.bin"
            rb = read_memory_area(
                link,
                DFLASH_ADDR_START,
                DFLASH_ADDR_START + DFLASH_SIZE,
                rb_path,
                label="Dflash Readback (64 KB)",
                reference=raw_cand,
                reporter=reporter,
            )
            result["readback"] = rb
            if not rb.get("reference_match"):
                raise RuntimeError(
                    tr(
                        "can.workflows.dataflash_readback_mismatch_first_mismatch_address",
                        first_mismatch_address=f"{rb.get('first_mismatch_address')!r}",
                    )
                )

            # The caller syncs the coding itself when the application is not started here (can_sync_zdc_coding)
            written = [idx for idx, _c, off, sz, *_ in ZDC_DATASET_SPECS if current_df[off : off + sz] != raw_cand[off : off + sz]]
            result["zdc_blocks_written"] = written
            if return_to_app:
                reporter.step(6, total_steps, tr("can.workflows.resetting_gateway_verifying_normal_application"))
                result["return_to_app"] = _return_to_application(
                    link, result.get("loader_session"), reporter=reporter
                )
                result["tester_present"] = link.request_uds(b"\x3e\x00", 0x7E, timeout=2.0).hex()
                if written and not result["return_to_app"].get("in_fbl"):
                    result["auto_coding"] = _sync_coding_for_zdc(link, raw_cand, written, reporter)

            result["complete"] = True
            reporter.progress(100, 100)
            reporter.success(
                tr("can.workflows.dataflash_64_kb_successfully_programmed_over_can")
            )
            return result
        except OperationCancelledError:
            _hand_back_after_cancel(link, reporter)
            raise
        except Exception as exc:
            result["error"] = str(exc)
            if not result.get("flash_commands_sent"):
                _hand_back_after_read_error(
                    link,
                    reporter,
                    active_loader=bool(result.get("loader_session") or result.get("beacon")),
                    return_to_app=return_to_app,
                )
            raise
        finally:
            _write_json(out_dir / "dflash_write_result.json", result)


def can_sync_zdc_coding(
    port: str,
    dflash: bytes,
    blocks: list[int],
    *,
    interface: str = "slcan",
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Coding 0x0600 for ZDC blocks written earlier without a return to the application (DataFlash + CodeFlash in
    one write: the coding can only be written once the application runs again)."""
    with J533CanLink(port, interface=interface) as link:
        return _sync_coding_for_zdc(link, dflash, blocks, reporter)


def _sync_coding_for_zdc(link: J533CanLink, written_df: bytes, blocks: list[int], reporter: OperationReporter) -> dict[str, Any]:
    """Set the long-coding enable bits (DID 0x0600) of the ZDC blocks just written, so the gateway uses them.

    A dataset whose bit is clear is never loaded (see sync_gateway_coding_for_zdc); auto-parameterization used to
    leave it so. Only the bits of `blocks` change. The gateway reads coding and datasets at start-up, so it is
    restarted afterwards. A refusal leaves DataFlash written and says exactly which coding change is still due."""
    info: dict[str, Any] = {"blocks": blocks}
    link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
    coding = link.request_uds(b"\x22\x06\x00", 0x62, timeout=2.0)[3:]
    want = sync_gateway_coding_for_zdc(written_df, coding, blocks=blocks)
    info["before"] = coding.hex().upper()
    if want == coding:
        reporter.info(tr("can.workflows.coding_0x0600_already_matches_written_datasets"))
        return info
    changes = ", ".join(
        tr("common.byte_change", index=i, before=f"{coding[i]:02X}", after=f"{want[i]:02X}")
        for i in range(len(want))
        if want[i] != coding[i]
    )
    try:
        _uds_write_workshop_fingerprint(link)
        link.request_uds(b"\x2E\x06\x00" + want, 0x6E, timeout=5.0, allow_pending=True)
        verify = link.request_uds(b"\x22\x06\x00", 0x62, timeout=2.0)[3:]
        if verify != want:
            raise RuntimeError(f"0x0600 readback {verify.hex().upper()}")
    except LINK_ERRORS as exc:
        info["error"] = str(exc)
        reporter.warning(tr(
            "can.workflows.dataflash_written_but_coding_0x0600_could_not",
            exc=exc,
            changes=changes,
        ))
        return info
    info["after"] = want.hex().upper()
    reporter.success(tr(
        "can.workflows.coding_0x0600_aligned_datasets_changes",
        changes=changes,
    ))
    info["restart"] = _reset_to_application(link, reporter=reporter)
    return info


def _enter_fbl_uds_programming(link: J533CanLink, reporter: OperationReporter, *, resend: bool = True) -> None:
    """Enter FBL Programming Session (`10 02`) cleanly whether starting from Application or FBL.

    `resend=False` while the ECU may be switched off: a request it does not answer must not move the link off the
    adapter's hardware ISO-TP (see J533CanLink.request_uds)."""
    kw = {} if resend else {"resend": False}
    precond_codes = b""
    try:
        link.request_uds(b"\x10\x03", 0x50, timeout=1.5, **kw)
        link.request_uds(b"\x27\x03", 0x67, timeout=2.0, **kw)
        link.request_uds(bytes.fromhex("2704caffe012"), 0x67, timeout=2.0, **kw)
        precond_resp = link.request_uds(bytes.fromhex("31010203"), 0x71, timeout=2.0, **kw)
        precond_codes = _precondition_codes(precond_resp)
        if precond_codes:
            reporter.warning(tr(
                "can.workflows.preconditions_unmet",
                precond_codes=precond_codes.hex(' ').upper(),
            ))
    except RuntimeError as exc:
        # The preconditions are best effort, as in the hardware-verified 2.0.1c: in FBL they are refused by design
        # (7F 10 7E, 7F 27 7F/12), and in the application a 27 03 delay (7F 27 37) or a refused 31 01 0203 does not
        # have to stop the entry. Whether programming may start is the answer to `10 02` below. Transport errors
        # are not RuntimeError and still end the operation.
        if not (_is_fbl_session_nrc(exc) or _is_fbl_precondition_nrc(exc)):
            reporter.can_log(tr("can.workflows.precondition_refused_exc_trying_10_02", exc=exc))
    try:
        link.request_uds(b"\x10\x02", 0x50, timeout=5.0, allow_pending=True, **kw)
    except UdsNegativeResponse as exc:
        if exc.sid == 0x10 and exc.nrc == 0x22:
            raise ProgrammingConditionsError(exc, precond_codes) from exc
        raise
    time.sleep(1.0)


def _routine_ok(resp: bytes, label: str) -> None:
    if len(resp) < 4 or resp[0] != 0x71 or resp[1] != 0x01 or resp[-1] != 0x00:
        raise RuntimeError(f"{label} failed with routine response: {resp.hex()}")


def _bcd_byte(val: int) -> int:
    return ((val // 10) << 4) | (val % 10)


def _dpdu_frame_by_frame(link: Any) -> bool:
    """A VAS 6154 / VNCI link that would send UDS frame by frame (no hardware ISO-TP, or it has given way)."""
    bus = getattr(link, "bus", None)
    on_dpdu = getattr(link, "interface", "") == "dpdu" or type(bus).__name__ == "DPduBus"
    return on_dpdu and not (getattr(link, "_hw_uds", False) or getattr(bus, "uds_only", False))


def _uds_session(link: Any) -> Any:
    uds_ctx = getattr(link, "uds_session", None)
    return uds_ctx() if callable(uds_ctx) else contextlib.nullcontext(False)


def _note_hw_fallback(link: Any, info: dict[str, Any], reporter: OperationReporter) -> None:
    """Have the link tell the user, and the result, when its hardware ISO-TP gives way to the software path."""
    def note(where: str) -> None:
        info["hardware_isotp"] = False
        info["hardware_isotp_fell_back_at"] = where
        reporter.warning(tr("can.workflows.adapters_hardware_iso_tp_failed_where_continuing", where=where))
    link.on_hw_fallback = note


def _program_application_uds(
    link: J533CanLink,
    app_bytes: bytes,
    *,
    signature_128b: bytes | None = None,
    sa2_rounds: int | None = None,
    allow_sa2_round_retry: bool = False,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Program 1,523,200-byte FD_0DATA (`0x0000C200..0x0017FFFF`) via standard VAG FBL UDS.

    `sa2_rounds` comes from the ECU's own CodeFlash (`fbl_sa2_rounds`): it is not the same on every hardware.

    Over an adapter with its own ISO-TP (VNCI through D-PDU, J2534) the whole programming session runs on one
    link, as ODIS does: one primitive per request instead of one per CAN frame. The adapter's ISO-TP is proven
    by ODIS; our settings of it are proven by the steps before the erase, every time: `10 02` always answers
    `7F 10 78` first, and `2E F15A` is a multi-frame request. Should it fail on any request anyway, the link sends
    that request again on the verified software path (`J533CanLink.request_uds`) rather than leave the gateway
    without its application. The erase and both routines are idempotent, and a `36` resent with the same
    sequence counter is a repeated block that ISO 14229 accepts without writing twice; a `34` or `37` the ECU had
    already acted on comes back refused, and that refusal is reported, never assumed away."""
    if len(app_bytes) != APP_SIZE:
        raise ValueError(f"Expected {APP_SIZE:,} bytes of Application data, got {len(app_bytes):,}")

    info: dict[str, Any] = {
        "security_unlocked": False,
        "fingerprint_written": False,
        "erase_completed": False,
        "download_accepted": False,
        "bytes_transferred": 0,
    }
    _note_hw_fallback(link, info, reporter)
    with _uds_session(link) as hw_uds:
        info["hardware_isotp"] = bool(hw_uds)
        if not hw_uds and (why := getattr(getattr(link, "bus", None), "uds_refusal", "")):
            info["hardware_isotp_refused"] = why
            reporter.info(tr("can.workflows.adapters_hardware_iso_tp_did_not_come", why=why))
        reporter.can_log(tr("can.workflows.entering_fbl_programming_session_10_02_unlocking"))
        _enter_fbl_uds_programming(link, reporter)
        seed_resp = _fbl_seed(link, reporter)
        if len(seed_resp) != 6:
            raise RuntimeError(f"Unexpected FBL 27 11 seed response: {seed_resp.hex()}")
        seed = int.from_bytes(seed_resp[2:6], "big")
        tried_rounds = sa2_rounds or FBL_SA2_DEFAULT_ROUNDS
        if seed != 0:
            key = fbl_sa2(seed, tried_rounds)
            try:
                link.request_uds(b"\x27\x12" + key.to_bytes(4, "big"), 0x67, timeout=3.0)
            except UdsNegativeResponse as exc:
                alt_rounds = 12 if tried_rounds == 11 else (11 if tried_rounds == 12 else None)
                if not allow_sa2_round_retry or alt_rounds is None or exc.sid != 0x27 or exc.nrc != 0x35:
                    raise
                seed_resp2 = _fbl_seed(link, reporter)
                if len(seed_resp2) != 6:
                    raise exc from None
                seed2 = int.from_bytes(seed_resp2[2:6], "big")
                if seed2 != 0:
                    alt_key = fbl_sa2(seed2, alt_rounds)
                    link.request_uds(b"\x27\x12" + alt_key.to_bytes(4, "big"), 0x67, timeout=3.0)
                tried_rounds = alt_rounds
        info["sa2_rounds"] = tried_rounds
        info["security_unlocked"] = True

        # Mandatory 9-byte VAG fingerprint (DID 0xF15A: BCD YY MM DD + 6-byte tester serial). The bootloader keeps
        # it as the last F15B record, which the RAM-loader entry's stage 1 overruns: see FBL_TESTER_SERIAL.
        now = datetime.datetime.now(datetime.timezone.utc)
        fp = bytes(_bcd_byte(v) for v in (now.year % 100, now.month, now.day)) + FBL_TESTER_SERIAL
        link.request_uds(b"\x2e\xf1\x5a" + fp, 0x6E, timeout=3.0)
        info["fingerprint_written"] = True

        if _dpdu_frame_by_frame(link):
            # Before the erase, not at 50%: frame by frame a 1.5 MB application is ~220,000 network requests, and
            # every VNCI log so far (three users, issue #18 among them) stops finishing them at ~125,000 and the
            # adapter restarts its service. Reopening the link does not help: the VCI counts per module.
            raise RuntimeError(tr("can.workflows.vas_6154_vnci_hardware_iso_tp_not"))
        reporter.check_cancelled()
        with reporter.uninterruptible():
            reporter.can_log(
                tr("can.workflows.erasing_application_codeflash_block_31_01_ff")
            )
            erase_resp = link.request_uds(bytes.fromhex("3101ff000101"), 0x71, timeout=120.0, allow_pending=True)
            try:
                _routine_ok(erase_resp, "EraseMemory (FF00)")
            except RuntimeError as exc:
                raise FblEraseFailedError(str(exc)) from exc
            info["erase_completed"] = True
            info["erase_response"] = erase_resp.hex()

            req_dl = b"\x34\x00\x44" + APP_BASE.to_bytes(4, "big") + APP_SIZE.to_bytes(4, "big")
            dl_resp = link.request_uds(req_dl, 0x74, timeout=5.0)
            len_bytes = dl_resp[1] >> 4
            if not (1 <= len_bytes <= 4) or len(dl_resp) < 2 + len_bytes:
                raise RuntimeError(f"Malformed RequestDownload response: {dl_resp.hex()}")
            max_block_len = int.from_bytes(dl_resp[2 : 2 + len_bytes], "big")
            # FBL ISO-TP RX buffer cap is 0x202 (514 bytes = 2-byte `36 <seq>` header + 512 payload bytes)
            chunk_size = min(512, ((max_block_len - 2) // 256) * 256)
            if chunk_size < 256:
                raise RuntimeError(f"FBL reported invalid maxNumberOfBlockLength={max_block_len}")
            info["download_accepted"] = True
            info["max_block_length"] = max_block_len
            info["chunk_size"] = chunk_size

            reporter.reset_stage_timer()
            reporter.progress(0, APP_SIZE, unit="B", detail="UDS TransferData (0x36)")
            total_blocks = (APP_SIZE + chunk_size - 1) // chunk_size
            for blk_idx, offset in enumerate(range(0, APP_SIZE, chunk_size)):
                reporter.check_cancelled()
                chunk = app_bytes[offset : offset + chunk_size]
                seq = (blk_idx + 1) & 0xFF
                block_req = bytes([0x36, seq]) + chunk
                for td_try in range(2):
                    try:
                        link.request_uds(block_req, 0x76, timeout=30.0, allow_pending=True)
                        break
                    except TimeoutError as exc:
                        if td_try == 1 or getattr(getattr(link, "bus", None), "spent", False):
                            raise
                        reporter.warning(tr(
                            "can.workflows.transferdata_timeout_block_blk_idx_total_blocks",
                            blk_idx=blk_idx + 1,
                            total_blocks=total_blocks,
                            seq=f'{seq:02X}',
                            exc=exc,
                        ))
                        time.sleep(0.25)
                        with contextlib.suppress(*LINK_ERRORS):
                            link.drain_rx(max_frames=256, quick=True)
                done = offset + len(chunk)
                info["bytes_transferred"] = done
                if blk_idx % 8 == 0 or done == APP_SIZE:
                    reporter.progress(
                        done,
                        APP_SIZE,
                        unit="B",
                        detail=f"Block {blk_idx + 1}/{total_blocks} (seq 0x{seq:02X})",
                    )
                if (blk_idx + 1) % 250 == 0 or done == APP_SIZE:
                    reporter.can_log(
                        tr(
                            "can.workflows.transferdata_sent_done_app_size_b_block",
                            done=f'{done:,}',
                            app_size=f'{APP_SIZE:,}',
                            blk_idx=blk_idx + 1,
                            total_blocks=total_blocks,
                        )
                    )

            link.request_uds(b"\x37", 0x77, timeout=5.0)
            info["transfer_exit_ok"] = True
            info["blocks"] = total_blocks

            sig = signature_128b if (signature_128b and len(signature_128b) == 128) else (b"\x00" * 128)
            chk_mem_req = (
                bytes.fromhex("3101020244")
                + APP_BASE.to_bytes(4, "big")
                + APP_SIZE.to_bytes(4, "big")
                + (128).to_bytes(2, "big")
                + sig
            )
            reporter.can_log(tr("can.workflows.running_fbl_checkmemory_31_01_02_02"))
            chk_resp = link.request_uds(chk_mem_req, 0x71, timeout=120.0, allow_pending=True)
            try:
                _routine_ok(chk_resp, "CheckMemory (0202)")
            except RuntimeError as exc:
                # With the engineering bootloader this always passes; the factory one checks the RSA signature, and
                # ContiTool has none to give. The application is now invalid, so the ECU stays in its bootloader.
                raise FblRejectedAppError(
                    tr("can.workflows.bootloader_rejected_application_chk_resp_ecu_has", chk_resp=chk_resp.hex())
                ) from exc
            info["check_memory_response"] = chk_resp.hex()

            reporter.can_log(tr("can.workflows.running_checkprogrammingdependencies_31_01_ff_01"))
            dep_resp = link.request_uds(bytes.fromhex("3101ff01"), 0x71, timeout=60.0, allow_pending=True)
            _routine_ok(dep_resp, "CheckProgrammingDependencies (FF01)")
            info["dependencies_response"] = dep_resp.hex()

            try:
                info["reset_response"] = link.request_uds(b"\x11\x01", 0x51, timeout=2.0, resend=False).hex()
            except TRANSPORT_ERRORS:
                # the ECU is rebooting: on a hardware link that can surface as an error event, not only as silence
                info["reset_response"] = "no response after reset"
    return info


@_uninterruptible
def _program_cflash_blocks_in_loader(
    link: J533CanLink,
    expected_full: bytes,
    block_indices: list[int],
    *,
    flid_16b: bytes,
    reporter: OperationReporter = NULL_REPORTER,
) -> list[dict[str, Any]]:
    """Erase and program selected physical CodeFlash blocks directly in the 0x6F0 RAM-loader via FACI."""
    ranges = cflash_block_ranges()
    logs: list[dict[str, Any]] = []
    total = len(block_indices)
    for pos, blk_idx in enumerate(block_indices, start=1):
        _, start, end = ranges[blk_idx]
        block_bytes = expected_full[start:end]
        payloads = build_cflash_faci_block_payloads(start, block_bytes, flid_16b=flid_16b)
        size_kb = (end - start) // 1024
        reporter.can_log(
            tr(
                "can.workflows.faci_codeflash_block_blk_idx_pos_total",
                blk_idx=blk_idx,
                pos=pos,
                total=total,
                start=f'{start:06X}',
                end=f'{end - 1:06X}',
                size_kb=size_kb,
                payloads_count=len(payloads),
            )
        )
        pkt_logs = _execute_faci_payloads(
            link,
            payloads,
            label=f"FACI CodeFlash Block #{blk_idx} (0x{start:06X})",
            status_words=3,
            has_faci_diag=True,
            reporter=reporter,
        )
        logs.append(
            {
                "block_index": blk_idx,
                "start": start,
                "end": end,
                "bytes": end - start,
                "packets": pkt_logs,
            }
        )
    return logs


FBL_VALIDITY_WORDS = (slice(0xC000, 0xC004), slice(0xC100, 0xC104))  # read by the FBL @ 0x1C32, written by it


FBL_RECORD_BLOCK = 4  # CodeFlash 0x8000..0x9FFF: the FBL's programming record ("NIGB"), then erased to 0x9FFF
FBL_RECORD_STATUS = 0x8023  # 0x00 after a completed download; 0xFF while one is unfinished (application invalid)


def _fbl_record_writable(image: bytes, reporter: OperationReporter) -> bool:
    """Whether the image's own FBL programming record may go into the ECU.

    A record taken while a download was unfinished carries status 0xFF: written back, the bootloader would treat
    the application as half-written and stay in FBL. Then the record the download just made is kept instead."""
    if image[FBL_RECORD_STATUS] == 0x00:
        return True
    reporter.warning(tr(
        "can.workflows.images_fbl_programming_record_marked_unfinished_0x",
        fbl_record_status=f'{FBL_RECORD_STATUS:04X}',
        image=f'{image[FBL_RECORD_STATUS]:02X}',
    ))
    return False


def _same_but_validity_words(a: bytes, b: bytes) -> bool:
    a, b = bytearray(a), bytearray(b)
    for w in FBL_VALIDITY_WORDS:
        a[w] = b[w] = b"\xff" * 4
    return a == b


def _cflash_block_differs(physical: bytes, expected: bytes, start: int, end: int) -> bool:
    """Block 6 holds the FBL's validity words: they count only through the FBL's own rule, not byte for byte."""
    if start <= FBL_META_START < end:
        return not (fbl_app_valid(physical) and _same_but_validity_words(physical[start:end].rjust(end, b"\xff"),
                                                                          expected[start:end].rjust(end, b"\xff")))
    return physical[start:end] != expected[start:end]


def can_write_cflash(
    port: str,
    candidate_cflash: bytes | Path,
    *,
    expected_before_cflash: bytes | None = None,
    ignore_input_crc: bool = False,
    signature_128b: bytes | None = None,
    raw_faci: bool = False,
    preserve_selfid: bool = True,
    interface: str = "slcan",
    session_dir: Path | None = None,
    skip_backup: bool = False,
    return_to_app: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Back up gateway, program CodeFlash (including boot blocks 0x000000..0x00BFFF via FACI + FD_0DATA via UDS or raw FACI), and verify."""
    verify_payload_self_tests()
    out_dir = session_dir or default_session_dir(None, "write_cflash")
    out_dir.mkdir(parents=True, exist_ok=True)

    raw_cand = candidate_cflash.read_bytes() if isinstance(candidate_cflash, Path) else bytes(candidate_cflash)
    prefix, app = split_cflash_or_app(raw_cand)
    stored_crc, calc_crc = app_crc(app)
    if not ignore_input_crc and stored_crc != calc_crc:
        raise RuntimeError(
            tr(
                "can.workflows.application_crc_16_mismatch_0x0000c21c_stored_0x",
                stored_crc=f'{stored_crc:04X}',
                calc_crc=f'{calc_crc:04X}',
            )
        )

    result: dict[str, Any] = {
        "complete": False,
        "session_dir": str(out_dir),
        "flash_commands_sent": False,
        "raw_faci": raw_faci,
    }
    total_steps = 6 if return_to_app else 5

    if not raw_faci and _ecu_stuck_in_fbl(port, interface, out_dir):
        # Its application does not run, so there is nothing in it worth a backup yet, and a RAM-loader entry now
        # would cost the `27 11` the programming needs (see _fbl_seed). The FBL takes the application over UDS
        # first; with it running, the regular path below writes the rest (boot area, the FBL's record in block 4)
        # through the RAM-loader and reads everything back — entered from a live application, which is safe.
        reporter.warning(tr("can.workflows.ecu_its_fbl_bootloader_no_running_application"))
        result["flash_commands_sent"] = True
        try:
            result["uds_first"] = _restore_app_over_uds(
                port,
                raw_cand,
                interface,
                out_dir / "uds_first",
                reporter,
                signature_128b=signature_128b,
            )
            time.sleep(3.0)
        except FblEraseFailedError as erase_exc:
            raw_faci = True
            result["raw_faci"] = True
            result["uds_first_erase_failed"] = str(erase_exc)
            reporter.warning(
                tr("can.workflows.fbl_bootloader_rejected_erasememory_erase_exc", erase_exc=erase_exc)
            )
        except Exception as outer_exc:
            result["error"] = str(outer_exc)
            _write_json(out_dir / "cflash_write_result.json", result)
            raise

    with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link:
        try:
            reporter.step(1, total_steps, tr("can.workflows.entering_ram_loader_probing_bootloader_state"))
            result["loader_session"] = enter_ram_loader(link, reporter=reporter)
            if raw_faci:
                rsa_res = {"skipped": True, "reason": "raw_faci"}
            else:
                rsa_res = run_rsa_probe(link, reporter=reporter)
            result["rsa_precheck"] = rsa_res

            backup_dir = out_dir / "backup"
            backup_dir.mkdir(parents=True, exist_ok=True)
            if not skip_backup or not prefix or not expected_before_cflash:
                if skip_backup:  # the full backup is taken already; CodeFlash is still read to compare against
                    reporter.step(2, total_steps, tr("can.workflows.reading_current_codeflash_1_5_mb_compare"))
                else:
                    reporter.step(2, total_steps, tr(
                        "can.workflows.mandatory_full_cflash_uflash_dflash_backup_before",
                    ))
                cf_before_path = backup_dir / "Cflash_before.bin"
                read_memory_area(
                    link,
                    CFLASH_ADDR_START,
                    CFLASH_ADDR_START + CFLASH_SIZE,
                    cf_before_path,
                    label="Cflash Backup (1.5 MB)",
                    reporter=reporter,
                )
                if not skip_backup:
                    read_memory_area(
                        link,
                        UFLASH_ADDR_START,
                        UFLASH_ADDR_START + UFLASH_SIZE,
                        backup_dir / "Uflash_before.bin",
                        label="Uflash Backup (32 KB)",
                        reporter=reporter,
                    )
                    read_memory_area(
                        link,
                        DFLASH_ADDR_START,
                        DFLASH_ADDR_START + DFLASH_SIZE,
                        backup_dir / "Dflash_before.bin",
                        label="Dflash Backup (64 KB)",
                        reporter=reporter,
                    )
                physical_before = cf_before_path.read_bytes()
                if expected_before_cflash is not None and physical_before != expected_before_cflash:
                    raise RuntimeError(
                        tr("can.workflows.input_base_codeflash_differs_physical_gateway")
                    )
                if not prefix:
                    prefix = physical_before[:APP_BASE]
            else:
                reporter.step(2, total_steps, tr("can.workflows.checking_current_session_backup"))
                physical_before = expected_before_cflash

            live_selfid = physical_before[SELFID_OFFSET : SELFID_OFFSET + SELFID_SIZE]
            extra_prot = probe_extra_area_protection(link, reporter=reporter)
            if extra_prot is not None:
                result["extra_area_protection"] = {k: v for k, v in extra_prot.items() if k != "idcode_bytes"}
            faci_selfid = _resolve_live_selfid(link, live_selfid, extra_prot=extra_prot, reporter=reporter)
            expected_full = bytearray(prefix + bytes(app))
            expected_full[0xC000:0xC004] = FBL_PRESENCE_MAGIC.to_bytes(4, "little")
            expected_full[0xC100:0xC104] = b"\xff\xff\xff\xff"
            if preserve_selfid and expected_full[SELFID_OFFSET : SELFID_OFFSET + SELFID_SIZE] != live_selfid:
                reporter.warning(
                    tr("can.workflows.candidate_had_different_16_byte_selfid_0x0000ab00")
                )
                expected_full[SELFID_OFFSET : SELFID_OFFSET + SELFID_SIZE] = live_selfid
                result["selfid_preserved"] = True

            cand_out = out_dir / "Cflash_candidate.bin"
            cand_out.write_bytes(expected_full)
            result["candidate_sha256"] = _digest(bytes(expected_full))

            ranges = cflash_block_ranges()
            changed_blocks = [
                idx for idx, start, end in ranges if _cflash_block_differs(physical_before, bytes(expected_full), start, end)
            ]
            boot_blocks = [idx for idx in changed_blocks if idx < 6]   # 0x000000..0x00BFFF (6 x 8 KB)
            app_blocks = [idx for idx in changed_blocks if idx >= 6]   # 0x00C000..0x17FFFF
            result["changed_blocks"] = changed_blocks
            result["changed_boot_blocks"] = boot_blocks
            result["changed_app_blocks"] = app_blocks

            use_raw_faci = raw_faci
            if not use_raw_faci and app_blocks and faci_selfid != live_selfid:
                # FBL's built-in R_FCL (0x0100147A / 0x01004EE0) only loads Cflash+0xAB00 into FLID0..3.
                # When the MCU's Extra Area IDCODE (@ 0xFF300050, e.g. blank 0xFF*16) differs from Cflash+0xAB00,
                # UDS 31 01 FF 00 fails immediately with 71 01 FF 00 01 (R_FCL_ERR_PROTECTION); direct FACI
                # authenticates with `faci_selfid` (and automatic 0xFF*16 fallback) inside the active RAM-Loader.
                use_raw_faci = True
                result["raw_faci"] = True
                result["raw_faci_reason"] = "idcode_mismatch"
                reporter.warning(
                    tr(
                        "can.workflows.mcus_extra_area_idcode_faci_selfid_differs",
                        faci_selfid=faci_selfid.hex().upper(),
                        live_selfid=live_selfid.hex().upper(),
                    )
                )

            if not changed_blocks:
                reporter.success(
                    tr("can.workflows.candidate_codeflash_already_matches_physical")
                )
                result["already_matching"] = True
            elif use_raw_faci:
                reporter.step(
                    3,
                    total_steps,
                    tr(
                        "can.workflows.direct_faci_programming_changed_codeflash_blocks",
                        changed_blocks_count=len(changed_blocks),
                    ),
                )
                result["flash_commands_sent"] = True
                with reporter.uninterruptible():  # a cancel held back by the write must not skip its record
                    result["faci_blocks"] = _program_cflash_blocks_in_loader(
                        link,
                        bytes(expected_full),
                        changed_blocks,
                        flid_16b=faci_selfid,
                        reporter=reporter,
                    )
                reporter.step(4, total_steps, tr("can.workflows.direct_faci_write_complete_proceeding_readback"))
                reporter.step(5, total_steps, tr("can.workflows.verifying_full_1_5_mb_codeflash_readback"))
                rb_path = out_dir / "Cflash_readback.bin"
                rb = read_memory_area(
                    link,
                    CFLASH_ADDR_START,
                    CFLASH_ADDR_START + CFLASH_SIZE,
                    rb_path,
                    label="Cflash Readback (1.5 MB)",
                    reference=bytes(expected_full),
                    reporter=reporter,
                )
                result["readback"] = rb
                actual = rb_path.read_bytes()
                # validity words of a block 6 not written here stay as the FBL set them; written here, it must match
                if not rb.get("reference_match") and not (
                    6 not in changed_blocks
                    and _same_but_validity_words(actual, bytes(expected_full)) and fbl_app_valid(actual)
                ):
                    raise RuntimeError(f"CodeFlash readback mismatch at {rb.get('first_mismatch_address')!r}")
            else:
                if app_blocks and rsa_res["rsa_status"] != 0 and signature_128b is None:
                    raise RuntimeError(
                        tr("can.workflows.stock_rsa_1024_check_active_uflash_rsa")
                    )

                # Block 4 holds the FBL's own programming record (counter 0x800C, date 0x801A, status 0x8023, checksum
                # 0x82FA), and every UDS download rewrites it. Written before the download it is overwritten at once,
                # so with an application to program it goes in afterwards, in the verify session.
                with reporter.uninterruptible():  # boot blocks, application, block 4: one write
                    record_after = bool(app_blocks) and _fbl_record_writable(bytes(expected_full), reporter)
                    boot_now = [b for b in boot_blocks if not (app_blocks and b == FBL_RECORD_BLOCK)]
                    if boot_now:
                        reporter.step(
                            3,
                            total_steps,
                            tr(
                                "can.workflows.programming_codeflash_boot_blocks_via_faci_blocks",
                                boot_now=boot_now,
                            ),
                        )
                        result["flash_commands_sent"] = True
                        result["boot_faci_blocks"] = _program_cflash_blocks_in_loader(
                            link,
                            bytes(expected_full),
                            boot_now,
                            flid_16b=faci_selfid,
                            reporter=reporter,
                        )
                    else:
                        reporter.step(3, total_steps, tr("can.workflows.boot_region_0x000000_0x00bfff_unchanged"))

                    if app_blocks:
                        _reset_to_application(link, reporter=reporter, allow_fbl=True)
                        reporter.step(
                            4,
                            total_steps,
                            tr("can.workflows.programming_application_codeflash_1_523_200_b"),
                        )
                        result["flash_commands_sent"] = True
                        try:
                            cf_sa2_rounds = fbl_sa2_rounds(physical_before)
                            result["uds_programming"] = _program_application_uds(
                                link,
                                bytes(app),
                                signature_128b=signature_128b,
                                sa2_rounds=cf_sa2_rounds,
                                allow_sa2_round_retry=(cf_sa2_rounds is None),
                                reporter=reporter,
                            )
                        except FblEraseFailedError as erase_exc:
                            result["uds_erase_failed"] = str(erase_exc)
                            result["uds_fallback_faci"] = True
                            reporter.warning(
                                tr(
                                    "can.workflows.fbl_bootloader_rejected_erasememory_erase_exc_2",
                                    erase_exc=erase_exc,
                                )
                            )
                            with contextlib.suppress(*LINK_ERRORS):
                                link.request_uds(b"\x11\x01", 0x51, timeout=2.0, resend=False)
                            time.sleep(2.5)
                            reporter.step(
                                5,
                                total_steps,
                                tr("can.workflows.re_entering_ram_loader_direct_faci_write"),
                            )
                            enter_ram_loader(link, allow_already_active=False, reporter=reporter)
                            b4_live = read_memory_bytes(link, 0x8000, 0x30)
                            b6_live = read_memory_bytes(link, 0xC000, 0x240)
                            if (
                                b4_live == physical_before[0x8000:0x8030]
                                and b6_live == physical_before[0xC000:0xC240]
                            ):
                                fallback_blocks = (
                                    ([FBL_RECORD_BLOCK] if (FBL_RECORD_BLOCK in boot_blocks and record_after) else [])
                                    + app_blocks
                                )
                            else:
                                live_after_path = backup_dir / "Cflash_after_uds_erase_fail.bin"
                                read_memory_area(
                                    link,
                                    CFLASH_ADDR_START,
                                    CFLASH_ADDR_START + CFLASH_SIZE,
                                    live_after_path,
                                    label="Cflash Live Check (1.5 MB)",
                                    reporter=reporter,
                                )
                                live_after = live_after_path.read_bytes()
                                fallback_blocks = [
                                    idx
                                    for idx, s, e in ranges
                                    if _cflash_block_differs(live_after, bytes(expected_full), s, e)
                                    and (idx != FBL_RECORD_BLOCK or record_after)
                                ]
                            result["faci_fallback_blocks"] = fallback_blocks
                            if fallback_blocks:
                                result["faci_blocks"] = _program_cflash_blocks_in_loader(
                                    link,
                                    bytes(expected_full),
                                    fallback_blocks,
                                    flid_16b=faci_selfid,
                                    reporter=reporter,
                                )
                        else:
                            reporter.step(5, total_steps, tr("can.workflows.re_entering_ram_loader_verifying_full_1"))
                            enter_ram_loader(link, reporter=reporter)
                            if record_after:
                                reporter.can_log(tr("can.workflows.fbls_programming_record_block_4_image_after"))
                                result["fbl_record_faci"] = _program_cflash_blocks_in_loader(
                                    link, bytes(expected_full), [FBL_RECORD_BLOCK], flid_16b=faci_selfid, reporter=reporter
                                )
                    else:
                        reporter.step(4, total_steps, tr("can.workflows.application_area_0x00c200_0x17ffff_unchanged"))
                        reporter.step(5, total_steps, tr("can.workflows.verifying_full_1_5_mb_codeflash_readback"))

                rb_path = out_dir / "Cflash_readback.bin"
                rb = read_memory_area(
                    link,
                    CFLASH_ADDR_START,
                    CFLASH_ADDR_START + CFLASH_SIZE,
                    rb_path,
                    label="Cflash Readback (1.5 MB)",
                    reference=bytes(expected_full),
                    reporter=reporter,
                )
                result["readback"] = rb
                if not rb.get("reference_match"):
                    actual = rb_path.read_bytes()
                    expected_cmp = bytearray(expected_full)
                    if app_blocks and not record_after:
                        # The image's record was deliberately not written (unfinished download): the one this
                        # download made stays, and is what we read back.
                        expected_cmp[0x8000:0xA000] = actual[0x8000:0xA000]
                    # The FBL sets its own validity words (0xC000 / 0xC100) during 34/36/37, or did so long ago when
                    # no application is written now: accept a difference only there, and only if the FBL's own rule
                    # then calls the application valid.
                    if actual != bytes(expected_cmp) and not (
                        _same_but_validity_words(actual, bytes(expected_cmp)) and fbl_app_valid(actual)
                    ):
                        at = next(i for i in range(len(actual)) if actual[i] != expected_cmp[i])
                        raise RuntimeError(
                            f"CodeFlash readback mismatch at 0x{at:06X}: wrote 0x{expected_cmp[at]:02X}, read 0x{actual[at]:02X}"
                        )
                    if actual != bytes(expected_cmp):
                        result["fbl_validity_words"] = actual[FBL_META_START : FBL_META_START + 4].hex() + "/" + actual[0xC100:0xC104].hex()
                        reporter.info(
                            tr("can.workflows.bootloader_set_its_own_application_valid_flag")
                        )

            if return_to_app:
                reporter.step(6, total_steps, tr(
                    "can.workflows.restarting_gateway_running_post_flash_application",
                ))
                result["post_health"] = _reset_to_application(link, reporter=reporter)
                result["tester_present"] = link.request_uds(b"\x3e\x00", 0x7E, timeout=2.0).hex()

            result["complete"] = True
            reporter.progress(100, 100)
            if result.get("already_matching"):
                reporter.success(tr("can.workflows.codeflash_left_as_ecu_already_holds_image"))
            else:
                reporter.success(tr("can.workflows.codeflash_programmed_verified_byte_byte_across_all"))
            return result
        except OperationCancelledError:
            _hand_back_after_cancel(link, reporter)
            raise
        except Exception as exc:
            result["error"] = str(exc)
            if not result.get("flash_commands_sent"):
                _hand_back_after_read_error(
                    link,
                    reporter,
                    active_loader=bool(result.get("loader_session") or result.get("beacon")),
                    return_to_app=return_to_app,
                )
            raise
        finally:
            _write_json(out_dir / "cflash_write_result.json", result)


def _fazit(raw: bytes) -> str:
    return raw.decode("ascii").strip() if all(0x20 <= b < 0x7F for b in raw) else ""


def _vcrn(df: bytes) -> str:
    vcrn = analyze_dflash_swap(df).vcrn
    return vcrn.hex().upper() if vcrn not in (b"", b"\x00" * 5, b"\xff" * 5) else ""


def _ecu_fazit_over_uds(link: J533CanLink) -> tuple[str, bool]:
    """The ECU's FAZIT as it answers `22 F17C`, and whether it sits in its FBL bootloader."""
    _sess, in_fbl = _probe_app_or_fbl(link, attempts=2, allow_fbl=True)
    resp = link.request_uds(b"\x22\xf1\x7c", 0x62, timeout=2.0)
    return (_fazit(resp[3:]) if resp[1:3] == b"\xf1\x7c" else ""), in_fbl


def backup_identity(cflash: bytes | None, dflash: bytes | None) -> dict[str, str | None]:
    """FAZIT (CodeFlash 0xA240) and VCRN (DataFlash NvM 0x7C) of a backup: None = not in it, "" = blank."""
    fazit = vcrn = None
    if cflash is not None:
        prefix, _app = split_cflash_or_app(cflash)
        fazit = _fazit(prefix[FAZIT_OFFSET : FAZIT_OFFSET + FAZIT_SIZE]) if prefix else None  # an app-only image keeps the ECU's
    if dflash is not None:
        vcrn = _vcrn(dflash)
    return {"fazit": fazit, "vcrn": vcrn}


def backup_owner_problems(ecu: dict[str, str], backup: dict[str, str | None], writes: set[str]) -> list[str]:
    """Why this backup must not go into this ECU; empty when at least one of FAZIT/VCRN matches and nothing differs."""
    problems: list[str] = []
    matched = False
    for name, key, kind in (("FAZIT", "fazit", "cflash"), ("VCRN", "vcrn", "dflash")):
        mine, theirs = ecu[key], backup[key]
        if mine and theirs:
            if mine == theirs:
                matched = True
            else:
                problems.append(
                    tr("can.workflows.backup_has_name_theirs_but_ecu_has", name=name, theirs=theirs, mine=mine)
                )
        elif mine and theirs == "" and kind in writes:
            problems.append(
                tr("can.workflows.backup_has_no_name_but_ecu_has", name=name, mine=mine)
            )
    if not matched and not problems:
        problems.append(
            tr("can.workflows.cannot_confirm_backup_was_taken_ecu_neither")
        )
    return problems


def _eeprom_bad_records(raw: bytes, cflash_bytes: bytes | None) -> set[int]:
    """Offsets of EEPROM records whose CRC-16 does not match, by their own headers and by the CodeFlash NvM table."""
    images = [analyze_eeprom(raw)] + ([analyze_eeprom(raw, cflash_bytes)] if cflash_bytes else [])
    return {rec.offset for info in images for rec in info.records if rec.crc_ok is False}


def _read_owner_in_loader(link: J533CanLink, own_dir: Path, *, reporter: OperationReporter) -> dict[str, str]:
    """The ECU's own FAZIT (CodeFlash) and VCRN (DataFlash), read through the active RAM-loader."""
    cf_chunk = FAZIT_OFFSET & ~(READ_CHUNK_BYTES - 1)
    df_chunk = DFLASH_SWAP_NVM_OFF & ~(READ_CHUNK_BYTES - 1)
    cf_path, df_path = own_dir / "Cflash_fazit.bin", own_dir / "Dflash_vcrn.bin"
    read_memory_area(link, CFLASH_ADDR_START + cf_chunk, CFLASH_ADDR_START + cf_chunk + READ_CHUNK_BYTES, cf_path, label="FAZIT", reporter=reporter)
    read_memory_area(link, DFLASH_ADDR_START + df_chunk, DFLASH_ADDR_START + df_chunk + READ_CHUNK_BYTES, df_path, label="VCRN", reporter=reporter)
    at = FAZIT_OFFSET - cf_chunk
    df = bytearray(b"\xff" * DFLASH_SIZE)
    df[df_chunk : df_chunk + READ_CHUNK_BYTES] = df_path.read_bytes()
    return {"fazit": _fazit(cf_path.read_bytes()[at : at + FAZIT_SIZE]), "vcrn": _vcrn(bytes(df))}


def _program_eeprom_changes(
    link: J533CanLink,
    cand: bytes,
    before_path: Path,
    out_dir: Path,
    result: dict[str, Any],
    *,
    cflash_bytes: bytes | None,
    step: tuple[int, int],
    reporter: OperationReporter,
) -> None:
    """Write the 32-byte pages in which `cand` differs from the EEPROM just saved as `before_path`, then read back."""
    current = before_path.read_bytes()
    rdsr = int(result["before"]["rdsr"], 16)
    if decode_m95640_rdsr(rdsr).bp_bits:
        raise RuntimeError(tr("can.workflows.eeprom_write_protected", rdsr=f"{rdsr:02X}"))

    pages = [
        (off, cand[off : off + EEPROM_PAGE_SIZE])
        for off in range(0, EEPROM_SIZE, EEPROM_PAGE_SIZE)
        if cand[off : off + EEPROM_PAGE_SIZE] != current[off : off + EEPROM_PAGE_SIZE]
    ]
    result["pages_changed"] = len(pages)
    result["page_offsets"] = [f"0x{off:04X}" for off, _ in pages]
    reporter.step(*step, tr("can.workflows.eeprom_writing_pages", pages=len(pages)))
    if not pages:
        result["already_matching"] = True
        reporter.success(tr("can.workflows.eeprom_already_matches"))
    else:
        with reporter.uninterruptible():
            result["eeprom_write_sent"] = True
            link.send_loader_payload(build_m95640_writer_payload(pages), reporter=reporter)
            _consume_loader_end_frame(link, timeout=15.0, label="M95640 EEPROM writer")
            hdr = read_memory_bytes(link, 0xFEDE9000, 512)
            status, last_rdsr, sent = struct.unpack_from("<3I", hdr)
            result.update(status=status, rdsr=f"0x{last_rdsr & 0xFF:02X}", pages_sent=sent)
            result["port10_restored"] = hdr[0x100:0x128] == hdr[0x180:0x1A8]
            if status != 1 or sent != len(pages):
                raise RuntimeError(tr(
                    "can.workflows.eeprom_write_failed",
                    status=status, rdsr=f"{last_rdsr & 0xFF:02X}", sent=sent, pages=len(pages), backup=before_path,
                ))
            result["write_performed"] = True
            rb_path = out_dir / "Eeprom_readback.bin"
            result["readback"] = read_eeprom_in_loader(link, rb_path, cflash_bytes=cflash_bytes, reporter=reporter)
            readback = rb_path.read_bytes()
            if readback != cand:
                at = next(i for i in range(EEPROM_SIZE) if readback[i] != cand[i])
                raise RuntimeError(tr(
                    "can.workflows.eeprom_readback_mismatch", address=f"{at:04X}", backup=before_path
                ))
        reporter.success(tr("can.workflows.eeprom_written_verified", pages=len(pages)))


def can_write_eeprom(
    port: str,
    candidate_eeprom: Path,
    *,
    owner_cflash: Path | None = None,
    owner_dflash: Path | None = None,
    interface: str = "slcan",
    session_dir: Path | None = None,
    no_enter: bool = False,
    return_to_app: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Program the external 8 KB ST M95640 SPI EEPROM over CAN: only the 32-byte pages that differ, then read back.

    An EEPROM image names neither its ECU nor always a VIN, so the CodeFlash / DataFlash of the same dump say whose it
    is (`owner_*`; by default `Cflash.bin` / `Dflash.bin` next to the file). Before any write the ECU's own FAZIT and
    VCRN must match, its current EEPROM is saved, and part number and software version must be the same."""
    verify_payload_self_tests()
    out_dir = session_dir or default_session_dir(None, "write_eeprom")
    backup_dir = out_dir / "backup"
    backup_dir.mkdir(parents=True, exist_ok=True)

    cand = candidate_eeprom.read_bytes()
    cand_info = analyze_eeprom(cand)  # refuses any other size
    if cand_info.blank or not is_plausible_eeprom_bytes(cand):
        raise ValueError(tr("can.workflows.eeprom_file_not_a_gateway_eeprom"))
    if owner_cflash is None and owner_dflash is None:
        owner_cflash, owner_dflash = (candidate_eeprom.parent / n for n in ("Cflash.bin", "Dflash.bin"))
    owner_cf = owner_cflash.read_bytes() if owner_cflash is not None and owner_cflash.is_file() else None
    owner_df = owner_dflash.read_bytes() if owner_dflash is not None and owner_dflash.is_file() else None
    if owner_cf is None and owner_df is None:
        raise ValueError(tr("can.workflows.eeprom_owner_dumps_missing"))
    backup = backup_identity(owner_cf, owner_df)

    result: dict[str, Any] = {
        "complete": False,
        "session_dir": str(out_dir),
        "candidate_path": str(candidate_eeprom),
        "candidate_sha256": _digest(cand),
        "write_performed": False,
        "eeprom_write_sent": False,
    }
    total_steps = 5 if return_to_app else 4
    with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link:
        try:
            if not no_enter:
                reporter.step(1, total_steps, tr("can.workflows.entering_factory_ram_loader_over_can_m95640"))
                result["loader_session"] = enter_ram_loader(link, reporter=reporter)
            else:
                reporter.step(1, total_steps, tr("can.workflows.checking_active_ram_loader_0x6f0"))
                result["beacon"] = _probe_beacon_in_loader(link, reporter)

            reporter.step(2, total_steps, tr("can.workflows.checking_backup_was_taken_ecu_fazit_vcrn"))
            ecu = _read_owner_in_loader(link, backup_dir, reporter=reporter)
            result["ecu"], result["backup"] = ecu, backup
            problems = backup_owner_problems(ecu, backup, set())
            if problems:
                raise RuntimeError(tr("can.workflows.backup_was_not_written") + "; ".join(problems))

            reporter.step(3, total_steps, tr("can.workflows.reading_external_st_m95640_spi_eeprom_8"))
            before_path = backup_dir / "Eeprom_before.bin"
            result["before"] = read_eeprom_in_loader(link, before_path, cflash_bytes=owner_cf, reporter=reporter)
            current = before_path.read_bytes()
            cur_info = analyze_eeprom(current)
            theirs = f"{cand_info.part_number} / {cand_info.sw_version}"
            mine = f"{cur_info.part_number} / {cur_info.sw_version}"
            if not cur_info.blank and theirs != mine:
                raise RuntimeError(tr("can.workflows.eeprom_file_other_software", theirs=theirs, mine=mine))
            bad = _eeprom_bad_records(cand, owner_cf) - _eeprom_bad_records(current, owner_cf)
            if bad:
                raise RuntimeError(tr(
                    "can.workflows.eeprom_file_bad_crc", items=", ".join(f"0x{off:04X}" for off in sorted(bad))
                ))
            _program_eeprom_changes(
                link, cand, before_path, out_dir, result, cflash_bytes=owner_cf, step=(4, total_steps), reporter=reporter
            )

            if return_to_app:
                reporter.step(5, total_steps, tr("can.workflows.returning_gateway_normal_application_mode_10_03_2"))
                result["return_to_app"] = _return_to_application(link, result.get("loader_session"), reporter=reporter)
            result["complete"] = True
            reporter.progress(100, 100)
            return result
        except OperationCancelledError:
            _hand_back_after_cancel(link, reporter)
            raise
        except Exception as exc:
            result["error"] = str(exc)
            # After a failed write the gateway stays in the RAM-loader: its application must not start on a half
            # written EEPROM, and running the write again sends only the pages that still differ.
            if not result["eeprom_write_sent"]:
                _hand_back_after_read_error(
                    link,
                    reporter,
                    active_loader=bool(result.get("loader_session") or result.get("beacon")),
                    return_to_app=return_to_app,
                )
            raise
        finally:
            _write_json(out_dir / "eeprom_write_result.json", result)


def can_clear_diag_filter(
    port: str,
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    return_to_app: bool = True,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Set the gateway diagnostic filter to "never activated" and empty its history, both in the external EEPROM.

    Reads, changes and writes the ECU's own EEPROM in one RAM-loader session, so no file from another ECU or an older
    read can get in. The complete EEPROM is saved to `backup/Eeprom_before.bin` before anything is written."""
    verify_payload_self_tests()
    out_dir = session_dir or default_session_dir(None, "clear_diag_filter")
    backup_dir = out_dir / "backup"
    backup_dir.mkdir(parents=True, exist_ok=True)
    result: dict[str, Any] = {
        "complete": False, "session_dir": str(out_dir), "write_performed": False, "eeprom_write_sent": False,
    }
    total_steps = 4 if return_to_app else 3
    with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link:
        try:
            reporter.step(1, total_steps, tr("can.workflows.entering_factory_ram_loader_over_can_m95640"))
            result["loader_session"] = enter_ram_loader(link, reporter=reporter)

            reporter.step(2, total_steps, tr("can.workflows.reading_external_st_m95640_spi_eeprom_8"))
            result["ecu"] = _read_owner_in_loader(link, backup_dir, reporter=reporter)
            before_path = backup_dir / "Eeprom_before.bin"
            result["before"] = read_eeprom_in_loader(link, before_path, reporter=reporter)
            cand = clear_diag_filter_records(before_path.read_bytes())
            _program_eeprom_changes(
                link, cand, before_path, out_dir, result, cflash_bytes=None, step=(3, total_steps), reporter=reporter
            )

            if return_to_app:
                reporter.step(4, total_steps, tr("can.workflows.returning_gateway_normal_application_mode_10_03_2"))
                result["return_to_app"] = _return_to_application(link, result.get("loader_session"), reporter=reporter)
            result["complete"] = True
            reporter.progress(100, 100)
            return result
        except OperationCancelledError:
            _hand_back_after_cancel(link, reporter)
            raise
        except Exception as exc:
            result["error"] = str(exc)
            if not result["eeprom_write_sent"]:  # as in can_write_eeprom: never start on a half written EEPROM
                _hand_back_after_read_error(
                    link, reporter, active_loader=bool(result.get("loader_session")), return_to_app=return_to_app
                )
            raise
        finally:
            _write_json(out_dir / "clear_diag_filter_result.json", result)


def can_restore_backup(
    port: str,
    files: dict[str, Path],
    writes: list[str],
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    factory_fbl: bool = False,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Write `writes` (cflash/dflash/uflash) of a backup of this very ECU back into it.

    `files` is the whole backup (its CodeFlash and DataFlash carry FAZIT and VCRN even when not written). Before any
    write command the ECU's own FAZIT and VCRN are read through the RAM-Loader; a backup of another ECU is refused.
    The writes are the same as "Write to ECU": each takes its backup, programs only differing blocks and verifies.
    CodeFlash goes in through the engineering bootloader; afterwards the backup's bootloader is written, or, when
    Uflash is not restored, the one the ECU had — so the ECU never keeps a bootloader the user did not choose."""
    verify_payload_self_tests()
    out_dir = session_dir or default_session_dir(None, "restore")
    own_dir = out_dir / "owner"
    own_dir.mkdir(parents=True, exist_ok=True)
    backup = backup_identity(
        files["cflash"].read_bytes() if "cflash" in files else None,
        files["dflash"].read_bytes() if "dflash" in files else None,
    )
    with J533CanLink(port, interface=interface, log_path=own_dir / "can.jsonl") as link:
        reporter.step(1, 1, tr("can.workflows.checking_backup_was_taken_ecu_fazit_vcrn"))
        # FAZIT comes over UDS: `22 F17C` is in the bootloader's own DID table too, so this works on a gateway
        # stuck in FBL — without a RAM-loader entry, after which such a gateway refuses `27 11` (see _fbl_seed).
        # A gateway restored *because* it is stuck there has no application until CodeFlash is written, and
        # nothing in the chain may ask for one before that.
        ecu = {"fazit": "", "vcrn": ""}
        app_was_down = True
        try:
            ecu["fazit"], app_was_down = _ecu_fazit_over_uds(link)
        except LINK_ERRORS:
            pass  # no UDS answer (left in the RAM-loader, say): the loader reads it below
        # VCRN lives in DataFlash and no bootloader DID carries it, so only the RAM-loader can read it. It is
        # needed when FAZIT did not answer, when the backup has no FAZIT but a VCRN (DataFlash alone), and when
        # DataFlash is written from a backup with a blank VCRN: the ECU's own must not be erased by it.
        in_loader = (not ecu["fazit"] or (not backup["fazit"] and bool(backup["vcrn"]))
                     or ("dflash" in writes and backup["vcrn"] == ""))
        if in_loader:
            entry = enter_ram_loader(link, reporter=reporter)
            if not entry.get("already_in_loader"):
                app_was_down = bool(entry.get("already_in_fbl"))
            ecu = _read_owner_in_loader(link, own_dir, reporter=reporter)
        result = {"session_dir": str(out_dir), "ecu": ecu, "backup": backup, "writes": list(writes),
                  "app_was_down": app_was_down}
        _write_json(own_dir / "owner.json", result)
        reporter.info(f"FAZIT: {ecu['fazit'] or '—'} / {backup['fazit'] or '—'}   VCRN: {ecu['vcrn'] or '—'} / {backup['vcrn'] or '—'}")
        problems = backup_owner_problems(ecu, backup, set(writes))
        if problems:
            if in_loader:  # nothing follows, so hand the gateway back rather than leave it in the RAM-loader
                with contextlib.suppress(*LINK_ERRORS):
                    _reset_to_application(link, reporter=reporter, allow_fbl=True)
            raise RuntimeError(tr("can.workflows.backup_was_not_written") + "; ".join(problems))
        # If the RAM-loader had to be entered, it is deliberately left running: the write that follows recognises
        # it by its beacon instead of staging another entry and its `27 11`.
    reporter.success(tr("can.workflows.backup_belongs_ecu_writing_it"))

    did_backup = False
    try:
        if "cflash" in writes and app_was_down:
            # Stuck in its bootloader: program the application over UDS straight away, as the FBL itself
            # expects, with no RAM-loader entry first. Only a factory bootloader, which wants a signature,
            # needs the engineering one — the one case that has to go through the RAM-loader.
            # can_write_cflash sees the ECU stuck and programs the application over UDS first; then the boot
            # area and the readback go through the RAM-loader, entered from the running application.
            # No full backup of a gateway whose application does not run: the backup being written is the copy.
            # The bootloader it had is still saved by can_write_uflash (Uflash_before.bin) and put back below.
            refused = factory_fbl  # the caller saw the factory FBL refuse it already: do not erase it again for that
            if not refused:
                try:
                    result["cflash"] = can_write_cflash(
                        port, files["cflash"], interface=interface, session_dir=out_dir / "cflash",
                        skip_backup=True, return_to_app=False, reporter=reporter,
                    )
                except FblRejectedAppError as exc:
                    reporter.warning(str(exc))
                    refused = True
            if refused:
                use_raw_faci = False
                try:
                    result["uflash_engineering"] = can_write_uflash(
                        port, restore_stock=False, interface=interface, session_dir=out_dir / "uflash_eng",
                        skip_full_backup=True, return_to_app=False, reporter=reporter,
                    )
                except (UflashProtectedError, UnrecognisedUflashError) as uf_exc:
                    use_raw_faci = True
                    result["uflash_engineering_skipped"] = str(uf_exc)
                    reporter.warning(
                        tr("can.workflows.uflash_bootloader_cannot_be_modified_uf_exc_2", uf_exc=uf_exc)
                    )
                result["cflash"] = can_write_cflash(
                    port, files["cflash"], raw_faci=use_raw_faci, interface=interface, session_dir=out_dir / "cflash_retry",
                    skip_backup=True, return_to_app=False, reporter=reporter,
                )
            did_backup = True
        elif "cflash" in writes:
            # the CodeFlash write right after reads CodeFlash, DataFlash and the bootloader itself: no copy here
            use_raw_faci = False
            try:
                result["uflash_engineering"] = can_write_uflash(
                    port, restore_stock=False, interface=interface, session_dir=out_dir / "uflash_eng",
                    skip_full_backup=True, return_to_app=False, reporter=reporter,
                )
            except (UflashProtectedError, UnrecognisedUflashError) as uf_exc:
                use_raw_faci = True
                result["uflash_engineering_skipped"] = str(uf_exc)
                reporter.warning(
                    tr("can.workflows.uflash_bootloader_cannot_be_modified_uf_exc_2", uf_exc=uf_exc)
                )
            result["cflash"] = can_write_cflash(
                port, files["cflash"], raw_faci=use_raw_faci, interface=interface, session_dir=out_dir / "cflash",
                return_to_app=False, reporter=reporter,
            )
            did_backup = True
        if "dflash" in writes:
            result["dflash"] = can_write_dflash(
                port, files["dflash"], interface=interface, session_dir=out_dir / "dflash", skip_full_backup=did_backup,
                return_to_app=False, reporter=reporter,
            )
            did_backup = True
    except (Exception, OperationCancelledError):  # a cancel leaves the same ECU behind as a failure
        eng_record = out_dir / "uflash_eng" / "uflash_write_result.json"
        if "uflash_engineering" not in result and eng_record.is_file():  # the write itself raised: its own record
            with contextlib.suppress(OSError, ValueError):  # what is re-raised below stays the cancel or the error
                result["uflash_engineering"] = json.loads(eng_record.read_text(encoding="utf-8"))
        if result.get("uflash_engineering", {}).get("write_performed"):
            # Deliberately not put back: with the factory bootloader a half-written application could not be
            # programmed again over UDS. The engineering one lets the user simply repeat the restore.
            reporter.warning(
                tr("can.workflows.engineering_bootloader_stays_ecu_so_restore_can")
            )
        _write_json(own_dir / "owner.json", result)
        raise
    # The bootloader goes last: the backup's own, or the one the ECU had if CodeFlash needed the engineering one.
    eng = result.get("uflash_engineering", {})
    uflash = files.get("uflash") if "uflash" in writes else None
    if uflash is None and eng.get("write_performed"):
        uflash = out_dir / "uflash_eng" / "backup" / "Uflash_before.bin"
        reporter.info(tr("can.workflows.putting_back_bootloader_ecu_had_before"))
    if uflash is not None:
        result["uflash"] = can_write_uflash(
            port,
            input_uflash=uflash,
            raw_image=True,
            interface=interface,
            session_dir=out_dir / "uflash",
            skip_full_backup=did_backup,
            return_to_app=False,
            reporter=reporter,
        )
    result["return_to_app"] = _finish_restore(port, interface, out_dir, writes, app_was_down, reporter)
    _write_json(own_dir / "owner.json", result)
    return result


def _ecu_stuck_in_fbl(port: str, interface: str, out_dir: Path) -> bool:
    """True when the ECU answers UDS from its FBL without a running application. UDS only, no RAM-loader."""
    out_dir.mkdir(parents=True, exist_ok=True)
    with J533CanLink(port, interface=interface, log_path=out_dir / "state.jsonl") as link:
        try:
            return _probe_app_or_fbl(link, attempts=2, allow_fbl=True)[1]
        except LINK_ERRORS:
            return False  # e.g. a RAM-loader left running by the step before: the regular path picks it up


def _restore_app_over_uds(
    port: str,
    cflash_file: Path | bytes,
    interface: str,
    out_dir: Path,
    reporter: OperationReporter,
    *,
    signature_128b: bytes | None = None,
) -> dict[str, Any]:
    """Program the backup's application through the FBL's own UDS download — no RAM-loader involved.

    Restores a gateway stuck in its bootloader the way the bootloader expects to be fed, and as was done by hand
    on 2026-11-09: `10 02`, real SA2 key, fingerprint, erase, 2,975 blocks, the two checks, reset. The boot area
    0x0000..0xBFFF is not written: UDS cannot reach it, and a backup of this very ECU carries the same."""
    image = cflash_file.read_bytes() if isinstance(cflash_file, Path) else bytes(cflash_file)
    _prefix, app = split_cflash_or_app(image)
    stored, calc = app_crc(app)
    if stored != calc:
        raise RuntimeError(tr(
            "can.workflows.backups_application_damaged_crc_16_0x_stored",
            stored=f'{stored:04X}',
            calc=f'{calc:04X}',
        ))
    out_dir.mkdir(parents=True, exist_ok=True)
    reporter.step(1, 1, tr("can.workflows.programming_codeflash_application_over_uds_through"))
    with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link:
        try:
            _probe_app_or_fbl(link, attempts=1, allow_fbl=True)
        except LINK_ERRORS:
            # A RAM-loader left running (after the engineering bootloader went in) does not speak UDS: leave it.
            _reset_to_application(link, reporter=reporter, allow_fbl=True)
        restore_sa2_rounds = fbl_sa2_rounds(image)
        return _program_application_uds(
            link,
            bytes(app),
            signature_128b=signature_128b,
            sa2_rounds=restore_sa2_rounds,
            allow_sa2_round_retry=(restore_sa2_rounds is None),
            reporter=reporter,
        )


def can_cure_fbl_fingerprint(
    port: str,
    cflash_file: Path,
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Open the RAM-loader entry again on a gateway ContiTool <= 2.0.1d flashed (Stage1SilentError).

    Its last fingerprint record carries tester serial 01..06, and only the FBL's own erase of the application
    rewrites that record (see FBL_TESTER_SERIAL). So this ECU's application is programmed once more over UDS, as
    ODIS would, with no RAM-loader. The engineering bootloader those gateways got with that write takes it; a
    factory one refuses the unsigned application, but by then the record is rewritten, so the restore of a
    gateway stuck in its bootloader takes over. Bench 2026-11-09: silent with serial 01..06, answered after this."""
    out_dir = session_dir or default_session_dir(None, "fingerprint")
    out_dir.mkdir(parents=True, exist_ok=True)
    reporter.step(1, 1, tr("can.workflows.checking_codeflash_was_taken_ecu_fazit"))
    with J533CanLink(port, interface=interface, log_path=out_dir / "owner.jsonl") as link:
        fazit, _in_fbl = _ecu_fazit_over_uds(link)
    backup = backup_identity(cflash_file.read_bytes(), None)
    problems = backup_owner_problems({"fazit": fazit, "vcrn": ""}, backup, {"cflash"})
    if problems:
        raise RuntimeError(tr("can.workflows.application_was_not_written") + "; ".join(problems))
    result: dict[str, Any] = {"session_dir": str(out_dir), "fazit": fazit}
    try:
        result["uds"] = _restore_app_over_uds(port, cflash_file, interface, out_dir / "uds", reporter)
    except FblRejectedAppError:
        reporter.warning(tr("can.workflows.ecu_has_factory_bootloader_which_refused_unsigned"))
        result["restore"] = can_restore_backup(port, {"cflash": cflash_file}, ["cflash"], interface=interface,
                                               session_dir=out_dir / "restore", factory_fbl=True, reporter=reporter)
        return result
    time.sleep(3.0)  # the reset that ends the programming
    with J533CanLink(port, interface=interface, log_path=out_dir / "after.jsonl") as link:
        _sess, in_fbl = _probe_app_or_fbl(link, attempts=5, allow_fbl=True)
        if in_fbl:
            raise RuntimeError(tr("can.workflows.application_written_but_ecu_stayed_its_fbl"))
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        result["f15b"] = link.request_uds(b"\x22\xf1\x5b", 0x62, timeout=2.0)[3:].hex(" ").upper()
    reporter.success(tr("can.workflows.fingerprint_fixed_f15b_f15b_ram_loader_entry", f15b=result['f15b']))
    return result


FRF_IDENT_DIDS = ("F187", "F189", "F191", "F1A3")


def _read_ident_dids(link: J533CanLink) -> dict[str, str]:
    """F187 / F189 / F191 / F1A3 as text, from the application or the bootloader; what does not answer is left out."""
    _probe_app_or_fbl(link, attempts=2, allow_fbl=True)
    out: dict[str, str] = {}
    for did in FRF_IDENT_DIDS:
        try:
            raw = link.request_uds(b"\x22" + bytes.fromhex(did), 0x62, timeout=2.0)[3:]
        except LINK_ERRORS:
            continue
        out[did] = raw.rstrip(b"\x00 ").decode("latin-1").strip()
    return out


def can_flash_frf(
    port: str,
    frf: FrfImage,
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    allow_unlisted: bool = False,
    fbl_modulus: bytes | None = None,
    fbl_open: bool = False,
    sa2_rounds: int | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Flash an ODIS FRF over UDS the way ODIS does: the application with the FRF's own signature, so the factory
    bootloader takes it, with no RAM-loader and no engineering bootloader. The tester serial in the fingerprint is
    zero (FBL_TESTER_SERIAL), so this also opens a RAM-loader entry that an ODIS flash closed.

    The FRF's EXPECTED-IDENTs are checked first: other hardware is refused; a part number or software version
    ODIS would not flash it onto needs `allow_unlisted`. The signature is checked before anything else against the
    ECU's bootloader key (`fbl_modulus` from a read of its CodeFlash, the factory key without one; none with the
    engineering bootloader, `fbl_open`): a signature the bootloader would refuse never reaches the erase."""
    why = frf_signature_problem(frf, fbl_modulus=fbl_modulus, fbl_open=fbl_open)
    if why:
        raise RuntimeError(why)
    out_dir = session_dir or default_session_dir(None, "frf")
    result: dict[str, Any] = {"session_dir": str(out_dir), "frf": frf.name, "frf_version": frf.sw_version}
    try:
        with J533CanLink(port, interface=interface, log_path=out_dir / "can.jsonl") as link, _uds_session(link):
            reporter.step(1, 3, tr("can.workflows.identifying_ecu_f187_f189_f191_f1a3"))
            result["before"] = ecu = _read_ident_dids(link)
            hard, soft = frf_ident_problems(frf, ecu)
            result["ident_problems"] = hard + soft
            if hard or (soft and not allow_unlisted):
                raise RuntimeError(tr("can.workflows.kind_not_ecu", kind=frf.kind) + "; ".join(hard + soft))
            reporter.step(2, 3, tr("can.workflows.flashing_frf_name_over_uds_do_not", frf_name=frf.name))
            try:
                result["uds"] = _program_application_uds(
                    link,
                    frf.app,
                    signature_128b=frf.signature,
                    sa2_rounds=sa2_rounds or fbl_sa2_rounds_by_sw(str(ecu.get("F189", "")).strip()),
                    allow_sa2_round_retry=(sa2_rounds is None),
                    reporter=reporter,
                )
            except FblEraseFailedError as exc:
                raise FblEraseFailedError(tr(
                    "can.workflows.fbl_bootloader_rejected_erasememory_exc_application",
                    exc=exc,
                )) from exc
            except FblRejectedAppError as exc:
                raise FblRejectedAppError(tr(
                    "can.workflows.bootloader_refused_kind_application_its_signature",
                    kind=frf.kind,
                )) from exc
        time.sleep(3.0)  # the reset that ends the programming
        with J533CanLink(port, interface=interface, log_path=out_dir / "after.jsonl") as link, _uds_session(link):
            reporter.step(3, 3, tr("can.workflows.checking_application_running_new_version"))
            _s, in_fbl = _probe_app_or_fbl(link, attempts=5, allow_fbl=True)
            if in_fbl:
                raise RuntimeError(tr("can.workflows.kind_written_but_ecu_stayed_its_fbl", kind=frf.kind))
            result["after"] = after = _read_ident_dids(link)
        old_v, new_v = ecu.get("F189", "?"), after.get("F189", frf.sw_version)
        reporter.success(tr(
            "can.workflows.kind_written_software_old_v_new_v",
            kind=frf.kind,
            old_v=old_v,
            new_v=new_v,
        ))
        if old_v != new_v:
            reporter.warning(tr("can.workflows.software_version_changed_zdc_datasets_must_suit"))
        result["complete"] = True
        return result
    except Exception as exc:
        result["error"] = str(exc)
        raise
    finally:
        _write_json(out_dir / "frf_result.json", result)


def _finish_restore(
    port: str,
    interface: str,
    out_dir: Path,
    writes: list[str],
    app_was_down: bool,
    reporter: OperationReporter,
) -> dict[str, Any]:
    """The one place the restore chain leaves the RAM-loader and looks at the application.

    Every step before this stays in the loader rather than reset out of it and enter again. The application
    must come up only if this restore wrote
    CodeFlash, or if it was running before; a gateway that was stuck in its bootloader and got no CodeFlash
    cannot, and landing in the bootloader is then the expected end, not an error."""
    must_run = "cflash" in writes or not app_was_down
    reporter.step(1, 1, tr("can.workflows.restarting_gateway_after_restore"))
    (out_dir / "finish").mkdir(parents=True, exist_ok=True)
    with J533CanLink(port, interface=interface, log_path=out_dir / "finish" / "can.jsonl") as link:
        info = _reset_to_application(link, reporter=reporter, allow_fbl=not must_run)
    if info.get("in_fbl"):
        reporter.warning(
            tr("can.workflows.ecu_stays_its_fbl_bootloader_restore_did")
        )
    return info


def can_turnkey_read_patch_flash(
    port: str,
    *,
    patch_cp_hybrid: bool = True,
    bypass_eeprom_mask: bool = False,
    patch_engineering_cflash: bool = True,
    unlock_engineering_uflash: bool = True,
    cp_updates: list[tuple[Any, bytes]] | None = None,
    clear_dtc_after: bool = True,
    interface: str = "slcan",
    session_dir: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Foolproof 1-Click CAN Turnkey Wizard:
    1. Reads complete backup (`Cflash.bin` 1.5 MB + `Uflash.bin` 32 KB + `Dflash.bin` 64 KB).
    2. Unlocks Engineering RSA-Free `Uflash` if needed.
    3. Optionally writes 16-byte plaintext IKA keys into `DataFlash` over CAN via FACI.
    4. Applies selected ContiTool patches (`Hybrid CP` / `95640 mask` / `Engineering Mode`) to `Cflash` & flashes via CAN!
    5. Runs post-flash Gateway Health Check & optional Clear DTC.
    """
    from contitool.core.patcher import apply_cflash_patch

    out_dir = session_dir or default_session_dir(None, "turnkey_can")
    out_dir.mkdir(parents=True, exist_ok=True)
    backup_dir = out_dir / "01_full_backup"

    summary: dict[str, Any] = {
        "complete": False,
        "session_dir": str(out_dir),
        "backup_dir": str(backup_dir),
    }

    reporter.info(
        tr("can.workflows.phase_full_gateway_backup_cflash_uflash_dflash")
    )
    try:
        bkp = can_backup(
            port,
            interface=interface,
            session_dir=backup_dir,
            return_to_app=False,
            reporter=reporter,
        )
        summary["backup"] = bkp
        left_in_loader = True

        orig_cf = (backup_dir / "Cflash.bin").read_bytes()
        orig_uf = (backup_dir / "Uflash.bin").read_bytes()
        orig_df = (backup_dir / "Dflash.bin").read_bytes()

        need_cflash = bool(patch_cp_hybrid or patch_engineering_cflash or cp_updates)
        use_raw_faci = False
        if unlock_engineering_uflash or need_cflash:
            reporter.info(
                tr("can.workflows.phase_b_unlocking_engineering_rsa_free_uflash")
            )
            try:
                uf_res = can_write_uflash(
                    port,
                    input_uflash=orig_uf,
                    restore_stock=False,
                    interface=interface,
                    session_dir=out_dir / "02_uflash_unlock",
                    skip_full_backup=True,
                    return_to_app=not bool(cp_updates),
                    reporter=reporter,
                )
                summary["uflash_unlock"] = uf_res
                left_in_loader = bool(cp_updates)
            except (UflashProtectedError, UnrecognisedUflashError) as uf_exc:
                if not need_cflash:
                    raise
                use_raw_faci = True
                summary["uflash_unlock_skipped"] = str(uf_exc)
                reporter.warning(
                    tr("can.workflows.uflash_bootloader_cannot_be_modified_uf_exc", uf_exc=uf_exc)
                )

        if cp_updates:
            reporter.info(
                tr("can.workflows.phase_b2_writing_ika_keys_dataflash_via")
            )
            mod_df, _ = write_dflash_slots(orig_df, cp_updates, reporter=reporter)
            patched_df_path = out_dir / "Dflash_patched.bin"
            patched_df_path.write_bytes(mod_df)
            summary["patched_dflash_path"] = str(patched_df_path)
            df_res = can_write_dflash(
                port,
                mod_df,
                expected_before_dflash=orig_df,
                interface=interface,
                session_dir=out_dir / "02b_dflash_flash",
                skip_full_backup=True,
                return_to_app=True,
                reporter=reporter,
            )
            summary["dflash_flash"] = df_res
            left_in_loader = False

        if need_cflash:
            reporter.info(
                tr("can.workflows.phase_c_patching_flashing_codeflash_over_can")
            )
            mod_cf = orig_cf
            applied_descriptions: list[str] = []
            if patch_cp_hybrid or cp_updates:
                mod_cf, desc_cp, _ = apply_cflash_patch(
                    mod_cf,
                    mode="hybrid",
                    bypass_eeprom_mask=bypass_eeprom_mask,
                    preserve_existing_mask_bypass=True,
                )
                applied_descriptions.append(desc_cp)
            if patch_engineering_cflash:
                mod_cf, desc_eng, _ = apply_engineering_patch(mod_cf)
                applied_descriptions.append(desc_eng)

            patched_path = out_dir / "Cflash_patched.bin"
            patched_path.write_bytes(mod_cf)
            summary["patched_cflash_path"] = str(patched_path)
            summary["applied_patches"] = applied_descriptions

            cf_res = can_write_cflash(
                port,
                mod_cf,
                expected_before_cflash=orig_cf,
                raw_faci=use_raw_faci,
                interface=interface,
                session_dir=out_dir / "03_cflash_flash",
                skip_backup=True,
                reporter=reporter,
            )
            summary["cflash_flash"] = cf_res
            left_in_loader = False

        reporter.info(
            tr("can.workflows.phase_d_final_gateway_health_dtc_check")
        )
        hlth = can_health_check(
            port,
            interface=interface,
            session_dir=out_dir / "04_health",
            clear_dtc=clear_dtc_after,
            reporter=reporter,
        )
        summary["health"] = hlth
        summary["complete"] = True
        return summary
    except Exception as exc:
        summary["error"] = str(exc)
        if locals().get("left_in_loader"):
            with contextlib.suppress(*LINK_ERRORS, can.CanError):
                with J533CanLink(port, interface=interface) as rec_link:
                    _reset_to_application(rec_link, reporter=reporter, allow_fbl=True)
        raise
    finally:
        _write_json(out_dir / "turnkey_summary.json", summary)


# ═══════════════════════════════════════════════════════════════════════════════
# Live OBD / Bench ZDC Dataset Upload, MFL Button Learn & Gateway Coding (0x0600)
# ═══════════════════════════════════════════════════════════════════════════════

ZDC_SECURITY_ACCESS_PIN = 20103


def _transfer_chunk(dl_resp: bytes) -> int:
    """TransferData payload size for a 74 reply: ISO 14229 maxNumberOfBlockLength counts the 36 SID + sequence byte.
    Same parsing as the hardware-verified FBL path in _program_application_uds."""
    len_bytes = dl_resp[1] >> 4 if len(dl_resp) >= 2 else 0
    if not (1 <= len_bytes <= 4) or len(dl_resp) < 2 + len_bytes:
        raise RuntimeError(f"Malformed RequestDownload response: {dl_resp.hex()}")
    max_block_len = int.from_bytes(dl_resp[2 : 2 + len_bytes], "big")
    if max_block_len < 3:
        raise RuntimeError(f"ECU reported invalid maxNumberOfBlockLength={max_block_len}")
    return max_block_len - 2


def _uds_security_20103(link: J533CanLink, *, reporter: OperationReporter = NULL_REPORTER) -> None:
    """Log in with code `20103`: SecurityAccess level 3 (`27 03` seed, `27 04` key = `(seed + 20103) & 0xFFFFFFFF`).

    Level 3, as ODIS does it: in its own driver logs every `27 04` key is the seed plus the login code (156 of them,
    2026-11). Level 1 (`27 01`), used before 2.0.1e, does not exist on the gateway: `7F 27 12`."""
    resp = link.request_uds(b"\x27\x03", 0x67, timeout=3.0)
    if len(resp) < 6:
        raise RuntimeError(f"Malformed 27 03 response: {resp.hex()}")
    seed = int.from_bytes(resp[2:6], "big")
    if seed != 0:
        key = (seed + ZDC_SECURITY_ACCESS_PIN) & 0xFFFFFFFF
        link.request_uds(b"\x27\x04" + key.to_bytes(4, "big"), 0x67, timeout=3.0)
    reporter.can_log(tr("can.workflows.securityaccess_20103_unlocked_0x67"))


def _uds_write_workshop_fingerprint(link: J533CanLink) -> None:
    """Write standard 6-byte tester fingerprint (`F198`) and 3-byte BCD date (`F199`) before DataFlash writes."""
    link.request_uds(bytes.fromhex("2EF198010203040506"), 0x6E, timeout=3.0, allow_pending=True)
    now = datetime.datetime.now(datetime.timezone.utc)  # one clock read (UTC, as F15A): never an impossible date
    date = bytes(_bcd_byte(v) for v in (now.year % 100, now.month, now.day))
    link.request_uds(bytes([0x2E, 0xF1, 0x99]) + date, 0x6E, timeout=3.0, allow_pending=True)


def can_upload_zdc_datasets(
    port: str,
    dflash_bytes: bytes,
    *,
    blocks: tuple[int, ...] | list[int] | None = None,
    cflash_bytes: bytes | None = None,
    write_passport: bool = True,
    reset_after: bool = True,
    interface: str = "slcan",
    bus: Any | None = None,
    session_dir: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Upload ZDC dataset blocks directly over standard Application UDS (`10 40` + `27 03/04` `20103` + `34/36/37` + `02EF`).

    No boot mode, no RAM-loader, and no RSA signature required — verified directly by trailing LE CRC-32 per block."""
    validate_dflash_bytes(dflash_bytes)
    spec_names = {s[0]: s[1] for s in ZDC_DATASET_SPECS}
    cand_blocks = [0, 1, 2, 3, 4, 5, 6] if blocks is None else sorted({int(b) for b in blocks})
    fw_map = parse_cflash_zdc_upload_map(cflash_bytes)

    to_upload: list[tuple[int, str, int, int, bytes]] = []
    for idx in cand_blocks:
        if idx not in ZDC_UDS_UPLOAD_MAP:
            raise ValueError(f"Unsupported ZDC block index: {idx}")
        code_name = spec_names.get(idx, f"ZDC{idx}")
        if idx in fw_map:
            uds_addr, uds_len, enabled, df_off, _df_alloc = fw_map[idx]
            payload = bytes(dflash_bytes[df_off : df_off + uds_len])
            if all(b == 0xFF for b in payload):
                std_pay = export_zdc_block(dflash_bytes, idx)
                if (
                    len(std_pay) == uds_len
                    and any(b != 0xFF for b in std_pay)
                    and int.from_bytes(std_pay[-4:], "little") == zdc_crc32_le(std_pay[:-4])
                ):
                    payload = std_pay
            if all(b == 0xFF for b in payload):
                continue
            if not enabled:
                raise RuntimeError(
                    tr(
                        "can.workflows.gateways_firmware_disables_uds_download_zdc_idx",
                        idx=idx,
                        code_name=code_name,
                    )
                )
        else:
            uds_addr, uds_len = ZDC_UDS_UPLOAD_MAP[idx]
            payload = export_zdc_block(dflash_bytes, idx)
            if all(b == 0xFF for b in payload):
                continue
        crc_st = int.from_bytes(payload[-4:], "little")
        crc_ca = zdc_crc32_le(payload[:-4])
        if crc_st != crc_ca:
            full_pay = export_zdc_block(dflash_bytes, idx)
            if len(full_pay) != len(payload) and int.from_bytes(full_pay[-4:], "little") == zdc_crc32_le(full_pay[:-4]):
                raise RuntimeError(
                    tr(
                        "can.workflows.gateways_firmware_expects_uds_len_byte_uds",
                        idx=idx,
                        code_name=code_name,
                        uds_len=uds_len,
                        full_pay_count=len(full_pay),
                    )
                )
            raise ValueError(
                tr(
                    "can.workflows.zdc_idx_get_has_invalid_crc_32",
                    idx=idx,
                    get=spec_names.get(idx, ''),
                    crc_st=f'{crc_st:08X}',
                    crc_ca=f'{crc_ca:08X}',
                )
            )
        to_upload.append((idx, code_name, uds_addr, uds_len, payload))

    if not to_upload:
        raise ValueError(
            tr("can.workflows.no_populated_zdc_blocks_found_loaded_dataflash")
        )

    out_dir = session_dir or (default_session_dir(None, "zdc_upload") if bus is None else None)
    log_path = (out_dir / "can.jsonl") if out_dir is not None else None
    total_steps = len(to_upload) + (3 if write_passport else 2)

    result: dict[str, Any] = {
        "complete": False,
        "uploaded_blocks": [],
        "passport_written": False,
    }
    if out_dir is not None:
        result["session_dir"] = str(out_dir)

    try:
        with J533CanLink(port, interface=interface, bus=bus, log_path=log_path) as link, _uds_session(link):
            _note_hw_fallback(link, result, reporter)
            reporter.step(1, total_steps, tr("can.workflows.entering_eolsession_uds_10_40_securityaccess_20103"))
            link.request_uds(b"\x10\x40", 0x50, timeout=3.0)
            _uds_security_20103(link, reporter=reporter)
            _uds_write_workshop_fingerprint(link)
            reporter.progress(12, 100)

            with reporter.uninterruptible():  # a dataset left half-uploaded stays erased
                for pos, (idx, code, uds_addr, uds_len, payload) in enumerate(to_upload, start=2):
                    reporter.step(
                        pos,
                        total_steps,
                        tr(
                            "can.workflows.uploading_verifying_crc_32_zdc_idx_code",
                            idx=idx,
                            code=code,
                            uds_len=uds_len,
                            uds_addr=f'{uds_addr:08X}',
                        ),
                    )
                    req34 = b"\x34\x00\x44" + uds_addr.to_bytes(4, "big") + uds_len.to_bytes(4, "big")
                    try:
                        dl_resp = link.request_uds(req34, 0x74, timeout=3.0, allow_pending=True)
                    except UdsNegativeResponse as exc:
                        if exc.sid == 0x34 and exc.nrc in (0x31, 0x70):
                            raise RuntimeError(
                                tr(
                                    "can.workflows.gateways_firmware_rejected_uds_download_zdc_idx",
                                    idx=idx,
                                    code=code,
                                    uds_addr=f'{uds_addr:08X}',
                                    uds_len=uds_len,
                                    nrc=f'{exc.nrc:02X}',
                                )
                            ) from exc
                        raise
                    # Full-size blocks, as ODIS sends them (1022 + 1022 + 794 after `74 20 04 00`): the gateway answered a
                    # 240-byte block after `74 10 FE` with 7F 36 31 and left the dataset half erased (bench 2026-11-09).
                    chunk_size = _transfer_chunk(dl_resp)
                    seq = 1
                    for off in range(0, len(payload), chunk_size):
                        chunk = payload[off : off + chunk_size]
                        link.request_uds(bytes([0x36, seq & 0xFF]) + chunk, 0x76, timeout=5.0, allow_pending=True)
                        seq = (seq + 1) & 0xFF
                    link.request_uds(b"\x37", 0x77, timeout=5.0, allow_pending=True)

                    # Continental J533 requires per-block CheckMemory (0x02EF) right after each 0x37:
                    # clears transfer-complete latch (preventing NRC 0x22 on next 0x34) and validates block CRC-32.
                    # On real hardware: 71 03 02 EF 02 FF FF = CRC PASS; 71 03 02 EF 02 00 00 = CRC FAIL.
                    link.request_uds(bytes.fromhex("310102EF031000"), 0x71, timeout=5.0, allow_pending=True)
                    for _ in range(25):
                        r_poll = link.request_uds(bytes.fromhex("310302EF"), 0x71, timeout=3.0, allow_pending=True)
                        if len(r_poll) < 5:
                            raise RuntimeError(f"Malformed 31 03 02 EF response: {r_poll.hex()}")
                        if r_poll[4] == 0x01:
                            if bus is None:
                                time.sleep(0.05)
                            continue
                        if r_poll[4] == 0x02:
                            if len(r_poll) < 7 or r_poll[5:7] != b"\xff\xff":
                                err_hex = r_poll[5:7].hex().upper() if len(r_poll) >= 7 else r_poll.hex().upper()
                                raise RuntimeError(
                                    tr(
                                        "can.workflows.gateway_checkmemory_02ef_rejected_crc_32_zdc",
                                        idx=idx,
                                        code=code,
                                        err_hex=err_hex,
                                    )
                                )
                            break
                        raise RuntimeError(f"Unexpected 31 03 02 EF status: {r_poll.hex()}")
                    else:
                        raise TimeoutError(f"CheckMemory routine 0x02EF timed out in status 0x01 for ZDC #{idx}")

                    result["uploaded_blocks"].append({"idx": idx, "code": code, "uds_addr": f"0x{uds_addr:08X}", "size": uds_len})
                    reporter.info(tr(
                        "can.workflows.zdc_idx_code_accepted_verified_02ef_ffff",
                        idx=idx,
                        code=code,
                    ))
                    reporter.progress(12 + int(76 * (pos - 1) / len(to_upload)), 100)

            if write_passport:
                pp = parse_zdc_passport(dflash_bytes)
                pn_str = (pp.dataset_pn or "V03935256AA")[:11]
                ver_str = pp.dataset_ver if zdc_ver_ok(pp.dataset_ver) else "0001"
                eq_12 = pp.equip_bytes if len(pp.equip_bytes) == 12 else (b"\xff" * 12)

                reporter.step(
                    len(to_upload) + 2,
                    total_steps,
                    tr(
                        "can.workflows.sealing_dataset_passport_f1a0_pn_str_f1a1",
                        pn_str=pn_str,
                        ver_str=ver_str,
                    ),
                )
                link.request_uds(b"\x2E\xF1\xA0" + pn_str.encode("ascii").ljust(11, b" "), 0x6E, timeout=5.0, allow_pending=True)
                link.request_uds(b"\x2E\xF1\xA1" + ver_str.encode("ascii"), 0x6E, timeout=5.0, allow_pending=True)
                link.request_uds(b"\x2E\xF1\xA4" + eq_12, 0x6E, timeout=5.0, allow_pending=True)
                result["passport_written"] = True
                result["dataset_pn"] = pn_str
                result["dataset_ver"] = ver_str

            # Each uploaded block is used only with its enable bit in 0x0600 set; a coding change restarts the gateway.
            result["auto_coding"] = _sync_coding_for_zdc(link, dflash_bytes, [u[0] for u in to_upload], reporter)
            if reset_after and "after" not in result["auto_coding"]:
                reporter.step(total_steps, total_steps, tr(
                    "can.workflows.resetting_gateway_reload_dataset_tables_uds_11",
                ))
                try:
                    link.request_uds(b"\x11\x02", 0x51, timeout=2.0, allow_pending=True, resend=False)
                except LINK_ERRORS:
                    try:
                        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
                    except LINK_ERRORS:
                        pass
                if bus is None:
                    time.sleep(1.2)

            result["complete"] = True
            reporter.progress(100, 100)
            reporter.success(
                tr(
                    "can.workflows.zdc_parameterization_uploaded_over_can_upload_count",
                    to_upload_count=len(to_upload),
                )
            )
        return result
    except Exception as exc:
        result["error"] = str(exc)
        raise
    finally:
        if out_dir is not None:
            _write_json(out_dir / "zdc_upload_result.json", result)


def _gra_button_signature(data8: bytes) -> bytes:
    """Mask out `GRA_Neu` E2E CRC (`byte 0`) and 4-bit rolling counter `BZ` (`byte 1 bits 0..3`)."""
    if len(data8) < 2:
        return b""
    return bytes([data8[1] & 0xF0]) + data8[2:]


def can_learn_mfl_button(
    port: str,
    *,
    timeout_s: float = 12.0,
    interface: str = "slcan",
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Poll live steering-wheel LIN frames (`DID 0x1F07` `MFL_01` & `DID 0x1F19` `GRA_Neu`) to capture a button press."""
    preset_labels = {code: (ru, en) for code, ru, en in MFL_KEYCODE_PRESETS}
    with J533CanLink(port, interface=interface, bus=bus) as link:
        reporter.step(
            1,
            2,
            tr("can.workflows.connecting_steering_wheel_lin_monitor_did_0x1f07"),
        )
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)

        base_mfl = link.request_uds(b"\x22\x1F\x07", 0x62, timeout=2.0)[3:]
        if len(base_mfl) < 4:
            raise RuntimeError(f"Unexpected 22 1F 07 payload length: {base_mfl.hex()}")

        gra_base_sig: bytes | None = None
        try:
            base_gra = link.request_uds(b"\x22\x1F\x19", 0x62, timeout=1.5)[3:]
            if len(base_gra) >= 4:
                gra_base_sig = _gra_button_signature(base_gra)
        except LINK_ERRORS:
            gra_base_sig = None

        reporter.step(
            2,
            2,
            tr("can.workflows.press_desired_steering_wheel_button_within_12"),
        )

        # If a button was already held at startup, wait briefly for release first
        released = (base_mfl[1] == 0 and base_mfl[2] == 0)
        deadline = time.monotonic() + max(0.5, float(timeout_s))

        while time.monotonic() < deadline:
            reporter.check_cancelled()
            mfl = link.request_uds(b"\x22\x1F\x07", 0x62, timeout=2.0)[3:]
            kc1 = mfl[1] if len(mfl) > 1 else 0
            kc2 = mfl[2] if len(mfl) > 2 else 0
            ev = mfl[3] if len(mfl) > 3 else 0

            if not released:
                if kc1 == 0 and kc2 == 0:
                    released = True
            elif kc1 != 0 or kc2 != 0:
                code = kc1 if kc1 != 0 else kc2
                labels = preset_labels.get(code)
                ru, en = labels or source_pair("common.mfl_key", code=f"{code:02X}")
                reporter.success(
                    tr(
                        "can.workflows.captured_steering_wheel_button_0x_code_value",
                        code=f'{code:02X}',
                        value=localized(ru, en) if labels else tr("common.mfl_key", code=f"{code:02X}"),
                    )
                )
                return {
                    "captured": True,
                    "keycode": code,
                    "event_byte": ev,
                    "label_ru": ru,
                    "label_en": en,
                    "raw_1f07": mfl.hex().upper(),
                    "gra_button_detected": False,
                    "timed_out": False,
                }

            if gra_base_sig is not None:
                try:
                    gra = link.request_uds(b"\x22\x1F\x19", 0x62, timeout=1.5)[3:]
                    if len(gra) >= 4 and _gra_button_signature(gra) != gra_base_sig:
                        reporter.warning(
                            tr("can.workflows.detected_cruise_control_travel_assist_button_press")
                        )
                        return {
                            "captured": False,
                            "keycode": None,
                            "raw_1f19": gra.hex().upper(),
                            "gra_button_detected": True,
                            "timed_out": False,
                        }
                except LINK_ERRORS:
                    gra_base_sig = None

            if bus is None:
                time.sleep(0.06)

    reporter.warning(tr("can.workflows.timed_out_waiting_steering_wheel_button_press"))
    return {
        "captured": False,
        "keycode": None,
        "gra_button_detected": False,
        "timed_out": True,
    }


def can_activate_swap(
    port: str,
    fecs: list[int],
    *,
    interface: str = "slcan",
    session_dir: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Switch SWaP features on in the ECU itself. The gateway has no UDS service for that without a signed
    certificate, so its own DataFlash is read through the RAM-loader, only the Multi-FSC records are patched
    (apply_dflash_swap_fecs, the VIN as the records already carry it) and written back; the datasets and the rest
    of DataFlash stay exactly as the ECU has them. The read DataFlash is the backup of the only area written."""
    out_dir = session_dir or default_session_dir(None, "swap")
    read = can_backup(port, interface=interface, session_dir=out_dir / "read", areas=("dflash",),
                      return_to_app=False, reporter=reporter)
    before = Path(read["areas"]["dflash"]["output_file"]).read_bytes()
    patched, summary = apply_dflash_swap_fecs(before, enable_fecs=fecs, reporter=reporter)
    write = can_write_dflash(port, patched, expected_before_dflash=before, interface=interface,
                             session_dir=out_dir / "write", skip_full_backup=True, return_to_app=True, reporter=reporter)
    return {"session_dir": str(out_dir), "swap": summary, "write": write}


def can_read_gateway_coding(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read 30-byte Gateway Long Coding (`UDS 22 06 00`)."""
    with J533CanLink(port, interface=interface, bus=bus) as link:
        reporter.step(1, 1, tr("can.workflows.reading_gateway_coding_uds_22_06_00"))
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        raw = link.request_uds(b"\x22\x06\x00", 0x62, timeout=2.0)[3:]
        if len(raw) != 30:
            raise RuntimeError(f"Expected 30-byte 0x0600 coding, got {len(raw)} B: {raw.hex().upper()}")
        reporter.info(f"0600 ({len(raw)} B): {raw.hex().upper()}")
        return {"coding": raw, "coding_hex": raw.hex().upper()}


def can_write_gateway_coding(
    port: str,
    coding30: bytes,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Write and verify 30-byte Gateway Long Coding (`UDS 2E 06 00`) with workshop fingerprint (`F198`/`F199`)."""
    if len(coding30) != 30:
        raise ValueError(tr(
            "can.workflows.gateway_coding_0x0600_must_be_30_bytes",
            coding30_count=len(coding30),
        ))
    with J533CanLink(port, interface=interface, bus=bus) as link:
        reporter.step(1, 2, tr("can.workflows.writing_gateway_coding_uds_2e_06_00"))
        link.request_uds(b"\x10\x03", 0x50, timeout=2.0)
        _uds_write_workshop_fingerprint(link)
        link.request_uds(b"\x2E\x06\x00" + bytes(coding30), 0x6E, timeout=5.0, allow_pending=True)
        reporter.step(2, 2, tr("can.workflows.verifying_gateway_coding_uds_22_06_00"))
        verify = link.request_uds(b"\x22\x06\x00", 0x62, timeout=2.0)[3:]
        if verify != bytes(coding30):
            raise RuntimeError(
                tr("can.workflows.coding_0x0600_readback_mismatch_verify", verify=verify.hex().upper())
            )
        reporter.success(tr("can.workflows.gateway_coding_0x0600_written_verified"))
        return {"coding": verify, "coding_hex": verify.hex().upper()}
