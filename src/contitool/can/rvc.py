"""Live calibration of the `6C` rear view camera (`5Q0 980 556`, SW `0231`).

UDS (`0x769 -> 0x7D3`) identifies the camera and handles its faults. Memory goes over the camera's own XCP channel
(`0x1BFF4E00 -> 0x1BFF4E01`), which needs no unlock. A gateway in normal operation is not known to route these 29-bit
IDs, so behind a `19 J533` the RAM bridge to Infotainment CAN carries them.

Derived from the firmware of SW `0231`; not yet confirmed on a real camera. Addresses come from its `RvcProfile`, and
nothing is written, not even to RAM, before the code in the camera matches that profile.
"""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import os
import struct
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from contitool.can.bridge import ensure_dpdu_rx_allowlist, j533_can_bridge
from contitool.can.transport import TRANSPORT_ERRORS, J533CanLink, UdsNegativeResponse, UnexpectedUdsResponse
from contitool.core.dtc import group
from contitool.core.rvc import (
    RVC_BANK_SIZE,
    RVC_CALIBRATED_STATE,
    RVC_DTC_NOT_CALIBRATED,
    RVC_FACTORY_SIZE,
    RVC_FLASH,
    RVC_LENS_SIZE,
    RVC_PROJECT_SIZE,
    RVC_SECTOR,
    RvcCamera,
    RvcProfile,
    RvcRefused,
    rvc_active_bank,
    rvc_bank_calibrated,
    rvc_bank_info,
    rvc_block_from_angles,
    rvc_can_dump,
    rvc_check_angles,
    rvc_check_restore,
    rvc_find_profile,
    rvc_parse_project,
    rvc_seal_bank,
    rvc_supported,
)
from contitool.core.rvc_dataset import (
    RVC_DATASET_AREA,
    RVC_DATASET_HEAD,
    RVC_DATASET_LOGIN,
    RVC_DATASET_SIZE,
    RVC_DATASET_START,
    RvcDataset,
    rvc_dataset_info,
    rvc_dataset_problems,
    rvc_pack,
    rvc_save_dataset,
)
from contitool.i18n import tr
from contitool.progress import NULL_REPORTER, OperationReporter

RVC_UDS_TX_ID, RVC_UDS_RX_ID = 0x769, 0x7D3
RVC_XCP_TX_ID, RVC_XCP_RX_ID = 0x1BFF4E00, 0x1BFF4E01
RVC_REPORT = "camera_report.json"
RVC_DUMP_REPORT = "camera_dump.json"
RVC_GATEWAY_CHANNEL = 4  # Infotainment CAN
RVC_BRIDGE_RX_FILTER: tuple[tuple[int, bool], ...] = ((RVC_UDS_RX_ID, False), (RVC_XCP_RX_ID, True))

# File, address and size, quickest first. The camera's own XCP refuses what it does not have.
_DUMP_AREAS = (
    ("eeprom.bin", 0x700000, 0x800),
    ("bootloader.bin", 0x40000000, 0x10000),
    ("code_flash.bin", 0x40010000, 0x70000),
    ("data_flash.bin", 0x40100000, 0x400),  # bytes 000-25F are those of the dataset header in use
)
_DUMP_EXTERNAL = ("external_flash.bin", RVC_FLASH, 0x100000)  # only with the picture chip stopped
_DUMP_STEP = 0x200
_LOG_FROM = 0x10000
_DATASET_HEAD_ADDRESS = 0x40100000
# Writing a dataset follows the camera's firmware but was never tried on a real camera.
# Set this environment variable to 1 to try it on a spare one.
RVC_DATASET_WRITE_ENV = "CONTITOOL_RVC_DATASET_WRITE"
_WAKE_INTERVAL = 0.2
_LINK_ERRORS = (*TRANSPORT_ERRORS, UdsNegativeResponse, UnexpectedUdsResponse, RvcRefused)


def _send_wake(link: J533CanLink, n: int) -> None:
    """Network management and terminal 15, as the gateway sends them."""
    from contitool.can.fpke import build_fpke_drive_frame

    link.send_frame(0x17F00010, bytes.fromhex("20100000000000") + (b"\x80" if n & 1 else b"\x00"))
    link.send_frame(0x1B000010, bytes.fromhex("1040000000000000"))
    link.send_frame(0x3C0, build_fpke_drive_frame(0x3C0, n & 0x0F, kl15=True))


def probe_rvc_with_wake(link: J533CanLink, *, may_wake: bool) -> tuple[bool, bool]:
    """For the bus scan: does a camera without a gateway answer? A sleeping one on the bench is woken first."""
    from contitool.can.ecus import _probe_uds_1003

    ok, in_fbl = _probe_uds_1003(link, RVC_UDS_TX_ID, RVC_UDS_RX_ID, timeout=0.5)
    for attempt in range(3 if may_wake and not ok else 0):
        for n in range(4):
            _send_wake(link, 4 * attempt + n)
            time.sleep(_WAKE_INTERVAL)
        ok, in_fbl = _probe_uds_1003(link, RVC_UDS_TX_ID, RVC_UDS_RX_ID, timeout=0.5)
        if ok:
            break
    return ok, in_fbl


class XcpRefused(RuntimeError):
    """The camera answered an XCP command with an error."""


class RvcCanLink(J533CanLink):
    """UDS and XCP of the camera. With `keep_awake` it replaces the silent gateway's wake-up frames."""

    UDS_TX_ID = RVC_UDS_TX_ID
    UDS_RX_ID = RVC_UDS_RX_ID
    UDS_FC_PAD = 0xAA

    def __init__(self, port: str, *, keep_awake: bool = False, **kwargs: Any) -> None:
        self.keep_awake = keep_awake
        self._wake_count = 0
        self._last_wake = 0.0
        self._profile: RvcProfile | None = None
        super().__init__(port, **kwargs)

    @property
    def profile(self) -> RvcProfile:
        """Set only after the code in the camera was compared, see `use_profile`."""
        if self._profile is None:
            raise RvcRefused(tr("can.rvc.code_not_checked"))
        return self._profile

    def use_profile(self, profile: RvcProfile) -> bool:
        """Compare the camera's code with the profile. Reads only; without a match no address may be used."""
        code = b"".join(self.read(address, size) for address, size in profile.code_ranges)
        self._profile = profile if profile.code_ok(code) else None
        return self._profile is not None

    # wake-up ──
    def wake(self) -> None:
        _send_wake(self, self._wake_count)
        self._wake_count += 1
        self._last_wake = time.monotonic()

    def _refresh_wake(self) -> None:
        if self.keep_awake and time.monotonic() - self._last_wake >= _WAKE_INTERVAL:
            self.wake()

    def wait(self, seconds: float) -> None:
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            self._refresh_wake()
            time.sleep(min(left, 0.05))

    # UDS ──
    def uds(self, request: bytes, *, timeout: float = 2.0, resend: bool = True) -> bytes:
        self._refresh_wake()
        return self.request_uds(request, timeout=timeout, resend=resend)

    def read_did(self, did: int) -> bytes:
        return self.uds(b"\x22" + did.to_bytes(2, "big"))[3:]

    # XCP: one 8 byte frame per command, numbers low byte first ──
    def xcp(self, command: bytes, *, timeout: float = 1.0) -> bytes:
        self._refresh_wake()
        self.send_frame(RVC_XCP_TX_ID, command, pad=0x00)
        reply = bytes(self.receive_frame(RVC_XCP_RX_ID, timeout=timeout).data)
        if reply[:1] != b"\xff":
            raise XcpRefused(tr("can.rvc.xcp_refused", command=f"{command[0]:02X}", reply=reply.hex(" ").upper()))
        return reply

    def xcp_connect(self) -> None:
        self.drain_rx(quick=True)
        try:
            self.xcp(b"\xff\x00")
        except TimeoutError as exc:
            raise TimeoutError(tr("can.rvc.no_xcp_answer")) from exc

    def _set_address(self, address: int) -> None:
        self.xcp(struct.pack("<B3xI", 0xF6, address))

    def read(self, address: int, size: int) -> bytes:
        self._set_address(address)
        out = b""
        while len(out) < size:
            n = min(7, size - len(out))
            part = self.xcp(bytes((0xF5, n)))[1 : 1 + n]
            if len(part) != n:
                raise RuntimeError(tr("can.rvc.xcp_refused", command="F5", reply=part.hex(" ").upper()))
            out += part
        return out

    def write(self, address: int, data: bytes) -> None:
        self._set_address(address)
        while data:
            n = min(6, len(data), 256 - address % 256)  # never across a flash page
            self.xcp(bytes((0xF0, n)) + data[:n])
            address, data = address + n, data[n:]

    # flash ──
    # The picture chip stays stopped for about 10 s after each keep-alive.
    def hold_flash(self) -> None:
        self.write(self.profile.hold_mode, b"\x01")
        self.write(self.profile.hold_busy, b"\x01")
        self.write(self.profile.hold_request, b"\x01")
        for _ in range(100):
            self.wait(0.02)
            if self.read(self.profile.hold_busy, 1) == b"\x00":
                self.check_hold()
                return
        raise RuntimeError(tr("can.rvc.picture_not_stopped"))

    def check_hold(self) -> None:
        if self.read(self.profile.hold_mode, 1) != b"\x01":
            raise RuntimeError(tr("can.rvc.picture_not_stopped"))

    def keep_hold(self) -> None:
        self.write(self.profile.hold_keep, b"\x01")

    def read_flash(self, address: int, size: int, reporter: OperationReporter = NULL_REPORTER) -> bytes:
        out = b""
        started, logged = time.monotonic(), 0
        while len(out) < size:
            reporter.check_cancelled()
            self.keep_hold()
            self.check_hold()
            out += self.read(address + len(out), min(_DUMP_STEP, size - len(out)))
            reporter.progress(len(out), size, unit="B")
            tenth = 10 * len(out) // size
            if size >= _LOG_FROM and logged < tenth < 10:  # a long read also shows in the log that it goes on
                logged = tenth
                left = (time.monotonic() - started) * (size - len(out)) / len(out)
                reporter.info(
                    tr("can.rvc.read_progress", percent=10 * tenth, done=len(out) // 1024, total=size // 1024,
                       left=f"{int(left) // 60}:{int(left) % 60:02d}")
                )
        self.check_hold()
        return out

    def erase_bank(self, address: int) -> None:
        if address not in self.profile.banks:
            raise ValueError("only the two calibration banks may be erased")
        self._set_address(address)
        self.xcp(struct.pack("<B3xI", 0xD1, RVC_SECTOR), timeout=5.0)


# ── Steps ──
def _status(link: RvcCanLink) -> dict[str, Any]:
    raw = link.read_did(0x1A14)
    if len(raw) != 5:
        raise RuntimeError(tr("can.rvc.unexpected_answer", did="1A14"))
    out: dict[str, Any] = {
        "calibrated": raw[0] == RVC_CALIBRATED_STATE and raw[4] == 0,
        "state": raw[0],
        "progress": raw[1],
        "error": raw[4],
        "raw": raw.hex(" ").upper(),
    }
    dtcs = link.uds(b"\x19\x02\xff")
    codes = {int.from_bytes(dtcs[i : i + 3], "big"): dtcs[i + 3] for i in range(3, len(dtcs) - 3, 4)}
    out["b2010_stored"] = group(codes.get(RVC_DTC_NOT_CALIBRATED, 0)) != "untested"
    out["dtcs"] = [f"{code:06X}:{status:02X}" for code, status in codes.items()]
    return out


def _identify(link: RvcCanLink) -> dict[str, str]:
    part, sw = (link.read_did(did).decode("ascii", "replace").strip(" \x00") for did in (0xF187, 0xF189))
    return {"part": part, "sw": sw}


def _result_angles(link: RvcCanLink) -> dict[str, float] | None:
    """DID `0x1500`: result of the last calibration run, also of a failed one."""
    try:
        raw = link.read_did(0x1500)
    except UdsNegativeResponse:
        return None
    if len(raw) != 28:
        return None
    names = ("alpha", "beta", "gamma", "x_mm", "y_mm", "z_mm", "pixel_error")
    return dict(zip(names, (round(v, 3) for v in struct.unpack(">7f", raw)), strict=True))


@contextlib.contextmanager
def _open(
    port: str,
    *,
    interface: str,
    bus: Any | None,
    log_path: Path | None,
    via_gateway: bool,
    gateway_channel: int,
    reporter: OperationReporter,
) -> Iterator[RvcCanLink]:
    if not via_gateway:
        with RvcCanLink(port, interface=interface, bus=bus, log_path=log_path) as link:
            if bus is None:
                ensure_dpdu_rx_allowlist(interface, link.bus, RVC_BRIDGE_RX_FILTER)
            yield link
        return
    with (
        j533_can_bridge(
            port,
            interface=interface,
            target_channel=gateway_channel,
            bus=bus,
            target_rx_filter=RVC_BRIDGE_RX_FILTER,
            reporter=reporter,
        ) as bridge,
        RvcCanLink(port, interface=interface, bus=bridge.bus, log_path=log_path, keep_awake=True) as link,
    ):
        yield link


def _connect(link: RvcCanLink) -> dict[str, str]:
    """Wake the camera and identify it."""
    for attempt in range(4):
        try:
            link.wait(0.6)
            link.uds(b"\x10\x03", timeout=0.6)
            break
        except TimeoutError as exc:
            if attempt == 3:
                raise TimeoutError(tr("can.rvc.camera_does_not_answer")) from exc
            link.keep_awake = True  # a camera on the bench. In a car the gateway sends these frames itself
    return _identify(link)


def _choose_profile(ident: dict[str, str], *, writes: bool) -> RvcProfile:
    profile = rvc_find_profile(ident["part"], ident["sw"])
    if profile is None:
        raise RvcRefused(tr("can.rvc.unsupported_camera", supported=rvc_supported(), **ident))
    if writes and not profile.writable:
        raise RvcRefused(tr("can.rvc.read_only_profile", **ident))
    return profile


def _restart(link: RvcCanLink) -> None:
    link.uds(b"\x10\x03")
    link.uds(b"\x11\x02", resend=False)
    link.wait(5.0)


def _backup(link: RvcCanLink, out_dir: Path, ident: dict[str, str], reporter: OperationReporter) -> list[bytes]:
    link.hold_flash()
    banks = [link.read_flash(a, RVC_BANK_SIZE, reporter) for a in link.profile.banks]
    status = link.read(link.profile.status_ram, 5)
    out_dir.mkdir(parents=True, exist_ok=True)
    for i, bank in enumerate(banks):
        with (out_dir / f"camera_bank{i}.bin").open("xb") as f:  # never overwrite an earlier backup
            f.write(bank)
    info = {"camera": ident, "status": status.hex(" ").upper(), "banks": [rvc_bank_info(b) for b in banks]}
    with (out_dir / "camera.json").open("x", encoding="utf-8") as f:
        json.dump(info, f, ensure_ascii=False, indent=2)
    reporter.success(tr("can.rvc.backup_saved", folder=out_dir))
    return banks


def _write_bank(link: RvcCanLink, banks: list[bytes], block: bytes, reporter: OperationReporter) -> bytes:
    """Write to the bank that is not in use, so the present calibration survives a failed write."""
    used = rvc_active_bank(banks)
    target = link.profile.banks[1 - used]
    block = rvc_seal_bank(block, banks[used][0] + 1)
    reporter.info(tr("can.rvc.writing_bank", bank=1 - used, kept=used))
    with reporter.uninterruptible():
        link.keep_hold()
        link.check_hold()
        try:
            link.erase_bank(target)
            if link.read(target, RVC_BANK_SIZE) != b"\xff" * RVC_BANK_SIZE:
                raise RuntimeError(tr("can.rvc.bank_not_written"))
            for pos in range(1, RVC_BANK_SIZE, 60):
                link.keep_hold()
                link.write(target + pos, block[pos : pos + 60])
            link.write(target, block[:1])  # the number last: without it the camera ignores the bank
            link.keep_hold()
            if link.read(target, RVC_BANK_SIZE) != block:
                raise RuntimeError(tr("can.rvc.bank_not_written"))
            link.check_hold()
        except BaseException:
            with contextlib.suppress(*_LINK_ERRORS, RuntimeError):
                link.erase_bank(target)
            raise
    reporter.success(tr("can.rvc.bank_written"))
    return block


def _set_calibrated(link: RvcCanLink, banks: list[bytes], reporter: OperationReporter) -> None:
    if not rvc_bank_calibrated(banks[rvc_active_bank(banks)]):
        raise RvcRefused(tr("can.rvc.nothing_calibrated"))
    old = link.read(link.profile.status_ram, 5)
    new = bytes((RVC_CALIBRATED_STATE, 100, old[2], old[3], 0))
    link.write(link.profile.status_ram, new)
    if link.read_did(0x1A14) != new:
        raise RuntimeError(tr("can.rvc.status_not_saved"))
    link.wait(1.0)  # the camera's own check has to pass first, or the fault comes back
    link.uds(b"\x14\xff\xff\xff", timeout=5.0)
    # A correct key makes the camera save the status to its EEPROM. One try only: three wrong keys block the access.
    link.uds(b"\x10\x03")
    link.uds(b"\x10\x4f")
    seed = int.from_bytes(link.uds(b"\x27\x03")[2:6], "big")
    if seed == 0:
        raise RuntimeError(tr("can.rvc.status_not_saved"))
    link.uds(b"\x27\x04" + ((seed + link.profile.session_key) & 0xFFFFFFFF).to_bytes(4, "big"), resend=False)
    link.wait(1.0)
    if any(link.read(a, 5) != new for a in link.profile.status_eeprom):
        raise RuntimeError(tr("can.rvc.status_not_saved"))
    reporter.success(tr("can.rvc.status_saved"))


# ── Report of a session ──
def _save_report(folder: Path, report: dict[str, Any]) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / RVC_REPORT).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def rvc_load_report(folder: Path) -> dict[str, Any]:
    """What an earlier read saved. Raises `ValueError` when it is not a camera report."""
    report = json.loads((folder / RVC_REPORT).read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not all(isinstance(report.get(k), dict) for k in ("camera", "status")):
        raise ValueError(tr("can.rvc.no_report", file=RVC_REPORT))
    return report


# ── Operations ──
def can_rvc_status(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    out_dir: Path | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Identification, calibration status and angles. UDS only, any software version, no bridge needed."""
    with RvcCanLink(port, interface=interface, bus=bus, log_path=log_path) as link, link.uds_session():
        report = {"camera": _identify(link), "status": _status(link), "result": _result_angles(link)}
    if out_dir is not None:
        _save_report(out_dir, report)
    return report


def can_rvc_calibrate(
    port: str,
    out_dir: Path,
    *,
    angles: tuple[float, float, float] | None = None,
    height: float | None = None,
    restore: bytes | None = None,
    clear_fault: bool = False,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    via_gateway: bool = False,
    gateway_channel: int = RVC_GATEWAY_CHANNEL,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Back up both banks, then optionally write angles or a saved bank, and set the status to calibrated.

    Without `angles`, `restore` and `clear_fault` it is only the backup."""
    if angles is not None and restore is not None:
        raise ValueError("angles and restore exclude each other")
    if angles is not None:
        rvc_check_angles(*angles, height)
    with _open(
        port,
        interface=interface,
        bus=bus,
        log_path=log_path,
        via_gateway=via_gateway,
        gateway_channel=gateway_channel,
        reporter=reporter,
    ) as link:
        ident = _connect(link)
        profile = _choose_profile(ident, writes=angles is not None or restore is not None or clear_fault)
        reporter.info(tr("can.rvc.camera_found", part=ident["part"], sw=ident["sw"]))
        link.xcp_connect()
        if not link.use_profile(profile):
            if angles is not None or restore is not None or clear_fault:
                raise RvcRefused(tr("can.rvc.other_code", **ident))
            reporter.warning(tr("can.rvc.other_code", **ident))
            report = {"camera": ident, "status": _status(link), "result": _result_angles(link)}
            _save_report(out_dir, report)
            return report
        try:
            banks = _backup(link, out_dir, ident, reporter)
            if angles is not None or restore is not None:
                project = rvc_parse_project(link.read_flash(profile.project_addr, RVC_PROJECT_SIZE, reporter))
                if restore is not None:
                    rvc_check_restore(restore, project)
                    block = restore
                else:
                    assert angles is not None
                    camera = RvcCamera.parse(
                        link.read_flash(RVC_FLASH, RVC_FACTORY_SIZE, reporter),
                        link.read_flash(profile.lens_addr, RVC_LENS_SIZE, reporter),
                    )
                    block = rvc_block_from_angles(banks[rvc_active_bank(banks)], camera, project, angles, height)
                target = 1 - rvc_active_bank(banks)
                banks[target] = _write_bank(link, banks, block, reporter)
            if clear_fault:
                _set_calibrated(link, banks, reporter)
        except BaseException:
            try:
                _restart(link)  # starts the picture again
            except (*_LINK_ERRORS, RuntimeError):
                reporter.warning(tr("can.rvc.restart_failed"))
            raise
        _restart(link)
        result = {
            "camera": ident,
            "backup": str(out_dir),
            "banks": [rvc_bank_info(b) for b in banks],
            "status": _status(link),
            "result": _result_angles(link),
        }
    _save_report(out_dir, result)
    if clear_fault and (not result["status"]["calibrated"] or result["status"]["b2010_stored"]):
        raise RuntimeError(tr("can.rvc.fault_came_back", status=result["status"]["raw"]))
    return result


def can_rvc_dump(
    port: str,
    out_dir: Path,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    via_gateway: bool = False,
    gateway_channel: int = RVC_GATEWAY_CHANNEL,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Save the camera's memories, one file each. Also for unknown firmware: a new profile is made from its code.

    External flash needs the picture chip stopped by a write to RAM, so it is read only when the code matches a
    profile. A cancelled or broken dump keeps the files that are complete."""
    with _open(
        port,
        interface=interface,
        bus=bus,
        log_path=log_path,
        via_gateway=via_gateway,
        gateway_channel=gateway_channel,
        reporter=reporter,
    ) as link:
        ident = _connect(link)
        if not rvc_can_dump(ident["part"]):
            raise RvcRefused(tr("can.rvc.no_dump", **ident))
        reporter.info(tr("can.rvc.camera_found", part=ident["part"], sw=ident["sw"]))
        link.xcp_connect()
        out_dir.mkdir(parents=True, exist_ok=True)
        profile = rvc_find_profile(ident["part"], ident["sw"])
        known = profile is not None and link.use_profile(profile)
        files: list[dict[str, Any]] = []
        skipped: list[str] = []
        report = {"camera": ident, "known_code": known, "files": files, "skipped": skipped}

        def save(name: str, address: int, data: bytes) -> None:
            with (out_dir / name).open("xb") as f:
                f.write(data)
            files.append(
                {"name": name, "address": f"{address:08X}", "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            )
            text = json.dumps(report, ensure_ascii=False, indent=2)
            (out_dir / RVC_DUMP_REPORT).write_text(text + "\n", encoding="utf-8")

        total = len(_DUMP_AREAS) + 1
        for i, (name, address, size) in enumerate(_DUMP_AREAS, 1):
            reporter.step(i, total, name)
            data = b""
            try:
                while len(data) < size:
                    data += link.read(address + len(data), min(_DUMP_STEP, size - len(data)))
                    reporter.progress(len(data), size, unit="B")
            except XcpRefused as exc:
                skipped.append(name)
                reporter.warning(tr("can.rvc.area_refused", file=name, reason=exc))
                continue
            save(name, address, data)
        name, address, size = _DUMP_EXTERNAL
        reporter.step(total, total, name)
        if known:
            try:
                link.hold_flash()
                save(name, address, link.read_flash(address, size, reporter))
            finally:
                try:
                    _restart(link)  # starts the picture again
                except (*_LINK_ERRORS, RuntimeError):
                    reporter.warning(tr("can.rvc.restart_failed"))
        else:
            skipped.append(name)
            reporter.warning(tr("can.rvc.external_skipped"))
        text = json.dumps(report, ensure_ascii=False, indent=2)
        (out_dir / RVC_DUMP_REPORT).write_text(text + "\n", encoding="utf-8")
    reporter.success(tr("can.rvc.dump_saved", folder=out_dir))
    return report


def can_rvc_clear_faults(
    port: str,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Plain clearing of the fault memory (`14 FF FF FF`), then a new read. Changes nothing else in the camera."""
    with RvcCanLink(port, interface=interface, bus=bus) as link, link.uds_session():
        ident = _connect(link)
        link.uds(b"\x14\xff\xff\xff", timeout=5.0)
        link.wait(1.0)
        report = {"camera": ident, "status": _status(link), "result": _result_angles(link)}
    reporter.success(tr("can.rvc.faults_cleared"))
    return report


# ── Dataset ──
def rvc_dataset_write_enabled() -> bool:
    return os.environ.get(RVC_DATASET_WRITE_ENV) == "1"


def _read_dataset(link: RvcCanLink, reporter: OperationReporter) -> RvcDataset:
    """The picture chip has to be stopped, see `hold_flash`."""
    reporter.info(tr("can.rvc.reading_dataset", size=RVC_DATASET_SIZE // 1024))
    head = link.read(_DATASET_HEAD_ADDRESS, RVC_DATASET_HEAD)
    area = link.read_flash(RVC_FLASH, RVC_DATASET_AREA, reporter)

    def text(did: int, size: int) -> str:
        try:
            raw = link.read_did(did)[:size].decode("ascii", "replace")
        except UdsNegativeResponse:
            return ""
        return "".join(c for c in raw.upper() if c.isascii() and c.isalnum())

    version = text(0xF1A1, 4)
    return RvcDataset(head + area, text(0xF1A0, 11) or "UNKNOWN", version if len(version) == 4 else "0001")


def _dataset_link(link: RvcCanLink, *, writes: bool, reporter: OperationReporter) -> dict[str, str]:
    ident = _connect(link)
    profile = _choose_profile(ident, writes=writes)
    reporter.info(tr("can.rvc.camera_found", part=ident["part"], sw=ident["sw"]))
    link.xcp_connect()
    if not link.use_profile(profile):
        raise RvcRefused(tr("can.rvc.other_code", **ident))
    return ident


def can_rvc_read_dataset(
    port: str,
    out_dir: Path,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    via_gateway: bool = False,
    gateway_channel: int = RVC_GATEWAY_CHANNEL,
    reporter: OperationReporter = NULL_REPORTER,
) -> RvcDataset:
    """Read the dataset and save it as an ODIS file and as a plain image."""
    with _open(
        port,
        interface=interface,
        bus=bus,
        log_path=log_path,
        via_gateway=via_gateway,
        gateway_channel=gateway_channel,
        reporter=reporter,
    ) as link:
        _dataset_link(link, writes=False, reporter=reporter)
        try:
            link.hold_flash()
            dataset = _read_dataset(link, reporter)
        finally:
            try:
                _restart(link)  # starts the picture again
            except (*_LINK_ERRORS, RuntimeError):
                reporter.warning(tr("can.rvc.restart_failed"))
    rvc_save_dataset(out_dir, dataset)
    if bad := rvc_dataset_problems(dataset.image):
        reporter.warning(tr("can.rvc.dataset_damaged", problems="; ".join(bad)))
    reporter.success(tr("can.rvc.dataset_saved", folder=out_dir))
    return dataset


def _poll_routine(link: RvcCanLink, routine: bytes, failed: str) -> None:
    for _ in range(100):
        reply = link.uds(b"\x31\x03" + routine, timeout=10.0, resend=False)
        if reply[4:7] == b"\x02\xff\xff":
            return
        if reply[4:5] == b"\x02":
            break
        link.wait(0.2)
    raise RuntimeError(failed)


def _upload_dataset(link: RvcCanLink, dataset: RvcDataset, equipment: bytes, reporter: OperationReporter) -> None:
    """The order the camera's firmware expects. No request is sent twice: a repeated one breaks its sequence."""

    def send(request: bytes, timeout: float = 10.0) -> bytes:
        return link.uds(request, timeout=timeout, resend=False)

    failed = tr("can.rvc.dataset_not_written")
    data = rvc_pack(dataset.image)
    send(b"\x10\x03")
    send(b"\x10\x40")
    seed = int.from_bytes(send(b"\x27\x03")[2:6], "big")
    if seed:  # one try only: three wrong keys block the access
        send(b"\x27\x04" + ((seed + RVC_DATASET_LOGIN) & 0xFFFFFFFF).to_bytes(4, "big"))
    today = datetime.datetime.now(datetime.timezone.utc)
    send(bytes.fromhex("2EF198010203040506"))
    send(bytes.fromhex(f"2EF199{today:%y%m%d}"))
    send(bytes.fromhex("31010300030100"))  # erase
    _poll_routine(link, b"\x03\x00", failed)
    reply = send(b"\x34\x10\x44" + struct.pack(">2I", RVC_DATASET_START, RVC_DATASET_SIZE))
    width = reply[1] >> 4
    size = int.from_bytes(reply[2 : 2 + width], "big") - 2
    if not 1 <= size <= 0x400:
        raise RuntimeError(failed)
    for n, pos in enumerate(range(0, len(data), size), 1):
        send(bytes((0x36, n & 0xFF)) + data[pos : pos + size])
        reporter.progress(min(pos + size, len(data)), len(data), unit="B")
    send(b"\x37")
    send(bytes.fromhex("310102EF030100"))  # verify
    _poll_routine(link, b"\x02\xef", failed)
    send(b"\x2e\xf1\xa0" + dataset.number.encode("ascii").ljust(11))
    send(b"\x2e\xf1\xa1" + dataset.version.encode("ascii"))
    send(b"\x2e\xf1\xa4" + equipment)


def can_rvc_write_dataset(
    port: str,
    out_dir: Path,
    dataset: RvcDataset,
    *,
    interface: str = "slcan",
    bus: Any | None = None,
    log_path: Path | None = None,
    via_gateway: bool = False,
    gateway_channel: int = RVC_GATEWAY_CHANNEL,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Save the present dataset and both calibration blocks, upload the new dataset and read it back."""
    if not rvc_dataset_write_enabled():
        raise RvcRefused(tr("can.rvc.dataset_write_off"))
    with _open(
        port,
        interface=interface,
        bus=bus,
        log_path=log_path,
        via_gateway=via_gateway,
        gateway_channel=gateway_channel,
        reporter=reporter,
    ) as link:
        ident = _dataset_link(link, writes=True, reporter=reporter)
        if bad := rvc_dataset_problems(dataset.image, ident["part"]):
            raise RvcRefused(tr("core.rvc_dataset.refused", problems="; ".join(bad)))
        try:
            banks = _backup(link, out_dir, ident, reporter)
            rvc_save_dataset(out_dir, _read_dataset(link, reporter))
            try:
                equipment = link.read_did(0xF1A4)
            except UdsNegativeResponse:
                equipment = b""
        finally:
            _restart(link)  # the camera must run normally for the upload
        reporter.info(tr("can.rvc.writing_dataset", number=dataset.number, project=dataset.project))
        try:
            with reporter.uninterruptible():
                _connect(link)
                _upload_dataset(link, dataset, equipment if len(equipment) == 12 else b"\xff" * 12, reporter)
                _restart(link)
                _dataset_link(link, writes=False, reporter=reporter)
                link.hold_flash()
                written = _read_dataset(link, reporter)
        except BaseException:
            reporter.warning(tr("can.rvc.dataset_incomplete", folder=out_dir))
            with contextlib.suppress(*_LINK_ERRORS, RuntimeError):
                _restart(link)
            raise
        _restart(link)
        if written.image != dataset.image:
            raise RuntimeError(tr("can.rvc.dataset_not_written"))
        report = {
            "camera": ident,
            "backup": str(out_dir),
            "banks": [rvc_bank_info(b) for b in banks],
            "dataset": rvc_dataset_info(written),
            "status": _status(link),
            "result": _result_angles(link),
        }
    _save_report(out_dir, report)
    reporter.success(tr("can.rvc.dataset_written"))
    return report
