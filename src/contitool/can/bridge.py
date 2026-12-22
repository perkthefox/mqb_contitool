"""Host-side controller for the Continental J533 transparent RSCAN0 CAN bridge RAM-applet.

Turns a supported Continental 3Q0 907 530 gateway connected on Diagnosis CAN (RSCAN0 ch3) into a temporary,
strictly ordered, bidirectional 11-bit + 29-bit CAN bridge to one of its vehicle sub-buses (default ch0
Komfort CAN: Kombi 17 FPK_E and BCM 09). No flash memory on the gateway is modified: on exit (or idle timeout)
the applet triggers a hardware `SWRESA` reset so the gateway boots cleanly back into its normal Application.
"""

from __future__ import annotations

import contextlib
import hashlib
from pathlib import Path
import time
from typing import Any

import can

from contitool.can.hw_applets import (
    J533_BRIDGE_BURST_DATA,
    J533_BRIDGE_BURST_FAIL,
    J533_BRIDGE_BURST_ID,
    J533_BRIDGE_BURST_OK,
    J533_BRIDGE_END_DATA,
    J533_BRIDGE_END_ID,
    J533_BRIDGE_READY_DATA,
    J533_BRIDGE_READY_ID,
    J533_BRIDGE_STOP_DATA,
    J533_BRIDGE_STOP_ID,
    J533_BUS_CHANNELS,
    build_j533_can_bridge_applet,
)
from contitool.can.transport import J533CanLink, UdsNegativeResponse, UnexpectedUdsResponse
from contitool.i18n import localized, tr
from contitool.progress import NULL_REPORTER, OperationReporter

BRIDGE_NATIVE_INTERFACES: tuple[str, ...] = ("slcan", "gs_usb", "socketcan", "pcan", "kvaser", "vector", "canhacker")

# Stock Port_Init configuration tables of the 3Q0 907 530 application (PSR/PIBC/PIS/PIPC, PFCE/PFC/PFCAE/PMCSR, PMSR).
# Byte-identical in every application dumped so far: HW D/E/G, SW AD 6383 (EV), AL 5463, AR 5502, AR 5504.
STOCK_PORT_TABLES_ADDR = 0x0000C62C
STOCK_PORT_TABLES_LEN = 0x18C
STOCK_PORT_TABLES_SHA256 = "869d1085fdb38c0405ed44433574235c0011a705cc1c35d6e78a2a271d7020fb"
# Sub-buses whose transceiver TX needs the stock port setup replayed (ch2 Extended CAN: verified on a car
# 2026-12-10 — without it TX is dead with B0ERR, with it the 13 ACC radar answers). Other channels keep the
# existing applet byte-for-byte.
STOCK_PORT_CHANNELS: tuple[int, ...] = (2,)


def bridge_bus_ok(
    interface: str,
    bus: Any = None,
    target_rx_filter: tuple[tuple[int, bool], ...] | None = None,
) -> bool:
    """The adapter can carry the bridge: native, raw every-id, or primed multi-URID allowlist covering `target_rx_filter`."""
    if interface in BRIDGE_NATIVE_INTERFACES or bool(getattr(bus, "every_id_raw", False)):
        return True
    covers = getattr(bus, "allowlist_covers", None)
    return bool(callable(covers) and covers(target_rx_filter))


def ensure_dpdu_rx_allowlist(
    interface: str,
    bus: Any,
    rx_filter: tuple[tuple[int, bool], ...] | list[tuple[int, bool]],
) -> None:
    """Upgrade a multi-URID primed D-PDU VCI's hardware RX allowlist with 29-bit/raw `rx_filter` IDs when needed."""
    norm_filter = tuple((int(cid), bool(ext)) for cid, ext in rx_filter)
    if (
        interface == "dpdu"
        and norm_filter
        and getattr(bus, "_raw_needs_prime", False)
        and callable(getattr(bus, "prime_allowlist", None))
        and not bridge_bus_ok(interface, bus, norm_filter)
    ):
        bus.prime_allowlist(norm_filter)


def bridge_bus_label(channel: int) -> str:
    """Localized human-readable label for a J533 RSCAN0 sub-bus channel."""
    spec = J533_BUS_CHANNELS.get(channel)
    if spec is None:
        return f"ch{channel}"
    _, ru, en = spec
    return f"ch{channel} — {localized(ru, en)}"


def _no_bridge_adapter(interface: str) -> RuntimeError:
    return RuntimeError(
        tr("can.bridge.j533_transparent_can_bridge_needs_adapter_arbitrary", interface=interface)
    )


class J533CanBridge:
    """Context manager running the J533 RSCAN0 transparent CAN bridge applet for one operation."""

    def __init__(
        self,
        port: str,
        *,
        interface: str = "slcan",
        target_channel: int = 0,
        log_path: Path | None = None,
        bus: Any | None = None,
        idle_limit: int = 40_000_000,
        ready_timeout: float = 4.0,
        reset_wait: float | None = None,
        verify_app_return: bool = True,
        burst_frames: list[tuple[int, bytes]] | None = None,
        target_rx_filter: list[tuple[int, bool]] | tuple[tuple[int, bool], ...] | None = None,
        full_port_init: bool | None = None,
        reporter: OperationReporter = NULL_REPORTER,
    ) -> None:
        """`full_port_init`: True / False force the stock port replay on / off; None (default) = automatic:
        on `STOCK_PORT_CHANNELS` the gateway's own Port_Init tables are read in the RAM-Loader and the stock ports
        are replayed only if they match `STOCK_PORT_TABLES_SHA256` (unknown variants keep the old pin setup)."""
        if target_channel not in J533_BUS_CHANNELS:
            raise ValueError(
                f"Unsupported J533 bridge target_channel={target_channel} (expected one of {tuple(J533_BUS_CHANNELS)})"
            )
        if bus is None and interface not in BRIDGE_NATIVE_INTERFACES and interface != "dpdu":
            raise _no_bridge_adapter(interface)
        self.port = port
        self.interface = interface
        self.target_channel = target_channel
        self.log_path = log_path
        self._injected_bus = bus
        self.idle_limit = idle_limit
        self.ready_timeout = ready_timeout
        self.reset_wait = (0.05 if bus is not None else 1.4) if reset_wait is None else reset_wait
        self.verify_app_return = verify_app_return
        self.burst_frames = list(burst_frames) if burst_frames else None
        self.target_rx_filter = tuple((int(cid), bool(ext)) for cid, ext in target_rx_filter) if target_rx_filter else None
        self.full_port_init: bool | None = None if full_port_init is None else bool(full_port_init)
        self.full_port_init_used: bool = bool(full_port_init)
        self.stock_ports_info: dict[str, Any] = {}
        self.reporter = reporter

        self._link: J533CanLink | None = None
        self._applet_sent: bool = False
        self.active: bool = False
        self.loader_info: dict[str, Any] = {}
        self.stop_info: dict[str, Any] = {}

    @property
    def bus(self) -> Any:
        if self._link is None:
            raise RuntimeError("J533CanBridge is not open")
        return self._link.bus

    @property
    def link(self) -> J533CanLink:
        if self._link is None:
            raise RuntimeError("J533CanBridge is not open")
        return self._link

    def _wait_beacon(self, arb_id: int, expected: bytes, timeout: float) -> bool:
        assert self._link is not None
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rem = max(0.02, deadline - time.monotonic())
            try:
                msg = self._link.receive_frame(arb_id, timeout=rem)
            except TimeoutError:
                return False
            if bytes(msg.data) == expected:
                return True
        return False

    def start(self) -> J533CanBridge:
        from contitool.can.fpke import close_active_fpke_link
        from contitool.can.payloads import build_loader_packet
        from contitool.can.workflows import enter_ram_loader

        # Validate worst-case loader packet size before opening CAN / entering the gateway RAM-Loader.
        worst_case_full_ports = self.full_port_init is not False and (
            bool(self.full_port_init) or self.target_channel in STOCK_PORT_CHANNELS
        )
        build_loader_packet(
            build_j533_can_bridge_applet(
                self.target_channel,
                idle_limit=self.idle_limit,
                burst_frames=self.burst_frames,
                target_rx_filter=self.target_rx_filter,
                full_port_init=worst_case_full_ports,
            )
        )

        if self._injected_bus is None:
            close_active_fpke_link()

        bus_lbl = bridge_bus_label(self.target_channel)
        self.reporter.info(
            tr("can.bridge.starting_transparent_can_bridge_j533_gateway_diag", bus_lbl=bus_lbl)
        )
        link = J533CanLink(
            self.port,
            interface=self.interface,
            log_path=self.log_path,
            bus=self._injected_bus,
        )
        self._link = link
        try:
            def _bridge_bus_ready() -> bool:
                if self.target_rx_filter is None:
                    # A wildcard bridge (`GAFLID=0, GAFLM=0`) promises arbitrary unfiltered CAN IDs;
                    # a primed VCI (`every_id_raw=False`) can only carry bridges with an explicit `target_rx_filter`.
                    return self.interface in BRIDGE_NATIVE_INTERFACES or bool(getattr(link.bus, "every_id_raw", False))
                return bridge_bus_ok(self.interface, link.bus, self.target_rx_filter)

            def _ensure_allowlist() -> None:
                if self._injected_bus is None and self.target_rx_filter is not None:
                    ensure_dpdu_rx_allowlist(self.interface, link.bus, self.target_rx_filter)

            _ensure_allowlist()
            if self._injected_bus is None and not _bridge_bus_ready():
                raise _no_bridge_adapter(self.interface)
            # On a fresh D-PDU session whose RawMode monitor has not yet seen a live bus frame, send one read-only
            # `10 03` check BEFORE entering `10 02` / RAM-Loader so a VNCI that needs CAN1 priming or falls back to
            # fixed-ID / UDS-only fails fast without disturbing the gateway.
            if (
                self._injected_bus is None
                and self.interface == "dpdu"
                and not getattr(link.bus, "_raw_rx_verified", False)
                and callable(getattr(link.bus, "fallback_from_silent_raw", None))
            ):
                with contextlib.suppress(TimeoutError, UdsNegativeResponse, UnexpectedUdsResponse):
                    link.request_uds(b"\x10\x03", 0x50, timeout=1.0)
                _ensure_allowlist()
                if not _bridge_bus_ready():
                    raise _no_bridge_adapter(self.interface)
            self.loader_info = enter_ram_loader(link, reporter=self.reporter)
            # A VNCI may still turn out to need CAN1 primed while entering the loader (its monitor then filters ids)
            _ensure_allowlist()
            if self._injected_bus is None and not _bridge_bus_ready():
                raise _no_bridge_adapter(self.interface)
            self.full_port_init_used = self._resolve_full_port_init(link)
            applet = build_j533_can_bridge_applet(
                self.target_channel,
                idle_limit=self.idle_limit,
                burst_frames=self.burst_frames,
                target_rx_filter=self.target_rx_filter,
                full_port_init=self.full_port_init_used,
            )
            filter_note = f", GAFL={len(self.target_rx_filter)} ID" if self.target_rx_filter else ""
            ports_note = ", stock Port_Init" if self.full_port_init_used else ""
            self.reporter.can_log(
                tr(
                    "can.bridge.uploading_can_bridge_ram_applet_applet_count",
                    applet_count=len(applet),
                    target_channel=self.target_channel,
                    filter_note=filter_note,
                    ports_note=ports_note,
                )
            )
            link.send_loader_payload(
                applet,
                inter_frame_delay=0.0 if self._injected_bus is not None else 0.003,
                reporter=self.reporter,
                progress_label=f"J533 bridge ch{self.target_channel}",
            )
            self._applet_sent = True
            if not self._wait_beacon(J533_BRIDGE_READY_ID, J533_BRIDGE_READY_DATA, self.ready_timeout):
                raise TimeoutError(
                    tr(
                        "can.bridge.j533_gateway_did_not_confirm_can_bridge",
                        j533_bridge_ready_id=f'{J533_BRIDGE_READY_ID:03X}',
                    )
                )
            self.active = True
            self.reporter.success(
                tr("can.bridge.j533_transparent_can_bridge_active_diag_can", bus_lbl=bus_lbl)
            )
            return self
        except BaseException:
            self._close_safely(had_error=True)
            raise

    def _resolve_full_port_init(self, link: Any) -> bool:
        """Decide whether the applet replays the stock port setup (see `full_port_init` in `__init__`)."""
        if self.full_port_init is not None:
            self.stock_ports_info = {"mode": "forced", "used": self.full_port_init}
            return self.full_port_init
        if self.target_channel not in STOCK_PORT_CHANNELS:
            self.stock_ports_info = {"mode": "auto", "used": False, "reason": "channel"}
            return False
        if self._injected_bus is not None:
            # injected (test) buses do not emulate the RAM-Loader reader; callers force the flag explicitly there
            self.stock_ports_info = {"mode": "auto", "used": False, "reason": "injected bus"}
            return False
        from contitool.can.workflows import read_memory_bytes

        try:
            table = read_memory_bytes(link, STOCK_PORT_TABLES_ADDR, STOCK_PORT_TABLES_LEN)
        except Exception as exc:  # noqa: BLE001 - any read problem must fall back to the old, known pin setup
            self.stock_ports_info = {"mode": "auto", "used": False, "reason": f"read failed: {exc}"}
            self.reporter.warning(
                tr(
                    "can.bridge.could_not_read_gateways_port_init_tables",
                    exc=exc,
                    target_channel=self.target_channel,
                )
            )
            return False
        digest = hashlib.sha256(table).hexdigest()
        if digest == STOCK_PORT_TABLES_SHA256:
            self.stock_ports_info = {"mode": "auto", "used": True, "sha256": digest}
            self.reporter.info(
                tr("can.bridge.gateway_port_init_tables_match_known_ones", target_channel=self.target_channel)
            )
            return True
        self.stock_ports_info = {"mode": "auto", "used": False, "sha256": digest, "reason": "unknown tables"}
        self.reporter.warning(
            tr(
                "can.bridge.gateways_port_init_tables_differ_known_ones",
                digest=digest[:16],
                target_channel=self.target_channel,
            )
        )
        return False

    def stop(self) -> dict[str, Any]:
        return self._close_safely(had_error=False)

    def fire_burst(self, frames: list[tuple[int, bytes]], *, timeout: float = 5.0) -> None:
        """Have the gateway send its preloaded frames on the sub-bus itself, at CAN pace (`0x6F0 BURST-GO`).

        The gateway can only send the table uploaded with the applet, so `frames` must equal it: the caller asks for
        exactly the stream that will go out. Whether that stream suits the ECU is the caller's check."""
        if not self.active:
            raise RuntimeError(tr("can.bridge.j533_can_bridge_not_running_stream_was"))
        if self.burst_frames is None or list(frames) != self.burst_frames:
            raise RuntimeError(tr("can.bridge.stream_was_not_sent_it_differs_frame"))
        self.link.send_frame(J533_BRIDGE_BURST_ID, J533_BRIDGE_BURST_DATA)
        end = time.monotonic() + timeout
        while (rem := end - time.monotonic()) > 0:
            try:
                data = bytes(self.link.receive_frame(J533_BRIDGE_END_ID, timeout=rem).data)
            except TimeoutError:
                break
            if data == J533_BRIDGE_BURST_OK:
                return
            if data == J533_BRIDGE_BURST_FAIL:
                bus_lbl = bridge_bus_label(self.target_channel)
                raise RuntimeError(tr("can.bridge.j533_gateway_could_not_send_stream_bus", bus_lbl=bus_lbl))
        raise TimeoutError(tr(
            "can.bridge.j533_gateway_did_not_confirm_stream_expected",
            j533_bridge_end_id=f'{J533_BRIDGE_END_ID:03X}',
        ))

    def _close_safely(self, *, had_error: bool) -> dict[str, Any]:
        from contitool.can.workflows import LINK_ERRORS, _probe_app_or_fbl, _reset_to_application

        info: dict[str, Any] = {"was_active": self.active, "end_ack": False, "returned_to_app": False}
        link = self._link
        if link is None:
            return info

        try:
            if self.active or (had_error and self._applet_sent):
                was_active = self.active
                if was_active:
                    self.reporter.info(
                        tr("can.bridge.closing_can_bridge_returning_j533_gateway")
                    )
                with contextlib.suppress(*LINK_ERRORS):
                    link.drain_rx(max_frames=256, quick=True)
                ack = False
                for _attempt in range(3):
                    if getattr(getattr(link, "bus", None), "spent", False):
                        break
                    with contextlib.suppress(*LINK_ERRORS):
                        link.send_frame(J533_BRIDGE_STOP_ID, J533_BRIDGE_STOP_DATA)
                    try:
                        if self._wait_beacon(J533_BRIDGE_END_ID, J533_BRIDGE_END_DATA, 0.5):
                            ack = True
                            break
                    except LINK_ERRORS:
                        if getattr(getattr(link, "bus", None), "spent", False):
                            break
                info["end_ack"] = ack
                self.active = False

                if was_active or ack:
                    if self.reset_wait > 0:
                        time.sleep(self.reset_wait)

                    if self.verify_app_return:
                        try:
                            sess, in_fbl = _probe_app_or_fbl(link, attempts=8, allow_fbl=True)
                            info["session_after"] = sess
                            info["in_fbl"] = in_fbl
                            info["returned_to_app"] = not in_fbl
                            if not in_fbl:
                                self.reporter.can_log(
                                    tr("can.bridge.j533_gateway_returned_application_mode")
                                )
                            else:
                                self.reporter.warning(
                                    tr("can.bridge.warning_j533_gateway_remained_fbl_bootloader_after")
                                )
                        except LINK_ERRORS as exc:
                            info["return_error"] = str(exc)
                            self.reporter.warning(
                                tr("can.bridge.could_not_verify_j533_gateway_returned_application", exc=exc)
                            )
                elif had_error and self.loader_info.get("loader_ready"):
                    # Applet was sent but did not acknowledge STOPBRDG — try factory RAM-Loader reset as fallback
                    with contextlib.suppress(*LINK_ERRORS, can.CanError):
                        _reset_to_application(link, reporter=self.reporter, allow_fbl=True)
            elif had_error and self.loader_info.get("loader_ready"):
                # Failed before bridge became active while J533 was already in RAM-Loader: return it cleanly
                with contextlib.suppress(*LINK_ERRORS, can.CanError):
                    _reset_to_application(link, reporter=self.reporter, allow_fbl=True)
        finally:
            self.active = False
            self._applet_sent = False
            self._link = None
            with contextlib.suppress(Exception):
                link.close()
        self.stop_info = info
        return info

    def __enter__(self) -> J533CanBridge:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._close_safely(had_error=exc_type is not None)


def j533_can_bridge(
    port: str,
    *,
    interface: str = "slcan",
    target_channel: int = 0,
    log_path: Path | None = None,
    bus: Any | None = None,
    idle_limit: int = 40_000_000,
    ready_timeout: float = 4.0,
    reset_wait: float | None = None,
    verify_app_return: bool = True,
    burst_frames: list[tuple[int, bytes]] | None = None,
    target_rx_filter: list[tuple[int, bool]] | tuple[tuple[int, bool], ...] | None = None,
    full_port_init: bool | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> J533CanBridge:
    """Create a `J533CanBridge` context manager bridging Diagnosis CAN (`ch3`) <-> `target_channel`."""
    return J533CanBridge(
        port,
        interface=interface,
        target_channel=target_channel,
        log_path=log_path,
        bus=bus,
        idle_limit=idle_limit,
        ready_timeout=ready_timeout,
        reset_wait=reset_wait,
        verify_app_return=verify_app_return,
        burst_frames=burst_frames,
        target_rx_filter=target_rx_filter,
        full_port_init=full_port_init,
        reporter=reporter,
    )
