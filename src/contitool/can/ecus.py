"""Multi-ECU registry, CAN topology discovery (`can_scan_bus`), and generic UDS slave diagnostics.

Supports both:
  - **Gateway topology**: connected to J533 Diagnosis CAN (`0x710/0x77A`), discovering the gateway (`19`) and
    connected slave ECUs behind it (`17` Kombi FPK_E `0x714/0x77E`, `09` BCM `0x70E/0x778`, extensible).
    When the gateway is a supported Continental `3Q0 907 530`, Level-2 transparent RAM-bridging unlocks full
    non-UDS memory access (e.g. FPK_E Level 8) directly through Diagnosis CAN.
  - **Direct CAN topology**: connected directly to a single ECU (or a gateway-less multi-ECU bench harness).
"""

from __future__ import annotations

import contextlib
import dataclasses
import time
from typing import Any

from contitool.can.bridge import (
    BRIDGE_NATIVE_INTERFACES,
    bridge_bus_label,
    bridge_bus_ok,
)
from contitool.can.diag_filter import read_diag_filter_status, report_diag_filter_status
from contitool.can.transport import J533CanLink, UnexpectedUdsResponse
from contitool.i18n import localized, source_pair, source_text, tr
from contitool.progress import NULL_REPORTER, OperationReporter


@dataclasses.dataclass(frozen=True)
class EcuSpec:
    """Static protocol descriptor for one supported or recognized VAG MQB control unit."""

    kind: str  # "j533" | "fpke" | "bcm"
    diag_addr: str  # VW address hex: "19", "17", "09"
    uds_tx_id: int
    uds_rx_id: int
    name_ru: str
    name_en: str
    short_ru: str
    short_en: str
    is_gateway: bool = False
    gateway_channel: int | None = None  # J533 RSCAN0 channel (0 = Komfort CAN)
    needs_bridge_for_memory: bool = False
    needs_direct_wake: bool = False
    full_support: bool = True

    @property
    def name(self) -> str:
        return localized(self.name_ru, self.name_en)

    @property
    def short_name(self) -> str:
        return localized(self.short_ru, self.short_en)


ECU_SPECS: tuple[EcuSpec, ...] = (
    EcuSpec(
        kind="j533",
        diag_addr="19",
        uds_tx_id=0x710,
        uds_rx_id=0x77A,
        name_ru=source_text("labels.can.ecus.j533_gateway_19", "ru"),
        name_en=source_text("labels.can.ecus.j533_gateway_19", "en"),
        short_ru=source_text("labels.can.ecus.j533_gateway", "ru"),
        short_en=source_text("labels.can.ecus.j533_gateway", "en"),
        is_gateway=True,
        gateway_channel=None,
        needs_bridge_for_memory=False,
        needs_direct_wake=False,
        full_support=True,
    ),
    EcuSpec(
        kind="fpke",
        diag_addr="17",
        uds_tx_id=0x714,
        uds_rx_id=0x77E,
        name_ru=source_text("labels.can.ecus.kombi_fpk_e_instrument_cluster_17", "ru"),
        name_en=source_text("labels.can.ecus.kombi_fpk_e_instrument_cluster_17", "en"),
        short_ru=source_text("labels.can.ecus.fpk_e_cluster", "ru"),
        short_en=source_text("labels.can.ecus.fpk_e_cluster", "en"),
        is_gateway=False,
        gateway_channel=0,  # Komfort CAN (RSCAN0 ch0, STB=P11_12)
        needs_bridge_for_memory=True,
        needs_direct_wake=True,
        full_support=True,
    ),
    EcuSpec(
        kind="kombi",
        diag_addr="17",
        uds_tx_id=0x714,
        uds_rx_id=0x77E,
        name_ru=source_text("labels.can.ecus.kombi_vdd_instrument_cluster_17", "ru"),
        name_en=source_text("labels.can.ecus.kombi_vdd_instrument_cluster_17", "en"),
        short_ru="Kombi VDD (17)",
        short_en="Kombi VDD (17)",
        is_gateway=False,
        gateway_channel=0,  # Komfort CAN (RSCAN0 ch0, STB=P11_12)
        needs_bridge_for_memory=False,
        needs_direct_wake=True,
        full_support=True,
    ),
    EcuSpec(
        kind="bcm",
        diag_addr="09",
        uds_tx_id=0x70E,
        uds_rx_id=0x778,
        name_ru=source_text("labels.can.ecus.central_electrics_bcm_j519_09", "ru"),
        name_en=source_text("labels.can.ecus.central_electrics_bcm_j519_09", "en"),
        short_ru="BCM (09)",
        short_en="BCM (09)",
        is_gateway=False,
        gateway_channel=0,  # Komfort CAN (RSCAN0 ch0, STB=P11_12)
        needs_bridge_for_memory=True,
        needs_direct_wake=True,
        full_support=True,
    ),
    EcuSpec(
        kind="mrr",
        diag_addr="13",
        uds_tx_id=0x757,
        uds_rx_id=0x7C1,
        name_ru=source_text("labels.can.ecus.acc_radar_j428_13", "ru"),
        name_en=source_text("labels.can.ecus.acc_radar_j428_13", "en"),
        short_ru=source_text("labels.can.ecus.acc_radar_13", "ru"),
        short_en=source_text("labels.can.ecus.acc_radar_13", "en"),
        is_gateway=False,
        gateway_channel=2,  # Extended CAN (RSCAN0 ch2, STB=P0_6)
        needs_bridge_for_memory=True,
        needs_direct_wake=False,
        full_support=True,
    ),
    EcuSpec(
        kind="ars4b",
        diag_addr="13",
        uds_tx_id=0x757,
        uds_rx_id=0x7C1,
        name_ru=source_text("labels.can.ecus.continental_ars4b_acc_radar_13", "ru"),
        name_en=source_text("labels.can.ecus.continental_ars4b_acc_radar_13", "en"),
        short_ru=source_text("labels.can.ecus.ars4b_radar_13", "ru"),
        short_en=source_text("labels.can.ecus.ars4b_radar_13", "en"),
        is_gateway=False,
        gateway_channel=2,  # Extended CAN (RSCAN0 ch2, STB=P0_6)
        needs_bridge_for_memory=True,
        needs_direct_wake=False,
        full_support=True,
    ),
    EcuSpec(
        kind="elv",
        diag_addr="2B",
        uds_tx_id=0x731,
        uds_rx_id=0x79B,
        name_ru=source_text("labels.can.ecus.steering_column_lock_elv_j764_2b", "ru"),
        name_en=source_text("labels.can.ecus.steering_column_lock_elv_j764_2b", "en"),
        short_ru="ELV (2B)",
        short_en="ELV (2B)",
        is_gateway=False,
        gateway_channel=0,  # Komfort CAN (RSCAN0 ch0, STB=P11_12)
        needs_bridge_for_memory=True,
        needs_direct_wake=True,
        full_support=True,
    ),
    EcuSpec(
        kind="rvc",
        diag_addr="6C",
        uds_tx_id=0x769,
        uds_rx_id=0x7D3,
        name_ru=source_text("labels.can.ecus.rear_view_camera_6c", "ru"),
        name_en=source_text("labels.can.ecus.rear_view_camera_6c", "en"),
        short_ru=source_text("labels.can.ecus.camera_6c", "ru"),
        short_en=source_text("labels.can.ecus.camera_6c", "en"),
        is_gateway=False,
        gateway_channel=4,  # Infotainment CAN
        needs_bridge_for_memory=True,
        needs_direct_wake=True,
        full_support=True,
    ),
)

ECU_SPEC_BY_KIND: dict[str, EcuSpec] = {s.kind: s for s in ECU_SPECS}
ECU_SPEC_BY_ADDR: dict[str, EcuSpec] = {}
for _s in ECU_SPECS:
    ECU_SPEC_BY_ADDR.setdefault(_s.diag_addr.upper(), _s)
SLAVE_ECU_SPECS: tuple[EcuSpec, ...] = tuple(s for s in ECU_SPECS if not s.is_gateway)


def get_ecu_spec(kind: str) -> EcuSpec:
    key = kind.strip().lower()
    if key not in ECU_SPEC_BY_KIND:
        raise ValueError(f"Unknown ECU kind: {kind!r} (expected one of {tuple(ECU_SPEC_BY_KIND)})")
    return ECU_SPEC_BY_KIND[key]


def cluster_support_info(
    kind: str,
    ident: list[dict[str, str]],
    *,
    f187: str | None = None,
    f189: str | None = None,
) -> dict[str, Any]:
    """Keep the scan, confirmation and workspace consistent for either address 17 selection."""
    from contitool.core.fpke import fpke_is_non_continental, fpke_support_info
    from contitool.core.kombi import kombi_support_info

    # A specific target selected before the scan is not evidence of the cluster's manufacturer.
    if kind == "kombi" and not fpke_is_non_continental(ident):
        return kombi_support_info(ident, f187=f187, f189=f189)
    return fpke_support_info(ident, f187=f187, f189=f189)


def slave_support_info(kind: str, ident: list[dict[str, str]]) -> dict[str, Any] | None:
    """Derive a support verdict from an existing passport without starting another scan."""
    if kind in ("fpke", "kombi"):
        return cluster_support_info(kind, ident)
    if kind == "bcm":
        from contitool.core.bcm import bcm_support_info

        return bcm_support_info(ident)
    if kind == "mrr":
        from contitool.core.mrr import mrr_support_info

        return mrr_support_info(ident)
    if kind == "ars4b":
        from contitool.core.ars4b import ars4b_support_info

        return ars4b_support_info(ident)
    if kind == "elv":
        from contitool.core.elv import elv_detect_profile

        return elv_detect_profile(ident)
    if kind == "rvc":
        from contitool.core.rvc import rvc_support_info

        return rvc_support_info(ident)
    return None


@dataclasses.dataclass
class DiscoveredEcu:
    """One control unit discovered during a CAN bus scan."""

    kind: str
    diag_addr: str
    uds_tx_id: int
    uds_rx_id: int
    ident: list[dict[str, str]]
    via_gateway: bool = False
    gateway_channel: int | None = None
    bridge_available: bool = False
    in_fbl: bool = False
    app_valid: bool | None = None
    f1df: str | None = None
    unsupported: str | None = None
    memory_unavailable_reason: str | None = None
    capabilities: tuple[str, ...] = ("uds",)
    officially_supported: bool = True
    support_warning: str | None = None
    support_warning_tone: str = "warn"

    @property
    def spec(self) -> EcuSpec:
        return ECU_SPEC_BY_KIND[self.kind]

    def did_value(self, did: str) -> str:
        want = did.upper()
        for item in self.ident:
            if str(item.get("did", "")).upper() == want:
                return str(item.get("value", "")).strip()
        return ""

    @property
    def part_number(self) -> str:
        return self.did_value("F187") or self.did_value("F191") or self.spec.short_name

    @property
    def sw_version(self) -> str:
        return self.did_value("F189")

    @property
    def hw_number(self) -> str:
        return self.did_value("F191")

    @property
    def hw_version(self) -> str:
        return self.did_value("F1A3")

    @property
    def system_name(self) -> str:
        return self.did_value("F197")

    @property
    def fazit(self) -> str:
        return self.did_value("F17C")

    @property
    def vin(self) -> str:
        return self.did_value("F190")

    @property
    def can_read_memory(self) -> bool:
        return "memory" in self.capabilities or "bridge_memory" in self.capabilities

    @property
    def memory_access_available(self) -> bool:
        return self.can_read_memory

    @property
    def uds_available(self) -> bool:
        return "uds" in self.capabilities

    @property
    def unsupported_reason(self) -> str | None:
        return self.unsupported

    @property
    def localized_support_warning(self) -> str | None:
        """Render the current UI language without rewriting the recorded scan."""
        if self.unsupported:
            if self.kind == "j533":
                from contitool.can.workflows import unsupported_ecu_reason

                return unsupported_ecu_reason(self.ident) or self.unsupported
            if self.kind == "fpke" and not self.via_gateway and self.unsupported == self.memory_unavailable_reason:
                return tr("can.ecus.direct_fpk_e_memory_operations_without_j533")
            return self.unsupported
        if self.support_warning:
            support = slave_support_info(self.kind, self.ident)
            if support and support.get("warning"):
                return str(support["warning"])
        return self.support_warning

    @property
    def display_name(self) -> str:
        """Use a neutral name when the detected manufacturer contradicts the selected target."""
        if self.kind in ("fpke", "kombi") and not self.officially_supported:
            from contitool.core.fpke import fpke_is_non_continental

            sup_disp = slave_support_info(self.kind, self.ident) or {}
            if fpke_is_non_continental(self.ident) or sup_disp.get("fpk_basic_entry"):
                return tr("labels.targets.instrument_cluster")
        if self.ident_only:
            return tr("labels.targets.areaview")
        return self.spec.short_name

    @property
    def ident_only(self) -> bool:
        """A known unit without any operation yet: shown, but nothing is offered."""
        from contitool.core.rvc import is_areaview

        return self.kind == "rvc" and is_areaview(self.did_value("F187"))

    @property
    def bus_label(self) -> str:
        if self.gateway_channel is not None:
            return bridge_bus_label(self.gateway_channel)
        return tr("common.direct_can")

    @property
    def access_summary(self) -> str:
        if self.unsupported:
            return tr("can.ecus.unsupported")
        if self.in_fbl:
            return tr("can.ecus.fbl_bootloader_application_not_running")
        if self.kind == "j533":
            return tr("can.ecus.direct_can_ram_loader")
        if self.kind in ("fpke", "kombi"):
            if not self.can_read_memory:
                return tr("can.ecus.via_gateway_uds_only") if self.via_gateway else tr("common.direct_can_uds_only")
            if self.kind == "fpke" and self.via_gateway:
                if not self.bridge_available:
                    return tr("can.ecus.via_gateway_uds_only")
                ch = 0 if self.gateway_channel is None else self.gateway_channel
                route = tr("can.ecus.via_j533_gateway_ram_bridge_ch_ch", ch=ch)
            else:
                route = tr("common.via_j533_gateway_uds") if self.via_gateway else tr("common.direct_can")
            if not self.officially_supported:
                return tr("can.ecus.cluster_memory_unverified", route=route)
            if self.kind == "fpke":
                return route if self.via_gateway else tr("can.ecus.direct_can_full_access")
            from contitool.core.kombi import kombi_eel_count

            count = kombi_eel_count(self.sw_version, self.part_number)
            if self.via_gateway:
                return tr("can.ecus.via_j533_gateway_uds_sl_7_132", count=count)
            return tr("can.ecus.direct_can_full_access_sl_7_132", count=count)
        if self.kind == "bcm":
            if self.via_gateway:
                if self.bridge_available:
                    ch = 0 if self.gateway_channel is None else self.gateway_channel
                    return tr("can.ecus.via_j533_gateway_ram_bridge_ch_ch_2", ch=ch)
                return tr("can.ecus.via_gateway_uds_status_write_ika_gfa")
            if self.can_read_memory:
                return tr("can.ecus.direct_komfort_can_full_access_ika_gfa")
            return tr("common.direct_can_uds_only")
        if self.kind == "mrr":
            if self.via_gateway:
                if self.bridge_available:
                    ch = 2 if self.gateway_channel is None else self.gateway_channel
                    return tr("can.ecus.via_j533_gateway_ram_bridge_ch_ch_3", ch=ch)
                return tr("can.ecus.via_gateway_uds_status_write_ika_gfa")
            if self.can_read_memory:
                return tr("can.ecus.direct_extended_can_full_access_xcp_memory")
            return tr("common.direct_can_uds_only")
        if self.kind == "ars4b":
            if self.via_gateway:
                if self.bridge_available:
                    ch = 2 if self.gateway_channel is None else self.gateway_channel
                    return tr("can.ecus.via_j533_gateway_ram_bridge_ch_ch_4", ch=ch)
                return tr("can.ecus.via_gateway_uds_passport_status_dtcs")
            if self.can_read_memory:
                return tr("can.ecus.direct_extended_can_full_access_xcp_memory_2")
            return tr("common.direct_can_uds_only")
        if self.kind == "elv":
            from contitool.core.elv_spc import ELV_VARIANT_SPC560D, elv_spc_detect_variant

            is_spc64k = elv_spc_detect_variant(self.ident).get("variant") == ELV_VARIANT_SPC560D
            if self.via_gateway:
                if self.bridge_available:
                    ch = 0 if self.gateway_channel is None else self.gateway_channel
                    if not self.officially_supported:
                        return tr(
                            "can.ecus.cluster_memory_unverified",
                            route=tr("can.ecus.via_j533_gateway_ram_bridge_ch_ch", ch=ch),
                        )
                    return tr(
                        "can.ecus.via_j533_gateway_ram_bridge_ch_ch_5_64k"
                        if is_spc64k
                        else "can.ecus.via_j533_gateway_ram_bridge_ch_ch_5",
                        ch=ch,
                    )
                return tr("can.ecus.via_gateway_uds_passport_status_02e2_adaptation")
            if self.can_read_memory:
                if not self.officially_supported:
                    return tr(
                        "can.ecus.cluster_memory_unverified",
                        route=tr("common.direct_can"),
                    )
                return tr(
                    "can.ecus.direct_komfort_can_full_access_64_kb"
                    if is_spc64k
                    else "can.ecus.direct_komfort_can_full_access_32_kb"
                )
            return tr("common.direct_can_uds_only")
        if self.kind == "rvc":
            if self.ident_only:
                return tr("can.rvc.ident_only")
            if not self.can_read_memory:
                return tr("can.ecus.via_gateway_uds_only") if self.via_gateway else tr("common.direct_can_uds_only")
            if self.via_gateway:
                return tr("can.ecus.via_j533_gateway_ram_bridge_ch_ch", ch=self.gateway_channel)
            return tr("common.direct_can")
        return tr("common.uds")

    def to_ident_dict(self) -> dict[str, Any]:
        """Backward-compatible `can_identify()` result dictionary enriched with topology metadata."""
        out: dict[str, Any] = {
            "responding": True,
            "ecu_kind": self.kind,
            "diag_addr": self.diag_addr,
            "uds_tx_id": f"0x{self.uds_tx_id:03X}",
            "uds_rx_id": f"0x{self.uds_rx_id:03X}",
            "ident": list(self.ident),
            "via_gateway": self.via_gateway,
            "gateway_channel": self.gateway_channel,
            "bridge_available": self.bridge_available,
            "capabilities": list(self.capabilities),
        }
        if self.in_fbl:
            out["in_fbl"] = True
        if self.app_valid is not None:
            out["app_valid"] = self.app_valid
        if self.f1df is not None:
            out["f1df"] = self.f1df
        if self.unsupported:
            out["unsupported"] = self.unsupported
        if self.memory_unavailable_reason:
            out["memory_unavailable_reason"] = self.memory_unavailable_reason
        out["officially_supported"] = self.officially_supported
        if self.support_warning:
            out["support_warning"] = self.support_warning
            out["support_warning_tone"] = self.support_warning_tone
        return out


@dataclasses.dataclass
class BusScanResult:
    """Result of scanning the CAN bus for a gateway and all supported/recognized control units."""

    topology: str  # "gateway" | "direct" | "none"
    ecus: list[DiscoveredEcu]
    port: str = ""
    interface: str = "slcan"
    gateway: DiscoveredEcu | None = None
    gateway_bridge_capable: bool = False
    adapter_warning: str | None = None
    scan_notes: list[str] = dataclasses.field(default_factory=list)
    scanned_targets: tuple[str, ...] = ()

    def find(self, kind: str) -> DiscoveredEcu | None:
        want = kind.strip().lower()
        found = next((e for e in self.ecus if e.kind == want), None)
        if found is None and want in ("fpke", "kombi"):
            found = next((e for e in self.ecus if e.kind in ("fpke", "kombi")), None)
        return found

    @property
    def slaves(self) -> list[DiscoveredEcu]:
        return [e for e in self.ecus if not e.spec.is_gateway]

    def to_dict(self) -> dict[str, Any]:
        return {
            "topology": self.topology,
            "port": self.port,
            "interface": self.interface,
            "gateway_bridge_capable": self.gateway_bridge_capable,
            "adapter_warning": self.adapter_warning,
            "scan_notes": list(self.scan_notes),
            "ecus": [e.to_ident_dict() for e in self.ecus],
        }


CAMERA_IDENT_DIDS = (
    (0xF1A0, *source_pair("labels.can.rvc.dataset_number")),
    (0xF1A1, *source_pair("labels.can.rvc.dataset_version")),
)


def _read_ident_dids(
    link: J533CanLink,
    *,
    keepalive_direct_fpke: bool = False,
    reporter: OperationReporter = NULL_REPORTER,
) -> list[dict[str, str]]:
    from contitool.can.fpke import FPKE_KEEPALIVE_PATTERN
    from contitool.can.workflows import (
        ECU_IDENT_DIDS,
        FPKE_ONDEMAND_EEL_IDENT_DIDS,
        LINK_ERRORS,
        _recover_cluster_dcm_after_ondemand_did,
    )
    from contitool.core.fpke import _ASCII_ECU_IDENT_DIDS, is_uninitialized_ascii_did_bytes

    is_cluster_uds = getattr(link, "UDS_TX_ID", None) == 0x714
    bus_mod = str(getattr(getattr(getattr(link, "bus", None), "__class__", None), "__module__", "") or "")
    link_mod = str(getattr(getattr(link, "__class__", None), "__module__", "") or "")
    fast_test_bus = bus_mod.startswith("test") or link_mod.startswith("test")
    cluster_eel_wedged = False
    ident: list[dict[str, str]] = []
    camera = getattr(link, "UDS_TX_ID", None) == 0x769
    for did, ru, en in (*ECU_IDENT_DIDS, *(CAMERA_IDENT_DIDS if camera else ())):
        if is_cluster_uds and cluster_eel_wedged and did in FPKE_ONDEMAND_EEL_IDENT_DIDS:
            continue
        if keepalive_direct_fpke:
            for arb_id, ka_data in FPKE_KEEPALIVE_PATTERN:
                with contextlib.suppress(*LINK_ERRORS):
                    link.send_frame(arb_id, ka_data)
        try:
            did_to = 1.2 if (is_cluster_uds and did in FPKE_ONDEMAND_EEL_IDENT_DIDS) else 1.5
            raw = link.request_uds(bytes([0x22, did >> 8, did & 0xFF]), 0x62, timeout=did_to)[3:]
        except LINK_ERRORS as did_exc:
            if is_cluster_uds and did in FPKE_ONDEMAND_EEL_IDENT_DIDS:
                if _recover_cluster_dcm_after_ondemand_did(
                    link,
                    did_exc,
                    send_keepalive=keepalive_direct_fpke,
                    fast_bus=fast_test_bus,
                    reporter=reporter,
                ):
                    cluster_eel_wedged = True
            continue
        if did in _ASCII_ECU_IDENT_DIDS and is_uninitialized_ascii_did_bytes(raw, did=did):
            continue
        text = raw.rstrip(b"\x00 ").decode("latin-1")
        value = text.strip() if text and all(32 <= ord(ch) < 127 for ch in text) else raw.hex().upper()
        ident.append({"did": f"{did:04X}", "label_ru": ru, "label_en": en, "value": value})
        reporter.can_log(f"  {did:04X} {localized(ru, en)}: {value}")

    # Gateway (19): its own diagnostic filter decides whether 27/2E/31 reach the ECUs behind it (DID 0x539B).
    # Remembered on the link for the BCM scan below. Advisory only, never a hard block.
    rx_id = getattr(link, "UDS_RX_ID", None)
    if rx_id == 0x77A:
        status = read_diag_filter_status(link)
        link.diag_filter_status = status  # type: ignore[attr-defined]
        if status is not None:
            report_diag_filter_status(status, reporter=reporter)
    # Fallback for a gateway that does not report its filter: the bonnet contact on BCM (09, UDS rx 0x778).
    # DID 0x1961 Bonnet_Contact_Switch (verified live on 565920790F): open = 0xF1 (bit 0 = 1),
    # closed = 0xF0 (bit 0 = 0). No reply / NRC / any error -> ignore silently.
    elif rx_id == 0x778 and getattr(link, "diag_filter_status", None) is None:
        from contitool.can.transport import UdsNegativeResponse

        with contextlib.suppress(*LINK_ERRORS, UdsNegativeResponse):
            bonnet = link.request_uds(b"\x22\x19\x61", 0x62, timeout=0.6)[3:]
            if bonnet and not (bonnet[0] & 0x01):
                reporter.warning(tr("can.ecus.bonnet_contact_closed_sl7_advisory"))
    return ident


def _probe_uds_1003_detailed(link: J533CanLink, tx_id: int, rx_id: int, *, timeout: float) -> tuple[bool, bool, bool]:
    """Probe `(tx_id -> rx_id)` with `10 03` (+ `3E 00`). Returns `(responding, in_fbl, transport_fault)`."""
    import can

    from contitool.can.transport import UdsNegativeResponse
    from contitool.can.workflows import LINK_ERRORS, _is_fbl_session_nrc

    link.UDS_TX_ID = tx_id
    link.UDS_RX_ID = rx_id
    if tx_id == 0x70E or rx_id == 0x778:
        link.UDS_FC_PAD = 0xAA
    elif tx_id == 0x731 or rx_id == 0x79B:
        link.UDS_FC_PAD = 0x55
    else:
        link.UDS_FC_PAD = J533CanLink.UDS_FC_PAD
    try:
        link.request_uds(b"\x10\x03", 0x50, timeout=timeout)
        with contextlib.suppress(*LINK_ERRORS):
            link.request_uds(b"\x3e\x00", 0x7E, timeout=min(0.4, timeout))
        return True, False, False
    except UdsNegativeResponse as exc:
        if _is_fbl_session_nrc(exc):
            return True, True, False
        # Non-FBL NRC (e.g. 0x22 conditionsNotCorrect on BCM with KL15 off): ECU IS responding on rx_id
        with contextlib.suppress(*LINK_ERRORS):
            link.request_uds(b"\x10\x01", 0x50, timeout=min(0.4, timeout))
        return True, False, False
    except can.CanError:
        return False, False, True
    except LINK_ERRORS:
        return False, False, False


def _probe_uds_1003(link: J533CanLink, tx_id: int, rx_id: int, *, timeout: float) -> tuple[bool, bool]:
    """Probe `(tx_id -> rx_id)` with `10 03` (+ `3E 00`). Returns `(responding, in_fbl)`."""
    ok, in_fbl, _fault = _probe_uds_1003_detailed(link, tx_id, rx_id, timeout=timeout)
    return ok, in_fbl


def _build_gateway_ecu(link: J533CanLink, in_fbl: bool, reporter: OperationReporter) -> DiscoveredEcu:
    from contitool.can.workflows import (
        APP_ONLY_DIDS,
        LINK_ERRORS,
        unsupported_ecu_reason,
    )

    spec = ECU_SPEC_BY_KIND["j533"]
    ident = _read_ident_dids(link, reporter=reporter)
    answered = {item["did"] for item in ident}
    f1df_hex: str | None = None
    app_valid: bool | None = None
    if in_fbl or not ({f"{did:04X}" for did in APP_ONLY_DIDS} & answered):
        try:
            raw_df = link.request_uds(b"\x22\xf1\xdf", 0x62, timeout=1.0)
            if len(raw_df) >= 4:
                f1df_val = raw_df[3]
                f1df_hex = f"{f1df_val:02X}"
                if f1df_val & 0x04:
                    in_fbl = True
                    app_valid = False
        except LINK_ERRORS:
            pass
    unsupported = unsupported_ecu_reason(ident)
    caps: tuple[str, ...] = ("uds",) if unsupported else ("uds", "memory", "backup", "restore")
    return DiscoveredEcu(
        kind="j533",
        diag_addr=spec.diag_addr,
        uds_tx_id=spec.uds_tx_id,
        uds_rx_id=spec.uds_rx_id,
        ident=ident,
        via_gateway=False,
        gateway_channel=None,
        bridge_available=False,
        in_fbl=in_fbl,
        app_valid=app_valid,
        f1df=f1df_hex,
        unsupported=unsupported,
        officially_supported=unsupported is None,
        support_warning=unsupported,
        capabilities=caps,
    )


def _apply_slave_support(ecu: DiscoveredEcu) -> DiscoveredEcu:
    """Report ECU capabilities and warn on unverified variants without disabling their reads."""
    sup = slave_support_info(ecu.kind, ecu.ident)
    if sup is not None:
        ecu.officially_supported = bool(sup.get("verified", True)) and not ecu.unsupported
        ecu.support_warning = sup.get("warning")
        ecu.support_warning_tone = str(sup.get("tone") or "warn")
        # A usable CAN route does not make the Continental memory protocol applicable to another vendor or 8" FPK Entry.
        if ecu.kind in ("fpke", "kombi") and (sup.get("non_continental") or sup.get("fpk_basic_entry")):
            ecu.capabilities = tuple(cap for cap in ecu.capabilities if cap not in ("memory", "bridge_memory"))
            ecu.memory_unavailable_reason = ecu.support_warning
        elif (ecu.kind == "mrr" and sup.get("xcp_supported") is False) or (ecu.kind == "rvc" and not sup["verified"]):
            ecu.capabilities = tuple(cap for cap in ecu.capabilities if cap not in ("memory", "bridge_memory"))
            ecu.memory_unavailable_reason = ecu.support_warning
    return ecu


def _build_slave_ecu(
    spec: EcuSpec,
    ident: list[dict[str, str]],
    *,
    via_gateway: bool,
    gateway_bridge_capable: bool,
    interface: str,
    bus_injected: bool,
    in_fbl: bool,
    bridge_adapter_ok: bool = False,
) -> DiscoveredEcu:
    """`bridge_adapter_ok`: the scan found the adapter able to carry the J533 bridge (`bridge_bus_ok`)."""
    if spec.diag_addr == "17" and ident:
        from contitool.core.fpke import is_fpke_ident
        from contitool.core.kombi import is_kombi_ident

        if is_kombi_ident(ident):
            spec = ECU_SPEC_BY_KIND["kombi"]
        elif spec.kind == "kombi" and is_fpke_ident(ident):
            spec = ECU_SPEC_BY_KIND["fpke"]
    if spec.diag_addr == "13" and ident:
        from contitool.core.ars4b import is_ars4b_ident

        # Both radars answer on 0x757 -> 0x7C1: the passport decides which platform this is.
        if is_ars4b_ident(ident):
            spec = ECU_SPEC_BY_KIND["ars4b"]
        elif spec.kind == "ars4b":
            spec = ECU_SPEC_BY_KIND["mrr"]
    ecu = _build_slave_ecu_raw(
        spec,
        ident,
        via_gateway=via_gateway,
        gateway_bridge_capable=gateway_bridge_capable,
        interface=interface,
        bus_injected=bus_injected,
        in_fbl=in_fbl,
        bridge_adapter_ok=bridge_adapter_ok,
    )
    return _apply_slave_support(ecu)


def _build_slave_ecu_raw(
    spec: EcuSpec,
    ident: list[dict[str, str]],
    *,
    via_gateway: bool,
    gateway_bridge_capable: bool,
    interface: str,
    bus_injected: bool,
    in_fbl: bool,
    bridge_adapter_ok: bool = False,
) -> DiscoveredEcu:
    """`bridge_adapter_ok`: the scan found the adapter able to carry arbitrary raw CAN (`bridge_bus_ok`)."""
    native_ok = bus_injected or (interface in BRIDGE_NATIVE_INTERFACES)
    raw_ok = native_ok or bridge_adapter_ok
    if spec.kind == "fpke":
        if via_gateway:
            if gateway_bridge_capable:
                caps: tuple[str, ...] = ("uds", "memory", "bridge_memory")
                mem_err: str | None = None
            elif not bridge_adapter_ok:
                caps = ("uds",)
                mem_err = tr("can.ecus.reading_writing_fpk_e_memory_through_gateway")
            else:
                caps = ("uds",)
                mem_err = tr("can.ecus.gateway_bus_does_not_support_continental_3q0")
            return DiscoveredEcu(
                kind="fpke",
                diag_addr=spec.diag_addr,
                uds_tx_id=spec.uds_tx_id,
                uds_rx_id=spec.uds_rx_id,
                ident=ident,
                via_gateway=True,
                gateway_channel=spec.gateway_channel,
                bridge_available=gateway_bridge_capable,
                in_fbl=in_fbl,
                memory_unavailable_reason=mem_err,
                capabilities=caps,
            )

        # Direct CAN connection to FPK_E
        if native_ok:
            return DiscoveredEcu(
                kind="fpke",
                diag_addr=spec.diag_addr,
                uds_tx_id=spec.uds_tx_id,
                uds_rx_id=spec.uds_rx_id,
                ident=ident,
                via_gateway=False,
                gateway_channel=None,
                bridge_available=False,
                in_fbl=in_fbl,
                capabilities=("uds", "memory"),
            )
        fpke_unsupported = tr("can.ecus.direct_fpk_e_memory_operations_without_j533")
        return DiscoveredEcu(
            kind="fpke",
            diag_addr=spec.diag_addr,
            uds_tx_id=spec.uds_tx_id,
            uds_rx_id=spec.uds_rx_id,
            ident=ident,
            via_gateway=False,
            gateway_channel=None,
            bridge_available=False,
            in_fbl=in_fbl,
            unsupported=fpke_unsupported,
            memory_unavailable_reason=fpke_unsupported,
            capabilities=("uds",),
        )

    if spec.kind == "kombi":
        # Kombi VDD uses pure 11-bit UDS (0x714 -> 0x77E) at SL 7: works behind any gateway without a bridge,
        # and directly on the bench with native CAN, VAS 6154 / VNCI RawMode, or J2534.
        if via_gateway or raw_ok or interface == "j2534":
            return DiscoveredEcu(
                kind="kombi",
                diag_addr=spec.diag_addr,
                uds_tx_id=spec.uds_tx_id,
                uds_rx_id=spec.uds_rx_id,
                ident=ident,
                via_gateway=via_gateway,
                gateway_channel=spec.gateway_channel if via_gateway else None,
                bridge_available=gateway_bridge_capable if via_gateway else False,
                in_fbl=in_fbl,
                capabilities=("uds", "memory"),
            )
        kombi_mem_err = tr("can.ecus.direct_bench_access_kombi_vdd_requires_raw")
        return DiscoveredEcu(
            kind="kombi",
            diag_addr=spec.diag_addr,
            uds_tx_id=spec.uds_tx_id,
            uds_rx_id=spec.uds_rx_id,
            ident=ident,
            via_gateway=via_gateway,
            gateway_channel=spec.gateway_channel if via_gateway else None,
            bridge_available=False,
            in_fbl=in_fbl,
            memory_unavailable_reason=kombi_mem_err,
            capabilities=("uds",),
        )

    if spec.kind == "bcm":
        if via_gateway:
            if gateway_bridge_capable:
                bcm_caps: tuple[str, ...] = ("uds", "memory", "bridge_memory", "dtc", "terminal")
                bcm_mem_err: str | None = None
            else:
                bcm_caps = ("uds", "dtc", "terminal")
                bcm_mem_err = tr("can.ecus.reading_ika_gfa_via_xcp_ffb_adaptation")
            return DiscoveredEcu(
                kind="bcm",
                diag_addr=spec.diag_addr,
                uds_tx_id=spec.uds_tx_id,
                uds_rx_id=spec.uds_rx_id,
                ident=ident,
                via_gateway=True,
                gateway_channel=spec.gateway_channel,
                bridge_available=gateway_bridge_capable,
                in_fbl=in_fbl,
                memory_unavailable_reason=bcm_mem_err,
                capabilities=bcm_caps,
            )
        if raw_ok:
            return DiscoveredEcu(
                kind="bcm",
                diag_addr=spec.diag_addr,
                uds_tx_id=spec.uds_tx_id,
                uds_rx_id=spec.uds_rx_id,
                ident=ident,
                via_gateway=False,
                gateway_channel=None,
                bridge_available=False,
                in_fbl=in_fbl,
                capabilities=("uds", "memory", "dtc", "terminal"),
            )
        return DiscoveredEcu(
            kind="bcm",
            diag_addr=spec.diag_addr,
            uds_tx_id=spec.uds_tx_id,
            uds_rx_id=spec.uds_rx_id,
            ident=ident,
            via_gateway=False,
            gateway_channel=None,
            bridge_available=False,
            in_fbl=in_fbl,
            memory_unavailable_reason=tr("can.ecus.29_bit_bcm_protocols_xcp_wfs_channel"),
            capabilities=("uds", "dtc", "terminal"),
        )

    if spec.kind == "mrr":
        if via_gateway:
            if gateway_bridge_capable:
                mrr_caps: tuple[str, ...] = ("uds", "memory", "bridge_memory", "dtc", "terminal")
                mrr_mem_err: str | None = None
            else:
                mrr_caps = ("uds", "dtc", "terminal")
                mrr_mem_err = tr("can.ecus.reading_memory_cp_deactivation_reading_ika_gfa")
            return DiscoveredEcu(
                kind="mrr",
                diag_addr=spec.diag_addr,
                uds_tx_id=spec.uds_tx_id,
                uds_rx_id=spec.uds_rx_id,
                ident=ident,
                via_gateway=True,
                gateway_channel=spec.gateway_channel,
                bridge_available=gateway_bridge_capable,
                in_fbl=in_fbl,
                memory_unavailable_reason=mrr_mem_err,
                capabilities=mrr_caps,
            )
        if raw_ok:
            return DiscoveredEcu(
                kind="mrr",
                diag_addr=spec.diag_addr,
                uds_tx_id=spec.uds_tx_id,
                uds_rx_id=spec.uds_rx_id,
                ident=ident,
                via_gateway=False,
                gateway_channel=None,
                bridge_available=False,
                in_fbl=in_fbl,
                capabilities=("uds", "memory", "dtc", "terminal"),
            )
        return DiscoveredEcu(
            kind="mrr",
            diag_addr=spec.diag_addr,
            uds_tx_id=spec.uds_tx_id,
            uds_rx_id=spec.uds_rx_id,
            ident=ident,
            via_gateway=False,
            gateway_channel=None,
            bridge_available=False,
            in_fbl=in_fbl,
            memory_unavailable_reason=tr("can.ecus.29_bit_mrrevo14f_xcp_operations_0x1bfeba00_01"),
            capabilities=("uds", "dtc", "terminal"),
        )
    if spec.kind == "ars4b":
        if via_gateway:
            if gateway_bridge_capable:
                ars_caps: tuple[str, ...] = ("uds", "memory", "bridge_memory", "dtc", "terminal")
                ars_mem_err: str | None = None
            else:
                ars_caps = ("uds", "dtc", "terminal")
                ars_mem_err = tr("can.ecus.reading_memory_cp_swap_state_ika_gfa")
            return DiscoveredEcu(
                kind="ars4b",
                diag_addr=spec.diag_addr,
                uds_tx_id=spec.uds_tx_id,
                uds_rx_id=spec.uds_rx_id,
                ident=ident,
                via_gateway=True,
                gateway_channel=spec.gateway_channel,
                bridge_available=gateway_bridge_capable,
                in_fbl=in_fbl,
                memory_unavailable_reason=ars_mem_err,
                capabilities=ars_caps,
            )
        if raw_ok:
            return DiscoveredEcu(
                kind="ars4b",
                diag_addr=spec.diag_addr,
                uds_tx_id=spec.uds_tx_id,
                uds_rx_id=spec.uds_rx_id,
                ident=ident,
                via_gateway=False,
                gateway_channel=None,
                bridge_available=False,
                in_fbl=in_fbl,
                capabilities=("uds", "memory", "dtc", "terminal"),
            )
        return DiscoveredEcu(
            kind="ars4b",
            diag_addr=spec.diag_addr,
            uds_tx_id=spec.uds_tx_id,
            uds_rx_id=spec.uds_rx_id,
            ident=ident,
            via_gateway=False,
            gateway_channel=None,
            bridge_available=False,
            in_fbl=in_fbl,
            memory_unavailable_reason=tr("can.ecus.29_bit_continental_ars4b_xcp_operations_0x1bfeba00"),
            capabilities=("uds", "dtc", "terminal"),
        )

    if spec.kind == "elv":
        from contitool.core.elv_spc import ELV_VARIANT_SPC560D, elv_spc_detect_variant

        is_spc_elv = elv_spc_detect_variant(ident).get("variant") == ELV_VARIANT_SPC560D
        if via_gateway:
            if gateway_bridge_capable:
                elv_caps: tuple[str, ...] = ("uds", "memory", "bridge_memory", "dtc", "terminal")
                elv_mem_err: str | None = None
            else:
                elv_caps = ("uds", "dtc", "terminal")
                elv_mem_err = tr(
                    "can.ecus.reading_64_kb_elv_data_flash_29"
                    if is_spc_elv
                    else "can.ecus.reading_32_kb_elv_data_flash_29"
                )
            return DiscoveredEcu(
                kind="elv",
                diag_addr=spec.diag_addr,
                uds_tx_id=spec.uds_tx_id,
                uds_rx_id=spec.uds_rx_id,
                ident=ident,
                via_gateway=True,
                gateway_channel=spec.gateway_channel,
                bridge_available=gateway_bridge_capable,
                in_fbl=in_fbl,
                memory_unavailable_reason=elv_mem_err,
                capabilities=elv_caps,
            )
        if raw_ok:
            return DiscoveredEcu(
                kind="elv",
                diag_addr=spec.diag_addr,
                uds_tx_id=spec.uds_tx_id,
                uds_rx_id=spec.uds_rx_id,
                ident=ident,
                via_gateway=False,
                gateway_channel=None,
                bridge_available=False,
                in_fbl=in_fbl,
                capabilities=("uds", "memory", "dtc", "terminal"),
            )
        return DiscoveredEcu(
            kind="elv",
            diag_addr=spec.diag_addr,
            uds_tx_id=spec.uds_tx_id,
            uds_rx_id=spec.uds_rx_id,
            ident=ident,
            via_gateway=False,
            gateway_channel=None,
            bridge_available=False,
            in_fbl=in_fbl,
            memory_unavailable_reason=tr(
                "can.ecus.reading_64_kb_elv_data_flash_29_2"
                if is_spc_elv
                else "can.ecus.reading_32_kb_elv_data_flash_29_2"
            ),
            capabilities=("uds", "dtc", "terminal"),
        )

    if spec.kind == "rvc":
        from contitool.core.rvc import is_areaview, rvc_can_dump

        memory = gateway_bridge_capable if via_gateway else raw_ok
        extra = (("memory", "bridge_memory") if via_gateway else ("memory",)) if memory else ()
        part = next((str(item.get("value") or "") for item in ident if item.get("did") == "F187"), "")
        if is_areaview(part):
            memory, extra = False, ()
        if memory and rvc_can_dump(part):
            extra += ("dump",)  # stays when the software is unknown
        return DiscoveredEcu(
            kind="rvc",
            diag_addr=spec.diag_addr,
            uds_tx_id=spec.uds_tx_id,
            uds_rx_id=spec.uds_rx_id,
            ident=ident,
            via_gateway=via_gateway,
            gateway_channel=spec.gateway_channel if via_gateway else None,
            bridge_available=via_gateway and gateway_bridge_capable,
            in_fbl=in_fbl,
            memory_unavailable_reason=None if memory else tr("can.rvc.uds_only"),
            capabilities=("uds",) if is_areaview(part) else ("uds", *extra, "dtc", "terminal"),
        )

    # Any future UDS-only / planned ECU
    return DiscoveredEcu(
        kind=spec.kind,
        diag_addr=spec.diag_addr,
        uds_tx_id=spec.uds_tx_id,
        uds_rx_id=spec.uds_rx_id,
        ident=ident,
        via_gateway=via_gateway,
        gateway_channel=spec.gateway_channel if via_gateway else None,
        bridge_available=False,
        in_fbl=in_fbl,
        memory_unavailable_reason=tr("can.ecus.uds_identification_dtc_read_clear_can_terminal"),
        capabilities=("uds", "dtc", "terminal"),
    )


def can_scan_bus(
    port: str,
    *,
    interface: str = "slcan",
    target_kind: str | None = None,
    targets: tuple[str, ...] | list[str] | None = None,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> BusScanResult:
    """Scan the CAN bus for a J533 gateway and all supported/recognized control units.

    - If `target_kind` is `None` / `"all"`, probes `19` J533 first, then all registered slave ECUs (`17`, `09`)
      either routed behind the gateway (`topology="gateway"`) or directly on the CAN bus (`topology="direct"`).
    - If `target_kind` is `"j533"`, probes only `19` J533 (`0x710/0x77A`).
    - If `target_kind` is a specific slave (`"fpke"` or `"bcm"`), performs a quick gateway presence check on
      `0x710/0x77A` so Level-2 RAM-Bridge routing is detected automatically when connected via Diagnosis CAN,
      and otherwise probes the target directly on CAN (`topology="direct"`).
    """
    from contitool.can.fpke import close_active_fpke_link, open_or_reuse_fpke_link
    from contitool.can.workflows import (
        _j2534_wrapper_bus,
        _j2534_wrapper_problem,
        _can_send_direct_wake,
        _probe_bcm_uds_with_wake,
        _probe_elv_uds_with_wake,
        _probe_fpke_uds_with_wake,
    )

    if bus is None:
        close_active_fpke_link()

    norm_target = (target_kind or "").strip().lower()
    if norm_target in ("", "all"):
        norm_target = ""
    if targets is not None:
        wanted = tuple(dict.fromkeys(t.strip().lower() for t in targets))
    elif norm_target:
        wanted = (norm_target,)
    else:
        wanted = tuple(s.kind for s in ECU_SPECS)

    for k in wanted:
        if k not in ECU_SPEC_BY_KIND:
            raise ValueError(f"Unknown scan target ECU: {k!r}")

    ecus: list[DiscoveredEcu] = []
    gateway: DiscoveredEcu | None = None
    topology = "none"
    gw_bridge_capable = False
    bridge_adapter_ok = False
    adapter_warning: str | None = None
    scan_notes: list[str] = []
    keep_direct_fpke_alive = False

    seen_slave_tx: set[int] = set()
    slave_targets: list[EcuSpec] = []
    for k in wanted:
        sp = ECU_SPEC_BY_KIND[k]
        if not sp.is_gateway and sp.uds_tx_id not in seen_slave_tx:
            seen_slave_tx.add(sp.uds_tx_id)
            slave_targets.append(sp)
    probe_gateway = ("j533" in wanted) or bool(slave_targets)
    explicit_slave_only = ("j533" not in wanted) and bool(slave_targets)
    total_steps = (1 if (probe_gateway and not explicit_slave_only) else 0) + len(slave_targets)
    step = 0

    with J533CanLink(port, interface=interface, bus=bus) as link:
        if link.interface == "dpdu" and callable(getattr(link.bus, "describe", None)):
            reporter.info(tr("common.d_pdu_module") + link.bus.describe())
            if (wrapped := _j2534_wrapper_bus(link)) is not None:
                adapter_warning = _j2534_wrapper_problem(wrapped)
                reporter.warning(adapter_warning)

        # 1. Probe J533 Gateway (19, 0x710 -> 0x77A)
        if probe_gateway:
            if not explicit_slave_only:
                step += 1
                reporter.step(step, total_steps, tr("can.ecus.probing_j533_gateway_19_0x710_0x77a"))
            gw_timeout = (
                (0.75 if interface == "dpdu" else 0.55)
                if (explicit_slave_only and bus is None)
                else (0.45 if bus is not None else 1.0)
            )
            gw_ok, gw_fbl = _probe_uds_1003(link, 0x710, 0x77A, timeout=gw_timeout)
            if gw_ok:
                topology = "gateway"
                gateway = _build_gateway_ecu(link, gw_fbl, reporter)
                ecus.append(gateway)
                bridge_adapter_ok = (
                    bridge_bus_ok(interface, link.bus)
                    if (bus is None or hasattr(link.bus, "every_id_raw"))
                    else True
                )
                gw_bridge_capable = (gateway.unsupported is None) and (not gateway.in_fbl) and bridge_adapter_ok
                reporter.info(
                    tr(
                        "can.ecus.found_gateway_19_part_number_sw_version",
                        part_number=gateway.part_number,
                        sw_version=(tr(
                            "can.ecus.sw_sw_version",
                            sw_version=gateway.sw_version,
                        ) if gateway.sw_version else ''),
                        in_fbl=(tr("can.ecus.fbl_bootloader") if gateway.in_fbl else ''),
                    )
                )
                if gateway.unsupported:
                    reporter.warning(gateway.unsupported)
                elif gw_bridge_capable:
                    reporter.can_log(
                        tr(
                            "can.ecus.transparent_ram_loader_can_bridge_available_bridge",
                            bridge_bus_label=bridge_bus_label(0),
                            bridge_bus_label_2=bridge_bus_label(2),
                        )
                    )

        # 2. Scan slave ECUs (either routed through gateway or directly on bench CAN)
        if topology == "gateway":
            assert gateway is not None
            is_fixed_dpdu = bool(getattr(link.bus, "uds_only", False) or getattr(link.bus, "nonraw", None))
            has_uds_session = callable(getattr(link.bus, "uds_session", None))
            is_primed_dpdu = bool(getattr(link.bus, "_raw_needs_prime", False))
            has_dynamic_prime = callable(getattr(link.bus, "_prime_for", None))
            if not slave_targets:
                pass
            elif gateway.in_fbl:
                note = tr("can.ecus.j533_gateway_fbl_bootloader_skipping_slave_ecu")
                scan_notes.append(note)
                reporter.warning(note)
            elif is_fixed_dpdu and not has_uds_session:
                note = tr("can.ecus.d_pdu_adapter_opened_fixed_links_only")
                scan_notes.append(note)
                reporter.warning(note)
            elif is_primed_dpdu and not has_dynamic_prime:
                note = tr("can.ecus.vnci_vas_6154_needs_can1_primed_via")
                scan_notes.append(note)
                reporter.warning(note)
            else:
                from contitool.can.dpdu import PRIME_PAIRS

                uds_driver_refused = False
                for spec in slave_targets:
                    reporter.check_cancelled()
                    if getattr(link.bus, "spent", False):
                        break
                    step += 1
                    reporter.step(
                        step,
                        total_steps,
                        tr(
                            "can.ecus.probing_via_gateway_short_name_diag_addr",
                            short_name=spec.short_name,
                            diag_addr=spec.diag_addr,
                            uds_tx_id=f'{spec.uds_tx_id:03X}',
                            uds_rx_id=f'{spec.uds_rx_id:03X}',
                        ),
                    )
                    if is_fixed_dpdu:
                        link.UDS_TX_ID = spec.uds_tx_id
                        link.UDS_RX_ID = spec.uds_rx_id
                        if spec.uds_tx_id == 0x70E or spec.uds_rx_id == 0x778:
                            link.UDS_FC_PAD = 0xAA
                        elif spec.uds_tx_id == 0x731 or spec.uds_rx_id == 0x79B:
                            link.UDS_FC_PAD = 0x55
                        else:
                            link.UDS_FC_PAD = J533CanLink.UDS_FC_PAD
                        with link.uds_session() as hw_uds:
                            if not hw_uds:
                                refusal = str(getattr(link.bus, "uds_refusal", "") or "")
                                if refusal and not refusal.startswith("3E 00"):
                                    uds_driver_refused = True
                                continue
                            ok_s, fbl_s, _fault = _probe_uds_1003_detailed(
                                link,
                                spec.uds_tx_id,
                                spec.uds_rx_id,
                                timeout=0.35 if bus is not None else 0.55,
                            )
                            if not ok_s:
                                continue
                            ident = _read_ident_dids(link, reporter=reporter)
                    else:
                        if is_primed_dpdu and spec.uds_tx_id not in PRIME_PAIRS:
                            continue
                        probe_timeout = 0.20 if bus is not None else 0.55
                        t0 = time.monotonic()
                        ok_s, fbl_s, transport_fault = _probe_uds_1003_detailed(
                            link,
                            spec.uds_tx_id,
                            spec.uds_rx_id,
                            timeout=probe_timeout,
                        )
                        elapsed = time.monotonic() - t0
                        if (
                            not ok_s
                            and not transport_fault
                            and not getattr(link.bus, "spent", False)
                            and elapsed <= probe_timeout + 0.45
                        ):
                            # Brief 2nd attempt for sleeping slave ECUs behind J533 woken by the first routed probe
                            reporter.check_cancelled()
                            if bus is None:
                                time.sleep(0.15)
                            ok_s, fbl_s, _fault = _probe_uds_1003_detailed(
                                link,
                                spec.uds_tx_id,
                                spec.uds_rx_id,
                                timeout=0.15 if bus is not None else 0.55,
                            )
                        if not ok_s:
                            continue
                        ident = _read_ident_dids(link, reporter=reporter)
                    ecu = _build_slave_ecu(
                        spec,
                        ident,
                        via_gateway=True,
                        gateway_bridge_capable=gw_bridge_capable,
                        interface=interface,
                        bus_injected=(bus is not None),
                        in_fbl=fbl_s,
                        bridge_adapter_ok=bridge_adapter_ok,
                    )
                    ecus.append(ecu)
                    reporter.info(
                        tr(
                            "can.ecus.found_ecu_diag_addr_part_number_sw",
                            diag_addr=ecu.diag_addr,
                            part_number=ecu.part_number,
                            sw_version=(tr(
                                "can.ecus.sw_sw_version",
                                sw_version=ecu.sw_version,
                            ) if ecu.sw_version else ''),
                            access_summary=ecu.access_summary,
                        )
                    )
                    if ecu.support_warning:
                        reporter.warning(ecu.support_warning)
                    if (
                        explicit_slave_only
                        and ecu.memory_unavailable_reason
                        and ecu.memory_unavailable_reason != ecu.support_warning
                        and not ecu.can_read_memory
                    ):
                        reporter.warning(ecu.memory_unavailable_reason)
                if is_fixed_dpdu and uds_driver_refused and not any(not e.spec.is_gateway for e in ecus):
                    note = tr("can.ecus.d_pdu_adapter_opened_fixed_links_only")
                    scan_notes.append(note)
                    reporter.warning(note)
        else:
            # Direct CAN topology (no gateway answered on 0x710/0x77A)
            direct_raw_ok = (
                bridge_bus_ok(interface, link.bus)
                if (bus is None or hasattr(link.bus, "every_id_raw"))
                else True
            )
            for spec in slave_targets:
                reporter.check_cancelled()
                step += 1
                reporter.step(
                    step,
                    total_steps,
                    tr(
                        "can.ecus.direct_probe_short_name_diag_addr_0x",
                        short_name=spec.short_name,
                        diag_addr=spec.diag_addr,
                        uds_tx_id=f'{spec.uds_tx_id:03X}',
                        uds_rx_id=f'{spec.uds_rx_id:03X}',
                    ),
                )
                if spec.kind in ("fpke", "kombi"):
                    ok_s, fbl_s = _probe_fpke_uds_with_wake(link, bus=bus, interface=interface, reporter=reporter)
                    ka_direct = bus is None and (direct_raw_ok or interface == "j2534")
                elif spec.kind == "bcm":
                    ok_s, fbl_s = _probe_bcm_uds_with_wake(link, bus=bus, interface=interface, reporter=reporter)
                    ka_direct = False
                elif spec.kind == "elv":
                    ok_s, fbl_s = _probe_elv_uds_with_wake(link, bus=bus, interface=interface, reporter=reporter)
                    ka_direct = False
                elif spec.kind == "rvc":
                    from contitool.can.rvc import probe_rvc_with_wake

                    ok_s, fbl_s = probe_rvc_with_wake(
                        link, may_wake=target_kind == "rvc" and _can_send_direct_wake(link, interface, bus=bus)
                    )
                    ka_direct = False
                else:
                    ok_s, fbl_s = _probe_uds_1003(
                        link,
                        spec.uds_tx_id,
                        spec.uds_rx_id,
                        timeout=0.35 if bus is not None else 0.7,
                    )
                    ka_direct = False
                if not ok_s:
                    continue
                topology = "direct"
                ident = _read_ident_dids(link, keepalive_direct_fpke=ka_direct, reporter=reporter)
                ecu = _build_slave_ecu(
                    spec,
                    ident,
                    via_gateway=False,
                    gateway_bridge_capable=False,
                    interface=interface,
                    bus_injected=(bus is not None),
                    in_fbl=fbl_s,
                    bridge_adapter_ok=direct_raw_ok,
                )
                if spec.kind == "elv":
                    ecu.uds_tx_id = link.UDS_TX_ID
                    ecu.uds_rx_id = link.UDS_RX_ID
                ecus.append(ecu)
                if ka_direct and (
                    (ecu.kind == "kombi")
                    or (ecu.kind == "fpke" and interface in BRIDGE_NATIVE_INTERFACES)
                ):
                    keep_direct_fpke_alive = True
                reporter.info(
                    tr(
                        "can.ecus.found_ecu_diag_addr_part_number_sw",
                        diag_addr=ecu.diag_addr,
                        part_number=ecu.part_number,
                        sw_version=(tr(
                            "can.ecus.sw_sw_version",
                            sw_version=ecu.sw_version,
                        ) if ecu.sw_version else ''),
                        access_summary=ecu.access_summary,
                    )
                )
                if ecu.support_warning:
                    reporter.warning(ecu.support_warning)

        ext29_ecus = [e for e in ecus if e.kind in ("bcm", "mrr", "ars4b", "elv", "rvc") and e.can_read_memory]
        if interface == "dpdu" and ext29_ecus:
            names = ", ".join(f"[{e.diag_addr}] {e.spec.short_name}" for e in ext29_ecus)
            note = tr("can.ecus.warning_sending_29_bit_extended_can_frames", names=names)
            scan_notes.append(note)
            reporter.warning(note)

    if keep_direct_fpke_alive and len(ecus) == 1 and ecus[0].kind in ("fpke", "kombi"):
        with contextlib.suppress(Exception):
            fpke_link = open_or_reuse_fpke_link(port, interface=interface, ecu_kind=ecus[0].kind)
            fpke_link.start_keepalive()

    wanted_addrs = {ECU_SPEC_BY_KIND[k].diag_addr for k in wanted}
    if explicit_slave_only and topology == "gateway" and not any(e.kind in wanted or e.diag_addr in wanted_addrs for e in ecus):
        target_labels = ", ".join(
            f"[{ECU_SPEC_BY_KIND[k].diag_addr}] {ECU_SPEC_BY_KIND[k].short_name} (0x{ECU_SPEC_BY_KIND[k].uds_tx_id:03X})"
            for k in wanted
        )
        if gateway is not None and gateway.in_fbl:
            raise RuntimeError(
                tr(
                    "can.ecus.j533_gateway_19_part_number_fbl_bootloader",
                    part_number=gateway.part_number,
                    target_labels=target_labels,
                )
            )
        if scan_notes:
            raise RuntimeError(scan_notes[-1])
        wants_ext = all(ECU_SPEC_BY_KIND[k].gateway_channel == 2 for k in wanted)
        wants_komfort = all(ECU_SPEC_BY_KIND[k].gateway_channel == 0 for k in wanted)
        if wants_ext:
            bus_hint = tr("can.ecus.gateway_extended_can_bus_t20_pin_7")
        elif wants_komfort:
            bus_hint = tr("can.ecus.gateway_komfort_can_bus_t20_pin_5")
        else:
            bus_hint = tr("can.ecus.gateway_sub_bus_komfort_can_ch0_t20")
        raise RuntimeError(
            tr(
                "can.ecus.j533_gateway_19_gateway_answered_but_target",
                gateway=gateway.part_number if gateway else '0x710',
                target_labels=target_labels,
                bus_hint=bus_hint,
            )
        )

    if not ecus:
        probed_str = ", ".join(
            f"{ECU_SPEC_BY_KIND[k].diag_addr} {ECU_SPEC_BY_KIND[k].short_name} 0x{ECU_SPEC_BY_KIND[k].uds_tx_id:03X}"
            for k in wanted
        )
        raise RuntimeError(
            tr("can.ecus.no_ecu_answered_can_probed_probed_str", probed_str=probed_str)
        )

    return BusScanResult(
        topology=topology,
        ecus=ecus,
        port=port,
        interface=interface,
        gateway=gateway,
        gateway_bridge_capable=gw_bridge_capable,
        adapter_warning=adapter_warning,
        scan_notes=scan_notes,
        scanned_targets=wanted,
    )


def _wake_direct_fpke_once(link: J533CanLink) -> None:
    from contitool.can.fpke import FPKE_KEEPALIVE_PATTERN

    for arb_id, ka_data in FPKE_KEEPALIVE_PATTERN:
        with contextlib.suppress(Exception):
            link.send_frame(arb_id, ka_data)


def _wake_direct_elv_once(link: J533CanLink) -> None:
    from contitool.can.workflows import _send_elv_nm_wake

    _send_elv_nm_wake(link)
    with contextlib.suppress(Exception):
        link.drain_rx(quick=True)


def can_uds_read_dtc(
    port: str,
    tx_id: int,
    rx_id: int,
    *,
    interface: str = "slcan",
    ecu_kind: str = "generic",
    via_gateway: bool = False,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Read fault codes (`UDS 19 02 FF`) from any ECU at `(tx_id -> rx_id)` over Diagnosis or direct CAN."""
    from contitool.can.workflows import _can_send_direct_wake
    from contitool.core import dtc as dtc_mod

    with J533CanLink(port, interface=interface, bus=bus) as link:
        link.UDS_TX_ID = tx_id
        link.UDS_RX_ID = rx_id
        if tx_id == 0x70E or rx_id == 0x778 or ecu_kind == "bcm":
            link.UDS_FC_PAD = 0xAA
        elif tx_id in (0x731, 0x17FC0231) or rx_id in (0x79B, 0x17FE0231) or ecu_kind == "elv":
            link.UDS_FC_PAD = 0x55
        reporter.step(1, 1, tr(
            "can.ecus.reading_dtcs_0x_tx_id_0x_rx",
            tx_id=f'{tx_id:03X}',
            rx_id=f'{rx_id:03X}',
        ))
        if ecu_kind in ("fpke", "kombi") and not via_gateway and bus is None and interface in BRIDGE_NATIVE_INTERFACES:
            _wake_direct_fpke_once(link)
        elif (
            (ecu_kind == "elv" or tx_id in (0x731, 0x17FC0231))
            and not via_gateway
            and _can_send_direct_wake(link, interface, bus=bus)
        ):
            _wake_direct_elv_once(link)
        use_hw_session = (
            bool(getattr(link.bus, "uds_only", False) or getattr(link.bus, "nonraw", None))
            and (tx_id, rx_id) != (0x710, 0x77A)
            and callable(getattr(link.bus, "uds_session", None))
        )
        with (link.uds_session() if use_hw_session else contextlib.nullcontext(True)) as hw_active:
            if use_hw_session and not hw_active:
                raise TimeoutError(
                    tr("can.ecus.ecu_0x_tx_id_0x_rx_id", tx_id=f'{tx_id:03X}', rx_id=f'{rx_id:03X}')
                )
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
            resp = link.request_uds(b"\x19\x02\xff", 0x59, timeout=3.0)

    if not dtc_mod.is_dtc_list_response(resp):
        raise UnexpectedUdsResponse(tr("can.ecus.incomplete_dtc_response"))
    active_dtcs: list[dict[str, Any]] = []
    stored_dtcs: list[dict[str, Any]] = []
    untested = 0
    for off in range(3, len(resp) - 3, 4):
        code = int.from_bytes(resp[off : off + 3], "big")
        status = resp[off + 3]
        grp = dtc_mod.group(status)
        if grp == "untested":
            untested += 1
            continue
        if ecu_kind == "j533":
            disp, desc = dtc_mod.describe(code)
        elif ecu_kind in ("fpke", "kombi"):
            disp, desc = dtc_mod.describe_fpke(code)
        elif ecu_kind == "bcm":
            disp, desc = dtc_mod.describe_bcm(code)
        elif ecu_kind == "mrr":
            disp, desc = dtc_mod.describe_mrr(code)
        elif ecu_kind == "ars4b":
            disp, desc = dtc_mod.describe_ars4b(code)
        elif ecu_kind == "elv":
            disp, desc = dtc_mod.describe_elv(code)
        else:
            disp, desc = f"0x{code:06X}", tr("can.ecus.uds_fault_code")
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

    dtcs = active_dtcs + stored_dtcs
    if dtcs:
        reporter.info(
            tr(
                "can.ecus.found_dtcs_count_fault_s_active_dtcs",
                dtcs_count=len(dtcs),
                active_dtcs_count=len(active_dtcs),
                stored_dtcs_count=len(stored_dtcs),
            )
        )
        for d in dtcs:
            reporter.info(f"  [{tr("common.active") if d['active'] else tr("common.stored")}] {d['display']} — {d['description']}")
    else:
        reporter.info(tr("can.ecus.no_trouble_codes_stored_ecu"))
    return {
        "tx_id": f"0x{tx_id:03X}",
        "rx_id": f"0x{rx_id:03X}",
        "dtcs": dtcs,
        "active_count": len(active_dtcs),
        "stored_count": len(stored_dtcs),
        "untested_count": untested,
    }


def can_uds_clear_dtc(
    port: str,
    tx_id: int,
    rx_id: int,
    *,
    interface: str = "slcan",
    ecu_kind: str = "generic",
    via_gateway: bool = False,
    bus: Any | None = None,
    reporter: OperationReporter = NULL_REPORTER,
) -> dict[str, Any]:
    """Clear fault codes (`UDS 14 FF FF FF`) on any ECU at `(tx_id -> rx_id)`."""
    from contitool.can.workflows import _can_send_direct_wake

    with J533CanLink(port, interface=interface, bus=bus) as link:
        link.UDS_TX_ID = tx_id
        link.UDS_RX_ID = rx_id
        if tx_id == 0x70E or rx_id == 0x778 or ecu_kind == "bcm":
            link.UDS_FC_PAD = 0xAA
        elif tx_id in (0x731, 0x17FC0231) or rx_id in (0x79B, 0x17FE0231) or ecu_kind == "elv":
            link.UDS_FC_PAD = 0x55
        reporter.step(1, 1, tr(
            "can.ecus.clearing_dtcs_0x_tx_id_0x_rx",
            tx_id=f'{tx_id:03X}',
            rx_id=f'{rx_id:03X}',
        ))
        if ecu_kind in ("fpke", "kombi") and not via_gateway and bus is None and interface in BRIDGE_NATIVE_INTERFACES:
            _wake_direct_fpke_once(link)
        elif (
            (ecu_kind == "elv" or tx_id in (0x731, 0x17FC0231))
            and not via_gateway
            and _can_send_direct_wake(link, interface, bus=bus)
        ):
            _wake_direct_elv_once(link)
        use_hw_session = (
            bool(getattr(link.bus, "uds_only", False) or getattr(link.bus, "nonraw", None))
            and (tx_id, rx_id) != (0x710, 0x77A)
            and callable(getattr(link.bus, "uds_session", None))
        )
        with (link.uds_session() if use_hw_session else contextlib.nullcontext(True)) as hw_active:
            if use_hw_session and not hw_active:
                raise TimeoutError(
                    tr("can.ecus.ecu_0x_tx_id_0x_rx_id", tx_id=f'{tx_id:03X}', rx_id=f'{rx_id:03X}')
                )
            with contextlib.suppress(Exception):
                link.request_uds(b"\x10\x03", 0x50, timeout=1.5)
            link.request_uds(b"\x14\xff\xff\xff", 0x54, timeout=3.0)
    msg = tr("common.fault_codes_cleared")
    reporter.success(msg)
    return {"ok": True, "tx_id": f"0x{tx_id:03X}", "rx_id": f"0x{rx_id:03X}", "summary": msg}
