"""Gateway trouble codes: ODIS display code and description for a UDS DTC, and what its status byte means."""

from __future__ import annotations

from contitool.core.dtc_ars4b import ARS4B_DTCS
from contitool.core.dtc_bcm import BCM_DTCS
from contitool.core.dtc_elv import ELV_DTCS
from contitool.core.dtc_fpke import FPKE_DTCS
from contitool.core.dtc_j533 import J533_DTCS
from contitool.core.dtc_mrr import MRR_DTCS
from contitool.core.dtc_rvc import RVC_DTCS
from contitool.i18n import localized, source_pair, tr

# ISO 14229-1 DTC status bits, as they read to a technician
_STATUS_WORDS = (
    source_pair("labels.core.dtc.active_now"),  # 0 testFailed
    source_pair("labels.core.dtc.failed_cycle"),  # 1 testFailedThisOperationCycle
    source_pair("labels.core.dtc.pending"),  # 2 pendingDTC
    source_pair("labels.core.dtc.confirmed"),  # 3 confirmedDTC
    source_pair("labels.core.dtc.not_tested_since_clear"),  # 4 testNotCompletedSinceLastClear
    source_pair("labels.core.dtc.failed_since_clear"),  # 5 testFailedSinceLastClear
    source_pair("labels.core.dtc.not_tested_cycle"),  # 6 testNotCompletedThisOperationCycle
    source_pair("labels.core.dtc.warning_lamp_requested"),  # 7 warningIndicatorRequested
)
_FAILED_ANY = 0x01 | 0x02 | 0x04 | 0x08 | 0x20


def is_dtc_list_response(response: bytes | None) -> bool:
    """A 19 02 result needs the echoed subfunction, mask and whole four-byte records."""
    return (
        response is not None
        and len(response) >= 3
        and response[:2] == b"\x59\x02"
        and (len(response) - 3) % 4 == 0
    )


def sae_code(code: int) -> str:
    """Format a 24-bit UDS DTC as ISO 15031-6 / SAE J2012-DA (`P`/`C`/`B`/`U` + 6 hex digits)."""
    prefix = "PCBU"[(code >> 22) & 0x03]
    return f"{prefix}{(code >> 20) & 0x03}{(code >> 16) & 0x0F:X}{(code >> 8) & 0xFF:02X}{code & 0xFF:02X}"


def describe(code: int) -> tuple[str, str]:
    """(ODIS display code, description). Codes outside the MQB gateway table get an empty display code."""
    hit = J533_DTCS.get(code)
    if hit is None:
        return "", tr("core.dtc.no_description_ecu")
    return hit[0], tr(f"dtc.j533.{code:06x}")


def describe_fpke(code: int) -> tuple[str, str]:
    """(ODIS display code, description) for Continental MQB instrument clusters (FPK / Kombi)."""
    hit = FPKE_DTCS.get(code)
    if hit is None:
        return sae_code(code), tr("core.dtc.unknown_cluster_trouble_code")
    return hit[0] or sae_code(code), tr(f"dtc.fpke.{code:06x}")


def describe_bcm(code: int) -> tuple[str, str]:
    """(ODIS display code, description) for MQB 09 BCM / J519 (BV_CentrElectUDS)."""
    hit = BCM_DTCS.get(code)
    if hit is None:
        return sae_code(code), tr("core.dtc.unknown_09_bcm_trouble_code")
    return hit[0] or sae_code(code), tr(f"dtc.bcm.{code:06x}")


def describe_mrr(code: int) -> tuple[str, str]:
    """(ODIS display code, description) for MQB 13 ACC Radar / J428 (MRRevo14F Gen1 / Gen2)."""
    hit = MRR_DTCS.get(code)
    if hit is None:
        return sae_code(code), tr("core.dtc.unknown_13_acc_radar_trouble_code")
    return hit[0] or sae_code(code), tr(f"dtc.mrr.{code:06x}")


def describe_ars4b(code: int) -> tuple[str, str]:
    """(ODIS display code, description) for MQB 13 ACC Radar / J428 Continental ARS4B (2Q0 907 572)."""
    hit = ARS4B_DTCS.get(code)
    if hit is None:
        return sae_code(code), tr("core.dtc.unknown_13_acc_ars4b_trouble_code")
    return hit[0] or sae_code(code), tr(f"dtc.ars4b.{code:06x}")


def describe_elv(code: int) -> tuple[str, str]:
    """(ODIS display code, description) for MQB 2B ELV / J764 (Marquardt 3Q0 905 861)."""
    hit = ELV_DTCS.get(code)
    if hit is None:
        return sae_code(code), tr("core.dtc.unknown_2b_elv_trouble_code")
    return hit[0] or sae_code(code), tr(f"dtc.elv.{code:06x}")


def describe_rvc(code: int) -> tuple[str, str]:
    """(ODIS display code, description) for the MQB 6C rear view camera (5Q0 980 556)."""
    hit = RVC_DTCS.get(code)
    if hit is None:
        return sae_code(code), tr("core.dtc.unknown_6c_camera_trouble_code")
    display, kind, signal = hit
    return display or sae_code(code), tr(f"core.dtc.rvc_{kind}", signal=signal)


def group(status: int) -> str:
    """active (failing now) | stored (failed earlier) | untested (no failure recorded — not a fault).

    `19 02 FF` also returns codes whose only bit is "not tested since clear"; those are not faults."""
    if status & 0x01:
        return "active"
    if status & _FAILED_ANY:
        return "stored"
    return "untested"


def status_text(status: int) -> str:
    return ", ".join(localized(ru, en) for bit, (ru, en) in enumerate(_STATUS_WORDS) if status & (1 << bit))
