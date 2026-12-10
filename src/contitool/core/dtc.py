"""Gateway trouble codes: ODIS display code and description for a UDS DTC, and what its status byte means."""

from __future__ import annotations

from contitool.core.dtc_ars4b import ARS4B_DTCS
from contitool.core.dtc_bcm import BCM_DTCS
from contitool.core.dtc_elv import ELV_DTCS
from contitool.core.dtc_fpke import FPKE_DTCS
from contitool.core.dtc_j533 import J533_DTCS
from contitool.core.dtc_mrr import MRR_DTCS
from contitool.i18n import tr

# ISO 14229-1 DTC status bits, as they read to a technician
_STATUS_WORDS = (
    ("активна сейчас", "active now"),  # 0 testFailed
    ("была в этом цикле", "failed this cycle"),  # 1 testFailedThisOperationCycle
    ("ожидает подтверждения", "pending"),  # 2 pendingDTC
    ("подтверждена", "confirmed"),  # 3 confirmedDTC
    ("не проверялась после стирания", "not tested since clear"),  # 4 testNotCompletedSinceLastClear
    ("была после стирания", "failed since clear"),  # 5 testFailedSinceLastClear
    ("не проверялась в этом цикле", "not tested this cycle"),  # 6 testNotCompletedThisOperationCycle
    ("запрошена лампа", "warning lamp requested"),  # 7 warningIndicatorRequested
)
_FAILED_ANY = 0x01 | 0x02 | 0x04 | 0x08 | 0x20


def sae_code(code: int) -> str:
    """Format a 24-bit UDS DTC as ISO 15031-6 / SAE J2012-DA (`P`/`C`/`B`/`U` + 6 hex digits)."""
    prefix = "PCBU"[(code >> 22) & 0x03]
    return f"{prefix}{(code >> 20) & 0x03}{(code >> 16) & 0x0F:X}{(code >> 8) & 0xFF:02X}{code & 0xFF:02X}"


def describe(code: int) -> tuple[str, str]:
    """(ODIS display code, description). Codes outside the MQB gateway table get an empty display code."""
    hit = J533_DTCS.get(code)
    if hit is None:
        return "", tr("Нет описания для этого блока", "No description for this ECU")
    display, ru, en = hit
    return display, tr(ru, en)


def describe_fpke(code: int) -> tuple[str, str]:
    """(ODIS display code, description) for Continental MQB instrument clusters (FPK / Kombi)."""
    hit = FPKE_DTCS.get(code)
    if hit is None:
        return sae_code(code), tr("Неизвестный код неисправности приборной панели", "Unknown cluster trouble code")
    display, ru, en = hit
    return display or sae_code(code), tr(ru, en)


def describe_bcm(code: int) -> tuple[str, str]:
    """(ODIS display code, description) for MQB 09 BCM / J519 (BV_CentrElectUDS)."""
    hit = BCM_DTCS.get(code)
    if hit is None:
        return sae_code(code), tr("Неизвестный код неисправности 09 BCM", "Unknown 09 BCM trouble code")
    display, ru, en = hit
    return display or sae_code(code), tr(ru, en)


def describe_mrr(code: int) -> tuple[str, str]:
    """(ODIS display code, description) for MQB 13 ACC Radar / J428 (MRRevo14F Gen1 / Gen2)."""
    hit = MRR_DTCS.get(code)
    if hit is None:
        return sae_code(code), tr("Неизвестный код неисправности 13 ACC Radar", "Unknown 13 ACC Radar trouble code")
    display, ru, en = hit
    return display or sae_code(code), tr(ru, en)


def describe_ars4b(code: int) -> tuple[str, str]:
    """(ODIS display code, description) for MQB 13 ACC Radar / J428 Continental ARS4B (2Q0 907 572)."""
    hit = ARS4B_DTCS.get(code)
    if hit is None:
        return sae_code(code), tr("Неизвестный код неисправности 13 ACC ARS4B", "Unknown 13 ACC ARS4B trouble code")
    display, ru, en = hit
    return display or sae_code(code), tr(ru, en)


def describe_elv(code: int) -> tuple[str, str]:
    """(ODIS display code, description) for MQB 2B ELV / J764 (Marquardt 3Q0 905 861)."""
    hit = ELV_DTCS.get(code)
    if hit is None:
        return sae_code(code), tr("Неизвестный код неисправности 2B ELV", "Unknown 2B ELV trouble code")
    display, ru, en = hit
    return display or sae_code(code), tr(ru, en)


def group(status: int) -> str:
    """active (failing now) | stored (failed earlier) | untested (no failure recorded — not a fault).

    `19 02 FF` also returns codes whose only bit is "not tested since clear"; those are not faults."""
    if status & 0x01:
        return "active"
    if status & _FAILED_ANY:
        return "stored"
    return "untested"


def status_text(status: int) -> str:
    return ", ".join(tr(ru, en) for bit, (ru, en) in enumerate(_STATUS_WORDS) if status & (1 << bit))
