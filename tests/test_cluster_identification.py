"""Address 17 identification only. No driver, security session or memory access."""

from __future__ import annotations

import pytest

from contitool.can.ecus import ECU_SPEC_BY_KIND, _build_slave_ecu
from contitool.core.fpke import fpke_support_info, is_fpke_ident
from contitool.core.kombi import get_kombi_sw_profile, is_kombi_ident, kombi_support_info

# Product identifiers only. No customer data or capture from the diagnostic archive.
_PASSPORT = {
    "F187": "3G0920791D",
    "F191": "3G0920791B",
    "F189": "4191",
    "F197": "KOMBI",
    "F19E": "EV_DashBoardVDDMQBAB",
}


def _dids(fields: dict[str, str]) -> list[dict[str, str]]:
    return [{"did": did, "value": value} for did, value in fields.items()]


def test_passat_4191_identification_is_not_a_claim_of_verified_hardware() -> None:
    ident = _dids(_PASSPORT)
    assert is_kombi_ident(ident)
    assert not is_fpke_ident(ident)
    assert is_kombi_ident(_PASSPORT)
    assert is_kombi_ident(
        {"part_number": "3g0 920 791 d", "sw_version": " 4191 ", "asam_odx": "ev_dashboardvddmqbab"}
    )
    support = kombi_support_info(ident)
    assert support["verified"] is False
    assert "3G0920791D" in support["warning"] and "4191" in support["warning"]


@pytest.mark.parametrize("requested", ["fpke", "kombi"])
@pytest.mark.parametrize("via_gateway", [False, True])
def test_passat_family_and_warning_reach_the_identification_dialog(requested: str, via_gateway: bool) -> None:
    ident = _dids(_PASSPORT)
    ecu = _build_slave_ecu(
        ECU_SPEC_BY_KIND[requested],
        ident,
        via_gateway=via_gateway,
        gateway_bridge_capable=via_gateway,
        interface="fake",
        bus_injected=True,
        in_fbl=False,
    )
    result = ecu.to_ident_dict()
    assert result["ecu_kind"] == "kombi"
    assert result["officially_supported"] is False
    assert result["support_warning"] == kombi_support_info(ident)["warning"]
    assert result["ident"] == ident
    assert result["via_gateway"] is via_gateway


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("F187", "5E0920790A"),
        ("F191", "5E0920790A"),
        ("F189", "1703"),
        ("F189", ""),
        ("F197", "FPK_E"),
        ("F197", "VISTEON"),
        ("F19E", "EV_DashBoardVDDMQBA0"),
        ("F19E", "EV_DashBoardFPKContinentMQBAB"),
        ("F19E", ""),
    ],
)
def test_incomplete_or_conflicting_identity_does_not_override_the_family_hint(field: str, value: str) -> None:
    assert not is_kombi_ident(_dids({**_PASSPORT, field: value}))


@pytest.mark.parametrize(
    ("part_number", "sw_version", "expected_verified"),
    [
        ("3G0920791C", "3196", True),
        ("3G0920791C", "3197", True),
        ("3G0920798A", "4191", True),
        ("5NA920791B", "3195", True),
        ("5NA920791A", "4191", True),
        ("5G1920791", "2180", True),
        ("5G1920795A", "4191", True),
        ("5G1920795B", "4191", True),
        ("5G1920794", "3195", False),
        ("3V0920941", "6422", True),
    ],
)
def test_aid12_and_superb_v850e2_clusters_route_to_kombi_sl7(
    part_number: str,
    sw_version: str,
    expected_verified: bool,
) -> None:
    ident = _dids(
        {
            "F187": part_number,
            "F191": part_number,
            "F189": sw_version,
            "F197": "KOMBI",
            "F19E": "EV_DashBoardVDDMQBAB",
        }
    )
    assert is_kombi_ident(ident)
    assert not is_fpke_ident(ident)
    sup = kombi_support_info(ident)
    assert sup["verified"] is expected_verified
    prof = get_kombi_sw_profile(sw_version=sw_version, part_number=part_number)
    assert prof["sa1_delta"] == 0x4E87


def test_fpk_basic_920320_reports_dedicated_platform_warning() -> None:
    ident = _dids(
        {
            "F187": "6F0920320B",
            "F191": "6F0920320B",
            "F189": "6170",
            "F197": "KOMBI",
            "F19E": "EV_DashBoardVDDMQBA0",
        }
    )
    assert not is_kombi_ident(ident)
    assert is_fpke_ident(ident)
    sup = fpke_support_info(ident)
    assert sup["verified"] is False
    assert sup["fpk_basic_entry"] is True
    assert sup["warning"] is not None
    assert "6F0920320B" in sup["warning"]
