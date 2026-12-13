"""Address 17 identification only. No driver, security session or memory access."""

from __future__ import annotations

import pytest

from contitool.can.ecus import ECU_SPEC_BY_KIND, _build_slave_ecu
from contitool.core.fpke import is_fpke_ident
from contitool.core.kombi import is_kombi_ident, kombi_support_info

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
        ("F187", "3G0920791C"),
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
