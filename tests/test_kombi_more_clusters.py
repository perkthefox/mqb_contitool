"""Clusters read on real hardware: their staging buffers are known, so no RAM search is needed."""

from __future__ import annotations

import pytest

from contitool.can.kombi import KOMBI_KNOWN_SL7_KEY_ADDRS, KOMBI_KNOWN_STAGING_ADDRS
from contitool.core.kombi import kombi_support_info


@pytest.mark.parametrize(
    "staging",
    [
        0xFEDDC1D4,  # 3G0920798A SW 0480
        0xFEDCD7B8,  # 5GE920870 SW 2300
        0xFEDD60D8,  # 5E0920751D SW 8311
    ],
)
def test_the_staging_buffer_is_known(staging: int) -> None:
    assert staging in KOMBI_KNOWN_STAGING_ADDRS and staging + 0x28 in KOMBI_KNOWN_SL7_KEY_ADDRS


def test_3g0920798a_sw_0480_is_verified() -> None:
    info = kombi_support_info(f187="3G0920798A", f189="0480", f19e="EV_DashBoardVDDMQBAB")
    assert info["verified"] and info["warning"] is None
    assert not kombi_support_info(f187="3G0920798A", f189="0481")["verified"]
