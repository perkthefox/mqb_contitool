"""The KSCHUTZ key-load site is found in builds that place the callback at 0x0009xxxx (SW 6383, e-Golf)."""

from __future__ import annotations

import pytest

from contitool.core.analyzer import find_kschutz_hook_sites


def _site(bank: int) -> bytes:
    return bytes.fromhex("21065cd3dffe0187110062 82da0d01f0 207e4000 3006c84f".replace(" ", "")) + bytes([bank]) + b"\x00\x8c\x7b"


@pytest.mark.parametrize("bank", [0x08, 0x09])
def test_site_found_once_at_the_key_load_instruction(bank: int) -> None:
    app = b"\xff" * 0x100 + _site(bank) + b"\xff" * 0x100
    hits = find_kschutz_hook_sites(app)
    assert hits == [0x110]
    assert app[hits[0] : hits[0] + 4] == b"\x20\x7e\x40\x00"


def test_other_address_banks_are_not_taken_for_the_site() -> None:
    assert find_kschutz_hook_sites(_site(0xFE)) == []
