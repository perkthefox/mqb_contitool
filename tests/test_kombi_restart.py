"""A cluster that is still unlocked when ContiTool starts again, with its staging buffer at an unknown address."""

from __future__ import annotations

import struct

import pytest
from test_kombi import _build_synthetic_kombi_records, _FakeKombiCanLink

from contitool.can import kombi
from contitool.can.kombi import KOMBI_KNOWN_STAGING_ADDRS, kombi_read_all_eel_in_session
from contitool.core.kombi import KOMBI_RAM_STAGING_ADDR

UNKNOWN = 0xFEDD1848


class _UnlockedCluster(_FakeKombiCanLink):
    def __init__(self, staging: int) -> None:
        super().__init__(_build_synthetic_kombi_records())
        self.staging, self.sl_level, self.scanned = staging, 7, 0

    def uds_request(self, req: bytes, timeout: float = 2.0) -> bytes:
        if req == bytes.fromhex("2efd110800"):
            return bytes.fromhex("7f2e33")  # as the real cluster at SL 7
        if req == bytes.fromhex("2efd110a00"):
            self.ram_staging[:20] = self.records[0x0063][0x02:0x16]
            return bytes.fromhex("6efd110106")
        if req[:2] == b"\x23\x44" and len(req) == 10:
            addr, size = struct.unpack(">II", req[2:])
            if 0xFEDD0000 <= addr < 0xFEDE0000 and size in (20, 500, *range(8, 61)):
                self.scanned += size == 500
                start = addr - self.staging
                image = bytes(self.ram_staging)
                return b"\x63" + bytes(image[i] if 0 <= i < len(image) else 0 for i in range(start, start + size))
        return super().uds_request(req, timeout=timeout)


@pytest.mark.parametrize("staging", [UNKNOWN, KOMBI_RAM_STAGING_ADDR])
def test_an_already_unlocked_cluster_is_read(staging: int, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kombi, "_save_discovered_kombi_layout", lambda *_a: None)
    link = _UnlockedCluster(staging)
    dflash, logical, meta = kombi_read_all_eel_in_session(link)
    assert len(dflash) == 65536 and meta["eel_blocks_read"] == 132
    assert link.records[0x0063][0x02:0x3E] in logical
    assert bool(link.scanned) is (staging not in KOMBI_KNOWN_STAGING_ADDRS), "search only when no known address fits"


def test_a_damaged_id_is_still_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kombi, "_save_discovered_kombi_layout", lambda *_a: None)
    link = _UnlockedCluster(UNKNOWN)
    record = bytearray(link.records[0x0063])
    record[0x05] ^= 1
    link.records[0x0063] = bytes(record)
    with pytest.raises(RuntimeError):
        kombi_read_all_eel_in_session(link)
