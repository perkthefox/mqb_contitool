"""Continental ARS4B (2Q0 907 572) core and CAN-layer tests."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from contitool.can.ars4b import ARS4B_NVM_JOB_FIELDS, Ars4bCanLink
from contitool.core import ars4b


def _ident(**values: str) -> list[dict[str, str]]:
    return [{"did": did, "value": value} for did, value in values.items()]


# ── Detection ───────────────────────────────────────────────────────────────
def test_continental_part_number_is_ars4b() -> None:
    assert ars4b.is_ars4b_ident(_ident(F187="2Q0907572AA", F189="X390"))
    assert ars4b.is_ars4b_ident(_ident(F191="2Q0 907 572 B"))


def test_bosch_part_number_is_not_ars4b() -> None:
    assert not ars4b.is_ars4b_ident(_ident(F187="5Q0907572M", F197="MRREVO14F"))
    assert not ars4b.is_ars4b_ident(_ident(F187="3Q0907572B"))


def test_system_name_marks_continental() -> None:
    assert ars4b.is_ars4b_ident(_ident(F197="CONTI ARS410"))


def test_support_info_shape() -> None:
    for sw in ("X390", "0231", "0155", "0396", "P380"):
        sup = ars4b.ars4b_support_info(_ident(F187="2Q0907572AA", F189=sw))
        assert sup["verified"] is True and sup["warning"] is None
    unseen = ars4b.ars4b_support_info(_ident(F187="2Q0907572AA", F189="9999"))
    assert unseen["verified"] is True and unseen["warning"]
    alien = ars4b.ars4b_support_info(_ident(F187="5Q0907572M"))
    assert alien["verified"] is False and alien["tone"] == "error"


# ── Keys ────────────────────────────────────────────────────────────────────
def test_application_security_key() -> None:
    assert ars4b.app_security_key(0x11223344) == 0x112281CB


def test_vfbl_xcp_key() -> None:
    assert ars4b.vfbl_xcp_key(0x11223344) == 0x2354679B


def test_sa2_key_matches_the_reference_implementation() -> None:
    assert ars4b.vfbl_sa2_key(0x12345678) == 0x0AC65D52
    assert ars4b.vfbl_sa2_key(0) == ars4b.vfbl_sa2_key(0x00000000)


# ── Image CRC and patching ──────────────────────────────────────────────────
def _stock_image() -> bytearray:
    """Synthetic application image: patch sites in their stock state and a valid block descriptor."""
    image = bytearray(b"\xff" * 0x130000)
    for site in ars4b.ARS4B_APP_PATCH_SITES:
        off = ars4b.app_offset(site.va)
        image[off : off + len(site.stock)] = site.stock
    base = 0x00FC0000
    struct.pack_into(
        ">IIIIII",
        image,
        ars4b.ARS4B_APP_DESCRIPTOR_OFFSET,
        ars4b.ARS4B_DESCRIPTOR_MARKER,
        base,
        base + len(image) - 1,
        0x04C11DB7,
        0,
        ars4b.ARS4B_DESCRIPTOR_TAIL,
    )
    crc_off = ars4b.ARS4B_APP_CRC_FIELD_OFFSET
    image[crc_off : crc_off + 4] = b"\x00\x00\x00\x00"
    image[crc_off : crc_off + 4] = ars4b.block_crc32(image, crc_off).to_bytes(4, "big")
    return image


def test_block_crc_ignores_its_own_field() -> None:
    image = _stock_image()
    stored, calculated = ars4b.verify_block_crc(image, ars4b.ARS4B_APP_CRC_FIELD_OFFSET)
    assert stored == calculated


def test_patch_keeps_the_descriptor_crc() -> None:
    image = _stock_image()
    patched, report = ars4b.apply_app_patch(bytes(image))
    stored, calculated = ars4b.verify_block_crc(patched, ars4b.ARS4B_APP_CRC_FIELD_OFFSET)
    assert stored == calculated and report["crc32_ok"] is True
    state = ars4b.inspect_app_patch(patched)
    assert state["patched_sites"] == state["total_sites"]


def test_stock_image_reports_every_site_as_stock() -> None:
    state = ars4b.inspect_app_patch(bytes(_stock_image()))
    assert state["stock_sites"] == state["total_sites"] and state["patched_sites"] == 0


def test_patch_without_options_is_refused() -> None:
    with pytest.raises(ValueError):
        ars4b.apply_app_patch(bytes(_stock_image()), cp_off=False, swap_level=None, bypass_self_check=False)


def test_crc_compensation_is_unique_for_a_fixed_image() -> None:
    image = _stock_image()
    field = ars4b.solve_crc_compensation(
        bytes(image),
        crc_offset=ars4b.ARS4B_APP_CRC_FIELD_OFFSET,
        field_offset=ars4b.ARS4B_APP_COMPENSATION_OFFSET,
    )
    probe = bytearray(image)
    probe[ars4b.ARS4B_APP_COMPENSATION_OFFSET : ars4b.ARS4B_APP_COMPENSATION_OFFSET + 4] = field
    stored, calculated = ars4b.verify_block_crc(probe, ars4b.ARS4B_APP_CRC_FIELD_OFFSET)
    assert stored == calculated


# ── State parsers ───────────────────────────────────────────────────────────
def test_swap_table_parsing() -> None:
    row = bytes.fromhex("1000900361b8450f") + bytes([0xFF]) + bytes.fromhex("01000000000000")
    blob = row + b"\xff" * 16 + row + b"\xff" * 16
    entries = ars4b.parse_swap_table(blob)
    assert [e.level for e in entries] == [3, 0, 3, 0]
    assert entries[0].licensed is True and entries[1].licensed is False
    assert entries[0].key == bytes.fromhex("100090")


def test_cp_state_parsing() -> None:
    window = bytearray(32)
    window[2:4] = (0x001F).to_bytes(2, "big")
    window[8:12] = (0x7530).to_bytes(4, "big")
    window[0x0D] = 1
    state = ars4b.parse_cp_state(window)
    assert state.counter == 0x1F and state.active is True
    assert state.timer == 0x7530 and state.frozen is True
    zero = ars4b.parse_cp_state(bytes(32))
    assert zero.counter == 0 and zero.active is False


def test_cp_source_counter() -> None:
    meta = bytearray(16)
    meta[0x0E:0x10] = b"\x55\x55"
    assert ars4b.cp_source_counter(meta) == 0x5555


def test_launch_gate_words() -> None:
    assert ars4b.nvm6_is_valid(0xCCFFCFFE) and ars4b.nvm6_is_valid(0xAAFFAFFE)
    assert not ars4b.nvm6_is_valid(0x33003001)


# ── CP key container ────────────────────────────────────────────────────────
def test_cp_container_roundtrip() -> None:
    ika = bytes(range(16))
    new = bytes(range(16, 32))
    container = ars4b.build_cp_key_container(ika, new)
    assert len(container) == 34 and container[32:] == b"\x00\x00"
    unpacked = ars4b.unpack_cp_key_container(ika, container)
    assert unpacked["new_key_hex"] == new.hex() and unpacked["valid_complement"] is True


# ── CAN layer with a scripted XCP slave ─────────────────────────────────────
class _Msg:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.arbitration_id = 0x1BFEBA01


class _FakeXcp:
    """Minimal XCP slave: SET_MTA / SHORT_UPLOAD / UPLOAD / DOWNLOAD / PROGRAM over a memory dict."""

    def __init__(self) -> None:
        self.memory: dict[int, int] = {}
        self.writes: list[tuple[int, bytes]] = []
        self.sent: list[bytes] = []
        self.mta = 0
        self.reply = b"\xff"

    def _read(self, address: int, count: int) -> bytes:
        return bytes(self.memory.get(address + i, 0) for i in range(count))

    def _write(self, address: int, data: bytes) -> None:
        for i, value in enumerate(data):
            self.memory[address + i] = value
        self.writes.append((address, bytes(data)))

    def send_frame(self, identifier: int, data: bytes, pad: int | None = None) -> None:
        raw = bytes(data).ljust(8, b"\x00")
        self.sent.append(raw)
        cmd = raw[0]
        if cmd == 0xF6:
            self.mta = int.from_bytes(raw[4:8], "big")
            self.reply = b"\xff"
        elif cmd == 0xF4:
            self.reply = b"\xff" + self._read(int.from_bytes(raw[4:8], "big"), raw[1])
        elif cmd == 0xF5:
            self.reply = b"\xff" + self._read(self.mta, raw[1])
        elif cmd in (0xF0, 0xD0):
            count = raw[1]
            self._write(self.mta, raw[2 : 2 + count])
            self.mta += count
            self.reply = b"\xff"
        else:
            self.reply = b"\xff\x00"

    def receive_frame(self, identifier: int | None = None, timeout: float = 2.0) -> _Msg:
        # A classic CAN frame carries at most seven data bytes after the DTO header.
        if len(self.reply) > 8:
            frame, self.reply = self.reply[:8], self.reply[:1] + self.reply[8:]
            return _Msg(frame)
        return _Msg(self.reply)


def _link(fake: _FakeXcp, *, in_fbl: bool = False) -> Ars4bCanLink:
    link = object.__new__(Ars4bCanLink)
    link.xcp_tx_id = 0x1BFEBA00
    link.xcp_rx_id = 0x1BFEBA01
    link.in_fbl = in_fbl
    link._recycle_held = True  # type: ignore[attr-defined]
    link.send_frame = fake.send_frame  # type: ignore[method-assign]
    link.receive_frame = fake.receive_frame  # type: ignore[method-assign]
    return link


def test_short_upload_frame_layout() -> None:
    fake = _FakeXcp()
    for i, value in enumerate(b"\x01\x02\x03\x04"):
        fake.memory[0x40001000 + i] = value
    link = _link(fake)
    assert link.xcp_short_upload(0x40001000, 4) == b"\x01\x02\x03\x04"
    assert fake.sent[-1] == bytes([0xF4, 0x04, 0x00, 0x00, 0x40, 0x00, 0x10, 0x00])


def test_write_ram_sets_mta_for_every_chunk() -> None:
    fake = _FakeXcp()
    link = _link(fake)
    link.write_ram(0x40002000, bytes(range(14)))
    assert fake.writes == [
        (0x40002000, bytes(range(6))),
        (0x40002006, bytes(range(6, 12))),
        (0x4000200C, bytes(range(12, 14))),
    ]
    set_mta_frames = [f for f in fake.sent if f[0] == 0xF6]
    assert len(set_mta_frames) == 3


def test_forge_launch_gate_queues_state_last() -> None:
    fake = _FakeXcp()
    link = _link(fake)
    link.forge_launch_gate()
    fields = ARS4B_NVM_JOB_FIELDS
    assert fake.writes[-1] == (fields["state"], b"\x02")
    written = {address: data for address, data in fake.writes}
    assert written[fields["length"]] == (16).to_bytes(2, "big")
    assert written[fields["block"]] == (6).to_bytes(2, "big")
    assert written[fields["offset"]] == (0).to_bytes(2, "big")
    assert written[fields["type"]] == b"\x00"
    assert written[fields["result"]] == b"\x02"
    assert written[fields["flags"]] == b"\x07"


def test_program_image_refuses_a_dirty_state(tmp_path: Path) -> None:
    fake = _FakeXcp()
    link = _link(fake, in_fbl=True)
    state = tmp_path / "flash_state.json"
    state.write_text(json.dumps({"off": 0, "dirty": True}))
    with pytest.raises(RuntimeError):
        link.program_image(b"\x00" * 64, state_path=state)


def test_program_image_writes_and_verifies(tmp_path: Path) -> None:
    fake = _FakeXcp()
    link = _link(fake, in_fbl=True)
    image = bytes(range(64))
    result = link.program_image(image, base=0x00FC0000, chunk=64, state_path=tmp_path / "state.json")
    assert result["bytes"] == 64
    programmed = bytearray()
    for address, data in fake.writes:
        if address >= 0x00FC0000:
            programmed.extend(data)
    assert bytes(programmed[:64]) == image
    assert json.loads((tmp_path / "state.json").read_text())["off"] == 64




# ── Read application through the descriptor ──────────────────────────────────
class _FakeReadLink:
    """Serves an application image by address and answers the session/gate calls."""

    def __init__(self, image: bytes, base: int) -> None:
        self.image = image
        self.base = base
        self.reads: list[tuple[int, int]] = []

    def __enter__(self) -> "_FakeReadLink":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def session(self, mode: int, *, timeout: float = 2.0) -> bytes:
        return b"\x50" + bytes([mode])

    def login_app_level3(self) -> None:
        return None

    def enable_xcp_gate(self) -> None:
        return None

    def xcp_connect(self, *, timeout: float = 1.5) -> bytes:
        return b"\xff\x04\xc1\x08\x00\x08\x01\x01"

    def read_memory(self, address: int, length: int, *, chunk: int = 6, in_fbl=None, reporter=None) -> bytes:
        self.reads.append((address, length))
        off = address - self.base
        return self.image[off : off + length]


def test_read_app_reads_exactly_the_descriptor_range(tmp_path: Path, monkeypatch) -> None:
    image = bytes(_stock_image())
    base = 0x00FC0000
    descriptor = ars4b.parse_descriptor(image)
    fake = _FakeReadLink(image, base)
    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: fake)
    from contitool.can.ars4b import can_ars4b_read_app

    result = can_ars4b_read_app("port", session_dir=tmp_path, with_dflash=False)
    assert result["descriptor"]["length"] == descriptor.length
    assert result["crc32_ok"] is True
    assert result["patch_state"]["stock_sites"] == result["patch_state"]["total_sites"]
    assert (tmp_path / "app.bin").read_bytes() == image[: descriptor.length]
    assert fake.reads[0][0] == base + ars4b.ARS4B_APP_DESCRIPTOR_OFFSET
    assert sum(size for _, size in fake.reads[1:]) == descriptor.length


@pytest.mark.parametrize("region", ["dflash", "vfbl", "bres"])
def test_read_region_finishes_after_one_pass(tmp_path: Path, monkeypatch, region: str) -> None:
    from contitool.can.ars4b import can_ars4b_read_memory

    start, size = {name: (base, n) for name, base, n in ars4b.ARS4B_READ_REGIONS}[region]
    source = bytes(i % 251 for i in range(size))
    fake = _FakeReadLink(source, start)
    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: fake)
    result = can_ars4b_read_memory("sim", region=region, session_dir=tmp_path)
    assert fake.reads == [(start, size)]
    assert Path(result["file"]).read_bytes() == source


def test_read_app_rejects_a_foreign_descriptor(tmp_path: Path, monkeypatch) -> None:
    image = bytearray(_stock_image())
    image[ars4b.ARS4B_APP_DESCRIPTOR_OFFSET : ars4b.ARS4B_APP_DESCRIPTOR_OFFSET + 4] = b"\x00\x00\x00\x00"
    fake = _FakeReadLink(bytes(image), 0x00FC0000)
    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: fake)
    from contitool.can.ars4b import can_ars4b_read_app

    with pytest.raises(RuntimeError):
        can_ars4b_read_app("port", session_dir=tmp_path, with_dflash=False)



# ── CP automaton fault-code suppression ──────────────────────────────────────
def _image_with_cp_event_sites() -> bytearray:
    """Profile-consistent image plus the five CP event raise sites, injected away from the patch area."""
    image = _synthetic_profile_image(ars4b.ARS4B_SW_PROFILES["X390"])
    base_off = 0x100000
    image[base_off : base_off + 10] = bytes.fromhex("e206706000ed4814")
    image[base_off + 0x40 : base_off + 0x48] = bytes.fromhex("706000ee4814")
    image[base_off + 0x80 : base_off + 0x88] = bytes.fromhex("706000ef4814")
    image[base_off + 0xC0 : base_off + 0xC8] = bytes.fromhex("706000f04814")
    image[base_off + 0x100 : base_off + 0x104] = bytes.fromhex("706000f1")
    image[base_off + 0x106 : base_off + 0x10A] = bytes.fromhex("7c840034")
    return image


def test_cp_error_sites_are_reported_stock() -> None:
    sites = ars4b.locate_ars4b_cp_error_sites(bytes(_image_with_cp_event_sites()))
    assert all(site["found"] and site["state"] == "stock" for site in sites.values())


def test_cp_error_sites_missing_in_a_foreign_build() -> None:
    sites = ars4b.locate_ars4b_cp_error_sites(bytes(_synthetic_profile_image(ars4b.ARS4B_SW_PROFILES["X390"])))
    assert all(not site["found"] for site in sites.values())


def test_cp_error_sites_report_patched_after_suppression() -> None:
    """Applying the reported targets must leave every site in the `patched` state with nothing left to do."""
    image = _image_with_cp_event_sites()
    sites = ars4b.locate_ars4b_cp_error_sites(bytes(image))
    patched = bytearray(image)
    for site in sites.values():
        data = bytes.fromhex(site["patched"])
        for va in site["targets"] or [site["va"]]:
            off = ars4b.app_offset(int(va))
            patched[off : off + len(data)] = data
    after = ars4b.locate_ars4b_cp_error_sites(bytes(patched))
    assert all(site["state"] == "patched" for site in after.values())
    assert all(not site["targets"] for site in after.values())


def test_suppress_cp_errors_refuses_a_build_without_the_sites() -> None:
    image = _synthetic_profile_image(ars4b.ARS4B_SW_PROFILES["X390"])
    with pytest.raises(ValueError):
        ars4b.apply_app_patch(bytes(image), suppress_cp_errors=True)

def test_program_image_requires_aligned_chunk() -> None:
    link = _link(_FakeXcp(), in_fbl=True)
    with pytest.raises(ValueError):
        link.program_image(b"\x00" * 12, chunk=12)


# ── Issue 1: apply_app_patch stock-site & bounds verification ───────────────
def test_apply_app_patch_rejects_invalid_descriptor() -> None:
    bad = bytearray(_stock_image())
    bad[ars4b.ARS4B_APP_DESCRIPTOR_OFFSET : ars4b.ARS4B_APP_DESCRIPTOR_OFFSET + 4] = b"\x00\x00\x00\x00"
    with pytest.raises(ValueError):
        ars4b.apply_app_patch(bad)

    wrong_base = bytearray(_stock_image())
    struct.pack_into(">I", wrong_base, ars4b.ARS4B_APP_DESCRIPTOR_OFFSET + 4, ars4b.ARS4B_DFLASH_ADDR)
    with pytest.raises(ValueError):
        ars4b.apply_app_patch(wrong_base)


def test_apply_app_patch_rejects_truncated_image_without_corrupting() -> None:
    short = bytearray(_stock_image()[:0x041000])
    snapshot = bytes(short)
    with pytest.raises(ValueError):
        ars4b.apply_app_patch(short)
    assert bytes(short) == snapshot


def test_apply_app_patch_rejects_foreign_sw_bytes_with_bilingual_message() -> None:
    from contitool.i18n import set_lang

    foreign = bytearray(_stock_image())
    cp_va = 0x0106A8B4
    off = ars4b.app_offset(cp_va)
    foreign[off : off + 4] = bytes.fromhex("deadbeef")

    set_lang("en")
    with pytest.raises(ValueError) as exc_en:
        ars4b.apply_app_patch(foreign)
    assert "0x0106A8B4" in str(exc_en.value) and "deadbeef" in str(exc_en.value)

    set_lang("ru")
    with pytest.raises(ValueError) as exc_ru:
        ars4b.apply_app_patch(foreign)
    assert "0x0106A8B4" in str(exc_ru.value) and "deadbeef" in str(exc_ru.value)
    set_lang("en")


def test_apply_app_patch_only_checks_selected_sites_and_allows_repatching() -> None:
    # Unselected SWaP site should not block a CP-only patch, while selected sites allow idempotent re-patching.
    img = bytearray(_stock_image())
    swap_off = ars4b.app_offset(0x010EAB30)
    img[swap_off : swap_off + 4] = bytes.fromhex("deadbeef")
    cp_patched, rep_cp = ars4b.apply_app_patch(img, cp_off=True, swap_level=None)
    assert rep_cp["crc32_ok"] is True

    # Full patch with swap_level=2, then re-patch to swap_level=5.
    patched_l2, rep_l2 = ars4b.apply_app_patch(_stock_image(), swap_level=2)
    assert rep_l2["crc32_ok"] is True
    assert patched_l2[swap_off : swap_off + 4] == bytes.fromhex("70600002")
    inspected_l2 = ars4b.inspect_app_patch(patched_l2)
    assert inspected_l2["patched_sites"] == inspected_l2["total_sites"]

    patched_l5, rep_l5 = ars4b.apply_app_patch(patched_l2, swap_level=5)
    assert rep_l5["crc32_ok"] is True
    assert patched_l5[swap_off : swap_off + 4] == bytes.fromhex("70600005")

    # 70 60 00 00 at 0x010EAB30 is not a valid SWaP level (must be 1..255).
    bad_level0 = bytearray(patched_l2)
    bad_level0[swap_off : swap_off + 4] = bytes.fromhex("70600000")
    with pytest.raises(ValueError):
        ars4b.apply_app_patch(bad_level0, swap_level=3)


# ── Issue 2: ARS4B_APP_SECTORS geometry ─────────────────────────────────────
def test_app_sectors_have_256k_upper_blocks_and_contiguous_coverage() -> None:
    sectors = ars4b.ARS4B_APP_SECTORS
    assert len(sectors) == 10
    assert [size for _, size in sectors[:4]] == [0x10000] * 4
    assert [size for _, size in sectors[4:]] == [0x40000] * 6
    cursor = ars4b.ARS4B_APP_BASE
    for base, size in sectors:
        assert base == cursor
        cursor += size
    assert cursor == 0x01180000


# ── Issue 3: RAM IKA cryptographic invariant & SW guard ─────────────────────
def test_verify_ram_ika_invariant_states() -> None:
    from contitool.core.bcm import bcm_aes128_ecb_encrypt

    ika = bytes.fromhex("00112233445566778899aabbccddeeff")
    ika_inv = bytes(b ^ 0xFF for b in ika)
    aux = bcm_aes128_ecb_encrypt(ika, ars4b.ARS4B_IKA_CHECK_PLAINTEXT)

    full = ars4b.verify_ram_ika_invariant(ika, aux_16b=aux, ika_inv_16b=ika_inv)
    assert full["inv_ok"] is True and full["aux_ok"] is True
    assert full["verified"] is True and full["ram_layout_valid"] is True

    # Virgin state before any 00BD: ~IKA holds, AUX differs -> ram_layout_valid is still True.
    virgin = ars4b.verify_ram_ika_invariant(ika, aux_16b=b"\xff" * 16, ika_inv_16b=ika_inv)
    assert virgin["inv_ok"] is True and virgin["aux_ok"] is False
    assert virgin["verified"] is False and virgin["ram_layout_valid"] is True

    # Older SW (e.g. K/0231) where 0x4015508C/9C is not the CP key table: ~IKA fails -> ram_layout_valid is False.
    foreign = ars4b.verify_ram_ika_invariant(b"\x00" * 16, aux_16b=b"\x00" * 16, ika_inv_16b=b"\x00" * 16)
    assert foreign["inv_ok"] is False and foreign["ram_layout_valid"] is False and foreign["verified"] is False


def test_read_keys_state_and_can_read_keys_flag_unverified_ram_layout(monkeypatch) -> None:
    from contitool.can.ars4b import can_ars4b_read_keys
    from contitool.core.bcm import bcm_aes128_ecb_encrypt

    fake = _FakeXcp()
    link = _link(fake)

    # All-zero RAM (like K/0231 wrong address): ~0x00 != 0x00 -> ram_layout_valid is False.
    unverified_state = link.read_keys_state()
    assert unverified_state["ika_inv_ok"] is False
    assert unverified_state["ram_layout_valid"] is False

    # Populate valid IKA, ~IKA, and AUX in RAM -> ram_layout_valid and ika_verified become True.
    ika = bytes(range(1, 17))
    fake._write(ars4b.ARS4B_RAM_IKA, ika)
    fake._write(ars4b.ARS4B_RAM_IKA_INV, bytes(b ^ 0xFF for b in ika))
    fake._write(ars4b.ARS4B_RAM_AUX, bcm_aes128_ecb_encrypt(ika, ars4b.ARS4B_IKA_CHECK_PLAINTEXT))
    valid_state = link.read_keys_state()
    assert valid_state["ika_inv_ok"] is True and valid_state["ika_aux_ok"] is True
    assert valid_state["ika_verified"] is True and valid_state["ram_layout_valid"] is True

    # Check can_ars4b_read_keys emits a warning and sets ram_layout_valid=False when ~IKA mismatches.
    class _FakeKeysLink:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def session(self, mode: int) -> bytes:
            return b"\x50\x03"

        def read_passport(self) -> dict[str, str]:
            return {"part_number": "2Q0907572K", "sw_version": "0231"}

        def login_app_level3(self) -> None:
            return None

        def enable_xcp_gate(self) -> None:
            return None

        def xcp_connect(self) -> bytes:
            return b"\xff\x00"

        def read_keys_state(self) -> dict[str, object]:
            return dict(unverified_state)

    class _CaptureReporter:
        def __init__(self) -> None:
            self.warnings: list[str] = []

        def step(self, *a, **k) -> None:
            pass

        def warning(self, msg: str) -> None:
            self.warnings.append(msg)

    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: _FakeKeysLink())
    rep = _CaptureReporter()
    res = can_ars4b_read_keys("port", reporter=rep)  # type: ignore[arg-type]
    assert res["ram_layout_valid"] is False
    assert rep.warnings and any("0231" in w for w in rep.warnings)


def test_support_info_supports_all_14_known_sw_and_notes_auto_vle_for_unlisted_sw() -> None:
    from contitool.i18n import set_lang

    set_lang("en")
    for sw in ars4b.ARS4B_SW_PROFILES:
        sup = ars4b.ars4b_support_info(_ident(F187="2Q0907572K", F189=sw))
        assert sup["verified"] is True and sup["warning"] is None
    unlisted = ars4b.ars4b_support_info(_ident(F187="2Q0907572AB", F189="X999"))
    assert unlisted["verified"] is True and "VLE" in unlisted["warning"]


# ── Issue 4: Structural ARS4B dump detector ─────────────────────────────────
def test_structural_ars4b_dump_detectors() -> None:
    from contitool import core

    # DFlash: 32,728 B, 65,536 B, and 131,072 B with GRMSTRM\0 + ARS410
    for size in (32_728, 65_536, 131_072):
        dflash = bytearray(b"\xff" * size)
        dflash[:8] = b"GRMSTRM\x00"
        dflash[0x40:0x46] = b"ARS410"
        assert core.is_ars4b_dflash_bytes(dflash) is True
        assert core.is_ars4b_dflash_bytes(memoryview(dflash)) is True

    # DFlash without ARS410 string but with valid BlockDescriptor @ +0x0C (base 0x00800000)
    dflash_desc = bytearray(b"\xff" * 65_536)
    dflash_desc[:8] = b"GRMSTRM\x00"
    struct.pack_into(
        ">IIIIII",
        dflash_desc,
        0x0C,
        ars4b.ARS4B_DESCRIPTOR_MARKER,
        ars4b.ARS4B_DFLASH_ADDR,
        ars4b.ARS4B_DFLASH_ADDR + 32_727,
        0x04C11DB7,
        0xADECB679,
        ars4b.ARS4B_DESCRIPTOR_TAIL,
    )
    assert core.is_ars4b_dflash_bytes(dflash_desc) is True
    assert core.is_ars4b_dflash_bytes(bytes(dflash_desc[:32_727])) is False
    too_large_dflash = bytearray(b"\xff" * 131_073)
    too_large_dflash[:36] = dflash_desc[:36]
    assert core.is_ars4b_dflash_bytes(too_large_dflash) is False

    # App image: GRMSTRM\0 at +0x40010 and valid BlockDescriptor @ +0x4001C (base 0x00FC0000)
    app = _stock_image()
    assert core.is_ars4b_app_bytes(app) is False  # missing GRMSTRM\0 at +0x40010
    app[0x40010:0x40018] = b"GRMSTRM\x00"
    assert core.is_ars4b_app_bytes(app) is True
    assert core.is_ars4b_app_bytes(memoryview(app)) is True
    assert core.is_ars4b_app_bytes(app[:0x4005F]) is False


# ── Issue 5: DB_30 ODX extractor & upload_flash_driver validation ───────────
def test_extract_ars4b_odx_flash_driver_from_odx_and_frf() -> None:
    import io
    import zipfile
    from contitool.core.mrr import mrr_frf_decrypt

    stream = b"\x00\x01\x00\x00" + bytes(range(256)) + bytes(range(256)) + b"\xaa" * 172
    assert len(stream) == 688
    sig = bytes((i * 7) & 0xFF for i in range(128))
    crc = bytes.fromhex("deadc0de")
    odx_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<ODX>
  <FLASH ID="ODX.FLASH">
    <ECU-MEMS>
      <ECU-MEM ID="EMEM_2Q0907572AA_X390">
        <MEM>
          <DATABLOCKS>
            <DATABLOCK ID="DB.30">
              <SHORT-NAME>DB_30ERASEPROGRROUTI</SHORT-NAME>
              <FLASHDATA-REF ID-REF="FD.30" />
              <SEGMENTS>
                <SEGMENT ID="SEG.30">
                  <SOURCE-START-ADDRESS>00000030</SOURCE-START-ADDRESS>
                  <UNCOMPRESSED-SIZE>812</UNCOMPRESSED-SIZE>
                </SEGMENT>
              </SEGMENTS>
            </DATABLOCK>
          </DATABLOCKS>
          <FLASHDATAS>
            <FLASHDATA ID="FD.30">
              <SHORT-NAME>FD_30ERASEPROGRROUTI</SHORT-NAME>
              <ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD>
              <DATA>{stream.hex().upper()}</DATA>
            </FLASHDATA>
          </FLASHDATAS>
        </MEM>
        <PHYS-MEM />
      </ECU-MEM>
    </ECU-MEMS>
    <ADDITIONAL-AUDIENCES />
    <SECURITYS>
      <SECURITY>
        <SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD>
        <FW-SIGNATURE>{sig.hex().upper()}</FW-SIGNATURE>
        <FW-CHECKSUM>{crc.hex().upper()}</FW-CHECKSUM>
        <VALIDITY-FOR>DB_30ERASEPROGRROUTI</VALIDITY-FOR>
      </SECURITY>
    </SECURITYS>
  </FLASH>
</ODX>""".encode("utf-8")

    parsed = ars4b.extract_ars4b_odx_flash_driver(odx_xml)
    assert parsed["driver_image"] == stream
    assert parsed["uncompressed_size"] == 812
    assert parsed["data_format"] == 0xA0
    assert parsed["check_payload"] == sig + crc and len(parsed["check_payload"]) == 132

    # Wrap in ZIP and encrypt with the symmetric FRF XOR keystream -> FRF extraction works too.
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("FL_2Q0907572AA_X390_S.odx", odx_xml)
    frf_bytes = mrr_frf_decrypt(zbuf.getvalue())
    parsed_frf = ars4b.extract_ars4b_odx_flash_driver(frf_bytes)
    assert parsed_frf["driver_image"] == stream
    assert parsed_frf["check_payload"] == sig + crc


def test_upload_flash_driver_uses_uncompressed_size_and_validates_inputs(monkeypatch) -> None:
    uds_calls: list[bytes] = []

    def _fake_uds(payload: bytes, expected_sid: int | None = None, *, timeout: float = 2.0, resend: bool = True) -> bytes:
        uds_calls.append(bytes(payload))
        sid = payload[0]
        if sid == 0x34:
            return b"\x74\x20\x00\x42"
        if sid == 0x36:
            return bytes([0x76, payload[1]])
        if sid == 0x37:
            return b"\x77"
        if sid == 0x3E:
            return b"\x7e\x00"
        if sid == 0x31:
            return b"\x71\x01\x02\x02\x00"
        raise AssertionError(f"Unexpected SID 0x{sid:02X}")

    link = _link(_FakeXcp(), in_fbl=True)
    link.uds = _fake_uds  # type: ignore[method-assign]

    driver = b"\x00\x01\x00\x00" + bytes(range(146))  # 150 B compressed stream -> 3 blocks (64, 64, 22)
    check_132 = b"\xaa" * 128 + b"\x11\x22\x33\x44"
    link.upload_flash_driver(driver, check_132)

    assert uds_calls[0] == b"\x34\xa0\x41\x30" + (812).to_bytes(4, "big")
    blocks = [c for c in uds_calls if c[0] == 0x36]
    assert [len(b) - 2 for b in blocks] == [64, 64, 22]
    assert uds_calls[-1] == b"\x31\x01\x02\x02" + check_132

    # Uncompressed 812-byte .bin (does not start with A0 literal header 00 01 00 00) -> rejected.
    with pytest.raises(ValueError):
        link.upload_flash_driver(b"\x01\x00\x00\x00" + b"\x00" * 808, check_132)

    # Matching raw DB_30 SHA-256 -> rejected even if header was altered.
    import hashlib

    probe = b"\x00\x01\x00\x00" + b"\x55" * 808
    monkeypatch.setattr("contitool.can.ars4b.ARS4B_DB30_RAW_SHA256", hashlib.sha256(probe).hexdigest())
    with pytest.raises(ValueError):
        link.upload_flash_driver(probe, check_132)

    # Empty or 128-byte (missing 4-byte FW-CHECKSUM CRC-32) CheckMemory payload -> rejected.
    with pytest.raises(ValueError):
        link.upload_flash_driver(driver, b"")
    with pytest.raises(ValueError):
        link.upload_flash_driver(driver, b"\xaa" * 128)


# ── Issue 6: flash_state.json dirty-state, phrase padding & pre-erase guards ─
def test_program_image_pads_non_phrase_tail_and_handles_short_final_chunk(tmp_path: Path) -> None:
    # 1. Image shorter than 16 B and len % 8 == 4 (12 B -> padded to 16 B with 0xFF).
    fake_short = _FakeXcp()
    link_short = _link(fake_short, in_fbl=True)
    res_short = link_short.program_image(bytes(range(12)), base=0x00FC0000, chunk=64, state_path=tmp_path / "s1.json")
    assert res_short["bytes"] == 16
    assert fake_short._read(0x00FC0000, 16) == bytes(range(12)) + b"\xff" * 4

    # 2. 8-byte image (< 16 B total).
    fake_8 = _FakeXcp()
    link_8 = _link(fake_8, in_fbl=True)
    res_8 = link_8.program_image(b"\x11" * 8, base=0x00FC0000, chunk=64)
    assert res_8["bytes"] == 8

    # 3. Multi-chunk image where final padded chunk is 8 B (< 16 B): 68 B -> 72 B (64 + 8).
    fake_multi = _FakeXcp()
    link_multi = _link(fake_multi, in_fbl=True)
    raw_68 = bytes(i & 0xFF for i in range(68))
    res_multi = link_multi.program_image(raw_68, base=0x00FC0000, chunk=64, state_path=tmp_path / "s2.json")
    assert res_multi["bytes"] == 72
    assert fake_multi._read(0x00FC0000, 72) == raw_68 + b"\xff" * 4
    assert json.loads((tmp_path / "s2.json").read_text()) == {"off": 72, "frames": res_multi["frames"], "dirty": False}


def test_program_image_leaves_dirty_true_on_mid_chunk_failure(tmp_path: Path) -> None:
    class _FailingXcp(_FakeXcp):
        def send_frame(self, identifier: int, data: bytes, pad: int | None = None) -> None:
            super().send_frame(identifier, data, pad=pad)
            if bytes(data)[0] == 0xD0:
                self.reply = b"\xfe\x22"  # XCP negative DTO during PROGRAM

    state_file = tmp_path / "flash_state.json"
    link = _link(_FailingXcp(), in_fbl=True)
    with pytest.raises(RuntimeError):
        link.program_image(b"\xaa" * 64, base=0x00FC0000, chunk=64, state_path=state_file)
    saved = json.loads(state_file.read_text())
    assert saved["dirty"] is True and saved["off"] == 0


def test_flash_app_validates_image_before_entering_vfbl_and_resets_state_after_erase(tmp_path: Path, monkeypatch) -> None:
    from contitool.can.ars4b import can_ars4b_flash_app

    opened = False

    def _never_open(*a, **k):
        nonlocal opened
        opened = True
        raise AssertionError("Ars4bCanLink must not be opened when pre-erase image validation fails")

    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", _never_open)
    valid_driver = b"\x00\x01\x00\x00" + b"\x22" * 60
    valid_check = b"\x33" * 132

    # Intel HEX rejected
    with pytest.raises(ValueError, match="Intel HEX"):
        can_ars4b_flash_app("port", image=b":0200000400FCFE\r\n:00000001FF\r\n", driver_image=valid_driver, check_payload=valid_check)

    # Motorola S-record rejected
    with pytest.raises(ValueError, match="S-record"):
        can_ars4b_flash_app("port", image=b"S31500FC0000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00\r\n", driver_image=valid_driver, check_payload=valid_check)

    # Bad descriptor rejected
    with pytest.raises(ValueError):
        can_ars4b_flash_app("port", image=b"\xff" * 0x050000, driver_image=valid_driver, check_payload=valid_check)

    # Bad CRC-32 rejected
    bad_crc_img = bytearray(_stock_image())
    bad_crc_img[0x050000] ^= 0x01
    with pytest.raises(ValueError, match="CRC-32"):
        can_ars4b_flash_app("port", image=bytes(bad_crc_img), driver_image=valid_driver, check_payload=valid_check)

    assert opened is False

    # Now test that a stale dirty flash_state.json from an old run is reset right after erase + blank_check.
    stale_state = tmp_path / "flash_state.json"
    stale_state.write_text(json.dumps({"off": 6144, "frames": 1024, "dirty": True}))
    seen_states: list[dict[str, object]] = []

    class _FakeFlashLink:
        via_bridge = False

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def enter_vfbl(self, *, reporter=None) -> None:
            pass

        def upload_flash_driver(self, driver_image: bytes, check_payload: bytes, *, uncompressed_size: int = 812, reporter=None) -> None:
            assert uncompressed_size == 812

        def prepare_erase(self) -> None:
            pass

        def erase_segment(self) -> float:
            return 8.1

        def blank_check(self, *, reporter=None) -> list[dict[str, object]]:
            return [{"address": "0x00FC0000", "blank": True}]

        def program_image(self, image: bytes, *, state_path: Path | None = None, reporter=None) -> dict[str, object]:
            assert state_path is not None
            seen_states.append(json.loads(state_path.read_text()))
            return {"bytes": len(image), "frames": 100}

        def xcp_connect(self) -> bytes:
            return b"\xff\x00"

        def forge_launch_gate(self) -> None:
            pass

        def uds(self, payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
            return b"\x51\x01"

    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: _FakeFlashLink())
    valid_img = bytes(_stock_image())
    res = can_ars4b_flash_app(
        "port",
        image=valid_img,
        driver_image=valid_driver,
        check_payload=valid_check,
        session_dir=tmp_path,
    )
    assert seen_states == [{"off": 0, "frames": 0, "dirty": False}]
    assert res["program"]["bytes"] == len(valid_img)


def test_read_patch_flash_aborts_when_read_crc_fails(tmp_path: Path, monkeypatch) -> None:
    from contitool.can.ars4b import can_ars4b_read_patch_flash

    app_file = tmp_path / "app.bin"
    app_file.write_bytes(bytes(_stock_image()))
    monkeypatch.setattr(
        "contitool.can.ars4b.can_ars4b_read_app",
        lambda *a, **k: {
            "app": {"file": str(app_file)},
            "crc32_ok": False,
            "crc32_stored": "0x11111111",
            "crc32_calculated": "0x22222222",
        },
    )
    flashed = False
    monkeypatch.setattr("contitool.can.ars4b.can_ars4b_flash_app", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not flash")))
    with pytest.raises(RuntimeError, match="CRC-32"):
        can_ars4b_read_patch_flash(
            "port",
            driver_image=b"\x00\x01\x00\x00" + b"\x11" * 32,
            check_payload=b"\x22" * 132,
            session_dir=tmp_path,
        )
    assert flashed is False


def test_read_resumable_clamps_offset_when_state_exceeds_file_size(tmp_path: Path) -> None:
    from contitool.can.ars4b import _read_resumable

    source = bytes(i & 0xFF for i in range(64))
    fake = _FakeReadLink(source, 0x00800000)
    out_path = tmp_path / "dflash.bin"
    state_path = tmp_path / "dflash_state.json"
    # File on disk only flushed 16 bytes, while state claims 48 bytes -> must clamp back to 16 (no zero holes).
    out_path.write_bytes(source[:16])
    state_path.write_text(json.dumps({"address": 0x00800000, "length": 64, "off": 48}))

    _read_resumable(fake, 0x00800000, 64, out_path, state_path, block=16)  # type: ignore[arg-type]
    assert out_path.read_bytes() == source
    assert fake.reads[0] == (0x00800000 + 16, 16)


# ── Issue 7: Fast 240-byte UPLOAD, xcp_upload fixes & J533 RAM bridge ───────
def test_xcp_upload_bounds_recycle_multiframe_and_fe_error() -> None:
    fake = _FakeXcp()
    link = _link(fake)
    recycled = 0

    def _recycle() -> None:
        nonlocal recycled
        recycled += 1

    link._maybe_recycle_tx = _recycle  # type: ignore[attr-defined]

    with pytest.raises(ValueError):
        link.xcp_upload(0x40000000, 0)
    with pytest.raises(ValueError):
        link.xcp_upload(0x40000000, 256)

    # Multi-frame 8-byte CAN DTO stream: 1 SET_MTA ACK + 35 UPLOAD DTOs (35 x 7 = 245 >= 240 B)
    expected = bytes((i * 3) & 0xFF for i in range(240))
    frames = [b"\xff" + expected[off : off + 7].ljust(7, b"\x00") for off in range(0, 240, 7)]
    assert len(frames) == 35
    rx_iter = iter([b"\xff\x00\x00\x00\x00\x00\x00\x00", *frames])
    link.send_frame = lambda identifier, data, pad=None: fake.sent.append(bytes(data))  # type: ignore[method-assign]
    link.receive_frame = lambda identifier=None, timeout=2.0: _Msg(next(rx_iter, b"\xff" * 8))  # type: ignore[method-assign]

    got = link.xcp_upload(0x01000000, 240)
    assert got == expected
    assert recycled >= 2  # once in SET_MTA and once before F5 UPLOAD

    # Immediate 0xFE XCP error response raises RuntimeError without waiting for timeout
    replies = iter([_Msg(b"\xff"), _Msg(b"\xfe\x22\x00\x00\x00\x00\x00\x00")])
    link.receive_frame = lambda identifier=None, timeout=2.0: next(replies)  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="0x22"):
        link.xcp_upload(0x01000000, 32, timeout=5.0)


def test_read_memory_uses_240b_upload_and_falls_back_to_short_upload_on_k0231() -> None:
    # 1. AA/X390 path: 500-byte read in app mode uses 240 + 240 + 20 UPLOAD (0xF5) chunks.
    fake = _FakeXcp()
    blob = bytes((i * 13) & 0xFF for i in range(500))
    fake._write(0x00FC0000, blob)
    link = _link(fake, in_fbl=False)

    data = link.read_memory(0x00FC0000, 500)
    assert data == blob
    upload_counts = [f[1] for f in fake.sent if f[0] == 0xF5]
    assert upload_counts == [240, 240, 20]
    assert not any(f[0] == 0xF4 for f in fake.sent)

    # 2. K/0231 path: SET_MTA / UPLOAD fails in app mode -> seamlessly falls back to 6-byte SHORT_UPLOAD (0xF4).
    class _K0231Xcp(_FakeXcp):
        def send_frame(self, identifier: int, data: bytes, pad: int | None = None) -> None:
            raw = bytes(data).ljust(8, b"\x00")
            self.sent.append(raw)
            if raw[0] in (0xF6, 0xF5):
                self.reply = b"\xfe\x20"  # command unknown / unsupported in K/0231 app slave
                return
            super().send_frame(identifier, data, pad=pad)
            self.sent.pop()  # avoid double-recording in self.sent

    k_fake = _K0231Xcp()
    k_blob = bytes((i * 5 + 1) & 0xFF for i in range(64))
    k_fake._write(0x00FC0000, k_blob)
    k_link = _link(k_fake, in_fbl=False)

    first = k_link.read_memory(0x00FC0000, 64)
    assert first == k_blob
    assert k_link._app_block_upload_unsupported is True
    assert any(f[0] == 0xF4 for f in k_fake.sent)

    # Subsequent read goes straight to SHORT_UPLOAD without re-probing SET_MTA / UPLOAD.
    k_fake.sent.clear()
    second = k_link.read_memory(0x00FC0000, 64)
    assert second == k_blob
    assert not any(f[0] in (0xF6, 0xF5) for f in k_fake.sent)


def test_j533_ram_bridge_integration_for_ars4b(monkeypatch) -> None:
    from contitool.can.ars4b import (
        ARS4B_BRIDGE_RX_FILTER,
        _managed_ars4b_link,
        can_ars4b_read_memory,
        can_ars4b_write_keys,
    )

    assert ARS4B_BRIDGE_RX_FILTER == ((0x7C1, False), (0x1BFEBA01, True))

    # XCP behind a gateway without gateway_bridge is refused cleanly.
    with pytest.raises(RuntimeError):
        with _managed_ars4b_link("port", via_gateway=True, gateway_bridge=False, needs_xcp=True):
            pass

    bridge_calls: list[dict[str, object]] = []
    link_calls: list[dict[str, object]] = []
    sentinel_bus = object()

    class _FakeBridge:
        bus = sentinel_bus

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

    class _FakeArsLink:
        def __init__(self, port: str, **kw) -> None:
            link_calls.append({"port": port, **kw})
            self.via_bridge = bool(kw.get("via_bridge", False))
            self.via_gateway = bool(kw.get("via_gateway", False))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def session(self, mode: int) -> bytes:
            return b"\x50\x03"

        def login_app_level3(self) -> None:
            pass

        def enable_xcp_gate(self) -> None:
            pass

        def xcp_connect(self) -> bytes:
            return b"\xff\x00"

        def read_memory(self, address: int, length: int, **kw) -> bytes:
            return b"\xaa" * length

        def uds(self, payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
            if payload[0] == 0x2E:
                return b"\x6e" + payload[1:3]
            return b"\x51\x02"

    def _fake_bridge_factory(port: str, **kw):
        bridge_calls.append({"port": port, **kw})
        return _FakeBridge()

    monkeypatch.setattr("contitool.can.ars4b.j533_can_bridge", _fake_bridge_factory)
    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", _FakeArsLink)

    mem_res = can_ars4b_read_memory(
        "can0",
        address=0x4015508C,
        length=16,
        via_gateway=True,
        gateway_bridge=True,
        gateway_channel=2,
    )
    assert mem_res["gateway_bridged"] is True
    assert len(bridge_calls) == 1
    assert bridge_calls[0]["target_channel"] == 2
    assert bridge_calls[0]["target_rx_filter"] == ARS4B_BRIDGE_RX_FILTER
    assert link_calls[-1]["bus"] is sentinel_bus and link_calls[-1]["via_bridge"] is True

    # Pure UDS key write works via gateway even without opening the RAM bridge.
    bridge_calls.clear()
    write_res = can_ars4b_write_keys(
        "can0",
        current_ika=bytes(16),
        new_gfa=bytes(range(16)),
        via_gateway=True,
        gateway_bridge=False,
        gateway_channel=2,
    )
    assert bridge_calls == []
    assert write_res["via_gateway"] is True and write_res["gateway_bridged"] is False
    assert "00BD" in write_res["written"]


# ── Issue 8: ODIS DTC decoding, 4-group FeC SWaP, smooth progress & built-in DB_30 ─
def test_odis_ars4b_dtc_table_decodes_all_48_live_bench_radar_faults() -> None:
    from contitool.core import dtc as dtc_mod
    from contitool.core.dtc_ars4b import ARS4B_DTCS
    from contitool.i18n import set_lang

    live_codes = [
        0x000401, 0x000402, 0x00048C, 0x0004C4, 0x0004D4, 0x00041C, 0x00041D, 0x00041E,
        0x000456, 0x000422, 0x000441, 0x00044F, 0x000443, 0x000444, 0x0003AC, 0x000432,
        0x000450, 0x000451, 0x000452, 0x000433, 0x001201, 0x000434, 0x0004D1, 0x000453,
        0x000438, 0x0004CB, 0x000407, 0x000428, 0x000429, 0x00042A, 0x00042B, 0x000466,
        0x00046D, 0x00046E, 0x000470, 0x000471, 0x000472, 0x000455, 0x000457, 0x00043E,
        0x000440, 0x00043D, 0x0004D0, 0x00085D, 0x000573, 0x00081A, 0xEA6100, 0x0300C7,
    ]
    assert len(ARS4B_DTCS) >= 570
    for lang in ("ru", "en"):
        set_lang(lang)
        for code in live_codes:
            assert code in ARS4B_DTCS
            disp, desc = dtc_mod.describe_ars4b(code)
            assert len(disp) == 7 and disp[0] in "PCBU"
            assert desc and "Unknown" not in desc and "Неизвестный" not in desc
    set_lang("ru")
    assert dtc_mod.describe_ars4b(0xEA6100)[0] == "U110100"
    assert "Защита компонентов" in dtc_mod.describe_ars4b(0xEA6100)[1]
    assert dtc_mod.describe_ars4b(0x0300C7)[0] == "U112300"
    assert "VDY_VEH_VEL_NOT_AVAIL" in dtc_mod.describe_ars4b(0x0300C7)[1]
    set_lang("en")


def test_four_group_swap_patch_and_human_fec_decoding() -> None:
    from contitool.i18n import set_lang

    set_lang("en")
    img = bytearray(_stock_image())
    stub_off = ars4b.app_offset(ars4b.ARS4B_SWAP_STUB_VA)
    img[stub_off : stub_off + 28] = ars4b.ARS4B_SWAP_STUB_STOCK
    img[ars4b.ARS4B_APP_CRC_FIELD_OFFSET : ars4b.ARS4B_APP_CRC_FIELD_OFFSET + 4] = b"\x00\x00\x00\x00"
    img[ars4b.ARS4B_APP_CRC_FIELD_OFFSET : ars4b.ARS4B_APP_CRC_FIELD_OFFSET + 4] = ars4b.block_crc32(
        img, ars4b.ARS4B_APP_CRC_FIELD_OFFSET
    ).to_bytes(4, "big")

    patched, rep = ars4b.apply_app_patch(bytes(img), cp_off=True, swap_groups=(8, 3, 5, 7))
    assert rep["crc32_ok"] is True
    assert rep["swap_groups"] == [8, 3, 5, 7]
    state = ars4b.inspect_app_patch(patched)
    assert state["patched_sites"] == state["total_sites"] == 8
    assert state["swap_mode"] == "groups"
    assert state["swap_groups"] == [8, 3, 5, 7]

    # Re-patching to a no-pACC preset (8, 0, 5, 0) works cleanly and updates CRC-32
    patched_no_pacc, rep2 = ars4b.apply_app_patch(patched, cp_off=True, swap_groups=(8, 0, 5, 0))
    assert rep2["crc32_ok"] is True
    state2 = ars4b.inspect_app_patch(patched_no_pacc)
    assert state2["swap_groups"] == [8, 0, 5, 0]
    assert state2["crc32_ok"] is True

    # Invalid group variant rejected
    with pytest.raises(ValueError):
        ars4b.apply_app_patch(bytes(img), swap_groups=(8, 9, 5, 7))

    # Human-readable decoding of live RAM swap_table
    rows = ars4b.ars4b_describe_swap_table(
        [
            {"index": 0, "key": "100090", "level": 3, "licensed": True},
            {"index": 1, "key": "000000", "level": 0, "licensed": False},
            {"index": 2, "key": "100092", "level": 5, "licensed": True},
            {"index": 3, "key": "000000", "level": 0, "licensed": False},
        ]
    )
    assert rows[0]["code"] == "10009003" and "ACC Low 160" in rows[0]["label"]
    assert rows[1]["licensed"] is False
    assert rows[2]["code"] == "10009205" and "Cyclist" in rows[2]["label"]


def test_read_resumable_reports_monotonic_overall_progress_and_64k_dflash(tmp_path: Path) -> None:
    from contitool.can.ars4b import _read_resumable

    assert ars4b.ARS4B_DFLASH_SIZE == 0x10000  # 64 KiB mapped DataFlash on S32R274

    fake = _FakeXcp()
    payload = bytes((i * 17) & 0xFF for i in range(10_000))
    fake._write(0x00800000, payload)
    link = _link(fake, in_fbl=False)

    progress_events: list[tuple[int, int]] = []
    info_logs: list[str] = []

    class _ProgressCapture:
        def check_cancelled(self) -> None:
            pass

        def progress(self, current: int, total: int, *, unit: str = "B", detail: str = "") -> None:
            progress_events.append((current, total))

        def info(self, msg: str) -> None:
            info_logs.append(msg)

        def warning(self, msg: str) -> None:
            pass

    res = _read_resumable(
        link,
        0x00800000,
        len(payload),
        tmp_path / "dflash.bin",
        tmp_path / "dflash_state.json",
        label="DataFlash",
        block=4096,
        reporter=_ProgressCapture(),  # type: ignore[arg-type]
    )
    assert (tmp_path / "dflash.bin").read_bytes() == payload
    assert res["bytes"] == 10_000
    # Every single progress callback reports total == 10_000 (never resets to 4096!) and is non-decreasing
    assert progress_events
    assert all(tot == 10_000 for _cur, tot in progress_events)
    currents = [cur for cur, _tot in progress_events]
    assert currents == sorted(currents)
    assert currents[-1] == 10_000
    assert any("100%" in msg for msg in info_logs)


def test_builtin_db30_driver_and_odx_app_image_extractor() -> None:
    import io
    import zipfile
    from contitool.can.ars4b import _validate_flash_driver_inputs
    from contitool.core.mrr import mrr_frf_decrypt

    drv, chk, usize = ars4b.ars4b_builtin_flash_driver()
    assert len(drv) == 688 and len(chk) == 132 and usize == 812
    _validate_flash_driver_inputs(drv, chk)

    # Test extract_ars4b_odx_app_image on an ODX/FRF with uncompressed (method 00) DB_50 + A0 DB_30
    app_img = bytearray(_stock_image())
    app_img[0x040010:0x040018] = b"GRMSTRM\x00"
    app_img[ars4b.ARS4B_APP_CRC_FIELD_OFFSET : ars4b.ARS4B_APP_CRC_FIELD_OFFSET + 4] = b"\x00\x00\x00\x00"
    app_img[ars4b.ARS4B_APP_CRC_FIELD_OFFSET : ars4b.ARS4B_APP_CRC_FIELD_OFFSET + 4] = ars4b.block_crc32(
        app_img, ars4b.ARS4B_APP_CRC_FIELD_OFFSET
    ).to_bytes(4, "big")

    sig_hex = chk[:128].hex().upper()
    crc_hex = chk[128:].hex().upper()
    odx_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<ODX><FLASH ID="F"><ECU-MEMS><ECU-MEM ID="EM"><SHORT-NAME>2Q0907572AA_X390</SHORT-NAME><MEM>
  <DATABLOCKS>
    <DATABLOCK ID="DB.30"><SHORT-NAME>DB_30ERASEPROGRROUTI</SHORT-NAME><FLASHDATA-REF ID-REF="FD.30"/>
      <SEGMENTS><SEGMENT ID="S30"><SOURCE-START-ADDRESS>00000030</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>812</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS>
    </DATABLOCK>
    <DATABLOCK ID="DB.50"><SHORT-NAME>DB_50FLASHDATA</SHORT-NAME><FLASHDATA-REF ID-REF="FD.50"/>
      <SEGMENTS><SEGMENT ID="S50"><SOURCE-START-ADDRESS>00000050</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>{len(app_img)}</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS>
    </DATABLOCK>
  </DATABLOCKS>
  <FLASHDATAS>
    <FLASHDATA ID="FD.30"><SHORT-NAME>FD_30ERASEPROGRROUTI</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{drv.hex().upper()}</DATA></FLASHDATA>
    <FLASHDATA ID="FD.50"><SHORT-NAME>FD_50FLASHDATA</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>00</ENCRYPT-COMPRESS-METHOD><DATA>{bytes(app_img).hex().upper()}</DATA></FLASHDATA>
  </FLASHDATAS>
</MEM></ECU-MEM></ECU-MEMS>
<SECURITYS><SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{sig_hex}</FW-SIGNATURE><FW-CHECKSUM>{crc_hex}</FW-CHECKSUM><VALIDITY-FOR>DB_30ERASEPROGRROUTI</VALIDITY-FOR></SECURITY></SECURITYS>
</FLASH></ODX>""".encode("utf-8")

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("FL_2Q0907572AA_X390___S.odx", odx_xml)
    frf_raw = mrr_frf_decrypt(zbuf.getvalue())

    unpacked = ars4b.extract_ars4b_odx_app_image(frf_raw)
    assert unpacked["emem"] == "2Q0907572AA_X390"
    assert unpacked["app_image"] == bytes(app_img)
    assert unpacked["driver_image"] == drv
    assert unpacked["check_payload"] == chk


def test_forge_launch_gate_sets_buffer_pointer_and_program_image_uds_wraps_seq(tmp_path: Path) -> None:
    fake = _FakeXcp()
    link = _link(fake, in_fbl=True)
    link.forge_launch_gate()
    written = {address: data for address, data in fake.writes}
    assert written[ARS4B_NVM_JOB_FIELDS["buffer"]] == ars4b.ARS4B_RAM_NVM_BUFFER.to_bytes(4, "big")
    assert fake.writes[-1] == (ARS4B_NVM_JOB_FIELDS["state"], b"\x02")

    # Test program_image_uds with >255 blocks so ISO 14229 sequence counter wraps 0xFF -> 0x00 -> 0x01
    img = bytes((i * 13) & 0xFF for i in range(260 * 64))
    fake._write(ars4b.ARS4B_APP_BASE, img)
    uds_calls: list[bytes] = []

    def _fake_uds(payload: bytes, expected_sid: int | None = None, **_kw: object) -> bytes:
        uds_calls.append(bytes(payload))
        if payload[0] == 0x34:
            return b"\x74\x20\x00\x42"  # maxBlockLength = 66 -> 64 B payload per 0x36 block
        if payload[0] == 0x36:
            return bytes([0x76, payload[1]])
        if payload[0] == 0x37:
            return b"\x77"
        return b"\x7e\x00"

    link.uds = _fake_uds  # type: ignore[method-assign]
    st_file = tmp_path / "uds_flash_state.json"
    res = link.program_image_uds(img, block_size=64, state_path=st_file)
    assert res["mode"] == "uds"
    assert res["blocks"] == 260
    xfer_seqs = [c[1] for c in uds_calls if c[0] == 0x36]
    assert xfer_seqs[254] == 0xFF
    assert xfer_seqs[255] == 0x00
    assert xfer_seqs[256] == 0x01
    assert json.loads(st_file.read_text())["dirty"] is False


def test_patch_detection_decodes_uniform_and_4group_swap_and_live_code_flash() -> None:
    from contitool.core.bcm import bcm_aes128_ecb_encrypt

    stock = _stock_image()
    st_stock = ars4b.inspect_app_patch(stock)
    assert st_stock["cp_patched"] is False and st_stock["swap_patched"] is False
    assert st_stock["swap_rows"] == []

    # Uniform legacy swap_level=3 -> decodes 10009003, 10009103, 10009203, 10009303
    uni_img, _ = ars4b.apply_app_patch(stock, cp_off=True, swap_level=3, swap_groups=None)
    st_uni = ars4b.inspect_app_patch(uni_img)
    assert st_uni["cp_patched"] is True and st_uni["swap_patched"] is True
    assert st_uni["swap_mode"] == "uniform" and st_uni["swap_groups"] == [3, 3, 3, 3]
    assert [r["code"] for r in st_uni["swap_rows"]] == ["10009003", "10009103", "10009203", "10009303"]

    # 4-group (8, 3, 5, 7) -> decodes 10009008, 10009103, 10009205, 10009307
    grp_img, _ = ars4b.apply_app_patch(stock, cp_off=True, swap_groups=(8, 3, 5, 7))
    st_grp = ars4b.inspect_app_patch(grp_img)
    assert st_grp["cp_patched"] is True and st_grp["swap_patched"] is True
    assert st_grp["swap_mode"] == "groups" and st_grp["swap_groups"] == [8, 3, 5, 7]
    assert [r["code"] for r in st_grp["swap_rows"]] == ["10009008", "10009103", "10009205", "10009307"]

    # Live XCP probe inside read_keys_state() when GRMSTRM\0 is present at 0x01000010
    fake = _FakeXcp()
    ika = bytes(range(1, 17))
    fake._write(ars4b.ARS4B_RAM_IKA, ika)
    fake._write(ars4b.ARS4B_RAM_IKA_INV, bytes(b ^ 0xFF for b in ika))
    fake._write(ars4b.ARS4B_RAM_AUX, bcm_aes128_ecb_encrypt(ika, ars4b.ARS4B_IKA_CHECK_PLAINTEXT))
    fake._write(0x01000010, b"GRMSTRM\x00")
    for site in ars4b.ARS4B_APP_PATCH_SITES:
        off = ars4b.app_offset(site.va)
        fake._write(site.va, grp_img[off : off + len(site.stock)])
    stub_off = ars4b.app_offset(ars4b.ARS4B_SWAP_STUB_VA)
    fake._write(ars4b.ARS4B_SWAP_STUB_VA, grp_img[stub_off : stub_off + 28])
    live = _link(fake).read_keys_state()
    cf = live["code_flash_patch"]
    assert cf["cp_patched"] is True and cf["swap_patched"] is True
    assert cf["swap_groups"] == [8, 3, 5, 7]
    assert [r["code"] for r in cf["swap_rows"]] == ["10009008", "10009103", "10009205", "10009307"]


def _synthetic_profile_image(prof: ars4b.Ars4bSwProfile) -> bytearray:
    """Build a synthetic application image carrying `prof`'s immutable VLE context, descriptor, and stock patch sites."""
    image = bytearray(b"\xff" * 0x170000)
    image[0x40010:0x40018] = b"GRMSTRM\x00"
    sc_off = ars4b.app_offset(prof.self_check_va)
    ca_off = ars4b.app_offset(prof.cp_is_active_va)
    cm_off = ars4b.app_offset(prof.cp_main_va)
    sg_off = ars4b.app_offset(prof.swap_gate_va)
    st_off = ars4b.app_offset(prof.swap_stub_va)
    for site in prof.patch_sites():
        off = ars4b.app_offset(site.va)
        image[off : off + len(site.stock)] = site.stock
    image[sc_off + 4 : sc_off + 10] = b"\x68\x53\xe8\x02\x48\x03"
    image[sc_off + 20 : sc_off + 28] = b"TRM\x00GRMS"
    image[ca_off - 4 : ca_off] = b"\x70\x00\xb8\x1e"
    image[ca_off + 4 : ca_off + 12] = b"\x74\x63\x17\xff\x00\xd3\x00\x04"
    image[cm_off - 8 : cm_off] = b"\x48\x13\x00\x04\x48\x03\x00\x04"
    image[sg_off - 4 : sg_off] = b"\x18\x60\xc8\x4f"
    image[sg_off + 6 : sg_off + 16] = b"\x7c\x1e\x00\x34\x68\x5e\xe6\x05\x01\xf3"
    image[st_off : st_off + 28] = prof.swap_stub_stock
    t_va = prof.swap_table_ram + 3
    t_lo = t_va & 0xFFFF
    t_hi = ((t_va + (0x10000 if (t_lo & 0x8000) else 0)) >> 16) & 0xFFFF
    image[st_off + 28 : st_off + 32] = ars4b._encode_vle_e_lis(3, t_hi)
    image[st_off + 32 : st_off + 36] = ars4b._encode_vle_e_add16i(3, 3, t_lo)
    image[st_off + 36 : st_off + 42] = b"\x6c\x40\x7c\x63\x00\xae"
    struct.pack_into(
        ">IIIIII",
        image,
        ars4b.ARS4B_APP_DESCRIPTOR_OFFSET,
        ars4b.ARS4B_DESCRIPTOR_MARKER,
        ars4b.ARS4B_APP_BASE,
        ars4b.ARS4B_APP_BASE + len(image) - 1,
        0x04C11DB7,
        0,
        ars4b.ARS4B_DESCRIPTOR_TAIL,
    )
    crc = ars4b.block_crc32(image, ars4b.ARS4B_APP_CRC_FIELD_OFFSET)
    struct.pack_into(">I", image, ars4b.ARS4B_APP_CRC_FIELD_OFFSET, crc)
    return image


def test_multi_version_patching_and_live_ram_autoprobing_across_sw_lineup() -> None:
    from contitool.core.bcm import bcm_aes128_ecb_encrypt

    for sw in ("0155", "0231", "P380", "0396", "X390"):
        prof = ars4b.ARS4B_SW_PROFILES[sw]
        stock = _synthetic_profile_image(prof)
        st0 = ars4b.inspect_app_patch(stock)
        assert st0["sw_profile"] == sw and st0["stock_sites"] == 8 and st0["crc32_ok"] is True

        patched, rep = ars4b.apply_app_patch(stock, cp_off=True, swap_groups=(8, 0, 5, 1))
        assert rep["sw_profile"] == sw and rep["crc32_ok"] is True
        st1 = ars4b.inspect_app_patch(patched)
        assert st1["sw_profile"] == sw and st1["patched_sites"] == 8
        assert st1["cp_patched"] is True and st1["swap_patched"] is True
        assert st1["swap_groups"] == [8, 0, 5, 1]
        assert [r["code"] for r in st1["swap_rows"] if r["active"]] == ["10009008", "10009205", "10009301"]

        # Live XCP read_keys_state() auto-discovers older RAM layout (e.g. 0x400CC264 on 0231) and detects live patch!
        fake = _FakeXcp()
        ika = bytes(range(17, 33))
        fake._write(prof.ram_ika, ika)
        fake._write(prof.ram_ika_inv, bytes(b ^ 0xFF for b in ika))
        fake._write(prof.ram_aux, bcm_aes128_ecb_encrypt(ika, ars4b.ARS4B_IKA_CHECK_PLAINTEXT))
        fake._write(0x01000010, b"GRMSTRM\x00")
        for site in prof.patch_sites():
            off = ars4b.app_offset(site.va)
            fake._write(site.va, patched[off : off + len(site.stock)])
        st_off = ars4b.app_offset(prof.swap_stub_va)
        fake._write(prof.swap_stub_va, patched[st_off : st_off + 28])

        # Even without sw_version hint, ~IKA auto-probing + sibling Code Flash probing finds the exact layout!
        live = _link(fake).read_keys_state()
        assert live["ram_layout_valid"] is True and live["ika_verified"] is True
        assert live["ram_cp_block"] == f"0x{prof.cp_block_ram:08X}"
        assert live["code_flash_patch"]["cp_patched"] is True
        assert live["code_flash_patch"]["swap_groups"] == [8, 0, 5, 1]


def test_read_patch_flash_emits_unified_7_steps_and_resets_stage_timer(tmp_path: Path, monkeypatch) -> None:
    from contitool.can.ars4b import can_ars4b_read_patch_flash
    from contitool.progress import OperationReporter, StepSnapshot

    stock = _synthetic_profile_image(ars4b.ARS4B_SW_PROFILES["0231"])
    (tmp_path / "app.bin").write_bytes(bytes(stock))
    (tmp_path / "dflash.bin").write_bytes(b"GRMSTRM\x00" + b"\xff" * (65536 - 8))

    class _FakeFlashLink:
        via_bridge = False

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def enter_vfbl(self, **kw) -> None:
            pass

        def upload_flash_driver(self, *a, **kw) -> None:
            pass

        def prepare_erase(self) -> None:
            pass

        def erase_segment(self) -> float:
            return 8.1

        def blank_check(self, **kw):
            return [{"address": "0x00FC0000", "blank": True, "data": "ff" * 16}]

        def program_image_uds(self, image: bytes, *, state_path=None, reporter=None, **kw):
            reporter.progress(len(image), len(image), unit="B", detail="0x0112FFFF")
            return {"mode": "uds", "bytes": len(image), "blocks": 360, "elapsed_sec": 74.0, "bytes_per_sec": 24800.0}

        def session(self, mode: int, **kw) -> bytes:
            return bytes([0x50, mode])

        def xcp_connect(self) -> bytes:
            return b"\xff\x00"

        def forge_launch_gate(self) -> None:
            pass

        def uds(self, payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
            return b"\x51\x01"

    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: _FakeFlashLink())

    steps: list[StepSnapshot] = []
    logs: list[tuple[str, str]] = []
    rep = OperationReporter(
        on_step=steps.append,
        on_log=lambda e: logs.append((e.level, e.message)),
    )
    res = can_ars4b_read_patch_flash(
        "port",
        session_dir=tmp_path,
        cp_off=True,
        swap_groups=(8, 3, 5, 7),
        with_dflash=True,
        reporter=rep,
    )
    assert [(s.index, s.total) for s in steps] == [(i, 7) for i in range(1, 8)]
    assert res["patch"]["sw_profile"] == "0231"
    assert any(lvl == "success" and "10009008" in msg for lvl, msg in logs)


def test_can_ars4b_flash_odx_streams_signed_db50_and_db51_pure_uds_without_xcp(tmp_path: Path, monkeypatch) -> None:
    from contitool.can.ars4b import can_ars4b_flash_app

    sig30 = ars4b.ARS4B_DB30_CHECK_PAYLOAD[:128].hex()
    crc30 = ars4b.ARS4B_DB30_CHECK_PAYLOAD[128:].hex()
    sig50 = ("50" * 128)
    crc50 = "6DCB94F8"
    sig51 = ("51" * 128)
    crc51 = "54B3E094"
    odx_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<ODX><FLASH ID="F"><ECU-MEMS><ECU-MEM ID="EM"><SHORT-NAME>EMEM_2Q0907572AA_X390___S</SHORT-NAME><MEM>
  <SESSIONS><SESSION ID="S"><SECURITYS>
    <SECURITY><SECURITY-METHOD>ALFID</SECURITY-METHOD><FW-SIGNATURE>0141</FW-SIGNATURE></SECURITY>
    <SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{sig30}</FW-SIGNATURE><FW-CHECKSUM>{crc30}</FW-CHECKSUM><VALIDITY-FOR>DB_30ERASEPROGRROUTI</VALIDITY-FOR></SECURITY>
    <SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{sig50}</FW-SIGNATURE><FW-CHECKSUM>{crc50}</FW-CHECKSUM><VALIDITY-FOR>DB_50FLASHDATA</VALIDITY-FOR></SECURITY>
    <SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{sig51}</FW-SIGNATURE><FW-CHECKSUM>{crc51}</FW-CHECKSUM><VALIDITY-FOR>DB_51FLASHDATA</VALIDITY-FOR></SECURITY>
  </SECURITYS></SESSION></SESSIONS>
  <DATABLOCKS>
    <DATABLOCK ID="EM.DB_30ERASEPROGRROUTI" TYPE="ERASE_PROGRAMMING_ROUTINE"><SHORT-NAME>DB_30ERASEPROGRROUTI</SHORT-NAME><FLASHDATA-REF ID-REF="FD30"/><SEGMENTS><SEGMENT ID="S30"><SOURCE-START-ADDRESS>30</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>812</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>
    <DATABLOCK ID="EM.DB_50FLASHDATA" TYPE="FLASH_DATA"><SHORT-NAME>DB_50FLASHDATA</SHORT-NAME><FLASHDATA-REF ID-REF="FD50"/><SEGMENTS><SEGMENT ID="S50"><SOURCE-START-ADDRESS>50</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>8192</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>
    <DATABLOCK ID="EM.DB_51FLASHDATA" TYPE="FLASH_DATA"><SHORT-NAME>DB_51FLASHDATA</SHORT-NAME><FLASHDATA-REF ID-REF="FD51"/><SEGMENTS><SEGMENT ID="S51"><SOURCE-START-ADDRESS>51</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>4096</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>
  </DATABLOCKS>
  <FLASHDATAS>
    <FLASHDATA ID="FD30"><SHORT-NAME>FD_30</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{ars4b.ARS4B_DB30_STREAM.hex()}</DATA></FLASHDATA>
    <FLASHDATA ID="FD50"><SHORT-NAME>FD_50</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{('AA' * 5000)}</DATA></FLASHDATA>
    <FLASHDATA ID="FD51"><SHORT-NAME>FD_51</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{('BB' * 256)}</DATA></FLASHDATA>
  </FLASHDATAS>
</MEM></ECU-MEM></ECU-MEMS></FLASH></ODX>""".encode("utf-8")

    uds_log: list[bytes] = []

    class _PureUdsOdxLink:
        via_bridge = False

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def enter_vfbl(self, **kw) -> None:
            pass

        def upload_flash_driver(self, *a, **kw) -> None:
            pass

        def tester_present(self) -> None:
            pass

        def session(self, mode: int, **kw) -> bytes:
            return bytes([0x50, mode])

        def read_did(self, did: int, **kw) -> bytes:
            if did == 0xF186:
                return b"\x01"
            if did == 0xF189:
                return b"X390"
            return b""

        def login_app_level3(self) -> None:
            pass

        def enable_xcp_gate(self) -> None:
            uds_log.append(b"\x2e\x51\xcc\x01")

        def xcp_connect(self) -> bytes:
            raise AssertionError("ODX pure-UDS flashing must not call XCP")

        def uds(self, payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
            uds_log.append(bytes(payload[:12]))
            if payload[:4] == b"\x31\x01\xff\x00":
                return b"\x71\x01\xff\x00\x00"
            if payload[:1] == b"\x34":
                return b"\x74\x20\x0f\xff"
            if payload[:1] == b"\x36":
                return bytes([0x76, payload[1]])
            if payload == b"\x37":
                return b"\x77"
            if payload[:4] == b"\x31\x01\x02\x02":
                return b"\x71\x01\x02\x02\x00"
            if payload == b"\x31\x01\xff\x01":
                return b"\x71\x01\xff\x01\x00"
            if payload[:1] == b"\x11":
                return b"\x51\x01"
            return b"\x7e\x00"

    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: _PureUdsOdxLink())
    monkeypatch.setattr("contitool.can.ars4b.time.sleep", lambda *_a: None)
    res = can_ars4b_flash_app("port", image=odx_xml, session_dir=tmp_path)
    assert res["mode"] == "odx_uds"
    assert [b["name"] for b in res["blocks"]] == ["DB_50FLASHDATA", "DB_51FLASHDATA"]
    assert res["app_booted"] is True and res["booted_sw_version"] == "X390" and res["xcp_gate_armed"] is True
    assert b"\x31\x01\xff\x00\x04\x00\x00\x00\x50" in uds_log
    assert b"\x31\x01\xff\x00\x04\x00\x00\x00\x51" in uds_log
    assert b"\x31\x01\xff\x01" in uds_log


def test_parse_uds_swap_3c00_and_series_51cc_patch_unlock() -> None:
    payload = bytes.fromhex(
        "10009003ff"  # Group 0: 10009003 licensed
        "10009203ff"  # Group 2: 10009203 licensed
        "10009102b0"  # Group 1: 10009102 not licensed
    )
    rows = ars4b.parse_uds_swap_3c00(payload)
    assert len(rows) == 4
    desc = ars4b.ars4b_describe_swap_table(rows)
    active_codes = [r["code"] for r in desc if r["licensed"] and r["level"] > 0]
    assert active_codes == ["10009003", "10009203"]
    assert ars4b.parse_uds_swap_3c00(bytes(5))[0]["licensed"] is False

    # Synthetic series 0397 image carrying immutable VLE context + 51CC write gate + 0x2345 startup shutoff
    prof_397 = ars4b.ARS4B_SW_PROFILES["0397"]
    img = bytearray(b"\xff" * 0x1C0000)
    img[0x40010:0x40018] = b"GRMSTRM\x00"
    img[0x40040:0x40044] = b"0397"
    for site in prof_397.patch_sites():
        off = ars4b.app_offset(site.va)
        img[off : off + len(site.stock)] = site.stock
    sc_off = ars4b.app_offset(prof_397.self_check_va)
    ca_off = ars4b.app_offset(prof_397.cp_is_active_va)
    cm_off = ars4b.app_offset(prof_397.cp_main_va)
    sg_off = ars4b.app_offset(prof_397.swap_gate_va)
    stub_off = ars4b.app_offset(prof_397.swap_stub_va)
    img[sc_off + 4 : sc_off + 10] = b"\x68\x53\xe8\x02\x48\x03"
    img[ca_off - 4 : ca_off] = b"\x70\x00\xb8\x1e"
    img[ca_off + 4 : ca_off + 12] = b"\x74\x63\x17\xff\x00\xd3\x00\x04"
    img[cm_off - 8 : cm_off] = b"\x48\x13\x00\x04\x48\x03\x00\x04"
    img[sg_off - 4 : sg_off] = b"\x18\x60\xc8\x4f"
    img[sg_off + 6 : sg_off + 16] = b"\x7c\x1e\x00\x34\x68\x5e\xe6\x05\x01\xf3"
    img[stub_off : stub_off + len(prof_397.swap_stub_stock)] = prof_397.swap_stub_stock
    img[stub_off + 36 : stub_off + 42] = b"\x6c\x40\x7c\x63\x00\xae"
    g_off = ars4b.app_offset(0x01034128)
    s_off = ars4b.app_offset(0x010341F4)
    img[g_off : g_off + 18] = bytes.fromhex("67f0e20a880167e0e6034803e80c4a204813")
    img[s_off : s_off + 12] = bytes.fromhex("73fb04ba0cf0e22070040345")
    struct.pack_into(
        ">IIIIII",
        img,
        ars4b.ARS4B_APP_DESCRIPTOR_OFFSET,
        ars4b.ARS4B_DESCRIPTOR_MARKER,
        0x00FC0000,
        0x00FC0000 + len(img) - 1,
        0x04C11DB7,
        0,
        ars4b.ARS4B_DESCRIPTOR_TAIL,
    )
    crc_off = ars4b.ARS4B_APP_CRC_FIELD_OFFSET
    img[crc_off : crc_off + 4] = b"\x00\x00\x00\x00"
    img[crc_off : crc_off + 4] = ars4b.block_crc32(img, crc_off).to_bytes(4, "big")

    insp_stock = ars4b.inspect_app_patch(img)
    assert insp_stock["sw_profile"] == "0397"
    assert insp_stock["total_sites"] == 8
    assert insp_stock["xcp_gate_state"] == "locked"

    patched, rep = ars4b.apply_app_patch(img, cp_off=True, swap_groups=(8, 3, 5, 7))
    assert "XCP gate (51CC)" in rep["applied"]
    assert rep["crc32_ok"] is True
    insp_patched = ars4b.inspect_app_patch(patched)
    assert insp_patched["total_sites"] == 8 and insp_patched["patched_sites"] == 8
    assert insp_patched["xcp_gate_state"] == "patched"


def test_can_ars4b_status_falls_back_to_uds_when_51cc_is_locked_on_0397(monkeypatch: pytest.MonkeyPatch) -> None:
    from contitool.can.ars4b import Ars4bXcpLockedError, can_ars4b_read_keys, can_ars4b_status
    from contitool.can.transport import UdsNegativeResponse

    class _Series0397Link:
        via_bridge = False

        def __init__(self, *, xcp_open: bool = False) -> None:
            self._xcp_open = xcp_open

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def session(self, mode: int, **kw) -> bytes:
            return bytes([0x50, mode])

        def read_passport(self) -> dict[str, str]:
            return {"part_number": "2Q0907572AB", "sw_version": "0397", "hw_version": "H07"}

        def uds(self, payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
            if payload == b"\x19\x02\xff":
                # Active U110100 (0xD01100, status 0x2F)
                return b"\x59\x02\xff\xd0\x11\x00\x2f"
            return b"\x7e\x00"

        def login_app_level3(self) -> None:
            return None

        def enable_xcp_gate(self) -> None:
            raise UdsNegativeResponse(0x2E, 0x22, b"\x7f\x2e\x22")

        def xcp_connect(self) -> bytes:
            if self._xcp_open:
                return b"\xff\x00"
            raise TimeoutError("No CAN frame from 0x1BFEBA01 within 2.0s")

        def read_keys_state(self) -> dict[str, object]:
            return {
                "sw_profile": "0397",
                "ram_layout_valid": True,
                "cp_active": False,
                "cp_counter": 0,
                "cp_source_counter": 31,
                "swap_table": [],
            }

        def read_did(self, did: int, **kw) -> bytes:
            if did == 0x3C00:
                return bytes.fromhex("10009003ff10009203ff")
            if did == 0x3C0A:
                return bytes.fromhex("a1b2c3d4e5")
            return b""

    warnings: list[str] = []

    class _Rep:
        def step(self, *a, **k) -> None:
            pass

        def info(self, msg: str) -> None:
            pass

        def success(self, msg: str) -> None:
            pass

        def warning(self, msg: str) -> None:
            warnings.append(msg)

    # 1) Stock 0397 where 51CC returns 7F 2E 22 and XCP is closed -> clean UDS fallback, zero warnings!
    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: _Series0397Link(xcp_open=False))
    st_uds = can_ars4b_status("port", reporter=_Rep())  # type: ignore[arg-type]
    assert warnings == []
    assert st_uds["gate_error"] is None
    assert st_uds["state"]["state_source"] == "uds"
    assert st_uds["state"]["xcp_gate_locked"] is True
    assert st_uds["state"]["cp_active"] is True
    assert st_uds["state"]["vcrn_hex"] == "A1B2C3D4E5"
    fecs = [r["code"] for r in ars4b.ars4b_describe_swap_table(st_uds["state"]["swap_table"]) if r["licensed"]]
    assert fecs == ["10009003", "10009203"]

    # 2) 51CC returns 7F 2E 22 while XCP slave is already open -> full XCP state succeeds!
    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: _Series0397Link(xcp_open=True))
    st_xcp = can_ars4b_status("port", reporter=_Rep())  # type: ignore[arg-type]
    assert st_xcp["state"]["cp_counter"] == 0

    # 3) Explicit read_keys when raw VFBL XCP is unavailable raises Ars4bXcpLockedError
    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: _Series0397Link(xcp_open=False))
    with pytest.raises(Ars4bXcpLockedError, match="0397"):
        can_ars4b_read_keys("port")


def _build_synthetic_fee_cluster(
    *,
    erase_count: int,
    valid_marker: int = 0xA5A5A5A5,
    records: list[tuple[int, int, bytes]],
) -> bytes:
    """Build a synthetic 32 KiB Continental S32R274 FEE cluster (`0x00808000` / `0x00810000`)."""
    cluster = bytearray(b"\xff" * 0x8000)
    cluster[0] = erase_count & 0xFF
    cluster[1:4] = b"\x00\x00\x00"
    struct.pack_into(">I", cluster, 0x04, valid_marker)
    off = 0x08
    for block_num, version, ciphertext16 in records:
        assert len(ciphertext16) == 16
        struct.pack_into(">HHHH", cluster, off, block_num, version, 0x0012, 0x0000)
        cluster[off + 8 : off + 16] = b"\xff" * 8
        crc16 = ars4b.ars4b_crc16_nvm(ciphertext16)
        framed = b"\x0a" + ciphertext16 + crc16.to_bytes(2, "big") + b"\x0a"
        cluster[off + 16 : off + 36] = framed
        off += 40  # 8-byte aligned step >= 36
    return bytes(cluster)


def test_vfbl_nvm_fee_key_decryption_flash_speed_upgrade_and_x_odx_auto_unlock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contitool.can.ars4b import (
        ARS4B_NVM_JOB_FIELDS,
        Ars4bXcpLockedError,
        can_ars4b_patch_and_flash_image,
        can_ars4b_read_keys,
        can_ars4b_read_memory,
    )
    from contitool.can.transport import UdsNegativeResponse
    from contitool.core.bcm import bcm_aes128_ecb_encrypt

    fake_xcp = _FakeXcp()
    real_link = _link(fake_xcp, in_fbl=False)
    busy_left = {"n": 2}

    # 1) Test enable_xcp_gate retry on NRC 0x21 (busyRepeatRequest right after reboot)
    def _uds_busy_then_ok(payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
        if payload == b"\x2e\x51\xcc\x01":
            if busy_left["n"] > 0:
                busy_left["n"] -= 1
                raise UdsNegativeResponse(0x2E, 0x21, b"\x7f\x2e\x21")
            return b"\x6e\x51\xcc"
        return b"\x7e\x00"

    monkeypatch.setattr("contitool.can.ars4b.time.sleep", lambda *_a: None)
    real_link.uds = _uds_busy_then_ok  # type: ignore[method-assign]
    real_link.enable_xcp_gate()
    assert busy_left["n"] == 0

    # 2) Test forge_xcp_gate writes 18-byte 0xDCBA payload into VFBL NvM block 4 (Application Block 2)
    fake_xcp.writes.clear()
    real_link.forge_xcp_gate()
    fields = ARS4B_NVM_JOB_FIELDS
    assert fake_xcp.writes[-1] == (fields["state"], b"\x02")
    written = {addr: data for addr, data in fake_xcp.writes}
    assert written[fields["length"]] == (18).to_bytes(2, "big")
    assert written[fields["block"]] == (4).to_bytes(2, "big")
    assert fake_xcp._read(ars4b.ARS4B_RAM_NVM_BUFFER, 18) == b"\xdc\xba" + bytes(16)

    # 3) Test parse_ars4b_vfbl_nvm_keys + Ars4bCanLink.read_keys_state_vfbl (AES-128-ECB K_NVM + CRC-16-CCITT)
    k_nvm = bytes.fromhex("2357bd335cd19465c592023309d48b2f")
    ika_plain = bytes.fromhex("f48d012849d295554c848d0cd8e1eb23")
    gfa_plain = bytes.fromhex("25759f812e3fbc943567147f8a600ebd")
    ks_plain = bytes.fromhex("aabbccdd55555555555555010000001f")

    hw_dataset = bytearray(b"\xff" * ars4b.ARS4B_HW_DATASET_SIZE)
    hw_dataset[0x25 : 0x25 + 16] = k_nvm

    def _enc_rec(block_id: int, version: int, plain16: bytes) -> tuple[int, int, bytes]:
        enc = bcm_aes128_ecb_encrypt(k_nvm, plain16)
        return block_id, version, enc

    old_ika = bytes.fromhex("11" * 16)
    cluster0 = _build_synthetic_fee_cluster(
        erase_count=5,
        records=[_enc_rec(0x0024, 1, old_ika), _enc_rec(0x0023, 1, gfa_plain)],
    )
    cluster1 = _build_synthetic_fee_cluster(
        erase_count=6,
        records=[
            _enc_rec(0x0024, 2, ika_plain),
            _enc_rec(0x0023, 2, gfa_plain),
            _enc_rec(0x0026, 2, ks_plain),
        ],
    )
    parsed_nvm = ars4b.parse_ars4b_vfbl_nvm_keys(bytes(hw_dataset), (cluster0, cluster1), sw_version="0397")
    assert parsed_nvm["state_source"] == "vfbl_nvm"
    assert parsed_nvm["ika_hex"] == ika_plain.hex()
    assert parsed_nvm["gfa_hex"] == gfa_plain.hex()
    assert parsed_nvm["ks_meta_hex"] == ks_plain.hex()
    assert parsed_nvm["cp_source_counter"] == 0x1F
    assert parsed_nvm["nvm_crc16_ok"] is True
    assert parsed_nvm["ika_verified"] is True and parsed_nvm["ram_layout_valid"] is True

    # Populate _FakeXcp memory at 0x00F9D3B8 + 0x00808000..0x00817FFF and run link.read_keys_state_vfbl()
    fake_vfbl_xcp = _FakeXcp()
    fake_vfbl_xcp._write(ars4b.ARS4B_HW_DATASET_ADDR, bytes(hw_dataset))
    fake_vfbl_xcp._write(ars4b.ARS4B_FEE_CLUSTER0_ADDR, cluster0)
    fake_vfbl_xcp._write(ars4b.ARS4B_FEE_CLUSTER1_ADDR, cluster1)
    vfbl_link = _link(fake_vfbl_xcp, in_fbl=True)
    vfbl_state = vfbl_link.read_keys_state_vfbl(sw_version="0231")
    assert vfbl_state["state_source"] == "vfbl_nvm"
    assert vfbl_state["ika_hex"] == ika_plain.hex()
    assert vfbl_state["gfa_hex"] == gfa_plain.hex()
    assert vfbl_state["cp_source_counter"] == 31

    # 4) Gen1 K/0231 where App RAM layout mismatches AND App lacks 240 B UPLOAD -> auto-switches to VFBL!
    k0231_events: list[str] = []

    class _Gen1K0231Link:
        via_gateway = False
        via_bridge = False
        in_fbl = False
        _app_block_upload_unsupported = True

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def session(self, mode: int, **kw) -> bytes:
            k0231_events.append(f"10_{mode:02X}")
            return bytes([0x50, mode])

        def read_passport(self) -> dict[str, str]:
            return {"part_number": "2Q0907572K", "sw_version": "0231", "hw_version": "H04"}

        def read_did(self, did: int, **kw) -> bytes:
            if did == 0xF186:
                return b"\x02" if self.in_fbl else b"\x01"
            return b""

        def login_app_level3(self) -> None:
            pass

        def enable_xcp_gate(self) -> None:
            pass

        def enter_vfbl(self, **kw) -> None:
            k0231_events.append("enter_vfbl")
            self.in_fbl = True

        def xcp_connect(self) -> bytes:
            k0231_events.append(f"xcp_connect(fbl={self.in_fbl})")
            return b"\xff\x00"

        def xcp_upload(self, address: int, count: int) -> bytes:
            assert self.in_fbl is True
            return b"\xaa" * count

        def read_memory(self, address: int, length: int, **kw) -> bytes:
            assert self.in_fbl is True
            return b"\x55" * length

        def read_keys_state(self) -> dict[str, object]:
            return {"ram_layout_valid": False, "ika_hex": "00" * 16, "gfa_hex": "00" * 16}

        def read_keys_state_vfbl(self, **kw) -> dict[str, object]:
            assert self.in_fbl is True
            k0231_events.append("read_keys_state_vfbl")
            return dict(vfbl_state)

        def uds(self, payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
            if payload == b"\x11\x01":
                k0231_events.append("reset_11_01")
                self.in_fbl = False
                return b"\x51\x01"
            return b"\x7e\x00"

    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: _Gen1K0231Link())
    keys_k0231 = can_ars4b_read_keys("port")
    assert keys_k0231["state_source"] == "vfbl_nvm"
    assert keys_k0231["ika_hex"] == ika_plain.hex()
    assert "enter_vfbl" in k0231_events and "read_keys_state_vfbl" in k0231_events and "reset_11_01" in k0231_events

    k0231_events.clear()
    mem_k0231 = can_ars4b_read_memory("port", region="dflash", session_dir=tmp_path / "k0231_df")
    assert mem_k0231["read_mode"] == "vfbl"
    assert "enter_vfbl" in k0231_events and "reset_11_01" in k0231_events

    # 5) Locked stock 0397 (0x2345): unlock_odx_bytes unlocks via pure-UDS X-ODX for keys & dflash,
    #    refuses unlock_odx_bytes on region="app", and unlocks + flashes DB_51 + patched DB_50 on series ODX!
    locked_flag = {"locked": True}
    odx_flashes: list[bytes] = []

    def _fake_flash_odx(port: str, *, odx_or_frf_bytes: bytes, **kw):
        odx_flashes.append(odx_or_frf_bytes)
        locked_flag["locked"] = False
        return {"mode": "odx_uds", "sw_version": "X390", "xcp_gate_armed": True}

    class _Locked0397Link:
        via_gateway = False
        via_bridge = False
        in_fbl = False

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def session(self, mode: int, **kw) -> bytes:
            return bytes([0x50, mode])

        def read_passport(self) -> dict[str, str]:
            return {"part_number": "2Q0907572AB", "sw_version": "0397" if locked_flag["locked"] else "X390"}

        def read_did(self, did: int, **kw) -> bytes:
            if did == 0xF186:
                return b"\x02" if self.in_fbl else b"\x01"
            return b""

        def login_app_level3(self) -> None:
            pass

        def enable_xcp_gate(self) -> None:
            if locked_flag["locked"]:
                raise UdsNegativeResponse(0x2E, 0x22, b"\x7f\x2e\x22")

        def enter_vfbl(self, **kw) -> None:
            self.in_fbl = True

        def upload_flash_driver(self, *a, **kw) -> None:
            pass

        def prepare_erase(self, *, clear_db51: bool = False) -> None:
            if locked_flag["locked"]:
                raise TimeoutError("VFBL XCP disabled by 0x2345")

        def erase_segment(self) -> float:
            return 1.0

        def blank_check(self, **kw):
            return [{"address": "0x00FC0000", "blank": True}]

        def program_image_uds(self, image: bytes, **kw):
            return {"mode": "uds", "bytes": len(image), "blocks": 10, "elapsed_sec": 1.0, "bytes_per_sec": 25000.0}

        def forge_launch_gate(self) -> None:
            pass

        def xcp_connect(self) -> bytes:
            if locked_flag["locked"]:
                raise TimeoutError("XCP disabled by 0x2345 in both App and VFBL")
            return b"\xff\x00"

        def xcp_upload(self, address: int, count: int) -> bytes:
            return b"\xdd" * count

        def read_memory(self, address: int, length: int, **kw) -> bytes:
            return b"\xcc" * length

        def read_keys_state(self) -> dict[str, object]:
            return {"ram_layout_valid": True, "ika_hex": ika_plain.hex(), "gfa_hex": gfa_plain.hex(), "swap_table": []}

        def read_keys_state_vfbl(self, **kw) -> dict[str, object]:
            return dict(vfbl_state)

        def uds(self, payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
            if payload[:1] == b"\x11":
                self.in_fbl = False
                return b"\x51\x01"
            return b"\x7e\x00"

    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: _Locked0397Link())
    monkeypatch.setattr("contitool.can.ars4b.can_ars4b_flash_odx", _fake_flash_odx)

    # Refuses unlock_odx_bytes when requested region overlaps Application (0x00FC0000)
    with pytest.raises(Ars4bXcpLockedError):
        can_ars4b_read_memory("port", region="app", unlock_odx_bytes=b"FAKE_X390_ODX")
    assert odx_flashes == []

    # Unlocks via X390 ODX and reads keys when unlock_odx_bytes is provided
    unlocked_keys = can_ars4b_read_keys("port", via_vfbl=True, unlock_odx_bytes=b"FAKE_X390_ODX")
    assert len(odx_flashes) == 1
    assert unlocked_keys["ika_hex"] == ika_plain.hex()
    assert unlocked_keys["state_source"] == "vfbl_nvm"

    # Re-lock and verify can_ars4b_patch_and_flash_image auto-unlocks via X390 ODX then flashes patched image!
    locked_flag["locked"] = True
    odx_flashes.clear()
    pf_res = can_ars4b_patch_and_flash_image(
        "port",
        source_bytes=bytes(_stock_image()),
        unlock_odx_bytes=b"FAKE_X390_ODX",
        cp_off=True,
        swap_groups=(8, 3, 5, 7),
    )
    assert len(odx_flashes) == 1
    assert pf_res["xcp_unlock_odx"]["sw_version"] == "X390"
    assert pf_res["patch"]["cp_off"] is True

    # 6) Regression for real-bench 62 F1 86 01 stale RX race in enter_vfbl(reset_if_in_vfbl=True)
    #    and unlock_first=True skipping pointless locked-XCP probe/reboot before flashing X-ODX!
    locked_flag["locked"] = True
    odx_flashes.clear()
    probed_before_unlock = {"count": 0}
    orig_enable = _Locked0397Link.enable_xcp_gate

    def _track_enable(self) -> None:
        if locked_flag["locked"]:
            probed_before_unlock["count"] += 1
        orig_enable(self)

    _Locked0397Link.enable_xcp_gate = _track_enable  # type: ignore[method-assign]
    fast_keys = can_ars4b_read_keys("port", unlock_odx_bytes=b"USER_PICKED_X390_ODX", unlock_first=True)
    assert probed_before_unlock["count"] == 0
    assert odx_flashes == [b"USER_PICKED_X390_ODX"]
    assert fast_keys["ika_hex"] == ika_plain.hex()

    stale_drained = {"n": 0}
    stale_queue = {"has_stale_62f18601": True}
    vfbl_probe_link = _link(_FakeXcp(), in_fbl=False)
    vfbl_probe_link.drain_until_quiet = lambda *_a, **_k: stale_drained.__setitem__("n", stale_drained["n"] + 1) or stale_queue.__setitem__("has_stale_62f18601", False) or 1  # type: ignore[attr-defined]
    vfbl_probe_link.read_did = lambda did, **_k: (_ for _ in ()).throw(TimeoutError("booting")) if (did == 0xF186 and stale_drained["n"] <= 1) else b"\x02"  # type: ignore[method-assign]
    vfbl_probe_link.session = lambda mode, **_k: (_ for _ in ()).throw(RuntimeError("Unexpected UDS response for 0x10 (expected 0x50): 62f18601")) if stale_queue["has_stale_62f18601"] else bytes([0x50, mode])  # type: ignore[method-assign]
    vfbl_probe_link.login_app_level3 = lambda: (_ for _ in ()).throw(UdsNegativeResponse(0x27, 0x7F, b"\x7f\x27\x7f"))  # type: ignore[method-assign]
    vfbl_probe_link.tester_present = lambda: None  # type: ignore[method-assign]
    vfbl_probe_link.login_vfbl_sa2 = lambda: None  # type: ignore[method-assign]
    vfbl_probe_link.uds = lambda payload, expected_sid=None, **_k: b"\x6e\xf1\x5a"  # type: ignore[method-assign]
    vfbl_probe_link.enter_vfbl(reset_if_in_vfbl=True)
    assert vfbl_probe_link.in_fbl is True
    assert stale_drained["n"] >= 2


def test_patch_and_flash_series_odx_flashes_signed_db51_and_patched_db50_preventing_b200087(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contitool.can.ars4b import can_ars4b_patch_and_flash_image
    from contitool.core.ars4b import resolve_companion_db51_for_app_file

    # Build a synthetic 0397 application image + wrap it in an ODX container with signed DB_30 + DB_50 + DB_51
    prof_397 = ars4b.ARS4B_SW_PROFILES["0397"]
    app_397 = _synthetic_profile_image(prof_397)
    app_397[0x40040:0x40050] = b"2Q0907572AB_0397"
    g_off = ars4b.app_offset(0x01034128)
    s_off = ars4b.app_offset(0x010341F4)
    app_397[g_off : g_off + 18] = bytes.fromhex("67f0e20a880167e0e6034803e80c4a204813")
    app_397[s_off : s_off + 12] = bytes.fromhex("73fb04ba0cf0e22070040345")
    crc_off = ars4b.ARS4B_APP_CRC_FIELD_OFFSET
    app_397[crc_off : crc_off + 4] = b"\x00\x00\x00\x00"
    app_397[crc_off : crc_off + 4] = ars4b.block_crc32(app_397, crc_off).to_bytes(4, "big")

    sig30 = ars4b.ARS4B_DB30_CHECK_PAYLOAD[:128].hex()
    crc30 = ars4b.ARS4B_DB30_CHECK_PAYLOAD[128:].hex()
    sig50 = "50" * 128
    crc50 = "11223344"
    sig51 = "51" * 128
    crc51 = "AABBCCDD"
    db51_stream = b"\x00\x01\x00\x00" + (b"\x51" * 320)
    odx_397 = f"""<?xml version="1.0" encoding="UTF-8"?>
<ODX><FLASH ID="F"><ECU-MEMS><ECU-MEM ID="EM"><SHORT-NAME>EMEM_2Q0907572AB_0397___S</SHORT-NAME><MEM>
  <SESSIONS><SESSION ID="S"><SECURITYS>
    <SECURITY><SECURITY-METHOD>ALFID</SECURITY-METHOD><FW-SIGNATURE>0141</FW-SIGNATURE></SECURITY>
    <SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{sig30}</FW-SIGNATURE><FW-CHECKSUM>{crc30}</FW-CHECKSUM><VALIDITY-FOR>DB_30ERASEPROGRROUTI</VALIDITY-FOR></SECURITY>
    <SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{sig50}</FW-SIGNATURE><FW-CHECKSUM>{crc50}</FW-CHECKSUM><VALIDITY-FOR>DB_50FLASHDATA</VALIDITY-FOR></SECURITY>
    <SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{sig51}</FW-SIGNATURE><FW-CHECKSUM>{crc51}</FW-CHECKSUM><VALIDITY-FOR>DB_51FLASHDATA</VALIDITY-FOR></SECURITY>
  </SECURITYS></SESSION></SESSIONS>
  <DATABLOCKS>
    <DATABLOCK ID="EM.DB_30ERASEPROGRROUTI" TYPE="ERASE_PROGRAMMING_ROUTINE"><SHORT-NAME>DB_30ERASEPROGRROUTI</SHORT-NAME><FLASHDATA-REF ID-REF="FD30"/><SEGMENTS><SEGMENT ID="S30"><SOURCE-START-ADDRESS>30</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>812</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>
    <DATABLOCK ID="EM.DB_50FLASHDATA" TYPE="FLASH_DATA"><SHORT-NAME>DB_50FLASHDATA</SHORT-NAME><FLASHDATA-REF ID-REF="FD50"/><SEGMENTS><SEGMENT ID="S50"><SOURCE-START-ADDRESS>50</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>{len(app_397)}</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>
    <DATABLOCK ID="EM.DB_51FLASHDATA" TYPE="FLASH_DATA"><SHORT-NAME>DB_51FLASHDATA</SHORT-NAME><FLASHDATA-REF ID-REF="FD51"/><SEGMENTS><SEGMENT ID="S51"><SOURCE-START-ADDRESS>51</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>32728</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>
  </DATABLOCKS>
  <FLASHDATAS>
    <FLASHDATA ID="FD30"><SHORT-NAME>FD_30</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{ars4b.ARS4B_DB30_STREAM.hex()}</DATA></FLASHDATA>
    <FLASHDATA ID="FD50"><SHORT-NAME>FD_50</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>00</ENCRYPT-COMPRESS-METHOD><DATA>{bytes(app_397).hex()}</DATA></FLASHDATA>
    <FLASHDATA ID="FD51"><SHORT-NAME>FD_51</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{db51_stream.hex()}</DATA></FLASHDATA>
  </FLASHDATAS>
</MEM></ECU-MEM></ECU-MEMS></FLASH></ODX>""".encode("utf-8")

    # Also verify sibling .odx auto-discovery for an already-saved *_cp_swap.bin without sidecar!
    sib_dir = tmp_path / "sibling_test"
    sib_dir.mkdir()
    (sib_dir / "FL_2Q0907572AB_0397___S.odx").write_bytes(odx_397)
    patched_only, _ = ars4b.apply_app_patch(bytes(app_397), cp_off=True, swap_groups=(8, 3, 5, 7))
    bin_without_sidecar = sib_dir / "FL_2Q0907572AB_0397___S_cp_swap.bin"
    bin_without_sidecar.write_bytes(patched_only)
    auto_db51 = resolve_companion_db51_for_app_file(bin_without_sidecar)
    assert auto_db51 is not None
    assert auto_db51["block_id"] == 0x51
    assert auto_db51["stream"] == db51_stream
    assert auto_db51["source_container"] == "FL_2Q0907572AB_0397___S.odx"

    ops: list[str] = []

    class _HybridOdxPatchLink:
        via_bridge = False
        in_fbl = False

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def enter_vfbl(self, **kw) -> None:
            ops.append("enter_vfbl")
            self.in_fbl = True

        def upload_flash_driver(self, *a, **kw) -> None:
            ops.append("upload_db30")

        def prepare_erase(self, *, clear_db51: bool = False) -> None:
            ops.append(f"prepare_erase(clear_db51={clear_db51})")

        def tester_present(self) -> None:
            pass

        def erase_segment(self) -> float:
            ops.append("erase_0x50")
            return 8.0

        def blank_check(self, **kw):
            ops.append("blank_check_0x50")
            return [{"address": "0x00FC0000", "blank": True}]

        def program_image_uds(self, image: bytes, **kw):
            ops.append("program_db50_patched")
            insp = ars4b.inspect_app_patch(image)
            assert insp["cp_patched"] is True
            assert insp["swap_groups"] == [8, 3, 5, 7]
            assert insp["xcp_gate_state"] == "patched"
            assert insp["crc32_ok"] is True
            return {"mode": "uds", "bytes": len(image), "blocks": 280, "elapsed_sec": 68.0, "bytes_per_sec": 25000.0}

        def session(self, mode: int, **kw) -> bytes:
            return bytes([0x50, mode])

        def xcp_connect(self) -> bytes:
            return b"\xff\x00"

        def forge_launch_gate(self) -> None:
            ops.append("forge_launch_gate")

        def read_did(self, did: int, **kw) -> bytes:
            if did == 0xF186:
                return b"\x01"
            return b""

        def login_app_level3(self) -> None:
            pass

        def enable_xcp_gate(self) -> None:
            ops.append("arm_51cc_after_boot")

        def uds(self, payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
            if payload == b"\x31\x01\xff\x00\x04\x00\x00\x00\x51":
                ops.append("erase_0x51")
                return b"\x71\x01\xff\x00\x00"
            if payload[:4] == b"\x34\xa0\x41\x51":
                ops.append("rd_0x51")
                return b"\x74\x20\x0f\xff"
            if payload[:1] == b"\x36":
                return bytes([0x76, payload[1]])
            if payload == b"\x37":
                return b"\x77"
            if payload[:4] == b"\x31\x01\x02\x02":
                assert payload[4:] == bytes.fromhex(sig51 + crc51)
                ops.append("check_memory_0x51_rsa1024")
                return b"\x71\x01\x02\x02\x00"
            if payload == b"\x11\x01":
                ops.append("reset_11_01")
                self.in_fbl = False
                return b"\x51\x01"
            return b"\x7e\x00"

    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: _HybridOdxPatchLink())
    monkeypatch.setattr("contitool.can.ars4b.time.sleep", lambda *_a: None)
    sess = tmp_path / "pf_sess"
    res = can_ars4b_patch_and_flash_image(
        "port",
        source_bytes=odx_397,
        cp_off=True,
        swap_groups=(8, 3, 5, 7),
        session_dir=sess,
    )
    assert ops == [
        "enter_vfbl",
        "upload_db30",
        "prepare_erase(clear_db51=True)",
        "erase_0x51",
        "rd_0x51",
        "check_memory_0x51_rsa1024",
        "erase_0x50",
        "blank_check_0x50",
        "program_db50_patched",
        "forge_launch_gate",
        "reset_11_01",
        "arm_51cc_after_boot",
    ]
    assert res["flash"]["db51"]["block_id"] == "0x51"
    assert res["flash"]["xcp_gate_armed"] is True
    assert (sess / "app_patched.bin").is_file()
    assert (sess / "app_patched.bin.db51.json").is_file()


def test_vnci_dpdu_hardware_isotp_and_j533_ram_bridge_end_to_end(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify VNCI D-PDU RawMode + hardware ISO-TP (0x757/0x7C1) + 29-bit XCP across direct CAN and J533 RAM-bridge."""
    import collections
    import contextlib
    import zlib
    import can

    from contitool.can.ars4b import (
        ARS4B_BRIDGE_RX_FILTER,
        ARS4B_XCP_PROTECTION_BYTE,
        _DISCOVERED_ARS4B_BRIDGE_CHANNEL_BY_PORT,
        Ars4bCanLink,
        _managed_ars4b_link,
        can_ars4b_flash_app,
        can_ars4b_flash_odx,
        can_ars4b_status,
        can_ars4b_write_keys,
    )
    from contitool.can.j2534 import J2534BufferOverflowError

    monkeypatch.setattr("contitool.can.ars4b.time.sleep", lambda *_a: None)

    class _MockVnciDpduBus:
        """Simulates `DPduBus` switching between 11/29-bit RawMode and hardware `ISO_15765` (`uds_session`)."""

        def __init__(self, *, allow_hw_uds: bool = True, uds_only: bool = False) -> None:
            self.every_id_raw = not uds_only
            self.uds_only = uds_only
            self.nonraw: dict[int, int] = {}
            self.spent = False
            self.uds_refusal = "" if allow_hw_uds else "3E 00 timeout"
            self._allow_hw_uds = allow_hw_uds
            self._hw_active = False
            self._uds_ids: tuple[int, int] | None = (0x710, 0x77A) if uds_only else None
            self._rx: collections.deque[can.Message] = collections.deque()
            self.uds_sessions_opened: list[tuple[int, int]] = []
            self.hw_uds_requests: list[bytes] = []
            self.raw_tx_frames: list[tuple[int, bool, bytes]] = []
            self.flash_mem = bytearray(b"\xff" * 8192)
            self.ram_erase_cache = bytearray(b"\x01\x01")
            self.mta = 0
            self.in_vfbl = False
            self.erased_blocks: list[int] = []

        @contextlib.contextmanager
        def uds_session(self, tx_id: int = 0x710, rx_id: int = 0x77A):
            self.uds_sessions_opened.append((tx_id, rx_id))
            if not self._allow_hw_uds:
                yield False
                return
            prev_hw, prev_ids = self._hw_active, self._uds_ids
            self._hw_active = True
            self._uds_ids = (tx_id, rx_id)
            try:
                yield True
            finally:
                self._hw_active = prev_hw
                self._uds_ids = prev_ids

        def end_uds_session(self) -> None:
            self._hw_active = False

        def request_uds(self, req: bytes, *, timeout: float = 2.0, allow_pending: bool = True) -> bytes:
            assert self._hw_active or self.uds_only, "hardware request_uds called while ISO_15765 inactive"
            assert self._uds_ids == (0x757, 0x7C1), f"wrong URID pair: {self._uds_ids}"
            self.hw_uds_requests.append(bytes(req))
            return self._handle_uds(bytes(req))

        def _handle_uds(self, req: bytes) -> bytes:
            sid = req[0]
            if sid == 0x10:
                mode = req[1]
                if mode == 0x02:
                    self.in_vfbl = True
                elif mode == 0x03 and self.in_vfbl:
                    return b"\x7f\x10\x7e"
                return bytes([0x50, mode, 0x00, 0x32, 0x01, 0xF4])
            if sid == 0x3E:
                return b"\x7e\x00"
            if sid == 0x22:
                did = int.from_bytes(req[1:3], "big")
                if did == 0xF186:
                    return b"\x62\xf1\x86" + (b"\x02" if self.in_vfbl else b"\x01")
                if did == 0xF187:
                    return b"\x62\xf1\x872Q0907572AA"
                if did == 0xF189:
                    return b"\x62\xf1\x89X390"
                if did == 0x3C00:
                    return bytes.fromhex("623c0010009008031000920503")
                if did == 0x3C0A:
                    return bytes.fromhex("623c0aa1b2c3d4e5")
                return b"\x7f\x22\x31"
            if sid == 0x19:
                return b"\x59\x02\x09"
            if sid == 0x27:
                sub = req[1]
                if sub in (0x03, 0x11):
                    return bytes([0x67, sub, 0x12, 0x34, 0x56, 0x78])
                return bytes([0x67, sub])
            if sid == 0x2E:
                return b"\x6e" + req[1:3]
            if sid == 0x34:
                self._dl_off = 0
                self._dl_target = "flash" if (req[1] == 0x00 and req[2] == 0x44) else "stream"
                return b"\x74\x20\x0f\xff"
            if sid == 0x36:
                payload = req[2:]
                if getattr(self, "_dl_target", "") == "flash":
                    end = min(len(self.flash_mem), self._dl_off + len(payload))
                    self.flash_mem[self._dl_off : end] = payload[: end - self._dl_off]
                    self._dl_off += len(payload)
                return bytes([0x76, req[1]])
            if sid == 0x37:
                return b"\x77"
            if sid == 0x31:
                if req[:4] == b"\x31\x01\xff\x00":
                    blk_id = req[-1]
                    self.erased_blocks.append(blk_id)
                    if blk_id == 0x50:
                        self.flash_mem[:] = b"\xff" * len(self.flash_mem)
                    return b"\x71\x01\xff\x00\x00"
                if req[:4] == b"\x31\x01\x02\x02":
                    return b"\x71\x01\x02\x02\x00"
                if req[:4] == b"\x31\x01\xff\x01":
                    return b"\x71\x01\xff\x01\x00"
            if sid == 0x11:
                self.in_vfbl = False
                return bytes([0x51, req[1]])
            return b"\x7e\x00"

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            assert not self._hw_active, "RawMode send() called while hardware ISO_15765 link active!"
            if self.uds_only:
                raise can.CanOperationError("uds_only adapter cannot send raw CAN frames")
            data = bytes(msg.data)
            self.raw_tx_frames.append((msg.arbitration_id, bool(msg.is_extended_id), data))
            if msg.arbitration_id == 0x757:
                assert msg.is_extended_id is False
                kind = data[0] >> 4
                if kind == 0:
                    req = data[1 : 1 + (data[0] & 0x0F)]
                    resp = self._handle_uds(req)
                    self._queue_isotp_rx(0x7C1, resp)
                elif kind == 1:
                    self._ff_len = ((data[0] & 0x0F) << 8) | data[1]
                    self._ff_buf = bytearray(data[2:])
                    self._rx.append(can.Message(arbitration_id=0x7C1, is_extended_id=False, data=b"\x30\x00\x00\x00\x00\x00\x00\x00"))
                elif kind == 2:
                    take = min(7, self._ff_len - len(self._ff_buf))
                    self._ff_buf.extend(data[1 : 1 + take])
                    if len(self._ff_buf) >= self._ff_len:
                        resp = self._handle_uds(bytes(self._ff_buf))
                        self._queue_isotp_rx(0x7C1, resp)
            elif msg.arbitration_id == 0x1BFEBA00:
                assert msg.is_extended_id is True, "ARS4B XCP TX must carry 29-bit extended flag!"
                cmd = data[0]
                if cmd == 0xFF:  # CONNECT
                    self._rx.append(can.Message(arbitration_id=0x1BFEBA01, is_extended_id=True, data=b"\xff\x15\x80\x08\x08\x00\x01\x01"))
                elif cmd == 0xF6:  # SET_MTA
                    self.mta = int.from_bytes(data[4:8], "big")
                    self._rx.append(can.Message(arbitration_id=0x1BFEBA01, is_extended_id=True, data=b"\xff" + bytes(7)))
                elif cmd == 0xF4:  # SHORT_UPLOAD
                    cnt = data[1]
                    addr = int.from_bytes(data[4:8], "big")
                    out = self._read_mem(addr, cnt)
                    self._rx.append(can.Message(arbitration_id=0x1BFEBA01, is_extended_id=True, data=(b"\xff" + out).ljust(8, b"\x00")))
                elif cmd == 0xF5:  # UPLOAD
                    cnt = data[1]
                    blob = self._read_mem(self.mta, cnt)
                    for off in range(0, cnt, 7):
                        piece = blob[off : off + 7]
                        self._rx.append(can.Message(arbitration_id=0x1BFEBA01, is_extended_id=True, data=(b"\xff" + piece).ljust(8, b"\x00")))
                elif cmd in (0xF8, 0xF7):  # GET_SEED / UNLOCK
                    self._rx.append(can.Message(arbitration_id=0x1BFEBA01, is_extended_id=True, data=b"\xff" + bytes(7)))
                elif cmd == 0xF0:  # DOWNLOAD
                    cnt = data[1]
                    if self.mta == ars4b.ARS4B_RAM_ERASE_CACHE:
                        self.ram_erase_cache[:cnt] = data[2 : 2 + cnt]
                    self._rx.append(can.Message(arbitration_id=0x1BFEBA01, is_extended_id=True, data=b"\xff" + bytes(7)))

        def _read_mem(self, addr: int, cnt: int) -> bytes:
            if addr == ars4b.ARS4B_RAM_ERASE_CACHE:
                return bytes(self.ram_erase_cache[:cnt]).ljust(cnt, b"\x00")
            if addr == ars4b.ARS4B_XCP_SEED_ADDR:
                return b"\x11\x22\x33\x44"[:cnt]
            if addr == ARS4B_XCP_PROTECTION_BYTE:
                return b"\x00" * cnt
            if ars4b.ARS4B_APP_BASE <= addr < ars4b.ARS4B_APP_BASE + len(self.flash_mem):
                rel = addr - ars4b.ARS4B_APP_BASE
                return bytes(self.flash_mem[rel : rel + cnt]).ljust(cnt, b"\xff")
            return b"\xff" * cnt

        def _queue_isotp_rx(self, arb_id: int, payload: bytes) -> None:
            if len(payload) <= 7:
                self._rx.append(
                    can.Message(
                        arbitration_id=arb_id,
                        is_extended_id=False,
                        data=bytes([len(payload)]) + payload + b"\x00" * (7 - len(payload)),
                    )
                )
            else:
                self._rx.append(
                    can.Message(
                        arbitration_id=arb_id,
                        is_extended_id=False,
                        data=bytes([0x10 | (len(payload) >> 8), len(payload) & 0xFF]) + payload[:6],
                    )
                )
                seq = 1
                for off in range(6, len(payload), 7):
                    part = payload[off : off + 7]
                    self._rx.append(
                        can.Message(
                            arbitration_id=arb_id,
                            is_extended_id=False,
                            data=(bytes([0x20 | seq]) + part).ljust(8, b"\x00"),
                        )
                    )
                    seq = (seq + 1) & 0x0F

        def recv(self, timeout: float | None = None) -> can.Message | None:
            return self._rx.popleft() if self._rx else None

    # Build a valid synthetic ARS4B app image (>512 KiB, realistic descriptor + CRC-32) + signed DB_51 + ODX container
    app_image = bytes(_synthetic_profile_image(ars4b.ARS4B_SW_PROFILES["X390"]))

    drv_hex = ars4b.ARS4B_DB30_STREAM.hex().upper()
    drv_sig_hex = ars4b.ARS4B_DB30_CHECK_PAYLOAD[:128].hex().upper()
    drv_crc_hex = ars4b.ARS4B_DB30_CHECK_PAYLOAD[128:].hex().upper()
    db50_stream = b"\xa5" * 5000
    db50_sig = ("22" * 128)
    db50_crc = ("33" * 4)
    db51_stream = b"\x5c" * 1024
    db51_sig = ("44" * 128)
    db51_crc = ("55" * 4)
    odx_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
    <ODX><FLASH><ECU-MEM ID="EMEM_2Q0907572AA_X390"><MEM>
      <FLASHDATA ID="FD_30"><SHORT-NAME>FD_30</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{drv_hex}</DATA></FLASHDATA>
      <FLASHDATA ID="FD_50"><SHORT-NAME>FD_50</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{db50_stream.hex().upper()}</DATA></FLASHDATA>
      <FLASHDATA ID="FD_51"><SHORT-NAME>FD_51</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{db51_stream.hex().upper()}</DATA></FLASHDATA>
      <DATABLOCK ID="DB_30" TYPE="FLASH_DRIVER">
        <SHORT-NAME>DB_30ERASEPROGRROUTI</SHORT-NAME>
        <FLASHDATA-REF ID-REF="FD_30"/>
        <SEGMENTS><SEGMENT><SOURCE-START-ADDRESS>30</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>812</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS>
        <SECURITYS>
          <SECURITY><SECURITY-METHOD>SA2</SECURITY-METHOD><FW-SIGNATURE>{drv_sig_hex}</FW-SIGNATURE><VALIDITY-FOR>DB_30ERASEPROGRROUTI</VALIDITY-FOR></SECURITY>
          <SECURITY><SECURITY-METHOD>CRC32</SECURITY-METHOD><FW-CHECKSUM>{drv_crc_hex}</FW-CHECKSUM><VALIDITY-FOR>DB_30ERASEPROGRROUTI</VALIDITY-FOR></SECURITY>
        </SECURITYS>
      </DATABLOCK>
      <DATABLOCK ID="DB_50" TYPE="FLASH_DATA">
        <SHORT-NAME>DB_50FLASHDATA</SHORT-NAME>
        <FLASHDATA-REF ID-REF="FD_50"/>
        <SEGMENTS><SEGMENT><SOURCE-START-ADDRESS>50</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>{len(app_image)}</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS>
        <SECURITYS>
          <SECURITY><SECURITY-METHOD>RSA</SECURITY-METHOD><FW-SIGNATURE>{db50_sig}</FW-SIGNATURE><VALIDITY-FOR>DB_50FLASHDATA</VALIDITY-FOR></SECURITY>
          <SECURITY><SECURITY-METHOD>CRC32</SECURITY-METHOD><FW-CHECKSUM>{db50_crc}</FW-CHECKSUM><VALIDITY-FOR>DB_50FLASHDATA</VALIDITY-FOR></SECURITY>
        </SECURITYS>
      </DATABLOCK>
      <DATABLOCK ID="DB_51" TYPE="FLASH_DATA">
        <SHORT-NAME>DB_51FLASHDATA</SHORT-NAME>
        <FLASHDATA-REF ID-REF="FD_51"/>
        <SEGMENTS><SEGMENT><SOURCE-START-ADDRESS>51</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>65536</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS>
        <SECURITYS>
          <SECURITY><SECURITY-METHOD>RSA</SECURITY-METHOD><FW-SIGNATURE>{db51_sig}</FW-SIGNATURE><VALIDITY-FOR>DB_51FLASHDATA</VALIDITY-FOR></SECURITY>
          <SECURITY><SECURITY-METHOD>CRC32</SECURITY-METHOD><FW-CHECKSUM>{db51_crc}</FW-CHECKSUM><VALIDITY-FOR>DB_51FLASHDATA</VALIDITY-FOR></SECURITY>
        </SECURITYS>
      </DATABLOCK>
    </MEM></ECU-MEM></FLASH></ODX>""".encode("utf-8")

    # 1) VNCI D-PDU (`uds_only=True`) pure-UDS operations: status, write_keys, flash_odx!
    uds_only_bus = _MockVnciDpduBus(allow_hw_uds=True, uds_only=True)
    st_uds_only = can_ars4b_status("VNCI", interface="dpdu", bus=uds_only_bus)
    assert st_uds_only["passport"]["part_number"] == "2Q0907572AA"
    assert st_uds_only["state"]["state_source"] == "uds"
    # Critical: UDS-only route must NOT falsely mark X390 as factory 0x2345 XCP-locked!
    assert st_uds_only["state"]["xcp_gate_locked"] is False
    assert (0x757, 0x7C1) in uds_only_bus.uds_sessions_opened
    assert uds_only_bus.raw_tx_frames == []

    wr_res = can_ars4b_write_keys(
        "VNCI",
        current_ika=b"\x11" * 16,
        new_gfa=b"\x22" * 16,
        interface="dpdu",
        bus=uds_only_bus,
    )
    assert "00BD" in wr_res["written"]

    odx_res = can_ars4b_flash_odx(
        "VNCI",
        odx_or_frf_bytes=odx_xml,
        interface="dpdu",
        bus=uds_only_bus,
        via_gateway=True,
        gateway_bridge=False,
    )
    assert odx_res["hardware_isotp"] is True
    assert [b["block_id"] for b in odx_res["blocks"]] == ["0x50", "0x51"]
    assert any(r[0] == 0x36 and len(r) > 1000 for r in uds_only_bus.hw_uds_requests)

    # 2) VNCI D-PDU RawMode (`every_id_raw=True`) OVER J533 RAM-BRIDGE (`via_gateway=True, gateway_bridge=True`):
    #    Hybrid DB_51 + DB_50 flash switches seamlessly between 29-bit RawMode XCP and hardware ISO-TP (0x757/0x7C1)!
    vnci_bridge_bus = _MockVnciDpduBus(allow_hw_uds=True, uds_only=False)
    vnci_bridge_bus.flash_mem = bytearray(b"\xff" * len(app_image))
    bridge_activations: list[dict[str, object]] = []

    class _MockBridgeCtx:
        def __init__(self, port: str, **kw) -> None:
            bridge_activations.append({"port": port, **kw})
            self.bus = kw.get("bus") or vnci_bridge_bus

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

    monkeypatch.setattr("contitool.can.ars4b.j533_can_bridge", _MockBridgeCtx)
    db51_blk = ars4b.extract_ars4b_odx_db51_block(odx_xml)
    assert db51_blk is not None

    fl_bridge_res = can_ars4b_flash_app(
        "VNCI",
        image=app_image,
        db51_block=db51_blk,
        interface="dpdu",
        bus=vnci_bridge_bus,
        via_gateway=True,
        gateway_bridge=True,
        gateway_channel=2,
        session_dir=tmp_path / "vnci_bridge_flash",
    )
    assert fl_bridge_res["gateway_bridged"] is True
    assert fl_bridge_res["program"]["mode"] == "uds"
    assert fl_bridge_res["program"]["hardware_isotp"] is True
    assert fl_bridge_res["launch_gate"] == "queued"
    assert bridge_activations[-1]["target_channel"] == 2
    assert bridge_activations[-1]["target_rx_filter"] == ARS4B_BRIDGE_RX_FILTER
    # Verify both 29-bit XCP frames AND hardware ISO-TP 0x36 blocks ran cleanly on the same bridged VNCI session!
    assert any(arb == 0x1BFEBA00 and is_ext for arb, is_ext, _ in vnci_bridge_bus.raw_tx_frames)
    assert any(r[0] == 0x36 and len(r) == 2 + 4093 for r in vnci_bridge_bus.hw_uds_requests)
    assert bytes(vnci_bridge_bus.flash_mem[: len(app_image)]) == app_image

    # 3) VNCI pre-erase guard: if hardware ISO-TP fails to come up on a >=512 KiB image, abort BEFORE erasing 0x50!
    broken_isotp_vnci = _MockVnciDpduBus(allow_hw_uds=False, uds_only=False)
    broken_isotp_vnci.flash_mem = bytearray(b"\xff" * len(app_image))
    with pytest.raises(RuntimeError, match="ISO-TP"):
        can_ars4b_flash_app(
            "VNCI",
            image=app_image,
            interface="dpdu",
            bus=broken_isotp_vnci,
        )
    assert broken_isotp_vnci.erased_blocks == [], "Must NEVER erase segment 0x50 when VNCI hardware ISO-TP fails!"

    # 4) J533 RAM-bridge sub-bus auto-discovery (`ch2` silent -> discovers radar on MQB-A0 `ch1` Powertrain CAN and caches it!)
    _DISCOVERED_ARS4B_BRIDGE_CHANNEL_BY_PORT.clear()
    probed_sub_buses: list[int] = []
    live_ch1_bus = _MockVnciDpduBus(allow_hw_uds=True, uds_only=False)
    dead_ch2_bus = _MockVnciDpduBus(allow_hw_uds=True, uds_only=False)
    dead_ch2_bus.send = lambda msg, timeout=None: None  # type: ignore[method-assign]

    class _MultiChannelBridgeCtx:
        def __init__(self, port: str, **kw) -> None:
            ch = int(kw["target_channel"])
            probed_sub_buses.append(ch)
            self.bus = live_ch1_bus if ch == 1 else dead_ch2_bus

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

    monkeypatch.setattr("contitool.can.ars4b.j533_can_bridge", _MultiChannelBridgeCtx)
    with _managed_ars4b_link(
        "VNCI_MQBA0",
        interface="dpdu",
        via_gateway=True,
        gateway_bridge=True,
        gateway_channel=2,
        needs_xcp=True,
        probe_bridge_channels=True,
    ) as discovered_link:
        assert discovered_link.via_bridge is True
        assert discovered_link.xcp_connect()[0] == 0xFF
    assert probed_sub_buses == [2, 1]
    assert _DISCOVERED_ARS4B_BRIDGE_CHANNEL_BY_PORT[("VNCI_MQBA0", "dpdu")] == 1

    # Second call uses cached ch1 immediately without re-probing ch2!
    probed_sub_buses.clear()
    with _managed_ars4b_link(
        "VNCI_MQBA0",
        interface="dpdu",
        via_gateway=True,
        gateway_bridge=True,
        gateway_channel=2,
        needs_xcp=True,
        probe_bridge_channels=True,
    ):
        pass
    assert probed_sub_buses == [1]
    _DISCOVERED_ARS4B_BRIDGE_CHANNEL_BY_PORT.clear()

    # 5) A purge cannot rule out late frames. A new read must start on a fresh link.
    retry_bus = _MockVnciDpduBus(allow_hw_uds=True, uds_only=False)
    retry_bus.flash_mem[:240] = bytes(range(240))
    orig_recv = retry_bus.recv
    fail_once = {"armed": True, "cleared": 0}
    def clear_rx() -> None:
        fail_once["cleared"] += 1
        retry_bus._rx.clear()

    retry_bus.clear_rx_buffer = clear_rx  # type: ignore[attr-defined]

    def _flaky_recv(timeout: float | None = None):
        if fail_once["armed"] and len(retry_bus._rx) == 10:
            fail_once["armed"] = False
            retry_bus._rx.clear()
            raise J2534BufferOverflowError("PassThruReadMsgs: J2534 error 0x12", error_code=0x12)
        return orig_recv(timeout)

    retry_bus.recv = _flaky_recv  # type: ignore[method-assign]
    with Ars4bCanLink("J2534", interface="j2534", bus=retry_bus) as j_link:
        with pytest.raises(J2534BufferOverflowError):
            j_link.xcp_upload(ars4b.ARS4B_APP_BASE, 240)
        assert j_link.tx_frames == 2  # one request pair, no implicit replay
    assert fail_once["cleared"] == 1
    fresh_bus = _MockVnciDpduBus(allow_hw_uds=True, uds_only=False)
    fresh_bus.flash_mem[:240] = bytes(range(240))
    with Ars4bCanLink("J2534", interface="j2534", bus=fresh_bus) as fresh_link:
        assert fresh_link.xcp_upload(ars4b.ARS4B_APP_BASE, 240) == bytes(range(240))


def test_issue_305_gateway_status_on_stock_0233_skips_ram_bridge_and_opens_uds_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #305: [13] 2Q0907572M (SW 0233) behind J533 3Q0907530AR must read passport/DTCs/SWaP via UDS without entering RAM bridge."""
    from contitool.can.ars4b import can_ars4b_status
    from contitool.can.transport import UdsNegativeResponse

    bridge_calls: list[dict[str, object]] = []

    def _forbid_bridge(*args, **kwargs):
        bridge_calls.append({"args": args, "kwargs": kwargs})
        raise AssertionError("J533 RAM bridge must not be entered on factory-locked stock SW 0233 during Read ECU")

    class _GatewayRouted0233Link:
        def __init__(self, *args, via_gateway: bool = False, via_bridge: bool = False, **kwargs) -> None:
            self.via_gateway = via_gateway
            self.via_bridge = via_bridge
            self.bus = None

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def _is_fake_bus(self) -> bool:
            return True

        def session(self, mode: int, **kw) -> bytes:
            return bytes([0x50, mode])

        def read_passport(self) -> dict[str, str]:
            return {
                "part_number": "2Q0907572M",
                "hw_part_number": "2Q0907572B",
                "sw_version": "0233",
                "hw_version": "H02",
                "system_name": "ACCCONTIMQB",
                "asam_odx": "EV_ACCMRRCONTIVW376",
                "coding_hex": "2A00604150FF8728749C8145604087",
            }

        def uds(self, payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
            if payload == b"\x19\x02\xff":
                return bytes.fromhex("5902ffd011002f")
            raise AssertionError(f"Unexpected UDS request: {payload.hex()}")

        def read_did(self, did: int, **kw) -> bytes:
            if did == 0xF186:
                return b"\x01"
            if did == ars4b.ARS4B_DID_SWAP_FSID_LIST:
                return bytes.fromhex("10009003001000920300")
            if did == ars4b.ARS4B_DID_SWAP_VCRN:
                return bytes.fromhex("1122334455")
            return b""

        def login_app_level3(self) -> None:
            return None

        def enable_xcp_gate(self) -> None:
            raise UdsNegativeResponse(0x2E, 0x22, bytes.fromhex("7f2e22"))

    monkeypatch.setattr("contitool.can.ars4b.j533_can_bridge", _forbid_bridge)
    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", _GatewayRouted0233Link)

    warnings: list[str] = []

    class _Rep:
        def step(self, *a, **k) -> None:
            pass

        def info(self, msg: str) -> None:
            pass

        def success(self, msg: str) -> None:
            pass

        def warning(self, msg: str) -> None:
            warnings.append(msg)

    res = can_ars4b_status(
        "COM7",
        interface="slcan",
        via_gateway=True,
        gateway_bridge=True,
        gateway_channel=2,
        reporter=_Rep(),  # type: ignore[arg-type]
    )
    assert bridge_calls == []
    assert warnings == []
    assert res["via_gateway"] is True
    assert res["gateway_bridged"] is False
    assert res["gate_error"] is None
    assert res["passport"]["part_number"] == "2Q0907572M"
    assert res["passport"]["sw_version"] == "0233"
    assert res["active_dtc_count"] == 1
    assert res["state"]["state_source"] == "uds"
    assert res["state"]["xcp_gate_locked"] is True
    assert res["state"]["cp_active"] is True
    assert res["state"]["vcrn_hex"] == "1122334455"


def test_issue_305_gateway_status_uses_bridge_when_xcp_unlocked_and_degrades_gracefully_on_bridge_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #305: When 51CC is open behind J533, Stage 2 enters RAM bridge for XCP keys, or degrades to UDS if bridge fails."""
    from contitool.can.ars4b import can_ars4b_status

    bridge_ShouldFail = {"fail": False}
    bridge_entries: list[int] = []

    class _FakeBridgeCtx:
        def __init__(self, port: str, **kw) -> None:
            bridge_entries.append(int(kw.get("target_channel", 2)))
            if bridge_ShouldFail["fail"]:
                raise TimeoutError("ARS4B radar (0x757 -> 0x7C1) did not respond through the J533 RAM bridge")
            self.bus = "bridged_bus"

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

    class _DualRouteX390Link:
        def __init__(self, *args, via_gateway: bool = False, via_bridge: bool = False, **kwargs) -> None:
            self.via_gateway = via_gateway
            self.via_bridge = via_bridge
            self.bus = kwargs.get("bus")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def _is_fake_bus(self) -> bool:
            return True

        def send_wake_burst(self, **kw) -> None:
            return None

        def send_wake_pulse(self) -> None:
            return None

        def request_uds(self, payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
            return bytes([(payload[0] + 0x40) & 0xFF, 0x00])

        def session(self, mode: int, **kw) -> bytes:
            return bytes([0x50, mode])

        def read_passport(self) -> dict[str, str]:
            return {"part_number": "2Q0907572AA", "sw_version": "X390", "hw_version": "H07"}

        def uds(self, payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
            if payload == b"\x19\x02\xff":
                return b"\x59\x02\xff"
            return b""

        def read_did(self, did: int, **kw) -> bytes:
            if did == 0xF186:
                return b"\x01"
            if did == ars4b.ARS4B_DID_SWAP_FSID_LIST:
                return bytes.fromhex("10009008001000920500")
            return b""

        def login_app_level3(self) -> None:
            return None

        def enable_xcp_gate(self) -> None:
            return None

        def xcp_connect(self) -> bytes:
            assert self.via_bridge is True
            return b"\xff\x15\x80\x08\x08\x00\x01\x01"

        def read_keys_state(self) -> dict[str, object]:
            assert self.via_bridge is True
            return {
                "sw_profile": "X390",
                "ram_layout_valid": True,
                "ika_hex": "AA" * 16,
                "gfa_hex": "BB" * 16,
                "cp_active": False,
                "cp_counter": 0,
                "swap_table": [{"code": 0x10009008, "licensed": True, "level": 8}],
            }

    monkeypatch.setattr("contitool.can.ars4b.j533_can_bridge", _FakeBridgeCtx)
    monkeypatch.setattr("contitool.can.ars4b._hold_ars4b_s3_via_gateway", lambda *a, **k: None)
    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", _DualRouteX390Link)

    # 1) Unlocked X390: Stage 1 reads UDS passport/DTCs, Stage 2 enters J533 RAM bridge and reads live RAM keys!
    ok_res = can_ars4b_status("COM7", via_gateway=True, gateway_bridge=True, gateway_channel=2)
    assert bridge_entries == [2]
    assert ok_res["gateway_bridged"] is True
    assert ok_res["gate_error"] is None
    assert ok_res["state"]["ika_hex"] == "AA" * 16

    # 2) If J533 RAM bridge fails in Stage 2, can_ars4b_status degrades cleanly to UDS state so Ars4bScreen still opens!
    bridge_ShouldFail["fail"] = True
    warnings: list[str] = []

    class _Rep:
        def step(self, *a, **k) -> None:
            pass

        def info(self, msg: str) -> None:
            pass

        def success(self, msg: str) -> None:
            pass

        def warning(self, msg: str) -> None:
            warnings.append(msg)

    deg_res = can_ars4b_status(
        "COM7",
        via_gateway=True,
        gateway_bridge=True,
        gateway_channel=2,
        reporter=_Rep(),  # type: ignore[arg-type]
    )
    assert deg_res["passport"]["part_number"] == "2Q0907572AA"
    assert deg_res["state"] is not None
    assert deg_res["state"]["state_source"] == "uds"
    assert deg_res["gate_error"] is not None
    assert any("29-bit XCP" in w or "RAM" in w for w in warnings)


def test_issue_305_cold_sleeping_ars4b_wakes_via_sustained_nmh_burst_and_refreshes_keepalive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #305: Cold-sleeping ARS4B (380 ms WUP boot + 500 ms NMH validation + 1.0 s T_NMH_Timeout) wakes on 1st attempt."""
    import collections
    import can
    from contitool.can.ars4b import ARS4B_NMH_WAKE_ID, Ars4bCanLink, _probe_ars4b_bridge_alive

    sim_clock = {"t": 100.0}

    def _advance_sleep(dt: float) -> None:
        sim_clock["t"] += max(0.0, float(dt))

    monkeypatch.setattr("contitool.can.ars4b.time.sleep", _advance_sleep)
    monkeypatch.setattr("contitool.can.ars4b.time.monotonic", lambda: sim_clock["t"])
    monkeypatch.setattr("contitool.can.transport.time.monotonic", lambda: sim_clock["t"])

    class _ColdSleepingArs4bBus:
        """Models S32R274 + CanTrcv/Nmh cold Bus-Sleep: 380 ms boot after WUP, 500 ms WUP validation, 1.0 s NMH timeout."""

        __module__ = "can.interfaces.slcan"

        def __init__(self) -> None:
            self.spent = False
            self._rx: collections.deque[can.Message] = collections.deque()
            self.wup_at: float | None = None
            self.nmh_validated = False
            self.last_nmh_at: float = -1e9
            self.nmh_rx_after_boot = 0
            self.kl15_rx_after_boot = 0

        def _check_sleep_timers(self, now: float) -> None:
            if self.wup_at is None:
                return
            boot_ready_at = self.wup_at + 0.38
            if now < boot_ready_at:
                return
            if not self.nmh_validated and (now - boot_ready_at) > 0.50:
                # EcuM WakeupValidation expired with no NMH received -> shut back down into Bus-Sleep!
                self.wup_at = None
                return
            if self.nmh_validated and (now - self.last_nmh_at) > 1.0:
                # T_NMH_Timeout expired -> ComM/CanSM TX offline & Bus-Sleep!
                self.wup_at = None
                self.nmh_validated = False

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            now = sim_clock["t"]
            self._check_sleep_timers(now)
            if self.wup_at is None:
                # Sleeping transceiver sees WUP pulse, starts powering up S32R274 (frame itself is not received by FlexCAN)
                self.wup_at = now
                return
            if now < self.wup_at + 0.38:
                # S32R274 BRES -> VFBL -> APPL -> StartOS still booting: FlexCAN not initialized yet
                return
            if msg.arbitration_id == ARS4B_NMH_WAKE_ID and msg.is_extended_id:
                self.nmh_validated = True
                self.last_nmh_at = now
                self.nmh_rx_after_boot += 1
                return
            if msg.arbitration_id == 0x3C0 and not msg.is_extended_id:
                self.kl15_rx_after_boot += 1
                return
            # CanIf TX is ONLINE only after Nmh validated the wakeup
            if not self.nmh_validated:
                return
            if msg.arbitration_id == 0x757 and bytes(msg.data[:3]) == b"\x02\x10\x03":
                self._rx.append(can.Message(arbitration_id=0x7C1, is_extended_id=False, data=b"\x06\x50\x03\x00\x32\x01\xf4\xaa"))
            elif msg.arbitration_id == 0x1BFEBA00 and msg.is_extended_id and msg.data[0] == 0xFF:
                self._rx.append(can.Message(arbitration_id=0x1BFEBA01, is_extended_id=True, data=b"\xff\x15\x80\x08\x08\x00\x01\x01"))

        def recv(self, timeout: float | None = None) -> can.Message | None:
            if self._rx:
                return self._rx.popleft()
            _advance_sleep(min(0.05, float(timeout or 0.0)))
            return None

        def shutdown(self) -> None:
            pass

    cold_bus = _ColdSleepingArs4bBus()
    with Ars4bCanLink("COM7", interface="slcan", bus=cold_bus, via_gateway=False, via_bridge=True) as link:
        assert link._is_fake_bus() is False
        assert _probe_ars4b_bridge_alive(link) is True
        assert cold_bus.nmh_validated is True
        assert cold_bus.nmh_rx_after_boot >= 2
        assert cold_bus.kl15_rx_after_boot >= 2

        # Advance 0.85 s (past _maybe_refresh_bridge_wake's 0.75 s threshold, before 1.0 s T_NMH_Timeout)
        _advance_sleep(0.85)
        nmh_before = cold_bus.nmh_rx_after_boot
        assert link.xcp_connect()[0] == 0xFF
        assert cold_bus.nmh_rx_after_boot > nmh_before


def test_ars4b_0401_profile_scoped_cp_error_sites_and_write_keys_7f2e21_live_unstick(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify SW 0401 profile, CP-module-scoped DTC site lookup ignoring unrelated 0xF0/0xF1 instructions,
    and automatic XCP RAM unstick when UDS 2E 00BE/00BD returns NRC 0x21 (7F 2E 21) on legacy CP-OFF units."""
    from contitool.can.ars4b import can_ars4b_write_keys
    from contitool.core.bcm import bcm_aes128_ecb_encrypt

    # 1. SW 0401 profile detection + CP error site scoping with decoy hits outside CP module
    prof_401 = ars4b.ARS4B_SW_PROFILES["0401"]
    img_401 = _synthetic_profile_image(prof_401)
    # Inject unrelated decoy `e_li r3, 0xF0` and `e_li r3, 0xF1` far outside CP module (as seen in real 0372/0397/0401)
    decoy_off = ars4b.app_offset(0x010563DE)
    img_401[decoy_off : decoy_off + 6] = ((0x706000F0).to_bytes(4, "big")) + b"\x12\x34"
    img_401[decoy_off + 16 : decoy_off + 20] = (0x706000F1).to_bytes(4, "big")
    # Place real 5 CP Dem event raises inside [cp_main_va .. cp_main_va + 0x3800]
    cm_off = ars4b.app_offset(prof_401.cp_main_va) + 0x900
    for idx, (_name, pat, _off, _cur, _new, _what) in enumerate(ars4b._ARS4B_CP_EVENT_PATCHES):
        slot = cm_off + idx * 0x40
        img_401[slot : slot + len(pat)] = pat
        if idx == 4:
            img_401[slot + 6 : slot + 10] = ars4b._ARS4B_CP_EVENT_PATCHES[4][3]

    assert ars4b.locate_ars4b_app_layout(img_401).sw_version == "0401"
    sites = ars4b.locate_ars4b_cp_error_sites(img_401)
    assert all(s["found"] and s["state"] == "stock" for s in sites.values())

    # Standalone suppress_cp_errors=True (with cp_off=False, swap_level=None, bypass_self_check=False) works cleanly
    only_dtc_patched, rep_dtc = ars4b.apply_app_patch(
        bytes(img_401),
        cp_off=False,
        swap_level=None,
        bypass_self_check=False,
        suppress_cp_errors=True,
    )
    assert rep_dtc["cp_errors_suppressed"] is True
    after_sites = ars4b.locate_ars4b_cp_error_sites(only_dtc_patched)
    assert all(s["found"] and s["state"] == "patched" for s in after_sites.values())
    insp_dtc = ars4b.inspect_app_patch(only_dtc_patched)
    assert insp_dtc["cp_errors_suppressed"] is True
    assert insp_dtc["patched_sites"] == 1
    assert all(s["state"] != "unexpected" for s in insp_dtc["sites"])

    # Corrupted byte at a CP error site inside the CP module reports "unexpected" (never masked by whole-image fallback)
    corrupt_401 = bytearray(img_401)
    corrupt_401[cm_off : cm_off + 2] = b"\x12\x34"
    corrupt_sites = ars4b.locate_ars4b_cp_error_sites(corrupt_401)
    assert corrupt_sites["ed_u110000"]["found"] is True and corrupt_sites["ed_u110000"]["state"] == "unexpected"

    # Boundary safety: match at offset 0 for branch (ed_u110000) never emits negative VA below image base
    tiny_zero = ((0x706000ED).to_bytes(4, "big")) + b"\x48\x14" + b"\xff" * 64
    zero_sites = ars4b.locate_ars4b_cp_error_sites(tiny_zero)
    assert zero_sites["ed_u110000"]["found"] is False

    # 2. Live unstick of 7F 2E 21 (busyRepeatRequest) in can_ars4b_write_keys via XCP write_ram(cp_block_ram + 0x0C, 1),
    #    including automatic upgrade from pure-UDS gateway link (via_gateway=True, via_bridge=False) to J533 RAM bridge!
    prof_397 = ars4b.ARS4B_SW_PROFILES["0397"]
    cur_ika = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    new_ika = bytes.fromhex("102030405060708090A0B0C0D0E0F001")
    new_gfa = bytes.fromhex("FFEEDDCCBBAA99887766554433221100")

    class _StuckKsLink:
        via_bridge = False

        def __init__(self) -> None:
            self.cp_init_flag = 0
            self.ram: dict[int, int] = {}
            self._write_bytes(prof_397.ram_ika, cur_ika)
            self._write_bytes(prof_397.ram_ika_inv, bytes(b ^ 0xFF for b in cur_ika))
            self._write_bytes(prof_397.ram_aux, bcm_aes128_ecb_encrypt(cur_ika, ars4b.ARS4B_IKA_CHECK_PLAINTEXT))

        def _write_bytes(self, addr: int, data: bytes) -> None:
            for i, b in enumerate(data):
                self.ram[addr + i] = b

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def session(self, mode: int, **kw) -> bytes:
            return bytes([0x50, mode])

        def read_did(self, did: int, **kw) -> bytes:
            return b"0397" if did == 0xF189 else b""

        def login_app_level3(self) -> None:
            pass

        def enable_xcp_gate(self) -> None:
            pass

        def xcp_connect(self) -> bytes:
            return b"\xff\x00"

        def read_memory(self, address: int, length: int, **kw) -> bytes:
            if address == prof_397.cp_block_ram + 0x0C and length == 1:
                return bytes([self.cp_init_flag])
            return bytes(self.ram.get(address + i, 0) for i in range(length))

        def write_ram(self, address: int, data: bytes, **kw) -> None:
            if address == prof_397.cp_block_ram + 0x0C and data == b"\x01":
                self.cp_init_flag = 1
            self._write_bytes(address, data)

        def uds(self, payload: bytes, expected_sid: int | None = None, **kw) -> bytes:
            if payload[0] == 0x2E and payload[1:3] in (b"\x00\xbe", b"\x00\xbd"):
                if self.cp_init_flag == 0:
                    raise RuntimeError("UDS negative response for 0x2E: 7f2e21")
                return b"\x6e" + payload[1:3]
            if payload[:1] == b"\x11":
                return b"\x51\x02"
            return b"\x7e\x00"

    stuck_link = _StuckKsLink()
    monkeypatch.setattr("contitool.can.ars4b.Ars4bCanLink", lambda *a, **k: stuck_link)
    monkeypatch.setattr("contitool.can.ars4b.time.sleep", lambda *_a: None)
    wr = can_ars4b_write_keys(
        "COM7",
        current_ika=cur_ika,
        new_ika=new_ika,
        new_gfa=new_gfa,
        reset_after=True,
    )
    assert stuck_link.cp_init_flag == 1
    assert "00BE" in wr["written"] and "00BD" in wr["written"]

    # Also verify via_gateway=True upgrades from unbridged UDS to bridged XCP on 7F 2E 21
    import contextlib

    stuck_gw = _StuckKsLink()
    managed_calls: list[tuple[bool, bool]] = []

    @contextlib.contextmanager
    def _fake_managed(*_a, **kw):
        needs_xcp = bool(kw.get("needs_xcp"))
        gw_br = bool(kw.get("gateway_bridge"))
        managed_calls.append((needs_xcp, gw_br))
        stuck_gw.via_bridge = needs_xcp and gw_br
        yield stuck_gw

    monkeypatch.setattr("contitool.can.ars4b._managed_ars4b_link", _fake_managed)
    wr_gw = can_ars4b_write_keys(
        "COM7",
        current_ika=cur_ika,
        new_ika=new_ika,
        new_gfa=new_gfa,
        via_gateway=True,
        gateway_bridge=False,
        reset_after=True,
    )
    assert managed_calls == [(False, False), (True, True)]
    assert stuck_gw.cp_init_flag == 1
    assert wr_gw["gateway_bridged"] is True
    assert "00BE" in wr_gw["written"] and "00BD" in wr_gw["written"]


def test_swap_ram_activation_caller_r3_1_bounds_checked_stub_and_legacy_upgrade() -> None:
    """Regression for FSAT_CODING2SWAP U101400: swap_caller returns 1, stub bounds-checks 0x90..0x93, and legacy rc26 upgrades."""
    from contitool.can.ars4b import _describe_patch_summary

    for sw in ("0231", "0396", "0401", "X390"):
        prof = ars4b.ARS4B_SW_PROFILES[sw]
        stock = _synthetic_profile_image(prof)
        sg_off = ars4b.app_offset(prof.swap_gate_va)
        alloc_va = prof.swap_stub_va - (156 if prof.cp_block_ram < 0x40100000 else 148)
        a_off = ars4b.app_offset(alloc_va)
        stock[sg_off - 8 : sg_off - 4] = ars4b._encode_vle_e_bl(prof.swap_gate_va - 8, alloc_va)
        stock[a_off : a_off + 6] = (0x182106F00080).to_bytes(6, "big")
        stock[a_off + 22 : a_off + 24] = ars4b._encode_vle_se_branch(0xE2, 56)
        stock[a_off + 38 : a_off + 40] = ars4b._encode_vle_se_branch(0xE2, 36)
        stock[a_off + 50 : a_off + 54] = ars4b._encode_vle_e_li(4, 0xB0)
        stock[a_off + 94 : a_off + 96] = (0x0143).to_bytes(2, "big")
        crc = ars4b.block_crc32(stock, ars4b.ARS4B_APP_CRC_FIELD_OFFSET)
        struct.pack_into(">I", stock, ars4b.ARS4B_APP_CRC_FIELD_OFFSET, crc)

        st_stock = ars4b.inspect_app_patch(stock)
        assert st_stock["swap_table_sync_state"] == "stock"

        patched, rep = ars4b.apply_app_patch(stock, cp_off=True, swap_groups=(8, 3, 5, 7))
        c_off = ars4b.app_offset(prof.swap_caller_va)
        s_off = ars4b.app_offset(prof.swap_stub_va)
        assert patched[c_off : c_off + 4] == ars4b._encode_vle_e_li(3, 1)
        assert "SWaP RAM table (3C00)" in rep["applied"]
        assert ars4b.decode_ars4b_swap_group_stub(patched[s_off : s_off + 28]) == (8, 3, 5, 7)

        st_patched = ars4b.inspect_app_patch(patched)
        assert st_patched["swap_patched"] is True
        assert st_patched["swap_legacy_caller"] is False
        assert st_patched["swap_table_sync_state"] == "patched"
        assert st_patched["swap_groups"] == [8, 3, 5, 7]

        # Simulate a pre-rc27 image (swap_caller == e_li r3,0 + legacy stub) -> flagged as legacy, then cleanly upgraded
        legacy = bytearray(patched)
        legacy[c_off : c_off + 4] = ars4b._encode_vle_e_li(3, 0)
        legacy[s_off : s_off + 28] = ars4b._build_legacy_swap_stub_prefix(prof.swap_stub_va) + bytes((8, 3, 5, 7))
        legacy[ars4b.ARS4B_APP_COMPENSATION_OFFSET : ars4b.ARS4B_APP_COMPENSATION_OFFSET + 4] = (
            ars4b.solve_crc_compensation(
                bytes(legacy),
                crc_offset=ars4b.ARS4B_APP_CRC_FIELD_OFFSET,
                field_offset=ars4b.ARS4B_APP_COMPENSATION_OFFSET,
            )
        )
        st_leg = ars4b.inspect_app_patch(legacy)
        assert st_leg["swap_patched"] is False
        assert st_leg["swap_legacy_caller"] is True
        assert st_leg["swap_state"] == "legacy"
        assert st_leg["swap_legacy_groups"] == [8, 3, 5, 7]
        assert "8, 3, 5, 7" in _describe_patch_summary(st_leg)

        upgraded, rep_up = ars4b.apply_app_patch(legacy, cp_off=True, swap_groups=(8, 3, 5, 7))
        assert rep_up["crc32_ok"] is True
        st_up = ars4b.inspect_app_patch(upgraded)
        assert st_up["swap_patched"] is True and st_up["swap_legacy_caller"] is False
        assert upgraded[c_off : c_off + 4] == ars4b._encode_vle_e_li(3, 1)


def test_issue_340_xcp_unlock_uses_get_seed_dto_and_resolves_shifted_vfbl_ram_layout() -> None:
    """Issue #340 (2Q0907572E HW H01 SW X150): older 2016 VFBL has shifted .bss so 0x4000884C holds unrelated data
    (producing bogus key 0xFF182D5B -> XCP error 0x25). xcp_unlock must take the 4-byte seed from GET_SEED (0xF8) DTO
    and protection mask from UNLOCK (0xF7) DTO, and dynamically locate Fee_Global & erase_cache from VFBL VLE code."""
    shifted_nvm_base = 0x40007424
    shifted_erase_cache = 0x40005910
    real_seed = 0x12345678
    expected_key = ars4b.vfbl_xcp_key(real_seed)

    # Synthetic VFBL CodeFlash window with GRMST header @ 0x00FA0400, Fee_Write @ 0x00FA5DF2, erase_cache @ 0x00FB609C
    vfbl_flash = bytearray(b"\xff" * 0x20000)
    vfbl_flash[0x400:0x410] = b"GRMSTRM\x00\x00\x80\x0b\x20\xaa\x5a\xa5\x55"
    vfbl_flash[0x5DF2 : 0x5DF2 + 16] = (
        b"\x70\x88\xe0\x00\x1c\x84"
        + struct.pack(">h", shifted_nvm_base - 0x40000000)
        + b"\x30\x04\x00\xae\x55\x44\x00\x88"
    )
    vfbl_flash[0x1609C : 0x1609C + 14] = (
        b"\x73\xc8\xe0\x00\x1f\xde"
        + struct.pack(">h", shifted_erase_cache - 0x40000000)
        + b"\x7c\x1e\x00\xae\x2a\x10"
    )

    layout = ars4b.resolve_ars4b_vfbl_ram_layout(vfbl_flash)
    assert layout["nvm_job_base"] == shifted_nvm_base
    assert layout["erase_cache_addr"] == shifted_erase_cache

    class _EarlyVfblXcpSlave:
        def __init__(self) -> None:
            self.memory: dict[int, int] = {}
            self.writes: list[tuple[int, bytes]] = []
            self.mta = 0
            self.prot = 0x1D  # bit 0 (DOWNLOAD) and bit 4 (PGM) locked after CONNECT
            self.pending_res = 0
            self._rx: list[_Msg] = []
            # Poison 0x4000884C with 0x7F8C16AC (whose T3 transform is 0xFF182D5B from Issue #340!)
            for i, b in enumerate(bytes.fromhex("7f8c16ac")):
                self.memory[ars4b.ARS4B_XCP_SEED_ADDR + i] = b
            # Populate shifted erase_cache with 1 (already erased flag set)
            self.memory[shifted_erase_cache] = 1

        def _read(self, address: int, count: int) -> bytes:
            if ars4b.ARS4B_VFBL_BASE <= address < ars4b.ARS4B_VFBL_BASE + len(vfbl_flash):
                rel = address - ars4b.ARS4B_VFBL_BASE
                return bytes(vfbl_flash[rel : rel + count]).ljust(count, b"\xff")
            return bytes(self.memory.get(address + i, 0) for i in range(count))

        def send_frame(self, identifier: int, data: bytes, pad: int | None = None) -> None:  # noqa: ARG002
            raw = bytes(data).ljust(8, b"\x00")
            cmd = raw[0]
            if cmd == 0xFF:  # CONNECT resets protection to 0x1D
                self.prot = 0x1D
                self.pending_res = 0
                self._rx.append(_Msg(b"\xff\x1d\xc1\x08\x08\x01\x01\x00"))
            elif cmd == 0xF8:  # GET_SEED
                res = raw[2]
                if (self.prot & res) == 0:
                    self.pending_res = 0
                    self._rx.append(_Msg(b"\xff\x00\x00\x00\x00\x00\x00\x00"))
                else:
                    self.pending_res = res
                    self._rx.append(_Msg(b"\xff\x04" + real_seed.to_bytes(4, "big") + b"\x00\x00"))
            elif cmd == 0xF7:  # UNLOCK
                got_len = raw[1]
                got_key = int.from_bytes(raw[2:6], "big")
                if got_len != 4 or self.pending_res == 0 or got_key != expected_key:
                    self.prot = 0x1D
                    self.pending_res = 0
                    self._rx.append(_Msg(b"\xfe\x25\x00\x00\x00\x00\x00\x00"))
                else:
                    self.prot &= ~self.pending_res
                    self.pending_res = 0
                    self._rx.append(_Msg(bytes([0xFF, self.prot]) + bytes(6)))
            elif cmd == 0xF6:  # SET_MTA
                self.mta = int.from_bytes(raw[4:8], "big")
                self._rx.append(_Msg(b"\xff" + bytes(7)))
            elif cmd == 0xF4:  # SHORT_UPLOAD
                self._rx.append(_Msg((b"\xff" + self._read(int.from_bytes(raw[4:8], "big"), raw[1])).ljust(8, b"\x00")))
            elif cmd == 0xF5:  # UPLOAD
                cnt = raw[1]
                blob = self._read(self.mta, cnt)
                for off in range(0, cnt, 7):
                    self._rx.append(_Msg((b"\xff" + blob[off : off + 7]).ljust(8, b"\x00")))
            elif cmd == 0xF0:  # DOWNLOAD
                if self.prot & 0x01:
                    self._rx.append(_Msg(b"\xfe\x25" + bytes(6)))
                    return
                cnt = raw[1]
                chunk = raw[2 : 2 + cnt]
                for i, v in enumerate(chunk):
                    self.memory[self.mta + i] = v
                self.writes.append((self.mta, chunk))
                self.mta += cnt
                self._rx.append(_Msg(b"\xff" + bytes(7)))

        def receive_frame(self, identifier: int | None = None, timeout: float = 2.0) -> _Msg:  # noqa: ARG002
            return self._rx.pop(0)

    slave = _EarlyVfblXcpSlave()
    link = _link(slave, in_fbl=True)  # type: ignore[arg-type]

    # 1) prepare_erase unlocks XCP via GET_SEED DTO (no 0x25) and clears shifted erase_cache @ 0x40005910
    link.prepare_erase()
    assert slave.memory[shifted_erase_cache] == 0

    # 2) Calling xcp_unlock again while already unlocked receives FF 00 and returns True without sending bogus 0xF7
    assert link.xcp_unlock(0x01) is True

    # 3) Re-connect (locks 0x1D) and forge_launch_gate -> writes NvM block 6 to shifted Fee_Global @ 0x40007424
    link.xcp_connect()
    link.forge_launch_gate()
    shifted_fields = ars4b.ars4b_nvm_job_fields(shifted_nvm_base)
    written = {addr: data for addr, data in slave.writes}
    assert written[shifted_fields["buffer"]] == ars4b.ARS4B_RAM_NVM_BUFFER.to_bytes(4, "big")
    assert written[shifted_fields["block"]] == (6).to_bytes(2, "big")
    assert slave.writes[-1] == (shifted_fields["state"], b"\x02")


def test_vfbl_ram_layout_ha_signed16_boundary_and_forge_launch_gate_autoconnect() -> None:
    """1) `resolve_ars4b_vfbl_ram_layout` supports VLE `e_lis ..., @ha` across `0x40008000` (`w1 = 0xE001` / `0xE002`
          with negative `simm16`, e.g. `0x40018400 = (0x4002 << 16) - 0x7C00` and `0x40018200 = (0x4002 << 16) - 0x7E00`);
    2) `_queue_vfbl_nvm_write` / `forge_launch_gate` auto-calls `xcp_connect()` even if the XCP session was reset
       by `PROGRAM_RESET`, and `_resolve_vfbl_ram_layout` sends `3E 00` keepalive during VFBL CodeFlash scan."""
    ha_nvm_base = 0x40018400
    ha_erase_cache = 0x40018200
    real_seed = 0x55AA1122
    expected_key = ars4b.vfbl_xcp_key(real_seed)

    vfbl_flash = bytearray(b"\xff" * 0x20000)
    vfbl_flash[0x400:0x410] = b"GRMSTRM\x00\x00\x80\x0b\x20\xaa\x5a\xa5\x55"
    vfbl_flash[0x5DF2 : 0x5DF2 + 16] = (
        b"\x70\x88\xe0\x02\x1c\x84"
        + struct.pack(">h", ha_nvm_base - 0x40020000)
        + b"\x30\x04\x00\xae\x55\x44\x00\x88"
    )
    vfbl_flash[0x1609C : 0x1609C + 14] = (
        b"\x73\xc8\xe0\x02\x1f\xde"
        + struct.pack(">h", ha_erase_cache - 0x40020000)
        + b"\x7c\x1e\x00\xae\x2a\x10"
    )

    layout = ars4b.resolve_ars4b_vfbl_ram_layout(vfbl_flash)
    assert layout == {"nvm_job_base": ha_nvm_base, "erase_cache_addr": ha_erase_cache}

    class _DisconnectedAfterProgramResetSlave:
        def __init__(self) -> None:
            self.connected = False
            self.prot = 0x1D
            self.pending_res = 0
            self.mta = 0
            self.memory: dict[int, int] = {ha_erase_cache: 1}
            self.writes: list[tuple[int, bytes]] = []
            self.uds_keepalives = 0
            self._rx: list[_Msg] = []

        def _read(self, address: int, count: int) -> bytes:
            if ars4b.ARS4B_VFBL_BASE <= address < ars4b.ARS4B_VFBL_BASE + len(vfbl_flash):
                rel = address - ars4b.ARS4B_VFBL_BASE
                return bytes(vfbl_flash[rel : rel + count]).ljust(count, b"\xff")
            return bytes(self.memory.get(address + i, 0) for i in range(count))

        def send_frame(self, identifier: int, data: bytes, pad: int | None = None) -> None:  # noqa: ARG002
            raw = bytes(data).ljust(8, b"\x00")
            if identifier == ars4b.ARS4B_UDS_TX_ID:
                if raw[:3] == b"\x02\x3e\x00":
                    self.uds_keepalives += 1
                    self._rx.append(_Msg(b"\x02\x7e\x00\x00\x00\x00\x00\x00"))
                return
            cmd = raw[0]
            if cmd == 0xFF:
                self.connected = True
                self.prot = 0x1D
                self.pending_res = 0
                self._rx.append(_Msg(b"\xff\x1d\xc1\x08\x08\x01\x01\x00"))
                return
            if not self.connected:
                raise AssertionError("XCP command sent while disconnected (missing xcp_connect())!")
            if cmd == 0xF8:
                res = raw[2]
                if (self.prot & res) == 0:
                    self.pending_res = 0
                    self._rx.append(_Msg(b"\xff\x00" + bytes(6)))
                else:
                    self.pending_res = res
                    self._rx.append(_Msg(b"\xff\x04" + real_seed.to_bytes(4, "big") + b"\x00\x00"))
            elif cmd == 0xF7:
                got_key = int.from_bytes(raw[2:6], "big")
                assert got_key == expected_key
                self.prot &= ~self.pending_res
                self.pending_res = 0
                self._rx.append(_Msg(bytes([0xFF, self.prot]) + bytes(6)))
            elif cmd == 0xF6:
                self.mta = int.from_bytes(raw[4:8], "big")
                self._rx.append(_Msg(b"\xff" + bytes(7)))
            elif cmd == 0xF5:
                cnt = raw[1]
                blob = self._read(self.mta, cnt)
                for off in range(0, cnt, 7):
                    self._rx.append(_Msg((b"\xff" + blob[off : off + 7]).ljust(8, b"\x00")))
            elif cmd == 0xF0:
                cnt = raw[1]
                chunk = raw[2 : 2 + cnt]
                for i, v in enumerate(chunk):
                    self.memory[self.mta + i] = v
                self.writes.append((self.mta, chunk))
                self.mta += cnt
                self._rx.append(_Msg(b"\xff" + bytes(7)))

        def receive_frame(self, identifier: int | None = None, timeout: float = 2.0) -> _Msg:  # noqa: ARG002
            return self._rx.pop(0)

    slave = _DisconnectedAfterProgramResetSlave()
    link = _link(slave, in_fbl=True)  # type: ignore[arg-type]

    def _fake_uds(payload: bytes, expected_sid: int | None = None, **_kw: object) -> bytes:  # noqa: ARG001
        if payload == b"\x3e\x00":
            slave.uds_keepalives += 1
            return b"\x7e\x00"
        raise AssertionError(f"Unexpected UDS payload: {payload.hex()}")

    link.uds = _fake_uds  # type: ignore[method-assign]
    # Call forge_launch_gate WITHOUT prior xcp_connect() (exact post-PROGRAM_RESET condition)
    link.forge_launch_gate()
    assert slave.connected is True
    assert slave.uds_keepalives >= 1
    ha_fields = ars4b.ars4b_nvm_job_fields(ha_nvm_base)
    assert slave.writes[-1] == (ha_fields["state"], b"\x02")


def _with_cp_early_and_ks_auth_gate(prof: ars4b.Ars4bSwProfile) -> tuple[bytearray, int, int]:
    """Augment `_synthetic_profile_image(prof)` with stock `CP_IsActive` early return and `SM3_WAIT_KS_READY`."""
    img = _synthetic_profile_image(prof)
    ca_off = ars4b.app_offset(prof.cp_is_active_va)
    cm_off = ars4b.app_offset(prof.cp_main_va)

    # CP_IsActive() early return (`se_cmpl r3, r0; se_bne +6; se_li r3, 2; se_b +0x16`) right before `ca_off - 0x0C`
    img[ca_off - 0x14 : ca_off - 0x0C] = bytes.fromhex("0d03e2034823e80b")
    early_off = ca_off - 0x10

    # SM3_WAIT_KS_READY: 7F 80 01 21 NACK handler -> e_bl KS_IsReady -> se_extzb r3; se_cmpi r3, 1; se_bne +0x66
    # -> e_li r5, 0xc8 ... e_li r5, 0x4001
    delta = 0x147C if prof.cp_block_ram < 0x40100000 else 0x13A0
    ks_head_off = cm_off + delta
    nack_off = ks_head_off - 0x36
    img[nack_off : nack_off + 4] = bytes.fromhex("700fe780")  # e_lis r0, 0x7f80
    img[nack_off + 8 : nack_off + 12] = bytes.fromhex("7000c121")  # e_or2i r0, 0x121 -> 7F 80 01 21
    img[ks_head_off - 4 : ks_head_off] = ars4b._encode_vle_e_bl(
        ars4b.ARS4B_APP_BASE + ks_head_off - 4,
        ars4b.ARS4B_APP_BASE + ks_head_off + 0x2000,
    )
    img[ks_head_off : ks_head_off + 10] = bytes.fromhex("00c32a13e23370a000c8")
    img[ks_head_off + 0x22 : ks_head_off + 0x26] = bytes.fromhex("70a80001")  # e_li r5, 0x4001
    ks_branch_off = ks_head_off + 4

    crc = ars4b.block_crc32(img, ars4b.ARS4B_APP_CRC_FIELD_OFFSET)
    struct.pack_into(">I", img, ars4b.ARS4B_APP_CRC_FIELD_OFFSET, crc)
    return img, early_off, ks_branch_off


def test_ars4b_cp_off_disables_ks2_auth_init_and_cp_is_active_early_return() -> None:
    """Regression: 2Q0 CP OFF must stop unsolicited KS2 40 01 / 7F 80 02 35 (which tripped J533 -> Airbag U110100)
    and fix CP_IsActive() early return (2 -> 0) without affecting SWaP-only (cp_off=False) images."""
    for sw in ("0155", "0231", "0396", "0401", "X390"):
        prof = ars4b.ARS4B_SW_PROFILES[sw]
        stock, early_off, ks_off = _with_cp_early_and_ks_auth_gate(prof)

        st0 = ars4b.inspect_app_patch(stock)
        assert st0["cp_active_early_state"] == "stock"
        assert st0["ks_auth_init_state"] == "stock"
        assert st0["crc32_ok"] is True

        # 1. SWaP-only (`cp_off=False`) MUST keep both sites untouched so genuine paired CP continues working.
        swap_only, rep_sw = ars4b.apply_app_patch(stock, cp_off=False, swap_groups=(8, 3, 5, 7))
        assert rep_sw["crc32_ok"] is True
        assert swap_only[early_off : early_off + 2] == b"\x48\x23"
        assert swap_only[ks_off : ks_off + 2] == b"\xe2\x33"
        st_sw = ars4b.inspect_app_patch(swap_only)
        assert st_sw["cp_active_early_state"] == "stock"
        assert st_sw["ks_auth_init_state"] == "stock"

        # 2. Full `cp_off=True` patches both sites and preserves descriptor CRC-32.
        patched, rep_cp = ars4b.apply_app_patch(stock, cp_off=True, swap_groups=(8, 3, 5, 7))
        assert rep_cp["crc32_ok"] is True
        assert "CP_IsActive early return" in rep_cp["applied"]
        assert "KS2 auth-init gate" in rep_cp["applied"]
        assert patched[early_off : early_off + 2] == b"\x48\x03"
        assert patched[ks_off : ks_off + 2] == b"\xe8\x33"
        st_cp = ars4b.inspect_app_patch(patched)
        assert st_cp["cp_active_early_state"] == "patched"
        assert st_cp["ks_auth_init_state"] == "patched"
        assert st_cp["crc32_ok"] is True

        # 3. Idempotent re-patch succeeds cleanly.
        repatched, rep_re = ars4b.apply_app_patch(patched, cp_off=True, swap_groups=(8, 0, 5, 0))
        assert rep_re["crc32_ok"] is True
        assert "CP_IsActive early return" not in rep_re["applied"]
        assert "KS2 auth-init gate" not in rep_re["applied"]
        assert repatched[early_off : early_off + 2] == b"\x48\x03"
        assert repatched[ks_off : ks_off + 2] == b"\xe8\x33"

        # 4. Pre-rc63 legacy `cp_off` image (CP_Main patched, early-return & KS2 gate still stock) upgrades cleanly
        #    even when re-patching SWaP groups with `cp_off=False`.
        legacy = bytearray(patched)
        legacy[early_off : early_off + 2] = b"\x48\x23"
        legacy[ks_off : ks_off + 2] = b"\xe2\x33"
        legacy[ars4b.ARS4B_APP_COMPENSATION_OFFSET : ars4b.ARS4B_APP_COMPENSATION_OFFSET + 4] = (
            ars4b.solve_crc_compensation(
                bytes(legacy),
                crc_offset=ars4b.ARS4B_APP_CRC_FIELD_OFFSET,
                field_offset=ars4b.ARS4B_APP_COMPENSATION_OFFSET,
            )
        )
        st_leg = ars4b.inspect_app_patch(legacy)
        assert st_leg["cp_patched"] is True
        assert st_leg["cp_active_early_state"] == "stock"
        assert st_leg["ks_auth_init_state"] == "stock"

        upgraded, rep_up = ars4b.apply_app_patch(legacy, cp_off=False, swap_groups=(8, 3, 5, 7))
        assert rep_up["crc32_ok"] is True
        assert "CP_IsActive early return" in rep_up["applied"]
        assert "KS2 auth-init gate" in rep_up["applied"]
        assert upgraded[early_off : early_off + 2] == b"\x48\x03"
        assert upgraded[ks_off : ks_off + 2] == b"\xe8\x33"

    # 5. Corrupted / unexpected bytes at either new site raise an explicit ValueError.
    prof = ars4b.ARS4B_SW_PROFILES["0396"]
    bad_early, early_off, _ks_off = _with_cp_early_and_ks_auth_gate(prof)
    bad_early[early_off : early_off + 2] = b"\x48\x93"
    assert ars4b.inspect_app_patch(bad_early)["cp_active_early_state"] == "unexpected"
    with pytest.raises(ValueError, match="CP_IsActive"):
        ars4b.apply_app_patch(bad_early, cp_off=True, swap_groups=(8, 3, 5, 7))

    bad_ks, _early_off, ks_off = _with_cp_early_and_ks_auth_gate(prof)
    bad_ks[ks_off : ks_off + 2] = b"\xe6\x33"
    assert ars4b.inspect_app_patch(bad_ks)["ks_auth_init_state"] == "unexpected"
    with pytest.raises(ValueError, match="KS2"):
        ars4b.apply_app_patch(bad_ks, cp_off=True, swap_groups=(8, 3, 5, 7))









