"""Regression tests for v2.3.0-rc29 issues (#342, #343, #344, #345, #346, #347, #348, #349)."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import Any

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QLabel

from contitool.can import dpdu
from contitool.can.ecus import ECU_SPEC_BY_KIND, _build_slave_ecu
from contitool.can.fpke import (
    FPKE_CFLASH_ADDR,
    FPKE_CFLASH_CONTROL_PREFIX,
    _managed_fpke_session,
    close_active_fpke_link,
    get_active_fpke_link,
)
from contitool.can.kombi import kombi_extract_live_s0_s1_from_coil
from contitool.can.transport import J533CanLink
from contitool.core.fpke import fpke_slots_from_s0_s1
from contitool.core.kombi import EEL_KOMBI_0310_IDS, kombi_derive_secdata_addresses
from contitool.core.mrr import mrr_support_info
from contitool.gui.app import create_window
from contitool.i18n import get_lang, set_lang


def test_issues_344_345_346_vnci_operation_start_emits_timestamped_log_entry(tmp_path: Path) -> None:
    """#344/#345/#346: Starting any GUI operation with a VNCI / D-PDU adapter selected must not raise TypeError."""
    orig_lang = get_lang()
    settings = QSettings()
    saved_qsettings = {k: settings.value(k) for k in ("can/interface", "can/port", "can/title")}
    app, win = create_window()
    try:
        set_lang("en")
        win.conn.update("dpdu", "VW_PDUAPI", tmp_path, True, title="VAS 6154 / VNCI")
        assert win.conn.ready is True
        assert win.conn.is_vnci is True

        emitted: list[Any] = []
        win.runner.log_added.connect(emitted.append)
        started = win.runner.run_task("VNCI start smoke", lambda _rep: {"ok": True})
        assert started is True
        while win.runner.is_busy:
            app.processEvents()

        vnci_entries = [e for e in emitted if "VNCI" in getattr(e, "message", "")]
        assert vnci_entries, "Expected VNCI warning LogEntry on operation start"
        assert isinstance(vnci_entries[0].timestamp, float) and vnci_entries[0].timestamp > 0
        assert vnci_entries[0].level == "warning"
    finally:
        win.close()
        for k, v in saved_qsettings.items():
            if v is None:
                settings.remove(k)
            else:
                settings.setValue(k, v)
        set_lang(orig_lang)


def test_issues_347_348_349_fpke_already_level8_gateway_probe_releases_dpdu_session(monkeypatch) -> None:
    """#347/#348/#349: When vendor level 8 is already open over J533 UDS, `_managed_fpke_session` must release D-PDU on exit."""
    close_active_fpke_link()

    class FakeClaimedDpduBus:
        def __init__(self) -> None:
            self.claimed = False
            self.uds_only = True
            self.nonraw: set[int] = set()

        def uds_session(self, _tx: int, _rx: int):
            import contextlib

            @contextlib.contextmanager
            def _ctx():
                yield True

            return _ctx()

        def request_uds(self, req: bytes, *, timeout: float = 2.0, allow_pending: bool = True) -> bytes:  # noqa: ARG002
            if req.startswith(b"\x23\x44" + FPKE_CFLASH_ADDR.to_bytes(4, "big")):
                return b"\x63" + FPKE_CFLASH_CONTROL_PREFIX + (b"\x00" * 12)
            if req == b"\x10\x03":
                return b"\x50\x03\x00\x32\x01\xf4"
            return bytes([(req[0] + 0x40) & 0xFF])

    fake_bus = FakeClaimedDpduBus()

    def _fake_open_session(channel: str = "", bitrate: int = 500_000) -> Any:  # noqa: ARG001
        if fake_bus.claimed:
            raise RuntimeError("The D-PDU adapter is busy with another operation")
        fake_bus.claimed = True
        return fake_bus

    def _fake_release_session(bus: Any) -> None:
        if bus is fake_bus:
            fake_bus.claimed = False

    monkeypatch.setattr(dpdu, "open_session", _fake_open_session)
    monkeypatch.setattr(dpdu, "release_session", _fake_release_session)

    # 1. Normal completion with keep_open=False (#348: FPK_E read followed immediately by 09 BCM over D-PDU)
    with _managed_fpke_session("VW_PDUAPI", interface="dpdu", via_gateway=True, needs_level8=True, keep_open=False) as (
        lnk,
        bridged,
    ):
        assert bridged is False
        assert lnk.level8_active is True
        assert fake_bus.claimed is True
    assert fake_bus.claimed is False

    # Immediate subsequent J533CanLink (e.g. 09 BCM / Link check) must succeed without busy error
    with J533CanLink("VW_PDUAPI", interface="dpdu") as j_lnk:
        assert j_lnk.bus is fake_bus
        assert fake_bus.claimed is True
    assert fake_bus.claimed is False

    # 2. Exception exit during level-8 read (#347: timeout mid-read followed by 09 BCM & #349 Link check)
    try:
        with _managed_fpke_session(
            "VW_PDUAPI", interface="dpdu", via_gateway=True, needs_level8=True, keep_open=False
        ) as (_lnk2, _bridged2):
            raise TimeoutError("No CAN frame from 0x77E within 4.8s")
    except TimeoutError:
        pass
    assert fake_bus.claimed is False

    # 3. keep_open=True registers `probe` in `_ACTIVE_LINK` so `J533CanLink` / `close_active_fpke_link()` closes it
    with _managed_fpke_session("VW_PDUAPI", interface="dpdu", via_gateway=True, needs_level8=True, keep_open=True) as (
        lnk3,
        _bridged3,
    ):
        assert get_active_fpke_link("VW_PDUAPI", "dpdu") is lnk3
    assert fake_bus.claimed is True
    with J533CanLink("VW_PDUAPI", interface="dpdu"):
        assert fake_bus.claimed is True
    assert fake_bus.claimed is False
    close_active_fpke_link()


def test_issue_342_kombi_sw_4191_134_block_secdata_and_coil_s0_s1_extraction() -> None:
    """#342: 134-block V850E2 SW 4191 (5G1920791B / 5G1920895B) derives exact `.secdata` addresses and extracts S0/S1."""
    # Exact GHS `.secinfo` addresses verified in 3 MB SW 4191 Cflash.bin (`.EEL_Data @ 0xFEDD65B8`, `.secdata @ 0xFEDD6854`)
    sec_895 = kombi_derive_secdata_addresses(0xFEDD65B8, n_blocks=134)
    assert sec_895["ram_eel69_addr"] == 0xFEDD6954
    assert sec_895["ram_odo_mirror_addr"] == 0xFEDD69C4
    assert sec_895["ram_eel65_addr"] == 0xFEDD69D0
    assert sec_895["ram_eel68_addr"] == 0xFEDD69F0
    assert sec_895["ram_immo_mode_addr"] == 0xFEDD6A39
    assert sec_895["ram_eel67_addr"] == 0xFEDD6A70
    assert sec_895["ram_slot_a_addr"] == 0xFEDD6CE8
    assert sec_895["ram_slot_b_addr"] == 0xFEDD6D08
    assert sec_895["ram_recog_state_addr"] == 0xFEDD6D5D
    assert sec_895["ram_s0_addr"] == 0xFEDD6DC0
    assert sec_895["ram_slots_flag_addr"] == 0xFEDD6DF5
    assert sec_895["ram_fd11_state_addr"] == 0xFEDD7179
    assert sec_895["ram_level_addr"] == 0xFEDD718C
    assert sec_895["secdata_scan_range"] == (0xFEDD6854, 0xFEDD7198)

    # Simulate 5G1920791B (SW 4191, 134 EEL blocks, phys_table_addr=0xFEDD65B4, NvM delta +2 -> 0x004F for EEL 0x0068)
    # without pre-loaded expected_crc_a_le / expected_crc_b_le.
    s0 = bytes.fromhex("11aa2233445566778899aabbccddeeff")  # note byte[1] == 0xAA (170 in #342!)
    s1 = bytes.fromhex("fedcba98765432100123456789abcdef")
    slot_a, slot_b = fpke_slots_from_s0_s1(s0, s1)
    crc_a_le = struct.pack("<I", zlib.crc32(slot_a) & 0xFFFFFFFF)
    crc_b_le = struct.pack("<I", zlib.crc32(slot_b) & 0xFFFFFFFF)

    eel_134 = {**EEL_KOMBI_0310_IDS, 133: 26, 134: 35}
    desc_addr = 0x00021320
    desc_bytes = b"".join(struct.pack("<HH", eid, sz) for eid, sz in sorted(eel_134.items()))
    phys_addr = 0xFEDD65B4
    sec_791 = kombi_derive_secdata_addresses(phys_addr, eel_134)
    staging_addr = 0xFEDDC3E0

    r68_payload = bytearray(126)
    r68_payload[0x00:0x11] = b"WVWZZZAUZJW123456"
    r68_payload[0x36:0x3A] = crc_a_le
    r68_payload[0x3A:0x3E] = crc_b_le
    r68_payload[0x49] = 0x01  # immo_mode = 1

    class Fake5G1920791BLink:
        port = "COM6"
        interface = "slcan"
        via_gateway = False
        ecu_kind = "kombi"

        def __init__(self) -> None:
            self.immo_mode = 0x01
            self.staged = bytearray(b"\xff" * 256)

        def start_keepalive(self) -> None:
            pass

        def send_kl15_frame(self, *, kl15: bool = True) -> None:
            pass

        def request_uds(self, req: bytes, expected_sid: int | None = None, *, timeout: float = 2.0) -> bytes:  # noqa: ARG002
            if req in (b"\x10\x01", b"\x10\x03", b"\x10\x4f", b"\x10\x60"):
                return bytes([0x50, req[1], 0x00, 0x32, 0x01, 0xF4])
            if req == b"\x22\xf1\x7c":
                return b"\x62\xf1\x7cVD1-00004.12.15********"
            if req == b"\x22\xf1\x97":
                return b"\x62\xf1\x97KOMBI"
            if req == b"\x22\xf1\x91":
                return b"\x62\xf1\x915G1920791B"
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x875G1920791B"
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x894191"
            if req == b"\x22\xf1\x9e":
                return b"\x62\xf1\x9eEV_DashBoardVDDMQBAB"
            if req == b"\x22\xf1\x90":
                return b"\x62\xf1\x90WVWZZZAUZJW123456"
            if req == b"\x22\x02\xe4":
                return b"\x62\x02\xe4\x0b\x33\xd8\x45"
            if req == b"\x2e\xfd\x11\x01":
                return b"\x6e\xfd\x11\x07"
            if req == b"\x22\xfe\x30":
                return (
                    b"\x62\xfe\x30"
                    + desc_addr.to_bytes(4, "big")
                    + (134).to_bytes(2, "big")
                    + b"\x02\x00\x00\x00\x00\x03"
                    + phys_addr.to_bytes(4, "big")
                    + b"\x00\x0a"
                )
            if req.startswith(b"\x2e\xfd\x3a") and len(req) == 5:
                blk = int.from_bytes(req[3:5], "big")
                self.staged[:] = b"\xff" * 256
                if blk == 0x004F:  # EEL 0x0068 (delta +2)
                    r68_cur = bytearray(r68_payload)
                    r68_cur[0x49] = self.immo_mode
                    self.staged[:75] = r68_cur[:75]
                elif blk == 0x0050:  # EEL 0x0069 (blank in DataFlash on this cluster)
                    self.staged[:32] = b"\xff" * 32
                return b"\x6e\xfd\x3a"
            if req[0] == 0x23 and req[1] == 0x44:
                addr = int.from_bytes(req[2:6], "big")
                ln = int.from_bytes(req[6:10], "big")
                if desc_addr <= addr and addr + ln <= desc_addr + len(desc_bytes):
                    off = addr - desc_addr
                    return b"\x63" + desc_bytes[off : off + ln]
                if staging_addr <= addr and addr + ln <= staging_addr + 256:
                    off = addr - staging_addr
                    return b"\x63" + bytes(self.staged[off : off + ln])
                if addr == 0xEF00684B and ln == 1:
                    return bytes([0x63, self.immo_mode])
                if addr == sec_791["ram_slots_flag_addr"] and ln == 1:
                    return b"\x63\x03"
                if addr == sec_791["ram_recog_state_addr"] and ln == 1:
                    return b"\x63\x01"
                if addr == sec_791["ram_slot_a_addr"] and ln == 16:
                    return b"\x63" + slot_a
                if addr == sec_791["ram_slot_b_addr"] and ln == 16:
                    return b"\x63" + slot_b
                if addr == sec_791["ram_s0_addr"] and ln == 32:
                    return b"\x63" + s0 + s1
                return b"\x63" + (b"\x00" * ln)
            if req[0] == 0x3D and req[1] == 0x44:
                addr = int.from_bytes(req[2:6], "big")
                payload = req[10:]
                if addr in (0xEF00684B, sec_791["ram_immo_mode_addr"]) and payload:
                    self.immo_mode = payload[0]
                return b"\x7d" + req[1:10]
            raise AssertionError(f"Unhandled UDS request: {req.hex()}")

    lnk = Fake5G1920791BLink()
    res = kombi_extract_live_s0_s1_from_coil(lnk, wake_seconds=0.0, poll_timeout=0.0)  # type: ignore[arg-type]
    assert res["ok"] is True
    assert res["valid"] is True
    assert res["s0_hex"] == s0.hex().upper()
    assert res["s1_hex"] == s1.hex().upper()
    assert res["coil_key_id"] == "0B33D845"
    assert lnk.immo_mode == 0x01


def test_issue_343_early_vw372_5q0907572d_sw_0304_marks_xcp_unavailable(tmp_path: Path) -> None:
    """#343: Early MRR1Plus `5Q0907572D` (`SW 0304`, `EV_ACCMRRBoschVW372`) marks XCP unavailable and disables XCP actions."""
    orig_lang = get_lang()
    settings = QSettings()
    saved_qsettings = {k: settings.value(k) for k in ("can/interface", "can/port", "can/title")}
    app = QApplication.instance() or QApplication([])
    _, win = create_window()
    try:
        set_lang("ru")
        ident_0304 = [
            {"did": "F187", "value": "5Q0907572D"},
            {"did": "F191", "value": "5Q0907572K"},
            {"did": "F189", "value": "0304"},
            {"did": "F197", "value": "ACC Bosch MQB"},
            {"did": "F19E", "value": "EV_ACCMRRBoschVW372"},
        ]
        sup_0304 = mrr_support_info(ident_0304)
        assert sup_0304["bosch_family"] is True
        assert sup_0304["verified"] is False
        assert sup_0304["xcp_supported"] is False
        assert sup_0304["can_upgrade_via_frf"] is False
        assert sup_0304["tone"] == "warn"
        assert "0x0902" in sup_0304["warning"] and "ODIS-E" in sup_0304["warning"]

        # Later VW372 SW 0650 keeps XCP enabled
        sup_0650 = mrr_support_info({"part_number": "5Q0907572K", "sw_version": "0650", "asam_odx": "EV_ACCMRRBoschVW372"})
        assert sup_0650["xcp_supported"] is True
        assert sup_0650["tone"] == "info"

        ecu = _build_slave_ecu(
            ECU_SPEC_BY_KIND["mrr"],
            ident_0304,
            via_gateway=False,
            gateway_bridge_capable=False,
            interface="slcan",
            bus_injected=True,
            in_fbl=False,
        )
        assert "memory" not in ecu.capabilities
        assert ecu.memory_unavailable_reason == sup_0304["warning"]

        win.conn.update("slcan", "COM13", tmp_path, True, title="CANable")
        win.mrr_screen.open_from_discovered(ecu, auto_read=False)
        app.processEvents()
        assert win.mrr_screen._xcp_available() is False
        ledger_texts = [lbl.text() for lbl in win.mrr_screen.findChildren(QLabel)]
        assert any(t.lower() == "нет" for t in ledger_texts)
        assert any("только UDS" in t for t in ledger_texts)
        assert sup_0304["warning"] in ledger_texts
    finally:
        win.close()
        for k, v in saved_qsettings.items():
            if v is None:
                settings.remove(k)
            else:
                settings.setValue(k, v)
        set_lang(orig_lang)
