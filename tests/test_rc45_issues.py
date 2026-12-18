"""Regression tests for v2.3.0-rc45: Issues #393, #394, #395 and PR #396 (bonnet SL 7 advisory)."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from typing import Any

import pytest

from contitool.i18n import get_lang, set_lang, tr
from contitool.progress import OperationReporter


def _capture_reporter() -> tuple[OperationReporter, list[tuple[str, str]]]:
    events: list[tuple[str, str]] = []
    rep = OperationReporter(on_log=lambda entry: events.append((entry.level, entry.message)))
    return rep, events


def test_issue393_bcm_rejects_virgin_ika_in_new_ika_cli_and_gui(tmp_path: Path, monkeypatch) -> None:
    """Issue #393: reject writing factory Virgin IKA (or AES check constant) into `New IKA (DID 0x00BE)` when personalizing 09 BCM."""
    from PySide6.QtWidgets import QApplication, QMessageBox, QPushButton

    from contitool.can.bcm import can_bcm_write_keys
    from contitool.core.bcm import BCM_CONTINENTAL_VIRGIN_IKA, BCM_CP_AES_CHECK_PT
    from contitool.gui.connection import CanConnection
    from contitool.gui.screens.bcm import BcmScreen
    from contitool.gui.worker import OperationRunner
    from test_rc39_issues import _FakeBcmAutosaRepairBus

    prev_lang = get_lang()
    try:
        set_lang("en")
        target_gfa = bytes.fromhex("13242b0e32142af9f694ed443dc93b62")
        target_ika = bytes.fromhex("4e8a112233445566778899aabbcc50cd")

        # 1. Virgin BCM + New IKA = BCM_CONTINENTAL_VIRGIN_IKA + New GFA -> refused BEFORE touching CAN bus!
        bus = _FakeBcmAutosaRepairBus()
        with pytest.raises(ValueError, match=r"New IKA.*Virgin IKA|NRC 0x22"):
            can_bcm_write_keys(
                "fake",
                current_ika=BCM_CONTINENTAL_VIRGIN_IKA,
                new_ika=BCM_CONTINENTAL_VIRGIN_IKA,
                new_gfa=target_gfa,
                bus=bus,
                out_root=tmp_path,
            )
        assert bus.challenges_requested == 0

        # 2. Virgin BCM + New IKA = BCM_CONTINENTAL_VIRGIN_IKA (even without GFA) -> refused!
        with pytest.raises(ValueError, match=r"New IKA.*Virgin IKA"):
            can_bcm_write_keys(
                "fake",
                current_ika=BCM_CONTINENTAL_VIRGIN_IKA,
                new_ika=BCM_CONTINENTAL_VIRGIN_IKA,
                new_gfa=None,
                bus=bus,
                out_root=tmp_path,
            )
        assert bus.challenges_requested == 0

        # 3. Non-virgin BCM + New IKA = BCM_CP_AES_CHECK_PT -> refused!
        with pytest.raises(ValueError, match=r"New IKA.*Virgin IKA|AES"):
            can_bcm_write_keys(
                "fake",
                current_ika=target_ika,
                new_ika=BCM_CP_AES_CHECK_PT,
                new_gfa=None,
                bus=bus,
                out_root=tmp_path,
            )
        assert bus.challenges_requested == 0

        # 4. Non-virgin BCM re-virginize (new_ika = BCM_CONTINENTAL_VIRGIN_IKA, new_gfa = None) remains allowed on CLI
        bus_used = _FakeBcmAutosaRepairBus()
        bus_used.active_ika = target_ika
        bus_used.is_virgin = False
        revirg = can_bcm_write_keys(
            "fake",
            current_ika=target_ika,
            new_ika=BCM_CONTINENTAL_VIRGIN_IKA,
            new_gfa=None,
            bus=bus_used,
            out_root=tmp_path,
        )
        assert revirg["ika_written"] is True
        assert revirg["gfa_written"] is False
        assert bus_used.active_ika == BCM_CONTINENTAL_VIRGIN_IKA

        # 5. GUI BcmScreen on Virgin BCM hides "[Current IKA]" quick-copy button on New IKA and warns if Virgin IKA pasted
        _app = QApplication.instance() or QApplication([])
        import contitool.gui.screens.bcm as bcm_scr_mod

        conn = CanConnection()
        conn.out_dir = tmp_path
        monkeypatch.setattr(bcm_scr_mod, "ensure_ready", lambda *_a, **_kw: True)
        runner = OperationRunner()
        scr = BcmScreen(conn, runner)
        scr.open_from_read_result(
            {
                "passport": {"part_number": "5Q0937084DD", "sw_version": "0273"},
                "status": {"ika_virgin": True, "cp_mismatch_counter": 0},
                "dtcs": [],
            }
        )
        page = scr.page_area.widget()
        assert page is not None
        btn_texts = [b.text() for b in page.findChildren(QPushButton)]
        assert tr("common.current_ika") not in btn_texts
        assert tr("common.generate") in btn_texts

        warns: list[tuple[str, str]] = []
        monkeypatch.setattr(QMessageBox, "warning", lambda _p, title, body: warns.append((title, body)))
        scr.ed_write_cur_ika.setText(BCM_CONTINENTAL_VIRGIN_IKA.hex().upper())
        scr.ed_write_new_ika.setText(BCM_CONTINENTAL_VIRGIN_IKA.hex().upper())
        scr.ed_write_new_gfa.setText(target_gfa.hex().upper())
        scr.action_write_keys(include_ika=True)
        assert len(warns) == 1
        assert "Virgin IKA" in warns[0][1]
    finally:
        set_lang(prev_lang)


def test_pr396_bonnet_contact_advisory_in_ecus_and_kombi(tmp_path: Path, monkeypatch) -> None:
    """PR #396: BCM DID 0x1961 closed-bonnet advisory during scan & in-car Kombi SL 7 preflight + 27 03 timeout hint."""
    from contitool.can.ecus import _read_ident_dids
    from contitool.can.kombi import _preflight_warn_bonnet_closed, can_kombi_full_read
    from contitool.can.transport import UdsNegativeResponse

    prev_lang = get_lang()
    try:
        set_lang("en")

        class _StubLink:
            def __init__(
                self,
                *,
                tx_id: int,
                rx_id: int,
                via_gateway: bool = False,
                uds_only: bool = False,
                bonnet_reply: bytes | Exception = b"\x62\x19\x61\xf0",
                require_1003_for_bonnet: bool = False,
            ) -> None:
                self.UDS_TX_ID = tx_id
                self.UDS_RX_ID = rx_id
                self.UDS_FC_PAD = 0x55
                self.via_gateway = via_gateway
                self.uds_only = uds_only
                self.bonnet_reply = bonnet_reply
                self.require_1003_for_bonnet = require_1003_for_bonnet
                self.seen_1003 = False
                self.reqs: list[tuple[int, int, bytes]] = []

            def save_can_log(self, _path: Path) -> None:
                return None

            def request_uds(self, req: bytes, expected_sid: int | None = None, *, timeout: float = 2.0) -> bytes:
                self.reqs.append((self.UDS_TX_ID, self.UDS_RX_ID, req))
                if req == b"\x10\x03":
                    self.seen_1003 = True
                    return b"\x50\x03\x00\x32\x00\xc8"
                if req == b"\x22\x19\x61":
                    if self.require_1003_for_bonnet and not self.seen_1003:
                        raise UdsNegativeResponse(0x22, 0x7F, b"\x7f\x22\x7f")
                    if isinstance(self.bonnet_reply, Exception):
                        raise self.bonnet_reply
                    return self.bonnet_reply
                if req == b"\x22\xf1\x87":
                    return b"\x62\xf1\x875Q0937084DD"
                raise TimeoutError("not mocked")

        # 1. ecus._read_ident_dids on BCM (0x778) warns when DID 0x1961 returns 0xF0 (closed)
        rep1, ev1 = _capture_reporter()
        lnk_bcm_closed = _StubLink(tx_id=0x70E, rx_id=0x778, bonnet_reply=b"\x62\x19\x61\xf0")
        _read_ident_dids(lnk_bcm_closed, reporter=rep1)  # type: ignore[arg-type]
        assert any(lvl == "warning" and "1961" in msg and "bonnet" in msg.lower() for lvl, msg in ev1)

        # 2. ecus._read_ident_dids on BCM (0x778) stays quiet when DID 0x1961 returns 0xF1 (open)
        rep2, ev2 = _capture_reporter()
        lnk_bcm_open = _StubLink(tx_id=0x70E, rx_id=0x778, bonnet_reply=b"\x62\x19\x61\xf1")
        _read_ident_dids(lnk_bcm_open, reporter=rep2)  # type: ignore[arg-type]
        assert not any("1961" in msg for _lvl, msg in ev2)

        # 3. ecus._read_ident_dids on non-BCM (0x77E cluster) never sends 22 19 61
        rep3, _ev3 = _capture_reporter()
        lnk_cluster = _StubLink(tx_id=0x714, rx_id=0x77E, bonnet_reply=b"\x62\x19\x61\xf0")
        _read_ident_dids(lnk_cluster, reporter=rep3)  # type: ignore[arg-type]
        assert not any(r[2] == b"\x22\x19\x61" for r in lnk_cluster.reqs)

        # 4. kombi._preflight_warn_bonnet_closed skips direct bench (via_gateway=False) and uds_only=True
        rep4, ev4 = _capture_reporter()
        lnk_bench = _StubLink(tx_id=0x714, rx_id=0x77E, via_gateway=False, uds_only=False)
        _preflight_warn_bonnet_closed(lnk_bench, reporter=rep4)
        assert lnk_bench.reqs == [] and ev4 == []

        lnk_hw_uds = _StubLink(tx_id=0x714, rx_id=0x77E, via_gateway=True, uds_only=True)
        _preflight_warn_bonnet_closed(lnk_hw_uds, reporter=rep4)
        assert lnk_hw_uds.reqs == [] and ev4 == []

        # 5. kombi._preflight_warn_bonnet_closed on via_gateway=True raw-CAN retries 10 03 on NRC, warns on 0xF0, restores addressing
        rep5, ev5 = _capture_reporter()
        lnk_gw = _StubLink(
            tx_id=0x714,
            rx_id=0x77E,
            via_gateway=True,
            uds_only=False,
            bonnet_reply=b"\x62\x19\x61\xf0",
            require_1003_for_bonnet=True,
        )
        _preflight_warn_bonnet_closed(lnk_gw, reporter=rep5)
        assert any(tx == 0x70E and rx == 0x778 and req == b"\x22\x19\x61" for tx, rx, req in lnk_gw.reqs)
        assert any(lvl == "warning" and "1961" in msg for lvl, msg in ev5)
        assert (lnk_gw.UDS_TX_ID, lnk_gw.UDS_RX_ID, lnk_gw.UDS_FC_PAD) == (0x714, 0x77E, 0x55)

        # 6. can_kombi_full_read emits bonnet hint when kombi_ensure_sl7 raises TimeoutError on 27 03
        import contextlib
        import contitool.can.kombi as kombi_mod

        @contextlib.contextmanager
        def _fake_session(*_a, **_kw):
            yield _StubLink(tx_id=0x714, rx_id=0x77E, via_gateway=False, uds_only=False)

        monkeypatch.setattr(kombi_mod, "_managed_kombi_session", _fake_session)
        monkeypatch.setattr(kombi_mod, "_check_kombi_link_support", lambda *_a, **_kw: {"supported": True})
        monkeypatch.setattr(kombi_mod, "_get_link_kombi_profile", lambda *_a, **_kw: {"eel_ids": {1: 4}})
        monkeypatch.setattr(
            kombi_mod,
            "kombi_ensure_sl7",
            lambda *_a, **_kw: (_ for _ in ()).throw(TimeoutError("UDS response timeout (2.0s) for 2703")),
        )
        rep6, ev6 = _capture_reporter()
        with pytest.raises(TimeoutError, match="2703"):
            can_kombi_full_read("fake", out_root=tmp_path, reporter=rep6)
        assert any(lvl == "warning" and "1961" in msg and "27 03" in msg for lvl, msg in ev6)
    finally:
        set_lang(prev_lang)


def test_issue394_395_kombi_mode3_job6_inplace_slot_buffers_and_mode3_state_preservation() -> None:
    """Issues #394/#395:
    1) On V850E2 Kombi (SW 0310/0312/2220), Mode 3 (`Job 6`, `0x00196942`/`0x00196A4E`) decrypts Slot A/B
       in-place at `(ram_slot_a_addr - 0x10, ram_slot_b_addr - 0x10)` while leaving `(ram_slot_a_addr,
       ram_slot_b_addr)` zeroed (`00 * 16`, cleared by `0x001973D6`). `_kombi_register_own_locked_0x9911_key_in_eel67`
       must accept genuine keys verified in `Job 6` buffers while still rejecting CS-only keys (`90D59A27`)!
    2) When Step 1C (`Mode 3`) enters Mode 3 on the cluster before Key #1 rejects cleanly, both the link and
       `FpkeCoilKeyLearnDialog` preserve `Mode 3` (never misclassifying it as `Mode 5` on subsequent polls / `40 01`).
    """
    from PySide6.QtWidgets import QApplication

    from contitool.can.fpke import (
        OwnLockedKeyMissingSyncError,
        fpke_learn_next_key_on_coil,
        fpke_start_relearn_existing_keys_mode3,
    )
    from contitool.can.transport import UdsNegativeResponse
    from contitool.core.fpke import build_fpke_02e1_request, fpke_slots_from_s0_s1
    from contitool.core.kombi import (
        KOMBI_0312_RAM_SLOT_A_ADDR,
        KOMBI_0312_RAM_SLOT_B_ADDR,
        KOMBI_0312_RAM_SLOTS_FLAG_ADDR,
    )
    from contitool.gui.connection import CanConnection
    from contitool.gui.screens.fpke import FpkeCoilKeyLearnDialog
    from contitool.gui.worker import OperationRunner
    from test_kombi import _FakeKombiCanLink, _build_synthetic_kombi_records

    kc = bytes.fromhex("9f97b4750592cbefbe47f55f89591f3e")
    s0_valid = bytes.fromhex("e57b643f7b92c4273a7372462864533c")
    s1_valid = bytes.fromhex("1b7e9e407d18896394550d5859bd7caa")
    valid_slot_a, valid_slot_b = fpke_slots_from_s0_s1(s0_valid, s1_valid)

    class _Job6Mode3Simulator(_FakeKombiCanLink):
        """Mirrors real V850E2 `5F0920750E SW 0310` (`5na-740b-app.elf` `0x001973D6` + `0x00196942`/`0x00196A4E`)."""

        def __init__(self) -> None:
            super().__init__(_build_synthetic_kombi_records())
            self.ecu_kind = "kombi"
            self.via_gateway = False
            self.ident_part = b"5F0920750E "
            self.ident_sw = b"0310"
            self.immo_mode = 1
            self.allowed_keys = 3
            self.key_ids: list[str] = ["0A046B5F"]
            self.coil_key_id: str | None = "0A046B5F"
            self.coil_has_valid_sync = True
            self.challenge = bytearray(b"\x7f\x69\x5f\x1a")
            self.records[0x0069] = struct.pack("<H", 34) + s0_valid + s1_valid
            r68 = bytearray(self.records[0x0068])
            r68[0x38:0x3C] = struct.pack("<I", zlib.crc32(valid_slot_a) & 0xFFFFFFFF)
            r68[0x3C:0x40] = struct.pack("<I", zlib.crc32(valid_slot_b) & 0xFFFFFFFF)
            self.records[0x0068] = bytes(r68)
            # Exact Job 6 memory layout on 5F0920750E SW 0310 (0312 profile)
            self.job6_slot_a = bytearray(16)
            self.job6_slot_b = bytearray(16)
            self.std_slot_a = bytearray(16)  # ALWAYS 00 * 16 in Job 6!
            self.std_slot_b = bytearray(16)  # ALWAYS 00 * 16 in Job 6!
            self.job_status = bytearray(b"\x84\x84\x00\x00")
            self.slots_flag = 0x03  # Even stale from EEL 0x0069!

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:
            resp = self.uds_request(req, timeout=timeout)
            if len(resp) >= 3 and resp[0] == 0x7F:
                raise UdsNegativeResponse(resp[1], resp[2], resp)
            if expected_first_byte is not None and (not resp or resp[0] != expected_first_byte):
                raise RuntimeError(f"Unexpected UDS response: {resp.hex()}")
            return resp

        def _simulate_job6(self) -> None:
            # 0x001973D6 zeroes ALL four buffers at Job 6 start!
            self.job6_slot_a[:] = b"\x00" * 16
            self.job6_slot_b[:] = b"\x00" * 16
            self.std_slot_a[:] = b"\x00" * 16
            self.std_slot_b[:] = b"\x00" * 16
            if self.coil_key_id and self.coil_has_valid_sync:
                # 0x00196942 / 0x00196A4E decrypt in-place into slot_a - 0x10 / slot_b - 0x10!
                self.job6_slot_a[:] = valid_slot_a
                self.job6_slot_b[:] = valid_slot_b
                self.slots_flag = 0x03
            elif self.coil_key_id:
                # CS-only key without valid Slot A/B sync: garbage decryption, std buffers stay 00*16
                self.job6_slot_a[:] = b"\xba\xad\xf0\x0d" * 4
                self.job6_slot_b[:] = b"\xde\xad\xbe\xef" * 4

        def uds_request(self, req: bytes, timeout: float = 2.0) -> bytes:
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x87" + self.ident_part
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x89" + self.ident_sw
            if req[:2] == bytes.fromhex("2344") and len(req) == 10:
                addr, size = struct.unpack(">II", req[2:10])
                if addr == 0xFEDC8931 and size == 1:
                    return bytes([0x63, self.ram_immo_mode])
                if addr == KOMBI_0312_RAM_SLOTS_FLAG_ADDR and size == 1:
                    if self.sl_level < 7 or self.ram_immo_mode != 0:
                        return b"\x7f\x23\x33"
                    return bytes([0x63, self.slots_flag])
                if addr == KOMBI_0312_RAM_SLOT_A_ADDR - 0x10 and size == 16:
                    return b"\x63" + bytes(self.job6_slot_a)
                if addr == KOMBI_0312_RAM_SLOT_B_ADDR - 0x10 and size == 16:
                    return b"\x63" + bytes(self.job6_slot_b)
                if addr == KOMBI_0312_RAM_SLOT_A_ADDR and size == 16:
                    return b"\x63" + bytes(self.std_slot_a)
                if addr == KOMBI_0312_RAM_SLOT_B_ADDR and size == 16:
                    return b"\x63" + bytes(self.std_slot_b)
                if addr == KOMBI_0312_RAM_SLOT_A_ADDR + 0x30 and size == 4:
                    return b"\x63" + bytes(self.job_status)
                if addr == 0xFEDD6138 and size in (8, 20, 36):
                    # Redirect 0312 staging RAM reads to base 0310 simulator staging buffer
                    return super().uds_request(b"\x23\x44" + struct.pack(">II", 0xFEDD5508, size), timeout=timeout)
            if req[:2] == bytes.fromhex("3d44") and req[2:6] == struct.pack(">I", 0xFEDC8936):
                # 0312 RAM mirror of EEL 0x0067
                return b"\x7d" + req[1:10]
            if req == b"\x22\x02\xe0":
                return b"\x62\x02\xe0" + bytes(self.challenge)
            if req == b"\x22\x02\xed":
                life = 3 if self.immo_mode in (3, 4, 5) else 2
                rem = max(0, self.allowed_keys - len(self.key_ids)) if self.immo_mode == 3 else 0
                return b"\x62\x02\xed" + bytes([life, 1, 3, 0x49, len(self.key_ids), 0, rem, 0, 0, 0])
            if req == b"\x22\x02\xef":
                return b"\x62\x02\xef" + b"\x00" * 6
            if req == b"\x22\x02\xee":
                if not self.coil_key_id:
                    st = 0x1C
                elif self.coil_key_id in self.key_ids:
                    st = 0xAF
                else:
                    st = 0xBC  # Own locked key (CS matches, not yet in EEL 0x0067)
                return b"\x62\x02\xee" + bytes([st, 0x00, 0x80]) + b"\x00" * 7
            if req == b"\x22\x02\xe4":
                if not self.coil_key_id:
                    return b"\x7f\x22\x22"
                return b"\x62\x02\xe4" + bytes.fromhex(self.coil_key_id)
            if len(req) == 3 and req[0] == 0x22 and 0x02E5 <= int.from_bytes(req[1:3], "big") <= 0x02EC:
                idx = int.from_bytes(req[1:3], "big") - 0x02E5
                kid = bytes.fromhex(self.key_ids[idx]) if idx < len(self.key_ids) else b"\x00" * 4
                return bytes([0x62, req[1], req[2]]) + kid
            if req[:3] == b"\x2e\x02\xe1" and len(req) == 7:
                cmd, param = req[5], req[6]
                if cmd == 0x01:
                    exp_mac = build_fpke_02e1_request(cmd, param, kc=kc, challenge_r=bytes(self.challenge))[3:5]
                    if req[3:5] != exp_mac:
                        return b"\x7f\x2e\x35"
                    self.immo_mode = 3
                    self.allowed_keys = param
                    self.key_ids = []
                    r67 = bytearray(b"\x27\x00" + b"\xff" * 32 + bytes([param, 0, 0, 0, 0]))
                    self.records[0x0067] = bytes(r67)
                    r68 = bytearray(self.records[0x0068])
                    r68[0x4B] = 3
                    self.records[0x0068] = bytes(r68)
                    self._simulate_job6()
                    return b"\x7f\x2e\x25"  # Job 6/8 rejected with 7F 2E 25 (e.g. UHF/lock word)
                if cmd == 0x40 and param == 0x01:
                    self._simulate_job6()
                    return b"\x7f\x2e\x25"
            reply = super().uds_request(req, timeout=timeout)
            if req[:2] == b"\x3d\x44" and self.coil_key_id:
                key_le = bytes.fromhex(self.coil_key_id)[::-1]
                if key_le in self.records[0x0067][2:34] and self.coil_key_id not in self.key_ids:
                    self.key_ids.append(self.coil_key_id)
            return reply

    # 1. Exact Issue #394 scenario: 5F0920750E SW 0310 Mode 3 with OEM key 0A046B5F -> Job 6 writes slot_a-0x10/slot_b-0x10,
    #    while ram_slot_a_addr/ram_slot_b_addr stay 00*16. Must verify CRC-32 and register 0A046B5F cleanly!
    sim = _Job6Mode3Simulator()
    res_open = fpke_start_relearn_existing_keys_mode3(sim, kc_hex=kc.hex(), allowed_keys=2)  # type: ignore[arg-type]
    assert res_open["own_locked_0x9911_recovered"] is True
    assert res_open["learned_keys"] == 1
    assert res_open["learned_key_ids"] == ["0A046B5F"]
    assert bytes.fromhex("0A046B5F")[::-1] in sim.records[0x0067][2:34]

    # 2. Key #2 via 40 01 (Issue #395 OEM key 0029CC9D) also verifies in Job 6 in-place buffers and registers!
    sim.coil_key_id = "0029CC9D"
    sim.coil_has_valid_sync = True
    res_k2 = fpke_learn_next_key_on_coil(sim, kc_hex=kc.hex())  # type: ignore[arg-type]
    assert res_k2["own_locked_0x9911_recovered"] is True
    assert res_k2["learned_keys"] == 2
    assert res_k2["learned_key_ids"] == ["0A046B5F", "0029CC9D"]

    # 3. CS-only key (90D59A27, NO valid Slot A/B sync) STILL raises OwnLockedKeyMissingSyncError even with stale slots_flag=0x03!
    #    AND Mode 3 state (link._active_coil_learn_mode == 3, link._coil_progress) IS preserved on the link!
    sim2 = _Job6Mode3Simulator()
    sim2.coil_key_id = "90D59A27"
    sim2.coil_has_valid_sync = False
    sim2.slots_flag = 0x03  # Stale from EEL 0x0069
    with pytest.raises(OwnLockedKeyMissingSyncError):
        fpke_start_relearn_existing_keys_mode3(sim2, kc_hex=kc.hex(), allowed_keys=3)  # type: ignore[arg-type]
    assert bytes.fromhex("90D59A27")[::-1] not in sim2.records[0x0067][2:34]
    assert sim2._active_coil_learn_mode == 3
    assert sim2._coil_progress is not None and sim2._coil_progress.remaining == 3
    assert sim2._coil_attempt_uncertain is False

    # 4. GUI FpkeCoilKeyLearnDialog preserves Mode 3 across _operation_finished when Step 1C commits Mode 3 before Key #1 rejects
    _app = QApplication.instance() or QApplication([])
    conn = CanConnection()
    runner = OperationRunner()
    dlg = FpkeCoilKeyLearnDialog(
        conn,
        runner,
        dflash_info={
            "items": [{"key_id": "kc", "hex": kc.hex()}],
            "metadata": {"vin": "VSSZZZ5FZJR135555"},
            "immo_config": {"power_class": 0x49, "partners_mask": 0x03},
            "key_list": {"keys": [], "learned_keys": 0},
        },
        kombi_mode=True,
    )
    dlg._own_task = True
    dlg._task_route = dlg._route()
    dlg._mode3_committed_on_error = sim2._coil_progress
    dlg._operation_finished(False, "Key #1 rejected", None)
    assert dlg._active_coil_learn_mode == 3
    assert dlg._step_ready is True
    assert dlg._progress == sim2._coil_progress
    dlg.close()


@pytest.mark.parametrize(
    ("part_number", "sw_version", "odx", "expected_kind"),
    [
        # Base analog VW / Skoda / SEAT clusters using 920700 / 920800 / 920900 must route to 17 Kombi VDD (not FPK_E)
        ("5JA920700A", "1420", "EV_DashBoardVDDMQBAB", "kombi"),
        ("5JA920700A", "1420", "EV_DashBoardVDDMQBA0", "kombi"),
        ("5JA920700A", "0640", "EV_DashBoardVDDMQBAB", "kombi"),
        ("5JA920700A", "2318", "", "kombi"),
        ("5JA920700B", "2318", "EV_DashBoardVDDMQBAB", "kombi"),
        ("5JA920800C", "2210", "EV_DashBoardVDDMQBA0", "kombi"),
        ("6V0920700B", "1422", "EV_DashBoardVDDMQBA0", "kombi"),
        ("6C0920700", "0510", "EV_DashBoardVDDMQBAB", "kombi"),
        ("2G0920700", "1360", "EV_DashBoardVDDMQBA0", "kombi"),
        # Audi A1 (82A) / Q3 (83A) FPK_E and MQB-Evo prefixes stay on FPK_E
        ("82A920700", "1701", "EV_DashBoardVDDMQBA0", "fpke"),
        ("82A920800A", "1710", "EV_DashBoardVDDMQBA0", "fpke"),
        ("82A920900", "1710", "EV_DashBoardVDDMQBA0", "fpke"),
        ("83A920700", "1701", "EV_DashBoardVDDMQBA0", "fpke"),
        ("83A920700E", "6181", "EV_DashBoardVDDMQBAU27", "fpke"),
        ("83A920800B", "4192", "EV_DashBoardVDDMQBA0", "fpke"),
        ("83A920900", "5400", "EV_DashBoardVDDMQBA0", "fpke"),
        ("5H0920320", "6170", "EV_DashBoardVDDMQBA0", "fpke"),
        ("5WA920790", "6170", "EV_DashBoardVDDMQBA0", "fpke"),
        ("8Y0920700", "6170", "EV_DashBoardVDDMQBA0", "fpke"),
    ],
)
def test_analog_920700_clusters_like_5ja920700a_route_to_kombi_not_fpke(
    part_number: str,
    sw_version: str,
    odx: str,
    expected_kind: str,
) -> None:
    """5JA920700A and other non-Audi *920700/800/900 analog Kombi clusters must not be misclassified as FPK_E."""
    from contitool.can.ecus import ECU_SPEC_BY_KIND, _build_slave_ecu
    from contitool.core.fpke import is_fpke_ident
    from contitool.core.kombi import is_kombi_ident

    ident = [
        {"did": "F187", "value": part_number},
        {"did": "F191", "value": part_number},
        {"did": "F189", "value": sw_version},
        {"did": "F197", "value": "KOMBI"},
    ]
    if odx:
        ident.append({"did": "F19E", "value": odx})

    assert is_kombi_ident(ident) is (expected_kind == "kombi")
    assert is_fpke_ident(ident) is (expected_kind == "fpke")
    ecu = _build_slave_ecu(
        ECU_SPEC_BY_KIND["fpke"],
        ident,
        via_gateway=True,
        gateway_bridge_capable=True,
        interface="slcan",
        bus_injected=True,
        in_fbl=False,
    )
    assert ecu.kind == expected_kind


@pytest.mark.parametrize("odx", ["EV_DashBoardMMMQBA0", "EV_DashBoardJCMQBAB", "EV_DashBoardVistMQBA0"])
def test_non_continental_odx_prefixes_rejected_by_both_kombi_and_fpke(odx: str) -> None:
    """Magneti Marelli / JCI / Visteon clusters are rejected by both is_kombi_ident and is_fpke_ident even without FAZIT."""
    from contitool.core.fpke import is_fpke_ident
    from contitool.core.kombi import is_kombi_ident

    ident = [
        {"did": "F187", "value": "5JA920700A"},
        {"did": "F189", "value": "1420"},
        {"did": "F197", "value": "KOMBI"},
        {"did": "F19E", "value": odx},
    ]
    assert is_kombi_ident(ident) is False
    assert is_fpke_ident(ident) is False


def test_cflash_detection_separates_fpke_kombi_mrr_and_keeps_fpke_boot_rsa_visible(tmp_path: Path) -> None:
    """2 MiB FPK_E Cflash.bin / MRR Cflash.bin / non-Kombi JSON reports must never be hijacked into KombiScreen (which hides 'boot' / RSA)."""
    from PySide6.QtWidgets import QApplication

    from contitool.core.fpke import detect_fpke_files, is_fpke_cflash
    from contitool.core.kombi import detect_kombi_files, is_kombi_cflash
    from contitool.gui.main_window import MainWindow
    from test_fpke import build_synthetic_fpke_cflash, build_synthetic_fpke_dflash

    # 1. Synthetic 2 MiB FPK_E RH850 CodeFlash (with real BOLO header) vs 2 MiB V850E2 Kombi CodeFlash vs 2 MiB MRR CodeFlash
    fpke_cf = bytearray(build_synthetic_fpke_cflash(b"4094")) + bytearray(b"\xff" * (0x200000 - 0x040000))
    fpke_cf[0:16] = bytes.fromhex("8007f010000000000000000000000000")
    fpke_cf[0x1000:0x1014] = b"EV_DashBoardVDDMQBA0"

    kombi_2m_cf = bytearray(b"\xff" * 0x200000)
    kombi_2m_cf[0:16] = bytes.fromhex("8007e410407840784078407840784078")
    kombi_2m_cf[0x1000:0x1014] = b"EV_DashBoardVDDMQBAB"

    mrr_cf = bytearray(b"\xff" * 0x200000)
    mrr_cf[0:16] = bytes.fromhex("015a015a00000050ffffffffffffffff")

    assert is_fpke_cflash(bytes(fpke_cf)) is True
    assert is_kombi_cflash(bytes(fpke_cf)) is False

    assert is_fpke_cflash(bytes(kombi_2m_cf)) is False
    assert is_kombi_cflash(bytes(kombi_2m_cf)) is True

    assert is_fpke_cflash(bytes(mrr_cf)) is False
    assert is_kombi_cflash(bytes(mrr_cf)) is False

    # 2. Non-Kombi folders (FPK_E, MRR, ARS4B JSON, J533 JSON, random 3 MiB blob) must NOT match detect_kombi_files
    fpke_dir = tmp_path / "fpke_full"
    fpke_dir.mkdir()
    (fpke_dir / "Dflash.bin").write_bytes(build_synthetic_fpke_dflash())
    (fpke_dir / "Cflash.bin").write_bytes(bytes(fpke_cf))
    assert detect_kombi_files([fpke_dir]) == {}
    assert set(detect_fpke_files([fpke_dir])) == {"dflash", "cflash"}

    mrr_dir = tmp_path / "mrr_dir"
    mrr_dir.mkdir()
    (mrr_dir / "Cflash.bin").write_bytes(bytes(mrr_cf))
    assert detect_kombi_files([mrr_dir]) == {}

    ars4b_dir = tmp_path / "ars4b_dir"
    ars4b_dir.mkdir()
    (ars4b_dir / "dflash_state.json").write_text('{"ecu_kind": "ars4b"}\n', encoding="utf-8")
    assert detect_kombi_files([ars4b_dir]) == {}

    random_dir = tmp_path / "random_3mb"
    random_dir.mkdir()
    (random_dir / "texture.rgb24").write_bytes(b"\x00" * 0x300000)
    assert detect_kombi_files([random_dir]) == {}

    kombi_dir = tmp_path / "kombi_2mb"
    kombi_dir.mkdir()
    (kombi_dir / "VW_Golf_7_5G1920795B_Flash.bin").write_bytes(bytes(kombi_2m_cf))
    assert set(detect_kombi_files([kombi_dir])) == {"cflash"}
    assert detect_fpke_files([kombi_dir]) == {}

    # 3. MainWindow routes FPK_E folder with 2 MiB Cflash.bin to FpkeScreen with 'boot' visible,
    #    and standalone 2 MiB V850E2 Kombi flash to KombiScreen.
    app = QApplication.instance() or QApplication([])
    win = MainWindow()
    try:
        win.open_folder(str(fpke_dir))
        app.processEvents()
        assert win._active_screen == "fpke"
        assert win.fpke_screen.is_open is True
        assert win.fpke_screen._nav_items["boot"].isHidden() is False
        assert win.fpke_screen.document.cflash_boot_info is not None
        assert win.fpke_screen.document.cflash_boot_info["bolo_version"] == "4094"

        # Standalone 2 MiB FPK_E Cflash.bin must also route to FpkeScreen directly on the 'boot' tab
        win._load_paths([fpke_dir / "Cflash.bin"])
        app.processEvents()
        assert win._active_screen == "fpke"
        assert win.fpke_screen._key == "boot"
        assert win.fpke_screen._nav_items["boot"].isHidden() is False

        win.open_folder(str(kombi_dir))
        app.processEvents()
        assert win._active_screen == "kombi"
        assert win.kombi_screen.is_open is True
    finally:
        win.close()
