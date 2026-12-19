"""Regression tests for AID12 SL 7 cluster support, GitHub issues #359..#383, and 09 BCM NvM/XCP bench backup."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import can
import pytest

from contitool.can.bcm import (
    BcmCanLink,
    _enter_bcm_diagnostic_session,
    _read_bcm_status_in_session,
    can_bcm_clear_dtcs,
    can_bcm_read_nvm_backup,
    can_bcm_repair_nvm_and_b2000,
    can_bcm_write_keys,
    can_bcm_write_nvm_backup,
)
from contitool.can.fpke import (
    FpkeCanLink,
    _fpke_link_bus_healthy,
    _is_broken_serial_bus_error,
    close_active_fpke_link,
    get_active_fpke_link,
    set_active_fpke_link,
)
from contitool.can.mrr import MrrCanLink
from contitool.core.bcm import (
    BCM_CONTINENTAL_VIRGIN_IKA,
    BCM_CP_KEY_TYPE_GFA,
    BCM_CP_KEY_TYPE_IKA,
    BCM_UDS_RX_ID,
    BCM_UDS_TX_ID,
    BCM_XCP_RX_ID,
    BCM_XCP_TX_ID,
    VAG_SHARED_VIRGIN_IKA,
    bcm_detect_profile,
    bcm_is_b2000_or_checksum_dtc,
    bcm_parse_nvm_backup_payload,
    bcm_unpack_cp_key_container,
)
from contitool.core.mrr import MRR_UDS_RX_ID, MRR_UDS_TX_ID, mrr_support_info
from contitool.i18n import get_lang, set_lang, tr


class _FakeIsoTpBcmBus:
    """Minimal in-memory CAN bus speaking 11-bit ISO-TP on 0x70E/0x778 and 29-bit XCP on 0x1BFC7600/7601."""

    def __init__(self, *, sleep_until_attempt: int = 0, unresponsive: bool = False) -> None:
        self.rx_queue: list[can.Message] = []
        self.sent: list[can.Message] = []
        self.sleep_until_attempt = sleep_until_attempt
        self.unresponsive = unresponsive
        self.session_10_attempts = 0
        self._pending_tx: bytearray | None = None
        self._pending_len = 0

    def recv(self, timeout: float | None = None) -> can.Message | None:
        if self.rx_queue:
            return self.rx_queue.pop(0)
        return None

    def _enqueue_isotp(self, arb_id: int, payload: bytes) -> None:
        if len(payload) <= 7:
            raw = bytes([len(payload)]) + payload + b"\xaa" * (7 - len(payload))
            self.rx_queue.append(can.Message(arbitration_id=arb_id, data=raw, is_extended_id=False))
            return
        ff = bytes([0x10 | ((len(payload) >> 8) & 0x0F), len(payload) & 0xFF]) + payload[:6]
        self.rx_queue.append(can.Message(arbitration_id=arb_id, data=ff, is_extended_id=False))
        seq = 1
        off = 6
        while off < len(payload):
            chunk = payload[off : off + 7]
            cf = bytes([0x20 | (seq & 0x0F)]) + chunk + b"\xaa" * (7 - len(chunk))
            self.rx_queue.append(can.Message(arbitration_id=arb_id, data=cf, is_extended_id=False))
            seq += 1
            off += 7

    def send(self, msg: can.Message, timeout: float | None = None) -> None:
        self.sent.append(msg)
        if self.unresponsive:
            return
        data = bytes(msg.data)
        if msg.arbitration_id == BCM_XCP_TX_ID and msg.is_extended_id:
            if data[:1] == b"\xff":
                self.rx_queue.append(
                    can.Message(
                        arbitration_id=BCM_XCP_RX_ID,
                        data=b"\xff\x01\x80\x08\x08\x01\x01\x00",
                        is_extended_id=True,
                    )
                )
            elif data[:1] == b"\xfe":
                self.rx_queue.append(
                    can.Message(
                        arbitration_id=BCM_XCP_RX_ID,
                        data=b"\xff\x00\x00\x00\x00\x00\x00\x00",
                        is_extended_id=True,
                    )
                )
            elif data[:1] == b"\xf4":
                n = data[1]
                addr = int.from_bytes(data[4:8], "big")
                if 0x40000228 <= addr < 0x4000034C:
                    self.rx_queue.append(
                        can.Message(arbitration_id=BCM_XCP_RX_ID, data=b"\xfe\x24", is_extended_id=True)
                    )
                else:
                    body = bytes(((addr + i) & 0xFF) for i in range(n))
                    self.rx_queue.append(
                        can.Message(
                            arbitration_id=BCM_XCP_RX_ID,
                            data=(b"\xff" + body).ljust(8, b"\x00"),
                            is_extended_id=True,
                        )
                    )
            return
        if msg.arbitration_id != BCM_UDS_TX_ID or not data:
            return
        pci = data[0] >> 4
        if pci == 3:
            return
        if pci == 0:
            pdu = data[1 : 1 + (data[0] & 0x0F)]
        elif pci == 1:
            self._pending_len = ((data[0] & 0x0F) << 8) | data[1]
            self._pending_tx = bytearray(data[2:8])
            self.rx_queue.append(
                can.Message(arbitration_id=BCM_UDS_RX_ID, data=b"\x30\x00\x00\xaa\xaa\xaa\xaa\xaa", is_extended_id=False)
            )
            return
        elif pci == 2 and self._pending_tx is not None:
            rem = self._pending_len - len(self._pending_tx)
            self._pending_tx.extend(data[1 : 1 + min(7, rem)])
            if len(self._pending_tx) < self._pending_len:
                return
            pdu = bytes(self._pending_tx[: self._pending_len])
            self._pending_tx = None
        else:
            return
        self._handle_uds(pdu)

    def _handle_uds(self, pdu: bytes) -> None:
        if pdu[:1] == b"\x10":
            self.session_10_attempts += 1
            if self.session_10_attempts <= self.sleep_until_attempt:
                return
            self._enqueue_isotp(BCM_UDS_RX_ID, bytes([0x50, pdu[1], 0x00, 0x32, 0x01, 0xF4]))
            return
        if pdu == b"\x3e\x00":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7e\x00")
            return
        if pdu == b"\x27\x03":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x67\x03\x00\x00\x00\x00")
            return
        if pdu == b"\x22\xf1\x87":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x875Q0937085CC")
            return
        if pdu == b"\x22\xf1\x89":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x890312")
            return
        if pdu == b"\x22\xf1\x7c":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x7cSME-RBG12.34.5600010001")
            return
        if pdu == b"\x22\x0a\x65":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\x0a\x65\x06\x00\x00\x00\x00\x00\x00")
            return
        if pdu == b"\x22\x19\x83":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\x19\x83\xff\x23\xf0\xdf")
            return
        if pdu[:2] == b"\x22":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x22\x31")
            return
        if pdu[:2] == b"\x23\x12" and len(pdu) >= 5:
            nvm_id = pdu[2]
            if nvm_id in (0x02, 0x03) or (0x05 <= nvm_id <= 0x19):
                payload = bytes([nvm_id]) * 4
                self._enqueue_isotp(BCM_UDS_RX_ID, bytes([0x63, 0x12, nvm_id, 0x00, 0x04]) + payload)
            else:
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x23\x31")
            return


def test_issue_383_broken_slcan_serial_handle_evicted_from_active_fpke_link() -> None:
    """#383: Windows pyserial `ClearCommError failed` marks cached `FpkeCanLink` unhealthy and evicts it."""
    err = OSError("ClearCommError failed (PermissionError(13, 'The device does not recognize the command.', None, 22))")
    assert _is_broken_serial_bus_error(err) is True

    class _DeadSerialPort:
        is_open = True

        @property
        def in_waiting(self) -> int:
            raise OSError(
                "ClearCommError failed (PermissionError(13, 'The device does not recognize the command.', None, 22))"
            )

    class _DeadSlcanBus:
        def __init__(self) -> None:
            self.serialPortOrig = _DeadSerialPort()
            self.shutdown_called = False

        def recv(self, timeout: float | None = None) -> None:
            return None

        def shutdown(self) -> None:
            self.shutdown_called = True

    dead_bus = _DeadSlcanBus()
    link = FpkeCanLink("COM6", interface="slcan", bus=dead_bus, ecu_kind="kombi")
    link._owns_bus = True
    try:
        assert _fpke_link_bus_healthy(link) is False
        set_active_fpke_link(link)
        assert get_active_fpke_link("COM6", "slcan", ecu_kind="kombi") is None
        assert dead_bus.shutdown_called is True
    finally:
        close_active_fpke_link()


def test_issues_379_380_382_bcm_gateway_wake_keepalive_and_085cc_profile(tmp_path: Path) -> None:
    """#379/#380/#382: `5Q0937085CC` maps to `dg_0312`, wakes J533 on timeout, keeps J533 awake in NvM loop, and fails cleanly when BCM is asleep."""
    prof = bcm_detect_profile(part_number="5Q0937085CC")
    assert prof["id"] == "dg_0312"
    assert prof["matched"] is True

    bus = _FakeIsoTpBcmBus(sleep_until_attempt=2)
    with BcmCanLink("fake", bus=bus, via_gateway=True) as link:
        assert _enter_bcm_diagnostic_session(link, 0x03, timeout=0.05) is True
        gw_frames = [m for m in bus.sent if m.arbitration_id == 0x710]
        assert any(bytes(m.data)[:3] == b"\x02\x10\x03" for m in gw_frames)
        assert any(bytes(m.data)[:3] == b"\x02\x3e\x80" for m in gw_frames)

        bus.sent.clear()
        bus.sleep_until_attempt = 0
        link._last_gw_keepalive_ts = 0.0  # type: ignore[attr-defined]
        st = _read_bcm_status_in_session(link, include_nvm_slots=True, profile=prof)
        assert len(st["ffb_slots"]) == 7
        keepalives = [m for m in bus.sent if m.arbitration_id == 0x710 and bytes(m.data)[:3] == b"\x02\x3e\x80"]
        assert len(keepalives) >= 1

    asleep_bus = _FakeIsoTpBcmBus(unresponsive=True)
    with pytest.raises(RuntimeError):
        can_bcm_write_keys(
            "fake",
            current_ika="12cd2c891c9b3e92ee36fe7691aee244",
            new_gfa="11223344556677889900aabbccddeeff",
            bus=asleep_bus,
            via_gateway=True,
        )

    backup_bus = _FakeIsoTpBcmBus()
    res = can_bcm_read_nvm_backup(
        "fake",
        include_xcp_sram=True,
        max_nvm_id=0x20,
        bus=backup_bus,
        out_root=tmp_path,
    )
    assert res["nvm_block_count"] == 23
    assert res["xcp_sram_included"] is True
    assert Path(res["nvm_json_path"]).is_file()
    assert Path(res["nvm_bin_path"]).is_file()
    assert Path(res["xcp_sram_path"]).is_file()
    saved_meta = json.loads(Path(res["nvm_json_path"]).read_text(encoding="utf-8"))
    assert saved_meta["profile_id"] == "dg_0312"


def test_issue_378_empty_0x6a_message_mentions_1c_odis_mode3() -> None:
    """#378: Empty `EEL 0x6A` guidance explicitly points users to `1C` / `ODIS Mode 3`."""
    orig = get_lang()
    try:
        for lang in ("en", "ru"):
            set_lang(lang)
            msg = tr("can.bcm.no_uhf_ffb_records_in_6a_or_bcm", tp_ids="11223344")
            assert "1C" in msg
            assert "Mode 3" in msg
    finally:
        set_lang(orig)


class _FakeMrrEngBus:
    """Minimal ISO-TP bus for testing `#373` (`5Q0907572M SW X720`) and `#366/#369` (`5Q0907572K SW 0402`)."""

    def __init__(self, *, sw: str, asam: str, reject_27: bool = False, reject_0902_nrc31: bool = False) -> None:
        self.sw = sw
        self.asam = asam
        self.reject_27 = reject_27
        self.reject_0902_nrc31 = reject_0902_nrc31
        self.rx_queue: list[can.Message] = []
        self.did_0902 = 0x00

    def recv(self, timeout: float | None = None) -> can.Message | None:
        if self.rx_queue:
            return self.rx_queue.pop(0)
        return None

    def _reply(self, payload: bytes) -> None:
        if len(payload) <= 7:
            raw = bytes([len(payload)]) + payload + b"\x55" * (7 - len(payload))
            self.rx_queue.append(can.Message(arbitration_id=MRR_UDS_RX_ID, data=raw, is_extended_id=False))
            return
        ff = bytes([0x10, len(payload)]) + payload[:6]
        self.rx_queue.append(can.Message(arbitration_id=MRR_UDS_RX_ID, data=ff, is_extended_id=False))
        seq = 1
        for off in range(6, len(payload), 7):
            chunk = payload[off : off + 7]
            cf = bytes([0x20 | seq]) + chunk + b"\x55" * (7 - len(chunk))
            self.rx_queue.append(can.Message(arbitration_id=MRR_UDS_RX_ID, data=cf, is_extended_id=False))
            seq += 1

    def send(self, msg: can.Message, timeout: float | None = None) -> None:
        if msg.arbitration_id != MRR_UDS_TX_ID:
            return
        data = bytes(msg.data)
        if (data[0] >> 4) == 3:
            return
        pdu = data[1 : 1 + (data[0] & 0x0F)]
        if pdu == b"\x10\x03":
            self._reply(b"\x50\x03\x00\x32\x01\xf4")
        elif pdu == b"\x10\x4f":
            self._reply(b"\x7f\x10\x12")
        elif pdu == b"\x22\xf1\x89":
            self._reply(b"\x62\xf1\x89" + self.sw.encode("ascii"))
        elif pdu == b"\x22\xf1\x9e":
            self._reply(b"\x62\xf1\x9e" + self.asam.encode("ascii"))
        elif pdu == b"\x27\x03":
            if self.reject_27:
                self._reply(b"\x7f\x27\x12")
            else:
                self._reply(b"\x67\x03\x00\x00\x00\x00")
        elif pdu == b"\x22\x09\x02":
            if self.reject_0902_nrc31:
                self._reply(b"\x7f\x22\x31")
            else:
                self._reply(bytes([0x62, 0x09, 0x02, self.did_0902]))
        elif pdu[:2] == b"\x2e\xf1":
            self._reply(b"\x6e\xf1\x98")
        elif pdu[:3] == b"\x2e\x09\x02":
            if self.reject_0902_nrc31:
                self._reply(b"\x7f\x2e\x31")
            else:
                self.did_0902 = pdu[3]
                self._reply(b"\x6e\x09\x02")


def test_issues_373_366_369_mrr_x720_engineering_and_vw372_0902_message() -> None:
    """#373: `SW X720` succeeds via `10 03` even if `10 4F` / `27 03` return `0x12`, and `7F 10 12` never masks `7F 2E 31`."""
    eng_bus = _FakeMrrEngBus(sw="X720", asam="EV_ACCMRRBoschVW372", reject_27=True, reject_0902_nrc31=False)
    with MrrCanLink("fake", bus=eng_bus) as link:
        res = link.enable_xcp_gate_uds()
        assert res["xcp_gate_enabled"] is True

    vw372_bus = _FakeMrrEngBus(sw="0402", asam="EV_ACCMRRBoschVW372", reject_27=False, reject_0902_nrc31=True)
    orig = get_lang()
    try:
        set_lang("en")
        sup = mrr_support_info({"part_number": "5Q0907572K", "sw_version": "0402", "asam_odx": "EV_ACCMRRBoschVW372"})
        assert "2E 00BE" in (sup["warning"] or "")
        with MrrCanLink("fake", bus=vw372_bus) as link2:
            with pytest.raises(RuntimeError, match="MRR1Plus.*0x0902"):
                link2.enable_xcp_gate_uds()
    finally:
        set_lang(orig)


class _FakeBcmAutosaRepairBus(_FakeIsoTpBcmBus):
    """Models real MPC5607B BCM (`5Q0937084EA SW 0511`) `23 12`/`3D 12`, `Dem_ClearDTC` `10 4F` `B2000` gate, and Virgin `IKA`."""

    def __init__(self, *, early_nrc31: bool = False) -> None:
        super().__init__()
        self.active_session = 0x01
        self.active_ika = BCM_CONTINENTAL_VIRGIN_IKA
        self.active_gfa: bytes | None = None
        self.is_virgin = True
        self.early_nrc31 = early_nrc31
        self.challenge_armed = False
        self.challenges_requested = 0
        self.hard_resets = 0
        self.nvm_store: dict[int, bytes] = {
            0x02: bytes.fromhex("97ef00112233445566778899aabb1172"),
            0x03: b"\x02",
            0x05: bytes.fromhex("00001234"),
            0x0C: b"\x00",
            0x13: bytes.fromhex("77485b7d"),
            0x2B: bytes.fromhex("aabbccddeeff0011"),
            0x2C: bytes.fromhex("11223344"),
            0x3D: bytes.fromhex("5566778899aa"),
            0x62: b"\x00\x22",  # DID 0x03DE = 34 (SAFE CP active)
            0x66: bytes.fromhex("1020304050607080"),
            0xA1: bytes.fromhex("0102030405060708090a0b0c"),
            0xE2: bytes.fromhex("deadbeefcafebabe"),
        }
        self.crc_latched_ids: set[int] = {0x2B}
        self.normal_dtcs: list[tuple[int, int]] = [(0x010203, 0x2F)]
        self.b2000_dtcs: list[tuple[int, int]] = [
            (0x03160E, 0x2F),  # B200043 (NvM checksum error)
            (0x03120E, 0x2F),  # B200045
        ]

    def _handle_uds(self, pdu: bytes) -> None:
        if pdu[:1] == b"\x10" and len(pdu) >= 2:
            self.active_session = pdu[1]
            self._enqueue_isotp(BCM_UDS_RX_ID, bytes([0x50, pdu[1], 0x00, 0x32, 0x01, 0xF4]))
            return
        if pdu == b"\x11\x01":
            self.hard_resets += 1
            self.active_session = 0x01
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x51\x01")
            return
        if pdu == b"\x27\x03":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x67\x03\x00\x00\x00\x00")
            return
        if pdu == b"\x22\xf1\x87":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x875Q0937084EA")
            return
        if pdu == b"\x22\xf1\x89":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x890511")
            return
        if pdu == b"\x22\xf1\x7c":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x7cSME-RBG16.12.2600010002")
            return
        if pdu == b"\x22\xf1\x9e":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\xf1\x9eEV_BCMMQB\x00")
            return
        if pdu == b"\x22\x03\xde":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\x03\xde" + self.nvm_store[0x62])
            return
        if pdu == b"\x22\x04\x40":
            flag = 0x01 if self.is_virgin else 0x00
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\x04\x40" + bytes([0, 0, 0, 0, 0, 0, flag]))
            return
        if pdu == b"\x22\x02\xf9":
            self.challenge_armed = True
            self.challenges_requested += 1
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\x02\xf9\x81\x11\x22\x33\x44")
            return
        if pdu == b"\x22\x0a\x65":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\x0a\x65\x06\x00\x00\x00\x00\x00\x00")
            return
        if pdu == b"\x22\x19\x83":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x62\x19\x83\xff\x13\xf0\xdf")
            return
        if pdu == b"\x19\x02\xff":
            out = bytearray(b"\x59\x02\xff")
            active_b2000 = list(self.b2000_dtcs)
            if self.crc_latched_ids and (0x03160E, 0x2F) not in active_b2000:
                active_b2000.append((0x03160E, 0x2F))
            for code, st in self.normal_dtcs + active_b2000:
                out.extend(code.to_bytes(3, "big"))
                out.append(st)
            self._enqueue_isotp(BCM_UDS_RX_ID, bytes(out))
            return
        if pdu == b"\x14\xff\xff\xff":
            self.normal_dtcs.clear()
            # Real `Dem_ClearDTC` (`0x000651D2`..`0x000652AE`): only clears `B2000xx` when `active_session == 0x4F`
            if self.active_session == 0x4F and not self.crc_latched_ids:
                self.b2000_dtcs.clear()
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x54")
            return
        if pdu[:2] == b"\x23\x12" and len(pdu) == 5:
            if self.active_session != 0x4F:
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x23\x7f")
                return
            nid = pdu[2]
            if 0xD8 <= nid <= 0xDD or nid not in self.nvm_store:
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x23\x31")
                return
            pay = self.nvm_store[nid]
            self._enqueue_isotp(BCM_UDS_RX_ID, bytes([0x63, 0x12, nid]) + len(pay).to_bytes(2, "big") + pay)
            return
        if pdu[:2] == b"\x3d\x12" and len(pdu) >= 5:
            if self.active_session != 0x4F:
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x3d\x7f")
                return
            nid = pdu[2]
            if 0xD8 <= nid <= 0xDD or nid not in self.nvm_store:
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x3d\x31")
                return
            decl_len = int.from_bytes(pdu[3:5], "big")
            pay = pdu[5:]
            if decl_len != len(pay) or len(pay) != len(self.nvm_store[nid]):
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x3d\x13")
                return
            self.nvm_store[nid] = pay
            if 0x2B <= nid <= 0x4E:
                self.crc_latched_ids.discard(nid)
            self._enqueue_isotp(BCM_UDS_RX_ID, bytes([0x7D, 0x12, nid]) + decl_len.to_bytes(2, "big"))
            return
        if pdu[:3] in (b"\x2e\x00\xbe", b"\x2e\x00\xbd"):
            did = int.from_bytes(pdu[1:3], "big")
            if not self.challenge_armed:
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x2e\x22")
                return
            # Real BCM firmware (`0x000A5D52` on SW 0173 / `0x000CE6EE` on SW 0511) consumes the one-shot 22 02F9 challenge flag
            self.challenge_armed = False
            if did == 0x00BD and self.is_virgin:
                self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x2e\x22")
                return
            unpacked = bcm_unpack_cp_key_container(self.active_ika, pdu[3:])
            want_type = BCM_CP_KEY_TYPE_IKA if did == 0x00BE else BCM_CP_KEY_TYPE_GFA
            if not unpacked["valid_complement"] or unpacked["key_type"] != want_type:
                # SW 0112..0175 (`0x000A6780`) returns NRC 0x31 on P1 != ~P2; SW 0212+ (`0x000CED0A`) returns NRC 0x35
                nrc = 0x31 if self.early_nrc31 else 0x35
                self._enqueue_isotp(BCM_UDS_RX_ID, bytes([0x7F, 0x2E, nrc]))
                return
            new_k = bytes.fromhex(unpacked["new_key_hex"])
            if did == 0x00BE:
                self.active_ika = new_k
                self.active_gfa = None
                self.is_virgin = new_k == BCM_CONTINENTAL_VIRGIN_IKA
            else:
                self.active_gfa = new_k
            self._enqueue_isotp(BCM_UDS_RX_ID, bytes([0x6E, pdu[1], pdu[2]]))
            return
        if pdu[:2] == b"\x22":
            self._enqueue_isotp(BCM_UDS_RX_ID, b"\x7f\x22\x31")
            return


def test_bcm_repair_nvm_and_b2000_clears_fee_latch_cp_counter_and_10_4f_dem(tmp_path: Path) -> None:
    """`can_bcm_repair_nvm_and_b2000` backs up NvM, rewrites blocks via `3D 12`, resets CP counter, and clears `B2000` in `10 4F`."""
    assert bcm_is_b2000_or_checksum_dtc(0x03160E) is True
    assert bcm_is_b2000_or_checksum_dtc({"display": "B200043", "code": "0x03160E"}) is True
    assert bcm_is_b2000_or_checksum_dtc({"display": "U110100", "code": "0xD01100"}) is False

    bus = _FakeBcmAutosaRepairBus()
    # Before `3D 12` clears `crc_latched_ids`, even `10 4F` + `14 FF FF FF` sees `B200043` still latched
    clr_pre = can_bcm_clear_dtcs("fake", bus=bus)
    assert clr_pre["used_dev_session_4f"] is True
    assert "B200043" in clr_pre["b2000_remaining"]

    rep_res = can_bcm_repair_nvm_and_b2000(
        "fake",
        rewrite_all_nvm=False,
        reset_cp_counter=True,
        hard_reset=True,
        bus=bus,
        out_root=tmp_path,
    )
    assert rep_res["b2000_cleared"] is True
    assert rep_res["b2000_after"] == []
    assert rep_res["dtcs_after"] == []
    assert rep_res["status_before"]["cp_mismatch_counter"] == 34
    assert rep_res["status_after"]["cp_mismatch_counter"] == 0
    assert "0x2B" in rep_res["rewritten_ids"]
    assert "0xA1" in rep_res["rewritten_ids"]
    assert "0x62" in rep_res["rewritten_ids"]
    assert Path(rep_res["pre_repair_json_path"]).is_file()
    assert Path(rep_res["pre_repair_bin_path"]).is_file()
    assert bus.hard_resets >= 1


def test_bcm_write_nvm_backup_datasets_ffb_protection_and_length_guard(tmp_path: Path) -> None:
    """`can_bcm_write_nvm_backup` restores JSON & TLV backups, filters datasets, preserves FFB keys, and guards block lengths."""
    bus = _FakeBcmAutosaRepairBus()
    orig_ffb_serial = bus.nvm_store[0x13]

    # 1. Datasets-only write from JSON
    donor_json = {
        "nvm_blocks": {
            "0x13": "11223344",  # FFB serial #1 (should be ignored by only_datasets=True)
            "0xA1": "ffeeddccbbaa998877665544",  # 12 B lighting dataset
            "0xE2": "0123456789abcdef",  # 8 B parameterization dataset
            "0x66": "0011",  # Wrong length (2 B vs 8 B on target SW) -> must be safely skipped!
        }
    }
    res_ds = can_bcm_write_nvm_backup(
        "fake",
        donor_json,
        only_datasets=True,
        bus=bus,
        out_root=tmp_path,
    )
    assert res_ds["written_ids"] == ["0xA1", "0xE2"]
    assert any(s["id"] == "0x66" and "length_mismatch" in s.get("reason", "") for s in res_ds["skipped_blocks"])
    assert bus.nvm_store[0xA1] == bytes.fromhex("ffeeddccbbaa998877665544")
    assert bus.nvm_store[0xE2] == bytes.fromhex("0123456789abcdef")
    assert bus.nvm_store[0x13] == orig_ffb_serial

    # 2. Binary TLV roundtrip with `skip_ffb_slots=True` and excluded `0xD8..0xDD` ignored
    tlv = (
        bytes([0x13, 0x00, 0x04]) + bytes.fromhex("deadbeef")
        + bytes([0x2C, 0x00, 0x04]) + bytes.fromhex("cafebabe")
        + bytes([0xD8, 0x00, 0x04]) + bytes.fromhex("00000000")
    )
    parsed_tlv = bcm_parse_nvm_backup_payload(tlv)
    assert 0xD8 not in parsed_tlv
    tlv_path = tmp_path / "donor_nvm.bin"
    tlv_path.write_bytes(tlv)
    res_tlv = can_bcm_write_nvm_backup(
        "fake",
        tlv_path,
        only_datasets=False,
        skip_ffb_slots=True,
        bus=bus,
        out_root=tmp_path,
    )
    assert res_tlv["written_ids"] == ["0x2C"]
    assert bus.nvm_store[0x2C] == bytes.fromhex("cafebabe")
    assert bus.nvm_store[0x13] == orig_ffb_serial


def test_bcm_virgin_ika_cryptographic_personalization_00be_then_00bd(tmp_path: Path) -> None:
    """`can_bcm_write_keys(..., current_ika='virgin')` personalizes a Virgin `09 BCM` via `2E 00BE -> 2E 00BD`."""
    bus = _FakeBcmAutosaRepairBus()
    target_ika = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
    target_gfa = bytes.fromhex("c156cc32d507de22fa23e0b667ab9336")

    # Writing GFA alone (`00BD`) on a Virgin BCM is refused before touching `2E`
    with pytest.raises(RuntimeError):
        can_bcm_write_keys(
            "fake",
            current_ika="virgin",
            new_gfa=target_gfa.hex(),
            bus=bus,
            out_root=tmp_path,
        )

    # Personalizing both `00BE` (encrypted under BCM_CONTINENTAL_VIRGIN_IKA) and `00BD` (encrypted under target_ika) succeeds
    res = can_bcm_write_keys(
        "fake",
        current_ika="virgin",
        new_ika=target_ika.hex(),
        new_gfa=target_gfa.hex(),
        bus=bus,
        out_root=tmp_path,
    )
    assert res["ika_written"] is True
    assert res["gfa_written"] is True
    assert res["used_current_ika_hex"] == BCM_CONTINENTAL_VIRGIN_IKA.hex()
    assert bus.is_virgin is False
    assert bus.active_ika == target_ika
    assert bus.active_gfa == target_gfa
    assert res["status_after"]["ika_virgin"] is False

    # Early SW 0112..0175 (`5Q0937084AA`): returns `7F 2E 31` when user enters legacy Bosch MRR `VAG_SHARED_VIRGIN_IKA`,
    # and `can_bcm_write_keys` automatically re-requests `22 02F9` and personalizes with `BCM_CONTINENTAL_VIRGIN_IKA`!
    bus_0112 = _FakeBcmAutosaRepairBus(early_nrc31=True)
    res_fallback = can_bcm_write_keys(
        "fake",
        current_ika=VAG_SHARED_VIRGIN_IKA,
        new_ika=target_ika.hex(),
        new_gfa=target_gfa.hex(),
        bus=bus_0112,
        out_root=tmp_path,
    )
    assert res_fallback["ika_written"] is True
    assert res_fallback["gfa_written"] is True
    assert res_fallback["used_current_ika_hex"] == BCM_CONTINENTAL_VIRGIN_IKA.hex()
    assert bus_0112.challenges_requested == 3  # 1st 00BE (7F 2E 31) + 2nd 00BE (6E 00 BE) + 3rd 00BD (6E 00 BD); status_after skips async 02F9 (#399)
    assert bus_0112.active_ika == target_ika
    assert bus_0112.active_gfa == target_gfa
    assert bus_0112.is_virgin is False


def test_bcm_gui_dialogs_and_b2000_callout_smoke(tmp_path: Path) -> None:
    """Headless Qt smoke test for `BcmReadKeysDialog`, `BcmRepairNvmDialog`, `BcmWriteNvmDialog`, and `B2000` DTC banner."""
    from PySide6.QtWidgets import QApplication

    from contitool.gui.connection import CanConnection
    from contitool.gui.screens.bcm import BcmReadKeysDialog, BcmRepairNvmDialog, BcmScreen, BcmWriteNvmDialog
    from contitool.gui.worker import OperationRunner

    _app = QApplication.instance() or QApplication([])

    # `include_ika=False` on a Virgin status dict must initialize cleanly without AttributeError
    dlg_gfa = BcmReadKeysDialog(include_ika=False, via_gateway=False, status={"ika_virgin": True})
    assert dlg_gfa.btn_ok is not None

    dlg_rep = BcmRepairNvmDialog(cp_active=True)
    assert dlg_rep.chk_reset_cp.isChecked() is True
    assert dlg_rep.chk_all_nvm.isChecked() is False

    sample_file = tmp_path / "bcm_nvm_backup.json"
    sample_file.write_text('{"nvm_blocks": {"0xA1": "0102"}}', encoding="utf-8")
    dlg_wr = BcmWriteNvmDialog(sample_file, block_count=10, dataset_count=3)
    assert dlg_wr.chk_keep_ffb.isChecked() is True
    assert dlg_wr.chk_only_datasets.isEnabled() is True

    conn = CanConnection()
    conn.out_dir = tmp_path
    runner = OperationRunner()
    screen = BcmScreen(conn, runner)
    screen.open_from_read_result(
        {
            "passport": {"part_number": "5Q0937084EA", "sw_version": "0511"},
            "status": {"ika_virgin": True, "cp_mismatch_counter": 0},
            "dtcs": [
                {
                    "code": "0x03160E",
                    "code_int": 0x03160E,
                    "display": "B200043",
                    "description": "Ctrl. module faulty",
                    "status": "0x2F",
                    "status_text": "Active",
                    "group": "active",
                    "active": True,
                }
            ],
        }
    )
    assert screen.btn_fill_vag_virgin_ika is not None
    screen.select("status")
    screen.select("dtc")


def test_kombi_112_block_eel_layout_and_verified_ecu_reset_retry_72_and_1101() -> None:
    """`8V0920860 SW 0570` (112 EEL blocks) preserves exact dynamic layout and `_kombi_execute_verified_ecu_reset` retries `7F 11 72` / falls back `11 02 -> 11 01`."""
    import struct

    from contitool.can.kombi import _kombi_execute_verified_ecu_reset
    from contitool.can.transport import UdsNegativeResponse
    from contitool.core.kombi import (
        EEL_KOMBI_2220_IDS,
        apply_kombi_dflash_edits,
        build_kombi_eel_dflash,
        extract_kombi_eel_updates,
        kombi_eel_layout,
    )

    live_112: dict[int, int] = {}
    for i in range(1, 113):
        if i in (0x30, 0x35, 0x60, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F):
            live_112[i] = EEL_KOMBI_2220_IDS[i]
        else:
            live_112[i] = max(4, EEL_KOMBI_2220_IDS[i] ^ 2)

    recs: dict[int, bytes] = {}
    for eid, sz in live_112.items():
        b = bytearray(b"\x11" * sz)
        struct.pack_into("<H", b, 0, sz)
        if eid == 0x60:
            b[2:4] = b"\xff\xff"
            struct.pack_into("<3I", b, 4, 50_000, 50_000, 50_000)
        recs[eid] = bytes(b)

    df64 = build_kombi_eel_dflash(recs, eel_ids=live_112)
    lay = kombi_eel_layout(df64)
    assert len(lay["ids"]) == 112
    assert lay["ids"] == live_112

    edited = apply_kombi_dflash_edits(df64, odometer_km=123_456)
    updates = extract_kombi_eel_updates(df64, edited)
    assert 0x60 in updates

    class _BusyThenHardResetKombiLink:
        def __init__(self, *, reject_1102_subfn: bool = False) -> None:
            self.bus = type("_FakeBus", (), {"rx_queue": []})()
            self.level8_active = True
            self.reject_1102_subfn = reject_1102_subfn
            self.calls: list[bytes] = []
            self._busy_left = 1

        def drain_rx(self, *, quick: bool = False) -> None:
            return None

        def request_uds(self, req: bytes, expected_sid: int, *, timeout: float = 2.0) -> bytes:
            self.calls.append(req)
            if req == b"\x3e\x00":
                return b"\x7e\x00"
            if req == b"\x11\x02":
                if self.reject_1102_subfn:
                    raise UdsNegativeResponse(0x11, 0x12, b"\x7f\x11\x12")
                if self._busy_left > 0:
                    self._busy_left -= 1
                    raise UdsNegativeResponse(0x11, 0x72, b"\x7f\x11\x72")
                return b"\x51\x02"
            if req == b"\x11\x01":
                return b"\x51\x01"
            raise AssertionError(f"unexpected UDS req: {req.hex()}")

    link_busy = _BusyThenHardResetKombiLink(reject_1102_subfn=False)
    r1 = _kombi_execute_verified_ecu_reset(link_busy, wake_seconds=0.1)  # type: ignore[arg-type]
    assert r1["reset_accepted"] is True
    assert r1["method"] == "uds_11_02"
    assert link_busy.calls.count(b"\x11\x02") == 2

    link_1101 = _BusyThenHardResetKombiLink(reject_1102_subfn=True)
    r2 = _kombi_execute_verified_ecu_reset(link_1101, wake_seconds=0.1)  # type: ignore[arg-type]
    assert r2["reset_accepted"] is True
    assert r2["method"] == "uds_11_01"
    assert b"\x11\x01" in link_1101.calls


@pytest.mark.parametrize(
    ("part_number", "hw_number", "sw_version", "odx", "expect_kombi_sl7"),
    [
        # V850E2 Gen1 12.3" FPKS / AID12 (`EV_DashBoardVDDMQBAB` -> SL 7 Kombi, #381, #385, Telegram FPKS list)
        ("3G0920791D", "3G0920791D", "4191", "EV_DashBoardVDDMQBAB", True),
        ("3G0920791D", "3G0920790D", "4191", "EV_DashBoardVDDMQBAB", True),
        ("3G0920790C", "3G0920790C", "3196", "EV_DashBoardVDDMQBAB", True),
        ("3G0920790D", "3G0920790D", "4191", "EV_DashBoardVDDMQBAB", True),
        ("5G1920790A", "5G1920790A", "3193", "EV_DashBoardVDDMQBAB", True),
        ("5G1920791A", "5G1920791A", "3195", "EV_DashBoardVDDMQBAB", True),
        ("5G1920891B", "5G1920891B", "4191", "EV_DashBoardVDDMQBAB", True),
        ("5G1920971B", "5G1920971B", "4191", "EV_DashBoardVDDMQBAB", True),
        ("5G1920981B", "5G1920981B", "4191", "EV_DashBoardVDDMQBAB", True),
        ("5GG920795", "5GG920795", "4191", "EV_DashBoardVDDMQBAB", True),
        ("5NA920790B", "5NA920790B", "3195", "EV_DashBoardVDDMQBAB", True),
        ("5NA920791A", "5NA920791A", "2153", "EV_DashBoardVDDMQBAB", True),
        ("5NA920791B", "5NA920791B", "3195", "EV_DashBoardVDDMQBAB", True),
        ("5NA920791C", "5NA920791C", "4191", "EV_DashBoardVDDMQBAB", True),
        # RH850 Gen2 10.25" FPK_E & 8" FPK Basic (`EV_DashBoardVDDMQBA0` -> SL 8 FPK_E, #385)
        ("3G0920790E", "3G0920790E", "4192", "EV_DashBoardVDDMQBA0", False),
        ("3G0920790E", "3G0920790E", "4193", "EV_DashBoardVDDMQBA0", False),
        ("5NA920790D", "5NA920790D", "4193", "EV_DashBoardVDDMQBA0", False),
        ("6F0920790", "6F0920790", "1701", "EV_DashBoardVDDMQBA0", False),
        ("6F0920790", "6F0920790", "1703", "EV_DashBoardVDDMQBA0", False),
        ("82A920700", "82A920700", "1701", "EV_DashBoardVDDMQBA0", False),
        ("82A920700", "82A920700", "1710", "EV_DashBoardVDDMQBA0", False),
        ("83A920700", "83A920700", "1701", "EV_DashBoardVDDMQBA0", False),
        ("17A920790", "17A920790", "0620", "EV_DashBoardVDDMQBA0", False),
        ("2G0920790", "2G0920790", "0610", "EV_DashBoardVDDMQBA0", False),
        ("3GB920790", "3GB920790", "1701", "EV_DashBoardVDDMQBA0", False),
        ("6F0920320B", "6F0920320B", "6170", "EV_DashBoardVDDMQBA0", False),
    ],
)
def test_fpks_vs_fpke_cluster_routing_issue_381_385(
    part_number: str,
    hw_number: str,
    sw_version: str,
    odx: str,
    expect_kombi_sl7: bool,
) -> None:
    """Differentiate V850E2 12.3" FPKS (`SL 7 Kombi`) from RH850 10.25" FPK_E (`SL 8 FPK_E`) across shared `92079x` numbers (#381, #385)."""
    from contitool.can.ecus import ECU_SPEC_BY_KIND, _build_slave_ecu
    from contitool.core.fpke import is_fpke_ident
    from contitool.core.kombi import is_kombi_ident

    ident = [
        {"did": "F187", "value": part_number},
        {"did": "F191", "value": hw_number},
        {"did": "F189", "value": sw_version},
        {"did": "F197", "value": "KOMBI"},
        {"did": "F19E", "value": odx},
    ]
    assert is_kombi_ident(ident) is expect_kombi_sl7
    assert is_fpke_ident(ident) is (not expect_kombi_sl7)
    ecu = _build_slave_ecu(
        ECU_SPEC_BY_KIND["fpke"],
        ident,
        via_gateway=True,
        gateway_bridge_capable=True,
        interface="slcan",
        bus_injected=True,
        in_fbl=False,
    )
    assert ecu.kind == ("kombi" if expect_kombi_sl7 else "fpke")


def test_kombi_coil_slot_poll_enters_1003_before_1102_reset() -> None:
    """`_trigger_kombi_coil_slot_poll(..., do_reset=True)` exits `10 60` via `10 03` before `11 02` so SW 4191 does not reject `0x11` with `NRC 0x7E`."""
    import contextlib

    from contitool.can.kombi import _trigger_kombi_coil_slot_poll
    from contitool.can.transport import UdsNegativeResponse

    class _SessionStrictCoilLink:
        def __init__(self) -> None:
            self.via_gateway = False
            self.level8_active = True
            self.session = 0x60
            self.uds_calls: list[bytes] = []
            self.frames_3c0: list[bytes] = []

        @contextlib.contextmanager
        def paused_keepalive(self):
            yield

        def send_frame(self, arb_id: int, data: bytes, *, extended: bool = False) -> None:
            if arb_id == 0x3C0:
                self.frames_3c0.append(bytes(data))

        def request_uds(self, req: bytes, expected_sid: int, *, timeout: float = 2.0) -> bytes:
            self.uds_calls.append(req)
            if req == b"\x10\x03":
                self.session = 0x03
                return b"\x50\x03"
            if req == b"\x11\x02":
                if self.session != 0x03:
                    raise UdsNegativeResponse(0x11, 0x7E, b"\x7f\x11\x7e")
                return b"\x51\x02"
            raise AssertionError(f"unexpected UDS: {req.hex()}")

    lnk = _SessionStrictCoilLink()
    _trigger_kombi_coil_slot_poll(lnk, do_reset=True, wait_seconds=0.05)  # type: ignore[arg-type]
    assert lnk.uds_calls[:2] == [b"\x10\x03", b"\x11\x02"]
    assert lnk.level8_active is False
    assert lnk.frames_3c0


def test_bcm_gateway_wake_recovers_sleeping_j533_routing_issue_379_380_382() -> None:
    """When `19 J533` Komfort routing fell asleep on bench (`#379`, `#380`, `#382`), `_enter_bcm_diagnostic_session` wakes `0x710` (`10 03`) so `09 BCM` answers UDS."""
    from collections import deque

    import can

    from contitool.can.bcm import BcmCanLink, _enter_bcm_diagnostic_session

    class _AsleepUntil710WakeBus:
        def __init__(self) -> None:
            self.rx_queue: deque[can.Message] = deque()
            self.gw_awake = False
            self.gw_wakes = 0

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            if msg.arbitration_id == 0x710 and bytes(msg.data)[:3] == b"\x02\x10\x03":
                self.gw_awake = True
                self.gw_wakes += 1
                return
            if msg.arbitration_id == 0x70E and self.gw_awake and bytes(msg.data)[:3] == b"\x02\x10\x03":
                self.rx_queue.append(
                    can.Message(
                        arbitration_id=0x778,
                        data=b"\x06\x50\x03\x00\x32\x01\xf4\xaa",
                        is_extended_id=False,
                    )
                )

        def recv(self, timeout: float | None = None) -> can.Message | None:
            return self.rx_queue.popleft() if self.rx_queue else None

        def shutdown(self) -> None:
            return None

    bus = _AsleepUntil710WakeBus()
    with BcmCanLink("fake", interface="slcan", bus=bus, via_gateway=True) as link:
        ok = _enter_bcm_diagnostic_session(link, 0x03, timeout=0.05)
    assert ok is True
    assert bus.gw_wakes >= 1


def test_review_fixes_report_redaction_ars4b_virgin_mode3_autoexit_and_kombi_reset(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression coverage for principal code-review fixes across `report.py`, `ars4b`, `fpke` Mode 3, `kombi` reset, and GUI."""
    import contextlib
    import time
    import zipfile

    from contitool.can.fpke import _try_exit_learning_via_02e1_02
    from contitool.can.kombi import _kombi_execute_verified_ecu_reset
    from contitool.can.transport import UdsNegativeResponse
    from contitool.core.fpke import build_fpke_02e1_request
    from contitool.core.ars4b import (
        ARS4B_VIRGIN_IKA,
        ars4b_crc16_nvm,
        parse_ars4b_vfbl_nvm_keys,
    )
    from contitool.core.bcm import bcm_aes128_ecb_encrypt
    from contitool.report import Failure, build_report_zip

    # 1. Problem Report excludes `bcm_nvm_backup.json` (with `K_ffb` NvM 0x02) unless `dumps` is provided,
    #    and redacts `used_current_ika_hex` / `new_ika_hex` in included JSON diagnostics.
    sdir = tmp_path / "bcm_write_session"
    sdir.mkdir()
    secret_k_ffb = "deadbeefcafebabe0123456789abcdef"
    secret_cur_ika = "439312a4ef501d705328a64c28c72372"
    (sdir / "bcm_nvm_backup.json").write_text(
        json.dumps({"nvm_blocks": {"0x02": secret_k_ffb}}),
        encoding="utf-8",
    )
    (sdir / "bcm_write_keys.json").write_text(
        json.dumps({"used_current_ika_hex": secret_cur_ika, "new_ika_hex": "11" * 16}),
        encoding="utf-8",
    )
    zip_out = tmp_path / "problem_report.zip"
    build_report_zip(
        zip_out,
        Failure("bcm_write_keys", "simulated error", started=time.time() - 1.0),
        {},
        "test line",
        tmp_path,
        driver_dirs=[],
        dumps=None,
    )
    with zipfile.ZipFile(zip_out) as zf:
        names = set(zf.namelist())
        assert not any(n.endswith("bcm_nvm_backup.json") for n in names)
        wk_name = next(n for n in names if n.endswith("bcm_write_keys.json"))
        wk_text = zf.read(wk_name).decode("utf-8")
        assert secret_cur_ika not in wk_text
        assert "11" * 16 not in wk_text

    # 2. `parse_ars4b_vfbl_nvm_keys` falls back to `ARS4B_VIRGIN_IKA` (not `ARS4B_IKA_CHECK_PLAINTEXT`) when IKA is Virgin.
    k_nvm = bytes.fromhex("00112233445566778899aabbccddeeff")
    hw_ds = bytearray(b"\xff" * 0x68)
    hw_ds[0x25:0x35] = k_nvm
    gfa_ct = bcm_aes128_ecb_encrypt(k_nvm, bytes.fromhex("c156cc32d507de22fa23e0b667ab9336"))
    fee_cl = bytearray(b"\xff" * 256)
    fee_cl[0:8] = b"\x01\x00\x00\x00\x55\xaa\x55\xaa"
    gfa_crc = ars4b_crc16_nvm(gfa_ct).to_bytes(2, "big")
    fee_cl[32 : 32 + 18] = gfa_ct + gfa_crc
    # Descriptor growing downward from cluster end: block_id=0x0023, length=18, data_addr=0x00808020, status=0xA5960000
    desc_off = len(fee_cl) - 16
    fee_cl[desc_off : desc_off + 12] = (
        (0x0023).to_bytes(2, "big")
        + (18).to_bytes(2, "big")
        + (0x00808020).to_bytes(4, "big")
        + (0xA5960000).to_bytes(4, "big")
    )
    ars_keys = parse_ars4b_vfbl_nvm_keys(hw_ds, [bytes(fee_cl)])
    assert ars_keys["ika_hex"] == ARS4B_VIRGIN_IKA.hex()
    assert ars_keys["ika_slot_source"] == "virgin_default"

    # 3. ODIS Mode 3 (`1C`): when the N-th key already auto-transitioned the cluster to `Mode 1`
    #    (`life_state == 2`, `remaining_keys == 0`), `_try_exit_learning_via_02e1_02(..., already_mode1_ok=True)`
    #    skips `2E 02E1 <MAC> 02 <N>` and still sends `2E 02E1 00 00 80 02` Channel 3 BCM sync!
    class _AutoExitedMode3Link:
        def __init__(self) -> None:
            self.sent: list[bytes] = []

        def request_uds(self, req: bytes, expected_sid: int, *, timeout: float = 2.0) -> bytes:
            self.sent.append(req)
            if req == b"\x10\x03":
                return b"\x50\x03"
            if req == b"\x22\x02\xed":
                # 62 02 ED + 10-byte MAS00077: [life_state=2 (Mode 1), id_cnt=1, brand=1, p_class=0x49, learned=2, rem=0...]
                return bytes([0x62, 0x02, 0xED, 0x02, 0x01, 0x01, 0x49, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00])
            if req == build_fpke_02e1_request(0x80, 0x02):
                return b"\x6e\x02\xe1"
            raise AssertionError(f"Unexpected UDS in auto-exited Mode 3 finish: {req.hex()}")

    m3_lnk = _AutoExitedMode3Link()
    exited, synced, fb = _try_exit_learning_via_02e1_02(
        m3_lnk,  # type: ignore[arg-type]
        bytes.fromhex("11" * 16),
        sync_channel3=True,
        already_mode1_ok=True,
    )
    assert (exited, synced, fb) == (True, True, False)
    assert build_fpke_02e1_request(0x80, 0x02) in m3_lnk.sent

    # 4. `_kombi_execute_verified_ecu_reset`: handles `NRC 0x7E` in `10 60` by switching to `10 03` and retrying `11 02`,
    #    and handles `NRC 0x33` on SW `2220` using profile-specific `sa1_delta = 0x4E87`.
    class _Sw2220ResetLink:
        def __init__(self) -> None:
            self.bus = object()
            self._last_ident_sw = "2220"
            self._last_ident_pn = "5G1920791B"
            self.level8_active = True
            self.session = 0x60
            self.sa1_unlocked = False
            self.uds_log: list[bytes] = []

        def drain_rx(self, *, quick: bool = False) -> int:
            return 0

        def request_uds(self, req: bytes, expected_sid: int, *, timeout: float = 2.0) -> bytes:
            self.uds_log.append(req)
            if req == b"\x3e\x00":
                return b"\x7e\x00"
            if req == b"\x10\x03":
                self.session = 0x03
                return b"\x50\x03"
            if req == b"\x10\x4f":
                self.session = 0x4F
                return b"\x50\x4f"
            if req == b"\x27\x03":
                return b"\x67\x03\x10\x00\x00\x01"
            if req[:2] == b"\x27\x04":
                assert req[2:] == ((0x10000001 + 0x4E87) & 0xFFFFFFFF).to_bytes(4, "big")
                self.sa1_unlocked = True
                return b"\x67\x04"
            if req == b"\x11\x02":
                if self.session == 0x60:
                    raise UdsNegativeResponse(0x11, 0x7E, b"\x7f\x11\x7e")
                if not self.sa1_unlocked:
                    raise UdsNegativeResponse(0x11, 0x33, b"\x7f\x11\x33")
                return b"\x51\x02"
            raise AssertionError(f"Unexpected UDS in SW 2220 reset: {req.hex()}")

    monkeypatch.setattr("contitool.can.kombi._is_fake_test_bus", lambda _lnk: True)
    rst_lnk = _Sw2220ResetLink()
    rst_info = _kombi_execute_verified_ecu_reset(rst_lnk, wake_seconds=0.0)  # type: ignore[arg-type]
    assert rst_info["reset_accepted"] is True
    assert rst_info["method"] == "uds_11_02"
    assert rst_lnk.level8_active is False

    # 5. GUI checks: `ClusterCanPanel._prepare_link_params` on `dpdu` (no `_kombi_mode` AttributeError)
    #    and `BcmScreen` `"false"` string virgin flag parsing + `_on_keys_written` clearing Virgin badges.
    from contitool.gui.app import create_window
    from contitool.gui.screens.fpke import _FpkeCanControlPanel

    monkeypatch.setattr("contitool.gui.screens.fpke.ensure_ready", lambda *_a, **_k: True)
    _app, win = create_window()
    try:
        win.conn.interface = "dpdu"
        win.conn.port = "VAS6154"
        win.conn.wiring_confirmed = True
        panel = _FpkeCanControlPanel(
            win.conn,
            win.runner,
            win,
            part_number="5NA920740B",
            via_gateway=True,
            gateway_bridge=True,
            gateway_channel=0,
            kombi_mode=True,
        )
        params = panel._prepare_link_params()
        assert params == (None, "VAS6154", "dpdu", True)
        with contextlib.suppress(Exception):
            panel.close()

        bcm_scr = win.bcm_screen
        bcm_scr.open_from_read_result(
            {
                "passport": {"part_number": "5Q0937084CJ", "sw_version": "0175"},
                "status": {},
                "ika_virgin": "false",
                "gfa_virgin": "false",
            }
        )
        assert bcm_scr._ika_virgin is False
        assert bcm_scr._gfa_virgin is False

        bcm_scr.open_from_read_result(
            {
                "passport": {"part_number": "5Q0937084CJ", "sw_version": "0175"},
                "status": {"ffb_slots": [{"slot": 1, "populated": True, "display_id": "774B5B7D", "rolling_counter": 100}]},
                "ika_virgin": "true",
                "gfa_virgin": "true",
            }
        )
        assert bcm_scr._ika_virgin is True
        bcm_scr._on_keys_written(
            {
                "ika_written": True,
                "gfa_written": True,
                "active_ika_hex": "a1" * 16,
                "new_gfa_hex": "b2" * 16,
                "status_after": {"safe_cp_active": False},
                "dtcs_after": [],
            }
        )
        assert bcm_scr._ika_virgin is False
        assert bcm_scr._gfa_virgin is False
        assert len(bcm_scr._status.get("ffb_slots") or []) == 1
    finally:
        win.close()


