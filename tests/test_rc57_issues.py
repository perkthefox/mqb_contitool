"""Regression tests for v2.3.0-rc57 CAN adapter, 17 cluster, 09 BCM, and D-PDU fixes."""

from __future__ import annotations

from collections import deque
import os
import struct
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import can
import pytest

from contitool.can import dpdu
from contitool.can.bcm import can_bcm_read_keys
from contitool.can.canhacker import WRITE_TIMEOUT, CanHackerBus
from contitool.can.dpdu import DPduBus
from contitool.can.fpke import (
    FPKE_CFLASH_CONTROL_PREFIX,
    FPKE_PROFILES,
    FpkeCanLink,
    UdsNegativeResponse,
    _extract_fpke_fd11_keys,
    _fpke_stream_template_profile,
    _reenter_session_1060,
    fpke_establish_level8,
    fpke_level8_frames,
)
from contitool.can.transport import _tune_gs_usb_bus
from contitool.core.bcm import BCM_PROFILES, bcm_detect_profile, bcm_get_profile, bcm_support_info
from contitool.core.fpke import (
    EEL_1703_IDS,
    EEL_MARK,
    FPKE_DFLASH_SIZE,
    FPKE_VIRGIN_ROM_FD11_ID,
    FPKE_VIRGIN_ROM_SL7_KEY,
    build_fd11_proof,
    eel_cs24,
    eel_faci_word_mask,
    fpke_support_info,
)
from contitool.i18n import set_lang
from test_bcm import FakeBcmBus
from test_canhacker import _bare_bus
from test_dpdu import FakePduApi


# ────────────────────────────── #434: CanHacker write_timeout stability ──────────────────────────────


def test_canhacker_keeps_serial_write_timeout_constant_across_requests_and_sends() -> None:
    """#434: pyserial reconfigures the Windows COM port (SetCommState) whenever write_timeout changes, which
    stalls the STM32 USB-CDC VCP (dropping e.g. the 0x08 DEVICE_OPEN handshake). Handshake requests and
    send()/send_batch() must leave the port's `WRITE_TIMEOUT` untouched."""
    from contitool.can.canhacker import CMD_DEVICE_OPEN

    bus = _bare_bus()
    reconfigs: list[float | None] = []

    class TrackingSerial:
        def __init__(self) -> None:
            self._wt: float | None = WRITE_TIMEOUT
            self.writes: list[bytes] = []
            self.on_write: Any = None

        @property
        def write_timeout(self) -> float | None:
            return self._wt

        @write_timeout.setter
        def write_timeout(self, val: float | None) -> None:
            if val != self._wt:
                reconfigs.append(val)
            self._wt = val

        def write(self, data: bytes) -> int:
            self.writes.append(bytes(data))
            if self.on_write is not None:
                self.on_write(bytes(data))
            return len(data)

        def close(self) -> None:
            pass

    bus.ser = TrackingSerial()
    bus.terminator = False
    bus._is_shutdown = False
    bus._bus_opened = False

    # Pre-open handshake: request() with its 1.0 s response timeout must not rewrite the port write timeout.
    bus.ser.on_write = lambda data: bus._dispatch(CMD_DEVICE_OPEN | 0x80, data[1], 0, b"")
    bus.request(CMD_DEVICE_OPEN, payload=struct.pack("<I", 0x01000001))
    bus.ser.on_write = None

    msg = can.Message(arbitration_id=0x710, is_extended_id=False, data=b"\x02\x10\x03\xaa\xaa\xaa\xaa\xaa")
    bus.send(msg, timeout=3.5)
    bus.send(msg, timeout=1.0)  # transport.FRAME_SEND_TIMEOUT
    batch_msgs = [
        can.Message(arbitration_id=0x710, is_extended_id=False, data=b"\x21" + bytes(7)) for _ in range(40)
    ]
    bus.send_batch(batch_msgs, timeout=15.0)
    bus.send_batch(batch_msgs[:1], timeout=5.0)  # transport.BLOCK_SEND_TIMEOUT
    bus.send_batch(batch_msgs[:1], timeout=0.25)
    assert reconfigs == []
    bus.shutdown()


# ────────────────────────────── #432: gs_usb TX-echo drain ──────────────────────────────


def test_gs_usb_echo_drain_prevents_64_slot_tx_pool_exhaustion_and_preserves_rx() -> None:
    """#432: candleLight / gs_usb queues one is_rx=False Bulk IN echo per sent frame into a 64-slot pool;
    _tune_gs_usb_bus drains echoes during >64-frame bursts while stashing interleaved RX frames in order."""

    class SimulatedGsUsbBus:
        def __init__(self) -> None:
            self.gs_usb = object()
            self.usb_in: deque[can.Message] = deque()
            self.sent_count = 0

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            _ = timeout
            if len(self.usb_in) >= 64:
                raise can.CanOperationError("The message could not be sent")
            self.sent_count += 1
            echo = can.Message(
                arbitration_id=msg.arbitration_id,
                is_extended_id=msg.is_extended_id,
                data=bytes(msg.data),
                is_rx=False,
            )
            self.usb_in.append(echo)
            if self.sent_count in (10, 55, 95):
                rx_msg = can.Message(
                    arbitration_id=0x6F1,
                    is_extended_id=False,
                    data=self.sent_count.to_bytes(2, "big") + b"\x00" * 6,
                    is_rx=True,
                )
                self.usb_in.append(rx_msg)

        def _recv_internal(self, timeout: float | None = None) -> tuple[can.Message | None, bool]:
            _ = timeout
            if not self.usb_in:
                return None, False
            return self.usb_in.popleft(), False

        def recv(self, timeout: float | None = None) -> can.Message | None:
            msg, _ = self._recv_internal(timeout)
            return msg

    sim = SimulatedGsUsbBus()
    _tune_gs_usb_bus(sim)

    for seq in range(120):
        sim.send(can.Message(arbitration_id=0x6F0, is_extended_id=False, data=seq.to_bytes(2, "big") + b"\xaa" * 6))

    assert sim.sent_count == 120
    received_rx: list[int] = []
    while True:
        m = sim.recv(timeout=0.0)
        if m is None:
            break
        if m.is_rx:
            received_rx.append(int.from_bytes(m.data[:2], "big"))
    assert received_rx == [10, 55, 95]


# ────────────────────────────── #418 & #430: MQBA0 6F0920790 SW 1703 template ──────────────────────────────


def test_mqba0_6f0920790_sw_1703_selects_1701_stream_template_and_refines_1703_profile() -> None:
    """#418 & #430: 6F0920790 SW 1703 uses the MQBA0 ('1701') CAN descriptor template for stream setup
    while refining back to '1703' from the live stack return address."""
    assert _fpke_stream_template_profile("1703", "6F0920790") == "1701"
    assert _fpke_stream_template_profile("1711", "2G0920790A") == "1701"
    assert _fpke_stream_template_profile("1703", "5E0920790A") == "1703"

    expected_1701_frames = fpke_level8_frames("1701")
    expected_1703_frames = fpke_level8_frames("1703")
    expected_1701_desc = expected_1701_frames[0x1DDC // 8][1]
    assert expected_1701_desc != expected_1703_frames[0x1DDC // 8][1]

    class FakeMqba0ClusterLink:
        interface = "slcan"
        via_gateway = False
        ecu_kind = "fpke"
        gateway_burst = None
        gateway_burst_profile = None
        bus = None

        def __init__(self) -> None:
            self.sw_profile: str | None = None
            self._explicit_sw_profile: str | None = None
            self._fallback_sw_profile: str | None = None
            self._stack_profile_verified = False
            self._resolved_saved_return = None
            self._ident_probed = False
            self._eel_nvm_busy = False
            self._last_ident_pn = ""
            self._last_ident_sw = ""
            self.level8_active = False
            self.ed_frames: list[bytes] = []
            self.unlocked = False

        def start_keepalive(self) -> None:
            pass

        def stop_keepalive(self) -> None:
            pass

        def drain_rx(self, *, quick: bool = False) -> None:
            _ = quick

        def send_frame(self, arb_id: int, data: bytes, *, extended: bool = False, pad: int | None = None) -> None:
            _ = extended, pad
            if arb_id == 0x1BFCA2ED:
                self.ed_frames.append(bytes(data))
            elif arb_id == 0x17FA0E14 and data[0] == 0x21:
                # Unlock only if the MQBA0 1701 template bytes were streamed (0x1DDC descriptor = 0x09010400/1).
                if len(self.ed_frames) >= 960 and self.ed_frames[0x1DDC // 8] == expected_1701_desc:
                    self.unlocked = True

        def receive_frame(self, arb_id: int, *, extended: bool = False, timeout: float = 1.0) -> can.Message:
            _ = extended, timeout
            if arb_id == 0x1BFCA2EE and not self.ed_frames:
                return can.Message(arbitration_id=arb_id, is_extended_id=True, data=b"\x14\x02" + bytes(6))
            raise TimeoutError("quiet")

        def request_uds(self, req: bytes, expected_sid: int | None = None, **kwargs: Any) -> bytes:
            _ = expected_sid, kwargs
            if req[:1] == b"\x10":
                return bytes([0x50, req[1], 0x00, 0x32, 0x01, 0xF4])
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x891703"
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x876F0920790  "
            if req[:2] in (b"\x22\xf1",):
                return b"\x62" + req[1:3] + b"EV_DashBoardVDDMQBA0"
            if req == b"\x27\x03":
                return b"\x67\x03\x00\x00\x00\x01"
            if req[:2] == b"\x27\x04":
                return b"\x67\x04"
            if req == b"\x22\x05\x14":
                return b"\x62\x05\x14\x01"
            if req == b"\x3e\x00":
                return b"\x7e\x00"
            if req[:2] == b"\x23\x44":
                if not self.unlocked:
                    raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
                addr = int.from_bytes(req[2:6], "big")
                sz = int.from_bytes(req[6:10], "big")
                if addr == 0x00000000:
                    return b"\x63" + FPKE_CFLASH_CONTROL_PREFIX + bytes(sz - 4)
                if addr == 0xFEDC3978 and sz == 4:
                    return b"\x63" + int(FPKE_PROFILES["1703"]["caller_return"]).to_bytes(4, "little")
                return b"\x63" + bytes(sz)
            raise AssertionError(f"Unexpected UDS request: {req.hex()}")

    fake_link = FakeMqba0ClusterLink()
    res = fpke_establish_level8(fake_link, frame_delay=0.0, wake_seconds=0.0, post_exploit_sleep=0.0)  # type: ignore[arg-type]
    assert fake_link.unlocked is True
    assert res["sw_profile"] == "1703"
    assert fake_link.sw_profile == "1703"


# ────────────────────────────── #450: 8-inch FPK Entry (*920320*) gating ──────────────────────────────


def test_fpk_basic_entry_920320_blocks_level8_before_sending_arm_frames() -> None:
    """#450: 8-inch FPK Entry (*920320*) units must abort cleanly before sending 0x1BFCA2EC/ED frames."""
    set_lang("en")
    sup = fpke_support_info(f189="5175", f187="3GB920320A")
    assert sup["fpk_basic_entry"] is True
    assert sup["verified"] is False

    class FakeFpkEntryLink:
        interface = "slcan"
        via_gateway = False
        ecu_kind = "fpke"
        gateway_burst = None
        gateway_burst_profile = None
        bus = None
        sw_profile = None
        _explicit_sw_profile = None
        _fallback_sw_profile = None
        _stack_profile_verified = False
        _ident_probed = False
        _eel_nvm_busy = False
        _last_ident_pn = ""
        _last_ident_sw = ""
        arm_sent = False

        def start_keepalive(self) -> None:
            pass

        def stop_keepalive(self) -> None:
            pass

        def send_frame(self, arb_id: int, data: bytes, **kwargs: Any) -> None:
            _ = data, kwargs
            if arb_id in (0x1BFCA2EC, 0x1BFCA2ED):
                self.arm_sent = True

        def request_uds(self, req: bytes, expected_sid: int | None = None, **kwargs: Any) -> bytes:
            _ = expected_sid, kwargs
            if req[:1] == b"\x10":
                return b"\x50\x03\x00\x32\x01\xf4"
            if req == b"\x22\xf1\x89":
                return b"\x62\xf1\x895175"
            if req == b"\x22\xf1\x87":
                return b"\x62\xf1\x873GB920320A "
            return b"\x62" + req[1:3] + b"EV_DashBoardVDDMQBAB"

    entry_link = FakeFpkEntryLink()
    with pytest.raises(RuntimeError, match="FPK Entry"):
        fpke_establish_level8(entry_link, frame_delay=0.0, wake_seconds=0.0, post_exploit_sleep=0.0)  # type: ignore[arg-type]
    assert entry_link.arm_sent is False


# ────────────────────────────── #357, #365, #451: 09 BCM SW 0236 & SW 0253 ──────────────────────────────


@pytest.mark.parametrize(
    ("pn", "sw", "expected_id"),
    [
        ("5Q0937085BN", "0253", "cq_0253"),
        ("5Q0937084CQ", "0253", "cq_0253"),
        ("5Q0937084CG", "0236", "cg_0236"),
        ("5Q0937084CE", "0236", "cg_0236"),
        ("5Q0937084CG", "0273", "dd_0273"),
    ],
)
def test_bcm_0236_and_0253_profile_detection_and_key_extraction(
    tmp_path, pn: str, sw: str, expected_id: str
) -> None:
    """#357, #365, #451: verify official SRAM profiles and XCP/Job 3 key extraction for SW 0236 and SW 0253."""
    prof = bcm_detect_profile({"part_number": pn, "sw_version": sw})
    assert prof["id"] == expected_id
    assert prof["matched"] is True
    sup = bcm_support_info({"part_number": pn, "sw_version": sw})
    assert sup["verified"] is True
    assert sup["warning"] is None
    assert bcm_get_profile("cg")["id"] == "dd_0273"

    if expected_id in ("cq_0253", "cg_0236"):
        assert BCM_PROFILES[expected_id]["last_round_key_addr"] - BCM_PROFILES[expected_id]["gfa_aes_buf"] == 0x162
        ika_exp = bytes.fromhex("112233445566778899aabbccddeeff00")
        gfa_exp = bytes.fromhex("fedcba98765432100123456789abcdef")
        bus = FakeBcmBus(profile_id=expected_id, ika=ika_exp, gfa=gfa_exp, freq_code=0x03)
        res = can_bcm_read_keys("", bus=bus, out_root=tmp_path)
        assert res["profile"]["id"] == expected_id
        assert res["ika_hex"] == ika_exp.hex()
        assert res["gfa_working_hex"] == gfa_exp.hex()


# ────────────────────────────── Original VAS6154A Status='busy' post-update retry ──────────────────────────────


def test_dpdu_waits_for_vas6154a_busy_lock_release_after_image_switch(monkeypatch) -> None:
    """Genuine VAS6154A holds Status='busy' (SuspendingLockSign lease) across reboot after image switch;
    DPduBus waits in _modules() for Status='available' without prematurely failing with lock denied."""
    monkeypatch.setattr(dpdu, "VCI_RESTART_WAIT", 0.0)
    monkeypatch.setattr(dpdu, "VCI_UPDATE_MIN_WAIT", 0.0)
    monkeypatch.setattr(dpdu, "VCI_REFLASH_BUSY_WAIT", 1.0)
    monkeypatch.setattr(dpdu.time, "sleep", lambda _s: None)

    class GenuineVas6154ImageSwitchApi(FakePduApi):
        def __init__(self) -> None:
            super().__init__()
            self.constructs = 0
            self.get_module_polls = 0
            self.vci_busy = False

        def PDUConstruct(self, *_a) -> int:  # noqa: N802
            self.constructs += 1
            return 0

        def PDUGetModuleIds(self, out) -> int:  # noqa: N802
            self.get_module_polls += 1
            if self.vci_busy and self.get_module_polls >= 4:
                self.vci_busy = False
            status_txt = "busy" if self.vci_busy else "available"
            name = (
                f"VendorName='Volkswagen AG' ModuleName='VAS6154A' SerialNumber='5751444' "
                f"ConnectionType='USB' Status='{status_txt}'"
            ).encode()
            self.modules = [(14, 0x10000001, name)]
            return super().PDUGetModuleIds(out)

        def PDUModuleConnect(self, hmod) -> int:  # noqa: N802
            self.connected.append(hmod)
            if len(self.connected) == 1:
                # First connect switches image (30.3r00 -> 27.0r00), reboots with Status='busy', and returns 0x01.
                self.vci_busy = True
                return 0x01
            if self.vci_busy:
                return 0x01
            return 0

    api = GenuineVas6154ImageSwitchApi()
    bus = DPduBus(dll=api)
    assert api.constructs == 2
    assert api.connected == [0x10000001, 0x10000001]
    assert api.get_module_polls >= 4
    assert not bus.spent
    bus.shutdown()


def test_dpdu_reports_clear_error_when_vci_stays_busy_locked(monkeypatch) -> None:
    """When a VAS6154A remains permanently Status='busy' (held by another service) and denies LockDevice (0x01),
    DPduBus raises a descriptive localized error."""
    set_lang("en")
    monkeypatch.setattr(dpdu, "VCI_RESTART_WAIT", 0.0)
    monkeypatch.setattr(dpdu, "VCI_BUSY_WAIT", 0.0)

    class LockedVas6154Api(FakePduApi):
        def __init__(self) -> None:
            super().__init__()
            self.modules = [
                (
                    14,
                    0x10000001,
                    b"VendorName='Volkswagen AG' ModuleName='VAS6154A' SerialNumber='5751444' Status='busy'",
                )
            ]
            self.connect_ok = set()

    with pytest.raises(can.CanOperationError, match="lock denied") as exc_info:
        DPduBus(dll=LockedVas6154Api())
    assert exc_info.value.error_code == dpdu.ERR_FCT_FAILED


# ────────────────────────────── FPK_E RWP ring mask & post-write FD11 recovery ──────────────────────────────


def test_eel_faci_word_mask_preserves_rwp_chain_across_trailing_cancelled_drp() -> None:
    """A sealed predecessor VB with a trailing cancelled/re-appended DRP before CS24-verified RWP must not
    break the active EEL ring when floating-gate noise is present in erased I0/I1 header words."""
    buf = bytearray(b"\xff" * FPKE_DFLASH_SIZE)
    lay = {"vb": 0x800, "n_vb": 28, "base": 0, "threshold": 8, "ids": dict(EEL_1703_IDS)}

    # VB 24 (0xC000): active, ec=997, with floating-gate noise in I0/I1, 1 packed record (0x4C, sz=12 @ 0x7F8),
    # plus 1 trailing cancelled DRP (0x38, sz=134 @ 0x7EC with stale 16-byte FEE header) right before rwp=0xC038.
    b24 = 24 * 0x800
    struct.pack_into("<6I", buf, b24, 0x55544945, EEL_MARK, EEL_MARK, EEL_MARK, eel_cs24(997), eel_cs24(0xBA58))
    struct.pack_into("<I", buf, b24 + 0x7FC, 0x15D15555)
    struct.pack_into("<4I", buf, b24 + 0x18, EEL_MARK, EEL_MARK, EEL_MARK, (0x7F8 << 16) | 0x4C)
    struct.pack_into("<H", buf, b24 + 0x7F8, 12)
    struct.pack_into("<4I", buf, b24 + 0x28, EEL_MARK, EEL_MARK, EEL_MARK, (0x7EC << 16) | 0x38)
    struct.pack_into("<H", buf, b24 + 0x7EC, 16)

    # VB 25 (0xC800): active, ec=997, rwp=0xC038, holding valid 0x63 (128 B) and 0x68 (128 B) + 6 more active IDs.
    b25 = 25 * 0x800
    struct.pack_into("<6I", buf, b25, 0x1195D745, EEL_MARK, EEL_MARK, EEL_MARK, eel_cs24(997), eel_cs24(0xC038))
    struct.pack_into("<I", buf, b25 + 0x7FC, 0x410F5545)
    fd11_id = bytes.fromhex("100b130606003f0025051900189283")
    l6_key = bytes.fromhex("510cae83b3404f0cf6e1db7d74931f6f")
    l7_key = bytes.fromhex("23a4d759a366dc02d703941ff3445187")
    import zlib

    r63 = bytearray(128)
    struct.pack_into("<H", r63, 0, 128)
    r63[2:17] = fd11_id
    r63[0x16:0x26] = l6_key
    struct.pack_into("<I", r63, 0x26, zlib.crc32(l6_key) & 0xFFFFFFFF)
    r63[0x2A:0x3A] = l7_key
    struct.pack_into("<I", r63, 0x3A, zlib.crc32(l7_key) & 0xFFFFFFFF)

    r68 = bytearray(128)
    struct.pack_into("<H", r68, 0, 128)
    r68[2:18] = b"\xaa" * 16

    recs_25 = [
        (0x38, 134, None),
        (0x5F, 4, None),
        (0x61, 132, None),
        (0x62, 132, None),
        (0x63, 128, bytes(r63)),
        (0x66, 24, None),
        (0x67, 40, None),
        (0x68, 128, bytes(r68)),
    ]
    widx = 0x7F8
    drp_off = b25 + 0x18
    for ident, sz, custom in recs_25:
        padded = (sz + 3) & ~3
        struct.pack_into("<4I", buf, drp_off, EEL_MARK, EEL_MARK, EEL_MARK, (widx << 16) | ident)
        bottom = b25 + widx - padded + 4
        if custom is not None:
            # EEL T01 stores record words descending from top (`b25 + widx`) or ascending? Let's write via header at top:
            pass
        drp_off += 0x10
        widx -= padded

    # Verify eel_faci_word_mask directly keeps BOTH VB 24 and VB 25 active (`A0` @ +8 marked programmed)!
    for ident, sz, _ in recs_25:
        lay["ids"][ident] = sz
    widx = 0x7F8
    for _ident, sz, _ in recs_25:
        struct.pack_into("<H", buf, b25 + widx, sz)
        widx -= (sz + 3) & ~3

    mask = eel_faci_word_mask(lay, bytes(buf))
    assert any(mask[b24 + 8 : b24 + 12]) is True
    assert any(mask[b25 + 8 : b25 + 12]) is True


def test_reenter_session_1060_after_dflash_commit_uses_restored_fd11_key_without_fde3(monkeypatch) -> None:
    """After Step 4 commits DataFlash, a cluster reboot in Step 5 switches FD11 ID from Virgin to the backup's
    personalized FD11 ID and blocks 0x3D under SL7; _reenter_session_1060 must use the backup's L7 key, never
    send destructive 2E FDE3, and transition cleanly to keyless fpke_establish_level8."""
    import contitool.can.fpke as fpke_mod

    restored_fid = bytes.fromhex("100b130606003f0025051900189283")
    restored_l7 = bytes.fromhex("23a4d759a366dc02d703941ff3445187")
    nonce8 = bytes.fromhex("3db0446077c2c168")
    challenge = b"\x6e\xfd\x11" + nonce8 + restored_fid
    expected_proof = build_fd11_proof(challenge, restored_l7, t16=bytes(range(16)), t8=bytes(range(0x10, 0x18)))

    established_l8_calls: list[int] = []
    fde3_sent = False

    def _fake_establish_l8(link_obj: Any, **_kw: Any) -> dict[str, Any]:
        established_l8_calls.append(1)
        link_obj.level8_active = True
        return {"sw_profile": "1703"}

    monkeypatch.setattr(fpke_mod, "fpke_establish_level8", _fake_establish_l8)

    class PostCommitRebootLink:
        interface = "slcan"
        ecu_kind = "fpke"
        gateway_burst = None
        sw_profile = "1703"
        _explicit_sw_profile = None
        _fallback_sw_profile = None
        _fpke_fd11_recovery = (7, FPKE_VIRGIN_ROM_SL7_KEY)
        _fpke_fd11_elevated_l8 = True
        _dflash_write_committed = True
        _fpke_fd11_bundle = {
            "fd11_id": restored_fid.hex(),
            "l7": restored_l7,
        }
        _active_idauth_idcode = None
        _active_applet_image = None
        level8_active = False
        proofs_received: list[bytes] = []

        import contextlib

        @contextlib.contextmanager
        def paused_keepalive(self):
            yield

        def request_uds(self, req: bytes, expected_sid: int | None = None, **kwargs: Any) -> bytes:
            nonlocal fde3_sent
            _ = expected_sid, kwargs
            if req[:1] == b"\x10":
                return bytes([0x50, req[1], 0x00, 0x32, 0x00, 0xC8])
            if req[:4] == b"\x2e\xfd\x11\x03":
                return challenge
            if req[:4] == b"\x2e\xfd\x11\x04":
                proof = req[4:]
                self.proofs_received.append(proof)
                assert proof == expected_proof
                return b"\x6e\xfd\x11"
            if req == b"\x2e\xfd\x11\x01":
                return b"\x6e\xfd\x11\x07"
            if req == b"\x2e\xfd\xe3":
                fde3_sent = True
                return b"\x6e\xfd\xe3"
            if req[:2] == b"\x3d\x44":
                raise UdsNegativeResponse(0x3D, 0x33, b"\x7f\x3d\x33")
            raise AssertionError(f"Unexpected UDS request: {req.hex()}")

    link = PostCommitRebootLink()
    _reenter_session_1060(link)  # type: ignore[arg-type]
    assert link.proofs_received == [expected_proof]
    assert fde3_sent is False
    assert established_l8_calls == [1]
    assert link._fpke_fd11_recovery is None
    assert link._fpke_fd11_elevated_l8 is False


# ──────────────────── 8. Issue #435: Mode 3 Job 6 fallback when post-Job-8 02EE drops bit 7 (0x3C) ────────────────────


def test_issue435_mode3_02ee_0x3c_verifies_job6_slots_and_clears_b128b00_and_rejects_foreign() -> None:
    """Issue #435 (`5F0920750E SW 0310`, KESSY `key_over_can=0x80`):
    - Immediately after `2E 02E1` (`01` or `40 01`) finishes `Job 6` (decrypting `Slot A/B` into `slot_a - 0x10` /
      `slot_b - 0x10`) and aborts `Job 8` after 6.06 s with `7F 2E 25`, `22 02EE` frequently returns `0x3C`
      (`tp_locked=True, tp_var_ok=False`) instead of `0xBC`.
    - `Mode 3` must still verify `Job 6` `Slot A/B` `CRC-32` against `EEL 0x0068`, register own keys `0A046B5F` and
      `0A0358E0` into `EEL 0x0067`, clear `r67[0x23]` (`B128B00` failed-UHF mask), and zero `Job 6` RAM buffers.
    - Truly foreign keys (`DEADBEEF`, `02EE == 0x3C` + zeroed `Job 6` buffers) still raise `LOCKED to another vehicle`,
      while CS-only keys (`90D59A27`, non-blank garbage in `Job 6` buffers) still raise `OwnLockedKeyMissingSyncError`."""
    import zlib

    from contitool.can.fpke import (
        OwnLockedKeyMissingSyncError,
        fpke_learn_next_key_on_coil,
        fpke_start_relearn_existing_keys_mode3,
    )
    from contitool.core.fpke import build_fpke_02e1_request, fpke_slots_from_s0_s1
    from contitool.core.kombi import (
        KOMBI_0312_RAM_SLOT_A_ADDR,
        KOMBI_0312_RAM_SLOT_B_ADDR,
        KOMBI_0312_RAM_SLOTS_FLAG_ADDR,
    )
    from test_kombi import _FakeKombiCanLink, _build_synthetic_kombi_records

    kc = bytes.fromhex("9f97b4750592cbefbe47f55f89591f3e")
    s0_valid = bytes.fromhex("e57b643f7b92c4273a7372462864533c")
    s1_valid = bytes.fromhex("1b7e9e407d18896394550d5859bd7caa")
    valid_slot_a, valid_slot_b = fpke_slots_from_s0_s1(s0_valid, s1_valid)

    class _Issue435KombiSim(_FakeKombiCanLink):
        def __init__(self) -> None:
            super().__init__(_build_synthetic_kombi_records())
            self.ecu_kind = "kombi"
            self.via_gateway = False
            self.ident_part = b"5F0920750E "
            self.ident_sw = b"0310"
            self.immo_mode = 1
            self.allowed_keys = 4
            self.key_ids: list[str] = ["0A046B5F", "0A0358E0", "B886FEA2", "09021E1F"]
            self.coil_key_id: str | None = "0A046B5F"
            self.chip_kind = "own"  # "own", "foreign", "cs_only"
            self.post_reject_02ee = 0x3C  # Exact PDUAPI_VW_#55.log byte 0 after 7F 2E 25!
            self.challenge = bytearray(b"\x89\x3b\xd6\xd1")
            r68 = bytearray(self.records[0x0068])
            r68[0x38:0x3C] = struct.pack("<I", zlib.crc32(valid_slot_a) & 0xFFFFFFFF)
            r68[0x3C:0x40] = struct.pack("<I", zlib.crc32(valid_slot_b) & 0xFFFFFFFF)
            r68[0x4D] = 0x80  # KESSY key_over_can = True
            self.records[0x0068] = bytes(r68)
            self.job6_slot_a = bytearray(16)
            self.job6_slot_b = bytearray(16)
            self.std_slot_a = bytearray(16)
            self.std_slot_b = bytearray(16)
            self.job_status = bytearray(b"\xbd\x9d\x01\x00")
            self.slots_flag = 0x03

        def request_uds(self, req: bytes, expected_first_byte: int | None = None, *, timeout: float = 2.0) -> bytes:
            resp = self.uds_request(req, timeout=timeout)
            if len(resp) >= 3 and resp[0] == 0x7F:
                raise UdsNegativeResponse(resp[1], resp[2], resp)
            if expected_first_byte is not None and (not resp or resp[0] != expected_first_byte):
                raise RuntimeError(f"Unexpected UDS response: {resp.hex()}")
            return resp

        def _simulate_job6_and_failed_job8(self) -> None:
            # 0x001973D6 zeroes all four Slot A/B RAM buffers at Job 6 start
            self.job6_slot_a[:] = b"\x00" * 16
            self.job6_slot_b[:] = b"\x00" * 16
            self.std_slot_a[:] = b"\x00" * 16
            self.std_slot_b[:] = b"\x00" * 16
            if self.chip_kind == "own":
                self.job6_slot_a[:] = valid_slot_a
                self.job6_slot_b[:] = valid_slot_b
                self.slots_flag = 0x03
                # Aborted Job 8 sets failed_uhf_slot_mask (rec_67[2 + 0x23]) as seen in PDUAPI_VW_#55.log!
                r67 = bytearray(self.records[0x0067])
                r67[2 + 0x23] |= 1 << len(self.key_ids)
                self.records[0x0067] = bytes(r67)
            elif self.chip_kind == "cs_only":
                self.job6_slot_a[:] = b"\xba\xad\xf0\x0d" * 4
                self.job6_slot_b[:] = b"\xde\xad\xbe\xef" * 4
                self.slots_flag = 0x03
            else:
                # Foreign key fails K_c challenge in Job 6 before reading Slot A/B
                self.slots_flag = 0x00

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
                    return super().uds_request(b"\x23\x44" + struct.pack(">II", 0xFEDD5508, size), timeout=timeout)
            if req[:2] == bytes.fromhex("3d44") and len(req) >= 11:
                addr, size = struct.unpack(">II", req[2:10])
                data = req[10 : 10 + size]
                if addr == 0xFEDC8936:
                    return b"\x7d" + req[1:10]
                if addr == KOMBI_0312_RAM_SLOT_A_ADDR - 0x10 and size == 16:
                    self.job6_slot_a[:] = data
                    return b"\x7d" + req[1:10]
                if addr == KOMBI_0312_RAM_SLOT_B_ADDR - 0x10 and size == 16:
                    self.job6_slot_b[:] = data
                    return b"\x7d" + req[1:10]
                if addr == KOMBI_0312_RAM_SLOT_A_ADDR and size == 16:
                    self.std_slot_a[:] = data
                    return b"\x7d" + req[1:10]
                if addr == KOMBI_0312_RAM_SLOT_B_ADDR and size == 16:
                    self.std_slot_b[:] = data
                    return b"\x7d" + req[1:10]
            if req == b"\x22\x02\xe0":
                return b"\x62\x02\xe0" + bytes(self.challenge)
            if req == b"\x22\x02\xed":
                life = 3 if self.immo_mode == 3 else 2
                rem = max(0, self.allowed_keys - len(self.key_ids)) if self.immo_mode == 3 else 0
                return b"\x62\x02\xed" + bytes([life, 1, 3, 0x49, len(self.key_ids), 0, rem, 0, 1, 0])
            if req == b"\x22\x02\xef":
                return b"\x62\x02\xef" + b"\x00" * 6
            if req == b"\x22\x02\xee":
                if not self.coil_key_id:
                    st = 0x1C
                elif self.coil_key_id in self.key_ids:
                    st = 0x7C  # Listed in 0x67, bit 7 dropped just like 19:36:01.981 in PDUAPI_VW_#55.log!
                else:
                    st = self.post_reject_02ee
                return b"\x62\x02\xee" + bytes([st, 0x00, 0xC0, 0, 0, 0, 0, 0xC0, 0, 0])
            if req == b"\x22\x02\xe4":
                return (b"\x62\x02\xe4" + bytes.fromhex(self.coil_key_id)) if self.coil_key_id else b"\x7f\x22\x22"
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
                    self.records[0x0067] = bytes(b"\x27\x00" + b"\xff" * 32 + bytes([param, 0, 0, 0, 0x80]))
                    r68 = bytearray(self.records[0x0068])
                    r68[0x4B] = 3
                    self.records[0x0068] = bytes(r68)
                    self._simulate_job6_and_failed_job8()
                    return b"\x7f\x2e\x25"
                if cmd == 0x40 and param == 0x01:
                    self._simulate_job6_and_failed_job8()
                    return b"\x7f\x2e\x25"
            reply = super().uds_request(req, timeout=timeout)
            if req[:2] == b"\x3d\x44" and self.coil_key_id:
                key_le = bytes.fromhex(self.coil_key_id)[::-1]
                lrn = self.records[0x0067][2 + 0x21] & 0x0F
                if key_le in self.records[0x0067][2 : 2 + lrn * 4] and self.coil_key_id not in self.key_ids:
                    self.key_ids.append(self.coil_key_id)
            return reply

    sim = _Issue435KombiSim()

    # 1. Key #1 (0A046B5F) with post-rejection 02EE == 0x3C (tp_var_ok=False) succeeds via Job 6 Slot A/B CRC-32!
    res1 = fpke_start_relearn_existing_keys_mode3(sim, kc_hex=kc.hex(), allowed_keys=4)  # type: ignore[arg-type]
    assert res1["own_locked_0x9911_recovered"] is True
    assert res1["learned_key_ids"] == ["0A046B5F"]
    assert sim.records[0x0067][2 + 0x23] == 0x00  # B128B00 failed-UHF mask cleared!
    assert sim.job6_slot_a == bytearray(16) and sim.job6_slot_b == bytearray(16)

    # 2. Exact Issue #435 failure point: Key #2 (0A0358E0) on 2E 02E1 40 01 with 02EE == 0x3C succeeds!
    sim.coil_key_id = "0A0358E0"
    sim.chip_kind = "own"
    res2 = fpke_learn_next_key_on_coil(sim, kc_hex=kc.hex())  # type: ignore[arg-type]
    assert res2["own_locked_0x9911_recovered"] is True
    assert res2["learned_key_ids"] == ["0A046B5F", "0A0358E0"]
    assert sim.records[0x0067][2 + 0x23] == 0x00
    assert sim.job6_slot_a == bytearray(16) and sim.job6_slot_b == bytearray(16)

    # 3. Foreign locked key (DEADBEEF, 02EE == 0x3C + blank Job 6 buffers) STILL raises "LOCKED to another vehicle"!
    sim.coil_key_id = "DEADBEEF"
    sim.chip_kind = "foreign"
    with pytest.raises(RuntimeError) as exc_foreign:
        fpke_learn_next_key_on_coil(sim, kc_hex=kc.hex())  # type: ignore[arg-type]
    assert not isinstance(exc_foreign.value, OwnLockedKeyMissingSyncError)
    assert "DEADBEEF" in str(exc_foreign.value)
    assert "DEADBEEF" not in sim.key_ids
    # Clean rejection preserves Mode 3 retry readiness!
    assert sim._coil_attempt_uncertain is False

    # 4. CS-only locked key without Dealer Sync (90D59A27, non-blank garbage in Job 6 buffers) STILL raises OwnLockedKeyMissingSyncError even with 02EE == 0x3C!
    sim.coil_key_id = "90D59A27"
    sim.chip_kind = "cs_only"
    with pytest.raises(OwnLockedKeyMissingSyncError):
        fpke_learn_next_key_on_coil(sim, kc_hex=kc.hex())  # type: ignore[arg-type]
    assert "90D59A27" not in sim.key_ids


def test_issue435_dialog_poll_clears_stale_link_learn_mode_and_extract_s01_skips_coil_seed() -> None:
    """ClusterLearningDialog: polling normal mode (`mode_family == 2, remaining_keys == 0`) must clear stale
    `_active_coil_learn_mode` / `_coil_progress` on the persistent link so Step 1A never falsely fails with
    `additive_already_active`, and `run_extract_s0_s1` must not trip `_seed_link_state` mismatches."""
    from types import SimpleNamespace
    from unittest.mock import patch

    from PySide6.QtWidgets import QApplication

    from contitool.coil_state import CoilProgress
    from contitool.gui.connection import CanConnection
    from contitool.gui.screens.fpke import FpkeCoilKeyLearnDialog
    from contitool.gui.worker import OperationRunner

    _app = QApplication.instance() or QApplication([])
    conn = CanConnection()
    conn.interface = "slcan"
    conn.port = "/dev/cu.fake"
    runner = OperationRunner()
    fake_link = SimpleNamespace(
        via_gateway=False,
        ecu_kind="kombi",
        _active_coil_learn_mode=3,
        _coil_progress=CoilProgress((), 1),
        _active_coil_kc=b"\x11" * 16,
        _saved_coil_key_flags=(0xFEDC88E8 + 0x4B, 0x80),
        _coil_attempt_uncertain=True,
    )

    dlg = FpkeCoilKeyLearnDialog(
        conn,
        runner,
        dflash_info={
            "items": [{"key_id": "kc", "hex": "9f97b4750592cbefbe47f55f89591f3e"}],
            "metadata": {"vin": "VSSZZZ5FZJR135555"},
            "immo_config": {"power_class": 0x49, "partners_mask": 0x21},
            "slot_secrets": {"A_crc32_le": "86F5DBB5", "B_crc32_le": "937206FD"},
            "transponder_records": {"learned_keys": 0, "key_ids": []},
        },
        part_number="5F0920750E",
        kombi_mode=True,
    )
    try:
        # Execute tasks synchronously for deterministic unit testing
        def _sync_run_task(_title: str, task_fn: Any, *, on_success: Any = None, **_kw: Any) -> bool:
            res = task_fn(SimpleNamespace(check_cancelled=lambda: None))
            if on_success is not None:
                on_success(res)
            return True

        import dataclasses

        orig_svc = dlg.services()
        custom_svc = dataclasses.replace(orig_svc, active_link=lambda *_a, **_kw: fake_link)
        with (
            patch.object(runner, "run_task", side_effect=_sync_run_task),
            patch.object(FpkeCoilKeyLearnDialog, "services", staticmethod(lambda: custom_svc)),
            patch(
                "contitool.gui.dialogs.cluster_learning.fpke_coil_poll_transponder",
                return_value={
                    "ok": True,
                    "mode_family": 2,
                    "learned_keys": 0,
                    "remaining_keys": 0,
                    "learned_key_ids": [],
                    "coil_key_id": "0A046B5F",
                    "transponder_locked": True,
                    "transponder_known": False,
                    "summary": "Normal mode",
                },
            ),
        ):
            dlg.run_poll_coil()
            assert fake_link._active_coil_learn_mode is None
            assert fake_link._coil_progress is None
            assert fake_link._active_coil_kc is None
            assert fake_link._saved_coil_key_flags is None

            # Even when dialog & link hold mismatched Mode 3 progress, Extract S0/S1 runs without _seed_link_state error!
            dlg._active_coil_learn_mode = 3
            dlg._progress = CoilProgress((), 4)
            fake_link._active_coil_learn_mode = 3
            fake_link._coil_progress = CoilProgress((), 1)
            with patch(
                "contitool.can.kombi.kombi_extract_live_s0_s1_from_coil",
                return_value={
                    "ok": True,
                    "s0_hex": "E57B643F7B92C4273A7372462864533C",
                    "s1_hex": "1B7E9E407D18896394550D5859BD7CAA",
                    "summary": "Extracted S0/S1",
                },
            ):
                dlg.run_extract_s0_s1()
            assert dlg.ed_s0.text() == "E57B643F7B92C4273A7372462864533C"
    finally:
        dlg.close()


# ────────────────────────────── #455: gs_usb MRR fast-stream pacing & echo filtering ──────────────────────────────


def test_issue_455_gs_usb_suppresses_tx_echoes_and_mrr_uses_acked_sram_staging_plus_paced_stream(
    tmp_path: Any,
) -> None:
    """#455: CANable Pro / candleLight (gs_usb) must not leak is_rx=False TX echoes through recv(), must stage
    SRAM flash drivers via ACKed XCP DOWNLOAD + BUILD_CHECKSUM (avoiding flash_sector_drv / restore_drv_low DTO ff03),
    and must pace 8-frame 0x1BFEBA00 sector-stream batches without issuing blocking 1 ms recv(0.0) polls."""
    import time
    from contitool.can.mrr import MRR_FAST_CAN_ID, MRR_XCP_RX_ID, MRR_XCP_TX_ID, MrrCanLink, can_mrr_deactivate_cp
    from test_mrr import FakeMrrBus

    # 1. _tune_gs_usb_bus swallows is_rx=False echoes on recv() and tracks stashed RX frames accurately
    class EchoGsUsbBus:
        def __init__(self) -> None:
            self.gs_usb = object()
            self.usb_in: deque[can.Message] = deque()

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            _ = timeout
            self.usb_in.append(
                can.Message(
                    arbitration_id=msg.arbitration_id,
                    is_extended_id=msg.is_extended_id,
                    data=bytes(msg.data),
                    is_rx=False,
                )
            )

        def _recv_internal(self, timeout: float | None = None) -> tuple[can.Message | None, bool]:
            _ = timeout
            if not self.usb_in:
                return None, False
            return self.usb_in.popleft(), False

        def recv(self, timeout: float | None = None) -> can.Message | None:
            msg, _ = self._recv_internal(timeout)
            return msg

    ebus = EchoGsUsbBus()
    _tune_gs_usb_bus(ebus)
    assert ebus._gs_usb_has_stashed_rx() is False
    ebus.send(can.Message(arbitration_id=MRR_XCP_TX_ID, is_extended_id=True, data=b"\xf4\x04\x00\x00\x40\x06\x00\x00"))
    ebus.usb_in.append(
        can.Message(arbitration_id=MRR_XCP_RX_ID, is_extended_id=True, data=b"\xff\x11\x22\x33\x44", is_rx=True)
    )
    got = ebus.recv(timeout=0.05)
    assert got is not None and got.is_rx is True and got.arbitration_id == MRR_XCP_RX_ID
    assert ebus.recv(timeout=0.0) is None

    # 2. Full SW 0771 CP deactivation on interface="gs_usb" uses ACKed SRAM staging (zero fast_write_ram_driver FC 00)
    class GsUsbMrrGuardBus(FakeMrrBus):
        def __init__(self) -> None:
            super().__init__(sw_profile="0771", xcp_gate_open=True, cp_counter=0)
            self.gs_usb = object()
            self.fast_write_synch_calls = 0

        def _emulate_synch_dispatch(self) -> None:
            synch_slot = int(self.profile["xcp_synch_slot"])
            fn = int.from_bytes(self._read_mem(synch_slot, 4), "big")
            if fn == int(self.profile["driver_address"]):
                self.fast_write_synch_calls += 1
            super()._emulate_synch_dispatch()

    bus_0771 = GsUsbMrrGuardBus()
    _tune_gs_usb_bus(bus_0771)
    res = can_mrr_deactivate_cp(
        "0",
        interface="gs_usb",
        bus=bus_0771,
        session_dir=tmp_path / "mrr_0771_gs_usb",
    )
    assert res["cp_patch_state"] == "cp_disabled"
    assert bus_0771.fast_write_synch_calls == 0

    # 3. Live-like non-fake GsUsbBus paces 8-frame _stream_on_ready bursts (>= 1 ms gap) & skips blocking recv(0.0)
    class LiveLikeGsUsbStreamBus:
        __module__ = "can.interfaces.gs_usb"

        def __init__(self) -> None:
            self.gs_usb = object()
            self.usb_in: deque[can.Message] = deque()
            self.zero_timeout_polls = 0
            self.tx_times: list[float] = []
            self.stream_rx_count = 0

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            _ = timeout
            self.usb_in.append(
                can.Message(
                    arbitration_id=msg.arbitration_id,
                    is_extended_id=msg.is_extended_id,
                    data=bytes(msg.data),
                    is_rx=False,
                )
            )
            data = bytes(msg.data)
            if msg.arbitration_id == MRR_XCP_TX_ID and data[:2] == b"\xfc\x00":
                self.zero_timeout_polls = 0
                ready = (0x00180000).to_bytes(4, "big") + (128).to_bytes(4, "big")
                self.usb_in.append(can.Message(arbitration_id=MRR_FAST_CAN_ID, is_extended_id=False, data=ready, is_rx=True))
                return
            if msg.arbitration_id == MRR_XCP_TX_ID:
                now = time.monotonic()
                if self.tx_times and (self.stream_rx_count % 8) != 0 and (now - self.tx_times[-1]) < 0.0005:
                    # Simulate candleLight / FlexCAN MB[30] dropping unpaced <0.5 ms back-to-back burst frames (#455)
                    return
                self.tx_times.append(now)
                self.stream_rx_count += 1
                if self.stream_rx_count == 8:
                    ready2 = (0x00180040).to_bytes(4, "big") + (64).to_bytes(4, "big")
                    self.usb_in.append(
                        can.Message(arbitration_id=MRR_FAST_CAN_ID, is_extended_id=False, data=ready2, is_rx=True)
                    )
                elif self.stream_rx_count == 16:
                    self.usb_in.append(
                        can.Message(arbitration_id=MRR_XCP_RX_ID, is_extended_id=True, data=b"\xff\x00" + bytes(6), is_rx=True)
                    )

        def _recv_internal(self, timeout: float | None = None) -> tuple[can.Message | None, bool]:
            if timeout == 0.0 and not self.usb_in:
                self.zero_timeout_polls += 1
            if not self.usb_in:
                return None, False
            return self.usb_in.popleft(), False

        def recv(self, timeout: float | None = None) -> can.Message | None:
            msg, _ = self._recv_internal(timeout)
            return msg

        def shutdown(self) -> None:
            pass

    live_gs = LiveLikeGsUsbStreamBus()
    _tune_gs_usb_bus(live_gs)
    with MrrCanLink("0", interface="gs_usb", bus=live_gs, sw_profile="0771") as gs_link:
        dto, batches, _elapsed = gs_link._stream_on_ready(
            bytes(range(128)),
            0x00180000,
            count_in_bytes=True,
            first_ready_timeout=2.0,
            batch_timeout=2.0,
            label="flash_0x180000",
        )
    assert dto[:2] == b"\xff\x00"
    assert batches == 2
    assert len(live_gs.tx_times) == 16
    assert live_gs.zero_timeout_polls == 0


# ────────────────────────────── 3VD920790A SW 5210 FPK_E routing & Level-8 profile fallback ──────────────────────────────


def test_fpke_non_audi_5xxx_routes_to_4197_and_iterates_all_level8_templates_including_dpdu_bridge(
    monkeypatch: Any,
    tmp_path: Any,
) -> None:
    """SAIC-Škoda 3VD920790A SW 5210 (EV_DashBoardVDDMQBA0) routes to CanTp-ch9 profile 4197 first instead of Audi 5400,
    and unverified SW versions automatically iterate all 9 distinct Level-8 .bss stream templates both on direct CAN
    and over J533 gateway_burst (dpdu)."""
    from contitool.can import dpdu, fpke as fpke_can
    from contitool.i18n import set_lang
    from contitool.progress import OperationReporter
    from test_fpke import FakeFpkeBus

    # 1. Profile routing: non-Audi 10.25" FPK_E 5xxx -> 4197; Audi 5xxx & *920320* -> 5400 / 5320
    assert fpke_can.fpke_detect_sw_profile(f189="5210", f187="3VD920790A") == "4197"
    assert fpke_can.fpke_detect_sw_profile(f189="5180", f187="3V0920790D") == "4197"
    assert fpke_can.fpke_detect_sw_profile(f189="5210", f187="6F0920790A") == "4197"
    assert fpke_can.fpke_detect_sw_profile(f189="5400", f187="83A920700D") == "5400"
    assert fpke_can.fpke_detect_sw_profile(f189="5310", f187="83A920700D") == "5400"
    assert fpke_can.fpke_detect_sw_profile(f189="5320", f187="83A920700D") == "5320"
    assert fpke_can.fpke_detect_sw_profile(f189="5176", f187="3G0920320B") == "5400"

    def _setup_mock_dpdu_gateway(target_bus: FakeFpkeBus) -> dict[str, Any]:
        monkeypatch.setattr(dpdu, "open_session", lambda *a, **k: target_bus)
        monkeypatch.setattr(dpdu, "release_session", lambda *a, **k: None)
        state: dict[str, Any] = {"enters": 0, "exits": 0, "tables": [], "fired": 0}

        class ReloadableGatewayBridge:
            def __init__(self, *a: Any, burst_frames: Any = None, **kw: Any) -> None:
                _ = (a, kw)
                self.bus = target_bus
                self._table = burst_frames
                state["tables"].append(burst_frames)

            def __enter__(self) -> ReloadableGatewayBridge:
                state["enters"] += 1
                return self

            def __exit__(self, *a: Any) -> None:
                _ = a
                state["exits"] += 1

            def fire_burst(self, frames: Any) -> None:
                assert frames == self._table
                state["fired"] += 1
                for can_id, data in frames:
                    target_bus.send(can.Message(arbitration_id=can_id, data=data, is_extended_id=True))

        monkeypatch.setattr("contitool.can.bridge.j533_can_bridge", lambda *a, **kw: ReloadableGatewayBridge(*a, **kw))
        return state

    # 2. 3VD920790A SW 5210 matching 4197 .bss layout (with novel stack saved_return) succeeds on first J533 burst
    set_lang("ru")
    fake_3vd_4197 = FakeFpkeBus(sw_profile="4197")
    fake_3vd_4197.ident_map[0xF187] = b"3VD920790A "
    fake_3vd_4197.ident_map[0xF191] = b"3VD920790A "
    fake_3vd_4197.ident_map[0xF189] = b"5210"
    fake_3vd_4197.ident_map[0xF19E] = b"EV_DashBoardVDDMQBA0"
    fake_3vd_4197.ram[int(fake_3vd_4197.prof["saved_return"])] = b"\xde\xad\x09\x00"
    st_first = _setup_mock_dpdu_gateway(fake_3vd_4197)

    res_first = fpke_can.can_fpke_full_read(
        "VAS6154",
        interface="dpdu",
        session_dir=tmp_path / "3vd_4197_dpdu",
        wake_seconds=0.0,
        via_gateway=True,
        gateway_bridge=True,
        gateway_channel=0,
    )
    assert res_first["gateway_bridged"] is True
    assert res_first["officially_supported"] is False
    assert st_first["enters"] == 1 and st_first["exits"] == 1 and st_first["fired"] == 1
    assert st_first["tables"][0] == fpke_can.fpke_level8_frames("4197")
    assert (tmp_path / "3vd_4197_dpdu" / "Dflash.bin").read_bytes() == bytes(fake_3vd_4197.dflash)

    # 3. Unverified 3VD920790A SW 5210 whose .bss matches another template ("83a") rotates J533 bridge bursts & succeeds
    fake_3vd_alt = FakeFpkeBus(sw_profile="83a")
    fake_3vd_alt.ident_map[0xF187] = b"3VD920790A "
    fake_3vd_alt.ident_map[0xF191] = b"3VD920790A "
    fake_3vd_alt.ident_map[0xF189] = b"5210"
    fake_3vd_alt.ident_map[0xF19E] = b"EV_DashBoardVDDMQBA0"
    fake_3vd_alt.ram[int(fake_3vd_alt.prof["saved_return"])] = b"\xbe\xef\x09\x00"
    st_rot = _setup_mock_dpdu_gateway(fake_3vd_alt)
    info_logs: list[str] = []

    class InfoRecorder(OperationReporter):
        def info(self, message: str) -> None:
            info_logs.append(message)

    res_rot = fpke_can.can_fpke_full_read(
        "VAS6154",
        interface="dpdu",
        session_dir=tmp_path / "3vd_rot_dpdu",
        wake_seconds=0.0,
        via_gateway=True,
        gateway_bridge=True,
        gateway_channel=0,
        reporter=InfoRecorder(),
    )
    assert res_rot["gateway_bridged"] is True
    # Order for 5xxx non-Audi: 4197 -> 5400 -> 4320 -> 83a (4 bridge enters, all 4 cleanly exited)
    assert st_rot["enters"] == 4 and st_rot["exits"] == 4 and st_rot["fired"] == 4
    assert st_rot["tables"] == [
        fpke_can.fpke_level8_frames("4197"),
        fpke_can.fpke_level8_frames("5400"),
        fpke_can.fpke_level8_frames("4320"),
        fpke_can.fpke_level8_frames("83a"),
    ]
    assert any("5210" in m and "83A" in m for m in info_logs)
    assert (tmp_path / "3vd_rot_dpdu" / "Dflash.bin").read_bytes() == bytes(fake_3vd_alt.dflash)

    # 4. When no existing template unlocks UDS 0x23, all 9 distinct templates are tried once (no duplicate SHAs)
    class LockedUnverifiedBus(FakeFpkeBus):
        def _handle_uds(self, req: bytes) -> None:
            if req[0] == 0x23:
                self._push_uds_reply(b"\x7f\x23\x33")
                return
            super()._handle_uds(req)

    set_lang("en")
    locked_bus = LockedUnverifiedBus(sw_profile="4197")
    locked_bus.ident_map[0xF187] = b"3VD920790A "
    locked_bus.ident_map[0xF189] = b"5999"
    with pytest.raises(RuntimeError) as exc_info:
        fpke_can.can_fpke_full_read(
            "fake",
            interface="slcan",
            bus=locked_bus,
            session_dir=tmp_path / "3vd_locked",
            frame_delay=0.0,
            wake_seconds=0.0,
        )
    msg_err = str(exc_info.value)
    assert "3VD920790A" in msg_err and "5999" in msg_err
    assert locked_bus.ec_Count == 9 * 4  # 9 distinct templates x (3 EC arm + 1 disarm 0x06 frame)
    for expected_tpl in ("4197", "4320", "5400", "83A", "1703", "1701", "1651", "0640", "0510"):
        assert expected_tpl in msg_err



