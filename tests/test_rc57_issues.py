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


def test_canhacker_keeps_serial_write_timeout_constant_across_single_and_batch_sends() -> None:
    """#434: pyserial reconfigures the Windows COM port (SetCommState) whenever write_timeout changes;
    normal send() and send_batch() calls must not toggle ser.write_timeout between 3.5 and 15.0."""
    bus = _bare_bus()
    reconfigs: list[float | None] = []

    class TrackingSerial:
        def __init__(self) -> None:
            self._wt: float | None = WRITE_TIMEOUT
            self.writes: list[bytes] = []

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
            return len(data)

        def close(self) -> None:
            pass

    bus.ser = TrackingSerial()
    bus.terminator = False
    bus._is_shutdown = False

    msg = can.Message(arbitration_id=0x710, is_extended_id=False, data=b"\x02\x10\x03\xaa\xaa\xaa\xaa\xaa")
    bus.send(msg, timeout=3.5)
    batch_msgs = [
        can.Message(arbitration_id=0x710, is_extended_id=False, data=b"\x21" + bytes(7)) for _ in range(40)
    ]
    bus.send_batch(batch_msgs, timeout=15.0)
    assert reconfigs == []

    # An explicit sub-3.5s caller timeout is still honored and restored lazily on the next standard send.
    bus.send_batch([can.Message(arbitration_id=0x710, is_extended_id=False, data=b"\x22" + bytes(7))], timeout=0.25)
    bus.send(msg, timeout=10.0)
    assert reconfigs == [0.25, WRITE_TIMEOUT]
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
