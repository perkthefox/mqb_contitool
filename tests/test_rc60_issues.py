"""Regression tests for v2.3.0-rc58 / rc59 GitHub issues (#456-#465)."""

from __future__ import annotations

from collections import deque
import json
from pathlib import Path
import struct
from types import SimpleNamespace
from typing import Any
import zlib

import can
import pytest

from contitool.can import ars4b, ecus, fpke as fpke_can, j2534, kombi as kombi_can, ports
from contitool.can.transport import UdsNegativeResponse, _tune_gs_usb_bus
from contitool.core.kombi import EEL_KOMBI_0310_IDS, kombi_support_info
from contitool.i18n import set_lang, tr


# ────────────────────────────── #458: J2534 WOW64 & missing DLL handling ──────────────────────────────


def test_j2534_wow64_resolution_and_missing_or_frozen_dll_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#458: 32-bit System32 registry paths redirected to SysWOW64 detect 32-bit PE headers, missing DLLs
    are marked unusable in adapter discovery, and PyInstallerImportError never leaks misleading 'frozen' text."""
    win_dir = tmp_path / "WINDOWS"
    sys32 = win_dir / "system32"
    syswow = win_dir / "SysWOW64"
    sys32.mkdir(parents=True)
    syswow.mkdir(parents=True)

    # Craft a minimal 32-bit PE header (IMAGE_FILE_MACHINE_I386 = 0x014C) in SysWOW64\tcnptm32.dll
    pe_32 = bytearray(256)
    struct.pack_into("<I", pe_32, 0x3C, 0x80)
    pe_32[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", pe_32, 0x84, 0x014C)
    dll_wow = syswow / "tcnptm32.dll"
    dll_wow.write_bytes(bytes(pe_32))

    reg_sys32_path = str(sys32 / "tcnptm32.dll")
    resolved = j2534._resolve_wow64_dll_path(reg_sys32_path, wow64_32=True)
    assert Path(resolved) == dll_wow
    assert j2534.dll_bits(resolved) == 32

    dev_32 = j2534.J2534Device("CANtieCAR", "TieCAR", resolved, j2534.dll_bits(resolved), missing=False)
    dev_missing = j2534.J2534Device(
        "GhostPassThru",
        "Ghost",
        str(sys32 / "missing_pt32.dll"),
        None,
        missing=True,
    )
    assert dev_32.usable is False
    assert dev_missing.usable is False

    set_lang("en")
    monkeypatch.setattr(j2534, "discover_j2534", lambda: [dev_missing, dev_32])
    monkeypatch.setattr(ports, "discover_serial_ports", lambda: [])
    monkeypatch.setattr(ports, "discover_gs_usb", lambda: [])
    monkeypatch.setattr("contitool.can.dpdu.discover_dpdu", lambda: [])
    monkeypatch.setattr(can, "detect_available_configs", lambda interfaces=(): [])

    found = ports.discover_adapters()
    by_name = {a.title: a for a in found}
    assert "None-bit" not in by_name["GhostPassThru"].problem
    assert "missing" in by_name["GhostPassThru"].problem.lower()
    assert "32-bit" in by_name["CANtieCAR"].problem

    with pytest.raises(RuntimeError, match="not found"):
        j2534.resolve_device("GhostPassThru")
    with pytest.raises(RuntimeError, match="32-bit"):
        j2534.resolve_device("CANtieCAR")

    # Simulate PyInstaller's PyInstallerImportError (inherits directly from Exception, not OSError)
    class PyInstallerImportError(Exception):
        pass

    present_dll = tmp_path / "broken_dep.dll"
    pe_native = bytearray(256)
    struct.pack_into("<I", pe_native, 0x3C, 0x80)
    pe_native[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", pe_native, 0x84, 0x8664 if j2534._PY_BITS == 64 else 0x014C)
    present_dll.write_bytes(bytes(pe_native))

    def _raise_pyi(_path: str) -> Any:
        raise PyInstallerImportError(
            f"Failed to load dynlib/dll '{_path}'. "
            "Most likely this dynlib/dll was not found when the application was frozen."
        )

    monkeypatch.setattr(j2534.ctypes, "WinDLL", _raise_pyi, raising=False)
    with pytest.raises(RuntimeError) as exc_info:
        j2534._load_j2534_win_dll(str(present_dll))
    assert "when the application was frozen" not in str(exc_info.value)


# ────────────────────────────── #456 & #460: gs_usb echo drain, FC pacing, & VFBL 10 02 ──────────────────────────────


def test_gs_usb_echo_drain_keeps_pending_count_across_wire_delay_and_paces_isotp_cf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#456: _tune_gs_usb_bus must not reset pending_echoes to 0 when a 1 ms poll precedes wire echo arrival,
    and software ISO-TP over gs_usb must insert post-FC turnaround and inter-CF pacing when STmin == 0."""

    class DelayedEchoGsUsbBus:
        def __init__(self) -> None:
            self.gs_usb = object()
            self.wire_echoes: deque[can.Message] = deque()
            self.rx_queue: deque[can.Message] = deque()
            self.poll_calls = 0
            self.cf_in_block = 0

        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            _ = timeout
            self.wire_echoes.append(
                can.Message(
                    arbitration_id=msg.arbitration_id,
                    is_extended_id=msg.is_extended_id,
                    data=bytes(msg.data),
                    is_rx=False,
                )
            )
            # Respond to ISO-TP FirstFrame and every 15th ConsecutiveFrame on 0x757 with VFBL FC 30 0F 00 on 0x7C1
            raw = bytes(msg.data)
            if msg.arbitration_id == 0x757:
                pci = raw[0] & 0xF0
                if pci == 0x10:
                    self.cf_in_block = 0
                    self.rx_queue.append(
                        can.Message(
                            arbitration_id=0x7C1,
                            is_extended_id=False,
                            data=b"\x30\x0f\x00\x00\x00\x00\x00\x00",
                            is_rx=True,
                        )
                    )
                elif pci == 0x20:
                    self.cf_in_block += 1
                    if self.cf_in_block == 15:
                        self.cf_in_block = 0
                        self.rx_queue.append(
                            can.Message(
                                arbitration_id=0x7C1,
                                is_extended_id=False,
                                data=b"\x30\x0f\x00\x00\x00\x00\x00\x00",
                                is_rx=True,
                            )
                        )

        def _recv_internal(self, timeout: float | None) -> tuple[can.Message | None, bool]:
            self.poll_calls += 1
            # First 1 ms opportunistic drain poll sees None while frame is still on wire
            if timeout == 0.001 and self.poll_calls == 1:
                return None, False
            if self.wire_echoes:
                return self.wire_echoes.popleft(), False
            if self.rx_queue:
                return self.rx_queue.popleft(), False
            return None, False

        def recv(self, timeout: float | None = None) -> can.Message | None:
            msg, _ = self._recv_internal(timeout)
            return msg

        def shutdown(self) -> None:
            pass

    bus = DelayedEchoGsUsbBus()
    _tune_gs_usb_bus(bus)

    sleeps: list[float] = []
    monkeypatch.setattr("contitool.can.transport.time.sleep", lambda s: sleeps.append(float(s)))

    link = ars4b.Ars4bCanLink("0", interface="gs_usb", bus=bus)
    try:
        link.send_uds(bytes([0x36, 0x01]) + bytes(120))
    finally:
        link.close()

    # Post-FlowControl turnaround (0.45 ms) + 0.35 ms inter-CF sleeps were applied on gs_usb when STmin == 0
    assert 0.00045 in sleeps
    assert sleeps.count(0.00035) >= 15


def test_ars4b_flash_app_and_vfbl_xcp_never_send_1001_while_in_vfbl_1002(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#460: VFBL fn_00fb598a resets the MCU if UDS 10 01 is sent while ProgrammingSession 10 02 is active;
    can_ars4b_flash_app must queue NvM block 6 (forge_launch_gate) directly in 10 02 before 11 01."""
    from test_ars4b import _synthetic_profile_image

    monkeypatch.setattr("contitool.can.ars4b.time.sleep", lambda *_a: None)
    app_img = bytes(_synthetic_profile_image(ars4b.ARS4B_SW_PROFILES["0231"]))

    class FirmwareAccurateVfblLink:
        via_bridge = False
        in_fbl = False

        def __init__(self) -> None:
            self.in_prog_1002 = False
            self.xcp_alive = False
            self.launch_gate_forged = False
            self.reset_1101_sent = False

        def __enter__(self) -> FirmwareAccurateVfblLink:
            return self

        def __exit__(self, *exc: Any) -> None:
            return None

        def enter_vfbl(self, **_kw: Any) -> None:
            self.in_prog_1002 = True
            self.in_fbl = True
            self.xcp_alive = True

        def session(self, mode: int, **_kw: Any) -> bytes:
            if self.in_prog_1002 and mode == 0x01:
                # Exact VFBL fn_00fb598a behavior: 10 01 from 10 02 resets the MCU and drops XCP!
                self.in_prog_1002 = False
                self.xcp_alive = False
            return bytes([0x50, mode])

        def tester_present(self) -> None:
            pass

        def upload_flash_driver(self, *_a: Any, **_kw: Any) -> None:
            assert self.in_prog_1002

        def prepare_erase(self, **_kw: Any) -> None:
            assert self.xcp_alive

        def erase_segment(self) -> float:
            assert self.in_prog_1002
            return 1.0

        def blank_check(self, **_kw: Any) -> list[dict[str, Any]]:
            return [{"address": "0x00FC0000", "blank": True}]

        def program_image_uds(self, image: bytes, **_kw: Any) -> dict[str, Any]:
            assert self.in_prog_1002 and self.xcp_alive
            return {"mode": "uds", "bytes": len(image), "elapsed_sec": 1.0, "bytes_per_sec": float(len(image))}

        def xcp_connect(self) -> bytes:
            if not self.xcp_alive:
                raise TimeoutError("No CAN frame from 0x1BFEBA01 within 1.5s")
            return b"\xff\x00"

        def forge_launch_gate(self) -> None:
            assert self.in_prog_1002 and self.xcp_alive
            self.launch_gate_forged = True

        def uds(self, payload: bytes, expected_sid: int | None = None, **_kw: Any) -> bytes:
            _ = expected_sid
            if payload == b"\x11\x01":
                self.reset_1101_sent = True
                self.in_prog_1002 = False
                return b"\x51\x01"
            return b"\x7e\x00"

    vfbl_link = FirmwareAccurateVfblLink()
    monkeypatch.setattr(ars4b, "Ars4bCanLink", lambda *a, **k: vfbl_link)

    res = ars4b.can_ars4b_flash_app(
        "0",
        image=app_img,
        interface="gs_usb",
        session_dir=tmp_path / "flash_460",
        ensure_launch_gate=True,
    )
    assert res["launch_gate"] == "queued"
    assert vfbl_link.launch_gate_forged is True
    assert vfbl_link.reset_1101_sent is True


# ────────────────────────────── #461: Locked VFBL probe & slcan VFBL read fallback ──────────────────────────────


def test_ars4b_locked_vfbl_probe_raises_xcp_locked_instead_of_read_session_interrupted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#461: _vfbl_codeflash_present uses 6-byte SHORT_UPLOAD (0xF4) so a locked stock 0396 VFBL never latches
    _untagged_read_interrupted and masks Ars4bXcpLockedError with CanOperationError."""
    from test_ars4b import _synthetic_profile_image

    monkeypatch.setattr("contitool.can.ars4b.time.sleep", lambda *_a: None)
    app_img = bytes(_synthetic_profile_image(ars4b.ARS4B_SW_PROFILES["0231"]))

    class SilentXcpBus:
        def send(self, msg: can.Message, timeout: float | None = None) -> None:
            _ = (msg, timeout)

        def recv(self, timeout: float | None = None) -> can.Message | None:
            _ = timeout
            return None

        def shutdown(self) -> None:
            pass

    link = ars4b.Ars4bCanLink("COM3", interface="slcan", bus=SilentXcpBus())
    link.in_fbl = True
    link._sw_version = "0396"
    link.enter_vfbl = lambda **_kw: None  # type: ignore[method-assign]
    link.upload_flash_driver = lambda *_a, **_kw: None  # type: ignore[method-assign]
    link.uds = lambda payload, *_a, **_kw: b"\x51\x01" if payload == b"\x11\x01" else b"\x7e\x00"  # type: ignore[method-assign]
    link.xcp_connect = lambda **_kw: b"\xff\x00"  # type: ignore[method-assign]
    link.xcp_request = lambda *_a, **_kw: (_ for _ in ()).throw(TimeoutError("No CAN frame from 0x1BFEBA01"))  # type: ignore[method-assign]

    monkeypatch.setattr(ars4b, "_managed_ars4b_link", lambda *_a, **_kw: link)
    with pytest.raises(ars4b.Ars4bXcpLockedError):
        ars4b.can_ars4b_flash_app("COM3", image=app_img, interface="slcan")
    assert link._untagged_read_interrupted is False


def test_ars4b_read_app_on_slcan_falls_back_to_vfbl_and_resumes_from_checkpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#461: When Application XCP 240 B UPLOAD drops a frame under radar broadcast traffic on slcan,
    can_ars4b_read_app drains RX, enters silent VFBL XCP, and resumes from the saved checkpoint."""
    from test_ars4b import _synthetic_profile_image

    monkeypatch.setattr("contitool.can.ars4b.time.sleep", lambda *_a: None)
    stock = bytes(_synthetic_profile_image(ars4b.ARS4B_SW_PROFILES["0231"]))
    desc = ars4b.parse_descriptor(stock, offset=ars4b.ARS4B_APP_DESCRIPTOR_OFFSET)

    class BroadcastOverrunSlcanLink:
        via_gateway = False
        via_bridge = False
        in_fbl = False
        _untagged_read_interrupted = False

        def __init__(self) -> None:
            self.app_reads = 0
            self.entered_vfbl = False
            self.left_vfbl = False

        def __enter__(self) -> BroadcastOverrunSlcanLink:
            return self

        def __exit__(self, *exc: Any) -> None:
            return None

        def session(self, mode: int, **_kw: Any) -> bytes:
            return bytes([0x50, mode])

        def read_did(self, did: int, **_kw: Any) -> bytes:
            if did == 0xF186:
                return b"\x02" if self.in_fbl else b"\x01"
            return b""

        def login_app_level3(self) -> None:
            pass

        def enable_xcp_gate(self) -> None:
            pass

        def xcp_connect(self) -> bytes:
            return b"\xff\x00"

        def xcp_upload(self, address: int, count: int) -> bytes:
            rel = address - desc.base
            return stock[rel : rel + count]

        def enter_vfbl(self, **_kw: Any) -> None:
            self.entered_vfbl = True
            self.in_fbl = True

        def tester_present(self) -> None:
            pass

        def uds(self, payload: bytes, *_a: Any, **_kw: Any) -> bytes:
            if payload == b"\x11\x01":
                self.left_vfbl = True
                self.in_fbl = False
                return b"\x51\x01"
            return b"\x7e\x00"

        def read_memory(self, address: int, length: int, **_kw: Any) -> bytes:
            rel = address - desc.base
            if not self.in_fbl and length >= 4096:
                self.app_reads += 1
                if self.app_reads == 2:
                    self._untagged_read_interrupted = True
                    raise TimeoutError("UPLOAD: not enough data (224/240 B)")
            assert not self._untagged_read_interrupted
            return stock[rel : rel + length]

    fake_link = BroadcastOverrunSlcanLink()
    monkeypatch.setattr(ars4b, "Ars4bCanLink", lambda *a, **k: fake_link)

    res = ars4b.can_ars4b_read_app(
        "COM3",
        interface="slcan",
        session_dir=tmp_path / "slcan_461",
        with_dflash=False,
    )
    assert res["read_mode"] == "vfbl"
    assert res["crc32_ok"] is True
    assert fake_link.entered_vfbl is True and fake_link.left_vfbl is True
    assert (tmp_path / "slcan_461" / "app.bin").read_bytes() == stock


# ────────────────────────────── #459: Kombi SW 4191 EEL 0x0063 aux sub-block CRC ──────────────────────────────


def test_kombi_eel63_aux_slot3_crc_tolerated_on_live_backup_and_skipped_when_direct_mode0() -> None:
    """#459: Live Kombi SW 4191 clusters with non-CRC32 data in EEL 0x0063 slot 3 (+0x3E) must not fail
    live 2E FD E3 backup validation, while core FD11 (+0x02, +0x16, +0x2A) and offline virgin checks stay strict."""
    rec_63 = bytearray(b"\xff" * EEL_KOMBI_0310_IDS[0x0063])
    struct.pack_into("<H", rec_63, 0, len(rec_63))
    for off, payload in (
        (0x02, bytes(range(1, 16)) + b"\xff"),
        (0x16, bytes([0x11]) * 16),
        (0x2A, bytes([0x22]) * 16),
    ):
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        rec_63[off : off + 20] = payload + struct.pack("<I", crc)
    # Auxiliary slot 3 (+0x3E) carries factory bytes whose trailer does not match standard CRC-32 (#459)
    rec_63[0x3E : 0x3E + 20] = bytes.fromhex("33" * 16 + "ec5a202e")

    # Live read-back validation accepts valid core FD11 keys despite auxiliary +0x3E mismatch
    kombi_can._validate_eel63_subblock_crcs(bytes(rec_63), allow_unverified_aux=True)

    # Offline virgin restore validation remains strict on all 5 sub-blocks
    with pytest.raises(RuntimeError, match=r"\+0x3E"):
        kombi_can._validate_eel63_subblock_crcs(bytes(rec_63), allow_unverified_aux=False)

    # Corrupting SL 7 key (+0x2A) is ALWAYS rejected even with allow_unverified_aux=True
    bad_sl7 = bytearray(rec_63)
    bad_sl7[0x2A] ^= 0xFF
    with pytest.raises(RuntimeError, match=r"SL 7"):
        kombi_can._validate_eel63_subblock_crcs(bytes(bad_sl7), allow_unverified_aux=True)


# ────────────────────────────── #462: Bench LF coil wake-and-retry & OEM key wording ──────────────────────────────


def test_coil_session_1003_wakes_sleeping_solo_bench_cluster_and_oem_mode3_locales() -> None:
    """#462: _enter_coil_session_1003 wakes a sleeping solo-bench cluster via NM + 0x3C0 KL15 frames when the
    initial 10 03 times out, and Mode 3 no-UHF locale strings do not mislabel OEM keys as aftermarket."""
    events: list[str] = []

    class SleepingBenchClusterLink:
        via_gateway = False

        def __init__(self) -> None:
            self.awake = False

        def start_keepalive(self) -> None:
            events.append("keepalive")

        def send_frame(self, arb_id: int, data: bytes, *, extended: bool = False) -> None:
            _ = (data, extended)
            events.append(f"raw:0x{arb_id:X}")

        def send_kl15_frame(self, *, kl15: bool = True) -> None:
            if kl15:
                self.awake = True
                events.append("kl15_on")

        def drain_rx(self, *, quick: bool = True) -> None:
            _ = quick

        def request_uds(self, payload: bytes, expected_sid: int, *, timeout: float = 2.0) -> bytes:
            _ = (expected_sid, timeout)
            if payload == b"\x10\x03":
                events.append("1003")
                if not self.awake:
                    raise TimeoutError("No CAN frame from 0x77E within 2.0s")
                return b"\x50\x03\x00\x32\x01\xf4"
            raise AssertionError(f"Unexpected UDS request: {payload.hex()}")

    lnk = SleepingBenchClusterLink()
    fpke_can._enter_coil_session_1003(lnk)  # type: ignore[arg-type]
    assert events.count("1003") == 2
    assert "kl15_on" in events

    prev_lang = "en"
    try:
        for lang, banned in (("en", "aftermarket"), ("ru", "нештатный")):
            set_lang(lang)
            for key, kwargs in (
                ("can.fpke.own_locked_0x9911_key_registered_eel67", {"coil_id": "11223344"}),
                ("can.fpke.key_learned_via_lf_coil_own_0x9911_no_uhf", {"learned": 1, "rem": 0, "ids_str": "11223344"}),
                ("can.fpke.mode3_own_locked_0x9911_needs_direct_access", {"coil_id": "11223344"}),
            ):
                rendered = tr(key, **kwargs)
                assert banned not in rendered.lower()
                assert "0x006A" in rendered
    finally:
        set_lang(prev_lang)


# ────────────────────────────── #463 & #465: MQBA0 F187/F19E template & slcan J533 burst ──────────────────────────────


def test_fpke_read_sw_profile_reads_f187_on_17xx_and_uses_1102_reset_on_template_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#463 & #465: _read_sw_profile must not skip 22 F187 on SW 1703 even when fallback=='1703',
    _check_fpke_link_support seeds _last_ident_pn/_last_ident_odx from ident, and J533 bridge uploads
    burst_frames on slcan when bus is None."""
    queried_dids: list[int] = []

    class Fake6F0ClusterLink:
        _fallback_sw_profile = "1703"
        _eel_nvm_busy = False
        _last_ident_pn = ""
        _last_ident_sw = ""
        _last_ident_odx = ""

        def request_uds(self, payload: bytes, expected_sid: int, **_kw: Any) -> bytes:
            _ = expected_sid
            did = int.from_bytes(payload[1:3], "big")
            queried_dids.append(did)
            if did == 0xF189:
                return b"\x62\xf1\x891703"
            if did == 0xF187:
                return b"\x62\xf1\x876F0920790  "
            raise UdsNegativeResponse(0x22, 0x31, b"\x7f\x22\x31")

    fake_6f0 = Fake6F0ClusterLink()
    prof = fpke_can._read_sw_profile(fake_6f0)  # type: ignore[arg-type]
    assert prof == "1703"
    assert 0xF187 in queried_dids
    assert fake_6f0._last_ident_pn == "6F0920790"
    assert fpke_can._fpke_stream_template_profile(prof, fake_6f0._last_ident_pn) == "1701"
    assert fpke_can._fpke_stream_template_profile("1703", "", "EV_DashBoardVDDMQBA0") == "1701"
    assert fpke_can._fpke_stream_template_profile("1703", "5E0920790A", "EV_DashBoardVDDMQBAB") == "1703"

    # Also verify pre-seeded ident populates link._last_ident_pn / _last_ident_odx even before live DID reads
    seeded_link = SimpleNamespace(_last_ident_pn="", _last_ident_sw="", _last_ident_odx="", _support_warned=True)
    fpke_can._check_fpke_link_support(
        seeded_link,  # type: ignore[arg-type]
        ident=[
            {"did": "F187", "value": "6F0920790"},
            {"did": "F189", "value": "1703"},
            {"did": "F19E", "value": "EV_DashBoardVDDMQBA0"},
        ],
    )
    assert seeded_link._last_ident_pn == "6F0920790"
    assert seeded_link._last_ident_sw == "1703"
    assert seeded_link._last_ident_odx == "EV_DashBoardVDDMQBA0"

    # Verify _managed_fpke_session behind a J533 gateway with bus=None uploads burst_frames on slcan too (#463)
    from test_fpke import FakeFpkeBus

    fake_2g0 = FakeFpkeBus(sw_profile="1701")
    fake_2g0.ident_map[0xF187] = b"2G0920790A "
    fake_2g0.ident_map[0xF189] = b"1701"
    uploaded_bursts: list[Any] = []

    class FakeProbeLink:
        is_closed = False
        _last_ident_pn = ""
        _last_ident_sw = ""
        _last_ident_odx = ""
        _fallback_sw_profile = None

        def __init__(self, *a: Any, **kw: Any) -> None:
            self.bus = kw.get("bus") or fake_2g0
            self.via_gateway = bool(kw.get("via_gateway", False))
            self.sw_profile = kw.get("sw_profile")
            self.gateway_burst = None
            self.gateway_burst_profile = None

        def __enter__(self) -> FakeProbeLink:
            return self

        def __exit__(self, *exc: Any) -> None:
            self.close()

        def close(self) -> None:
            self.is_closed = True

        def request_uds(self, payload: bytes, expected_sid: int, **_kw: Any) -> bytes:
            _ = expected_sid
            if payload == b"\x22\xf1\x89":
                return b"\x62\xf1\x891701"
            if payload == b"\x22\xf1\x87":
                return b"\x62\xf1\x872G0920790A "
            if payload[:1] == b"\x23":
                raise UdsNegativeResponse(0x23, 0x33, b"\x7f\x23\x33")
            return b"\x50\x03\x00\x32\x01\xf4"

    class CapturingBridge:
        def __init__(self, *_a: Any, burst_frames: Any = None, **_kw: Any) -> None:
            uploaded_bursts.append(burst_frames)
            self.bus = fake_2g0

        def __enter__(self) -> CapturingBridge:
            return self

        def __exit__(self, *exc: Any) -> None:
            return None

        def fire_burst(self, frames: Any) -> None:
            assert frames == uploaded_bursts[-1]

    monkeypatch.setattr(fpke_can, "FpkeCanLink", FakeProbeLink)
    monkeypatch.setattr("contitool.can.bridge.j533_can_bridge", CapturingBridge)
    with fpke_can._managed_fpke_session(
        "COM7",
        interface="slcan",
        bus=None,
        via_gateway=True,
        gateway_bridge=True,
        gateway_channel=0,
        needs_level8=True,
        log_path=tmp_path / "can.jsonl",
    ) as (br_link, bridged):
        assert bridged is True
        assert br_link.gateway_burst is not None
        assert uploaded_bursts == [fpke_can.fpke_level8_frames("1701")]


# ────────────────────────────── #464 & #457: SPC560D 64 KB ELV summary & Kombi SW 2501 scan warning ──────────────────────────────


def test_elv_spc560d_reports_64kb_access_summary_and_kombi_sw2501_warns_sa1_0x23_blocked() -> None:
    """#464 & #457: SPC560D ELV (2Q0905861A SW 0021) displays 64 KB DFLASH in scan summaries,
    and 565920741B SW 2501 Kombi VDD clearly explains SA1 0x23 RAM lock during bus scan."""
    set_lang("en")
    spc_ident = [
        {"did": "F187", "value": "2Q0905861A"},
        {"did": "F189", "value": "0021"},
        {"did": "F197", "value": "ELV MQBA0"},
        {"did": "F19E", "value": "EV_ELVMarqMQBA0"},
    ]
    ecu_direct = ecus._build_slave_ecu(
        ecus.ECU_SPEC_BY_KIND["elv"],
        spc_ident,
        via_gateway=False,
        gateway_bridge_capable=False,
        interface="slcan",
        bus_injected=False,
        in_fbl=False,
    )
    assert "64 KB DFLASH" in ecu_direct.access_summary
    assert "32 KB" not in ecu_direct.access_summary

    ecu_gw_uds = ecus._build_slave_ecu(
        ecus.ECU_SPEC_BY_KIND["elv"],
        spc_ident,
        via_gateway=True,
        gateway_bridge_capable=False,
        interface="j2534",
        bus_injected=False,
        in_fbl=False,
    )
    assert "64 KB" in str(ecu_gw_uds.memory_unavailable_reason)

    set_lang("ru")
    sup_2501 = kombi_support_info(
        [
            {"did": "F187", "value": "565920741B"},
            {"did": "F189", "value": "2501"},
            {"did": "F19E", "value": "EV_DashBoardVDDMQBAB"},
        ]
    )
    assert sup_2501["verified"] is False
    assert "SA1" in str(sup_2501["warning"]) and "0x23" in str(sup_2501["warning"])
