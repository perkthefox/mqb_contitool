"""Comprehensive tests for ZDC dataset parameterization, CAN ZDC/MFL/0x0600 workflows, GUI dialogs, and SWaP integration."""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import can  # noqa: E402
from PySide6.QtCore import QEventLoop, Qt, QTimer  # noqa: E402
import pytest  # noqa: E402

from contitool.can import (  # noqa: E402
    can_learn_mfl_button,
    can_read_gateway_coding,
    can_upload_zdc_datasets,
    can_write_gateway_coding,
)
from contitool.cli.main import main  # noqa: E402
from contitool.core import (  # noqa: E402
    FpaDataset,
    ROM_BEM_CATALOG,
    UNSUPPORTED_DATASET_WARNING,
    ZDC_UDS_UPLOAD_MAP,
    ZdcAutoParamConfig,
    analyze_dflash_datasets,
    analyze_dflash_swap,
    analyze_gateway_coding_consistency,
    apply_dflash_swap_fecs,
    apply_fpa_dataset,
    apply_mke_config,
    apply_ssa_config,
    apply_zdc_passport,
    build_fpa_preset_block,
    check_fec_dataset_support,
    erase_zdc_block,
    export_zdc_block,
    import_zdc_block,
    inject_bem_preset,
    inject_mke_preset,
    inject_ssa_preset,
    parameterize_dflash_for_fecs,
    parse_bem_block,
    parse_mke_block,
    parse_ssa_block,
    parse_zdc_passport,
    replace_bem_slot_from_rom,
    sync_gateway_coding_for_zdc,
    zdc_crc32_le,
)
from contitool.gui.app import create_window  # noqa: E402
from contitool.gui.dialogs.crypto import SwapActivateDialog  # noqa: E402
from contitool.gui.dialogs.zdc import (  # noqa: E402
    BemEditorDialog,
    FpaEditorDialog,
    MkeEditorDialog,
    SsaEditorDialog,
    ZdcPassportBlocksDialog,
)
from contitool.i18n import set_lang  # noqa: E402


# ═══════════════════════════════════════════════════════════════════════════════
# 1. Core ZDC Passport & Per-Block Operations
# ═══════════════════════════════════════════════════════════════════════════════


def test_zdc_passport_and_block_transplant_preserve_cp_and_swap(synth_dflash: bytes) -> None:
    pp0 = parse_zdc_passport(synth_dflash)
    assert pp0.empty and not pp0.crc_ok

    with pytest.raises(ValueError):
        apply_zdc_passport(synth_dflash, dataset_pn="V03935256AA", dataset_ver="0000")

    # Dirty pad bytes before applying passport -> clean_pads=True wipes pads to 0xFF
    dirty = bytearray(synth_dflash)
    dirty[0x0008:0x0010] = b"GARBAGE!"
    df1 = apply_zdc_passport(
        bytes(dirty),
        dataset_pn="V03935300AR",
        dataset_ver="0002",
        equip="PR-2H4",
        clean_pads=True,
    )
    pp1 = parse_zdc_passport(df1)
    assert pp1.crc_ok
    assert pp1.pads_clean
    assert pp1.dataset_pn == "V03935300AR"
    assert pp1.dataset_ver == "0002"
    assert pp1.equip_ascii == "PR-2H4"
    assert df1[0x3040:] == synth_dflash[0x3040:]

    # Build a donor DataFlash with MKE + FPA + BEM and transplant ONLY ZDC #4 into target
    donor = inject_mke_preset(synth_dflash, "86")
    donor = apply_fpa_dataset(donor, build_fpa_preset_block("awd_dcc"))
    donor = inject_bem_preset(donor, "2222")

    transplanted = import_zdc_block(df1, 4, donor, fix_crc=True)
    assert transplanted[0x3040:] == synth_dflash[0x3040:]
    assert export_zdc_block(transplanted, 4) == export_zdc_block(donor, 4)
    assert all(b == 0xFF for b in export_zdc_block(transplanted, 1))

    erased = erase_zdc_block(transplanted, 4)
    assert all(b == 0xFF for b in export_zdc_block(erased, 4))
    assert erased[0x3040:] == synth_dflash[0x3040:]


# ═══════════════════════════════════════════════════════════════════════════════
# 2. ZDC #1 (MKE), ZDC #2 (Start-Stop HMI), and ZDC #6 (BEM 21 ROM Alternators)
# ═══════════════════════════════════════════════════════════════════════════════


def test_mke_and_ssa_editors_roundtrip(synth_dflash: bytes) -> None:
    df = inject_mke_preset(synth_dflash, "86")
    mke = parse_mke_block(df)
    assert mke.crc_ok and mke.plausible
    assert (mke.speed_on_kmh, mke.speed_hyst_low_kmh, mke.speed_off_high_kmh) == (60, 5, 200)
    assert check_fec_dataset_support(df, 0x10000300).supported

    mke.speed_on_kmh = 70
    mke.speed_off_high_kmh = 210
    mke.full_rest_min = 12
    df2 = apply_mke_config(df, mke)
    mke2 = parse_mke_block(df2)
    assert mke2.crc_ok and mke2.plausible
    assert (mke2.speed_on_kmh, mke2.speed_off_high_kmh, mke2.full_rest_min) == (70, 210, 12)

    df_ssa = inject_ssa_preset(df2)
    ssa = parse_ssa_block(df_ssa)
    assert ssa.crc_ok and ssa.bap_output_mode == 1 and ssa.enabled_reasons_count > 50
    ssa.bap_output_mode = 3
    ssa.standstill_notice_delay_ms = 2500
    df_ssa2 = apply_ssa_config(df_ssa, ssa)
    ssa2 = parse_ssa_block(df_ssa2)
    assert ssa2.crc_ok and ssa2.bap_output_mode == 3 and ssa2.standstill_notice_delay_ms == 2500


def test_bem_21_rom_models_zero_diff_on_both_2222_and_0101(synth_dflash: bytes) -> None:
    for schema in ("2222", "0101"):
        df = inject_bem_preset(synth_dflash, schema)
        bem = parse_bem_block(df)
        assert bem.crc_ok and bem.version_tag == schema
        populated = [s for s in bem.slots if not s.empty]
        assert len(populated) == (3 if schema == "2222" else 4)
        max_stock_diff = 0 if schema == "2222" else 1
        for s in populated:
            assert s.matched_diff_bytes <= max_stock_diff, (
                f"Schema {schema} slot {s.slot_idx} had {s.matched_diff_bytes} diff bytes"
            )

        # Replace slot #7 with 250A Valeo (rom_idx=12) and verify 0-byte diff round-trip
        df_mod = replace_bem_slot_from_rom(df, 7, 12)
        bem_mod = parse_bem_block(df_mod)
        assert bem_mod.crc_ok
        assert not bem_mod.slots[7].empty
        assert bem_mod.slots[7].matched_rom_idx == 12
        assert bem_mod.slots[7].matched_diff_bytes == 0

        # Clear slot #7 back to FF..FF
        df_clr = replace_bem_slot_from_rom(df_mod, 7, None)
        assert parse_bem_block(df_clr).slots[7].empty
    assert len(ROM_BEM_CATALOG) == 21


# ═══════════════════════════════════════════════════════════════════════════════
# 3. ZDC #4 (FPA Profiles, Kl.15 Memory, Simultaneous MODE + MFL, Coding 0x0600)
# ═══════════════════════════════════════════════════════════════════════════════


def test_fpa_presets_kl15_memory_simultaneous_buttons_and_coding(synth_dflash: bytes) -> None:
    # 1. A preset keeps its own identity: the tag names a dataset (vehicle configuration), not a firmware schema,
    # so relabelling the PC00 donor as the gateway's JC00 would only hide that it is another vehicle's data
    jc_fpa = build_fpa_preset_block("fwd_dcc", target_schema="JC00")
    df_jc = apply_fpa_dataset(synth_dflash, jc_fpa)
    parsed_jc = FpaDataset.from_dflash(df_jc)
    assert parsed_jc.crc_ok and parsed_jc.schema_tag == "PC00" and parsed_jc.header_s005 == 0x0B

    # 2. 4Motion AWD preset ('NC00'): preserves 4Motion rotary knob (0x04) when enabling Console MODE + MFL simultaneously!
    awd = build_fpa_preset_block("awd_dcc")
    assert awd.has_4motion_rotary
    assert not check_fec_dataset_support(apply_fpa_dataset(synth_dflash, awd), 0x10001600).supported

    # Enable Race / Cupra (slot 6)
    awd.set_slot_enabled(6, True)
    df_race = apply_fpa_dataset(synth_dflash, awd)
    assert check_fec_dataset_support(df_race, 0x10001600).supported

    # Configure BOTH Console MODE + Steering-Wheel MFL (0x23 VIEW, custom M1/M2 toggle [2, 6])
    awd.configure_buttons(
        mode="both",
        mfl_keycode=0x23,
        console_ring=[5, 1, 2, 3, 6, 7],
        mfl_ring=[2, 6],
        decouple_dsg_lever=True,
        personalization_pso=True,
    )
    bcfg = awd.button_config()
    assert bcfg.mode == "both"
    assert bcfg.has_4motion_rotary  # 4Motion rotary preserved!
    assert bcfg.mfl_keycode == 0x23
    assert bcfg.needs_mfl_repair is False
    assert bcfg.console_ring == [5, 1, 2, 3, 6, 7]
    assert bcfg.mfl_ring == [2, 6]
    assert bcfg.decouple_dsg_lever is True
    assert bcfg.personalization_pso is True

    # Two-level Kl.15 memory (S029 + S075 powertrain nibbles)
    awd.set_kl15_persistence(persist_profiles=True, persist_powertrain=True)
    assert awd.all_active_profiles_persist_kl15 is True
    assert awd.powertrain_persists_kl15 is True

    # S031 target matrix & S033 Individual menu edits
    groups = awd.logical_groups()
    assert len(groups) >= 10
    first_lidx = groups[0][0]
    awd.set_target_mode(6, first_lidx, 6)
    awd.set_individual_mask(first_lidx, 0b0111110)
    assert awd.get_target_mode(6, first_lidx) == 6
    assert awd.get_individual_mask(first_lidx) == 0b0111110

    # Gateway 0x0600 coding consistency & sync (ROM 0x0001EF38: #6=B0, #4=B8, #2=B15, #1=B17, #3=B19, #5=B29)
    df_full = inject_ssa_preset(inject_mke_preset(inject_bem_preset(apply_fpa_dataset(synth_dflash, awd), "2222"), "86"))
    blank_coding = bytearray(30)
    blank_coding[19] = 0x01  # Reserve #3 bit set while ZDC #3 empty -> B200500 warning!
    blank_coding[29] = 0x01  # Reserve #5 bit set while ZDC #5 empty -> B200500 warning!
    rep_before = analyze_gateway_coding_consistency(df_full, bytes(blank_coding))
    assert rep_before.warnings

    synced_coding = sync_gateway_coding_for_zdc(df_full, bytes(blank_coding))
    rep_after = analyze_gateway_coding_consistency(df_full, synced_coding)
    assert not rep_after.warnings
    assert all(g.consistent for g in rep_after.master_gates)
    assert (synced_coding[0] & 1) == 1   # BEM ZDC #6
    assert (synced_coding[8] & 1) == 1   # FPA ZDC #4
    assert (synced_coding[15] & 1) == 1  # SSA ZDC #2
    assert (synced_coding[17] & 1) == 1  # MKE ZDC #1
    assert (synced_coding[19] & 1) == 0  # Reserve #3 cleared
    assert (synced_coding[29] & 1) == 0  # Reserve #5 cleared

    # Passive JC00 base clears Byte 8 Bit 0 so all gates stay 100% consistent
    df_passive = synth_dflash
    c_passive = sync_gateway_coding_for_zdc(df_passive, bytes([0x01] * 30))
    rep_passive = analyze_gateway_coding_consistency(df_passive, c_passive)
    assert not rep_passive.warnings
    assert all(g.consistent for g in rep_passive.master_gates)
    assert (c_passive[8] & 1) == 0


# ═══════════════════════════════════════════════════════════════════════════════
# 4. 1-Click SWaP <-> ZDC Auto-Parameterization
# ═══════════════════════════════════════════════════════════════════════════════


def test_one_click_swap_autoparameterization_eliminates_unsupported_warnings(synth_dflash: bytes) -> None:
    assert ZDC_UDS_UPLOAD_MAP == {
        0: (0x00000A00, 0x0080),
        1: (0x00000A80, 0x0100),
        2: (0x00002880, 0x0800),
        3: (0x00003080, 0x0400),
        4: (0x00000B80, 0x1100),
        5: (0x00003E00, 0x012E),
        6: (0x00001C80, 0x0C00),
    }
    wanted_fecs = [
        0x10000100,
        0x10000300,
        0x10001100,
        0x10001200,
        0x10001300,
        0x10001600,
        0x10001700,
        0x10001A00,
        0x10001B00,
    ]
    # Start from NC00 4Motion AWD+DCC so S028[10..12] hold 0x36, 0x3B, 0x3A rotary sub-profiles
    df_nc00 = apply_fpa_dataset(synth_dflash, build_fpa_preset_block("awd_dcc"))
    s028_rotary_before = bytes(FpaDataset.from_dflash(df_nc00).sec_bytes(28)[10:13])
    assert s028_rotary_before == bytes([0x36, 0x3B, 0x3A])
    assert not check_fec_dataset_support(df_nc00, 0x10001A00).supported
    assert not check_fec_dataset_support(df_nc00, 0x10001B00).supported

    cfg = ZdcAutoParamConfig(
        enabled=True,
        fpa_preset="surgical",
        button_mode="both",
        mfl_keycode=0x19,
        kl15_persist_profiles=True,
        kl15_persist_powertrain=True,
    )
    df_param, actions = parameterize_dflash_for_fecs(df_nc00, wanted_fecs, cfg)
    assert len(actions) >= 3
    # 4Motion rotary slots S028[10..12] MUST stay untouched while Inst1 S153[1..2] are enabled!
    fpa_after = FpaDataset.from_dflash(df_param)
    assert bytes(fpa_after.sec_bytes(28)[10:13]) == s028_rotary_before
    assert fpa_after.sec_bytes(153)[1] != 0 and fpa_after.sec_bytes(153)[2] != 0

    logs: list[str] = []
    from contitool.progress import OperationReporter

    rep = OperationReporter(on_log=lambda entry: logs.append(f"{entry.level}:{entry.message}"))
    df_final, summary = apply_dflash_swap_fecs(df_param, enable_fecs=wanted_fecs, reporter=rep)
    assert summary["unsupported_fecs"] == []
    assert not any(UNSUPPORTED_DATASET_WARNING in line for line in logs)
    for code in wanted_fecs:
        assert check_fec_dataset_support(df_final, code).supported


# ═══════════════════════════════════════════════════════════════════════════════
# 5. Mock ISO-TP UDS CAN Tests (ZDC Upload, MFL Button Learn, 0x0600 Coding)
# ═══════════════════════════════════════════════════════════════════════════════


class FakeZdcGateway:
    """ISO-TP single- & multi-frame mock J533 gateway matching real Continental RH850 UDS state machine."""

    def __init__(
        self,
        *,
        mfl_frames: list[bytes] | None = None,
        gra_frames: list[bytes] | None = None,
        force_crc_fail: bool = False,
    ) -> None:
        self.rx: list[bytes] = []
        self._tx_buf = bytearray()
        self._tx_expected = 0
        self.session = 0x01
        self.unlocked = False
        self.downloads: dict[int, bytearray] = {}
        self._cur_addr: int | None = None
        self._last_addr: int | None = None
        self._awaiting_check_memory = False
        self._passport_unlocked = False
        self._force_crc_fail = force_crc_fail
        self._cur_buf = bytearray()
        self._poll_count = 0
        self.dids: dict[int, bytes] = {
            0x0600: bytes(30),
        }
        self._mfl_frames = list(mfl_frames or [bytes(8)])
        self._gra_frames = list(gra_frames or [bytes.fromhex("AA01000000000000")])

    def _reply(self, payload: bytes) -> None:
        if len(payload) <= 7:
            self.rx.append(bytes([len(payload)]) + payload.ljust(7, b"\xaa"))
            return
        self.rx.append(bytes([0x10 | (len(payload) >> 8), len(payload) & 0xFF]) + payload[:6])
        for seq, off in enumerate(range(6, len(payload), 7), start=1):
            self.rx.append(bytes([0x20 | (seq & 0x0F)]) + payload[off : off + 7].ljust(7, b"\xaa"))

    def send(self, msg: can.Message, timeout: float | None = None) -> None:
        if msg.arbitration_id != 0x710:
            return
        d = bytes(msg.data)
        pci_type = d[0] >> 4
        if pci_type == 3:
            return  # FlowControl from tester
        if pci_type == 0:
            req = d[1 : 1 + (d[0] & 0x0F)]
            self._handle_uds(req)
        elif pci_type == 1:
            self._tx_expected = ((d[0] & 0x0F) << 8) | d[1]
            self._tx_buf = bytearray(d[2:8])
            self.rx.append(b"\x30\x00\x00\xaa\xaa\xaa\xaa\xaa")
        elif pci_type == 2:
            self._tx_buf.extend(d[1:8])
            if len(self._tx_buf) >= self._tx_expected:
                req = bytes(self._tx_buf[: self._tx_expected])
                self._tx_expected = 0
                self._handle_uds(req)

    def _handle_uds(self, req: bytes) -> None:
        sid = req[0]
        if sid == 0x10:
            self.session = req[1]
            self._reply(bytes([0x50, req[1], 0x00, 0x32, 0x01, 0xF4]))
        elif sid == 0x11:
            self._reply(bytes([0x51, req[1]]))
        elif sid == 0x27:
            if req[1] == 0x03:  # the login code is level 3; the gateway has no level 1 (7F 27 12)
                self._reply(b"\x67\x03\x12\x34\x56\x78")
            elif req[1] == 0x04:
                expected = (0x12345678 + 20103) & 0xFFFFFFFF
                if int.from_bytes(req[2:6], "big") == expected:
                    self.unlocked = True
                    self._reply(b"\x67\x04")
                else:
                    self._reply(b"\x7f\x27\x35")
            else:
                self._reply(b"\x7f\x27\x12")
        elif sid == 0x22:
            did = int.from_bytes(req[1:3], "big")
            if did == 0x1F07:
                frm = self._mfl_frames.pop(0) if len(self._mfl_frames) > 1 else self._mfl_frames[0]
                self._reply(b"\x62\x1f\x07" + frm)
            elif did == 0x1F19:
                frm = self._gra_frames.pop(0) if len(self._gra_frames) > 1 else self._gra_frames[0]
                self._reply(b"\x62\x1f\x19" + frm)
            elif did in self.dids:
                self._reply(b"\x62" + req[1:3] + self.dids[did])
            else:
                self._reply(b"\x7f\x22\x31")
        elif sid == 0x2E:
            did = int.from_bytes(req[1:3], "big")
            if did in (0xF1A0, 0xF1A1, 0xF1A4) and not self._passport_unlocked:
                self._reply(b"\x7f\x2e\x22")
                return
            self.dids[did] = req[3:]
            self._reply(b"\x6e" + req[1:3])
        elif sid == 0x34:
            assert self.session == 0x40 and self.unlocked
            if self._awaiting_check_memory:
                # Real J533 rejects back-to-back 0x34 without 0x02EF with NRC 0x22!
                self._reply(b"\x7f\x34\x22")
                return
            addr = int.from_bytes(req[3:7], "big")
            size = int.from_bytes(req[7:11], "big")
            if (addr, size) not in set(ZDC_UDS_UPLOAD_MAP.values()):
                self._reply(b"\x7f\x34\x70")
                return
            self._cur_addr = addr
            self._cur_buf = bytearray()
            self._reply(b"\x74\x20\x00\xfc")
        elif sid == 0x36:
            self._cur_buf.extend(req[2:])
            self._reply(bytes([0x76, req[1]]))
        elif sid == 0x37:
            assert self._cur_addr is not None
            self.downloads[self._cur_addr] = bytearray(self._cur_buf)
            self._last_addr = self._cur_addr
            self._cur_addr = None
            self._awaiting_check_memory = True
            self._reply(b"\x77")
        elif sid == 0x31:
            if req[:4] == bytes.fromhex("310102EF"):
                if not self._awaiting_check_memory or self._last_addr is None:
                    self._reply(b"\x7f\x31\x24")
                    return
                self._poll_count = 0
                self._awaiting_check_memory = False
                self._reply(bytes.fromhex("710102EF01"))
            elif req[:4] == bytes.fromhex("310302EF"):
                self._poll_count += 1
                if self._poll_count == 1:
                    self._reply(bytes.fromhex("710302EF01"))
                else:
                    assert self._last_addr is not None
                    buf = self.downloads[self._last_addr]
                    ok = (not self._force_crc_fail) and (
                        int.from_bytes(buf[-4:], "little") == zdc_crc32_le(buf[:-4])
                    )
                    if ok:
                        self._passport_unlocked = True
                    # Real Continental J533: 02 FF FF = CRC PASS, 02 00 00 = CRC FAIL
                    self._reply(bytes.fromhex("710302EF02FFFF" if ok else "710302EF020000"))

    def recv(self, timeout: float | None = None) -> can.Message | None:
        if self.rx:
            return can.Message(arbitration_id=0x77A, data=self.rx.pop(0), is_extended_id=False)
        return None

    def shutdown(self) -> None:
        pass


def test_can_upload_zdc_mfl_learn_and_gateway_coding(synth_dflash: bytes) -> None:
    df = inject_mke_preset(synth_dflash, "86")
    df = apply_fpa_dataset(df, build_fpa_preset_block("fwd_dcc"))
    df = apply_zdc_passport(df, dataset_pn="V03935256EE", dataset_ver="0003")

    gw = FakeZdcGateway()
    res = can_upload_zdc_datasets("fake", df, bus=gw)
    assert res["complete"] is True
    assert [b["idx"] for b in res["uploaded_blocks"]] == [1, 4]
    assert gw.downloads[ZDC_UDS_UPLOAD_MAP[1][0]] == export_zdc_block(df, 1)
    assert gw.downloads[ZDC_UDS_UPLOAD_MAP[4][0]] == export_zdc_block(df, 4)
    assert gw.dids[0xF1A0] == b"V03935256EE"
    assert gw.dids[0xF1A1] == b"0003"

    # Verify negative CRC check (71 03 02 EF 02 00 00 -> RuntimeError)
    gw_bad = FakeZdcGateway(force_crc_fail=True)
    with pytest.raises(RuntimeError, match="02EF"):
        can_upload_zdc_datasets("fake", df, bus=gw_bad)

    # MFL button live learn: idle (rolling GRA counter changes ignored!) -> Voice key 0x19 pressed
    gw_mfl = FakeZdcGateway(
        mfl_frames=[
            bytes.fromhex("0000000000000000"),  # baseline
            bytes.fromhex("0000000000000000"),  # poll 1 (idle)
            bytes.fromhex("0019000100000000"),  # poll 2 (Voice 0x19 pressed!)
        ],
        gra_frames=[
            bytes.fromhex("AA01000000000000"),  # baseline BZ=1
            bytes.fromhex("BB02000000000000"),  # poll 1 BZ=2, different CRC -> MUST NOT false-trigger!
            bytes.fromhex("CC03000000000000"),
        ],
    )
    learn_ok = can_learn_mfl_button("fake", bus=gw_mfl, timeout_s=2.0)
    assert learn_ok["captured"] is True
    assert learn_ok["keycode"] == 0x19
    assert learn_ok["gra_button_detected"] is False

    # GRA_Neu Travel Assist press detected cleanly when 0x1F07 stays 0x00 and 0x1F19 button byte changes
    gw_ta = FakeZdcGateway(
        mfl_frames=[bytes(8), bytes(8)],
        gra_frames=[
            bytes.fromhex("AA01000000000000"),
            bytes.fromhex("DD02100000000000"),  # byte 2 bit 4 (TA_Taste) set!
        ],
    )
    learn_ta = can_learn_mfl_button("fake", bus=gw_ta, timeout_s=2.0)
    assert learn_ta["captured"] is False
    assert learn_ta["gra_button_detected"] is True

    # Gateway 0x0600 Long Coding read + write + readback verification
    new_coding = bytes.fromhex("030100047F08" + "00" * 24)
    w_res = can_write_gateway_coding("fake", new_coding, bus=gw)
    assert w_res["coding"] == new_coding
    r_res = can_read_gateway_coding("fake", bus=gw)
    assert r_res["coding"] == new_coding


# ═══════════════════════════════════════════════════════════════════════════════
# 6. Headless GUI Tests (`Параметрирование` Page, 5 ZDC Dialogs, SWaP 1-Click)
# ═══════════════════════════════════════════════════════════════════════════════


def test_gui_parameterization_page_dialogs_and_swap_integration(
    synth_cflash: bytes,
    synth_dflash: bytes,
    synth_uflash: bytes,
    tmp_path: Path,
) -> None:
    set_lang("ru")
    app, win = create_window()
    try:
        folder = tmp_path / "ecu_zdc"
        folder.mkdir()
        (folder / "Cflash.bin").write_bytes(synth_cflash)
        (folder / "Dflash.bin").write_bytes(synth_dflash)
        (folder / "Uflash.bin").write_bytes(synth_uflash)

        win.open_folder(str(folder))
        app.processEvents()
        screen = win.ecu_screen
        assert "zdc" in screen.nav_rows
        assert screen.nav_rows["zdc"].lbl_name.text() == "Параметрирование"

        screen.select("zdc")
        app.processEvents()
        for btn_key in ("zdc_fpa", "zdc_mke", "zdc_ssa", "zdc_bem", "zdc_passport", "zdc_can_upload"):
            assert btn_key in screen.actions

        # Exercise all 5 ZDC dialogs headlessly
        for pkey in ("fwd", "fwd_dcc", "awd", "awd_dcc"):
            assert build_fpa_preset_block(pkey).detected_preset() == pkey
        assert not build_fpa_preset_block("fwd_dcc").slots()[3].selectable  # Offroad (slot 4) must stay OFF on 2WD+DCC
        assert build_fpa_preset_block("awd_dcc").slots()[3].selectable

        # 1) Empty dump: honest initial state (no fake pre-checked profiles)
        dlg_fpa = FpaEditorDialog(synth_dflash)
        assert dlg_fpa._unconfigured is True
        assert dlg_fpa.cmb_preset.currentData() == ""
        assert not dlg_fpa.btn_ok.isEnabled()
        for r in range(9):
            assert dlg_fpa.tbl_slots.item(r, 0).checkState() == Qt.CheckState.Unchecked
            assert dlg_fpa.tbl_slots.item(r, 2).text() == "Не в датасете"
        assert dlg_fpa.result_dflash() == synth_dflash

        # Toggling ignition memory auto-bootstraps preset and unlocks controls
        dlg_fpa.chk_kl15_profiles.setChecked(True)
        assert dlg_fpa._unconfigured is False
        assert dlg_fpa.btn_ok.isEnabled()
        dlg_fpa.chk_kl15_powertrain.setChecked(True)
        dlg_fpa._toggle_slot_row(5, 1)  # toggle Race/Cupra (slot 6) on configured dump
        assert dlg_fpa.tbl_slots.item(5, 0).checkState() == Qt.CheckState.Checked
        dlg_fpa.cmb_btn_mode.setCurrentIndex(dlg_fpa.cmb_btn_mode.findData("both"))
        dlg_fpa.ed_mfl_hex.setText("23")
        dlg_fpa.set_mfl_ring_slots([2, 3])
        df_after_fpa = dlg_fpa.result_dflash()
        dlg_fpa.close()
        fpa_chk = FpaDataset.from_dflash(df_after_fpa)
        assert fpa_chk.crc_ok and fpa_chk.all_active_profiles_persist_kl15 and fpa_chk.powertrain_persists_kl15
        assert fpa_chk.slots()[5].selectable  # slot 6 enabled via row click
        assert fpa_chk.button_config().mode == "both" and fpa_chk.button_config().mfl_keycode == 0x23
        assert fpa_chk.button_config().mfl_ring == [2, 3]

        # 2) Passive base JC00 dump (V03935293BA-style): 0 profiles on open, preserves JC00 when configured
        from contitool.core.zdc_templates import get_zdc_template_bytes

        passive_jc00 = FpaDataset(get_zdc_template_bytes("FPA_JC00_BASE"))
        s028_p = passive_jc00.sec_bytes(28)
        s028_p[2] = 0x14
        passive_jc00.set_sec_bytes(28, s028_p)
        passive_jc00.selectable_mask = 0x0001
        df_passive_jc00 = apply_fpa_dataset(synth_dflash, passive_jc00)
        assert FpaDataset.from_dflash(df_passive_jc00).is_passive_base
        assert FpaDataset.from_dflash(df_passive_jc00).schema_tag == "JC00"

        dlg_jc = FpaEditorDialog(df_passive_jc00)
        assert dlg_jc._unconfigured is True
        assert dlg_jc.cmb_preset.currentData() == ""
        assert not dlg_jc.btn_ok.isEnabled()
        for r in range(9):
            assert dlg_jc.tbl_slots.item(r, 0).checkState() == Qt.CheckState.Unchecked
            assert dlg_jc.tbl_slots.item(r, 2).text() == "Не в датасете"
        dlg_jc.cmb_preset.setCurrentIndex(dlg_jc.cmb_preset.findData("fwd_dcc"))
        assert dlg_jc._unconfigured is False
        assert dlg_jc.btn_ok.isEnabled()
        assert dlg_jc.tbl_slots.item(0, 0).checkState() == Qt.CheckState.Checked  # Comfort ON
        assert dlg_jc.tbl_slots.item(3, 0).checkState() == Qt.CheckState.Unchecked  # Offroad OFF on 2WD+DCC
        fpa_jc_saved = FpaDataset.from_dflash(dlg_jc.result_dflash())
        dlg_jc.close()
        assert fpa_jc_saved.crc_ok and not fpa_jc_saved.is_passive_base
        assert fpa_jc_saved.schema_tag == "PC00"  # the preset replaced the passive dataset, under its own tag
        assert {s.slot for s in fpa_jc_saved.slots() if s.selectable} == {1, 2, 3, 5, 7}

        # Re-open on populated dump: auto-detects chassis and keeps destructive reset panel collapsed
        dlg_fpa2 = FpaEditorDialog(df_after_fpa)
        assert dlg_fpa2._unconfigured is False
        assert not dlg_fpa2.pnl_reset_preset.isVisible()
        assert "DCC" in dlg_fpa2.lbl_detected_base.text()
        dlg_fpa2.close()

        dlg_mke = MkeEditorDialog(df_after_fpa)
        dlg_mke._spins["speed_on_kmh"].setValue(68)
        df_after_mke = dlg_mke.result_dflash()
        dlg_mke.close()
        assert parse_mke_block(df_after_mke).speed_on_kmh == 68

        dlg_ssa = SsaEditorDialog(df_after_mke)
        dlg_ssa.cmb_mode.setCurrentIndex(dlg_ssa.cmb_mode.findData(3))
        df_after_ssa = dlg_ssa.result_dflash()
        dlg_ssa.close()
        assert parse_ssa_block(df_after_ssa).bap_output_mode == 3

        dlg_bem = BemEditorDialog(df_after_ssa)
        dlg_bem.cmb_slot.setCurrentIndex(4)
        dlg_bem.cmb_rom.setCurrentIndex(dlg_bem.cmb_rom.findData(12))
        dlg_bem._assign_slot()
        df_after_bem = dlg_bem.result_dflash()
        dlg_bem.close()
        assert parse_bem_block(df_after_bem).slots[4].matched_rom_idx == 12

        dlg_pp = ZdcPassportBlocksDialog(df_after_bem)
        dlg_pp.ed_pn.setText("V03935999ZZ")
        dlg_pp.ed_ver.setText("0009")
        dlg_pp._on_accept()
        df_after_pp = dlg_pp.result_dflash()
        dlg_pp.close()
        assert parse_zdc_passport(df_after_pp).dataset_pn == "V03935999ZZ"

        # Exercise SwapActivateDialog 1-click auto-parameterization on empty ZDC DataFlash
        dlg_sw = SwapActivateDialog(analyze_dflash_swap(synth_dflash), analyze_dflash_datasets(synth_dflash))
        dlg_sw.show()
        dlg_sw.set_fec_checked(0x10000300, True)
        dlg_sw.set_fec_checked(0x10001600, True)
        app.processEvents()
        assert dlg_sw.warn_callout.isVisible()
        assert dlg_sw.param_frame.isVisible()
        ap_cfg = dlg_sw.auto_param_config()
        assert ap_cfg is not None and ap_cfg.enabled is True
        dlg_sw.close()

        screen._apply_swap_direct([0x10000300, 0x10001600], vin="", auto_param=ap_cfg)
        loop = QEventLoop()
        win.runner.operation_finished.connect(lambda *_: loop.quit())
        QTimer.singleShot(8000, loop.quit)
        loop.exec()
        app.processEvents()

        patched_df = win.ws.path("dflash").read_bytes()
        assert check_fec_dataset_support(patched_df, 0x10000300).supported
        assert check_fec_dataset_support(patched_df, 0x10001600).supported
    finally:
        set_lang("en")
        win.close()
        app.processEvents()


# ═══════════════════════════════════════════════════════════════════════════════
# 7. CLI Subcommands & Repository Hygiene Scan
# ═══════════════════════════════════════════════════════════════════════════════


def test_cli_parameterize_and_activate_swap_auto_parameterize(synth_dflash: bytes, tmp_path: Path) -> None:
    df_in = tmp_path / "Dflash_in.bin"
    df_p1 = tmp_path / "Dflash_param.bin"
    df_p2 = tmp_path / "Dflash_swap_auto.bin"
    blk4_bin = tmp_path / "zdc4.bin"
    df_in.write_bytes(synth_dflash)

    rc1 = main(
        [
            "-l",
            "en",
            "--no-color",
            "parameterize",
            "-i",
            str(df_in),
            "-o",
            str(df_p1),
            "--fpa-preset",
            "awd_dcc",
            "--enable-fpa-slots",
            "6",
            "--button-mode",
            "both",
            "--mfl-key",
            "0x19",
            "--kl15-profiles",
            "keep",
            "--kl15-powertrain",
            "keep",
            "--mke-preset",
            "86",
            "--ssa-preset",
            "4C",
            "--bem-preset",
            "2222",
            "--dataset-pn",
            "V03935256AR",
            "--dataset-ver",
            "0004",
        ]
    )
    assert rc1 == 0
    raw_p1 = df_p1.read_bytes()
    assert check_fec_dataset_support(raw_p1, 0x10001600).supported
    assert check_fec_dataset_support(raw_p1, 0x10000300).supported
    assert parse_zdc_passport(raw_p1).dataset_pn == "V03935256AR"

    rc_exp = main(["-l", "en", "--no-color", "parameterize", "-i", str(df_p1), "--export-block", f"4={blk4_bin}"])
    assert rc_exp == 0 and blk4_bin.stat().st_size == 4352

    rc2 = main(
        [
            "-l",
            "en",
            "--no-color",
            "activate-swap",
            "-i",
            str(df_in),
            "-o",
            str(df_p2),
            "--fec",
            "10000300",
            "10001600",
            "--auto-parameterize",
            "--button-mode",
            "both",
            "--kl15-memory",
            "--no-vin",
        ]
    )
    assert rc2 == 0
    raw_p2 = df_p2.read_bytes()
    assert check_fec_dataset_support(raw_p2, 0x10000300).supported
    assert check_fec_dataset_support(raw_p2, 0x10001600).supported


def test_live_can_work_never_runs_on_the_gui_thread(synth_dflash: bytes, monkeypatch) -> None:
    """Without a free runner the dialog refuses instead of talking to the adapter from the GUI thread."""
    from PySide6.QtWidgets import QMessageBox

    from contitool.gui.dialogs import zdc as zdc_dialogs

    set_lang("en")
    app, win = create_window()
    called: list[str] = []
    shown: list[str] = []
    monkeypatch.setattr(zdc_dialogs, "ensure_ready", lambda *_a: True)
    monkeypatch.setattr(zdc_dialogs, "can_read_gateway_coding", lambda *a, **k: called.append("read") or {})
    monkeypatch.setattr(QMessageBox, "information", lambda _p, _t, text, *a, **k: shown.append(text))
    dlg = zdc_dialogs.FpaEditorDialog(synth_dflash, win.conn, None, win)
    dlg._read_coding_live()
    assert called == [] and "Wait until" in shown[0]
    win.close()


def test_odis_parameterization_file_is_written_with_the_passport_it_belongs_to(synth_dflash: bytes) -> None:
    """ODIS hands out a vehicle's own dataset with its identity (ZDC_NAME / ZDC_VERSION) in one file.

    The importer writes the block where it lives (DataFlash 0x1340, not the ODX address 0x0B80) and stamps the
    passport from the same file. The payload below is made up, not a real vehicle's dataset.
    """
    import struct
    import zlib

    from contitool.core.zdc import (
        FpaDataset,
        OdisZdcFile,
        apply_odis_zdc_file,
        parse_odis_zdc_file,
        parse_zdc_passport,
    )

    from contitool.core.zdc import fpa_section_slice

    body = bytearray((b"QQ00" + bytes(range(1, 256)) * 18)[:4352])
    body[0x0346] = 0xBF  # S030 selectable mask, as a 4-profile dataset carries
    body[fpa_section_slice(28)] = bytes([0, 1, 2, 3, 4, 5, 0, 7, 0, 0, 0, 0, 0])
    struct.pack_into("<I", body, 0x10FC, zlib.crc32(bytes(body[:0x10FC])) & 0xFFFFFFFF)
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?><MESSAGE><RESULT><RESPONSE><DATA>'
        '<PARAMETER_DATA ZDC_VERSION="0002" LOGIN="20103" DIAGNOSTIC_ADDRESS="0x19" '
        'START_ADDRESS="0x0B80" DSD_TYPE="1" ZDC_NAME="V09999999ZZ">' + bytes(body).hex().upper()
        + "</PARAMETER_DATA></DATA></RESPONSE></RESULT></MESSAGE>"
    )

    parsed = parse_odis_zdc_file(xml)
    assert isinstance(parsed, OdisZdcFile)
    assert parsed.zdc_idx == 4 and parsed.start_address == 0x0B80  # the ODX address, not the DataFlash offset
    assert parsed.dataset_pn == "V09999999ZZ" and parsed.dataset_ver == "0002"
    assert parsed.header_tag == "QQ00" and len(parsed.payload) == 4352

    out = apply_odis_zdc_file(synth_dflash, parsed)
    # The block really goes to DataFlash 0x1340 — the only place a 4352-byte dataset lives
    assert out[0x1340:0x2440] == bytes(body)
    fpa = FpaDataset.from_dflash(out)
    assert fpa.crc_ok and fpa.schema_tag == "QQ00" and not fpa.is_passive_base
    # and the passport now names that very dataset, so the ECU's cross-check sees a real pairing
    pp = parse_zdc_passport(out)
    assert pp.dataset_pn == "V09999999ZZ" and pp.dataset_ver == "0002" and pp.crc_ok
    # nothing outside the block and the passport moved
    assert all(a == b for i, (a, b) in enumerate(zip(synth_dflash, out)) if not (0x1340 <= i < 0x2440 or i < 0x80))


def test_odis_parameterization_file_is_refused_when_it_does_not_fit_this_ecu() -> None:
    """A file for another ECU, another block or with a broken CRC must be refused, not half-written."""
    import struct
    import zlib

    from contitool.core.zdc import parse_odis_zdc_file

    good = bytearray(b"QQ00" + bytes(4348))
    struct.pack_into("<I", good, 0x10FC, zlib.crc32(bytes(good[:0x10FC])) & 0xFFFFFFFF)

    def _xml(**attrs: str) -> str:
        payload = attrs.pop("payload", bytes(good).hex())
        base = {"START_ADDRESS": "0x0B80", "DIAGNOSTIC_ADDRESS": "0x19", "ZDC_NAME": "V09999999ZZ",
                "ZDC_VERSION": "0001"}
        base.update(attrs)
        tags = " ".join(f'{k}="{v}"' for k, v in base.items())
        return f"<MESSAGE><PARAMETER_DATA {tags}>{payload}</PARAMETER_DATA></MESSAGE>"

    assert parse_odis_zdc_file(_xml()).zdc_idx == 4  # the control: this one is accepted

    with pytest.raises(ValueError, match="0x1A|gateway 0x19|шлюзу 0x19"):
        parse_odis_zdc_file(_xml(DIAGNOSTIC_ADDRESS="0x1A"))
    with pytest.raises(ValueError, match="ZDC|блок"):
        parse_odis_zdc_file(_xml(START_ADDRESS="0x1234"))
    with pytest.raises(ValueError, match="CRC"):
        bad = bytearray(good)
        bad[0x20] ^= 0xFF
        parse_odis_zdc_file(_xml(payload=bytes(bad).hex()))
    with pytest.raises(ValueError, match="ZDC_NAME"):
        parse_odis_zdc_file(_xml(ZDC_NAME=""))
    with pytest.raises(ValueError, match="PARAMETER_DATA"):
        parse_odis_zdc_file("<MESSAGE><RESULT/></MESSAGE>")


def test_the_cars_own_mode_button_and_rings_are_never_rewritten(synth_dflash: bytes) -> None:
    """A 4Motion MODE button (S036 input type 0x05, off-road ring on switch 0, on-road ring on switch 1) is the car's
    own: saving the editor used to wipe it and build a console button of ours, which killed MODE and the 4Motion
    modes (user report, 2026-11-09)."""
    from contitool.core.zdc import FpaDataset, build_fpa_preset_block, fpa_section_slice
    from contitool.core.zdc_templates import FPA_SHARED_SECTIONS

    fpa = build_fpa_preset_block("awd", existing_zdc4=bytes(synth_dflash[0x1340:0x2440]))
    # the stock layout from that car
    fpa.set_sec_bytes(36, bytes([0x05, 0, 0, 0, 0]))
    fpa.set_sec_bytes(37, bytes([0x04, 0, 0, 0, 0]))
    fpa.set_sec_bytes(38, bytes([0x01, 0, 0, 0, 0]))
    fpa.set_sec_bytes(39, bytes([0x03, 0, 0, 0, 0]))
    fpa.set_sec_bytes(40, bytes([0x00, 0xFF, 0xFF, 0xFF, 0xFF]))
    fpa.set_sec_bytes(41, bytes.fromhex("08050000e801000004020000090300000007000000000000" + "00" * 8))
    fpa.set_sec_bytes(42, bytes([0x01, 0x02, 0, 0]))
    fpa.set_sec_bytes(43, bytes([0x00, 0x02, 0xFF, 0xFF]))
    fpa.set_sec_u16_be(44, [0x0002, 0x0002, 0, 0])
    fpa.set_sec_bytes(45, bytes([0xFA, 0, 0, 0]))
    fpa.buf[fpa_section_slice(56)] = b"\x02"
    stock = FpaDataset(bytearray(fpa.buf))
    cfg = stock.button_config()
    assert cfg.mode == "console" and cfg.vehicle_mode_button and stock.has_4motion_rotary

    def save(f: FpaDataset, **over) -> FpaDataset:
        out = FpaDataset(bytearray(f.buf))
        kw = dict(mode=cfg.mode, mfl_keycode=cfg.mfl_keycode, console_ring=cfg.console_ring, mfl_ring=cfg.mfl_ring,
                  normal_led_off=cfg.normal_led_off, mib_popup=cfg.mib_popup)
        out.configure_buttons(**(kw | over))
        return out

    untouched = save(stock)
    assert [s for s in range(FPA_SHARED_SECTIONS) if stock.sec_bytes(s) != untouched.sec_bytes(s)] == []
    wheel = save(stock, mode="both", mfl_keycode=0x0C, mfl_ring=[5, 1, 2, 3, 7])
    for sec in (42, 45):
        assert wheel.sec_bytes(sec)[:2] == stock.sec_bytes(sec)[:2]  # switches 0 and 1 stay the car's
    assert wheel.sec_bytes(36)[:2] == bytes([0x05, 0xFD]) and wheel.sec_bytes(40)[:2] == bytes([0x00, 0x02])
    assert wheel._read_switch_ring(0) == [8, 0xE8, 4, 9] and wheel._read_switch_ring(1) == [5, 1, 2, 3, 7]
    assert wheel._read_switch_ring(2) == [5, 1, 2, 3, 7]


def test_the_s075_option_never_turns_sport_into_normal(synth_dflash: bytes) -> None:
    """S075 filters the modes passed to each system (firmware FUN_bba70). Remembering the profile must not touch it;
    switching the pass-through off puts back what the dump had, never a fixed Normal."""
    from contitool.core.zdc import FpaDataset, build_fpa_preset_block

    fpa = build_fpa_preset_block("fwd_dcc")
    loaded = FpaDataset(bytes(fpa.buf))
    s075 = bytes(fpa.sec_bytes(75))
    fpa.set_kl15_persistence(persist_profiles=True)
    assert bytes(fpa.sec_bytes(75)) == s075
    fpa.set_kl15_persistence(persist_powertrain=True)
    assert bytes(fpa.sec_bytes(75)) != s075
    fpa.set_kl15_persistence(persist_powertrain=False, original=loaded)
    assert bytes(fpa.sec_bytes(75)) == s075
    fpa.set_kl15_persistence(persist_powertrain=False)  # without the loaded dataset: nothing to put back, no change
    assert bytes(fpa.sec_bytes(75)) == s075


def test_the_knob_is_added_as_the_factory_tiguan_has_it(synth_dflash: bytes) -> None:
    """Input/switch layout of the 2019 Tiguan dataset OZ00: positional input (S036 5, type 4) on its own switch with
    ring Snow / on-road (0xE7 + menu switch) / Offroad / Offroad Individual, the menu switch without input (S045 0xFA);
    the button setup that runs after it keeps all of that, and the profiles need FeCs 1400/1800/1900."""
    from contitool.core.zdc import FpaDataset, apply_fpa_dataset, build_fpa_preset_block, fecs_required_by_dataset

    df = bytearray(synth_dflash)
    df[0x1340:0x2440] = build_fpa_preset_block("fwd").to_sealed_bytes()
    fpa = FpaDataset.from_dflash(bytes(df))
    assert not fpa.has_knob
    fpa.add_4motion_knob()
    assert fpa.has_knob and (fpa.sec_bytes(28)[8], fpa.sec_bytes(28)[9]) == (0x0A, 0x0B)
    k = next(i for i in range(5) if fpa.sec_bytes(37)[i] == 0x04)
    assert fpa.sec_bytes(36)[k] == 0x05
    knob_sw = fpa.sec_bytes(40)[k]
    menu_sw = next(sw for sw in range(4) if fpa.sec_bytes(45)[sw] == 0xFA)
    assert fpa._read_switch_ring(knob_sw) == [8, 0xE7 + menu_sw, 4, 9] and fpa.sec_bytes(45)[knob_sw] == 0x06
    assert 2 in fpa._read_switch_ring(menu_sw) and 4 not in fpa._read_switch_ring(menu_sw)
    before = bytes(fpa.buf)
    fpa.configure_buttons(mode="console")  # what the dialog does next: nothing of the knob may change
    for sec in (36, 37, 38, 39, 40, 41, 42, 43, 44, 45):
        assert fpa.sec_bytes(sec) == FpaDataset(before).sec_bytes(sec), sec
    out = apply_fpa_dataset(bytes(df), fpa)
    assert {0x10001400, 0x10001800, 0x10001900} <= set(fecs_required_by_dataset(out))
    fpa.add_4motion_knob()  # a second time changes nothing
    assert apply_fpa_dataset(bytes(df), fpa) == out


def test_switching_a_slot_off_and_on_keeps_its_id_and_knob_positions_stay(synth_dflash: bytes) -> None:
    from contitool.core.zdc import FpaDataset, build_fpa_preset_block

    fpa = build_fpa_preset_block("fwd_dcc")
    fpa.set_slot_enabled(5, True, profile_id=0x08)  # a non-default ID
    fpa.set_slot_enabled(5, False)
    fpa.set_slot_enabled(5, True)
    assert fpa.sec_bytes(28)[5] == 0x08
    fpa.add_4motion_knob()
    with pytest.raises(ValueError):
        fpa.set_slot_enabled(8, False)  # Snow is a knob position
    assert fpa.sec_bytes(28)[8] == 0x0A


def test_a_failed_knob_add_leaves_the_dataset_untouched(synth_dflash: bytes) -> None:
    from contitool.core.zdc import FpaDataset, build_fpa_preset_block

    fpa = build_fpa_preset_block("fwd_dcc")
    fpa.set_slot_enabled(8, True, profile_id=0x03)  # slot 8 taken by another profile
    before = bytes(fpa.buf)
    with pytest.raises(ValueError):
        fpa.add_4motion_knob()
    assert bytes(fpa.buf) == before
    with pytest.raises(ValueError):
        FpaDataset(b"\xff" * 4352).add_4motion_knob()  # no profiles at all: a clear refusal


def test_s075_off_puts_back_a_factory_filter_when_the_dump_already_passed_everything(synth_dflash: bytes) -> None:
    from contitool.core.zdc import FpaDataset, build_fpa_preset_block

    fpa = build_fpa_preset_block("fwd_dcc")
    factory = bytes(fpa.sec_bytes(75))
    fpa.set_kl15_persistence(persist_powertrain=True)
    loaded = FpaDataset(bytes(fpa.buf))  # a dump written by an older ContiTool with the pass-through on
    fpa.set_kl15_persistence(persist_powertrain=False, original=loaded)
    assert bytes(fpa.sec_bytes(75)) == factory


def test_fpa_sg_catalog_paco_big_endian_coding_and_dcc_slider_gui(synth_dflash: bytes) -> None:
    """Issue #24: FPA subsystem IDs match VAG CharismaFunctions, PaCo bits map big-endian across 0x0600 bytes 9..12
    (firmware bswap32 @ 0x65E30), and the Individual table exposes On/Off (bits 8/9) and 15-step DCC slider (0xFFFE)."""
    from contitool.core.zdc_templates import FPA_SG_CATALOG, FPA_TARGET_MODE_NAMES

    set_lang("en")
    assert "Engine" in FPA_SG_CATALOG[0x01][1]
    assert "Start-Stop" in FPA_SG_CATALOG[0x02][1]
    assert "Gearbox" in FPA_SG_CATALOG[0x03][1]
    assert "Power Steering" in FPA_SG_CATALOG[0x05][1]
    assert "DCC" in FPA_SG_CATALOG[0x07][1]
    assert "Climatronic" in FPA_SG_CATALOG[0x08][1]
    assert "ACC" in FPA_SG_CATALOG[0x09][1]
    assert "Soundaktor" in FPA_SG_CATALOG[0x0A][1]
    assert "AFS" in FPA_SG_CATALOG[0x0B][1]
    assert "Ambient" in FPA_SG_CATALOG[0x0C][1]
    assert "Pre-Tensioners" in FPA_SG_CATALOG[0x0E][1]
    assert "Freewheeling" in FPA_SG_CATALOG[0x12][1]
    assert "4Motion" in FPA_SG_CATALOG[0x17][1]
    assert "ESC" in FPA_SG_CATALOG[0x1C][1]
    assert "Exhaust Flap" in FPA_SG_CATALOG[0x23][1]
    assert "Engine Sound" in FPA_SG_CATALOG[0x24][1]
    assert "HDC" in FPA_SG_CATALOG[0x2C][1]
    assert "HHC" in FPA_SG_CATALOG[0x2D][1]
    assert "PDC" in FPA_SG_CATALOG[0x2E][1]
    assert "eBKV" in FPA_SG_CATALOG[0x36][1]
    assert FPA_TARGET_MODE_NAMES[8][1] == "On"
    assert FPA_TARGET_MODE_NAMES[9][1] == "Off"

    # Real 30-byte 0x0600 coding from issues #24/#26: bytes 9..12 = 00 00 58 1C -> bswap32 = 0x1C580000? No:
    # bswap32(0x1C580000 LE) = 0x0000581C -> active 1-based PaCo bits are 3, 4, 5, 12, 13, 15.
    coding = bytes.fromhex("020300047F085900FB0000581C0F00010001070000000000000000000000")
    df_awd = apply_fpa_dataset(synth_dflash, build_fpa_preset_block("awd_dcc"))
    rep = analyze_gateway_coding_consistency(df_awd, coding)
    by_sg = {p.sg_id: p for p in rep.paco_ecus}
    assert (by_sg[0x12].coding_byte, by_sg[0x12].coding_bit, by_sg[0x12].coding_enabled) == (12, 2, True)   # Freilauf (pbit 3)
    assert (by_sg[0x01].coding_byte, by_sg[0x01].coding_bit, by_sg[0x01].coding_enabled) == (12, 3, True)   # Engine (pbit 4)
    assert (by_sg[0x03].coding_byte, by_sg[0x03].coding_bit, by_sg[0x03].coding_enabled) == (12, 4, True)   # Gearbox (pbit 5)
    assert (by_sg[0x05].coding_byte, by_sg[0x05].coding_bit, by_sg[0x05].coding_enabled) == (11, 3, True)   # Steering (pbit 12)
    assert (by_sg[0x09].coding_byte, by_sg[0x09].coding_bit, by_sg[0x09].coding_enabled) == (11, 4, True)   # ACC (pbit 13)
    assert (by_sg[0x02].coding_byte, by_sg[0x02].coding_bit, by_sg[0x02].coding_enabled) == (11, 6, True)   # Start-Stop (pbit 15)
    assert (by_sg[0x07].coding_byte, by_sg[0x07].coding_bit, by_sg[0x07].coding_enabled) == (12, 7, False)  # DCC (pbit 8)
    assert (by_sg[0x08].coding_byte, by_sg[0x08].coding_bit, by_sg[0x08].coding_enabled) == (10, 1, False)  # Climatronic (pbit 18)
    assert (by_sg[0x17].coding_byte, by_sg[0x17].coding_bit, by_sg[0x17].coding_enabled) == (9, 0, False)   # Haldex (pbit 25)

    # Headless FpaEditorDialog check: PC00 15-step DCC slider (0xFFFE) & Engine Sound On/Off (0x0300)
    app, win = create_window()
    try:
        df_pc00 = apply_fpa_dataset(synth_dflash, build_fpa_preset_block("fwd_dcc"))
        dlg = FpaEditorDialog(df_pc00)
        dlg._rebuild_matrix_tabs()
        groups = dlg.fpa.logical_groups()
        dcc_row = next(r for r, (_li, fg, _n) in enumerate(groups) if fg == 0x07)
        snd_row = next(r for r, (_li, fg, _n) in enumerate(groups) if fg == 0x24)

        # DCC row in PC00 is 0xFFFE: Slider 1-15 (col 8) checked, discrete columns disabled
        assert dlg.tbl_s033.item(dcc_row, 8).checkState() == Qt.CheckState.Checked
        assert not (dlg.tbl_s033.item(dcc_row, 0).flags() & Qt.ItemFlag.ItemIsEnabled)
        cmb_dcc_comfort = dlg.tbl_s031.cellWidget(dcc_row, 0)
        assert "Step 3 (Comfort)" in cmb_dcc_comfort.currentText()

        # Engine Sound row in PC00 is 0x0300: On (col 6) and Off (col 7) checked
        assert dlg.tbl_s033.item(snd_row, 6).checkState() == Qt.CheckState.Checked
        assert dlg.tbl_s033.item(snd_row, 7).checkState() == Qt.CheckState.Checked

        # Toggling Slider 1-15 off switches DCC cleanly to 3-mode discrete (0x000E, Comfort=1/Normal=2/Sport=3)
        dlg.tbl_s033.item(dcc_row, 8).setCheckState(Qt.CheckState.Unchecked)
        dcc_lidx = groups[dcc_row][0]
        assert dlg.fpa.get_individual_mask(dcc_lidx) == 0x000E
        assert (dlg.fpa.get_target_mode(1, dcc_lidx), dlg.fpa.get_target_mode(2, dcc_lidx), dlg.fpa.get_target_mode(3, dcc_lidx)) == (1, 2, 3)

        # Toggling Slider 1-15 back on restores 0xFFFE and steps 3 / 8 / 13
        dlg.tbl_s033.item(dcc_row, 8).setCheckState(Qt.CheckState.Checked)
        assert dlg.fpa.get_individual_mask(dcc_lidx) == 0xFFFE
        assert (dlg.fpa.get_target_mode(1, dcc_lidx), dlg.fpa.get_target_mode(2, dcc_lidx), dlg.fpa.get_target_mode(3, dcc_lidx)) == (3, 8, 13)
        dlg.close()
    finally:
        win.close()
        app.processEvents()


def test_selective_zdc_upload_cflash_descriptor_map_and_7f3431_message(
    synth_cflash: bytes,
    synth_dflash: bytes,
    synth_uflash: bytes,
    tmp_path: Path,
) -> None:
    """Issue #26: editing only FPA (ZDC #4) uploads only ZDC #4 (never untouched SSA/MKE/BEM), reads custom ZDC UDS
    descriptors out of Cflash.bin when present, and explains 7F 34 31 clearly when a gateway rejects a block."""
    import struct

    from contitool.core.zdc import fecs_required_by_dataset, parse_cflash_zdc_upload_map

    set_lang("en")
    base_df = inject_ssa_preset(inject_mke_preset(inject_bem_preset(synth_dflash, "2222"), "86"))
    base_df = apply_zdc_passport(base_df, dataset_pn="V03935263PZ", dataset_ver="0001")
    edited_df = apply_fpa_dataset(base_df, build_fpa_preset_block("fwd_dcc"))

    app, win = create_window()
    try:
        folder = tmp_path / "issue26_ws"
        folder.mkdir()
        (folder / "Cflash.bin").write_bytes(synth_cflash)
        (folder / "Dflash.bin").write_bytes(base_df)
        (folder / "Uflash.bin").write_bytes(synth_uflash)
        win.open_folder(str(folder))
        app.processEvents()

        # Untouched standalone Dflash falls back to uploading all populated blocks
        assert win.ecu_screen._zdc_blocks_to_upload(base_df) == [1, 2, 6]

        # Simulate saving only FPA (ZDC #4) into ContiTool_edited/Dflash.bin
        edited_path = win.ws.edit_path("dflash")
        edited_path.parent.mkdir(parents=True, exist_ok=True)
        edited_path.write_bytes(edited_df)
        win.ws.commit("dflash", edited_path)

        blocks = win.ecu_screen._zdc_blocks_to_upload(edited_df)
        assert blocks == [4]  # ONLY ZDC #4 changed; untouched MKE (#1), SSA (#2), BEM (#6) are not re-uploaded
        req_fecs = fecs_required_by_dataset(edited_df, blocks=blocks)
        assert 0x10000300 not in req_fecs  # untouched MKE does not demand SWaP activation during an FPA-only upload
        assert 0x10001100 in req_fecs
    finally:
        win.close()
        app.processEvents()

    # Firmware descriptor table in Cflash.bin overrides ZDC #2 address (e.g. 0x2480 instead of 0x2880 on older ODX)
    custom_rows = [
        (0x00000A00, 0x0080, 1, 0x0080, 0x0080),
        (0x00000A80, 0x0100, 1, 0x0100, 0x0100),
        (0x00002480, 0x0800, 1, 0x0200, 0x0800),  # ZDC #2 SSA at 0x2480!
        (0x00002C80, 0x0400, 1, 0x0A00, 0x0400),
        (0x00000B80, 0x1100, 1, 0x1340, 0x1100),
        (0x00003E00, 0x012E, 1, 0x1200, 0x0140),
        (0x00001C80, 0x0800, 1, 0x2440, 0x0C00),
    ]
    fake_cf = bytearray(synth_cflash)
    tbl_bytes = b"".join(struct.pack("<IHHHH", *r) for r in custom_rows)
    fake_cf[0x01E500 : 0x01E500 + len(tbl_bytes)] = tbl_bytes
    parsed_map = parse_cflash_zdc_upload_map(bytes(fake_cf))
    assert parsed_map[2][:2] == (0x00002480, 0x0800)

    class OlderOdxGateway(FakeZdcGateway):
        def _handle_uds(self, req: bytes) -> None:
            if req[0] == 0x34:
                addr = int.from_bytes(req[3:7], "big")
                size = int.from_bytes(req[7:11], "big")
                if addr == 0x00002880:  # rejects 013026 SSA address with 7F 34 31, accepts 0x00002480!
                    self._reply(b"\x7f\x34\x31")
                    return
                if (addr, size) == (0x00002480, 0x0800):
                    self._cur_addr = addr
                    self._cur_buf = bytearray()
                    self._reply(b"\x74\x20\x00\xfc")
                    return
            super()._handle_uds(req)

    # Without Cflash.bin, 7F 34 31 produces an actionable error naming ZDC #2 and Write the whole DataFlash
    with pytest.raises(RuntimeError, match="ZDC #2.*7F 34 31.*Write the whole DataFlash"):
        can_upload_zdc_datasets("fake", base_df, blocks=[2], bus=OlderOdxGateway())

    # With Cflash.bin, ContiTool uses 0x00002480 from the ECU's own firmware table and succeeds!
    gw_old = OlderOdxGateway()
    res_ok = can_upload_zdc_datasets("fake", base_df, blocks=[2], cflash_bytes=bytes(fake_cf), bus=gw_old)
    assert res_ok["complete"] is True
    assert res_ok["uploaded_blocks"] == [{"idx": 2, "code": "SSA_REASONS", "uds_addr": "0x00002480", "size": 0x0800}]


def test_zdc_bom_neg_addr_empty_donor_knob_s030_console_ring_gra_and_all(synth_dflash: bytes) -> None:
    import struct
    import zlib

    from contitool.core import zdc as zdc_mod

    set_lang("en")
    assert "zdc_ver_ok" in zdc_mod.__all__
    assert "parse_cflash_zdc_upload_map" in zdc_mod.__all__

    # 1. BOM + leading whitespace in ODIS ZDC XML
    good = bytearray(b"QQ00" + bytes(4348))
    struct.pack_into("<I", good, 0x10FC, zlib.crc32(bytes(good[:0x10FC])) & 0xFFFFFFFF)
    xml_bom = (
        b"\xef\xbb\xbf  \r\n"
        b'<MESSAGE><PARAMETER_DATA START_ADDRESS="0x0B80" DIAGNOSTIC_ADDRESS="0x19" '
        b'ZDC_NAME="V09999999ZZ" ZDC_VERSION="0001">' + bytes(good).hex().encode() + b"</PARAMETER_DATA></MESSAGE>"
    )
    assert zdc_mod.parse_odis_zdc_file(xml_bom).zdc_idx == 4

    # 2. Unparseable / negative START_ADDRESS does not format as "0x-001"
    bad_addr_xml = (
        '<MESSAGE><PARAMETER_DATA START_ADDRESS="zz" DIAGNOSTIC_ADDRESS="0x19" '
        'ZDC_NAME="V09999999ZZ" ZDC_VERSION="0001">' + bytes(good).hex() + "</PARAMETER_DATA></MESSAGE>"
    )
    with pytest.raises(ValueError) as exc_info:
        zdc_mod.parse_odis_zdc_file(bad_addr_xml)
    assert "0x-001" not in str(exc_info.value) and "zz" in str(exc_info.value)

    # 3. Empty donor block with copy_donor_passport=True must not mutate target's passport
    target = apply_zdc_passport(synth_dflash, dataset_pn="V03935000AA", dataset_ver="0005")
    donor = apply_zdc_passport(synth_dflash, dataset_pn="V03935999ZZ", dataset_ver="0009")
    # ZDC #1 in donor is all 0xFF (empty)
    after_empty = import_zdc_block(target, 1, donor, copy_donor_passport=True)
    assert parse_zdc_passport(after_empty).dataset_pn == "V03935000AA"
    assert parse_zdc_passport(after_empty).dataset_ver == "0005"

    # 4. _add_4motion_knob sets S030 bits 4, 8, 9 for newly populated knob slots
    fpa_fwd = build_fpa_preset_block("fwd")
    assert (fpa_fwd.selectable_mask & ((1 << 4) | (1 << 8) | (1 << 9))) == 0
    fpa_fwd.add_4motion_knob()
    assert (fpa_fwd.selectable_mask & (1 << 4)) != 0
    assert (fpa_fwd.selectable_mask & (1 << 8)) != 0
    assert (fpa_fwd.selectable_mask & (1 << 9)) != 0

    # 5. button_config() returns empty console_ring when no console input is configured
    fpa_mfl = build_fpa_preset_block("fwd_dcc")
    fpa_mfl.configure_buttons(mode="mfl", mfl_keycode=0x19, mfl_ring=[2, 3])
    bcfg = fpa_mfl.button_config()
    assert bcfg.mode == "mfl" and bcfg.console_ring == [] and bcfg.mfl_ring == [2, 3]

    # 6. parameterize_dflash_for_fecs repairs corrupt-CRC ZDC #4 for GRA-only FeC 0x10000100
    corrupt_df = bytearray(synth_dflash)
    corrupt_df[0x1340:0x1344] = b"BAD!"  # non-empty but bad CRC-32
    repaired_df, actions = parameterize_dflash_for_fecs(bytes(corrupt_df), [0x10000100])
    assert check_fec_dataset_support(repaired_df, 0x10000100).supported
    assert any("JC00" in a for a in actions)


def test_fpa_mfl_button_firmware_and_factory_validation(synth_dflash: bytes) -> None:
    """Validate MFL steering-wheel button generation against J533 firmware 5366..5504 and factory datasets:
    - Every MFL input uses S038=0x01 (immediate press): FUN_c0864 (@ 0x000c088e) wipes held state on empty 20 ms MFL_01
      queue ticks (r9 == 0), so S038 & 0x02 never fires on real hardware.
    - Primary MFL button uses S036=0xFD + S057[0]=keycode; optional 2nd MFL code (e.g. Touch R 0x71) uses S036=0xFE + S057[1].
    - S039 (Loop) is always 0x03; S058 (MMI gate) is 0x00; S044 is 0x0042 for 1-profile direct jump (FUN_b4d52 @ 0x000b4dd8)
      and 0x0002 for >=2 cyclic rings.
    - 4Motion Active Control knob datasets (OZ00/J600/PF00) preserve Switch 1 (0xE8 on-road menu) even when shared with 0xFD.
    - Legacy/broken dumps from rc17 (S039=0x04/S058=0x02), rc18 (lone 0xFE), and rc19 (S038=0x03 + S018/S019) heal on save.
    """
    from PySide6.QtWidgets import QApplication
    from contitool.core.zdc import FpaDataset, apply_fpa_dataset, apply_zdc_passport, build_fpa_preset_block
    from contitool.core.zdc_templates import MFL_KEYCODE_PRESETS, get_zdc_template_bytes
    from contitool.gui.dialogs.zdc import FpaEditorDialog

    preset_codes = {code for code, _ru, _en in MFL_KEYCODE_PRESETS}
    assert {0x19, 0x23, 0x0C, 0x25, 0x70, 0x71, 0x21} <= preset_codes
    assert not ({0x2A, 0x2B, 0x74} & preset_codes)

    # 1. Single MFL button (S036=0xFD, S038=0x01, S039=0x03, S058=0x00), 1-slot S044=0x0042 vs >=2-slot S044=0x0002
    fpa = build_fpa_preset_block("fwd_dcc")
    reserve_before = bytes(fpa.buf[0x0EF7:0x10FC])
    fpa.configure_buttons(mode="both", mfl_keycode=0x25, mfl_ring=[5, 1, 2, 3, 7])
    assert fpa.sec_bytes(36)[:2] == bytes([0x01, 0xFD])
    assert fpa.sec_bytes(38)[:2] == bytes([0x01, 0x01])
    assert fpa.sec_bytes(39)[:2] == bytes([0x03, 0x03])
    assert fpa.sec_u16_be(44)[:2] == [0x0002, 0x0002]
    assert fpa.sec_bytes(57) == bytes([0x25, 0x00, 0x00])
    assert fpa.sec_bytes(58) == bytes([0x00, 0x00, 0x00])
    assert fpa.button_config().mfl_keycode == 0x25 and fpa.button_config().needs_mfl_repair is False

    # Touch R / dual-keycode configuration (PO00-style: 0xFD=0x70 cycles ring, 0xFE=0x71 jumps straight to Race [6])
    fpa.set_slot_enabled(6, True)
    fpa.configure_buttons(
        mode="both",
        mfl_keycode=0x70,
        console_ring=[5, 1, 2, 3, 6, 7],
        mfl_ring=[5, 1, 2, 3, 6, 7],
        mfl_second_keycode=0x71,
        mfl_second_ring=[6],
    )
    assert fpa.sec_bytes(36)[:3] == bytes([0x01, 0xFD, 0xFE])
    assert fpa.sec_bytes(38)[:3] == bytes([0x01, 0x01, 0x01])
    assert fpa.sec_bytes(39)[:3] == bytes([0x03, 0x03, 0x03])
    assert fpa.sec_bytes(57) == bytes([0x70, 0x71, 0x00])
    assert fpa.sec_bytes(58) == bytes([0x00, 0x00, 0x00])
    r_sw = fpa.sec_bytes(40)[2]
    assert fpa.sec_bytes(43)[r_sw] == 0x06
    assert fpa.sec_u16_be(44)[r_sw] == 0x0042  # 1-profile direct jump flag required by FUN_b4d52 @ 0x000b4dd8
    assert bytes(fpa.buf[0x0EF7:0x10FC]) == reserve_before
    bcfg_r = fpa.button_config()
    assert bcfg_r.mfl_keycode == 0x70 and bcfg_r.mfl_second_keycode == 0x71 and bcfg_r.mfl_second_ring == [6]

    # NC00 4Motion AWD (vehicle switches {1, 2}): 0xFD shares Switch 0 with Console MODE so 0xFE fits in Switch 3
    awd = build_fpa_preset_block("awd_dcc")
    awd.set_slot_enabled(6, True)
    awd.configure_buttons(
        mode="both",
        mfl_keycode=0x70,
        mfl_second_keycode=0x71,
        mfl_second_ring=[6],
    )
    assert awd.sec_bytes(36)[:4] == bytes([0x01, 0x04, 0xFD, 0xFE])
    assert awd.sec_bytes(40)[:4] == bytes([0x00, 0x01, 0x00, 0x03])
    assert awd.sec_u16_be(44)[3] == 0x0042

    # 2. Factory Tiguan 4Motion knob (OZ00 / PF00): default_cycle_ring & _vehicle_switches keep Switch 1 (0xE8) safe
    oz = FpaDataset(get_zdc_template_bytes("FPA_OZ00_4MOTION_AC"))
    assert oz.default_cycle_ring() == [5, 1, 2, 3, 7]
    assert oz.button_config().console_ring == [5, 1, 2, 3, 7]
    oz.configure_buttons(mode="both", mfl_keycode=0x25)
    assert oz.sec_bytes(36)[:2] == bytes([0x05, 0xFD])
    assert oz.sec_bytes(38)[:2] == bytes([0x01, 0x01])
    assert oz.sec_bytes(39)[:2] == bytes([0x03, 0x03])
    assert oz.sec_bytes(40)[:2] == bytes([0x00, 0x02])
    assert oz.sec_bytes(45)[:3] == bytes([0x06, 0xFA, 0x00])
    assert oz.sec_bytes(57) == bytes([0x25, 0x00, 0x00])
    assert oz.sec_bytes(58) == bytes([0x00, 0x00, 0x00])
    assert oz._read_switch_ring(0) == [8, 0xE8, 4, 9]
    assert oz._read_switch_ring(1) == [5, 1, 2, 3, 7]
    assert oz._read_switch_ring(2) == [5, 1, 2, 3, 7]

    # PF00-style knob + shared Switch 1 on 0xFD: disabling MFL buttons MUST NOT wipe Switch 1 (referenced via 0xE8)
    pf00_like = FpaDataset(get_zdc_template_bytes("FPA_OZ00_4MOTION_AC"))
    pf00_like.set_slot_enabled(6, True)
    pf00_like.set_sec_bytes(36, bytes([0x05, 0xFD, 0xFE, 0, 0]))
    pf00_like.set_sec_bytes(37, bytes([0x04, 0x01, 0x01, 0, 0]))
    pf00_like.set_sec_bytes(38, bytes([0x01, 0x01, 0x01, 0, 0]))
    pf00_like.set_sec_bytes(39, bytes([0x03, 0x03, 0x03, 0, 0]))
    pf00_like.set_sec_bytes(40, bytes([0x00, 0x01, 0x02, 0xFF, 0xFF]))
    pf00_like._write_switch_ring(2, [6])
    pf00_like.set_sec_bytes(43, bytes([0x00, 0x02, 0x06, 0xFF]))
    pf00_like.set_sec_u16_be(44, [0x0002, 0x0012, 0x0042, 0x0000])
    pf00_like.set_sec_bytes(57, bytes([0x70, 0x71, 0x00]))
    pf00_like.configure_buttons(mode="console")
    assert pf00_like._read_switch_ring(0) == [8, 0xE8, 4, 9]
    assert pf00_like._read_switch_ring(1) == [5, 1, 2, 3, 7]  # Switch 1 intact!
    assert pf00_like._read_switch_ring(2) == []

    # 3. GUI heals broken dumps from rc17 (S039=0x04 / S058=0x02), rc18 (lone 0xFE), and rc19 (S038=0x03 + S018=80/S019=255)
    _app = QApplication.instance() or QApplication([])
    rc19_dump = build_fpa_preset_block("fwd_dcc")
    rc19_dump.set_sec_bytes(18, bytes([80]))
    rc19_dump.set_sec_bytes(19, bytes([255]))
    rc19_dump.set_sec_bytes(36, bytes([0x01, 0xFD, 0, 0, 0]))
    rc19_dump.set_sec_bytes(37, bytes([0x01, 0x01, 0, 0, 0]))
    rc19_dump.set_sec_bytes(38, bytes([0x01, 0x03, 0, 0, 0]))  # broken timed hold on MFL
    rc19_dump.set_sec_bytes(39, bytes([0x03, 0x03, 0, 0, 0]))
    rc19_dump.set_sec_bytes(40, bytes([0x00, 0x01, 0xFF, 0xFF, 0xFF]))
    rc19_dump._write_switch_ring(1, [2, 3])
    rc19_dump.set_sec_bytes(43, bytes([0x02, 0x02, 0xFF, 0xFF]))
    rc19_dump.set_sec_u16_be(44, [0x0002, 0x0002, 0, 0])
    rc19_dump.set_sec_bytes(57, bytes([0x0C, 0x00, 0x00]))
    rc19_dump.set_sec_bytes(58, bytes([0x00, 0x00, 0x00]))
    assert rc19_dump.button_config().needs_mfl_repair is True
    dlg_rc19 = FpaEditorDialog(apply_zdc_passport(apply_fpa_dataset(synth_dflash, rc19_dump)))
    dlg_rc19._on_accept()
    healed_rc19 = FpaDataset.from_dflash(dlg_rc19.result_dflash())
    dlg_rc19.close()
    assert healed_rc19.sec_bytes(36)[:2] == bytes([0x01, 0xFD])
    assert healed_rc19.sec_bytes(38)[:2] == bytes([0x01, 0x01])
    assert healed_rc19.sec_bytes(18) == bytes([0x01])
    assert healed_rc19.sec_bytes(19) == bytes([0x14])
    assert healed_rc19.sec_bytes(57) == bytes([0x0C, 0x00, 0x00])
    assert healed_rc19.button_config().needs_mfl_repair is False

    # Heal rc17 (S039=0x04 / S058=0x02) and rc18 (lone 0xFE) dumps on save into S036=0xFD + S038=0x01
    rc18_dump = build_fpa_preset_block("fwd_dcc")
    rc18_dump.set_sec_bytes(36, bytes([0x01, 0xFE, 0, 0, 0]))
    rc18_dump.set_sec_bytes(37, bytes([0x01, 0x01, 0, 0, 0]))
    rc18_dump.set_sec_bytes(38, bytes([0x01, 0x01, 0, 0, 0]))
    rc18_dump.set_sec_bytes(39, bytes([0x03, 0x04, 0, 0, 0]))
    rc18_dump.set_sec_bytes(40, bytes([0x00, 0x01, 0xFF, 0xFF, 0xFF]))
    rc18_dump._write_switch_ring(1, [2, 3])
    rc18_dump.set_sec_bytes(43, bytes([0x02, 0x02, 0xFF, 0xFF]))
    rc18_dump.set_sec_u16_be(44, [0x0002, 0x0002, 0, 0])
    rc18_dump.set_sec_bytes(57, bytes([0x00, 0x23, 0x00]))
    rc18_dump.set_sec_bytes(58, bytes([0x00, 0x02, 0x00]))
    assert rc18_dump.button_config().needs_mfl_repair is True
    dlg_rc18 = FpaEditorDialog(apply_zdc_passport(apply_fpa_dataset(synth_dflash, rc18_dump)))
    dlg_rc18._on_accept()
    healed_rc18 = FpaDataset.from_dflash(dlg_rc18.result_dflash())
    dlg_rc18.close()
    assert healed_rc18.sec_bytes(36)[:2] == bytes([0x01, 0xFD])
    assert healed_rc18.sec_bytes(38)[:2] == bytes([0x01, 0x01])
    assert healed_rc18.sec_bytes(39)[:2] == bytes([0x03, 0x03])
    assert healed_rc18.sec_bytes(57) == bytes([0x23, 0x00, 0x00])
    assert healed_rc18.sec_bytes(58) == bytes([0x00, 0x00, 0x00])

    # Dual-MFL Golf R / Tiguan R style layout (0xFD=0x70 + 0xFE=0x71): non-button edit keeps both MFL inputs,
    # and GUI can also configure 0x70 + 0x71 directly on a fresh dump
    golf_r = build_fpa_preset_block("fwd_dcc")
    golf_r.set_slot_enabled(6, True)
    golf_r.set_sec_bytes(36, bytes([0x01, 0xFD, 0xFE, 0, 0]))
    golf_r.set_sec_bytes(37, bytes([0x01, 0x01, 0x01, 0, 0]))
    golf_r.set_sec_bytes(38, bytes([0x01, 0x01, 0x01, 0, 0]))
    golf_r.set_sec_bytes(39, bytes([0x03, 0x03, 0x03, 0, 0]))
    golf_r.set_sec_bytes(40, bytes([0x00, 0x00, 0x01, 0xFF, 0xFF]))
    golf_r._write_switch_ring(0, golf_r.default_cycle_ring())
    golf_r._write_switch_ring(1, [6])
    golf_r.set_sec_bytes(43, bytes([0x03, 0x06, 0xFF, 0xFF]))
    golf_r.set_sec_u16_be(44, [0x0002, 0x0042, 0, 0])
    golf_r.set_sec_bytes(45, bytes([0xFA, 0x00, 0x00, 0x00]))
    golf_r.set_sec_bytes(57, bytes([0x70, 0x71, 0x00]))
    golf_r.set_sec_bytes(58, bytes([0x00, 0x00, 0x00]))
    df_r = apply_zdc_passport(apply_fpa_dataset(synth_dflash, golf_r))
    dlg_r = FpaEditorDialog(df_r)
    assert dlg_r.chk_r_firm.isChecked() is True
    assert dlg_r.cmb_r_firm_slot.currentData() == 6
    dlg_r.chk_kl15_profiles.setChecked(True)
    dlg_r._on_accept()
    saved_r = FpaDataset.from_dflash(dlg_r.result_dflash())
    dlg_r.close()
    assert saved_r.sec_bytes(36) == bytes([0x01, 0xFD, 0xFE, 0, 0])
    assert saved_r.sec_bytes(57) == bytes([0x70, 0x71, 0x00])
    assert saved_r.all_active_profiles_persist_kl15 is True

    # Configuring 0x70 + firm 0x71 -> Race (6) from scratch in FpaEditorDialog auto-enables slot 6 & sets S044=0x0042
    dlg_new_r = FpaEditorDialog(apply_zdc_passport(apply_fpa_dataset(synth_dflash, build_fpa_preset_block("fwd_dcc"))))
    dlg_new_r.cmb_btn_mode.setCurrentIndex(dlg_new_r.cmb_btn_mode.findData("both"))
    dlg_new_r.cmb_mfl_preset.setCurrentIndex(dlg_new_r.cmb_mfl_preset.findData(0x70))
    assert not dlg_new_r.row_r_firm.isHidden()
    dlg_new_r.chk_r_firm.setChecked(True)
    dlg_new_r.cmb_r_firm_slot.setCurrentIndex(dlg_new_r.cmb_r_firm_slot.findData(6))
    dlg_new_r._on_accept()
    built_r = FpaDataset.from_dflash(dlg_new_r.result_dflash())
    dlg_new_r.close()
    assert built_r.slots()[5].selectable is True  # Race (slot 6) auto-enabled
    assert built_r.sec_bytes(36)[:3] == bytes([0x01, 0xFD, 0xFE])
    assert built_r.sec_bytes(38)[:3] == bytes([0x01, 0x01, 0x01])
    assert built_r.sec_bytes(57) == bytes([0x70, 0x71, 0x00])
    assert built_r.sec_u16_be(44)[built_r.sec_bytes(40)[2]] == 0x0042


def test_cli_parameterize_mfl_rejects_broken_hold_and_supports_dual_r_codes(synth_dflash: bytes, tmp_path) -> None:
    """CLI `parameterize` rejects unsupported `--mfl-long-press` / `--mfl-hold-ms` and supports `--mfl-second-key`."""
    from contitool.cli.main import main as cli_main
    from contitool.core.zdc import FpaDataset

    in_df = tmp_path / "in.bin"
    out_df = tmp_path / "out.bin"
    in_df.write_bytes(synth_dflash)

    # --mfl-long-press and --mfl-hold-ms are explicitly refused with a clear hardware explanation
    for bad_flags in (["--mfl-long-press"], ["--mfl-hold-ms", "800"], ["--mfl-long-press", "--mfl-hold-ms", "800"]):
        assert (
            cli_main(
                [
                    "parameterize",
                    "-i",
                    str(in_df),
                    "-o",
                    str(out_df),
                    "--fpa-preset",
                    "fwd_dcc",
                    "--button-mode",
                    "mfl",
                    *bad_flags,
                ]
            )
            != 0
        )

    # --mfl-second-key without --mfl-second-ring is refused
    assert (
        cli_main(
            [
                "parameterize",
                "-i",
                str(in_df),
                "-o",
                str(out_df),
                "--fpa-preset",
                "fwd_dcc",
                "--button-mode",
                "mfl",
                "--mfl-key",
                "0x70",
                "--mfl-second-key",
                "0x71",
            ]
        )
        != 0
    )

    # Valid Touch R dual-keycode setup writes 0xFD=0x70 + 0xFE=0x71, S038=0x01, S044=0x0042
    rc = cli_main(
        [
            "parameterize",
            "-i",
            str(in_df),
            "-o",
            str(out_df),
            "--fpa-preset",
            "fwd_dcc",
            "--enable-fpa-slots",
            "6",
            "--button-mode",
            "both",
            "--mfl-key",
            "0x70",
            "--mfl-second-key",
            "0x71",
            "--mfl-second-ring",
            "6",
        ]
    )
    assert rc == 0
    ds = FpaDataset.from_dflash(out_df.read_bytes())
    assert ds.sec_bytes(36)[:3] == bytes([0x01, 0xFD, 0xFE])
    assert ds.sec_bytes(38)[:3] == bytes([0x01, 0x01, 0x01])
    assert ds.sec_bytes(57) == bytes([0x70, 0x71, 0x00])
    assert ds.sec_u16_be(44)[ds.sec_bytes(40)[2]] == 0x0042
    assert ds.button_config().mfl_keycode == 0x70
    assert ds.button_config().mfl_second_keycode == 0x71
    assert ds.button_config().mfl_second_ring == [6]
