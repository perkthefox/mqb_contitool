"""Terminal formatting, Unicode report renderers, and real-time CLI progress display."""

from __future__ import annotations

from collections.abc import Sequence
import os
import re
import sys
import time
from typing import TextIO

from contitool import __version__
from contitool.core.analyzer import (
    CflashSummary,
    DflashDatasetSummary,
    DflashSwapSummary,
    SlotState,
    UflashSummary,
    check_fec_dataset_support,
)
from contitool.core.fpke_image import FpkeUnlockLayout
from contitool.core.hw_extra import EepromSummary, OpbtSummary, format_chip_id, format_idcode
from contitool.core.constants import (
    AUTHOR_CREDIT,
    AUTHOR_DRIVE2_URL,
    AUTHOR_SITE_URL,
    AUTHOR_TG_URL,
    KNOWN_GATEWAY_FECS,
    MASTER_SLOT,
    SLAVE_SLOTS,
    STOCK_FBL_MODULUS,
    STOCK_SWAP_MODULUS,
    T20_BENCH_PINS,
    T8_MRR_BENCH_PINS,
)
from contitool.i18n import localized, tr
from contitool.progress import LogEntry, OperationReporter, ProgressSnapshot, StepSnapshot

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def visible_len(text: str) -> int:
    return len(strip_ansi(text))


def pad_ansi(text: str, width: int, align: str = "left") -> str:
    pad = max(0, width - len(strip_ansi(text)))
    if align == "right":
        return (" " * pad) + text
    if align == "center":
        left = pad // 2
        return (" " * left) + text + (" " * (pad - left))
    return text + (" " * pad)


class Style:
    """Lightweight ANSI color helper with clean plain-text fallback."""

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled
        if enabled and os.name == "nt":
            os.system("")

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def magenta(self, text: str) -> str:
        return self._wrap("35", text)

    def badge_ok(self, text: str) -> str:
        return self._wrap("1;32", f"✓ {text}")

    def badge_warn(self, text: str) -> str:
        return self._wrap("1;33", f"⚠ {text}")

    def badge_err(self, text: str) -> str:
        return self._wrap("1;31", f"✗ {text}")


def format_bytes_human(num_bytes: int | float) -> str:
    val = float(num_bytes)
    if val >= 1024 * 1024:
        return f"{val / (1024 * 1024):.2f} MB"
    if val >= 1024:
        return f"{val / 1024:.1f} KB"
    return f"{int(val)} B"


def format_eta(seconds: float | None) -> str:
    if seconds is None or seconds < 0:
        return "--:--"
    sec = int(round(seconds))
    mins, rem = divmod(sec, 60)
    if mins >= 60:
        hrs, mins = divmod(mins, 60)
        return f"{hrs:d}:{mins:02d}:{rem:02d}"
    return f"{mins:02d}:{rem:02d}"


class CliProgressDisplay:
    """Real-time terminal observer that renders step headers, logs, and a live progress bar."""

    def __init__(self, stream: TextIO | None = None, *, color: bool | None = None) -> None:
        self.stream = stream or sys.stderr
        is_tty = hasattr(self.stream, "isatty") and self.stream.isatty()
        if color is None:
            color = is_tty and ("NO_COLOR" not in os.environ)
        self.is_tty = is_tty
        self.style = Style(bool(color))
        self._bar_visible = False
        self._last_non_tty_pct = -10

    def _clear_bar_line(self) -> None:
        if self._bar_visible and self.is_tty:
            self.stream.write("\r\033[2K")
            self.stream.flush()
            self._bar_visible = False

    def on_step(self, snap: StepSnapshot) -> None:
        self._clear_bar_line()
        self._last_non_tty_pct = -10
        prefix = self.style.cyan(f"[{snap.index}/{snap.total}]")
        self.stream.write(f"\n{prefix} {self.style.bold(snap.title)}\n")
        self.stream.flush()

    def on_log(self, entry: LogEntry) -> None:
        if entry.level == "step":
            return
        self._clear_bar_line()
        ts = time.strftime("%H:%M:%S", time.localtime(entry.timestamp))
        st = self.style
        tag_map = {
            "info": st.cyan("INFO"),
            "success": st.green(" OK "),
            "warning": st.yellow("WARN"),
            "error": st.red("ERR "),
            "can": st.magenta("CAN "),
        }
        tag = tag_map.get(entry.level, st.dim("LOG "))
        self.stream.write(f"  {st.dim(ts)} [{tag}] {entry.message}\n")
        self.stream.flush()

    def on_progress(self, snap: ProgressSnapshot) -> None:
        pct = snap.percent
        if not self.is_tty:
            bucket = int(pct // 20) * 20
            if bucket > self._last_non_tty_pct and (bucket > 0 or pct >= 100.0):
                self._last_non_tty_pct = bucket
                self.stream.write(f"  ... {pct:5.1f}% ({snap.current:,}/{snap.total:,} {snap.unit})\n")
                self.stream.flush()
            return

        bar_w = 24
        filled = int(round((pct / 100.0) * bar_w))
        filled = max(0, min(bar_w, filled))
        bar = "█" * filled + "░" * (bar_w - filled)
        parts = [f"[{self.style.cyan(bar)}] {self.style.bold(f'{pct:5.1f}%')}"]
        if snap.unit in ("B", "bytes", "Б"):
            parts.append(f"{format_bytes_human(snap.current)} / {format_bytes_human(snap.total)}")
        elif snap.total > 1:
            parts.append(f"{snap.current}/{snap.total}")
        if snap.speed_bps > 0:
            parts.append(f"{snap.speed_bps / 1024.0:.1f} KB/s")
        if snap.eta_sec is not None:
            parts.append(f"ETA {format_eta(snap.eta_sec)}")
        if snap.detail:
            parts.append(self.style.dim(snap.detail[:34]))
        line = "  " + " • ".join(parts)
        self.stream.write("\r\033[2K" + line)
        self.stream.flush()
        self._bar_visible = True
        if pct >= 100.0:
            self.stream.write("\n")
            self.stream.flush()
            self._bar_visible = False

    def finish(self) -> None:
        if self._bar_visible and self.is_tty:
            self.stream.write("\n")
            self.stream.flush()
            self._bar_visible = False

    def create_reporter(self) -> OperationReporter:
        return OperationReporter(
            on_step=self.on_step,
            on_progress=self.on_progress,
            on_log=self.on_log,
        )


def format_startup_banner(style: Style) -> str:
    w = 96
    top = "╔" + ("═" * (w - 2)) + "╗"
    sep = "╟" + ("─" * (w - 2)) + "╢"
    bot = "╚" + ("═" * (w - 2)) + "╝"

    def _row(txt: str, align: str = "center") -> str:
        return f"║ {pad_ansi(txt, w - 4, align)} ║"

    lines = [
        style.cyan(top),
        _row(style.bold(f"ContiTool v{__version__} — Continental VAG MQB Gateway J533 (RH850/F1L)")),
        _row(f"{style.cyan(AUTHOR_CREDIT)}  •  {AUTHOR_SITE_URL}  •  {AUTHOR_TG_URL}"),
        style.cyan(sep),
        _row(
            style.yellow(
                tr("cli.formatting.free_community_research_tool_strictly_not_sale")
            )
        ),
        _row(
            style.dim(
                tr("cli.formatting.provided_as_without_warranty_any_kind_always")
            )
        ),
        _row(
            style.dim(
                tr("cli.formatting.if_you_do_not_know_why_you")
            )
        ),
        _row(
            style.dim(
                tr("cli.formatting.car_it_own_risk_problems_go_github")
            )
        ),
        style.cyan(bot),
    ]
    return "\n".join(lines)


def _rsa_label(mod: bytes, stock_mod: bytes) -> str:
    if not mod or len(mod) != 128:
        return "—"
    if mod == stock_mod:
        return f"STOCK VAG ({mod[:6].hex().upper()}…)"
    return f"CUSTOM ({mod[:8].hex().upper()}…)"


def format_cflash_report(summary: CflashSummary, style: Style | None = None, path_label: str = "") -> str:
    st = style or Style(False)
    crc_badge = (
        st.badge_ok(f"0x{summary.crc_stored:04X} == 0x{summary.crc_calc:04X}")
        if summary.crc_ok
        else st.badge_err(f"0x{summary.crc_stored:04X} != 0x{summary.crc_calc:04X}")
        if summary.crc_range_count
        else st.badge_err(tr("cli.formatting.no_crc_table_application_erased_unit_its"))
    )
    cp_map = {
        "STOCK": st.dim(tr("cli.formatting.stock_factory_kschutz_0x40")),
        "HYBRID": st.badge_ok(tr("cli.formatting.hybrid_selective_cp_trampoline")),
        "GLOBAL_PLAIN": st.badge_warn(tr("cli.formatting.global_plain_bench_0x10")),
    }
    hook_loc = f" @ 0x{summary.hook_vaddr:06X}" if summary.hook_vaddr is not None else ""
    cp_str = cp_map.get(summary.hook_mode, st.yellow(summary.hook_mode)) + hook_loc

    mask_str = (
        st.badge_ok(tr("cli.formatting.bypassed_empty_bank_retrofit_enabled"))
        if summary.mask_bypassed
        else st.dim(tr("cli.formatting.stock_95640_mask_check_active"))
    )
    eng_unlocked_all = (
        summary.eng_gate_unlocked and summary.ccp_blacklist_bypassed and summary.a167_branch_bypassed
    )
    eng_str = (
        st.badge_ok(tr("cli.formatting.unlocked_feature_0x80_81_83_ccp_ram"))
        if eng_unlocked_all
        else st.dim(tr("cli.formatting.stock_factory_locked"))
    )

    lines = [
        st.bold(tr("cli.formatting.codeflash_application_firmware")),
    ]
    if path_label:
        lines.append(f"  {tr("common.file")}:              {path_label}")
    if summary.sw_pn or summary.sw_ver:
        sw_meta = " • ".join(p for p in (summary.sw_ver, summary.system_name) if p)
        sw_tail = f"  ({sw_meta})" if sw_meta else ""
        lines.append(f"  {tr("cli.formatting.sw_part_ver")}:     {st.bold(summary.sw_pn or '—')}{sw_tail}")
    lines.extend(
        [
            f"  {tr("cli.formatting.part_number_hw")}:  {st.bold(summary.hw_pn or '—')}  ({summary.hw_ver or '—'})",
            f"  FAZIT:             {summary.fazit or '—'}",
            *([f"  IDCODE (0xAB00):   {format_idcode(summary.idcode)}"] if summary.idcode else []),
            f"  SHA-256:           {summary.sha256[:24]}…",
            f"  App CRC-16:        {crc_badge}",
            f"  {tr("cli.formatting.cp_mode_kschutz")}: {cp_str}",
            f"  {tr("cli.formatting.95640_eeprom_mask")}: {mask_str}",
            f"  {tr("cli.formatting.engineering_mode")}:  {eng_str}",
            f"  SWaP RSA-1024:     {_rsa_label(summary.swap_rsa_mod, STOCK_SWAP_MODULUS)}",
            f"  FBL ODX RSA-1024:  {_rsa_label(summary.fbl_rsa_mod, STOCK_FBL_MODULUS)}",
        ]
    )
    return "\n".join(lines)


def format_uflash_report(summary: UflashSummary, style: Style | None = None, path_label: str = "") -> str:
    st = style or Style(False)
    off_tag = f"+0x{summary.rsa_cmp_offset:04X}" if summary.rsa_cmp_offset is not None else "+0x342A"
    rsa_str = (
        st.badge_ok(tr("cli.formatting.engineering_rsa_free_fbl_off_tag_patched", off_tag=off_tag))
        if summary.rsa_bypassed
        else st.dim(tr("cli.formatting.stock_rsa_1024_check_active"))
    )
    lines = [
        st.bold(tr("cli.formatting.uflash_bootloader_32_kb_0x01000000")),
    ]
    if path_label:
        lines.append(f"  {tr("common.file")}:          {path_label}")
    lines.extend(
        [
            f"  {tr("cli.formatting.fbl_signature")}: {st.badge_ok('OK') if summary.signature_found else st.badge_warn('CUSTOM')}",
            f"  {tr("cli.formatting.rsa_status")}:    {rsa_str}",
            f"  SHA-256:       {summary.sha256}",
        ]
    )
    return "\n".join(lines)


def format_dflash_report(
    slots: list[SlotState],
    swap_summary: DflashSwapSummary | None = None,
    style: Style | None = None,
    path_label: str = "",
    dataset_summary: DflashDatasetSummary | None = None,
) -> str:
    st = style or Style(False)
    lines = [
        st.bold(
            tr("cli.formatting.dataflash_64_kb_12_component_protection_banks")
        ),
    ]
    if path_label:
        lines.append(f"  {tr("common.file")}: {path_label}")
    header = (
        f"  {'#':>2}  {'VAG':<4}  {'Offset':<8}  {tr("cli.formatting.state"):<14}  "
        f"{'CRC-32':<10}  {tr("cli.formatting.key_16_b_header"):<34}  {tr("cli.formatting.vag_ecu")}"
    )
    lines.append(st.dim(header))
    lines.append("  " + ("─" * 106))

    for s in slots:
        spec = s.spec
        ecu = spec.ecu_addr
        name = spec.short
        if s.kind == "PLAIN":
            st_col = st.green(pad_ansi("PLAIN (IKA)", 14))
        elif s.kind == "SHE":
            st_col = st.cyan(pad_ansi(tr("cli.formatting.she_stock"), 14))
        elif s.kind == "EMPTY":
            st_col = st.dim(pad_ansi("EMPTY (FF)", 14))
        else:
            st_col = st.yellow(pad_ansi(s.kind[:14], 14))

        crc_col = (
            st.dim("    —     ")
            if s.empty
            else (st.green(f"0x{s.crc_stored:08X}") if s.crc_ok else st.red(f"0x{s.crc_stored:08X}!"))
        )
        key_preview = s.first16_hex.upper() if not s.empty else ("—" * 16)
        lines.append(
            f"  {spec.slot:>2}  {ecu:<4}  0x{spec.off1:04X}    {st_col}  "
            f"{pad_ansi(crc_col, 10)}  {key_preview:<34}  {name}"
        )

    if dataset_summary is not None:
        lines.append("")
        lines.append(
            st.bold(
                tr("cli.formatting.zdc_parameterization_0x0000_0x303f_fec")
            )
        )
        valid_cnt = sum(1 for b in dataset_summary.blocks if b.crc_ok)
        pn_str = dataset_summary.dataset_pn or "—"
        ver_str = f" ({dataset_summary.dataset_ver})" if dataset_summary.dataset_ver else ""
        tag_str = f" [{dataset_summary.maingw_tag}]" if dataset_summary.maingw_tag else ""
        lines.append(f"  {tr("cli.formatting.dataset_f1a0_f1a1")}: {pn_str}{ver_str}{tag_str}")
        lines.append(
            f"  {tr("cli.formatting.valid_zdc_blocks")}:   {valid_cnt} / {len(dataset_summary.blocks)}"
        )
        sup_hex = ", ".join(f"0x{c:08X}" for c in dataset_summary.supported_fecs) or "—"
        lines.append(f"  {tr("cli.formatting.supported_fecs")}:   {sup_hex}")
        for blk in dataset_summary.blocks:
            bst = (
                st.dim("EMPTY")
                if blk.empty
                else (
                    st.green(f"OK {('[' + blk.version_tag + '] ') if blk.version_tag else ''}0x{blk.crc_stored:08X}")
                    if blk.crc_ok
                    else st.red(f"ERR 0x{blk.crc_stored:08X}")
                )
            )
            lines.append(f"    • ZDC #{blk.idx} @ 0x{blk.offset:04X} ({blk.size:>4} B)  {pad_ansi(bst, 24)}  {blk.label}")

    if swap_summary is not None:
        lines.append("")
        lines.append(
            st.bold(
                tr("cli.formatting.dataflash_swap_fec_vehicle_identity")
            )
        )
        lines.append(f"  VIN:               {swap_summary.vin or '—'}")
        lines.append(f"  VCRN (DID 0x3C0A): {swap_summary.vcrn.hex().upper() if swap_summary.vcrn else '—'}")
        lines.append(f"  SWaP RSA NvM 0x7C: {_rsa_label(swap_summary.swap_rsa_mod, STOCK_SWAP_MODULUS)}")
        lines.append(
            f"  {tr("cli.formatting.active_fscs")}:   "
            f"{len(swap_summary.active_fscs)} ({tr("cli.formatting.free_slots")}: {swap_summary.free_slots})"
        )
        for fsc in swap_summary.active_fscs:
            fec_names = KNOWN_GATEWAY_FECS.get(fsc.fec_code)
            desc = (localized(fec_names[0], fec_names[1])) if fec_names else "Custom FeC"
            kind_tag = "[Multi-FSC]" if fsc.factory_eol else "[RSA-FSC]"
            ds_badge = ""
            if dataset_summary is not None:
                sup = check_fec_dataset_support(dataset_summary, fsc.fec_code)
                ds_badge = (
                    f"  {st.badge_ok(tr("cli.formatting.dataset_ok"))}"
                    if sup.supported
                    else f"  {st.badge_warn('Unsupported Dataset')}"
                )
            lines.append(
                f"    • #{fsc.slot_idx:02d} @ 0x{fsc.dflash_off:04X}: FeC 0x{fsc.fec_code:08X} {kind_tag} ({desc}){ds_badge}"
            )
        if swap_summary.foreign_fscs:
            lines.append(
                f"  {tr("cli.formatting.foreign_vcrn_rejected_fscs")}: "
                f"{st.badge_warn(str(len(swap_summary.foreign_fscs)))}"
            )
            for fsc in swap_summary.foreign_fscs:
                fec_names = KNOWN_GATEWAY_FECS.get(fsc.fec_code)
                desc = (localized(fec_names[0], fec_names[1])) if fec_names else "Custom FeC"
                vin_tag = f", VIN={fsc.vin}" if fsc.vin else ""
                lines.append(
                    f"    • #{fsc.slot_idx:02d} @ 0x{fsc.dflash_off:04X}: FeC 0x{fsc.fec_code:08X} "
                    f"[VCRN={fsc.vcrn_hex.upper()}{vin_tag}] ({desc})"
                )

    return "\n".join(lines)


def format_opbt_report(summary: OpbtSummary, style: Style | None = None, path_label: str = "") -> str:
    st = style or Style(False)
    lines = [
        st.bold(
            tr("cli.formatting.rh850_f1l_option_bytes_opbt0_opbt8_extra")
        ),
    ]
    if path_label:
        lines.append(f"  {tr("common.file")}:           {path_label}")
    res_badge = (
        st.badge_ok("OK")
        if summary.reserved_bits_ok
        else st.badge_warn(tr("cli.formatting.non_standard_bits"))
    )
    jtag_badge = (
        st.badge_ok(tr("cli.formatting.enabled"))
        if summary.jtag_enabled
        else st.dim(tr("cli.formatting.disabled_jp0_gpio"))
    )
    if summary.icus_activated is None:
        icus_badge = st.dim(tr("cli.formatting.n_32_byte_dump_without_opbt8"))
    elif summary.icus_activated:
        icus_badge = st.badge_ok(tr("cli.formatting.active_icu_s_enabled"))
    else:
        icus_badge = st.badge_warn(tr("cli.formatting.not_activated_bit_31_1"))

    lines.append(
        f"  OPBT0:          0x{summary.opbt0:08X}  ({tr("cli.formatting.reserved_bits")}: {res_badge})"
    )
    if len(summary.words) >= 2:
        lines.append(
            f"  OPBT1:          0x{summary.words[1]:08X}  ({tr("cli.formatting.clock_pll_config")})"
        )
    lines.extend(
        [
            f"  OPBT8 (ICU-S):  {('0x' + format(summary.opbt8, '08X')) if summary.opbt8 is not None else '—'}  ({icus_badge})",
            f"  {tr("cli.formatting.jtag_lpd_debug")}: {jtag_badge}",
            *([f"  IDCODE (0xFF300050): {format_idcode(summary.idcode)}"] if summary.idcode else []),
            *([f"  CHIP ID (0xFFCD00E0): {format_chip_id(summary.chip_id, include_lot=True)}"] if summary.chip_id else []),
        ]
    )
    words_line = "  ".join(f"OPBT{i}=0x{w:08X}" for i, w in enumerate(summary.words))
    lines.append(f"  {tr("cli.formatting.opbt_words")}:     {st.dim(words_line)}")
    lines.append("  " + ("─" * 92))
    for fld in summary.fields:
        lines.append(f"  [{fld.bits:>5}] {fld.name:<14} = 0x{fld.raw_value:X}  — {fld.value_text}")
    return "\n".join(lines)


def format_eeprom_report(summary: EepromSummary, style: Style | None = None, path_label: str = "") -> str:
    st = style or Style(False)
    lines = [
        st.bold(
            tr("cli.formatting.external_spi_eeprom_st_m95640_8_kb")
        ),
    ]
    if path_label:
        lines.append(f"  {tr("common.file")}:                {path_label}")
    if summary.blank:
        lines.append(f"  {tr("common.state")}:           {st.badge_warn(tr("cli.formatting.blank_all_0xff"))}")
        return "\n".join(lines)

    crc_badge = (
        st.badge_ok(f"{summary.crc_ok_count} CRC OK")
        if summary.crc_bad_count == 0
        else st.badge_warn(f"{summary.crc_ok_count} OK / {summary.crc_bad_count} ERR")
    )
    tbl_src = (
        tr("common.cflash_nvm_table")
        if summary.from_cflash_table
        else tr("cli.formatting.standalone_tlv_scan")
    )
    lines.append(
        f"  {tr("cli.formatting.record_integrity")}: {crc_badge} "
        f"({tbl_src}, {tr("common.erased")}: {summary.erased_count})"
    )
    if summary.rdsr is not None:
        lines.append(
            f"  RDSR (0x05):         0x{summary.rdsr.raw:02X} "
            f"(BP={summary.rdsr.bp_bits}, SRWD={int(summary.rdsr.srwd)} — {summary.rdsr.protected_range})"
        )
    pn_sw = f"{summary.part_number or '—'}" + (f"  (SW {summary.sw_version})" if summary.sw_version else "")
    lines.extend(
        [
            f"  {tr("common.passport_nvm_0x00")}:    {st.bold(pn_sw)}",
            f"  ASAM / ODX:          {summary.asam_id or '—'}  •  {summary.odx_version or '—'}",
        ]
    )
    if summary.vin:
        lines.append(f"  VIN:                 {summary.vin}")
    if summary.prog_date or summary.prog_counter is not None:
        cnt = f" ({tr("cli.formatting.flash_counter")}: {summary.prog_counter})" if summary.prog_counter is not None else ""
        lines.append(f"  {tr("cli.formatting.programming_date")}: {summary.prog_date or '—'}{cnt}")
    if summary.workshop_hex:
        lines.append(f"  {tr("cli.formatting.workshop_code_f198")}: {summary.workshop_hex}")
    if summary.long_coding:
        lines.append(f"  {tr("cli.formatting.coding_did_0600")}:   {summary.long_coding.hex().upper()}")
    if summary.verbauliste:
        lines.append(f"  {tr("cli.formatting.install_list_04a3")}:  {summary.verbauliste.hex().upper()}")
    if summary.bem_capacity_ah is not None or summary.bem_vendor or summary.bem_serial:
        cap = f"{summary.bem_capacity_ah} Ah" if summary.bem_capacity_ah is not None else "—"
        lines.append(
            f"  {tr("cli.formatting.battery_bem_0x27")}: {cap}  •  "
            f"{summary.bem_vendor or '—'}  •  SN {summary.bem_serial or '—'}"
        )
    if summary.stored_dtcs:
        dtc_str = ", ".join(f"0x{code:06X} (0x{st_b:02X})" for code, st_b in summary.stored_dtcs[:8])
        if len(summary.stored_dtcs) > 8:
            dtc_str += f" (+{len(summary.stored_dtcs) - 8})"
        lines.append(f"  {tr("cli.formatting.stored_dtc_entries")}:  {dtc_str}")

    lines.append("")
    lines.append(
        st.bold(
            tr("cli.formatting.component_protection_engineering_flags_m95640_nvm")
        )
    )
    if summary.nvm_5e_present and summary.learned_cp_mask is not None:
        slot_labels = ", ".join(f"#{s.slot} {s.ecu_addr}" for s in summary.learned_cp_slots) or tr("common.none")
        m_lbl = (
            st.badge_ok(tr("common.learned"))
            if summary.master_cp_learned
            else st.dim(tr("cli.formatting.not_learned"))
        )
        sr_lbl = (
            st.badge_warn(tr("cli.formatting.active"))
            if summary.showroom_mode_active
            else st.dim(tr("cli.formatting.off"))
        )
        lines.append(
            f"  {tr("cli.formatting.learned_cp_mask")}:   0x{summary.learned_cp_mask:03X} "
            f"({len(summary.learned_cp_slots)}/12: {slot_labels})"
        )
        lines.append(
            f"  {tr("cli.formatting.master_cp_showroom")}: {m_lbl}  •  "
            f"Showroom: {sr_lbl} (cnt={summary.showroom_counter})"
        )
        if summary.eng_disable_mask is not None:
            f_str = (
                f"0x80={'ON' if summary.feat_80_enabled else 'OFF'}, "
                f"0x81={'ON' if summary.feat_81_enabled else 'OFF'}, "
                f"0x83={'ON' if summary.feat_83_enabled else 'OFF'}"
            )
            lines.append(
                f"  {tr("cli.formatting.engineering_mask")}:    0x{summary.eng_disable_mask:04X} ({f_str})"
            )
    else:
        lines.append(f"  NvM 0x5E:            {st.dim(tr("cli.formatting.not_found_erased"))}")
    return "\n".join(lines)


def format_fpke_derive_profile(
    layout: FpkeUnlockLayout,
    *,
    source: str,
    size: int,
    known: Sequence[tuple[str, int, int]],
) -> str:
    """Render the FPK_E Level-8 addresses derived from a CodeFlash image.

    `known` lists `(profile name, block_buffer, level_address)` of every bundled profile.
    """
    lines = [tr("cli.main.fpke_derive_profile_header", source=source, size=size)]
    buffer = layout.block_buffer
    if buffer is None:
        lines.append(tr("cli.main.fpke_derive_profile_block_buffer_not_found"))
    else:
        lines.append(
            tr(
                "cli.main.fpke_derive_profile_block_buffer",
                address=f"0x{buffer.address:08X}",
                code_address=f"0x{buffer.code_addr:06X}",
            )
        )
    candidates = layout.level_candidates
    if not candidates:
        lines.append(tr("cli.main.fpke_derive_profile_level_not_found"))
    else:
        best = candidates[0]
        lines.append(
            tr(
                "cli.main.fpke_derive_profile_level_address",
                address=f"0x{best.address:08X}",
                references=best.references,
                hot_address=f"0x{best.hot_address:08X}",
                hot_references=best.hot_references,
            )
        )
        if len(candidates) > 1:
            others = ", ".join(f"0x{c.address:08X}" for c in candidates[1:])
            lines.append(tr("cli.main.fpke_derive_profile_other_candidates", addresses=others))
    if buffer is not None:
        same = [(name, level) for name, buf, level in known if buf == buffer.address]
        if same:
            profiles = ", ".join(f"{name} (0x{level:08X})" for name, level in same)
            lines.append(tr("cli.main.fpke_derive_profile_known_profiles", profiles=profiles))
        else:
            lines.append(tr("cli.main.fpke_derive_profile_no_known_profiles"))
    lines.append(tr("cli.main.fpke_derive_profile_template_note"))
    return "\n".join(lines)


def format_banks_table(style: Style | None = None) -> str:
    st = style or Style(False)
    lines = [
        st.bold(
            tr("cli.formatting.reference_table_all_12_slave_cp_banks")
        ),
        st.dim(
            f"  {'#':>2}  {'VAG':<4}  {'NvM':<6}  {'Primary/Mirror':<15}  {'CP CAN TX / RX':<21}  {tr("cli.formatting.vag_ecu")}"
        ),
        "  " + ("─" * 102),
    ]
    for spec in (MASTER_SLOT, *SLAVE_SLOTS):
        can_pair = f"0x{spec.cp_tx:08X}/0x{spec.cp_rx:08X}" if spec.slot > 0 else "Master Key (NvM)"
        offs = f"0x{spec.off1:04X}/0x{spec.off2:04X}"
        lines.append(
            f"  {spec.slot:>2}  {spec.ecu_addr:<4}  0x{spec.nvm_id:02X}    "
            f"{offs:<15}  {can_pair:<21}  {spec.short} — {spec.details}"
        )
    return "\n".join(lines)


def format_guide_text(style: Style | None = None) -> str:
    st = style or Style(False)
    lines = [
        st.bold(
            tr("cli.formatting.contitool_quick_start_guide_beginner_bench")
        ),
        "",
        st.cyan(
            tr("cli.formatting.1_full_bench_programmer_replacement_over_can")
        ),
        tr("cli.formatting.contitool_reads_writes_all_gateway_flash_regions"),
        "",
        st.cyan(
            tr("cli.formatting.2_j533_t20_bench_wiring_diagnosis_can")
        ),
    ]
    for pin, sig, desc_ru, desc_en in T20_BENCH_PINS:
        desc = localized(desc_ru, desc_en)
        lines.append(f"   • Pin {pin:>2} ({sig:<12}) — {desc}")
    lines.extend(
        [
            st.yellow(
                tr("cli.formatting.mandatory_turn_adapters_terminator_fit_120_ohm")
            ),
            "",
            st.cyan(
                tr("cli.formatting.mrr_t8_bench_wiring_extended_can")
            ),
        ]
    )
    for pin, sig, desc_ru, desc_en in T8_MRR_BENCH_PINS:
        desc = localized(desc_ru, desc_en)
        lines.append(f"   • Pin {pin:>2} ({sig:<12}) — {desc}")
    lines.extend(
        [
            "",
            st.cyan(
                tr("cli.formatting.3_where_get_16_byte_plaintext_ika")
            ),
            tr("cli.formatting.option_donors_native_key_extract_16b_plaintext"),
            "",
            st.dim(f"{AUTHOR_CREDIT} • {AUTHOR_SITE_URL} • {AUTHOR_DRIVE2_URL} • {AUTHOR_TG_URL}"),
        ]
    )
    return "\n".join(lines)
