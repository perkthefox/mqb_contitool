"""Radar status and diagnostic trouble codes."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout

from contitool.core.ars4b import ars4b_describe_swap_table
from contitool.gui.ars4b.fields import build_swap_table, compact_section, kv_cell
from contitool.gui.ars4b.reports import protection_tone
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.fields import metric_strip
from contitool.gui.widgets.page import Callout, button, group_label, hint, status_readout
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


_CP_DTC_DISPLAY_CODES = frozenset({"U110100", "U110000", "U111400"})


def build_status_page(screen: Ars4bScreen, lay: QVBoxLayout) -> None:
    sec = compact_section(
        tr("ui.ars4b.diagnostics.13_acc_radar_passport_uds"),
        tr("ui.ars4b.diagnostics.uds_0x757_0x7c1_identification_dids_long_coding"),
    )
    sec.head.addWidget(status_readout("UDS 0x757 → 0x7C1", "info"))

    p = screen.session.passport
    if p:
        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(10)
        for col in range(3):
            grid.setColumnStretch(col, 1)
        cells = [
            (tr("ui.ars4b.diagnostics.sw_part_number_f187"), str(p.get("part_number") or "—")),
            (tr("ui.ars4b.diagnostics.hw_part_number_f191"), str(p.get("hw_part_number") or "—")),
            (
                tr("ui.ars4b.diagnostics.sw_hw_version_f189_f1a3"),
                f"{p.get('sw_version') or '—'} / {p.get('hw_version') or '—'}",
            ),
            (tr("ui.ars4b.diagnostics.system_name_f197"), str(p.get("system_name") or "—")),
            ("ASAM / ODX (F19E)", str(p.get("asam_odx") or "—")),
            ("FAZIT (F17C)", str(p.get("fazit") or "—")),
            ("VIN (F190)", str(p.get("vin") or "—")),
            (tr("ui.ars4b.diagnostics.long_coding_0600"), str(p.get("coding_hex") or "—")),
            (tr("ui.ars4b.diagnostics.mcu_platform"), "NXP S32R274 (PowerPC e200 VLE)"),
        ]
        for idx, (cap, val) in enumerate(cells):
            grid.addWidget(kv_cell(cap, val), idx // 3, idx % 3)
        sec.body.addLayout(grid)
    else:
        sec.body.addWidget(hint(tr("ui.ars4b.diagnostics.passport_has_not_been_read_yet")))

    btn_poll = screen._register_can_btn(
        button(tr("common.poll_radar"), "PrimaryBtn", slot=screen.action_read_status),
    )
    sec.add_footer(btn_poll)
    lay.addWidget(sec)

    if screen.session.status:
        st = screen.session.status
        cp_active = bool(st.get("cp_active"))
        cp_cnt = st.get("cp_counter")
        is_uds = st.get("state_source") == "uds" or bool(st.get("xcp_gate_locked"))
        is_vfbl_nvm = st.get("state_source") == "vfbl_nvm"
        if is_uds:
            vcrn_txt = str(st.get("vcrn_hex") or "—")
            items = [
                (
                    tr("ui.ars4b.diagnostics.component_protection"),
                    tr("ui.ars4b.diagnostics.active") if cp_active else tr("ui.ars4b.diagnostics.inactive"),
                    protection_tone(cp_active),
                ),
                (
                    "VCRN (0x3C0A)",
                    vcrn_txt,
                    "info" if vcrn_txt != "—" else "muted",
                ),
                (
                    tr("ui.ars4b.diagnostics.state_source"),
                    "UDS (22 3C00)",
                    "info",
                ),
                (
                    tr("ui.ars4b.diagnostics.xcp_gate_0x51cc"),
                    tr("ui.ars4b.diagnostics.locked_0x2345"),
                    "warn",
                ),
            ]
        elif is_vfbl_nvm:
            items = [
                (
                    tr("ui.ars4b.diagnostics.component_protection"),
                    "—"
                    if st.get("cp_active") is None
                    else (tr("ui.ars4b.diagnostics.active") if cp_active else tr("ui.ars4b.diagnostics.inactive")),
                    "muted" if st.get("cp_active") is None else protection_tone(cp_active),
                ),
                (
                    tr("ui.ars4b.diagnostics.cp_source_counter"),
                    str(st.get("cp_source_counter", "—")),
                    "info",
                ),
                (
                    tr("ui.ars4b.diagnostics.key_source"),
                    "VFBL NvM (CRC-16 OK)",
                    "ok",
                ),
                (
                    tr("ui.ars4b.diagnostics.xcp_gate_vfbl"),
                    tr("ui.ars4b.diagnostics.open_fbl"),
                    "ok",
                ),
            ]
        else:
            items = [
                (
                    tr("ui.ars4b.diagnostics.component_protection"),
                    tr("ui.ars4b.diagnostics.active") if cp_active else tr("ui.ars4b.diagnostics.inactive"),
                    protection_tone(cp_active),
                ),
                (
                    tr("ui.ars4b.diagnostics.cp_counter_ram_nvm"),
                    "—" if cp_cnt is None else f"{cp_cnt} / {st.get('cp_source_counter', '—')}",
                    protection_tone(cp_active) if cp_cnt is not None else "muted",
                ),
                (
                    tr("ui.ars4b.diagnostics.ika_invariant"),
                    "OK" if st.get("ram_layout_valid", True) else tr("ui.ars4b.diagnostics.mismatch"),
                    "ok" if st.get("ram_layout_valid", True) else "warn",
                ),
                (
                    tr("ui.ars4b.diagnostics.xcp_gate_0x51cc"),
                    tr("common.open"),
                    "ok",
                ),
            ]
        lay.addWidget(metric_strip(items))

        live_swap = ars4b_describe_swap_table(st.get("swap_table") or [])
        if live_swap:
            sw_title = (
                tr("ui.ars4b.diagnostics.radar_swap_fec_licenses_uds_0x3c00")
                if is_uds
                else tr("ui.ars4b.diagnostics.live_swap_fec_features_radar_ram")
            )
            sw_sub = (
                tr("ui.ars4b.diagnostics.standard_4_group_mqb_fec_fs_id")
                if is_uds
                else tr("ui.ars4b.diagnostics.4_group_mqb_fec_license_table_0x401556f8")
            )
            sec_sw = compact_section(sw_title, sw_sub)
            sec_sw.body.addWidget(build_swap_table(live_swap))
            lay.addWidget(sec_sw)

    if screen.session.gate_error:
        gate_box = Callout("warn")
        gate_box.label.setText(
            tr("ui.ars4b.diagnostics.cp_swap_state_over_xcp_was_not", gate_error=screen.session.gate_error)
        )
        lay.addWidget(gate_box)


def build_dtc_page(screen: Ars4bScreen, lay: QVBoxLayout) -> None:
    sec = compact_section(
        tr("common.13_acc_radar_event_memory_uds_19"),
        tr("ui.ars4b.diagnostics.decoded_via_official_odis_engineering_17_0"),
    )

    if screen.session.dtcs is None:
        sec.head.addWidget(status_readout(tr("common.not_read_2"), "muted"))
        sec.body.addWidget(
            hint(
                tr("ui.ars4b.diagnostics.fault_codes_have_not_been_read_yet")
            )
        )
    elif not screen.session.dtcs:
        sec.head.addWidget(status_readout(tr("common.no_faults"), "ok"))
        ok_box = Callout("ok")
        ok_box.label.setText(
            tr("common.no_active_stored_fault_codes_13_acc")
        )
        sec.body.addWidget(ok_box)
    else:
        n_active = sum(1 for d in screen.session.dtcs if d.get("active"))
        n_stored = len(screen.session.dtcs) - n_active
        summary_txt = tr(
            "ui.ars4b.diagnostics.found_dtcs_count_n_active_active_n",
            dtcs_count=len(screen.session.dtcs),
            n_active=n_active,
            n_stored=n_stored,
        )
        sec.head.addWidget(status_readout(summary_txt, "err" if n_active else "warn"))

        has_cp_dtc = any(str(d.get("display") or "") in _CP_DTC_DISPLAY_CODES for d in screen.session.dtcs)
        if has_cp_dtc:
            cp_strip = QFrame()
            cp_strip.setObjectName("MetaStrip")
            csl = QHBoxLayout(cp_strip)
            csl.setContentsMargins(12, 7, 10, 7)
            csl.setSpacing(10)
            lbl_cp = QLabel(
                tr("ui.ars4b.diagnostics.component_protection_fault_u110100_detected_disable")
            )
            lbl_cp.setWordWrap(True)
            set_tone(lbl_cp, "warn")
            btn_go_cp = button(
                tr("common.component_protection_2"),
                "InlineBtn",
                slot=lambda: screen.select("cp_keys"),
            )
            csl.addWidget(lbl_cp, 1)
            csl.addWidget(btn_go_cp, 0, Qt.AlignmentFlag.AlignVCenter)
            sec.body.addWidget(cp_strip)

        table_wrap = QFrame()
        table_wrap.setObjectName("ResultStrip")
        tlay = QVBoxLayout(table_wrap)
        tlay.setContentsMargins(0, 4, 0, 4)
        tlay.setSpacing(0)

        hdr = QFrame()
        hdr.setObjectName("TableHead")
        hl = QHBoxLayout(hdr)
        hl.setContentsMargins(14, 5, 14, 6)
        hl.setSpacing(12)
        for h_txt, stretch, fix_w in (
            (tr("common.odis_code"), 0, 86),
            ("UDS", 0, 76),
            (tr("common.status"), 0, 126),
            (tr("ui.ars4b.diagnostics.odis_description"), 1, 0),
        ):
            lbl_h = group_label(h_txt)
            if fix_w:
                lbl_h.setFixedWidth(fix_w)
            hl.addWidget(lbl_h, stretch)
        tlay.addWidget(hdr)

        for idx, item in enumerate(screen.session.dtcs):
            row_f = QFrame()
            row_f.setObjectName("TableRow")
            if idx == len(screen.session.dtcs) - 1:
                row_f.setProperty("last", True)
            rl = QHBoxLayout(row_f)
            rl.setContentsMargins(14, 8, 14, 8)
            rl.setSpacing(12)

            disp_code = str(item.get("display") or item.get("code") or "—")
            raw_code = str(item.get("code") or "")
            st_byte = str(item.get("status") or "")
            st_detail = str(item.get("status_text") or "")
            is_active = bool(item.get("active"))

            c0 = QLabel(disp_code)
            c0.setFont(mono_font(12, bold=True))
            c0.setFixedWidth(86)
            c0.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            if disp_code in _CP_DTC_DISPLAY_CODES:
                set_tone(c0, "err" if is_active else "warn")

            c1 = QLabel(raw_code)
            c1.setFont(mono_font(11))
            c1.setFixedWidth(76)
            set_tone(c1, "muted")
            c1.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

            st_badge_txt = (tr("common.active") if is_active else tr("common.stored")) + (
                f" · {st_byte}" if st_byte else ""
            )
            c2 = status_readout(st_badge_txt, "err" if is_active else "warn")
            c2.setFixedWidth(126)
            c2.setAlignment(Qt.AlignmentFlag.AlignCenter)
            if st_detail:
                c2.setToolTip(st_detail)

            c3 = QLabel(str(item.get("description") or "—"))
            c3.setWordWrap(True)
            c3.setMinimumWidth(0)
            c3.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            c3.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

            rl.addWidget(c0, 0, Qt.AlignmentFlag.AlignVCenter)
            rl.addWidget(c1, 0, Qt.AlignmentFlag.AlignVCenter)
            rl.addWidget(c2, 0, Qt.AlignmentFlag.AlignVCenter)
            rl.addWidget(c3, 1)
            tlay.addWidget(row_f)

        sec.body.addWidget(table_wrap)

    btn_read_dtc = screen._register_can_btn(
        button(tr("common.read_fault_codes"), "PrimaryBtn", slot=screen.action_read_dtcs),
    )
    btn_clear_dtc = screen._register_can_btn(
        button(tr("common.clear_fault_codes"), "DangerBtn", slot=screen.action_clear_dtcs),
    )
    btn_clear_dtc.setToolTip("UDS 14 FF FF FF")
    sec.add_footer(btn_read_dtc, btn_clear_dtc)
    lay.addWidget(sec)
