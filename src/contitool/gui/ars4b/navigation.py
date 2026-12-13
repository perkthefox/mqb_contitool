"""Radar workspace identity and navigation summaries."""

from __future__ import annotations

from typing import TYPE_CHECKING

from contitool.core.ars4b import ars4b_describe_swap_table
from contitool.gui.ars4b.reports import protection_tone
from contitool.gui.theme import set_tone
from contitool.gui.widgets.fields import ledger_row
from contitool.gui.widgets.page import clear_layout, set_pill
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


ARS4B_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("main", ("cp_keys", "memory")),
    ("service", ("status", "dtc")),
)

_LEGACY_TAB_ALIASES: dict[str, str] = {
    "keys": "cp_keys",
    "patch": "cp_keys",
    "flash": "memory",
}


def nav_title(key: str) -> str:
    norm = _LEGACY_TAB_ALIASES.get(key, key)
    return {
        "cp_keys": tr("common.component_protection"),
        "memory": tr("ui.ars4b.navigation.memory_flashing"),
        "status": tr("common.passport_status"),
        "dtc": tr("common.fault_codes_dtc"),
    }[norm]


def update_identity(screen: Ars4bScreen) -> None:
    p = screen.session.passport
    busy = screen.runner.is_busy
    can_ok = screen._can_enabled()

    screen.lbl_pn.setText(screen.part_number)
    sys_raw = p.get("system_name") or "ARS4B"
    screen.lbl_sys.set_path(tr("ui.ars4b.navigation.13_acc_sys_raw", sys_raw=sys_raw))

    if screen._offline_mode:
        screen.pill_source.setText(tr("ui.ars4b.navigation.offline"))
        set_tone(screen.pill_source, "muted")
    elif screen._via_gateway:
        if screen._xcp_available():
            screen.pill_source.setText(
                tr(
                    "ui.ars4b.navigation.j533_ram_bridge_ch_gateway_channel",
                    gateway_channel=screen._gateway_channel,
                )
            )
            set_tone(screen.pill_source, "ok")
        else:
            screen.pill_source.setText(
                tr(
                    "ui.ars4b.navigation.j533_ch_gateway_channel_uds_only",
                    gateway_channel=screen._gateway_channel,
                )
            )
            set_tone(screen.pill_source, "warn")
    elif screen._xcp_available() and not screen.session.status.get("xcp_gate_locked"):
        screen.pill_source.setText(tr("ui.ars4b.navigation.direct_can_uds_xcp"))
        set_tone(screen.pill_source, "info")
    else:
        screen.pill_source.setText(tr("common.direct_can_uds_only"))
        set_tone(screen.pill_source, "warn")

    screen.btn_poll_top.setText(tr("common.poll_radar"))
    screen.btn_poll_top.setEnabled(can_ok)
    screen.btn_poll_top.setToolTip(
        tr("ui.ars4b.navigation.read_passport_dtcs_cp_swap_key_state")
    )
    screen.btn_export_top.setText(tr("common.save_data_as_json"))
    screen.btn_export_top.setEnabled(bool(screen.session.passport or screen.session.status or screen.session.keys))
    screen.btn_term_top.setText(tr("common.open_can_terminal"))
    screen.btn_term_top.setEnabled(not busy)
    screen.btn_close_top.setEnabled(not busy)

    top_fields: list[tuple[str, str]] = []
    if p.get("sw_version"):
        top_fields.append((tr("common.software"), str(p["sw_version"])))
    hw_pn = p.get("hw_part_number") or ""
    hw_v = p.get("hw_version") or ""
    if hw_pn:
        top_fields.append((tr("common.hardware"), f"{hw_pn} / {hw_v}" if hw_v else str(hw_pn)))
    if p.get("fazit"):
        top_fields.append(("FAZIT", str(p["fazit"])))
    if p.get("asam_odx"):
        top_fields.append(("ASAM / ODX", str(p["asam_odx"])))
    top_fields.append((tr("ui.ars4b.navigation.platform"), "S32R274 · ARS4B"))
    top_fields.append(("CAN / XCP", "0x757 · 0x1BFEBA00"))

    screen._set_passport(top_fields)


def update_navigation(screen: Ars4bScreen) -> None:
    st = screen.session.status
    screen._group_labels["main"].setText(tr("common.main"))
    screen._group_labels["service"].setText(tr("common.service"))

    for key, nav_row in screen.nav_rows.items():
        nav_row.lbl_name.setText(nav_title(key))
        nav_row.set_active(key == screen._key)

    cp_active = st.get("cp_active")
    if cp_active is True:
        set_pill(screen.nav_rows["cp_keys"].pill, tr("common.cp_active"), "err")
    elif cp_active is False or st.get("cp_counter") is not None:
        set_pill(screen.nav_rows["cp_keys"].pill, tr("ui.ars4b.navigation.cp_ok"), "ok")
    elif screen.session.patch_report:
        set_pill(screen.nav_rows["cp_keys"].pill, tr("ui.ars4b.navigation.patched"), "ok")
    elif screen.session.keys:
        set_pill(screen.nav_rows["cp_keys"].pill, tr("ui.ars4b.navigation.read"), "info")
    else:
        set_pill(screen.nav_rows["cp_keys"].pill, "—", "muted")

    if screen.session.last_flash_report:
        set_pill(screen.nav_rows["memory"].pill, tr("ui.ars4b.navigation.flashed"), "ok")
    elif screen.session.last_app_report or screen.session.last_mem_report.get("file"):
        set_pill(screen.nav_rows["memory"].pill, tr("common.saved"), "info")
    else:
        set_pill(screen.nav_rows["memory"].pill, tr("common.not_read"), "muted")

    if screen.session.passport:
        set_pill(screen.nav_rows["status"].pill, str(screen.session.passport.get("sw_version") or "UDS"), "info")
    else:
        set_pill(screen.nav_rows["status"].pill, "—", "muted")

    if screen.session.dtcs is None:
        set_pill(screen.nav_rows["dtc"].pill, "—", "muted")
    elif not screen.session.dtcs:
        set_pill(screen.nav_rows["dtc"].pill, "0", "ok")
    else:
        n_act = sum(1 for d in screen.session.dtcs if d.get("active"))
        set_pill(screen.nav_rows["dtc"].pill, f"! {len(screen.session.dtcs)}", "err" if n_act else "warn")

    # Bottom summary ledger
    screen.ledger_title.setText(tr("common.13_acc_data"))
    clear_layout(screen.ledger)

    cp_cnt = st.get("cp_counter")
    if cp_cnt is not None:
        cp_txt = (
            tr("ui.ars4b.navigation.active_cp_cnt", cp_cnt=cp_cnt)
            if cp_active
            else tr("ui.ars4b.navigation.ok_cp_cnt", cp_cnt=cp_cnt)
        )
        cp_tone = protection_tone(bool(cp_active))
    elif cp_active is not None:
        cp_txt = tr("ui.ars4b.navigation.active_uds") if cp_active else tr("ui.ars4b.navigation.ok_uds")
        cp_tone = protection_tone(bool(cp_active))
    else:
        cp_txt, cp_tone = "—", "muted"
    screen.ledger.addWidget(ledger_row(tr("ui.ars4b.navigation.cp_state"), cp_txt, cp_tone))

    sw_rows = ars4b_describe_swap_table(st.get("swap_table") or [])
    if sw_rows:
        act_codes = [r["code"][-4:] for r in sw_rows if r["licensed"] and r["level"] > 0]
        sw_txt = ", ".join(act_codes) if act_codes else tr("common.none_active")
        sw_tone = "ok" if act_codes else "warn"
    else:
        sw_txt, sw_tone = "—", "muted"
    screen.ledger.addWidget(ledger_row("SWaP / FeC", sw_txt, sw_tone))

    xcp_locked = bool(st.get("xcp_gate_locked"))
    ika = str(screen.session.keys.get("ika_hex") or "")
    ika_none = tr("ui.ars4b.navigation.locked") if xcp_locked else tr("common.none")
    screen.ledger.addWidget(
        ledger_row("IKA (00BE)", tr("common.read") if ika else ika_none, "ok" if ika else "muted")
    )
    gfa = str(screen.session.keys.get("gfa_hex") or "")
    screen.ledger.addWidget(
        ledger_row("GFA (00BD)", tr("common.read") if gfa else ika_none, "ok" if gfa else "muted")
    )

    if screen.session.dtcs is None:
        dtc_txt, dtc_tone = "—", "muted"
    elif screen.session.dtcs:
        n_act = sum(1 for d in screen.session.dtcs if d.get("active"))
        dtc_txt = tr("ui.ars4b.navigation.dtcs_count", dtcs_count=len(screen.session.dtcs))
        dtc_tone = "err" if n_act else "warn"
    else:
        dtc_txt, dtc_tone = "0", "ok"
    screen.ledger.addWidget(ledger_row(tr("ui.ars4b.navigation.dtcs"), dtc_txt, dtc_tone))
