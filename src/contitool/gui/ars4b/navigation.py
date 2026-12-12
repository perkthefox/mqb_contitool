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
        "cp_keys": tr("Защита компонентов", "Component protection"),
        "memory": tr("Память и прошивка", "Memory & flashing"),
        "status": tr("Паспорт и статус", "Passport & status"),
        "dtc": tr("Ошибки (DTC)", "Fault codes (DTC)"),
    }[norm]


def update_identity(screen: Ars4bScreen) -> None:
    p = screen.session.passport
    busy = screen.runner.is_busy
    can_ok = screen._can_enabled()

    screen.lbl_pn.setText(screen.part_number)
    sys_raw = p.get("system_name") or "ARS4B"
    screen.lbl_sys.set_path(tr(f"13 ACC · {sys_raw}", f"13 ACC · {sys_raw}"))

    if screen._offline_mode:
        screen.pill_source.setText(tr("Офлайн", "Offline"))
        set_tone(screen.pill_source, "muted")
    elif screen._via_gateway:
        if screen._xcp_available():
            screen.pill_source.setText(
                tr(
                    f"J533 RAM-мост ch{screen._gateway_channel}",
                    f"J533 RAM-Bridge ch{screen._gateway_channel}",
                )
            )
            set_tone(screen.pill_source, "ok")
        else:
            screen.pill_source.setText(
                tr(
                    f"J533 ch{screen._gateway_channel} (только UDS)",
                    f"J533 ch{screen._gateway_channel} (UDS only)",
                )
            )
            set_tone(screen.pill_source, "warn")
    elif screen._xcp_available() and not screen.session.status.get("xcp_gate_locked"):
        screen.pill_source.setText(tr("Прямой CAN (UDS + XCP)", "Direct CAN (UDS + XCP)"))
        set_tone(screen.pill_source, "info")
    else:
        screen.pill_source.setText(tr("Прямой CAN (только UDS)", "Direct CAN (UDS only)"))
        set_tone(screen.pill_source, "warn")

    screen.btn_poll_top.setText(tr("Опросить радар", "Poll radar"))
    screen.btn_poll_top.setEnabled(can_ok)
    screen.btn_poll_top.setToolTip(
        tr(
            "Считать паспорт, ошибки DTC и состояние CP / SWaP / ключей",
            "Read the passport, DTCs, and the CP / SWaP / key state",
        )
    )
    screen.btn_export_top.setText(tr("Сохранить данные в JSON…", "Save data as JSON…"))
    screen.btn_export_top.setEnabled(bool(screen.session.passport or screen.session.status or screen.session.keys))
    screen.btn_term_top.setText(tr("Открыть CAN-терминал", "Open CAN terminal"))
    screen.btn_term_top.setEnabled(not busy)
    screen.btn_close_top.setEnabled(not busy)

    top_fields: list[tuple[str, str]] = []
    if p.get("sw_version"):
        top_fields.append((tr("ВЕРСИЯ ПО", "SOFTWARE"), str(p["sw_version"])))
    hw_pn = p.get("hw_part_number") or ""
    hw_v = p.get("hw_version") or ""
    if hw_pn:
        top_fields.append((tr("ОБОРУДОВАНИЕ", "HARDWARE"), f"{hw_pn} / {hw_v}" if hw_v else str(hw_pn)))
    if p.get("fazit"):
        top_fields.append(("FAZIT", str(p["fazit"])))
    if p.get("asam_odx"):
        top_fields.append(("ASAM / ODX", str(p["asam_odx"])))
    top_fields.append((tr("ПЛАТФОРМА", "PLATFORM"), "S32R274 · ARS4B"))
    top_fields.append(("CAN / XCP", "0x757 · 0x1BFEBA00"))

    screen._set_passport(top_fields)


def update_navigation(screen: Ars4bScreen) -> None:
    st = screen.session.status
    screen._group_labels["main"].setText(tr("Основное", "Main"))
    screen._group_labels["service"].setText(tr("Сервис", "Service"))

    for key, nav_row in screen.nav_rows.items():
        nav_row.lbl_name.setText(nav_title(key))
        nav_row.set_active(key == screen._key)

    cp_active = st.get("cp_active")
    if cp_active is True:
        set_pill(screen.nav_rows["cp_keys"].pill, tr("CP активна", "CP active"), "err")
    elif cp_active is False or st.get("cp_counter") is not None:
        set_pill(screen.nav_rows["cp_keys"].pill, tr("CP в норме", "CP OK"), "ok")
    elif screen.session.patch_report:
        set_pill(screen.nav_rows["cp_keys"].pill, tr("патч готов", "patched"), "ok")
    elif screen.session.keys:
        set_pill(screen.nav_rows["cp_keys"].pill, tr("считано", "read"), "info")
    else:
        set_pill(screen.nav_rows["cp_keys"].pill, "—", "muted")

    if screen.session.last_flash_report:
        set_pill(screen.nav_rows["memory"].pill, tr("прошит", "flashed"), "ok")
    elif screen.session.last_app_report or screen.session.last_mem_report.get("file"):
        set_pill(screen.nav_rows["memory"].pill, tr("дамп есть", "saved"), "info")
    else:
        set_pill(screen.nav_rows["memory"].pill, tr("не считан", "not read"), "muted")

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
    screen.ledger_title.setText(tr("Данные 13 ACC", "13 ACC data"))
    clear_layout(screen.ledger)

    cp_cnt = st.get("cp_counter")
    if cp_cnt is not None:
        cp_txt = (
            tr(f"активна ({cp_cnt})", f"active ({cp_cnt})")
            if cp_active
            else tr(f"норма ({cp_cnt})", f"OK ({cp_cnt})")
        )
        cp_tone = protection_tone(bool(cp_active))
    elif cp_active is not None:
        cp_txt = tr("активна (UDS)", "active (UDS)") if cp_active else tr("норма (UDS)", "OK (UDS)")
        cp_tone = protection_tone(bool(cp_active))
    else:
        cp_txt, cp_tone = "—", "muted"
    screen.ledger.addWidget(ledger_row(tr("Защита CP", "CP state"), cp_txt, cp_tone))

    sw_rows = ars4b_describe_swap_table(st.get("swap_table") or [])
    if sw_rows:
        act_codes = [r["code"][-4:] for r in sw_rows if r["licensed"] and r["level"] > 0]
        sw_txt = ", ".join(act_codes) if act_codes else tr("нет активных", "none active")
        sw_tone = "ok" if act_codes else "warn"
    else:
        sw_txt, sw_tone = "—", "muted"
    screen.ledger.addWidget(ledger_row("SWaP / FeC", sw_txt, sw_tone))

    xcp_locked = bool(st.get("xcp_gate_locked"))
    ika = str(screen.session.keys.get("ika_hex") or "")
    ika_none = tr("закрыт", "locked") if xcp_locked else tr("нет", "none")
    screen.ledger.addWidget(
        ledger_row("IKA (00BE)", tr("считан", "read") if ika else ika_none, "ok" if ika else "muted")
    )
    gfa = str(screen.session.keys.get("gfa_hex") or "")
    screen.ledger.addWidget(
        ledger_row("GFA (00BD)", tr("считан", "read") if gfa else ika_none, "ok" if gfa else "muted")
    )

    if screen.session.dtcs is None:
        dtc_txt, dtc_tone = "—", "muted"
    elif screen.session.dtcs:
        n_act = sum(1 for d in screen.session.dtcs if d.get("active"))
        dtc_txt = tr(f"{len(screen.session.dtcs)} шт.", f"{len(screen.session.dtcs)}")
        dtc_tone = "err" if n_act else "warn"
    else:
        dtc_txt, dtc_tone = "0", "ok"
    screen.ledger.addWidget(ledger_row(tr("Ошибки DTC", "DTCs"), dtc_txt, dtc_tone))
