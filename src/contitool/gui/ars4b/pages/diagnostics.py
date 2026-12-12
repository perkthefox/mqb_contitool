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
        tr("Паспорт блока 13 ACC Radar (UDS)", "13 ACC Radar Passport (UDS)"),
        tr(
            "Идентификаторы UDS 0x757 → 0x7C1, длинная кодировка 0x0600 и живое состояние защиты компонентов / XcpGate.",
            "UDS 0x757 → 0x7C1 identification DIDs, Long Coding 0x0600, and live Component Protection / XcpGate state.",
        ),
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
            (tr("НОМЕР ДЕТАЛИ ПО (F187)", "SW PART NUMBER (F187)"), str(p.get("part_number") or "—")),
            (tr("НОМЕР ДЕТАЛИ HW (F191)", "HW PART NUMBER (F191)"), str(p.get("hw_part_number") or "—")),
            (
                tr("ВЕРСИЯ ПО / HW (F189 / F1A3)", "SW / HW VERSION (F189 / F1A3)"),
                f"{p.get('sw_version') or '—'} / {p.get('hw_version') or '—'}",
            ),
            (tr("ИМЯ СИСТЕМЫ (F197)", "SYSTEM NAME (F197)"), str(p.get("system_name") or "—")),
            ("ASAM / ODX (F19E)", str(p.get("asam_odx") or "—")),
            ("FAZIT (F17C)", str(p.get("fazit") or "—")),
            ("VIN (F190)", str(p.get("vin") or "—")),
            (tr("КОДИРОВКА (0600)", "LONG CODING (0600)"), str(p.get("coding_hex") or "—")),
            (tr("ПЛАТФОРМА MCU", "MCU PLATFORM"), "NXP S32R274 (PowerPC e200 VLE)"),
        ]
        for idx, (cap, val) in enumerate(cells):
            grid.addWidget(kv_cell(cap, val), idx // 3, idx % 3)
        sec.body.addLayout(grid)
    else:
        sec.body.addWidget(hint(tr("Паспорт ещё не считан.", "Passport has not been read yet.")))

    btn_poll = screen._register_can_btn(
        button(tr("Опросить радар", "Poll radar"), "PrimaryBtn", slot=screen.action_read_status),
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
                    tr("ЗАЩИТА КОМПОНЕНТОВ", "COMPONENT PROTECTION"),
                    tr("АКТИВНА", "ACTIVE") if cp_active else tr("В НОРМЕ", "INACTIVE"),
                    protection_tone(cp_active),
                ),
                (
                    "VCRN (0x3C0A)",
                    vcrn_txt,
                    "info" if vcrn_txt != "—" else "muted",
                ),
                (
                    tr("ИСТОЧНИК СТАТУСА", "STATE SOURCE"),
                    "UDS (22 3C00)",
                    "info",
                ),
                (
                    tr("XCP-ГЕЙТ (0x51CC)", "XCP GATE (0x51CC)"),
                    tr("Закрыт (0x2345)", "Locked (0x2345)"),
                    "warn",
                ),
            ]
        elif is_vfbl_nvm:
            items = [
                (
                    tr("ЗАЩИТА КОМПОНЕНТОВ", "COMPONENT PROTECTION"),
                    "—"
                    if st.get("cp_active") is None
                    else (tr("АКТИВНА", "ACTIVE") if cp_active else tr("В НОРМЕ", "INACTIVE")),
                    "muted" if st.get("cp_active") is None else protection_tone(cp_active),
                ),
                (
                    tr("СЧЁТЧИК ИСТОЧНИКА CP", "CP SOURCE COUNTER"),
                    str(st.get("cp_source_counter", "—")),
                    "info",
                ),
                (
                    tr("ИСТОЧНИК КЛЮЧЕЙ", "KEY SOURCE"),
                    "VFBL NvM (CRC-16 OK)",
                    "ok",
                ),
                (
                    tr("XCP-ГЕЙТ (VFBL)", "XCP GATE (VFBL)"),
                    tr("Открыт (FbL)", "Open (FbL)"),
                    "ok",
                ),
            ]
        else:
            items = [
                (
                    tr("ЗАЩИТА КОМПОНЕНТОВ", "COMPONENT PROTECTION"),
                    tr("АКТИВНА", "ACTIVE") if cp_active else tr("В НОРМЕ", "INACTIVE"),
                    protection_tone(cp_active),
                ),
                (
                    tr("СЧЁТЧИК CP (ОЗУ / NVM)", "CP COUNTER (RAM / NVM)"),
                    "—" if cp_cnt is None else f"{cp_cnt} / {st.get('cp_source_counter', '—')}",
                    protection_tone(cp_active) if cp_cnt is not None else "muted",
                ),
                (
                    tr(" ПРОВЕРКА ~IKA", "~IKA INVARIANT"),
                    "OK" if st.get("ram_layout_valid", True) else tr("НЕ СОВПАЛ", "MISMATCH"),
                    "ok" if st.get("ram_layout_valid", True) else "warn",
                ),
                (
                    tr("XCP-ГЕЙТ (0x51CC)", "XCP GATE (0x51CC)"),
                    tr("Открыт", "Open"),
                    "ok",
                ),
            ]
        lay.addWidget(metric_strip(items))

        live_swap = ars4b_describe_swap_table(st.get("swap_table") or [])
        if live_swap:
            sw_title = (
                tr("Лицензии SWaP / FeC радара (UDS 0x3C00)", "Radar SWaP / FeC Licenses (UDS 0x3C00)")
                if is_uds
                else tr("Активные функции SWaP / FeC в ОЗУ радара", "Live SWaP / FeC Features in Radar RAM")
            )
            sw_sub = (
                tr(
                    "Штатная таблица FS-ID 4 групп MQB FeC (UDS ReadDataByIdentifier 0x3C00).",
                    "Standard 4-group MQB FeC FS-ID list (UDS ReadDataByIdentifier 0x3C00).",
                )
                if is_uds
                else tr(
                    "Таблица лицензий 4 групп MQB FeC (0x401556F8).", "4-group MQB FeC license table (0x401556F8)."
                )
            )
            sec_sw = compact_section(sw_title, sw_sub)
            sec_sw.body.addWidget(build_swap_table(live_swap))
            lay.addWidget(sec_sw)

    if screen.session.gate_error:
        gate_box = Callout("warn")
        gate_box.label.setText(
            tr(
                f"Состояние CP / SWaP по XCP не прочитано (доступен только UDS):<br><code>{screen.session.gate_error}</code>",
                f"CP / SWaP state over XCP was not read (UDS only):<br><code>{screen.session.gate_error}</code>",
            )
        )
        lay.addWidget(gate_box)


def build_dtc_page(screen: Ars4bScreen, lay: QVBoxLayout) -> None:
    sec = compact_section(
        tr(
            "Регистратор событий 13 ACC Radar (UDS 19 02 / 14 FF FF FF)",
            "13 ACC Radar Event Memory (UDS 19 02 / 14 FF FF FF)",
        ),
        tr(
            "Расшифровка по официальной базе ODIS Engineering 17.0.1 (EV_ACCMRRCONTIVW376 / EV_ACCMRRCONTIUNECEMQB — 576 кодов, RU / EN).",
            "Decoded via official ODIS Engineering 17.0.1 database (EV_ACCMRRCONTIVW376 / EV_ACCMRRCONTIUNECEMQB — 576 codes, RU / EN).",
        ),
    )

    if screen.session.dtcs is None:
        sec.head.addWidget(status_readout(tr("Не опрошено", "Not read"), "muted"))
        sec.body.addWidget(
            hint(
                tr(
                    "Ошибки ещё не считывались. Нажмите «Считать DTC» для опроса регистратора событий.",
                    "Fault codes have not been read yet. Click 'Read DTCs' to query the event memory.",
                )
            )
        )
    elif not screen.session.dtcs:
        sec.head.addWidget(status_readout(tr("Ошибок нет", "No faults"), "ok"))
        ok_box = Callout("ok")
        ok_box.label.setText(
            tr(
                "<b>В памяти 13 ACC Radar нет активных или сохранённых неисправностей.</b>",
                "<b>No active or stored fault codes in 13 ACC Radar memory.</b>",
            )
        )
        sec.body.addWidget(ok_box)
    else:
        n_active = sum(1 for d in screen.session.dtcs if d.get("active"))
        n_stored = len(screen.session.dtcs) - n_active
        summary_txt = tr(
            f"Найдено: {len(screen.session.dtcs)} (активных: {n_active}, в памяти: {n_stored})",
            f"Found: {len(screen.session.dtcs)} ({n_active} active, {n_stored} stored)",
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
                tr(
                    "Обнаружена ошибка защиты компонентов (U110100). Отключите CP или привяжите GFA во вкладке «Защита компонентов».",
                    "Component Protection fault (U110100) detected. Disable CP or pair vehicle GFA in 'Component protection'.",
                )
            )
            lbl_cp.setWordWrap(True)
            set_tone(lbl_cp, "warn")
            btn_go_cp = button(
                tr("Защита компонентов →", "Component protection →"),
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
            (tr("КОД ODIS", "ODIS CODE"), 0, 86),
            ("UDS", 0, 76),
            (tr("СТАТУС", "STATUS"), 0, 126),
            (tr("ОПИСАНИЕ ODIS", "ODIS DESCRIPTION"), 1, 0),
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

            st_badge_txt = (tr("активна", "active") if is_active else tr("в памяти", "stored")) + (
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
        button(tr("Прочитать ошибки", "Read fault codes"), "PrimaryBtn", slot=screen.action_read_dtcs),
    )
    btn_clear_dtc = screen._register_can_btn(
        button(tr("Стереть ошибки", "Clear fault codes"), "DangerBtn", slot=screen.action_clear_dtcs),
    )
    btn_clear_dtc.setToolTip("UDS 14 FF FF FF")
    sec.add_footer(btn_read_dtc, btn_clear_dtc)
    lay.addWidget(sec)
