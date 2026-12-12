"""Display the current access mode and restrictions for the selected radar."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QWidget

from contitool.gui.ars4b.fields import compact_section
from contitool.gui.widgets.page import Callout, button, hint, status_readout
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def build_access_banner(screen: Ars4bScreen, *, page_key: str) -> QWidget | None:
    """Render a clear `X` vs `non-X` / `VFBL (FbL)` access banner at the top of `cp_keys` and `memory`."""
    mode, sw = screen._classify_fw_mode()
    sw_disp = sw or "ARS4B"
    if mode == "unknown":
        return None

    if mode in ("engineering_x", "series_open"):
        strip = QFrame()
        strip.setObjectName("MetaStrip")
        slay = QHBoxLayout(strip)
        slay.setContentsMargins(12, 8, 12, 8)
        slay.setSpacing(10)
        if mode == "engineering_x":
            badge = status_readout(
                tr(f"Инженерное X-ПО {sw_disp} · XCP открыт", f"Engineering X-SW {sw_disp} · XCP open"),
                "ok",
            )
            msg = (
                tr(
                    "Заводской инженерный софт (<code>0xDCBA</code>): чтение <b>IKA / GFA</b> (из ОЗУ или напрямую "
                    "из NvM FEE через <b>VFBL / FbL</b>) и прошивка пропатченного серийного <code>.odx</code> работают сразу.",
                    "Factory engineering SW (<code>0xDCBA</code>): reading <b>IKA / GFA</b> (from RAM or directly "
                    "from NvM FEE via <b>VFBL / FbL</b>) and flashing a patched series <code>.odx</code> work immediately.",
                )
                if page_key == "cp_keys"
                else tr(
                    "Заводской инженерный софт (<code>0xDCBA</code>): чтение любых разделов флеши по <code>240 Б/кадр</code> "
                    "доступно как из приложения, так и напрямую через загрузчик <b>VFBL (FbL)</b>.",
                    "Factory engineering SW (<code>0xDCBA</code>): 240 B/req block reading of any flash region "
                    "works both from the application and directly via the <b>VFBL (FbL)</b> bootloader.",
                )
            )
        else:
            badge = status_readout(
                tr(f"Серийное не-X ПО {sw_disp} · XCP открыт", f"Series non-X SW {sw_disp} · XCP open"),
                "ok",
            )
            msg = (
                tr(
                    "Серийная прошивка с открытым шлюзом XCP (<code>0x51CC</code>, автосброс <code>0x2345</code> отключён): "
                    "чтение <b>IKA / GFA</b> (ОЗУ и <b>VFBL / FbL</b>) и перепрошивка работают напрямую без <code>X390</code>.",
                    "Series firmware with unlocked XCP gate (<code>0x51CC</code>, <code>0x2345</code> auto-relock disabled): "
                    "<b>IKA / GFA</b> reading (RAM and <b>VFBL / FbL</b>) and flashing work directly without <code>X390</code>.",
                )
                if page_key == "cp_keys"
                else tr(
                    "Серийная прошивка с открытым XCP: чтение флеши по <code>240 Б/кадр</code> (с авто-переходом в "
                    "<b>VFBL / FbL</b> на старых ПО <code>0155..0262</code>) и прошивка работают напрямую без <code>X390</code>.",
                    "Series firmware with unlocked XCP: 240 B/req flash reading (auto-switching to <b>VFBL / FbL</b> "
                    "on older SW <code>0155..0262</code>) and flashing work directly without <code>X390</code>.",
                )
            )
        lbl = QLabel(msg)
        lbl.setTextFormat(Qt.TextFormat.RichText)
        lbl.setWordWrap(True)
        slay.addWidget(badge, 0, Qt.AlignmentFlag.AlignVCenter)
        slay.addWidget(lbl, 1)
        return strip

    if mode == "in_vfbl":
        box = Callout("info")
        box.label.setText(
            tr(
                f"<b>Радар в загрузчике VFBL (FbL, ПО {sw_disp}, 0xF186 = 0x02):</b> ключи <code>IKA / GFA</code> "
                "расшифровываются напрямую из Flash + NvM FEE (<code>0x00F9D3DD</code> + <code>0x00808000</code>, "
                "CRC-16) без запуска приложения; доступно чтение памяти по <code>240 Б/запрос</code> и прошивка "
                "<code>.odx / .frf / .bin</code>.",
                f"<b>Radar in VFBL bootloader (FbL, SW {sw_disp}, 0xF186 = 0x02):</b> <code>IKA / GFA</code> keys "
                "decrypt directly from Flash + NvM FEE (<code>0x00F9D3DD</code> + <code>0x00808000</code>, CRC-16) "
                "without booting the application; 240 B/req memory dumps and <code>.odx / .frf / .bin</code> flashing are available.",
            )
        )
        return box

    # mode == "series_locked": stock unpatched non-X firmware (0155..0401, P380) with FEE block 0x0004 == 0x2345
    sec_mode = compact_section(
        tr(f"Ограничения ПО {sw_disp}", f"Software {sw_disp} restrictions"),
        tr(
            "Чем отличаются инженерные X-прошивки (X371..X390) и стоковые серийные не-X прошивки (0155..0401, P380)",
            "How engineering X-firmwares (X371..X390) differ from stock series non-X firmwares (0155..0401, P380)",
        ),
    )
    sec_mode.head.addWidget(
        status_readout(tr("XCP закрыт заводом (0x2345)", "XCP factory-locked (0x2345)"), "warn")
    )

    explain_html = tr(
        "• <b>Уже работает по UDS (без XCP):</b> паспорт, ошибки DTC, статус CP и лицензии SWaP/FeC "
        "(<code>22 3C00</code>), запись известных ключей (<code>2E 00BE / 00BD</code>) и прошивка любого заводского "
        "<code>.odx / .frf</code>.<br>"
        "• <b>Почему закрыто прямое чтение из ОЗУ и через VFBL (FbL):</b> непатченая серийная (<code>не-X</code>) "
        "прошивка при старте записывает в NvM маркер <code>0x2345</code> (<code>FEE блок 0x0004</code>), который "
        "<b>одновременно отключает XCP и в приложении, и в загрузчике VFBL (FbL)</b>. В инженерных "
        "<code>X</code>-прошивках (<code>X371..X390</code>) и в пропатченных ContiTool серийных прошивках там "
        "хранится <code>0xDCBA</code> — XCP открыт и в ОЗУ, и в <code>VFBL (FbL)</code>.<br>"
        "• <b>Выберите нужное действие (в 1 клик):</b><br>"
        "  1) <b>Считать ключи IKA / GFA или DataFlash (NvM):</b> нажмите «Открыть XCP через X-ODX и считать IKA/GFA…» — "
        "программа прошьёт по UDS инженерный <code>X390.odx</code> (~45 с; <b>ключи IKA/GFA и кодировка в NvM не "
        "затрагиваются</b>, заменяется только <code>Application 0x00FC0000</code>), включит <code>0xDCBA</code> и "
        "сразу считает ключи. <i>(Оригинальный Application стокового не-X блока по CAN не считывается — берите его из .odx / .frf.)</i><br>"
        "  2) <b>Сразу пропатчить CP OFF + SWaP на серийном ПО:</b> нажмите «Патч и прошивка серийного ODX…» — "
        "программа сама откроет XCP через <code>X390.odx</code> и следом зальёт <code>DB_51 + патч DB_50</code> "
        "выбранного серийного <code>.odx</code>, оставив XCP открытым на серийной прошивке навсегда.",
        "• <b>Available right now over UDS (no XCP):</b> passport, DTCs, CP status & SWaP/FeC licenses "
        "(<code>22 3C00</code>), writing known keys (<code>2E 00BE / 00BD</code>), and flashing any signed "
        "<code>.odx / .frf</code>.<br>"
        "• <b>Why direct RAM and VFBL (FbL) reading are locked:</b> unpatched series (<code>non-X</code>) firmware "
        "writes marker <code>0x2345</code> (<code>FEE block 0x0004</code>) on startup, which <b>disables XCP in both "
        "the application and the VFBL (FbL) bootloader</b>. Engineering <code>X</code>-firmwares (<code>X371..X390</code>) "
        "and ContiTool-patched series firmwares keep <code>0xDCBA</code> there — keeping XCP open in both RAM and <code>VFBL</code>.<br>"
        "• <b>One-click workflows:</b><br>"
        "  1) <b>Read IKA / GFA keys or DataFlash (NvM):</b> click 'Unlock XCP via X-ODX & read IKA/GFA…' — flashes "
        "signed <code>X390.odx</code> over UDS (~45 s; <b>IKA/GFA keys & coding in NvM remain untouched</b>, only "
        "<code>Application 0x00FC0000</code> becomes <code>X390</code>), arms <code>0xDCBA</code>, and reads keys. "
        "<i>(Stock non-X Application cannot be dumped over CAN — unpack it from .odx / .frf.)</i><br>"
        "  2) <b>Patch CP OFF + SWaP onto series SW:</b> click 'Patch & flash series ODX…' — automatically unlocks "
        "XCP via <code>X390.odx</code> and flashes <code>DB_51 + patched DB_50</code> of the target series <code>.odx</code>, "
        "leaving XCP permanently open on series SW.",
    )
    lbl_ex = hint(explain_html)
    lbl_ex.setTextFormat(Qt.TextFormat.RichText)
    sec_mode.body.addWidget(lbl_ex)

    btn_unlock_keys = screen._register_can_btn(
        button(
            tr("Открыть XCP (выбрать X-ODX) и считать ключи…", "Unlock XCP (select X-ODX) & read keys…"),
            "PrimaryBtn",
            slot=screen.action_unlock_xcp_and_read_keys,
        ),
        needs_xcp=True,
    )
    btn_auto_series_odx = screen._register_can_btn(
        button(
            tr("Патч и прошивка ODX…", "Patch & flash series ODX…"),
            slot=screen.action_choose_and_patch_flash_file,
        ),
        needs_xcp=True,
        needs_flash_write=True,
    )
    sec_mode.add_footer(btn_unlock_keys, btn_auto_series_odx)
    return sec_mode
