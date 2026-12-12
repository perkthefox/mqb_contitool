"""Review the identity and support warnings before starting a read or choosing recovery."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QGridLayout, QLabel, QWidget

from contitool.can import unsupported_ecu_reason
from contitool.can.bridge import BRIDGE_NATIVE_INTERFACES
from contitool.core.elv import is_elv_ident
from contitool.core.fpke import is_fpke_ident
from contitool.core.kombi import is_kombi_ident
from contitool.gui.connection import CanConnection
from contitool.gui.theme import mono_font
from contitool.gui.widgets.page import Callout, Dialog, button, hint
from contitool.i18n import tr


class EcuFoundDialog(Dialog):
    """The ECU that answered on CAN, before its memory is read."""

    def __init__(self, ident: dict[str, Any], conn: CanConnection, parent: QWidget | None = None) -> None:
        ecu_kind = str(ident.get("ecu_kind") or "")
        is_v850_kombi = ecu_kind == "kombi" or is_kombi_ident(ident.get("ident") or [])
        is_kombi = is_v850_kombi or ecu_kind == "fpke" or is_fpke_ident(ident.get("ident") or [])
        is_bcm = ecu_kind == "bcm"
        is_mrr = ecu_kind == "mrr"
        is_ars4b = ecu_kind == "ars4b"
        is_elv = ecu_kind == "elv" or is_elv_ident(ident.get("ident") or [])
        mem_unavail = str(ident.get("memory_unavailable_reason") or "")
        unsupported = str(
            ident.get("unsupported")
            or (
                ""
                if (is_kombi or is_bcm or is_mrr or is_ars4b or is_elv)
                else (unsupported_ecu_reason(ident.get("ident", [])) or "")
            )
        )
        if (
            not unsupported
            and is_kombi
            and not is_v850_kombi
            and ident.get("via_gateway")
            and not ident.get("bridge_available")
            and mem_unavail
        ):
            unsupported = mem_unavail
        in_fbl = (
            bool(ident.get("in_fbl"))
            and not unsupported
            and not is_kombi
            and not is_bcm
            and not is_mrr
            and not is_ars4b
            and not is_elv
        )
        self.unsupported = unsupported
        self.restore_chosen = False
        if unsupported:
            title = (
                tr("Чтение памяти недоступно", "Memory read unavailable")
                if (is_bcm or is_mrr or is_ars4b or is_elv or (is_kombi and ident.get("via_gateway")))
                else tr("Блок не поддерживается", "Unsupported ECU")
            )
            if is_bcm:
                subtitle = tr(
                    f"На {conn.display()} ответил блок бортовой сети BCM (09).",
                    f"A BCM (09) control unit answered on {conn.display()}.",
                )
            elif is_mrr:
                subtitle = tr(
                    f"На {conn.display()} ответил радар ACC (13).",
                    f"An ACC Radar (13) control unit answered on {conn.display()}.",
                )
            elif is_ars4b:
                subtitle = tr(
                    f"На {conn.display()} ответил радар ACC Continental ARS4B (13).",
                    f"A Continental ARS4B ACC Radar (13) answered on {conn.display()}.",
                )
            elif is_elv:
                subtitle = tr(
                    f"На {conn.display()} ответил блокиратор руля ELV (2B).",
                    f"An ELV (2B) steering column lock answered on {conn.display()}.",
                )
            elif is_v850_kombi:
                subtitle = tr(
                    f"На {conn.display()} ответила приборная панель 17 Kombi VDD (V850E2).",
                    f"A 17 Kombi VDD (V850E2) instrument cluster answered on {conn.display()}.",
                )
            elif is_kombi:
                subtitle = tr(
                    f"На {conn.display()} ответила приборная панель Kombi FPK_E.",
                    f"A Kombi FPK_E instrument cluster answered on {conn.display()}.",
                )
            else:
                subtitle = tr(
                    f"На {conn.display()} ответил шлюз неподдерживаемой аппаратной платформы.",
                    f"An unsupported gateway hardware platform answered on {conn.display()}.",
                )
        elif in_fbl:
            title = tr("Блок в режиме загрузчика (FBL)", "ECU in bootloader mode (FBL)")
            subtitle = tr(
                f"Блок ответил через {conn.display()}. Перед продолжением проверьте его данные.",
                f"An ECU responded via {conn.display()}. Check its identity before continuing.",
            )
        elif is_ars4b:
            title = tr("Блок на связи", "ECU found")
            subtitle = tr(
                f"На {conn.display()} ответил радар ACC Continental ARS4B (13).",
                f"A Continental ARS4B ACC Radar (13) answered on {conn.display()}.",
            )
        else:
            title = tr("Блок на связи", "ECU found")
            subtitle = tr(
                f"Блок ответил через {conn.display()}. Перед продолжением проверьте его данные.",
                f"An ECU responded via {conn.display()}. Check its identity before continuing.",
            )
        super().__init__(parent, title, subtitle, width=680)
        identity = QFrame()
        identity.setObjectName("IdentitySummary")
        grid = QGridLayout(identity)
        grid.setContentsMargins(16, 13, 16, 13)
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(8)
        for r, item in enumerate(ident.get("ident", [])):
            name = QLabel(tr(item["label_ru"], item["label_en"]))
            name.setObjectName("Hint")
            value = QLabel()
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setText(item["value"])
            value.setFont(mono_font(13))
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value.setWordWrap(True)
            grid.addWidget(name, r, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(value, r, 1)
        grid.setColumnStretch(1, 1)
        if ident.get("ident"):
            self.body.addWidget(identity)
        support_warning = str(ident.get("support_warning") or "")
        support_tone = str(ident.get("support_warning_tone") or "warn")
        if support_warning and not unsupported:
            sup_box = Callout(support_tone if support_tone in ("warn", "info") else "warn")
            sup_box.label.setText(support_warning)
            self.body.addWidget(sup_box)
        if unsupported:
            err = Callout("err")
            err.label.setText(unsupported)
            self.body.addWidget(err)
            self.btn_ok = None
            self.finish(cancel_text=tr("Закрыть", "Close"))
        elif in_fbl:
            warn = Callout("warn")
            warn.label.setText(
                tr(
                    "Основная программа блока не запустилась. Это бывает после прерванной записи. "
                    "Если у вас есть резервная копия этого блока, выберите <b>«Восстановить блок из копии…»</b>.",
                    "The ECU's application is not running (after an interrupted write, for example). Restore it from "
                    "a backup with <b>“Write backup to ECU…”</b>.",
                )
            )
            self.body.addWidget(warn)
            self.body.addWidget(
                hint(
                    tr(
                        "Если нажать «Считать как есть», программа снимет текущее (частично стёртое) содержимое памяти.",
                        "If you click “Read anyway”, ContiTool will read the current (partially erased) memory contents.",
                    )
                )
            )
            self.btn_read_anyway = button(tr("Считать как есть", "Read anyway"), "GhostBtn", slot=self.accept)
            self.btn_ok = button(
                tr("Восстановить блок из копии…", "Write backup to ECU…"),
                "PrimaryBtn",
                slot=self._choose_restore,
            )
            self.finish(self.btn_read_anyway, ok=self.btn_ok)
        elif is_v850_kombi:
            gw_hint = tr(
                "Будет получен доступ Supplier Level 7 (SL 7) и считаны все 132 блока EEL DataFlash "
                "(0x0001..0x0084: иммо WFS5, транспондеры, пробег, кодировка, ключи FD11) по штатному UDS 0x23. В память ничего не пишется.",
                "Supplier Level 7 (SL 7) will be established and all 132 EEL DataFlash records "
                "(0x0001..0x0084: WFS5 immo, transponders, odometer, coding, FD11 keys) will be read over standard UDS 0x23. Nothing is written to memory.",
            )
            self.body.addWidget(hint(gw_hint))
            self.btn_ok = button(tr("Считать блок (SL 7)", "Read ECU (SL 7)"), "PrimaryBtn", slot=self.accept)
            self.finish(ok=self.btn_ok)
        elif is_kombi:
            missing_df_ident = not any(
                it.get("did") == "F189" and str(it.get("value") or "").strip() for it in ident.get("ident", [])
            )
            if missing_df_ident:
                rec_warn = Callout("warn")
                rec_warn.label.setText(
                    tr(
                        "Идентификация DataFlash (DID F187 / F189) на приборной панели отсутствует или повреждена. "
                        "Для восстановления панели из резервной копии нажмите <b>«Восстановить из копии…»</b>.",
                        "DataFlash identification (DID F187 / F189) is missing or corrupted on the instrument cluster. "
                        "Click <b>“Recover from backup…”</b> to restore the cluster from a saved Dflash.bin backup.",
                    )
                )
                self.body.addWidget(rec_warn)
                self.btn_read_anyway = button(tr("Считать как есть", "Read anyway"), "GhostBtn", slot=self.accept)
                self.btn_ok = button(
                    tr("Восстановить из копии…", "Recover from backup…"),
                    "PrimaryBtn",
                    slot=self._choose_restore,
                )
                self.finish(self.btn_read_anyway, ok=self.btn_ok)
            else:
                if ident.get("via_gateway"):
                    gw_hint = tr(
                        "Через мост шлюза J533 будут считаны DataFlash (64 КБ) и Extra Area (IDCODE), "
                        "после чего шлюз вернётся в штатный режим.",
                        "DataFlash (64 KB) and Extra Area (IDCODE) will be read via the J533 gateway bridge, "
                        "then the gateway returns to normal mode.",
                    )
                else:
                    gw_hint = tr(
                        "Будут считаны DataFlash (64 КБ) и Extra Area (IDCODE). В память ничего не пишется.",
                        "DataFlash (64 KB) and Extra Area (IDCODE) will be read. Nothing is written to memory.",
                    )
                self.body.addWidget(hint(gw_hint))
                self.btn_restore = button(
                    tr("Восстановить из копии…", "Write backup…"),
                    "GhostBtn",
                    slot=self._choose_restore,
                )
                self.btn_ok = button(tr("Считать блок", "Read the ECU"), "PrimaryBtn", slot=self.accept)
                self.finish(self.btn_restore, ok=self.btn_ok)
        elif is_mrr:
            via_gw = bool(ident.get("via_gateway", False))
            gw_br = bool(ident.get("gateway_bridge", ident.get("bridge_available", False)))
            caps = set(ident.get("capabilities") or ())
            xcp_ok = (not via_gw and (conn.interface in BRIDGE_NATIVE_INTERFACES or "memory" in caps)) or (
                via_gw and gw_br
            )
            if mem_unavail and not xcp_ok:
                info_box = Callout("info")
                info_box.label.setText(mem_unavail)
                self.body.addWidget(info_box)
            if xcp_ok:
                mrr_hint = tr(
                    "Будут считаны паспорт, статус CP, 7 контрольных точек Code Flash, дамп DFLASH0 (64 КиБ, ключи IKA/GFA) "
                    "и ошибки DTC. Если XcpGate (DID 0x0902 bit 3) закрыт, программа откроет его автоматически; Code Flash не изменяется.",
                    "Passport, CP status, 7 Code Flash CP sites, DFLASH0 (64 KiB, IKA/GFA keys), and DTCs will be read. "
                    "If XcpGate (DID 0x0902 bit 3) is closed, ContiTool opens it automatically; Code Flash is not modified.",
                )
            else:
                mrr_hint = tr(
                    "Будут считаны паспорт, статус защиты компонентов и ошибки DTC по UDS (в память ничего не пишется).",
                    "Passport, Component Protection status, and DTCs will be read over UDS (nothing is written to memory).",
                )
            self.body.addWidget(hint(mrr_hint))
            self.btn_ok = button(tr("Считать блок", "Read the ECU"), "PrimaryBtn", slot=self.accept)
            self.finish(ok=self.btn_ok)
        elif is_ars4b:
            via_gw = bool(ident.get("via_gateway", False))
            gw_br = bool(ident.get("gateway_bridge", ident.get("bridge_available", False)))
            caps = set(ident.get("capabilities") or ())
            xcp_ok = (not via_gw and (conn.interface in BRIDGE_NATIVE_INTERFACES or "memory" in caps)) or (
                via_gw and gw_br
            )
            if mem_unavail and not xcp_ok:
                info_box = Callout("info")
                info_box.label.setText(mem_unavail)
                self.body.addWidget(info_box)
            if xcp_ok:
                ars_hint = tr(
                    "Будут считаны паспорт, ошибки DTC и состояние CP / SWaP с ключами IKA / GFA по XCP "
                    "(29-бит 0x1BFEBA00/01). Если XCP-гейт (DID 0x51CC) закрыт, программа откроет его "
                    "автоматически; флеш-память не изменяется.",
                    "Passport, DTCs, and the CP / SWaP state with the IKA / GFA keys will be read over XCP "
                    "(29-bit 0x1BFEBA00/01). If the XCP gate (DID 0x51CC) is closed, ContiTool opens it "
                    "automatically; flash memory is not modified.",
                )
            else:
                ars_hint = tr(
                    "Будут считаны паспорт и ошибки DTC по UDS (в память ничего не пишется). "
                    "Чтение состояния CP / SWaP и ключей IKA / GFA требует прямого подключения к радару "
                    "с raw-CAN адаптером.",
                    "Passport and DTCs will be read over UDS (nothing is written to memory). "
                    "Reading the CP / SWaP state and the IKA / GFA keys needs a direct radar connection "
                    "with a raw-CAN adapter.",
                )
            self.body.addWidget(hint(ars_hint))
            self.btn_ok = button(tr("Считать блок", "Read the ECU"), "PrimaryBtn", slot=self.accept)
            self.finish(ok=self.btn_ok)
        elif is_elv:
            via_gw = bool(ident.get("via_gateway", False))
            gw_br = bool(ident.get("gateway_bridge", ident.get("bridge_available", False)))
            caps = set(ident.get("capabilities") or ())
            df_ok = (not via_gw and (conn.interface in BRIDGE_NATIVE_INTERFACES or "memory" in caps)) or (
                via_gw and gw_br
            )
            if mem_unavail and not df_ok:
                info_box = Callout("info")
                info_box.label.setText(mem_unavail)
                self.body.addWidget(info_box)
            if df_ok and not via_gw:
                elv_hint = tr(
                    "Будут считаны паспорт, 32 КБ Data Flash (VIN, ключ иммо K_5, IDp/IDac, все 47 записей), "
                    "проверка ключа 22 02F9 и ошибки DTC. В память ничего не пишется.",
                    "Passport, 32 KB Data Flash (VIN, immo key K_5, IDp/IDac, all 47 records), "
                    "22 02F9 key check, and DTCs will be read. Nothing is written to memory.",
                )
            elif df_ok:
                elv_hint = tr(
                    "Сначала будут считаны паспорт, статус WFS5 и ошибки DTC по UDS (в память ничего не пишется). "
                    "Чтение 32 КБ Data Flash через мост шлюза 3Q0 доступно в рабочем окне 2B ELV.",
                    "Passport, WFS5 status, and DTCs will be read over UDS first (nothing is written). "
                    "Reading 32 KB Data Flash via the 3Q0 gateway bridge is available inside the 2B ELV workspace.",
                )
            elif via_gw:
                elv_hint = tr(
                    "Через этот шлюз доступны только статус, ошибки DTC и привязка с известным ключом по UDS "
                    "(в память ничего не пишется). Для чтения 32 КБ Data Flash нужно прямое подключение к CAN или шлюз 3Q0 с мостом.",
                    "Through this gateway, only UDS status, DTCs, and adaptation with a known key are available "
                    "(nothing is written). Reading 32 KB Data Flash needs direct CAN or a 3Q0 bridge.",
                )
            else:
                elv_hint = tr(
                    "С этим адаптером доступны только статус, ошибки DTC и привязка с известным ключом по UDS "
                    "(в память ничего не пишется). Для чтения 32 КБ Data Flash нужен нативный CAN-адаптер "
                    "(CANable / SLCAN / PCAN / Kvaser / Vector).",
                    "With this adapter, only UDS status, DTCs, and adaptation with a known key are available "
                    "(nothing is written). Reading 32 KB Data Flash needs a native CAN adapter "
                    "(CANable / SLCAN / PCAN / Kvaser / Vector).",
                )
            self.body.addWidget(hint(elv_hint))
            self.btn_ok = button(tr("Считать блок", "Read the ECU"), "PrimaryBtn", slot=self.accept)
            self.finish(ok=self.btn_ok)
        elif is_bcm:
            if mem_unavail:
                info_box = Callout("info")
                info_box.label.setText(mem_unavail)
                self.body.addWidget(info_box)
            self.body.addWidget(
                hint(
                    tr(
                        "Будут считаны паспорт, статус защиты компонентов и ошибки DTC по UDS "
                        "(в память ничего не пишется).",
                        "Passport, Component Protection status, and DTCs will be read over UDS "
                        "(nothing is written to memory).",
                    )
                )
            )
            self.btn_ok = button(tr("Считать блок", "Read the ECU"), "PrimaryBtn", slot=self.accept)
            self.finish(ok=self.btn_ok)
        else:
            self.body.addWidget(
                hint(
                    tr(
                        "Будет снята полная копия памяти (CodeFlash, Uflash, DataFlash, EEPROM, OPBT — около 1,5 мин). "
                        "В память ничего не пишется.",
                        "A full memory backup will be read (CodeFlash, Uflash, DataFlash, EEPROM, OPBT — ~1.5 min). "
                        "Nothing is written to memory.",
                    )
                )
            )
            self.btn_ok = button(tr("Считать блок", "Read the ECU"), "PrimaryBtn", slot=self.accept)
            self.finish(ok=self.btn_ok)

    def _choose_restore(self) -> None:
        self.restore_chosen = True
        self.accept()
