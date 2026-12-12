"""Confirmation dialogs for ARS4B operations."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QWidget

from contitool.core.ars4b import ars4b_describe_swap_groups
from contitool.gui.ars4b.reports import format_size
from contitool.gui.widgets.page import Callout, Dialog, button, hint
from contitool.i18n import tr


class Ars4bWriteKeysDialog(Dialog):
    """Confirmation before writing the IKA / GFA key container into the radar NvM."""

    def __init__(
        self,
        *,
        new_ika: str | None,
        new_gfa: str | None,
        part_number: str,
        parent: QWidget | None = None,
    ) -> None:
        title = tr("Запись ключей IKA / GFA в радар ARS4B", "Write IKA / GFA keys to ARS4B radar")
        subtitle = f"13 ACC Radar · Continental ARS4B · {part_number}"
        super().__init__(parent, title, subtitle, width=620)
        self.body.setSpacing(10)

        lines = []
        if new_ika:
            lines.append(
                tr(
                    f"Новый IKA (DID 0x00BE): <code>{new_ika}</code>",
                    f"New IKA (DID 0x00BE): <code>{new_ika}</code>",
                )
            )
        if new_gfa:
            lines.append(
                tr(
                    f"Целевой GFA (DID 0x00BD): <code>{new_gfa}</code>",
                    f"Target GFA (DID 0x00BD): <code>{new_gfa}</code>",
                )
            )
        what_html = tr(
            "<b>Что сделает программа:</b> зашифрует контейнер ключей текущим IKA радара и запишет его по UDS "
            "(<code>2E 00BE</code> — индивидуальный ключ, <code>2E 00BD</code> — групповой ключ автомобиля), "
            "затем выполнит перезагрузку (<code>UDS 11 02</code>).",
            "<b>What ContiTool will do:</b> encrypt the key container under the radar's current IKA and write it over UDS "
            "(<code>2E 00BE</code> — individual key, <code>2E 00BD</code> — vehicle group key), "
            "then reboot the ECU (<code>UDS 11 02</code>).",
        )
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        if lines:
            lbl_keys = hint("<br>".join(lines))
            lbl_keys.setTextFormat(Qt.TextFormat.RichText)
            self.body.addWidget(lbl_keys)

        warn_box = Callout("warn")
        warn_box.label.setText(
            tr(
                "<b>Не отключайте питание +12 В и CAN-адаптер</b> до завершения записи и перезагрузки радара. "
                "Перед записью сохраните текущие ключи радара.",
                "<b>Keep +12 V power and CAN adapter connected</b> until the write and radar reboot finish. "
                "Save the current radar keys before writing.",
            )
        )
        self.body.addWidget(warn_box)

        self.btn_ok = button(tr("Записать ключи", "Write keys"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)


class Ars4bFlashDialog(Dialog):
    """Confirmation before erasing and reprogramming the application block of the ARS4B radar."""

    def __init__(
        self,
        *,
        image_name: str,
        image_bytes: int,
        driver_name: str,
        part_number: str,
        db51_name: str | None = None,
        via_gateway: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        title = tr("Прошивка приложения ARS4B", "Flash ARS4B Application")
        subtitle = f"13 ACC Radar · Continental ARS4B · {part_number}"
        super().__init__(parent, title, subtitle, width=650)
        self.body.setSpacing(10)

        db51_clause_ru = (
            f"запишет согласованный калибровочный блок <b>{db51_name}</b> (<code>0x51</code>, DataFlash <code>0x00800000</code>, без ошибки <code>B200087</code>), "
            if db51_name
            else ""
        )
        db51_clause_en = (
            f"program matching calibration block <b>{db51_name}</b> (<code>0x51</code>, DataFlash <code>0x00800000</code>, preventing <code>B200087</code>), "
            if db51_name
            else ""
        )
        what_html = tr(
            f"<b>Что сделает программа:</b> переведёт радар в загрузчик VFBL (<code>10 02</code>), "
            f"загрузит подписанный драйвер флеши <code>DB_30</code> (<b>{driver_name}</b>), "
            f"{db51_clause_ru}"
            f"сотрёт сегмент приложения <code>0x50</code>, запрограммирует образ <b>{image_name}</b> "
            f"({format_size(image_bytes)}) по адресу <code>0x00FC0000</code> с верификацией каждого блока, "
            f"откроет launch-gate и перезагрузит радар (<code>UDS 11 01</code>).",
            f"<b>What ContiTool will do:</b> enter the VFBL bootloader (<code>10 02</code>), upload the signed "
            f"<code>DB_30</code> flash driver (<b>{driver_name}</b>), "
            f"{db51_clause_en}"
            f"erase application segment <code>0x50</code>, "
            f"program <b>{image_name}</b> ({format_size(image_bytes)}) at <code>0x00FC0000</code> with per-chunk "
            f"verification, open the launch gate, and reset the ECU (<code>UDS 11 01</code>).",
        )
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        if via_gateway:
            gw_box = Callout("warn")
            gw_box.label.setText(
                tr(
                    "<b>Прошивка через RAM-мост шлюза J533:</b> заглушите двигатель, включите зажигание (<b>KL15 ON</b>) "
                    "и подключите зарядное устройство АКБ. По завершении сбросьте ошибки связи (<code>U112100</code>).",
                    "<b>Flashing via J533 gateway RAM bridge:</b> keep engine OFF, ignition ON (<b>KL15 ON</b>), "
                    "and connect a battery charger. Clear communication DTCs (<code>U112100</code>) afterwards.",
                )
            )
            self.body.addWidget(gw_box)

        warn_box = Callout("warn")
        warn_box.label.setText(
            tr(
                "<b>Не отключайте питание +12 В и CAN-адаптер</b> до завершения прошивки и перезагрузки радара. "
                "При прерывании записи радар остаётся в загрузчике VFBL и восстанавливается повторной прошивкой.",
                "<b>Keep +12 V power and CAN adapter connected</b> until flashing and reboot finish. "
                "If interrupted, the radar stays in VFBL and can be recovered by flashing again.",
            )
        )
        self.body.addWidget(warn_box)

        self.btn_ok = button(tr("Прошить в радар", "Flash radar"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)


class Ars4bAutoPatchDialog(Dialog):
    """Confirmation before reading the application from the unit, patching CP/SWaP, and flashing it back."""

    def __init__(
        self,
        *,
        driver_name: str,
        part_number: str,
        cp_off: bool,
        swap_groups: tuple[int, int, int, int] | None,
        suppress_cp_errors: bool = False,
        resume_dir: Path | None = None,
        via_gateway: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        title = tr("Деактивация CP и активация SWaP (Code Flash)", "CP Deactivation & SWaP Activation (Code Flash)")
        subtitle = f"13 ACC Radar · Continental ARS4B · {part_number}"
        super().__init__(parent, title, subtitle, width=660)
        self.body.setSpacing(10)

        bullets: list[str] = []
        if cp_off:
            bullets.append(
                tr(
                    "• <b>Защита компонентов (CP):</b> полное отключение (<code>CP OFF</code>)",
                    "• <b>Component Protection (CP):</b> disabled (<code>CP OFF</code>)",
                )
            )
        if suppress_cp_errors:
            bullets.append(
                tr(
                    "• <b>Ошибки автомата CP:</b> погашены (<code>U110000</code>, <code>U110100</code>, <code>U111400</code>)",
                    "• <b>CP fault codes:</b> suppressed (<code>U110000</code>, <code>U110100</code>, <code>U111400</code>)",
                )
            )
        if swap_groups is not None:
            rows = ars4b_describe_swap_groups(swap_groups)
            active_rows = [f"<code>{r['fsid_short']}</code> ({r['label']})" for r in rows if r["active"]]
            sw_summary = (
                "<br>  ".join(active_rows) if active_rows else tr("все группы отключены", "all groups disabled")
            )
            bullets.append(
                tr(
                    f"• <b>Функции SWaP / FeC ({swap_groups[0]}, {swap_groups[1]}, {swap_groups[2]}, {swap_groups[3]}):</b><br>  {sw_summary}",
                    f"• <b>SWaP / FeC features ({swap_groups[0]}, {swap_groups[1]}, {swap_groups[2]}, {swap_groups[3]}):</b><br>  {sw_summary}",
                )
            )
        else:
            bullets.append(
                tr(
                    "• <b>Функции SWaP / FeC:</b> без изменений (остаются заводские лицензии радара)",
                    "• <b>SWaP / FeC features:</b> unchanged (keep factory licenses)",
                )
            )

        what_html = tr(
            f"<b>Что сделает программа:</b> считает текущую прошивку из радара по XCP <code>UPLOAD 0xF5</code> "
            f"(с сохранением бэкапа <code>app.bin</code> + <code>dflash.bin</code>), применит патч с пересчётом CRC-32 "
            f"и прошьёт пропатченный образ через встроенный драйвер <b>{driver_name}</b>:<br>"
            + "<br>".join(bullets),
            f"<b>What ContiTool will do:</b> read the current firmware from the radar via XCP <code>UPLOAD 0xF5</code> "
            f"(saving <code>app.bin</code> + <code>dflash.bin</code> backup), apply the patch with CRC-32 compensation, "
            f"and flash the patched image using <b>{driver_name}</b>:<br>" + "<br>".join(bullets),
        )
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        if resume_dir is not None:
            res_box = Callout("info")
            res_box.label.setText(
                tr(
                    f"<b>Найдена незавершённая сессия чтения:</b> докачка продолжится с сохранённого места в папке "
                    f"<code>{resume_dir.name}</code>.",
                    f"<b>Interrupted read session found:</b> reading will resume from the saved offset in "
                    f"<code>{resume_dir.name}</code>.",
                )
            )
            self.body.addWidget(res_box)

        time_box = Callout("info")
        time_box.label.setText(
            tr(
                "<b>Время выполнения:</b> чтение 1.75 МиБ по блочному XCP <code>UPLOAD 0xF5 (240 Б)</code> занимает "
                "~3–10 мин, прошивка через UDS VFBL — ~1.5 мин (~24 КиБ/с). При прерывании следующий запуск автоматически "
                "использует уже считанный дамп без повторного чтения.",
                "<b>Estimated time:</b> reading 1.75 MiB via block XCP <code>UPLOAD 0xF5 (240 B)</code> takes ~3–10 min, "
                "and VFBL UDS flashing takes ~1.5 min (~24 KiB/s). If interrupted, the next run automatically reuses "
                "the saved backup without re-reading.",
            )
        )
        self.body.addWidget(time_box)

        if via_gateway:
            gw_box = Callout("warn")
            gw_box.label.setText(
                tr(
                    "<b>Работа через RAM-мост шлюза J533:</b> включите зажигание (<b>KL15 ON</b>) и подключите зарядное устройство АКБ.",
                    "<b>Operating via J533 gateway RAM bridge:</b> switch ignition ON (<b>KL15 ON</b>) and connect a battery charger.",
                )
            )
            self.body.addWidget(gw_box)

        pwr_box = Callout("warn")
        pwr_box.label.setText(
            tr(
                "<b>Не отключайте питание +12 В и CAN-адаптер</b> во время стирания и записи флеш-памяти.",
                "<b>Keep +12 V power and CAN adapter connected</b> during flash erase and programming.",
            )
        )
        self.body.addWidget(pwr_box)

        self.btn_ok = button(
            tr("Считать, пропатчить и прошить", "Read, patch & flash"), "PrimaryBtn", slot=self.accept
        )
        self.finish(ok=self.btn_ok)


class Ars4bUnlockXcpDialog(Dialog):
    """Confirmation before flashing an engineering `X-ODX` over UDS to open XCP (`0xDCBA`) and read keys/NvM."""

    def __init__(
        self,
        *,
        unlock_x_name: str,
        current_sw: str,
        target_action_ru: str,
        target_action_en: str,
        part_number: str,
        via_gateway: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        title = tr("Открытие XCP через инженерный X-ODX", "Unlock XCP via Engineering X-ODX")
        subtitle = f"13 ACC Radar · Continental ARS4B · {part_number}"
        super().__init__(parent, title, subtitle, width=660)
        self.body.setSpacing(10)

        what_html = tr(
            f"<b>Почему требуется X-ODX на стоковом не-X ПО ({current_sw}):</b> заводская непатченая серийная прошивка "
            f"при каждом старте записывает в NvM маркер <code>0x2345</code> (<code>FEE блок 0x0004</code>), который "
            f"<b>одновременно отключает XCP и в приложении, и в загрузчике VFBL (FbL)</b>.<br><br>"
            f"<b>Что сделает программа (~45 с):</b> прошьёт по штатному UDS подписанный инженерный контейнер "
            f"<b>{unlock_x_name}</b>, включит шлюз XCP (<code>2E 51CC 01 → 0xDCBA</code>) и сразу выполнит: "
            f"<b>{target_action_ru}</b>.",
            f"<b>Why X-ODX is required on stock non-X SW ({current_sw}):</b> unpatched factory series firmware writes "
            f"marker <code>0x2345</code> (<code>FEE block 0x0004</code>) on startup, which <b>disables XCP in both the "
            f"application and the VFBL (FbL) bootloader</b>.<br><br>"
            f"<b>What ContiTool will do (~45 s):</b> flash the factory-signed engineering container <b>{unlock_x_name}</b> "
            f"over standard UDS, arm the XCP gate (<code>2E 51CC 01 → 0xDCBA</code>), and immediately perform: "
            f"<b>{target_action_en}</b>.",
        )
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        preserve_box = Callout("info")
        preserve_box.label.setText(
            tr(
                "<b>Ключи и кодировка сохраняются:</b> область NvM FEE (<code>0x00808000..0x00817FFF</code> — ключи "
                "<code>IKA / GFA</code>, счётчик CP, лицензии SWaP и кодировка <code>0x0600</code>) и заводской блок "
                "<code>0x00F9D3B8</code> при прошивке ODX <b>не затрагиваются</b>. Раздел основной прошивки "
                "(<code>Application 0x00FC0000</code>) заменится на инженерное ПО <code>X390</code> — вернуть серийное ПО "
                "с открытым XCP можно в любой момент кнопкой «Патч и прошивка из ODX / FRF…».",
                "<b>Keys & coding are preserved:</b> the NvM FEE clusters (<code>0x00808000..0x00817FFF</code> — "
                "<code>IKA / GFA</code> keys, CP counter, SWaP licenses, and <code>0x0600</code> coding) and factory "
                "dataset <code>0x00F9D3B8</code> are <b>never touched</b> during ODX flashing. The main firmware slot "
                "(<code>Application 0x00FC0000</code>) will become engineering SW <code>X390</code> — you can flash "
                "patched series SW with permanently open XCP afterwards via 'Patch & flash from ODX / FRF…'.",
            )
        )
        self.body.addWidget(preserve_box)

        if via_gateway:
            gw_box = Callout("warn")
            gw_box.label.setText(
                tr(
                    "<b>Работа через RAM-мост шлюза J533:</b> включите зажигание (<b>KL15 ON</b>) и подключите зарядное устройство АКБ.",
                    "<b>Operating via J533 gateway RAM bridge:</b> switch ignition ON (<b>KL15 ON</b>) and connect a battery charger.",
                )
            )
            self.body.addWidget(gw_box)

        pwr_box = Callout("warn")
        pwr_box.label.setText(
            tr(
                "<b>Не отключайте питание +12 В и CAN-адаптер</b> до завершения прошивки и чтения.",
                "<b>Keep +12 V power and CAN adapter connected</b> until flashing and reading complete.",
            )
        )
        self.body.addWidget(pwr_box)

        self.btn_ok = button(tr("Прошить X-ODX и считать", "Flash X-ODX & read"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)


class Ars4bOdxPatchFlashDialog(Dialog):
    """Confirmation before patching a local `.odx` / `.frf` / `.bin` and flashing `DB_51` + patched `DB_50` directly."""

    def __init__(
        self,
        *,
        source_name: str,
        sw_label: str,
        has_db51: bool,
        part_number: str,
        cp_off: bool,
        swap_groups: tuple[int, int, int, int] | None,
        suppress_cp_errors: bool = False,
        unlock_x_name: str | None = None,
        via_gateway: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        title = tr("Патч и прямая прошивка из ODX / FRF", "Direct Patch & Flash from ODX / FRF")
        subtitle = f"13 ACC Radar · Continental ARS4B · {part_number}"
        super().__init__(parent, title, subtitle, width=660)
        self.body.setSpacing(10)

        bullets: list[str] = []
        if unlock_x_name:
            bullets.append(
                tr(
                    f"• <b>Авто-открытие XCP (стоковое не-X ПО):</b> сначала по UDS прошьётся инженерный "
                    f"<b>{unlock_x_name}</b> (открывает <code>0xDCBA</code> без потери ключей <code>IKA/GFA</code> и кодировки), "
                    f"после чего сразу запишется пропатченное серийное ПО <b>{source_name}</b> с постоянно открытым XCP",
                    f"• <b>Auto XCP unlock (stock non-X SW):</b> flashes engineering <b>{unlock_x_name}</b> over UDS "
                    f"first (opens <code>0xDCBA</code> while preserving <code>IKA/GFA</code> keys & coding), then immediately "
                    f"flashes patched series SW <b>{source_name}</b> with permanently open XCP",
                )
            )
        if cp_off:
            bullets.append(
                tr(
                    "• <b>Защита компонентов (CP):</b> полное отключение (<code>CP OFF</code>)",
                    "• <b>Component Protection (CP):</b> disabled (<code>CP OFF</code>)",
                )
            )
        if suppress_cp_errors:
            bullets.append(
                tr(
                    "• <b>Ошибки автомата CP:</b> погашены (<code>U110000</code>, <code>U110100</code>, <code>U111400</code>)",
                    "• <b>CP fault codes:</b> suppressed (<code>U110000</code>, <code>U110100</code>, <code>U111400</code>)",
                )
            )
        if swap_groups is not None:
            rows = ars4b_describe_swap_groups(swap_groups)
            active_rows = [f"<code>{r['fsid_short']}</code> ({r['label']})" for r in rows if r["active"]]
            sw_summary = (
                "<br>  ".join(active_rows) if active_rows else tr("все группы отключены", "all groups disabled")
            )
            bullets.append(
                tr(
                    f"• <b>Функции SWaP / FeC ({swap_groups[0]}, {swap_groups[1]}, {swap_groups[2]}, {swap_groups[3]}):</b><br>  {sw_summary}",
                    f"• <b>SWaP / FeC features ({swap_groups[0]}, {swap_groups[1]}, {swap_groups[2]}, {swap_groups[3]}):</b><br>  {sw_summary}",
                )
            )
        else:
            bullets.append(
                tr(
                    "• <b>Функции SWaP / FeC:</b> без изменений (остаются заводские лицензии радара)",
                    "• <b>SWaP / FeC features:</b> unchanged (keep factory licenses)",
                )
            )
        if has_db51:
            bullets.append(
                tr(
                    "• <b>Калибровки DataFlash (DB_51, 0x00800000):</b> штатная запись с заводской подписью RSA-1024 "
                    "(исключает ошибку <code>B200087</code> «Несовместимое ПО»; ключи CP и кодировка в NvM не затрагиваются)",
                    "• <b>DataFlash calibration (DB_51, 0x00800000):</b> programmed with factory RSA-1024 signature "
                    "(prevents <code>B200087</code> 'Incompatible software'; CP keys & coding in NvM remain untouched)",
                )
            )

        timing_ru = (
            "за ~2.5 мин (с авто-открытием XCP через X-ODX)"
            if unlock_x_name
            else "за ~1.5 мин (без промежуточного <code>X390</code> и без 10-минутного чтения)"
        )
        timing_en = (
            "in ~2.5 min (including auto XCP unlock via X-ODX)"
            if unlock_x_name
            else "in ~1.5 min (no intermediate <code>X390</code> flash and no 10-minute read)"
        )
        what_html = tr(
            f"<b>Что сделает программа:</b> распакует <b>{source_name}</b> ({sw_label}), применит патч CP / SWaP / XCP "
            f"с пересчётом CRC-32 и напрямую прошьёт радар через загрузчик VFBL {timing_ru}:<br>"
            + "<br>".join(bullets),
            f"<b>What ContiTool will do:</b> unpack <b>{source_name}</b> ({sw_label}), apply the CP / SWaP / XCP patch "
            f"with CRC-32 compensation, and flash the radar directly via VFBL {timing_en}:<br>"
            + "<br>".join(bullets),
        )
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        if via_gateway:
            gw_box = Callout("warn")
            gw_box.label.setText(
                tr(
                    "<b>Работа через RAM-мост шлюза J533:</b> включите зажигание (<b>KL15 ON</b>) и подключите зарядное устройство АКБ.",
                    "<b>Operating via J533 gateway RAM bridge:</b> switch ignition ON (<b>KL15 ON</b>) and connect a battery charger.",
                )
            )
            self.body.addWidget(gw_box)

        pwr_box = Callout("warn")
        pwr_box.label.setText(
            tr(
                "<b>Не отключайте питание +12 В и CAN-адаптер</b> до завершения прошивки и перезагрузки радара.",
                "<b>Keep +12 V power and CAN adapter connected</b> until flashing and radar reboot complete.",
            )
        )
        self.body.addWidget(pwr_box)

        self.btn_ok = button(tr("Пропатчить и прошить", "Patch & flash"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)
