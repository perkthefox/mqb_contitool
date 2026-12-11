"""Working screen for VAG MQB 13 ACC Radar / J428 — Continental ARS4B (2Q0 907 572, NXP S32R274)."""

from __future__ import annotations

from collections.abc import Callable
import inspect
import json
from pathlib import Path
from typing import Any

from PySide6.QtCore import QSize, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool.can.ars4b import (
    Ars4bXcpLockedError,
    can_ars4b_flash_app,
    can_ars4b_patch_and_flash_image,
    can_ars4b_read_app,
    can_ars4b_read_keys,
    can_ars4b_read_memory,
    can_ars4b_read_patch_flash,
    can_ars4b_status,
    can_ars4b_write_keys,
)
from contitool.can.bridge import BRIDGE_NATIVE_INTERFACES
from contitool.can.ecus import DiscoveredEcu, can_uds_clear_dtc, can_uds_read_dtc
from contitool.core import dtc as dtc_mod
from contitool.core.ars4b import (
    ARS4B_APP_BASE,
    ARS4B_BRES_BASE,
    ARS4B_BRES_SIZE,
    ARS4B_DB30_CHECK_PAYLOAD,
    ARS4B_DB30_STREAM,
    ARS4B_DEFAULT_SWAP_GROUPS,
    ARS4B_DFLASH_ADDR,
    ARS4B_DFLASH_SIZE,
    ARS4B_READ_REGIONS,
    ARS4B_SWAP_GROUPS,
    ARS4B_SWAP_PRESETS,
    ARS4B_UDS_RX_ID,
    ARS4B_UDS_TX_ID,
    ARS4B_VFBL_BASE,
    ARS4B_VFBL_SIZE,
    apply_app_patch,
    ars4b_describe_patched_swap,
    ars4b_describe_swap_groups,
    ars4b_describe_swap_table,
    ars4b_support_info,
    extract_ars4b_odx_app_image,
    extract_ars4b_odx_db51_block,
    inspect_app_patch,
    is_ars4b_engineering_x_sw,
    is_ars4b_odx_or_frf_bytes,
    parse_descriptor,
    resolve_companion_db51_for_app_file,
    serialize_ars4b_db51_sidecar,
)
from contitool.gui import theme
from contitool.gui.connection import CanConnection, ensure_ready
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.page import (
    Callout,
    Dialog,
    Section,
    TextResultDialog,
    button,
    clear_layout,
    divider,
    group_label,
    hint,
    pill,
    run_dialog,
    set_pill,
    status_readout,
    vdivider,
)
from contitool.gui.worker import OperationRunner
from contitool.gui.workspace import _remember_recent
from contitool.i18n import subscribe_lang_change, tr
from contitool.storage import DUMPS, WRITES, new_session, unit_name

ARS4B_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("main", ("cp_keys", "memory")),
    ("service", ("status", "dtc")),
)

_LEGACY_TAB_ALIASES: dict[str, str] = {
    "keys": "cp_keys",
    "patch": "cp_keys",
    "flash": "memory",
}

_CP_DTC_DISPLAY_CODES = frozenset({"U110100", "U110000", "U111400"})

_REGION_TITLES: dict[str, tuple[str, str]] = {
    "app": ("Application (основная прошивка)", "Application (main firmware)"),
    "dflash": ("Data Flash (NvM / калибровки)", "Data Flash (NvM / calibration)"),
    "vfbl": ("Загрузчик VFBL", "VFBL Bootloader"),
    "bres": ("BRES (Boot Manager)", "BRES (Boot Manager)"),
}


def _ars4b_nav_title(key: str) -> str:
    norm = _LEGACY_TAB_ALIASES.get(key, key)
    return {
        "cp_keys": tr("Защита компонентов", "Component protection"),
        "memory": tr("Память и прошивка", "Memory & flashing"),
        "status": tr("Паспорт и статус", "Passport & status"),
        "dtc": tr("Ошибки (DTC)", "Fault codes (DTC)"),
    }[norm]


def _fmt_size_kib(n_bytes: int) -> str:
    if n_bytes >= 1024 * 1024 and n_bytes % (512 * 1024) == 0:
        mb = n_bytes / (1024 * 1024)
        return tr(f"{mb:.1f} МиБ", f"{mb:.1f} MiB")
    if n_bytes >= 1024 * 1024:
        mb = n_bytes / (1024 * 1024)
        return tr(f"{mb:.2f} МиБ", f"{mb:.2f} MiB")
    if n_bytes >= 1024:
        return tr(f"{n_bytes // 1024} КиБ", f"{n_bytes // 1024} KiB")
    return tr(f"{n_bytes} Б", f"{n_bytes} B")


def _cp_tone(active: bool) -> str:
    return "err" if active else "ok"


def _dpdu_supports_raw_can() -> bool:
    """Return False when an active D-PDU link is proven incapable of arbitrary 29-bit raw CAN."""
    from contitool.can import dpdu

    sess = getattr(dpdu, "_session", None)
    if sess is not None and not getattr(sess, "spent", False):
        return bool(getattr(sess, "every_id_raw", False))
    return True


def _call_ars4b(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Forward gateway routing kwargs to `can_ars4b_*` when `fn` accepts them."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        params = {}
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if not has_varkw and params:
        for opt_k in (
            "via_gateway",
            "gateway_bridge",
            "gateway_channel",
            "swap_groups",
            "odx_container",
            "db51_block",
            "via_vfbl",
            "unlock_odx_bytes",
            "unlock_first",
        ):
            if opt_k in kwargs and opt_k not in params:
                kwargs.pop(opt_k)
    return fn(*args, **kwargs)


def _normalize_ars4b_dtcs(raw_dtcs: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Decode raw `{code, status}` DTC dicts through `describe_ars4b` and sort active faults first."""
    if raw_dtcs is None:
        return []
    active: list[dict[str, Any]] = []
    stored: list[dict[str, Any]] = []
    for item in raw_dtcs:
        if not isinstance(item, dict):
            continue
        code_int = item.get("code_int")
        if not isinstance(code_int, int):
            raw_c = str(item.get("code") or "").strip()
            try:
                code_int = int(raw_c, 16) if raw_c.lower().startswith("0x") else int(raw_c, 16)
            except ValueError:
                continue
        st_raw = item.get("status", 0x08)
        if isinstance(st_raw, int):
            st_byte = st_raw & 0xFF
        else:
            st_str = str(st_raw).strip()
            try:
                st_byte = int(st_str, 16) if st_str.lower().startswith("0x") else int(st_str, 0)
            except ValueError:
                st_byte = 0x08
        grp = dtc_mod.group(st_byte)
        if grp == "untested":
            continue
        disp, desc = dtc_mod.describe_ars4b(code_int)
        entry = {
            "code": f"0x{code_int:06X}",
            "code_int": code_int,
            "display": disp,
            "description": desc,
            "status": f"0x{st_byte:02X}",
            "status_text": dtc_mod.status_text(st_byte),
            "group": grp,
            "active": grp == "active",
        }
        if grp == "active":
            active.append(entry)
        else:
            stored.append(entry)
    return active + stored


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
            lines.append(tr(f"Новый IKA (DID 0x00BE): <code>{new_ika}</code>", f"New IKA (DID 0x00BE): <code>{new_ika}</code>"))
        if new_gfa:
            lines.append(tr(f"Целевой GFA (DID 0x00BD): <code>{new_gfa}</code>", f"Target GFA (DID 0x00BD): <code>{new_gfa}</code>"))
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
            f"({_fmt_size_kib(image_bytes)}) по адресу <code>0x00FC0000</code> с верификацией каждого блока, "
            f"откроет launch-gate и перезагрузит радар (<code>UDS 11 01</code>).",
            f"<b>What ContiTool will do:</b> enter the VFBL bootloader (<code>10 02</code>), upload the signed "
            f"<code>DB_30</code> flash driver (<b>{driver_name}</b>), "
            f"{db51_clause_en}"
            f"erase application segment <code>0x50</code>, "
            f"program <b>{image_name}</b> ({_fmt_size_kib(image_bytes)}) at <code>0x00FC0000</code> with per-chunk "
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
            sw_summary = "<br>  ".join(active_rows) if active_rows else tr("все группы отключены", "all groups disabled")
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
            f"и прошьёт пропатченный образ через встроенный драйвер <b>{driver_name}</b>:<br>" + "<br>".join(bullets),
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

        self.btn_ok = button(tr("Считать, пропатчить и прошить", "Read, patch & flash"), "PrimaryBtn", slot=self.accept)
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
            sw_summary = "<br>  ".join(active_rows) if active_rows else tr("все группы отключены", "all groups disabled")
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
            f"с пересчётом CRC-32 и напрямую прошьёт радар через загрузчик VFBL {timing_ru}:<br>" + "<br>".join(bullets),
            f"<b>What ContiTool will do:</b> unpack <b>{source_name}</b> ({sw_label}), apply the CP / SWaP / XCP patch "
            f"with CRC-32 compensation, and flash the radar directly via VFBL {timing_en}:<br>" + "<br>".join(bullets),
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


class _Ars4bNavRow(QWidget):
    """Unified ContiTool sidebar row: page name on left, quiet semantic status pill on right."""

    def __init__(self) -> None:
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 0, 10, 0)
        lay.setSpacing(8)
        self.lbl_name = QLabel()
        self.pill = pill()
        lay.addWidget(self.lbl_name, 1)
        lay.addWidget(self.pill, 0, Qt.AlignmentFlag.AlignVCenter)

    def set_active(self, active: bool) -> None:
        f = self.lbl_name.font()
        f.setWeight(f.Weight.DemiBold if active else f.Weight.Normal)
        self.lbl_name.setFont(f)
        self.lbl_name.setStyleSheet(f"color: {'#FFFFFF' if active else theme.TEXT};")


class Ars4bScreen(QWidget):
    """Workspace for VAG MQB 13 ACC Radar — Continental ARS4B (2Q0 907 572)."""

    changed = Signal()
    close_requested = Signal()
    open_terminal_requested = Signal(str)
    note = Signal(str)

    def __init__(
        self,
        conn: CanConnection,
        runner: OperationRunner,
        *,
        cluster_provider: Callable[[], dict[str, Any] | None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.conn = conn
        self.runner = runner
        self._cluster_provider = cluster_provider

        self._is_open = False
        self._session_gen: int = 0
        self._offline_mode = False
        self._dpdu_xcp_capable = True
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 2
        self._key = "cp_keys"
        self._last_rendered_key = ""

        self._passport: dict[str, Any] = {}
        self._status: dict[str, Any] = {}
        self._keys: dict[str, Any] = {}
        self._dtcs: list[dict[str, Any]] | None = None
        self._gate_error: str | None = None
        self._last_mem_report: dict[str, Any] = {}
        self._last_flash_report: dict[str, Any] = {}
        self._last_app_report: dict[str, Any] = {}

        # Key pairing form drafts
        self._draft_cur_ika: str | None = None
        self._draft_new_ika: str = ""
        self._draft_new_gfa: str | None = None
        self._draft_write_reset: bool = True

        # Memory & flashing drafts
        self._draft_region: str = "app"
        self._draft_addr: str = ""
        self._draft_len: str = ""
        self._draft_read_via_vfbl: bool = False
        self._unlock_x_odx_path: Path | None = None

        self._app_image_path: Path | None = None
        self._driver_image_path: Path | None = None
        self._check_payload_path: Path | None = None
        self._patch_source_path: Path | None = None
        self._patched_image_path: Path | None = None
        self._patch_report: dict[str, Any] | None = None
        self._file_inspect_cache: tuple[str, int, int, dict[str, Any]] | None = None
        self._show_patch_sites: bool = False

        # CP & 4-group SWaP drafts
        self._draft_cp_off: bool = True
        self._draft_suppress_cp_errors: bool = False
        self._draft_swap_keep: bool = False
        self._draft_swap_groups: list[int] = list(ARS4B_DEFAULT_SWAP_GROUPS)
        self._draft_swap_level: int = 3  # kept for legacy callers
        self._draft_bypass_self_check: bool = True
        self._draft_with_dflash: bool = True

        self._can_action_buttons: list[tuple[QPushButton, bool, bool]] = []
        self._swap_group_combos: list[QComboBox] = []

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        outer.addWidget(self._build_identity())

        split = QHBoxLayout()
        split.setContentsMargins(0, 0, 0, 0)
        split.setSpacing(0)
        split.addWidget(self._build_nav())
        split.addWidget(self._build_page_area(), 1)
        outer.addLayout(split, 1)

        self.conn.changed.connect(self._on_conn_or_busy)
        self.runner.busy_changed.connect(self._on_busy_changed)
        self._unsub = subscribe_lang_change(self._on_lang_changed)
        self.destroyed.connect(lambda *_a, u=self._unsub: u())
        self.select("cp_keys")
        self.refresh()

    # ────────────────────────────── Public State API ──────────────────────────────

    @property
    def is_open(self) -> bool:
        return self._is_open

    @property
    def part_number(self) -> str:
        pn = self._passport.get("part_number") or self._passport.get("hw_part_number")
        if pn:
            return str(pn)
        return tr("Радар ARS4B", "ARS4B Radar")

    @property
    def via_gateway(self) -> bool:
        return self._via_gateway

    @property
    def gateway_bridge(self) -> bool:
        return self._gateway_bridge

    @property
    def gateway_channel(self) -> int:
        return self._gateway_channel

    def _reset_session_state(self) -> None:
        self._session_gen += 1
        self._dpdu_xcp_capable = True
        self._passport = {}
        self._status = {}
        self._keys = {}
        self._dtcs = None
        self._gate_error = None
        self._last_mem_report = {}
        self._last_flash_report = {}
        self._last_app_report = {}
        self._draft_cur_ika = None
        self._draft_new_ika = ""
        self._draft_new_gfa = None
        self._draft_write_reset = True
        self._draft_region = "app"
        self._draft_addr = ""
        self._draft_len = ""
        self._draft_read_via_vfbl = False
        self._app_image_path = None
        self._driver_image_path = None
        self._check_payload_path = None
        self._patch_source_path = None
        self._patched_image_path = None
        self._patch_report = None
        self._file_inspect_cache = None
        self._show_patch_sites = False

    def _unit_folder_name(self) -> str:
        hw_pn = str(self._passport.get("hw_part_number") or self._passport.get("part_number") or "")
        fazit = str(self._passport.get("fazit") or "")
        u = unit_name(hw_pn, fazit)
        if u != "unknown":
            return u
        if hw_pn:
            fallback = unit_name(hw_pn, "ARS4B")
            if fallback != "unknown":
                return fallback
        return "ars4b_radar"

    def _ars4b_session_dir(self, kind: str, *, dumps: bool = False) -> Path | None:
        try:
            return new_session(self.conn.out_dir, self._unit_folder_name(), kind, dumps=dumps)
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("Ошибка создания папки сессии", "Session folder error"),
                str(exc),
            )
            return None

    def _callback_valid(self, expected_gen: int | None) -> bool:
        if not _qt_valid(self) or not self._is_open:
            return False
        if expected_gen is not None and self._session_gen != expected_gen:
            return False
        return True

    def select(self, key: str) -> None:
        norm = _LEGACY_TAB_ALIASES.get(key, key)
        if norm in self._nav_items:
            self.nav.setCurrentItem(self._nav_items[norm])

    def open_from_discovered(
        self,
        ecu: DiscoveredEcu | None = None,
        *,
        via_gateway: bool = False,
        gateway_bridge: bool = False,
        gateway_channel: int = 2,
        auto_read: bool = True,
    ) -> None:
        self._reset_session_state()
        self._is_open = True
        self._offline_mode = False
        if ecu is not None:
            self._via_gateway = bool(ecu.via_gateway)
            self._gateway_bridge = bool(ecu.bridge_available)
            self._gateway_channel = 2 if ecu.gateway_channel is None else int(ecu.gateway_channel)
            if ecu.capabilities:
                self._dpdu_xcp_capable = "memory" in ecu.capabilities
            self._passport = {
                "part_number": ecu.part_number,
                "sw_version": ecu.sw_version,
                "hw_part_number": ecu.hw_number,
                "hw_version": ecu.hw_version,
                "fazit": ecu.fazit,
                "system_name": ecu.system_name,
                "vin": ecu.vin,
            }
        else:
            self._via_gateway = bool(via_gateway)
            self._gateway_bridge = bool(gateway_bridge)
            self._gateway_channel = int(gateway_channel)
        self._key = "cp_keys"
        self.select("cp_keys")
        self.refresh()
        self.changed.emit()
        if auto_read and self._can_enabled():
            gen = self._session_gen
            QTimer.singleShot(
                0,
                lambda g=gen: self._callback_valid(g) and self.action_read_status(),
            )

    def open_from_status_result(
        self,
        res: dict[str, Any],
        *,
        gateway_bridge: bool = False,
        gateway_channel: int = 2,
    ) -> None:
        self._reset_session_state()
        self._is_open = True
        self._offline_mode = False
        self._via_gateway = bool(res.get("via_gateway", False))
        self._gateway_bridge = bool(gateway_bridge or res.get("gateway_bridged", False))
        self._gateway_channel = int(gateway_channel)
        self._key = "cp_keys"
        self.select("cp_keys")
        self._on_status_read(res)

    def open_offline(self, path: Path | None = None) -> None:
        """Open the ARS4B workspace offline from a JSON report, an application binary/ODX/FRF, or a DataFlash dump."""
        self._reset_session_state()
        self._is_open = True
        self._offline_mode = True
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 2
        target_tab = "status"
        if path is not None and path.is_file():
            try:
                if path.suffix.lower() == ".json":
                    data = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        self._apply_offline_json(data)
                    sib_app = path.parent / "app.bin"
                    if sib_app.is_file() and sib_app.stat().st_size >= 0x40060:
                        with sib_app.open("rb") as fh:
                            fh.seek(0x40010)
                            if fh.read(8) == b"GRMSTRM\x00":
                                self._patch_source_path = sib_app
                                self._app_image_path = sib_app
                    target_tab = "status"
                else:
                    raw = path.read_bytes()
                    if len(raw) >= 0x40060 and raw[0x40010:0x40018] == b"GRMSTRM\x00":
                        self._patch_source_path = path
                        self._app_image_path = path
                        target_tab = "cp_keys"
                    elif (
                        len(raw) in (32728, 32768, 65536, 131072)
                        and raw[:8] == b"GRMSTRM\x00"
                        and (b"ARS410" in raw[:0x100] or int.from_bytes(raw[0x10:0x14], "big") == 0x00800000)
                    ):
                        self._last_mem_report = {
                            "region": "dflash",
                            "address": "0x00800000",
                            "length": len(raw),
                            "file": str(path),
                        }
                        target_tab = "memory"
                    else:
                        self._patch_source_path = path
                        self._app_image_path = path
                        target_tab = "cp_keys"
                _remember_recent(path.parent)
            except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
                self.note.emit(tr(f"Ошибка загрузки файла ARS4B: {exc}", f"Error loading ARS4B file: {exc}"))
        self._key = target_tab
        self.select(target_tab)
        self.refresh()
        self.changed.emit()

    def _apply_offline_json(self, data: dict[str, Any]) -> None:
        if isinstance(data.get("passport"), dict) and data["passport"]:
            self._passport = dict(data["passport"])
        if isinstance(data.get("dtcs"), list):
            self._dtcs = _normalize_ars4b_dtcs(data["dtcs"])
        state_obj: dict[str, Any] = {}
        if isinstance(data.get("state"), dict) and data["state"]:
            state_obj = dict(data["state"])
        elif isinstance(data.get("status"), dict) and data["status"]:
            state_obj = dict(data["status"])
        elif any(k in data for k in ("ika_hex", "gfa_hex", "ks_meta_hex", "cp_counter", "swap_table")):
            state_obj = {
                k: v
                for k, v in data.items()
                if k
                not in (
                    "ecu",
                    "ecu_kind",
                    "passport",
                    "dtcs",
                    "saved_files",
                    "session_dir",
                    "via_gateway",
                    "gate_error",
                    "memory",
                )
            }
        keys_obj: dict[str, Any] = (
            dict(data["keys"]) if isinstance(data.get("keys"), dict) and data["keys"] else dict(state_obj)
        )
        if state_obj:
            self._status = dict(state_obj)
        if keys_obj:
            self._keys = dict(keys_obj)
            if not self._status:
                self._status = dict(keys_obj)
            if keys_obj.get("ram_layout_valid") is not False:
                ika = str(keys_obj.get("ika_hex") or "")
                gfa = str(keys_obj.get("gfa_hex") or "")
                if ika:
                    self._draft_cur_ika = ika.upper()
                if gfa and self._draft_new_gfa is None:
                    self._draft_new_gfa = gfa.upper()
        if isinstance(data.get("memory"), dict) and data["memory"]:
            self._last_mem_report = dict(data["memory"])
        if not self._status and data.get("gate_error"):
            self._gate_error = str(data["gate_error"])

    def close_ars4b(self) -> None:
        self._is_open = False
        self._offline_mode = False
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 2
        self._key = "cp_keys"
        self._reset_session_state()
        self.changed.emit()

    def set_routing(self, *, via_gateway: bool, gateway_bridge: bool, gateway_channel: int = 2) -> None:
        self._via_gateway = bool(via_gateway)
        self._gateway_bridge = bool(gateway_bridge)
        self._gateway_channel = int(gateway_channel)
        self.refresh()

    # ────────────────────────────── Layout Builders ──────────────────────────────

    def _build_identity(self) -> QWidget:
        self.sec_id = QFrame()
        self.sec_id.setObjectName("IdentityBar")
        body = QVBoxLayout(self.sec_id)
        body.setContentsMargins(24, 10, 24, 10)
        body.setSpacing(8)

        head = QHBoxLayout()
        head.setSpacing(10)
        self.lbl_pn = QLabel()
        self.lbl_pn.setObjectName("PartNumber")
        self.lbl_pn.setFont(mono_font(18, bold=True))
        self.lbl_pn.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        self.lbl_sys = QLabel()
        self.lbl_sys.setObjectName("Hint")
        self.sep_source = vdivider()
        self.sep_source.setFixedHeight(14)
        self.pill_source = QLabel()
        self.pill_source.setObjectName("Hint")

        head.addWidget(self.lbl_pn, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addWidget(self.lbl_sys, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addWidget(self.sep_source, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addWidget(self.pill_source, 0, Qt.AlignmentFlag.AlignVCenter)
        head.addStretch(1)

        self.btn_poll_top = button("", slot=self.action_read_status)
        self.btn_export_top = button("", slot=self.action_export_json)
        self.btn_term_top = button("", slot=lambda: self.open_terminal_requested.emit("ars4b"))
        self.btn_close_top = button("", "GhostBtn", slot=self.close_requested.emit)
        for b in (self.btn_poll_top, self.btn_export_top, self.btn_term_top, self.btn_close_top):
            b.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            head.addWidget(b)
        body.addLayout(head)
        body.addWidget(divider())

        self.grid_id = QGridLayout()
        self.grid_id.setHorizontalSpacing(20)
        self.grid_id.setVerticalSpacing(2)
        body.addLayout(self.grid_id)
        return self.sec_id

    def _build_nav(self) -> QWidget:
        pane = QFrame()
        pane.setObjectName("NavPane")
        pane.setFixedWidth(284)
        lay = QVBoxLayout(pane)
        lay.setContentsMargins(6, 6, 6, 0)
        lay.setSpacing(0)

        self.nav = QListWidget()
        self.nav.setObjectName("Nav")
        self.nav_rows: dict[str, _Ars4bNavRow] = {}
        self._nav_items: dict[str, QListWidgetItem] = {}
        self._group_labels: dict[str, QLabel] = {}
        for group, keys in ARS4B_GROUPS:
            head = QListWidgetItem(self.nav)
            head.setFlags(Qt.ItemFlag.NoItemFlags)
            head.setSizeHint(QSize(0, 24))
            lbl = group_label()
            lbl.setContentsMargins(12, 7, 0, 0)
            self.nav.setItemWidget(head, lbl)
            self._group_labels[group] = lbl
            for key in keys:
                item = QListWidgetItem(self.nav)
                item.setData(Qt.ItemDataRole.UserRole, key)
                item.setSizeHint(QSize(0, 32))
                nav_row = _Ars4bNavRow()
                self.nav.setItemWidget(item, nav_row)
                self.nav_rows[key] = nav_row
                self._nav_items[key] = item
        self.nav.currentItemChanged.connect(self._on_nav)
        lay.addWidget(self.nav, 1)

        self.nav_dumps = QFrame()
        self.nav_dumps.setObjectName("NavDumps")
        nd_lay = QVBoxLayout(self.nav_dumps)
        nd_lay.setContentsMargins(16, 10, 16, 12)
        nd_lay.setSpacing(4)
        self.lbl_state_hdr = group_label()
        nd_lay.addWidget(self.lbl_state_hdr)
        self.state_list = QVBoxLayout()
        self.state_list.setContentsMargins(0, 1, 0, 0)
        self.state_list.setSpacing(3)
        nd_lay.addLayout(self.state_list)
        lay.addWidget(self.nav_dumps)
        return pane

    def _build_page_area(self) -> QWidget:
        self.page_area = QScrollArea()
        self.page_area.setWidgetResizable(True)
        self.page_area.setFrameShape(QFrame.Shape.NoFrame)
        self.page_area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        return self.page_area

    def _on_nav(self, item: QListWidgetItem | None, _prev: QListWidgetItem | None) -> None:
        key = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        if key:
            self._key = str(key)
            for k, nav_row in self.nav_rows.items():
                nav_row.set_active(k == self._key)
            self._render_page()

    # ────────────────────────────── Architectural Helpers ──────────────────────────────

    @staticmethod
    def _compact_section(title: str, desc: str = "") -> Section:
        sec = Section()
        sec.set_text(title, desc)
        sec.lbl_title.setWordWrap(True)
        sec.lbl_title.setMinimumWidth(0)
        sec.head.setStretch(0, 1)
        sec.head.setStretch(1, 0)
        sec.head.setContentsMargins(16, 10, 16, 2)
        sec.body.setContentsMargins(16, 4, 16, 12)
        sec.body.setSpacing(9)
        return sec

    @staticmethod
    def _ledger_row(name: str, val: str, tone: str = "muted", tip: str = "") -> QWidget:
        w = QWidget()
        if tip:
            w.setToolTip(tip)
        lay = QHBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        lbl_n = QLabel(name)
        lbl_n.setObjectName("Hint")
        if tone == "muted":
            set_tone(lbl_n, "muted")
        lbl_v = QLabel(val)
        lbl_v.setFont(mono_font(11))
        set_tone(lbl_v, tone if tone in ("warn", "err", "info", "ok") else "muted")
        lay.addWidget(lbl_n, 1)
        lay.addWidget(lbl_v, 0, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return w

    @staticmethod
    def _kv_cell(label_txt: str, val_txt: str, *, mono: bool = True, tone: str = "") -> QWidget:
        cell = QWidget()
        lay = QVBoxLayout(cell)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(2)
        lk = group_label(label_txt)
        lv = QLabel(val_txt or "—")
        if mono:
            lv.setFont(mono_font(12, bold=(tone in ("ok", "warn", "err"))))
        lv.setWordWrap(True)
        lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        if tone:
            set_tone(lv, tone)
        lay.addWidget(lk)
        lay.addWidget(lv)
        return cell

    @staticmethod
    def _field_box(
        caption: str,
        control: QWidget,
        *,
        badge_text: str = "",
        badge_tone: str = "muted",
        trailing: tuple[QWidget, ...] = (),
        tip: str = "",
    ) -> tuple[QWidget, QLabel]:
        cell = QWidget()
        if tip:
            cell.setToolTip(tip)
        vlay = QVBoxLayout(cell)
        vlay.setContentsMargins(0, 0, 0, 0)
        vlay.setSpacing(3)

        top = QHBoxLayout()
        top.setContentsMargins(1, 0, 1, 0)
        top.setSpacing(6)
        lbl_cap = group_label(caption)
        lbl_cap.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        lbl_badge = QLabel(badge_text)
        lbl_badge.setFont(mono_font(10))
        set_tone(lbl_badge, badge_tone)
        if not badge_text:
            lbl_badge.hide()
        top.addWidget(lbl_cap, 1)
        top.addWidget(lbl_badge, 0)
        vlay.addLayout(top)

        if isinstance(control, QComboBox):
            control.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
            control.setMinimumContentsLength(5)
            control.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        elif isinstance(control, QLineEdit):
            control.setMinimumWidth(0)
            control.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        elif isinstance(control, QLabel):
            control.setMinimumWidth(0)
            control.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

        if trailing:
            in_row = QHBoxLayout()
            in_row.setContentsMargins(0, 0, 0, 0)
            in_row.setSpacing(6)
            in_row.addWidget(control, 1)
            for btn_w in trailing:
                btn_w.setCursor(Qt.CursorShape.PointingHandCursor)
                in_row.addWidget(btn_w)
            vlay.addLayout(in_row)
        else:
            vlay.addWidget(control)
        return cell, lbl_badge

    @staticmethod
    def _bind_hex_validator(ed: QLineEdit, badge: QLabel, expected_bytes: int, *, allow_empty: bool = True) -> None:
        def _check(txt: str) -> None:
            raw = "".join(txt.split()).replace("0x", "").replace("0X", "")
            if not raw:
                set_tone(ed, "")
                badge.setText(tr("авто / пусто", "auto / empty") if allow_empty else f"0/{expected_bytes * 2}")
                set_tone(badge, "muted" if allow_empty else "err")
                if badge.parent() is not None:
                    badge.setVisible(True)
                return
            hex_ok = all(c in "0123456789abcdefABCDEF" for c in raw)
            exact = hex_ok and len(raw) == expected_bytes * 2
            set_tone(ed, "" if exact else "err")
            badge.setText(
                f"{len(raw) // 2}/{expected_bytes} B"
                if len(raw) % 2 == 0
                else f"{len(raw)}/{expected_bytes * 2}"
            )
            set_tone(badge, "ok" if exact else "err")
            if badge.parent() is not None:
                badge.setVisible(True)

        ed.textChanged.connect(_check)
        _check(ed.text())

    @staticmethod
    def _metric_strip(items: list[tuple[str, str, str]]) -> QFrame:
        strip = QFrame()
        strip.setObjectName("MetaStrip")
        strip.setMinimumWidth(0)
        lay = QHBoxLayout(strip)
        lay.setContentsMargins(14, 9, 14, 9)
        lay.setSpacing(12)
        for idx, (cap, val, tone) in enumerate(items):
            if idx > 0:
                sep = vdivider()
                sep.setFixedHeight(28)
                lay.addWidget(sep, 0, Qt.AlignmentFlag.AlignVCenter)
            col = QVBoxLayout()
            col.setContentsMargins(0, 0, 0, 0)
            col.setSpacing(2)
            lk = group_label(cap)
            lk.setWordWrap(True)
            lk.setMinimumWidth(0)
            lk.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            lv = QLabel(val)
            lv.setFont(mono_font(12, bold=(tone in ("ok", "warn", "err"))))
            lv.setWordWrap(True)
            lv.setMinimumWidth(0)
            lv.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            if tone in ("ok", "warn", "err", "info", "muted"):
                set_tone(lv, tone)
            lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            col.addWidget(lk)
            col.addWidget(lv)
            lay.addLayout(col, 1)
        return strip

    def _register_can_btn(
        self,
        btn: QPushButton,
        *,
        needs_xcp: bool = False,
        needs_flash_write: bool = False,
    ) -> QPushButton:
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._can_action_buttons.append((btn, needs_xcp, needs_flash_write))
        self._apply_btn_enabled(btn, needs_xcp=needs_xcp, needs_flash_write=needs_flash_write)
        return btn

    def _apply_btn_enabled(self, btn: QPushButton, *, needs_xcp: bool, needs_flash_write: bool) -> None:
        can_ok = self._can_enabled()
        xcp_ok = can_ok and self._xcp_available()
        btn.setEnabled(xcp_ok if (needs_flash_write or needs_xcp) else can_ok)

    def _copy_text(self, value: str, label: str) -> None:
        cleaned = value.strip()
        if not cleaned or cleaned == "—":
            return
        cb = QGuiApplication.clipboard()
        if cb is not None:
            cb.setText(cleaned)
            self.note.emit(tr(f"Скопировано в буфер обмена: {label}", f"Copied to clipboard: {label}"))

    @staticmethod
    def _open_folder_on_disk(folder: Path) -> None:
        if folder.exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    # ────────────────────────────── Reactive Updates ──────────────────────────────

    def _can_enabled(self) -> bool:
        return bool(self.conn.ready and not self.conn.busy_reason() and not self.runner.is_busy)

    def _xcp_available(self) -> bool:
        iface = self.conn.interface or "slcan"
        if self._via_gateway and not self._gateway_bridge:
            return False
        if iface in BRIDGE_NATIVE_INTERFACES:
            return True
        if iface == "dpdu":
            return _dpdu_supports_raw_can() and self._dpdu_xcp_capable
        return False

    def _snapshot_routing(self) -> tuple[str, str, bool, bool, int]:
        return (
            self.conn.port,
            self.conn.interface,
            self._via_gateway,
            self._gateway_bridge,
            self._gateway_channel,
        )

    def _on_conn_or_busy(self) -> None:
        self._dpdu_xcp_capable = True
        if not self._is_open or not _qt_valid(self):
            return
        self._refresh_identity()
        self._sync_action_buttons()

    def _on_busy_changed(self, _busy: bool) -> None:
        if not self._is_open or not _qt_valid(self):
            return
        self._refresh_identity()
        self._sync_action_buttons()

    def _on_lang_changed(self, _lang: str) -> None:
        if not _qt_valid(self):
            return
        self.refresh()

    def _sync_action_buttons(self) -> None:
        alive: list[tuple[QPushButton, bool, bool]] = []
        for btn, needs_xcp, needs_flash_write in self._can_action_buttons:
            if _qt_valid(btn):
                self._apply_btn_enabled(btn, needs_xcp=needs_xcp, needs_flash_write=needs_flash_write)
                alive.append((btn, needs_xcp, needs_flash_write))
        self._can_action_buttons = alive

    def refresh(self) -> None:
        if not _qt_valid(self):
            return
        self._refresh_identity()
        self._refresh_nav()
        self._render_page()

    def _refresh_identity(self) -> None:
        p = self._passport
        busy = self.runner.is_busy
        can_ok = self._can_enabled()

        self.lbl_pn.setText(self.part_number)
        sys_raw = p.get("system_name") or "ARS4B"
        self.lbl_sys.setText(tr(f"13 ACC · {sys_raw}", f"13 ACC · {sys_raw}"))

        if self._offline_mode:
            self.pill_source.setText(tr("Офлайн", "Offline"))
            set_tone(self.pill_source, "muted")
        elif self._via_gateway:
            if self._xcp_available():
                self.pill_source.setText(
                    tr(
                        f"J533 RAM-мост ch{self._gateway_channel}",
                        f"J533 RAM-Bridge ch{self._gateway_channel}",
                    )
                )
                set_tone(self.pill_source, "ok")
            else:
                self.pill_source.setText(
                    tr(
                        f"J533 ch{self._gateway_channel} (только UDS)",
                        f"J533 ch{self._gateway_channel} (UDS only)",
                    )
                )
                set_tone(self.pill_source, "warn")
        elif self._xcp_available():
            self.pill_source.setText(tr("Прямой CAN (UDS + XCP)", "Direct CAN (UDS + XCP)"))
            set_tone(self.pill_source, "info")
        else:
            self.pill_source.setText(tr("Прямой CAN (только UDS)", "Direct CAN (UDS only)"))
            set_tone(self.pill_source, "warn")

        self.btn_poll_top.setText(tr("Опросить радар", "Poll radar"))
        self.btn_poll_top.setEnabled(can_ok)
        self.btn_poll_top.setToolTip(
            tr(
                "Считать паспорт, ошибки DTC и состояние CP / SWaP / ключей",
                "Read the passport, DTCs, and the CP / SWaP / key state",
            )
        )
        self.btn_export_top.setText(tr("Экспорт JSON", "Export JSON"))
        self.btn_export_top.setEnabled(bool(self._passport or self._status or self._keys))
        self.btn_term_top.setText(tr("CAN-терминал", "CAN terminal"))
        self.btn_term_top.setEnabled(not busy)
        self.btn_close_top.setText(tr("Закрыть", "Close"))
        self.btn_close_top.setEnabled(not busy)

        clear_layout(self.grid_id)
        for c in range(8):
            self.grid_id.setColumnStretch(c, 0)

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

        for col, (k, v) in enumerate(top_fields):
            lbl_k = QLabel(k)
            lbl_k.setObjectName("GroupLabel")
            lbl_v = QLabel(v)
            lbl_v.setFont(mono_font(12))
            lbl_v.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.grid_id.addWidget(lbl_k, 0, col)
            self.grid_id.addWidget(lbl_v, 1, col)
        self.grid_id.setColumnStretch(len(top_fields), 1)

    def _refresh_nav(self) -> None:
        st = self._status
        self._group_labels["main"].setText(tr("ОСНОВНОЕ", "MAIN"))
        self._group_labels["service"].setText(tr("СЕРВИС", "SERVICE"))

        for key, nav_row in self.nav_rows.items():
            nav_row.lbl_name.setText(_ars4b_nav_title(key))
            nav_row.set_active(key == self._key)

        cp_active = st.get("cp_active")
        if cp_active is True:
            set_pill(self.nav_rows["cp_keys"].pill, tr("CP активна", "CP active"), "err")
        elif cp_active is False or st.get("cp_counter") is not None:
            set_pill(self.nav_rows["cp_keys"].pill, tr("CP в норме", "CP OK"), "ok")
        elif self._patch_report:
            set_pill(self.nav_rows["cp_keys"].pill, tr("патч готов", "patched"), "ok")
        elif self._keys:
            set_pill(self.nav_rows["cp_keys"].pill, tr("считано", "read"), "info")
        else:
            set_pill(self.nav_rows["cp_keys"].pill, "—", "muted")

        if self._last_flash_report:
            set_pill(self.nav_rows["memory"].pill, tr("прошит", "flashed"), "ok")
        elif self._last_app_report or self._last_mem_report.get("file"):
            set_pill(self.nav_rows["memory"].pill, tr("дамп есть", "saved"), "info")
        else:
            set_pill(self.nav_rows["memory"].pill, tr("не считан", "not read"), "muted")

        if self._passport:
            set_pill(self.nav_rows["status"].pill, str(self._passport.get("sw_version") or "UDS"), "info")
        else:
            set_pill(self.nav_rows["status"].pill, "—", "muted")

        if self._dtcs is None:
            set_pill(self.nav_rows["dtc"].pill, "—", "muted")
        elif not self._dtcs:
            set_pill(self.nav_rows["dtc"].pill, "0", "ok")
        else:
            n_act = sum(1 for d in self._dtcs if d.get("active"))
            set_pill(self.nav_rows["dtc"].pill, f"! {len(self._dtcs)}", "err" if n_act else "warn")

        # Bottom summary ledger
        self.lbl_state_hdr.setText(tr("ДАННЫЕ 13 ACC", "13 ACC DATA"))
        clear_layout(self.state_list)

        cp_cnt = st.get("cp_counter")
        if cp_cnt is not None:
            cp_txt = tr(f"активна ({cp_cnt})", f"active ({cp_cnt})") if cp_active else tr(f"норма ({cp_cnt})", f"OK ({cp_cnt})")
            cp_tone = _cp_tone(bool(cp_active))
        elif cp_active is not None:
            cp_txt = tr("активна (UDS)", "active (UDS)") if cp_active else tr("норма (UDS)", "OK (UDS)")
            cp_tone = _cp_tone(bool(cp_active))
        else:
            cp_txt, cp_tone = "—", "muted"
        self.state_list.addWidget(self._ledger_row(tr("Защита CP", "CP state"), cp_txt, cp_tone))

        sw_rows = ars4b_describe_swap_table(st.get("swap_table") or [])
        if sw_rows:
            act_codes = [r["code"][-4:] for r in sw_rows if r["licensed"] and r["level"] > 0]
            sw_txt = ", ".join(act_codes) if act_codes else tr("нет активных", "none active")
            sw_tone = "ok" if act_codes else "warn"
        else:
            sw_txt, sw_tone = "—", "muted"
        self.state_list.addWidget(self._ledger_row("SWaP / FeC", sw_txt, sw_tone))

        xcp_locked = bool(st.get("xcp_gate_locked"))
        ika = str(self._keys.get("ika_hex") or "")
        ika_none = tr("закрыт", "locked") if xcp_locked else tr("нет", "none")
        self.state_list.addWidget(
            self._ledger_row("IKA (00BE)", tr("считан", "read") if ika else ika_none, "ok" if ika else "muted")
        )
        gfa = str(self._keys.get("gfa_hex") or "")
        self.state_list.addWidget(
            self._ledger_row("GFA (00BD)", tr("считан", "read") if gfa else ika_none, "ok" if gfa else "muted")
        )

        if self._dtcs is None:
            dtc_txt, dtc_tone = "—", "muted"
        elif self._dtcs:
            n_act = sum(1 for d in self._dtcs if d.get("active"))
            dtc_txt = tr(f"{len(self._dtcs)} шт.", f"{len(self._dtcs)}")
            dtc_tone = "err" if n_act else "warn"
        else:
            dtc_txt, dtc_tone = "0", "ok"
        self.state_list.addWidget(self._ledger_row(tr("Ошибки DTC", "DTCs"), dtc_txt, dtc_tone))

    def _render_page(self) -> None:
        self._can_action_buttons = []

        vbar = self.page_area.verticalScrollBar()
        saved_scroll = vbar.value() if self._last_rendered_key == self._key else 0

        page = QWidget()
        page.setObjectName("PageCanvas")
        outer = QHBoxLayout(page)
        outer.setContentsMargins(24, 8, 24, 18)
        outer.setSpacing(0)

        column = QWidget()
        column.setMaximumWidth(960)
        lay = QVBoxLayout(column)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)

        head_row = QHBoxLayout()
        head_row.setContentsMargins(0, 0, 0, 2)
        head_row.setSpacing(10)
        title = QLabel(_ars4b_nav_title(self._key))
        title.setObjectName("PageTitle")
        head_row.addWidget(title)
        head_row.addStretch(1)
        if self._key in ("cp_keys", "memory"):
            if not self._xcp_available():
                head_row.addWidget(status_readout(tr("XCP недоступен (только UDS)", "XCP unavailable (UDS only)"), "warn"))
            elif bool(self._status.get("xcp_gate_locked")):
                head_row.addWidget(
                    status_readout(
                        tr("Серийное не-X ПО · XCP закрыт (0x2345)", "Series non-X SW · XCP locked (0x2345)"),
                        "warn",
                    )
                )
            elif bool(self._passport.get("in_vfbl") or self._status.get("in_vfbl")):
                head_row.addWidget(
                    status_readout(
                        tr("Загрузчик VFBL (FbL) · XCP 240 Б", "VFBL Bootloader (FbL) · XCP 240 B"),
                        "info",
                    )
                )
            else:
                head_row.addWidget(status_readout(tr("XCP UPLOAD 0xF5 (240 Б)", "XCP UPLOAD 0xF5 (240 B)"), "ok"))
        lay.addLayout(head_row)

        if self._via_gateway and self._gateway_bridge:
            if self._xcp_available():
                gw_box = Callout("info")
                gw_box.label.setText(
                    tr(
                        f"Блок подключён через шлюз J533: операции XCP (чтение ключей, чтение памяти, прошивка) "
                        f"выполняются через прозрачный RAM-мост J533 ch3 ↔ ch{self._gateway_channel}.",
                        f"Connected via J533 gateway: XCP operations (key read, memory read, flashing) "
                        f"run through the J533 ch3 ↔ ch{self._gateway_channel} RAM bridge.",
                    )
                )
                lay.addWidget(gw_box)
            else:
                gw_box = Callout("warn")
                gw_box.label.setText(
                    tr(
                        f"Шлюз J533 поддерживает RAM-мост ch3 ↔ ch{self._gateway_channel}, но выбранный адаптер "
                        f"(«{self.conn.interface}») не поддерживает мост XCP — нужен нативный raw-CAN адаптер "
                        "или VAS 6154 / VNCI с полным RawMode.",
                        f"The J533 gateway supports the ch3 ↔ ch{self._gateway_channel} RAM bridge, but the selected "
                        f"adapter (“{self.conn.interface}”) cannot carry XCP bridge traffic — a native raw-CAN adapter "
                        "or VAS 6154 / VNCI with full RawMode is required.",
                    )
                )
                lay.addWidget(gw_box)
        elif self._via_gateway:
            gw_box = Callout("warn")
            gw_box.label.setText(
                tr(
                    "Блок найден за шлюзом J533 без поддержки RAM-моста: XCP за шлюзом недоступен. "
                    "Операции XCP (чтение ключей, чтение памяти, прошивка) требуют шлюз Continental 3Q0 907 530 "
                    "с RAM-мостом ch3 ↔ ch2 или прямое подключение к радару.",
                    "The ECU was found behind a J533 gateway without RAM-bridge support: XCP is unavailable behind the gateway. "
                    "XCP operations (key read, memory read, flashing) require a Continental 3Q0 907 530 gateway "
                    "with the ch3 ↔ ch2 RAM bridge or a direct connection to the radar.",
                )
            )
            lay.addWidget(gw_box)

        if self._passport:
            sup_info = ars4b_support_info(self._ident_items())
            if sup_info.get("warning"):
                tone = str(sup_info.get("tone") or "warn")
                sup_box = Callout("err" if tone == "error" else tone)
                sup_box.label.setText(str(sup_info["warning"]))
                lay.addWidget(sup_box)

        if self._key == "cp_keys":
            self._build_cp_keys_page(lay)
        elif self._key == "memory":
            self._build_memory_page(lay)
        elif self._key == "status":
            self._build_status_page(lay)
        elif self._key == "dtc":
            self._build_dtc_page(lay)

        lay.addStretch(1)
        outer.addWidget(column, 1)
        outer.addStretch(0)

        self.page_area.setUpdatesEnabled(False)
        try:
            old_page = self.page_area.takeWidget()
            self.page_area.setWidget(page)
            if old_page is not None:
                old_page.hide()
                old_page.setParent(self)
                old_page.deleteLater()
            self._last_rendered_key = self._key
            if saved_scroll:
                self.page_area.verticalScrollBar().setValue(saved_scroll)
        finally:
            self.page_area.setUpdatesEnabled(True)
        if saved_scroll:
            QTimer.singleShot(
                0,
                lambda s=saved_scroll: _qt_valid(self) and self.page_area.verticalScrollBar().setValue(s),
            )

    # ────────────────────────────── Page 1: Component Protection & SWaP ──────────────────────────────

    def _classify_fw_mode(self) -> tuple[str, str]:
        """Classify live radar firmware access mode (`engineering_x`, `series_open`, `series_locked`, `in_vfbl`, `unknown`)."""
        sw = str(self._passport.get("sw_version") or self._status.get("sw_profile") or "").strip()
        if bool(self._passport.get("in_vfbl") or self._status.get("in_vfbl")):
            return "in_vfbl", sw
        if bool(self._status.get("xcp_gate_locked")):
            return "series_locked", sw
        if not self._offline_mode and is_ars4b_engineering_x_sw(sw):
            return "engineering_x", sw
        if not self._offline_mode and sw and bool(self._status):
            return "series_open", sw
        return "unknown", sw

    def _build_fw_access_banner(self, *, page_key: str) -> QWidget | None:
        """Render a clear `X` vs `non-X` / `VFBL (FbL)` access banner at the top of `cp_keys` and `memory`."""
        mode, sw = self._classify_fw_mode()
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
        sec_mode = self._compact_section(
            tr(
                f"Стоковое серийное (не-X) ПО {sw_disp}: особенности чтения и патча",
                f"Stock Series (non-X) SW {sw_disp}: Reading & Patching Guide",
            ),
            tr(
                "Чем отличаются инженерные X-прошивки (X371..X390) и стоковые серийные не-X прошивки (0155..0401, P380)",
                "How engineering X-firmwares (X371..X390) differ from stock series non-X firmwares (0155..0401, P380)",
            ),
        )
        sec_mode.head.addWidget(status_readout(tr("XCP закрыт заводом (0x2345)", "XCP factory-locked (0x2345)"), "warn"))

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

        btn_unlock_keys = self._register_can_btn(
            button(
                tr("Открыть XCP (выбрать X-ODX) и считать ключи…", "Unlock XCP (select X-ODX) & read keys…"),
                "PrimaryBtn",
                slot=self.action_unlock_xcp_and_read_keys,
            ),
            needs_xcp=True,
        )
        btn_auto_series_odx = self._register_can_btn(
            button(
                tr("Патч и прошивка ODX…", "Patch & flash series ODX…"),
                slot=self.action_choose_and_patch_flash_file,
            ),
            needs_xcp=True,
            needs_flash_write=True,
        )
        sec_mode.add_footer(btn_unlock_keys, btn_auto_series_odx)
        return sec_mode

    def _build_cp_keys_page(self, lay: QVBoxLayout) -> None:
        st = self._status
        keys = self._keys

        fw_banner = self._build_fw_access_banner(page_key="cp_keys")
        if fw_banner is not None:
            lay.addWidget(fw_banner)

        # ── Card 1: CP OFF + 4-group SWaP / FeC activation ──
        sec_patch = self._compact_section(
            tr(
                "Деактивация защиты компонентов (CP) и активация SWaP / FeC",
                "Component Protection (CP) Deactivation & SWaP / FeC Activation",
            ),
            tr(
                "Прямой патч прошивки Code Flash (все версии ПО 2Q0 907 572: 0155..0401, P380, X371..X390): "
                "отключает защиту компонентов и активирует выбранные функции из 4 групп MQB FeC (1000900x..1000930x).",
                "Direct Code Flash patch (all 2Q0 907 572 SW versions: 0155..0401, P380, X371..X390): "
                "disables Component Protection and activates selected features across the 4 MQB FeC groups (1000900x..1000930x).",
            ),
        )
        cp_active = st.get("cp_active")
        if cp_active is True:
            sec_patch.head.addWidget(status_readout(tr("CP АКТИВНА", "CP ACTIVE"), "err"))
        elif cp_active is False or st.get("cp_counter") is not None:
            sec_patch.head.addWidget(status_readout(tr("CP В НОРМЕ", "CP OK"), "ok"))
        else:
            sw_badge = str(self._passport.get("sw_version") or "").strip()
            badge_txt = (
                tr(f"ПО {sw_badge} · Code Flash", f"SW {sw_badge} · Code Flash")
                if sw_badge
                else tr("2Q0 907 572 · Code Flash", "2Q0 907 572 · Code Flash")
            )
            sec_patch.head.addWidget(status_readout(badge_txt, "info"))

        cp_cnt = st.get("cp_counter")
        if cp_cnt is not None:
            if cp_active:
                cp_kpi, cp_tone = tr(f"АКТИВНА (счётчик {cp_cnt})", f"ACTIVE (counter {cp_cnt})"), "err"
            else:
                cp_kpi, cp_tone = tr(f"Норма (счётчик {cp_cnt})", f"OK (counter {cp_cnt})"), "ok"
        elif cp_active is not None:
            if cp_active:
                cp_kpi, cp_tone = tr("АКТИВНА (U110100)", "ACTIVE (U110100)"), "err"
            else:
                cp_kpi, cp_tone = tr("Норма (UDS)", "OK (UDS)"), "ok"
        else:
            cp_kpi, cp_tone = tr("Не считано", "Not read"), "muted"

        live_swap_rows = ars4b_describe_swap_table(st.get("swap_table") or [])
        if live_swap_rows:
            act_live = [r["code"] for r in live_swap_rows if r["licensed"] and r["level"] > 0]
            live_sw_kpi = ", ".join(c[-4:] for c in act_live) if act_live else tr("Нет активных", "None active")
            live_sw_tone = "ok" if act_live else "warn"
        else:
            live_sw_kpi, live_sw_tone = tr("Не считано", "Not read"), "muted"

        if self._draft_swap_keep:
            target_kpi = tr("Не менять SWaP", "Keep factory SWaP")
            target_tone = "muted"
        else:
            t_rows = ars4b_describe_swap_groups(self._draft_swap_groups)
            t_codes = [r["fsid_short"][-4:] for r in t_rows if r["active"]]
            target_kpi = ", ".join(t_codes) if t_codes else tr("Все выкл.", "All disabled")
            target_tone = "info"

        live_cf_patch = st.get("code_flash_patch") if isinstance(st.get("code_flash_patch"), dict) else None
        if live_cf_patch is not None:
            if live_cf_patch.get("swap_legacy_caller"):
                leg_g = live_cf_patch.get("swap_legacy_groups") or []
                leg_suffix = f" ({', '.join(str(x) for x in leg_g)})" if leg_g else ""
                cf_kpi = tr(
                    f"Устаревший SWaP{leg_suffix} — обновите",
                    f"Legacy SWaP{leg_suffix} — re-flash",
                )
                cf_tone = "warn"
            elif live_cf_patch.get("cp_patched") and live_cf_patch.get("swap_patched"):
                sw_g_live = live_cf_patch.get("swap_groups") or []
                cf_kpi = f"CP OFF + SWaP ({', '.join(str(x) for x in sw_g_live)})"
                cf_tone = "ok"
            elif live_cf_patch.get("cp_patched"):
                cf_kpi, cf_tone = tr("Патч: только CP OFF", "Patched: CP OFF only"), "ok"
            elif live_cf_patch.get("swap_patched"):
                sw_g_live = live_cf_patch.get("swap_groups") or []
                cf_kpi = f"Патч SWaP ({', '.join(str(x) for x in sw_g_live)})"
                cf_tone = "ok"
            elif int(live_cf_patch.get("patched_sites") or 0) == 0:
                cf_kpi, cf_tone = tr("Заводской сток", "Factory stock"), "info"
            else:
                cf_kpi = tr(
                    f"Частичный патч ({live_cf_patch.get('patched_sites', 0)}/{live_cf_patch.get('total_sites', 8)})",
                    f"Partial patch ({live_cf_patch.get('patched_sites', 0)}/{live_cf_patch.get('total_sites', 8)})",
                )
                cf_tone = "warn"
        elif st.get("xcp_gate_locked"):
            cf_kpi, cf_tone = tr("Заводской сток (51CC)", "Factory stock (51CC)"), "info"
        else:
            cf_kpi, cf_tone = tr("Не проверено", "Not probed"), "muted"

        sec_patch.body.addWidget(
            self._metric_strip(
                [
                    (tr("СТАТУС CP В РАДАРЕ", "LIVE CP STATUS"), cp_kpi, cp_tone),
                    (tr("ПАТЧ В ПРОШИВКЕ РАДАРА", "LIVE CODE FLASH PATCH"), cf_kpi, cf_tone),
                    (tr("АКТИВНЫЕ FeC В ОЗУ (3C00)", "ACTIVE RAM FeC (3C00)"), live_sw_kpi, live_sw_tone),
                    (tr("ЦЕЛЕВОЙ НАБОР FeC", "TARGET FeC SET"), target_kpi, target_tone),
                ]
            )
        )

        if live_cf_patch is not None and live_cf_patch.get("swap_legacy_caller"):
            leg_warn = Callout("warn")
            leg_warn.label.setText(
                tr(
                    "<b>Обнаружен устаревший патч SWaP (до rc27):</b> выбранные FeC не активировались в ОЗУ радара "
                    "(при кодировании висят ошибки <code>U101400 FSAT_CODING2SWAP</code>, а в <code>0x3C00</code> "
                    "остаются старые заводские коды). Нажмите «Деактивировать CP / SWaP…» или «Патч и прошивка ODX…», "
                    "чтобы обновить патч.",
                    "<b>Legacy SWaP patch detected (pre-rc27):</b> selected FeCs did not activate in radar RAM "
                    "(causing <code>U101400 FSAT_CODING2SWAP</code> coding faults and stale <code>0x3C00</code> codes). "
                    "Click 'Deactivate CP / activate SWaP…' or 'Patch & flash ODX…' to update the patch.",
                )
            )
            sec_patch.body.addWidget(leg_warn)

        if live_cf_patch is not None and live_cf_patch.get("swap_patched"):
            cf_rows = live_cf_patch.get("swap_rows") or ars4b_describe_patched_swap(live_cf_patch.get("swap_groups") or [])
            if cf_rows:
                lbl_cf_sw = group_label(
                    tr(
                        "ПРОПАТЧЕННЫЕ ФУНКЦИИ SWaP / FeC В CODE FLASH РАДАРА",
                        "PATCHED SWaP / FeC FEATURES IN RADAR CODE FLASH",
                    )
                )
                sec_patch.body.addWidget(lbl_cf_sw)
                sec_patch.body.addWidget(self._build_swap_table(cf_rows))
        elif live_swap_rows:
            sec_patch.body.addWidget(self._build_swap_table(live_swap_rows))

        # Simple checkboxes: CP OFF + Keep SWaP (stacked so narrow windows never clip)
        chk_col = QVBoxLayout()
        chk_col.setContentsMargins(0, 2, 0, 2)
        chk_col.setSpacing(5)
        self.chk_cp_off = QCheckBox(
            tr("Отключить защиту компонентов (CP OFF)", "Disable component protection (CP OFF)")
        )
        self.chk_cp_off.setChecked(self._draft_cp_off)
        self.chk_cp_off.toggled.connect(lambda v: setattr(self, "_draft_cp_off", bool(v)))

        self.chk_suppress_cp_errors = QCheckBox(
            tr(
                "Погасить ошибки автомата CP (U110000 / U110100 / U111400)",
                "Suppress CP automaton fault codes (U110000 / U110100 / U111400)",
            )
        )
        self.chk_suppress_cp_errors.setChecked(self._draft_suppress_cp_errors)
        self.chk_suppress_cp_errors.toggled.connect(
            lambda v: setattr(self, "_draft_suppress_cp_errors", bool(v))
        )

        self.chk_swap_keep = QCheckBox(
            tr("Не трогать SWaP (оставить текущие лицензии)", "Do not touch SWaP (keep current licenses)")
        )
        self.chk_swap_keep.setChecked(self._draft_swap_keep)
        self.chk_swap_keep.toggled.connect(self._on_swap_keep_toggled)
        chk_col.addWidget(self.chk_cp_off)
        chk_col.addWidget(self.chk_suppress_cp_errors)
        chk_col.addWidget(self.chk_swap_keep)
        sec_patch.body.addLayout(chk_col)

        # Preset selector + 4 human-readable FeC group dropdowns (identical to MrrScreen)
        self.cmb_swap_preset = QComboBox()
        cur_tuple = tuple(int(x) for x in self._draft_swap_groups[:4])
        matched_preset = "custom"
        for pr in ARS4B_SWAP_PRESETS:
            self.cmb_swap_preset.addItem(tr(pr["title_ru"], pr["title_en"]), pr["id"])
            if tuple(pr["groups"]) == cur_tuple:
                matched_preset = str(pr["id"])
        self.cmb_swap_preset.addItem(
            tr("Пользовательская комбинация групп (1000900x..1000930x)", "Custom 4-group combination (1000900x..1000930x)"),
            "custom",
        )
        p_idx = self.cmb_swap_preset.findData(matched_preset)
        if p_idx >= 0:
            self.cmb_swap_preset.setCurrentIndex(p_idx)
        self.cmb_swap_preset.setEnabled(not self._draft_swap_keep)
        self.cmb_swap_preset.currentIndexChanged.connect(
            lambda _i, c=self.cmb_swap_preset: self._on_swap_preset_changed(str(c.currentData() or "custom"))
        )
        cell_preset, _ = self._field_box(
            tr("ГОТОВЫЙ НАБОР ФУНКЦИЙ SWaP / FeC (ПРЕСЕТ)", "SWaP / FeC FEATURE PRESET"),
            self.cmb_swap_preset,
            badge_text=f"({cur_tuple[0]}, {cur_tuple[1]}, {cur_tuple[2]}, {cur_tuple[3]})",
            badge_tone="info",
            tip=tr(
                "Выберите готовый пакет под комплектацию автомобиля или настройте каждую из 4 групп FeC ниже. "
                "Если в машине нет навигации MIB, выбирайте пресет «без pACC», чтобы не висела ошибка B163002.",
                "Pick a preset matching the car's equipment or customize each of the 4 FeC groups below. "
                "For cars without MIB navigation, pick a 'without pACC' preset to avoid fault B163002.",
            ),
        )
        sec_patch.body.addWidget(cell_preset)

        grp_grid = QGridLayout()
        grp_grid.setHorizontalSpacing(12)
        grp_grid.setVerticalSpacing(8)
        grp_grid.setColumnStretch(0, 1)
        grp_grid.setColumnStretch(1, 1)
        self._swap_group_combos = []
        for g_idx, g_meta in enumerate(ARS4B_SWAP_GROUPS):
            cmb_g = QComboBox()
            for var_code, (_fsid_int, ru_lbl, en_lbl) in g_meta["variants"].items():
                cmb_g.addItem(tr(ru_lbl, en_lbl), int(var_code))
            v_i = cmb_g.findData(int(self._draft_swap_groups[g_idx]))
            if v_i >= 0:
                cmb_g.setCurrentIndex(v_i)
            cmb_g.setEnabled(not self._draft_swap_keep)
            cmb_g.currentIndexChanged.connect(
                lambda _i, gi=g_idx, c=cmb_g: self._on_swap_group_changed(gi, int(c.currentData() or 0))
            )
            self._swap_group_combos.append(cmb_g)
            cell_g, _ = self._field_box(
                tr(g_meta["title_ru"], g_meta["title_en"]),
                cmb_g,
            )
            grp_grid.addWidget(cell_g, g_idx // 2, g_idx % 2)
        sec_patch.body.addLayout(grp_grid)

        resume_auto = self._peek_resume_dir("ars4b_auto", dumps=True, state_file="app_state.json")
        if resume_auto is not None:
            res_callout = Callout("info")
            res_callout.label.setText(
                tr(
                    f"<b>Доступна докачка чтения:</b> предыдущее чтение в <code>{resume_auto.name}</code> "
                    "было прервано и автоматически продолжится с сохранённого оффсета.",
                    f"<b>Resumable read available:</b> the previous read in <code>{resume_auto.name}</code> "
                    "was interrupted and will automatically continue from the saved offset.",
                )
            )
            sec_patch.body.addWidget(res_callout)

        btn_auto = self._register_can_btn(
            button(
                tr("Деактивировать CP / SWaP…", "Deactivate CP / activate SWaP…"),
                "PrimaryBtn",
                slot=self.action_read_patch_flash,
            ),
            needs_xcp=True,
            needs_flash_write=True,
        )
        btn_patch_flash_odx = self._register_can_btn(
            button(
                tr("Патч и прошивка ODX…", "Patch & flash ODX…"),
                slot=self.action_choose_and_patch_flash_file,
            ),
            needs_xcp=True,
            needs_flash_write=True,
        )
        btn_pick_offline = button(
            tr("Патч в .bin…", "Patch to .bin…"),
            slot=self.action_choose_and_patch_file,
        )
        sec_patch.add_footer(btn_auto, btn_patch_flash_odx, btn_pick_offline)
        lay.addWidget(sec_patch)

        # ── Compact Offline File Patch Card (shown when a file is loaded or patched) ──
        if self._patch_source_path is not None or self._patch_report is not None:
            sec_off = self._compact_section(
                tr("Офлайн-образ приложения на диске", "Offline Application Image on Disk"),
                tr(
                    "Проверка, патч CP / SWaP и быстрая прошивка готового образа (.bin / .odx / .frf) без чтения из радара.",
                    "Inspect, patch CP / SWaP, and flash a local image (.bin / .odx / .frf) without reading over CAN.",
                ),
            )
            src_name = self._patch_source_path.name if self._patch_source_path else "—"
            lbl_src = QLabel(src_name)
            lbl_src.setFont(mono_font(12))
            btn_chg = button(tr("Сменить файл…", "Change file…"), "InlineBtn", slot=self.action_choose_patch_image)
            c_src, _ = self._field_box(
                tr("ВЫБРАННЫЙ ФАЙЛ ОБРАЗА", "SELECTED IMAGE FILE"),
                lbl_src,
                trailing=(btn_chg,),
            )
            sec_off.body.addWidget(c_src)

            src_insp = (
                self._inspect_file_cached(self._patch_source_path)
                if self._patch_source_path is not None and self._patch_source_path.is_file()
                else None
            )
            if src_insp is not None:
                cp_src_txt, cp_src_tone = (
                    (tr("Отключена (CP OFF)", "Disabled (CP OFF)"), "ok")
                    if src_insp.get("cp_patched")
                    else (
                        (tr("Заводской сток", "Factory stock"), "info")
                        if src_insp.get("cp_state") == "stock"
                        else (tr("Частичный патч", "Partial patch"), "warn")
                    )
                )
                if src_insp.get("swap_patched"):
                    sw_g_src = src_insp.get("swap_groups") or []
                    mode_src = src_insp.get("swap_mode")
                    if mode_src == "uniform":
                        sw_src_txt = tr(
                            f"Патч: уровень {sw_g_src[0]} для всех 4 групп ({', '.join(str(x) for x in sw_g_src)})",
                            f"Patched: uniform level {sw_g_src[0]} ({', '.join(str(x) for x in sw_g_src)})",
                        )
                    else:
                        sw_src_txt = tr(
                            f"Патч 4 групп ({', '.join(str(x) for x in sw_g_src)})",
                            f"Patched 4-group ({', '.join(str(x) for x in sw_g_src)})",
                        )
                    sw_src_tone = "ok"
                elif src_insp.get("swap_legacy_caller"):
                    sw_src_txt = tr(
                        "Устаревший патч SWaP (пересохраните для активации в ОЗУ)",
                        "Legacy SWaP patch (re-save to activate RAM FeC)",
                    )
                    sw_src_tone = "warn"
                elif src_insp.get("swap_state") == "stock":
                    sw_src_txt, sw_src_tone = tr("Заводской сток", "Factory stock"), "info"
                else:
                    sw_src_txt, sw_src_tone = tr("Частичный патч", "Partial patch"), "warn"

                sec_off.body.addWidget(
                    self._metric_strip(
                        [
                            (tr("ЗАЩИТА CP В ФАЙЛЕ", "CP IN FILE"), cp_src_txt, cp_src_tone),
                            (tr("ПАТЧ SWaP В ФАЙЛЕ", "SWaP IN FILE"), sw_src_txt, sw_src_tone),
                            ("CRC-32", str(src_insp.get("crc32_calculated") or "—"), "ok" if src_insp.get("crc32_ok") else "err"),
                        ]
                    )
                )
                src_sw_rows = src_insp.get("swap_rows") or (
                    ars4b_describe_patched_swap(src_insp["swap_groups"])
                    if isinstance(src_insp.get("swap_groups"), list)
                    else []
                )
                if src_sw_rows:
                    sec_off.body.addWidget(
                        group_label(
                            tr(
                                "ПРОПАТЧЕННЫЕ ФУНКЦИИ SWaP / FeC В ВЫБРАННОЙ ПРОШИВКЕ",
                                "PATCHED SWaP / FeC FEATURES IN SELECTED FIRMWARE",
                            )
                        )
                    )
                    sec_off.body.addWidget(self._build_swap_table(src_sw_rows))

            if self._patch_report and self._patch_report.get("output"):
                rep = self._patch_report
                out_box = Callout("ok")
                out_box.label.setText(
                    tr(
                        f"Сохранена новая пропатченная копия (выбрана для прошивки): <code>{rep['output']}</code>",
                        f"Saved new patched copy (selected for flashing): <code>{rep['output']}</code>",
                    )
                )
                sec_off.body.addWidget(out_box)

            self.btn_apply_patch = button(
                tr("Сохранить .bin…", "Save .bin…"),
                "PrimaryBtn",
                slot=self.action_apply_patch,
            )
            self.btn_apply_patch.setEnabled(self._patch_source_path is not None)
            self.btn_inspect_patch = button(
                tr("Проверить патч", "Inspect patch"),
                slot=self.action_inspect_patch,
            )
            self.btn_inspect_patch.setEnabled(self._patch_source_path is not None)
            off_btns: list[QPushButton] = [self.btn_apply_patch]
            if self._patch_source_path is not None:
                btn_pf_loaded = self._register_can_btn(
                    button(
                        tr("Патч и прошивка…", "Patch & flash…"),
                        slot=self.action_patch_and_flash_loaded_file,
                    ),
                    needs_xcp=True,
                    needs_flash_write=True,
                )
                off_btns.append(btn_pf_loaded)
            off_btns.append(self.btn_inspect_patch)
            if self._app_image_path is not None:
                odx_sel_off = self._app_image_path.suffix.lower() in (".odx", ".odx-f", ".frf")
                btn_fl_now = self._register_can_btn(
                    button(
                        tr("Прошить образ…", "Flash image…"),
                        slot=self.action_flash_app,
                    ),
                    needs_xcp=not odx_sel_off,
                    needs_flash_write=not odx_sel_off,
                )
                off_btns.append(btn_fl_now)
            sec_off.add_footer(*off_btns)
            lay.addWidget(sec_off)

        # ── Card 2: Radar Keys (IKA / GFA) & Vehicle Pairing ──
        sec_keys = self._compact_section(
            tr("Ключи радара (IKA + GFA) и привязка к автомобилю", "Radar Keys (IKA + GFA) & Vehicle Pairing"),
            tr(
                "Чтение индивидуального ключа IKA (00BE) и группового ключа GFA (00BD) из ОЗУ или напрямую из NvM FEE "
                "через загрузчик VFBL (FbL, с проверкой CRC-16), а также штатная привязка к автомобилю по UDS (2E 00BE / 00BD).",
                "Read individual key IKA (00BE) and vehicle group key GFA (00BD) from RAM or directly from NvM FEE "
                "via the VFBL (FbL) bootloader (CRC-16 verified), or pair the radar to vehicle keys over UDS (2E 00BE / 00BD).",
            ),
        )
        if keys.get("state_source") == "vfbl_nvm":
            sec_keys.head.addWidget(
                status_readout(tr("VFBL NvM (FEE · CRC-16 OK)", "VFBL NvM (FEE · CRC-16 OK)"), "ok")
            )
        elif keys.get("ika_hex"):
            ram_ok = keys.get("ram_layout_valid") is not False
            sec_keys.head.addWidget(
                status_readout(
                    tr("ОЗУ XCP (~IKA OK)", "RAM XCP (~IKA OK)")
                    if ram_ok
                    else tr("ОЗУ XCP (не проверено)", "RAM XCP (unverified)"),
                    "ok" if ram_ok else "warn",
                )
            )
        else:
            sec_keys.head.addWidget(status_readout(tr("ОЗУ / VFBL (FbL) + UDS 2E", "RAM / VFBL (FbL) + UDS 2E"), "info"))

        ika = str(keys.get("ika_hex") or "")
        gfa = str(keys.get("gfa_hex") or "")

        read_grid = QGridLayout()
        read_grid.setHorizontalSpacing(12)
        read_grid.setVerticalSpacing(8)
        read_grid.setColumnStretch(0, 1)
        read_grid.setColumnStretch(1, 1)

        ed_ika = QLineEdit(ika.upper())
        ed_ika.setFont(mono_font(12))
        ed_ika.setReadOnly(True)
        ed_ika.setPlaceholderText(tr("Нажмите «Считать ключи (XCP)»", "Click 'Read keys (XCP)'"))
        ed_ika.setCursorPosition(0)
        btn_cp_ika = button(tr("Копировать", "Copy"), "InlineBtn", slot=lambda: self._copy_text(ika.upper(), "IKA"))
        c_ika, _ = self._field_box(
            tr("СЧИТАННЫЙ IKA РАДАРА (DID 0x00BE)", "READ RADAR IKA (DID 0x00BE)"),
            ed_ika,
            badge_text="16 B" if ika else "",
            badge_tone="ok" if ika else "muted",
            trailing=(btn_cp_ika,),
        )
        read_grid.addWidget(c_ika, 0, 0)

        ed_gfa = QLineEdit(gfa.upper())
        ed_gfa.setFont(mono_font(12))
        ed_gfa.setReadOnly(True)
        ed_gfa.setPlaceholderText(tr("Нажмите «Считать ключи (XCP)»", "Click 'Read keys (XCP)'"))
        ed_gfa.setCursorPosition(0)
        btn_cp_gfa = button(tr("Копировать", "Copy"), "InlineBtn", slot=lambda: self._copy_text(gfa.upper(), "GFA"))
        c_gfa, _ = self._field_box(
            tr("СЧИТАННЫЙ GFA АВТОМОБИЛЯ (DID 0x00BD)", "READ VEHICLE GFA (DID 0x00BD)"),
            ed_gfa,
            badge_text="16 B" if gfa else "",
            badge_tone="ok" if gfa else "muted",
            trailing=(btn_cp_gfa,),
        )
        read_grid.addWidget(c_gfa, 0, 1)
        sec_keys.body.addLayout(read_grid)

        sec_keys.body.addWidget(divider())

        wr_grid = QGridLayout()
        wr_grid.setHorizontalSpacing(12)
        wr_grid.setVerticalSpacing(8)
        wr_grid.setColumnStretch(0, 1)
        wr_grid.setColumnStretch(1, 1)

        cur_ika_init = ika.upper() if self._draft_cur_ika is None else self._draft_cur_ika
        self.ed_cur_ika = QLineEdit(cur_ika_init)
        self.ed_cur_ika.setFont(mono_font(12))
        self.ed_cur_ika.setPlaceholderText(
            tr("Пусто = считать текущий IKA автоматически", "Blank = read current IKA automatically")
        )
        self.ed_cur_ika.textChanged.connect(lambda t: setattr(self, "_draft_cur_ika", t))
        btn_use_ika = button(
            tr("Из считанного", "Use read IKA"),
            "InlineBtn",
            slot=lambda: self.ed_cur_ika.setText(ika.upper()),
        )
        btn_use_ika.setEnabled(bool(ika))
        c_cur, b_cur = self._field_box(
            tr("ТЕКУЩИЙ IKA РАДАРА (ДЛЯ ШИФРОВАНИЯ)", "CURRENT RADAR IKA (ENCRYPTS CONTAINER)"),
            self.ed_cur_ika,
            trailing=(btn_use_ika,),
        )
        self._bind_hex_validator(self.ed_cur_ika, b_cur, 16, allow_empty=True)
        wr_grid.addWidget(c_cur, 0, 0)

        self.ed_new_ika = QLineEdit(self._draft_new_ika)
        self.ed_new_ika.setFont(mono_font(12))
        self.ed_new_ika.setPlaceholderText(tr("Пусто = не менять IKA", "Blank = keep current IKA"))
        self.ed_new_ika.textChanged.connect(lambda t: setattr(self, "_draft_new_ika", t))
        c_new_ika, b_new_ika = self._field_box(
            tr("НОВЫЙ IKA (DID 0x00BE, ОПЦИОНАЛЬНО)", "NEW IKA (DID 0x00BE, OPTIONAL)"),
            self.ed_new_ika,
        )
        self._bind_hex_validator(self.ed_new_ika, b_new_ika, 16, allow_empty=True)
        wr_grid.addWidget(c_new_ika, 0, 1)
        sec_keys.body.addLayout(wr_grid)

        new_gfa_init = gfa.upper() if self._draft_new_gfa is None else self._draft_new_gfa
        self.ed_new_gfa = QLineEdit(new_gfa_init)
        self.ed_new_gfa.setFont(mono_font(12))
        self.ed_new_gfa.setPlaceholderText("32 HEX (16 B)")
        self.ed_new_gfa.textChanged.connect(lambda t: setattr(self, "_draft_new_gfa", t))
        gfa_trailing: tuple[QWidget, ...] = ()
        if callable(self._cluster_provider):
            self.btn_gfa_from_cluster = button(
                tr("Из 17 FPK_E", "From 17 FPK_E"),
                "InlineBtn",
                slot=self.action_fill_gfa_from_cluster,
            )
            gfa_trailing = (self.btn_gfa_from_cluster,)
        c_new_gfa, b_new_gfa = self._field_box(
            tr("ЦЕЛЕВОЙ GFA АВТОМОБИЛЯ (DID 0x00BD — СЛОТ /1 ИЗ 17 FPK_E / 09 BCM)", "TARGET VEHICLE GFA (DID 0x00BD — SLOT /1 FROM 17 FPK_E / 09 BCM)"),
            self.ed_new_gfa,
            trailing=gfa_trailing,
        )
        self._bind_hex_validator(self.ed_new_gfa, b_new_gfa, 16, allow_empty=True)
        sec_keys.body.addWidget(c_new_gfa)

        self.chk_wr_reset = QCheckBox(
            tr("Перезагрузить радар (UDS 11 02) после записи ключей", "Reboot radar (UDS 11 02) after writing keys")
        )
        self.chk_wr_reset.setChecked(self._draft_write_reset)
        self.chk_wr_reset.toggled.connect(lambda v: setattr(self, "_draft_write_reset", bool(v)))
        sec_keys.body.addWidget(self.chk_wr_reset)

        btn_rd_keys = self._register_can_btn(
            button(tr("Считать ключи (XCP)", "Read keys (XCP)"), slot=self.action_read_keys),
            needs_xcp=True,
        )
        btn_rd_keys_vfbl = self._register_can_btn(
            button(tr("Через VFBL (FbL)", "Read via VFBL (FbL)"), slot=self.action_read_keys_vfbl),
            needs_xcp=True,
        )
        btn_wr_keys = self._register_can_btn(
            button(tr("Записать ключи…", "Write keys (UDS)…"), "PrimaryBtn", slot=self.action_write_keys),
        )
        sec_keys.add_footer(btn_wr_keys, btn_rd_keys, btn_rd_keys_vfbl)
        lay.addWidget(sec_keys)

    def _build_swap_table(self, decoded_rows: list[dict[str, Any]]) -> QFrame:
        wrap = QFrame()
        wrap.setObjectName("ResultStrip")
        tlay = QVBoxLayout(wrap)
        tlay.setContentsMargins(0, 4, 0, 4)
        tlay.setSpacing(0)

        hdr = QFrame()
        hdr.setObjectName("TableHead")
        hl = QHBoxLayout(hdr)
        hl.setContentsMargins(14, 5, 14, 6)
        hl.setSpacing(12)
        for h_txt, stretch, fix_w in (
            (tr("КОД FeC", "FeC CODE"), 0, 96),
            (tr("СТАТУС", "STATUS"), 0, 108),
            (tr("ФУНКЦИЯ РАДАРА (SWaP)", "RADAR FEATURE (SWaP)"), 1, 0),
        ):
            lbl_h = group_label(h_txt)
            if fix_w:
                lbl_h.setFixedWidth(fix_w)
            hl.addWidget(lbl_h, stretch)
        tlay.addWidget(hdr)

        for idx, row in enumerate(decoded_rows):
            rf = QFrame()
            rf.setObjectName("TableRow")
            if idx == len(decoded_rows) - 1:
                rf.setProperty("last", True)
            rl = QHBoxLayout(rf)
            rl.setContentsMargins(14, 7, 14, 7)
            rl.setSpacing(12)

            active = bool(row.get("licensed") and int(row.get("level") or 0) > 0)
            lbl_code = QLabel(str(row.get("code") or "—"))
            lbl_code.setFont(mono_font(12, bold=active))
            lbl_code.setFixedWidth(96)
            set_tone(lbl_code, "ok" if active else "muted")

            badge = status_readout(str(row.get("status_text") or "—"), "ok" if active else "muted")
            badge.setFixedWidth(108)
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)

            lbl_desc = QLabel(f"<b>{row.get('label', '—')}</b><br><span style='color:{theme.TEXT_MUTED};'>{row.get('group_title', '')}</span>")
            lbl_desc.setTextFormat(Qt.TextFormat.RichText)
            lbl_desc.setWordWrap(True)
            lbl_desc.setMinimumWidth(0)
            lbl_desc.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

            rl.addWidget(lbl_code, 0, Qt.AlignmentFlag.AlignVCenter)
            rl.addWidget(badge, 0, Qt.AlignmentFlag.AlignVCenter)
            rl.addWidget(lbl_desc, 1)
            tlay.addWidget(rf)
        return wrap

    # ────────────────────────────── Page 2: Memory & Flashing ──────────────────────────────

    def _build_memory_page(self, lay: QVBoxLayout) -> None:
        fw_banner = self._build_fw_access_banner(page_key="memory")
        if fw_banner is not None:
            lay.addWidget(fw_banner)

        # ── Card 1: Live Memory Backup over XCP / VFBL (MrrScreen tile style) ──
        sec_live = self._compact_section(
            tr("Чтение памяти радара по CAN (XCP / VFBL FbL)", "Live Radar Memory Backup over CAN (XCP / VFBL FbL)"),
            tr(
                "Считывает флеш через блочный XCP UPLOAD 0xF5 (240 Б/запрос) из приложения либо напрямую через загрузчик "
                "VFBL (FbL). Чтение Application сохраняет прогресс каждые 4 КиБ и автоматически продолжается после остановки.",
                "Dumps flash via block XCP UPLOAD 0xF5 (240 B/req) from the application or directly via the VFBL (FbL) "
                "bootloader. Application reading checkpoints every 4 KiB and resumes automatically if interrupted.",
            ),
        )
        sec_live.head.addWidget(status_readout("NXP S32R274 · 2.0 MiB", "info"))

        self.chk_read_via_vfbl = QCheckBox(
            tr(
                "Читать напрямую через загрузчик VFBL (FbL · блочный UPLOAD 240 Б)",
                "Read directly via VFBL bootloader (FbL · 240 B block UPLOAD)",
            )
        )
        self.chk_read_via_vfbl.setToolTip(
            tr(
                "Переводит радар в загрузчик VFBL (10 02) для чтения флеши по 240 Б/запрос без запуска приложения, "
                "после чего возвращает радар в штатный режим. На старых серийных ПО (0155..0262) включается автоматически.",
                "Enters VFBL bootloader (10 02) for 240 B/req block reading without running the application, "
                "then reboots back to normal mode. Auto-enabled on older series SW (0155..0262).",
            )
        )
        self.chk_read_via_vfbl.setChecked(self._draft_read_via_vfbl)
        self.chk_read_via_vfbl.toggled.connect(lambda v: setattr(self, "_draft_read_via_vfbl", bool(v)))
        sec_live.body.addWidget(self.chk_read_via_vfbl)

        mem_grid = QGridLayout()
        mem_grid.setHorizontalSpacing(10)
        mem_grid.setVerticalSpacing(8)
        mem_grid.setColumnStretch(0, 1)
        mem_grid.setColumnStretch(1, 1)

        regions = (
            (
                "app",
                tr("Application (прошивка)", "Application (firmware)"),
                f"0x{ARS4B_APP_BASE:08X}",
                "~1.75 MiB",
                tr("По дескриптору блока + сверка CRC-32", "Exact descriptor range + CRC-32 check"),
            ),
            (
                "dflash",
                tr("Data Flash (NvM)", "Data Flash (NvM)"),
                f"0x{ARS4B_DFLASH_ADDR:08X}",
                _fmt_size_kib(ARS4B_DFLASH_SIZE),
                tr("Калибровки, ключи и параметры (~20 с)", "Calibrations, keys & NvM (~20 s)"),
            ),
            (
                "vfbl",
                tr("Загрузчик VFBL", "VFBL Bootloader"),
                f"0x{ARS4B_VFBL_BASE:08X}",
                _fmt_size_kib(ARS4B_VFBL_SIZE),
                tr("Flash Bootloader (SA2 + XCP PGM)", "Flash Bootloader (SA2 + XCP PGM)"),
            ),
            (
                "bres",
                tr("BRES (Boot Manager)", "BRES (Boot Manager)"),
                f"0x{ARS4B_BRES_BASE:08X}",
                _fmt_size_kib(ARS4B_BRES_SIZE),
                tr("Стартовый загрузчик S32R274", "S32R274 startup boot manager"),
            ),
        )

        for idx, (reg_code, title_r, addr_r, sz_r, sub_r) in enumerate(regions):
            tile = QFrame()
            tile.setObjectName("MetaStrip")
            tile.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            tl = QHBoxLayout(tile)
            tl.setContentsMargins(12, 8, 10, 8)
            tl.setSpacing(10)

            info_col = QVBoxLayout()
            info_col.setContentsMargins(0, 0, 0, 0)
            info_col.setSpacing(2)

            row_top = QHBoxLayout()
            row_top.setContentsMargins(0, 0, 0, 0)
            row_top.setSpacing(8)
            lbl_t = QLabel(title_r)
            lbl_t.setObjectName("FieldLabel")
            lbl_t.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            lbl_sz = QLabel(sz_r)
            lbl_sz.setFont(mono_font(10))
            set_tone(lbl_sz, "info")
            row_top.addWidget(lbl_t, 1)
            row_top.addWidget(lbl_sz, 0)
            info_col.addLayout(row_top)

            lbl_m = QLabel(f"{addr_r} · {sub_r}")
            lbl_m.setObjectName("Hint")
            lbl_m.setWordWrap(True)
            lbl_m.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            info_col.addWidget(lbl_m)
            tl.addLayout(info_col, 1)

            slot_fn = (
                (lambda: self.action_read_app(with_dflash=False))
                if reg_code == "app"
                else (lambda r=reg_code: self.action_read_region(r))
            )
            btn_r = self._register_can_btn(
                button(tr("Считать", "Read"), "InlineBtn", slot=slot_fn),
                needs_xcp=True,
            )
            btn_r.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            tl.addWidget(btn_r, 0, Qt.AlignmentFlag.AlignVCenter)
            mem_grid.addWidget(tile, idx // 2, idx % 2)
        sec_live.body.addLayout(mem_grid)

        resume_app = self._peek_resume_dir("ars4b_app", dumps=True, state_file="app_state.json")
        if resume_app is not None:
            r_box = Callout("info")
            r_box.label.setText(
                tr(
                    f"<b>Найдено прерванное чтение приложения:</b> нажатие «Считать Application + DataFlash» "
                    f"продолжит докачку в папку <code>{resume_app.name}</code>.",
                    f"<b>Interrupted application read found:</b> clicking 'Read Application + DataFlash' "
                    f"will resume in <code>{resume_app.name}</code>.",
                )
            )
            sec_live.body.addWidget(r_box)

        hours_note = Callout("info")
        hours_note.label.setText(
            tr(
                "Чтение <b>Application (~1.75 МиБ)</b> через блочный <code>XCP UPLOAD (0xF5, 240 Б)</code> "
                "занимает ~2.5–10 мин (~3–12 КиБ/с); при откате на <code>SHORT_UPLOAD (6 Б)</code> может занять часы.",
                "Reading <b>Application (~1.75 MiB)</b> via block <code>XCP UPLOAD (0xF5, 240 B)</code> "
                "takes ~2.5–10 min (~3–12 KiB/s); falling back to <code>SHORT_UPLOAD (6 B)</code> can take hours.",
            )
        )
        sec_live.body.addWidget(hours_note)

        if self._last_app_report or self._last_mem_report:
            sec_live.body.addWidget(self._build_last_read_summary())

        btn_full_app = self._register_can_btn(
            button(
                tr("Считать Application + DataFlash", "Read Application + DataFlash"),
                "PrimaryBtn",
                slot=self.action_read_app,
            ),
            needs_xcp=True,
        )
        btn_fast_df = self._register_can_btn(
            button(
                tr("Быстро: Data Flash (64 КиБ)", "Quick: Data Flash (64 KiB)"),
                slot=lambda: self.action_read_region("dflash"),
            ),
            needs_xcp=True,
        )
        sec_live.add_footer(btn_full_app, btn_fast_df)
        lay.addWidget(sec_live)

        # ── Card 2: Flash Application (.bin / .odx / .frf) via Built-in Signed DB_30 ──
        sec_fl = self._compact_section(
            tr("Прошивка приложения (.bin / .odx / .frf)", "Flash Application (.bin / .odx / .frf)"),
            tr(
                "Программирование сегмента 0x50 (0x00FC0000) через загрузчик VFBL. Подписанный драйвер флеши DB_30 "
                "и CheckMemory уже встроены в ContiTool — достаточно выбрать образ .bin, .odx или .frf.",
                "Programs segment 0x50 (0x00FC0000) via VFBL bootloader. The factory-signed DB_30 flash driver and "
                "CheckMemory payload are built into ContiTool — just select a .bin, .odx, or .frf image.",
            ),
        )
        sec_fl.head.addWidget(status_readout(tr("Встроенный DB_30 · VFBL 0x50", "Built-in DB_30 · VFBL 0x50"), "ok"))

        lbl_app = QLabel(
            self._app_image_path.name
            if self._app_image_path is not None
            else tr("Файл не выбран (.bin / .odx / .frf)", "No file selected (.bin / .odx / .frf)")
        )
        lbl_app.setFont(mono_font(12))
        lbl_app.setWordWrap(True)
        btn_app = button(tr("Выбрать образ…", "Select image…"), "InlineBtn", slot=self.action_choose_app_image)
        c_app, _ = self._field_box(
            tr("ФАЙЛ ПРОШИВКИ ПРИЛОЖЕНИЯ (0x00FC0000)", "APPLICATION FIRMWARE FILE (0x00FC0000)"),
            lbl_app,
            badge_text=tr("Драйвер DB_30 встроен", "DB_30 built-in"),
            badge_tone="ok",
            trailing=(btn_app,),
        )
        sec_fl.body.addWidget(c_app)

        if self._app_image_path is not None and self._app_image_path.is_file():
            preview = self._inspect_selected_flash_file(self._app_image_path)
            if preview is not None:
                sec_fl.body.addWidget(preview)

        if self._last_flash_report:
            rep = self._last_flash_report
            if rep.get("mode") == "odx_uds":
                blks = rep.get("blocks") or []
                tot_u = sum(int(b.get("uncompressed_bytes") or 0) for b in blks)
                tot_er = round(sum(float(b.get("erase_sec") or 0.0) for b in blks), 1)
                tot_wr = max(0.1, sum(float(b.get("write_sec") or 0.0) for b in blks))
                tot_c = sum(int(b.get("compressed_bytes") or 0) for b in blks)
                sec_fl.body.addWidget(
                    self._metric_strip(
                        [
                            (tr("ЗАПИСАНО", "PROGRAMMED"), _fmt_size_kib(tot_u), "ok"),
                            (tr("СТИРАНИЕ", "ERASE"), f"{tot_er} s", "muted"),
                            (tr("СКОРОСТЬ", "SPEED"), f"{tot_c / 1024.0 / tot_wr:.1f} KiB/s", "muted"),
                            (tr("ЗАПУСК ПО", "BOOTED SW"), str(rep.get("booted_sw_version") or rep.get("sw_version") or "OK"), "ok"),
                        ]
                    )
                )
            else:
                prog = rep.get("program") or {}
                sec_fl.body.addWidget(
                    self._metric_strip(
                        [
                            (tr("ЗАПИСАНО", "PROGRAMMED"), _fmt_size_kib(int(prog.get("bytes") or rep.get("image_bytes") or 0)), "ok"),
                            (tr("СТИРАНИЕ", "ERASE"), f"{rep.get('erase_seconds', 0)} s", "muted"),
                            (tr("СКОРОСТЬ", "SPEED"), f"{prog.get('bytes_per_sec', 0)} B/s", "muted"),
                            ("LAUNCH-GATE", str(rep.get("launch_gate") or "OK"), "ok"),
                        ]
                    )
                )

        odx_sel = self._app_image_path is not None and self._app_image_path.suffix.lower() in (".odx", ".odx-f", ".frf")
        btn_flash = self._register_can_btn(
            button(tr("Прошить в радар…", "Flash to radar…"), "PrimaryBtn", slot=self.action_flash_app),
            needs_xcp=not odx_sel,
            needs_flash_write=not odx_sel,
        )
        btn_pf_sel = button(
            tr("Патч CP/SWaP и прошивка…", "Patch CP/SWaP & flash…"),
            slot=self.action_patch_and_flash_selected_flash_image,
        )
        if self._app_image_path is None:
            btn_pf_sel.setEnabled(False)
        else:
            self._register_can_btn(
                btn_pf_sel,
                needs_xcp=True,
                needs_flash_write=True,
            )
        btn_patch_this = button(
            tr("Патч CP / SWaP в .bin…", "Save CP / SWaP patch to .bin…"),
            slot=self.action_patch_selected_flash_image,
        )
        btn_patch_this.setEnabled(self._app_image_path is not None)
        sec_fl.add_footer(btn_flash, btn_pf_sel, btn_patch_this)
        lay.addWidget(sec_fl)

    def _build_last_read_summary(self) -> QFrame:
        box = QFrame()
        box.setObjectName("MetaStrip")
        lay = QHBoxLayout(box)
        lay.setContentsMargins(12, 8, 10, 8)
        lay.setSpacing(10)

        target_file: Path | None = None
        if self._last_app_report:
            app_d = self._last_app_report.get("app") or {}
            f_str = str(app_d.get("file") or "")
            if f_str:
                target_file = Path(f_str)
            crc_ok = bool(self._last_app_report.get("crc32_ok"))
            p_st = self._last_app_report.get("patch_state")
            p_badge = ""
            if isinstance(p_st, dict):
                if p_st.get("cp_patched") and p_st.get("swap_patched"):
                    rows_p = p_st.get("swap_rows") or ars4b_describe_patched_swap(p_st.get("swap_groups") or [])
                    fecs = ", ".join(str(r["code"]) for r in rows_p if r.get("active")) or tr("все выкл.", "all off")
                    p_badge = f" · <b>CP OFF + SWaP ({fecs})</b>"
                elif p_st.get("cp_patched"):
                    p_badge = f" · <b>{tr('Патч: только CP OFF', 'Patched: CP OFF only')}</b>"
                elif int(p_st.get("patched_sites") or 0) == 0:
                    p_badge = f" · {tr('Заводской сток (без патчей)', 'Factory stock (unpatched)')}"
            mode_tag = (
                " · VFBL (FbL)"
                if self._last_app_report.get("read_mode") == "vfbl"
                else ""
            )
            txt = tr(
                f"Последний дамп: <b>{target_file.name if target_file else 'app.bin'}</b>{mode_tag} · "
                f"CRC-32 {self._last_app_report.get('crc32_calculated', '—')} ({'OK' if crc_ok else 'ОШИБКА'}){p_badge}",
                f"Last dump: <b>{target_file.name if target_file else 'app.bin'}</b>{mode_tag} · "
                f"CRC-32 {self._last_app_report.get('crc32_calculated', '—')} ({'OK' if crc_ok else 'MISMATCH'}){p_badge}",
            )
        else:
            rep = self._last_mem_report
            f_str = str(rep.get("file") or "")
            if f_str:
                target_file = Path(f_str)
            mode_tag = " · VFBL (FbL)" if rep.get("read_mode") == "vfbl" else ""
            txt = tr(
                f"Последний дамп: <b>{rep.get('region', '—')}</b> ({_fmt_size_kib(int(rep.get('length') or 0))}){mode_tag} · "
                f"{rep.get('elapsed_sec', 0)} с · {rep.get('bytes_per_sec', 0)} Б/с",
                f"Last dump: <b>{rep.get('region', '—')}</b> ({_fmt_size_kib(int(rep.get('length') or 0))}){mode_tag} · "
                f"{rep.get('elapsed_sec', 0)} s · {rep.get('bytes_per_sec', 0)} B/s",
            )
        lbl = QLabel(txt)
        lbl.setTextFormat(Qt.TextFormat.RichText)
        lbl.setWordWrap(True)
        lay.addWidget(lbl, 1)
        if target_file is not None:
            btn_open = button(
                tr("Открыть папку", "Open folder"),
                "InlineBtn",
                slot=lambda p=target_file.parent: self._open_folder_on_disk(p),
            )
            lay.addWidget(btn_open, 0, Qt.AlignmentFlag.AlignVCenter)
        return box

    def _inspect_file_cached(self, path: Path) -> dict[str, Any] | None:
        try:
            stat = path.stat()
            cache = self._file_inspect_cache
            key = (str(path), int(stat.st_mtime_ns), int(stat.st_size))
            if cache is not None and cache[:3] == key:
                return cache[3]
            raw = path.read_bytes()
            head = raw[:64].lstrip(b"\xef\xbb\xbf \t\r\n")
            if path.suffix.lower() in (".odx", ".odx-f", ".frf") or raw[:4] == b"PK\x03\x04" or head.startswith((b"<?xml", b"<ODX")):
                unpacked = extract_ars4b_odx_app_image(raw)
                db51 = extract_ars4b_odx_db51_block(raw)
                app_bytes = unpacked["app_image"]
                sw_tag = str((db51 or {}).get("sw_version") or "").strip()
                src_kind = f"ODX / FRF · {sw_tag}" if sw_tag else "ODX / FRF"
            else:
                app_bytes = raw
                src_kind = "RAW .bin"
            desc = parse_descriptor(app_bytes)
            if not desc.valid:
                return None
            insp = dict(inspect_app_patch(app_bytes))
            insp["source_kind"] = src_kind
            insp["descriptor_length"] = desc.length
            self._file_inspect_cache = (key[0], key[1], key[2], insp)
            return insp
        except Exception:  # noqa: BLE001
            return None

    def _inspect_selected_flash_file(self, path: Path) -> QWidget | None:
        st = self._inspect_file_cached(path)
        if st is None:
            return None
        src_kind = str(st.get("source_kind") or "RAW .bin")
        desc_len = int(st.get("descriptor_length") or 0)
        p_cnt = int(st.get("patched_sites") or 0)
        tot = int(st.get("total_sites") or 8)
        sw_g = st.get("swap_groups")
        if p_cnt == 0 and not st.get("swap_legacy_caller"):
            p_txt, p_tone = tr("Заводской сток", "Factory stock"), "info"
        elif st.get("swap_legacy_caller"):
            p_txt, p_tone = tr("Устаревший патч SWaP (обновите)", "Legacy SWaP patch (update)"), "warn"
        elif st.get("cp_patched") and isinstance(sw_g, list):
            p_txt, p_tone = f"CP OFF + SWaP ({', '.join(str(x) for x in sw_g)})", "ok"
        elif st.get("cp_patched"):
            p_txt, p_tone = tr("Только CP OFF", "CP OFF only"), "ok"
        elif isinstance(sw_g, list):
            p_txt, p_tone = f"SWaP ({', '.join(str(x) for x in sw_g)})", "ok"
        else:
            p_txt, p_tone = tr(f"Патч ({p_cnt}/{tot})", f"Patched ({p_cnt}/{tot})"), "ok"

        wrap = QWidget()
        wlay = QVBoxLayout(wrap)
        wlay.setContentsMargins(0, 0, 0, 0)
        wlay.setSpacing(6)
        wlay.addWidget(
            self._metric_strip(
                [
                    (tr("ФОРМАТ", "FORMAT"), src_kind, "info"),
                    (tr("РАЗМЕР БЛОКА", "BLOCK SIZE"), _fmt_size_kib(desc_len), "muted"),
                    ("CRC-32", str(st.get("crc32_calculated") or "—"), "ok" if st.get("crc32_ok") else "err"),
                    (tr("СОСТОЯНИЕ ОБРАЗА", "IMAGE STATE"), p_txt, p_tone),
                ]
            )
        )
        sw_rows = st.get("swap_rows") or (ars4b_describe_patched_swap(sw_g) if isinstance(sw_g, list) else [])
        if sw_rows:
            wlay.addWidget(self._build_swap_table(sw_rows))
        return wrap

    # ────────────────────────────── Page 3: Passport & Status ──────────────────────────────

    def _build_status_page(self, lay: QVBoxLayout) -> None:
        sec = self._compact_section(
            tr("Паспорт блока 13 ACC Radar (UDS)", "13 ACC Radar Passport (UDS)"),
            tr(
                "Идентификаторы UDS 0x757 → 0x7C1, длинная кодировка 0x0600 и живое состояние защиты компонентов / XcpGate.",
                "UDS 0x757 → 0x7C1 identification DIDs, Long Coding 0x0600, and live Component Protection / XcpGate state.",
            ),
        )
        sec.head.addWidget(status_readout("UDS 0x757 → 0x7C1", "info"))

        p = self._passport
        if p:
            grid = QGridLayout()
            grid.setHorizontalSpacing(18)
            grid.setVerticalSpacing(10)
            for col in range(3):
                grid.setColumnStretch(col, 1)
            cells = [
                (tr("НОМЕР ДЕТАЛИ ПО (F187)", "SW PART NUMBER (F187)"), str(p.get("part_number") or "—")),
                (tr("НОМЕР ДЕТАЛИ HW (F191)", "HW PART NUMBER (F191)"), str(p.get("hw_part_number") or "—")),
                (tr("ВЕРСИЯ ПО / HW (F189 / F1A3)", "SW / HW VERSION (F189 / F1A3)"),
                 f"{p.get('sw_version') or '—'} / {p.get('hw_version') or '—'}"),
                (tr("ИМЯ СИСТЕМЫ (F197)", "SYSTEM NAME (F197)"), str(p.get("system_name") or "—")),
                ("ASAM / ODX (F19E)", str(p.get("asam_odx") or "—")),
                ("FAZIT (F17C)", str(p.get("fazit") or "—")),
                ("VIN (F190)", str(p.get("vin") or "—")),
                (tr("КОДИРОВКА (0600)", "LONG CODING (0600)"), str(p.get("coding_hex") or "—")),
                (tr("ПЛАТФОРМА MCU", "MCU PLATFORM"), "NXP S32R274 (PowerPC e200 VLE)"),
            ]
            for idx, (cap, val) in enumerate(cells):
                grid.addWidget(self._kv_cell(cap, val), idx // 3, idx % 3)
            sec.body.addLayout(grid)
        else:
            sec.body.addWidget(hint(tr("Паспорт ещё не считан.", "Passport has not been read yet.")))

        btn_poll = self._register_can_btn(
            button(tr("Опросить радар", "Poll radar"), "PrimaryBtn", slot=self.action_read_status),
        )
        sec.add_footer(btn_poll)
        lay.addWidget(sec)

        if self._status:
            st = self._status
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
                        _cp_tone(cp_active),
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
                        "—" if st.get("cp_active") is None else (tr("АКТИВНА", "ACTIVE") if cp_active else tr("В НОРМЕ", "INACTIVE")),
                        "muted" if st.get("cp_active") is None else _cp_tone(cp_active),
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
                        _cp_tone(cp_active),
                    ),
                    (
                        tr("СЧЁТЧИК CP (ОЗУ / NVM)", "CP COUNTER (RAM / NVM)"),
                        "—" if cp_cnt is None else f"{cp_cnt} / {st.get('cp_source_counter', '—')}",
                        _cp_tone(cp_active) if cp_cnt is not None else "muted",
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
            lay.addWidget(self._metric_strip(items))

            live_swap = ars4b_describe_swap_table(st.get("swap_table") or [])
            if live_swap:
                sw_title = (
                    tr("Лицензии SWaP / FeC радара (UDS 0x3C00)", "Radar SWaP / FeC Licenses (UDS 0x3C00)")
                    if is_uds
                    else tr("Активные функции SWaP / FeC в ОЗУ радара", "Live SWaP / FeC Features in Radar RAM")
                )
                sw_sub = (
                    tr("Штатная таблица FS-ID 4 групп MQB FeC (UDS ReadDataByIdentifier 0x3C00).", "Standard 4-group MQB FeC FS-ID list (UDS ReadDataByIdentifier 0x3C00).")
                    if is_uds
                    else tr("Таблица лицензий 4 групп MQB FeC (0x401556F8).", "4-group MQB FeC license table (0x401556F8).")
                )
                sec_sw = self._compact_section(sw_title, sw_sub)
                sec_sw.body.addWidget(self._build_swap_table(live_swap))
                lay.addWidget(sec_sw)

        if self._gate_error:
            gate_box = Callout("warn")
            gate_box.label.setText(
                tr(
                    f"Состояние CP / SWaP по XCP не прочитано (доступен только UDS):<br><code>{self._gate_error}</code>",
                    f"CP / SWaP state over XCP was not read (UDS only):<br><code>{self._gate_error}</code>",
                )
            )
            lay.addWidget(gate_box)

    # ────────────────────────────── Page 4: Fault Codes (DTC) ──────────────────────────────

    def _build_dtc_page(self, lay: QVBoxLayout) -> None:
        sec = self._compact_section(
            tr(
                "Регистратор событий 13 ACC Radar (UDS 19 02 / 14 FF FF FF)",
                "13 ACC Radar Event Memory (UDS 19 02 / 14 FF FF FF)",
            ),
            tr(
                "Расшифровка по официальной базе ODIS Engineering 17.0.1 (EV_ACCMRRCONTIVW376 / EV_ACCMRRCONTIUNECEMQB — 576 кодов, RU / EN).",
                "Decoded via official ODIS Engineering 17.0.1 database (EV_ACCMRRCONTIVW376 / EV_ACCMRRCONTIUNECEMQB — 576 codes, RU / EN).",
            ),
        )

        if self._dtcs is None:
            sec.head.addWidget(status_readout(tr("Не опрошено", "Not read"), "muted"))
            sec.body.addWidget(
                hint(
                    tr(
                        "Ошибки ещё не считывались. Нажмите «Считать DTC» для опроса регистратора событий.",
                        "Fault codes have not been read yet. Click 'Read DTCs' to query the event memory.",
                    )
                )
            )
        elif not self._dtcs:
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
            n_active = sum(1 for d in self._dtcs if d.get("active"))
            n_stored = len(self._dtcs) - n_active
            summary_txt = tr(
                f"Найдено: {len(self._dtcs)} (активных: {n_active}, в памяти: {n_stored})",
                f"Found: {len(self._dtcs)} ({n_active} active, {n_stored} stored)",
            )
            sec.head.addWidget(status_readout(summary_txt, "err" if n_active else "warn"))

            has_cp_dtc = any(str(d.get("display") or "") in _CP_DTC_DISPLAY_CODES for d in self._dtcs)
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
                    slot=lambda: self.select("cp_keys"),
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

            for idx, item in enumerate(self._dtcs):
                row_f = QFrame()
                row_f.setObjectName("TableRow")
                if idx == len(self._dtcs) - 1:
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

                st_badge_txt = (
                    tr("активна", "active") if is_active else tr("в памяти", "stored")
                ) + (f" · {st_byte}" if st_byte else "")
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

        btn_read_dtc = self._register_can_btn(
            button(tr("Считать DTC", "Read DTCs"), "PrimaryBtn", slot=self.action_read_dtcs),
        )
        btn_clear_dtc = self._register_can_btn(
            button(tr("Сбросить ошибки (14 FF FF FF)", "Clear DTCs (14 FF FF FF)"), slot=self.action_clear_dtcs),
        )
        sec.add_footer(btn_read_dtc, btn_clear_dtc)
        lay.addWidget(sec)

    # ────────────────────────────── SWaP Option Handlers ──────────────────────────────

    def _on_swap_keep_toggled(self, checked: bool) -> None:
        self._draft_swap_keep = bool(checked)
        self._render_page()

    def _on_swap_preset_changed(self, preset_id: str) -> None:
        if preset_id == "custom":
            return
        for pr in ARS4B_SWAP_PRESETS:
            if str(pr["id"]) == preset_id:
                self._draft_swap_groups = [int(x) for x in pr["groups"]]
                self._render_page()
                return

    def _on_swap_group_changed(self, group_idx: int, value: int) -> None:
        if 0 <= group_idx < 4 and self._draft_swap_groups[group_idx] != int(value):
            self._draft_swap_groups[group_idx] = int(value)
            self._render_page()

    def _effective_swap_groups(self) -> tuple[int, int, int, int] | None:
        if self._draft_swap_keep:
            return None
        g = self._draft_swap_groups
        return (int(g[0]), int(g[1]), int(g[2]), int(g[3]))

    # ────────────────────────────── Actions ──────────────────────────────

    def _ident_items(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for did, key in (
            ("F187", "part_number"),
            ("F191", "hw_part_number"),
            ("F189", "sw_version"),
            ("F197", "system_name"),
            ("F17C", "fazit"),
        ):
            val = str(self._passport.get(key) or "").strip()
            if val:
                items.append({"did": did, "value": val})
        return items

    def action_read_status(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface, via_gw, gw_br, gw_ch = self._snapshot_routing()
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            return _call_ars4b(
                can_ars4b_status,
                port,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reporter=rep,
            )

        self.runner.run_task(
            tr("Чтение паспорта и статуса радара ARS4B", "Reading the ARS4B radar passport & status"),
            task,
            on_success=lambda res, g=gen: self._on_status_read(res, expected_gen=g),
        )

    def _on_status_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._offline_mode = False
        self._apply_status_result(res)
        self.refresh()
        self.changed.emit()

    def _apply_status_result(self, res: dict[str, Any]) -> None:
        passport = res.get("passport")
        if isinstance(passport, dict) and passport:
            self._passport = dict(passport)
        dtcs = res.get("dtcs")
        if isinstance(dtcs, list):
            self._dtcs = _normalize_ars4b_dtcs(dtcs)
        state = res.get("state")
        if isinstance(state, dict) and state:
            self._status = dict(state)
            self._gate_error = None
            if state.get("state_source") == "uds":
                self._keys = {}
            else:
                self._keys = dict(state)
                if state.get("ram_layout_valid") is not False:
                    ika = str(state.get("ika_hex") or "")
                    gfa = str(state.get("gfa_hex") or "")
                    if ika:
                        self._draft_cur_ika = ika.upper()
                    if gfa and self._draft_new_gfa is None:
                        self._draft_new_gfa = gfa.upper()
        else:
            self._gate_error = str(res.get("gate_error") or "") or None

    def action_read_dtcs(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface, via_gw, _gw_br, _gw_ch = self._snapshot_routing()
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            return can_uds_read_dtc(
                port,
                ARS4B_UDS_TX_ID,
                ARS4B_UDS_RX_ID,
                interface=iface,
                ecu_kind="ars4b",
                via_gateway=via_gw,
                reporter=rep,
            )

        self.runner.run_task(
            tr("Чтение ошибок DTC радара 13 ARS4B", "Reading 13 ARS4B radar DTCs"),
            task,
            on_success=lambda res, g=gen: self._on_dtcs_read(res, expected_gen=g),
        )

    def _on_dtcs_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._dtcs = _normalize_ars4b_dtcs(res.get("dtcs") or [])
        self.refresh()
        self.changed.emit()

    def action_clear_dtcs(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface, via_gw, _gw_br, _gw_ch = self._snapshot_routing()
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            can_uds_clear_dtc(
                port,
                ARS4B_UDS_TX_ID,
                ARS4B_UDS_RX_ID,
                interface=iface,
                ecu_kind="ars4b",
                via_gateway=via_gw,
                reporter=rep,
            )
            return can_uds_read_dtc(
                port,
                ARS4B_UDS_TX_ID,
                ARS4B_UDS_RX_ID,
                interface=iface,
                ecu_kind="ars4b",
                via_gateway=via_gw,
                reporter=rep,
            )

        self.runner.run_task(
            tr("Сброс ошибок DTC радара 13 ARS4B", "Clearing 13 ARS4B radar DTCs"),
            task,
            on_success=lambda res, g=gen: self._on_dtcs_read(res, expected_gen=g),
        )

    def _pick_unlock_x_odx_path(self, *, start_hint: Path | None = None) -> Path | None:
        """Always prompt the user to explicitly select the signed engineering `X-ODX` / `FRF` (`X371..X390`) to flash."""
        start_dir = ""
        for cand in (self._unlock_x_odx_path, start_hint, self._patch_source_path, self._app_image_path):
            if cand is not None:
                p = cand if cand.is_dir() else cand.parent
                if p.exists():
                    start_dir = str(p)
                    break

        picked = self._pick_file(
            tr(
                "Выберите инженерную X-прошивку (.odx / .frf, например X390) для открытия XCP",
                "Select engineering X-firmware (.odx / .frf, e.g. X390) to unlock XCP",
            ),
            tr(
                "Инженерные контейнеры X-ПО (*X3*.odx *X3*.frf *.odx *.frf);;Все файлы (*)",
                "Engineering X-SW containers (*X3*.odx *X3*.frf *.odx *.frf);;All Files (*)",
            ),
            start_dir,
        )
        if picked is None:
            return None
        try:
            raw = picked.read_bytes()
            if not is_ars4b_odx_or_frf_bytes(raw):
                raise ValueError(
                    tr(
                        "Для открытия XCP по UDS нужен заводской подписанный контейнер .odx или .frf (не .bin).",
                        "Unlocking XCP over UDS requires a factory-signed .odx or .frf container (not a raw .bin).",
                    )
                )
            unpacked = extract_ars4b_odx_app_image(raw)
            db51 = extract_ars4b_odx_db51_block(raw)
            sw_cand = str((db51 or {}).get("sw_version") or "").strip()
            emem = str(unpacked.get("emem") or picked.stem).upper()
            if not (is_ars4b_engineering_x_sw(sw_cand) or "_X3" in emem or "_X3" in picked.stem.upper()):
                raise ValueError(
                    tr(
                        f"Файл «{picked.name}» не является инженерной X-прошивкой (X371..X390). "
                        "Выберите контейнер вида FL_2Q0907572*_X390___S.odx.",
                        f"“{picked.name}” is not an engineering X-firmware (X371..X390). "
                        "Select a container such as FL_2Q0907572*_X390___S.odx.",
                    )
                )
        except (OSError, ValueError) as exc:
            QMessageBox.warning(
                self,
                tr("Неподходящий контейнер X-ODX", "Invalid X-ODX container"),
                str(exc),
            )
            return None
        self._unlock_x_odx_path = picked
        return picked

    def action_unlock_xcp_and_read_keys(self, *, via_vfbl: bool = False) -> None:
        if not ensure_ready(self.conn, self):
            return
        x_path = self._pick_unlock_x_odx_path(
            start_hint=self._patch_source_path or self._app_image_path,
        )
        if x_path is None:
            return
        cur_sw = str(self._passport.get("sw_version") or self._status.get("sw_profile") or "ARS4B")
        if not run_dialog(
            Ars4bUnlockXcpDialog(
                unlock_x_name=x_path.name,
                current_sw=cur_sw,
                target_action_ru=(
                    "чтение и расшифровка IKA / GFA из NvM FEE через VFBL (FbL)"
                    if via_vfbl
                    else "чтение ключей IKA / GFA и состояния CP / SWaP"
                ),
                target_action_en=(
                    "reading & decrypting IKA / GFA from NvM FEE via VFBL (FbL)"
                    if via_vfbl
                    else "reading IKA / GFA keys and CP / SWaP state"
                ),
                part_number=self.part_number,
                via_gateway=self._via_gateway,
                parent=self,
            )
        ):
            return
        try:
            unlock_bytes = x_path.read_bytes()
        except OSError as exc:
            QMessageBox.warning(self, tr("Ошибка чтения файла", "File read error"), str(exc))
            return
        self._start_read_keys_task(via_vfbl=via_vfbl, unlock_odx_bytes=unlock_bytes, unlock_first=True)

    def action_read_keys(self) -> None:
        self._run_read_keys(via_vfbl=False)

    def action_read_keys_vfbl(self) -> None:
        self._run_read_keys(via_vfbl=True)

    def _run_read_keys(self, *, via_vfbl: bool = False) -> None:
        if not ensure_ready(self.conn, self):
            return
        if bool(self._status.get("xcp_gate_locked")):
            self.action_unlock_xcp_and_read_keys(via_vfbl=via_vfbl)
            return
        self._start_read_keys_task(via_vfbl=via_vfbl, unlock_odx_bytes=None, unlock_first=False)

    def _start_read_keys_task(
        self,
        *,
        via_vfbl: bool,
        unlock_odx_bytes: bytes | None,
        unlock_first: bool = False,
    ) -> None:
        port, iface, via_gw, gw_br, gw_ch = self._snapshot_routing()
        s_dir = self._ars4b_session_dir("ars4b_keys", dumps=True)
        if s_dir is None:
            return
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            return _call_ars4b(
                can_ars4b_read_keys,
                port,
                via_vfbl=via_vfbl,
                unlock_odx_bytes=unlock_odx_bytes,
                unlock_first=unlock_first,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                session_dir=s_dir,
                reporter=rep,
            )

        title = (
            tr("Открытие XCP через X-ODX и чтение ключей IKA / GFA", "Unlocking XCP via X-ODX and reading IKA / GFA keys")
            if unlock_odx_bytes is not None
            else (
                tr("Чтение ключей IKA / GFA через загрузчик VFBL (FbL)", "Reading IKA / GFA keys via VFBL (FbL) bootloader")
                if via_vfbl
                else tr("Чтение ключей и состояния CP / SWaP", "Reading keys and the CP / SWaP state")
            )
        )
        self.runner.run_task(
            title,
            task,
            on_success=lambda res, g=gen: self._on_keys_read(res, expected_gen=g),
        )

    def _on_keys_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._offline_mode = False
        passport = res.get("passport")
        if isinstance(passport, dict) and passport:
            self._passport = dict(passport)
        self._keys = {k: v for k, v in res.items() if k not in ("passport", "saved_files")}
        self._status = dict(self._keys)
        self._gate_error = None
        if self._keys.get("ram_layout_valid") is not False:
            ika = str(self._keys.get("ika_hex") or "")
            gfa = str(self._keys.get("gfa_hex") or "")
            if ika:
                self._draft_cur_ika = ika.upper()
            if gfa and self._draft_new_gfa is None:
                self._draft_new_gfa = gfa.upper()
        for p in res.get("saved_files") or []:
            path = Path(str(p))
            if path.is_file():
                _remember_recent(path.parent)
                break
        self.note.emit(tr("Ключи и состояние CP / SWaP считаны.", "Keys and the CP / SWaP state were read."))
        self.refresh()
        self.changed.emit()

    def action_show_keys_result(self) -> None:
        if not self._keys:
            return
        self._show_json_dialog(
            tr("Отчёт: ключи и состояние ARS4B", "Report: ARS4B keys and state"),
            {"passport": self._passport, **self._keys},
        )

    def action_read_region(self, region: str) -> None:
        self._draft_region = region
        self._draft_addr = ""
        self._draft_len = ""
        self.action_read_memory()

    def action_read_memory(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface, via_gw, gw_br, gw_ch = self._snapshot_routing()
        region = self._draft_region or "dflash"
        address = self._parse_hex_int(self._draft_addr)
        length = self._parse_hex_int(self._draft_len)
        if (self._draft_addr.strip() and address is None) or (self._draft_len.strip() and length is None):
            QMessageBox.warning(
                self,
                tr("Некорректное окно чтения", "Invalid read window"),
                tr(
                    "Адрес и длина должны быть числами в HEX (например 0x00800000 и 0x10000).",
                    "The address and length must be HEX numbers (e.g. 0x00800000 and 0x10000).",
                ),
            )
            return
        if (address is None) != (length is None):
            QMessageBox.warning(
                self,
                tr("Некорректное окно чтения", "Invalid read window"),
                tr(
                    "Адрес и длина задаются вместе: либо оба поля пустые, либо оба заполнены.",
                    "Address and length go together: either leave both blank or fill both in.",
                ),
            )
            return
        overlaps_app = (
            region == "app"
            if (address is None or length is None)
            else not (address + length <= ARS4B_APP_BASE or address >= 0x01180000)
        )
        unlock_bytes: bytes | None = None
        if bool(self._status.get("xcp_gate_locked")):
            if overlaps_app:
                self._warn_locked_series_app_read()
                return
            x_path = self._pick_unlock_x_odx_path(
                start_hint=self._patch_source_path or self._app_image_path,
            )
            if x_path is None:
                return
            cur_sw = str(self._passport.get("sw_version") or self._status.get("sw_profile") or "ARS4B")
            if not run_dialog(
                Ars4bUnlockXcpDialog(
                    unlock_x_name=x_path.name,
                    current_sw=cur_sw,
                    target_action_ru=f"чтение области «{region}»",
                    target_action_en=f"reading memory region '{region}'",
                    part_number=self.part_number,
                    via_gateway=self._via_gateway,
                    parent=self,
                )
            ):
                return
            try:
                unlock_bytes = x_path.read_bytes()
            except OSError as exc:
                QMessageBox.warning(self, tr("Ошибка чтения файла", "File read error"), str(exc))
                return

        s_dir = self._ars4b_session_dir(f"ars4b_{region}", dumps=True)
        if s_dir is None:
            return
        via_vfbl = self._draft_read_via_vfbl
        unlock_first = unlock_bytes is not None
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            return _call_ars4b(
                can_ars4b_read_memory,
                port,
                region=region,
                address=address,
                length=length,
                via_vfbl=via_vfbl,
                unlock_odx_bytes=unlock_bytes,
                unlock_first=unlock_first,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                session_dir=s_dir,
                reporter=rep,
            )

        self.runner.run_task(
            tr(f"Чтение памяти радара ARS4B ({region})", f"Reading the ARS4B radar memory ({region})"),
            task,
            on_success=lambda res, g=gen: self._on_memory_read(res, expected_gen=g),
        )

    def _on_memory_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._last_mem_report = dict(res)
        if self._status.get("xcp_gate_locked"):
            self._status["xcp_gate_locked"] = False
        path = res.get("file")
        if path:
            p = Path(str(path))
            if p.is_file():
                _remember_recent(p.parent)
            self.note.emit(tr(f"Дамп сохранён в: {p}", f"Dump saved to: {p}"))
        self.refresh()
        self.changed.emit()

    @staticmethod
    def _parse_hex_int(raw: str) -> int | None:
        cleaned = "".join(str(raw or "").split()).replace("0x", "").replace("0X", "")
        if not cleaned:
            return None
        try:
            return int(cleaned, 16)
        except ValueError:
            return None

    @staticmethod
    def _clean_hex_key16(raw_txt: str) -> tuple[bool, str]:
        cleaned = "".join(raw_txt.split()).replace("0x", "").replace("0X", "")
        if not cleaned:
            return True, ""
        ok = len(cleaned) == 32 and all(c in "0123456789abcdefABCDEF" for c in cleaned)
        return ok, cleaned.upper()

    def action_fill_gfa_from_cluster(self) -> None:
        from contitool.core.bcm import bcm_extract_cluster_ffb_material

        if not callable(self._cluster_provider):
            return
        try:
            src = self._cluster_provider()
        except (OSError, ValueError) as exc:
            QMessageBox.warning(
                self,
                tr("Ошибка чтения дампа 17 FPK_E / Kombi", "17 FPK_E / Kombi dump error"),
                str(exc),
            )
            return
        if not isinstance(src, dict) or not src:
            QMessageBox.information(
                self,
                "ContiTool",
                tr(
                    "Сначала откройте дамп приборной панели 17 FPK_E / Kombi.",
                    "Open a 17 FPK_E / Kombi instrument cluster dump first.",
                ),
            )
            return

        gfa_hex = str(src.get("gfa_hex") or src.get("cp_gfa_hex") or "").strip()
        if not gfa_hex:
            keys_val = src.get("keys")
            if isinstance(keys_val, dict):
                gfa_hex = str(keys_val.get("/1") or keys_val.get("1") or "").strip()
            elif isinstance(keys_val, list):
                for item in keys_val:
                    if isinstance(item, dict) and str(item.get("slot") or "") in ("/1", "1"):
                        gfa_hex = str(item.get("hex") or item.get("key") or item.get("value") or "").strip()
                        if gfa_hex:
                            break
        if not gfa_hex and src.get("dflash_bytes"):
            try:
                mat = bcm_extract_cluster_ffb_material(src["dflash_bytes"], src.get("cflash_bytes"))
                gfa_hex = str((mat or {}).get("gfa_hex") or "").strip()
            except (OSError, ValueError) as exc:
                QMessageBox.warning(
                    self,
                    tr("Ошибка чтения дампа 17 FPK_E / Kombi", "17 FPK_E / Kombi dump error"),
                    str(exc),
                )
                return

        ok, cleaned = self._clean_hex_key16(gfa_hex)
        if ok and cleaned:
            self._draft_new_gfa = cleaned
            if hasattr(self, "ed_new_gfa") and _qt_valid(self.ed_new_gfa):
                self.ed_new_gfa.setText(self._draft_new_gfa)
            self.note.emit(
                tr(
                    "Подставлен групповой ключ GFA из панели приборов 17 FPK_E.",
                    "Loaded vehicle group key GFA from the 17 FPK_E cluster.",
                )
            )
        else:
            QMessageBox.information(
                self,
                "ContiTool",
                tr(
                    "В открытом дампе панели приборов 17 не найден групповой ключ GFA (слот /1).",
                    "No vehicle group key GFA (slot /1) was found in the loaded 17 cluster dump.",
                ),
            )

    def action_write_keys(self) -> None:
        if self.runner.is_busy or not ensure_ready(self.conn, self):
            return
        cur_ika_raw = (
            self.ed_cur_ika.text()
            if hasattr(self, "ed_cur_ika") and _qt_valid(self.ed_cur_ika)
            else (self._draft_cur_ika or "")
        ).strip()
        new_ika_raw = (
            self.ed_new_ika.text()
            if hasattr(self, "ed_new_ika") and _qt_valid(self.ed_new_ika)
            else self._draft_new_ika
        ).strip()
        new_gfa_raw = (
            self.ed_new_gfa.text()
            if hasattr(self, "ed_new_gfa") and _qt_valid(self.ed_new_gfa)
            else (self._draft_new_gfa or "")
        ).strip()

        cur_ok, cur_ika_txt = self._clean_hex_key16(cur_ika_raw)
        if not cur_ok:
            QMessageBox.warning(
                self,
                tr("Некорректный текущий IKA", "Invalid current IKA"),
                tr(
                    "Текущий IKA радара должен содержать ровно 32 hex-символа (16 байт) либо быть пустым.",
                    "Current radar IKA must be exactly 32 hex characters (16 bytes) or left blank.",
                ),
            )
            return

        new_ika_ok, new_ika_txt = self._clean_hex_key16(new_ika_raw)
        if not new_ika_ok:
            QMessageBox.warning(
                self,
                tr("Некорректный новый IKA", "Invalid new IKA"),
                tr(
                    "Новый IKA (DID 0x00BE) должен содержать ровно 32 hex-символа (16 байт).",
                    "New IKA (DID 0x00BE) must be exactly 32 hex characters (16 bytes).",
                ),
            )
            return

        new_gfa_ok, new_gfa_txt = self._clean_hex_key16(new_gfa_raw)
        if not new_gfa_ok:
            QMessageBox.warning(
                self,
                tr("Некорректный GFA", "Invalid GFA"),
                tr(
                    "Целевой групповой ключ GFA (DID 0x00BD) должен содержать ровно 32 hex-символа (16 байт).",
                    "Target vehicle group key GFA (DID 0x00BD) must be exactly 32 hex characters (16 bytes).",
                ),
            )
            return

        if not new_ika_txt and not new_gfa_txt:
            QMessageBox.warning(
                self,
                tr("Ключи не указаны", "No keys specified"),
                tr(
                    "Укажите новый IKA (00BE) и/или групповой ключ GFA (00BD) для записи.",
                    "Enter a new IKA (00BE) and/or vehicle group key GFA (00BD) to write.",
                ),
            )
            return

        if not run_dialog(
            Ars4bWriteKeysDialog(
                new_ika=new_ika_txt or None,
                new_gfa=new_gfa_txt or None,
                part_number=self.part_number,
                parent=self,
            )
        ):
            return

        port, iface, via_gw, gw_br, gw_ch = self._snapshot_routing()
        do_rst = self._draft_write_reset
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            current = bytes.fromhex(cur_ika_txt) if cur_ika_txt else b""
            if not current:
                read = _call_ars4b(
                    can_ars4b_read_keys,
                    port,
                    interface=iface,
                    via_gateway=via_gw,
                    gateway_bridge=gw_br,
                    gateway_channel=gw_ch,
                    reporter=rep,
                )
                if read.get("ram_layout_valid") is False:
                    raise RuntimeError(
                        tr(
                            "Схема ОЗУ этого ПО радара не подтверждена (ram_layout_valid=False): адрес 0x4015508C "
                            "не проверен как ячейка IKA. Отказ шифровать 2E 00BE/00BD непроверенными байтами ОЗУ — "
                            "укажите достоверный текущий IKA вручную.",
                            "The radar's RAM layout is not verified for this SW version (ram_layout_valid=False): "
                            "0x4015508C is not confirmed as the IKA cell. Refusing to encrypt 2E 00BE/00BD with "
                            "unverified RAM bytes — enter the known current IKA manually.",
                        )
                    )
                ika_hex = str(read.get("ika_hex") or "")
                if not ika_hex:
                    raise RuntimeError(
                        tr(
                            "Не удалось считать текущий IKA радара — контейнер ключей нечем зашифровать.",
                            "Could not read the radar's current IKA — there is no key to encrypt the container with.",
                        )
                    )
                current = bytes.fromhex(ika_hex)
            return _call_ars4b(
                can_ars4b_write_keys,
                port,
                current_ika=current,
                new_ika=bytes.fromhex(new_ika_txt) if new_ika_txt else None,
                new_gfa=bytes.fromhex(new_gfa_txt) if new_gfa_txt else None,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                reset_after=do_rst,
                reporter=rep,
            )

        self.runner.run_task(
            tr("Запись IKA / GFA в радар ARS4B", "Writing IKA / GFA to the ARS4B radar"),
            task,
            on_success=lambda res, g=gen: self._on_keys_written(res, expected_gen=g),
        )

    def _on_keys_written(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self.note.emit(tr("Ключи IKA / GFA записаны в радар ARS4B.", "IKA / GFA keys written to the ARS4B radar."))
        self._show_json_dialog(tr("Отчёт: запись ключей", "Report: key write"), res)
        self.refresh()
        self.changed.emit()

    # ────────────────────────────── File Validation & Offline Patching ──────────────────────────────

    @staticmethod
    def _is_ascii_hex_or_srec(head: bytes) -> bool:
        stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
        if stripped.startswith((b"<?xml", b"<ODX")):
            return False
        return head.startswith(b":") or head[:2] in (b"S0", b"S1", b"S2", b"S3") or (
            stripped.startswith(b":") or stripped[:2] in (b"S0", b"S1", b"S2", b"S3")
        )

    def _validate_raw_binary_file(self, path: Path) -> bool:
        try:
            with path.open("rb") as fh:
                head = fh.read(64)
        except OSError as exc:
            QMessageBox.warning(self, tr("Ошибка чтения файла", "File read error"), str(exc))
            return False
        if self._is_ascii_hex_or_srec(head):
            QMessageBox.warning(
                self,
                tr("Требуется бинарный образ .bin / .odx / .frf", "Binary .bin / .odx / .frf image required"),
                tr(
                    f"Файл «{path.name}» является текстовым образом Intel HEX / Motorola S-record (.hex / .s19). "
                    "Для ARS4B требуется сырой бинарный образ приложения (.bin, база 0x00FC0000) или контейнер .odx / .frf.",
                    f"“{path.name}” is an ASCII Intel HEX / Motorola S-record (.hex / .s19) file. "
                    "ARS4B requires a raw binary application image (.bin, base 0x00FC0000) or an .odx / .frf container.",
                ),
            )
            return False
        return True

    @staticmethod
    def _load_app_bytes_from_file(path: Path) -> tuple[bytes, bytes | None, bytes | None]:
        """Return `(app_image_bytes, odx_driver_or_none, odx_check_or_none)` from `.bin`, `.odx`, or `.frf`."""
        raw = path.read_bytes()
        head = raw[:64].lstrip(b"\xef\xbb\xbf \t\r\n")
        if path.suffix.lower() in (".odx", ".odx-f", ".frf") or raw[:4] == b"PK\x03\x04" or head.startswith((b"<?xml", b"<ODX")):
            unpacked = extract_ars4b_odx_app_image(raw)
            return unpacked["app_image"], unpacked["driver_image"], unpacked["check_payload"]
        return raw, None, None

    def action_choose_patch_image(self) -> None:
        path = self._pick_file(
            tr("Выбрать образ приложения для патча", "Select the application image to patch"),
            tr(
                "Образы прошивки (*.bin *.odx *.frf);;Все файлы (*)",
                "Firmware images (*.bin *.odx *.frf);;All Files (*)",
            ),
            str(self._patch_source_path.parent) if self._patch_source_path else "",
        )
        if path is None or not self._validate_raw_binary_file(path):
            return
        self._patch_source_path = path
        self.note.emit(tr(f"Выбран образ для патча: {path.name}", f"Image selected for patching: {path.name}"))
        self._render_page()

    def action_choose_and_patch_file(self) -> None:
        self.action_choose_patch_image()
        if self._patch_source_path is not None:
            self.action_apply_patch()

    def action_choose_and_patch_flash_file(self) -> None:
        path = self._pick_file(
            tr("Выбрать контейнер .odx / .frf (или .bin) для патча и прошивки", "Select .odx / .frf container (or .bin) to patch and flash"),
            tr(
                "Контейнеры и образы (*.odx *.frf *.bin);;Все файлы (*)",
                "Containers & firmware images (*.odx *.frf *.bin);;All Files (*)",
            ),
            str(self._patch_source_path.parent)
            if self._patch_source_path
            else (str(self._app_image_path.parent) if self._app_image_path else ""),
        )
        if path is None or not self._validate_raw_binary_file(path):
            return
        self._patch_source_path = path
        self._render_page()
        self._run_patch_and_flash_for_path(path)

    def action_patch_and_flash_loaded_file(self) -> None:
        if self._patch_source_path is None:
            return
        self._run_patch_and_flash_for_path(self._patch_source_path)

    def action_patch_and_flash_selected_flash_image(self) -> None:
        if self._app_image_path is None:
            return
        self._patch_source_path = self._app_image_path
        self._run_patch_and_flash_for_path(self._app_image_path)

    def _run_patch_and_flash_for_path(self, path: Path) -> None:
        if not ensure_ready(self.conn, self):
            return
        cp_off = self._draft_cp_off
        suppress_cp_errors = self._draft_suppress_cp_errors
        swap_groups = self._effective_swap_groups()
        if not cp_off and not suppress_cp_errors and swap_groups is None:
            QMessageBox.warning(
                self,
                tr("Опции патча выключены", "No patch options selected"),
                tr(
                    "Включите отключение защиты компонентов (CP OFF) и/или активацию SWaP.",
                    "Enable Component Protection deactivation (CP OFF) and/or SWaP activation.",
                ),
            )
            return
        try:
            raw_src = path.read_bytes()
            is_cont = is_ars4b_odx_or_frf_bytes(raw_src)
            if is_cont:
                unpacked = extract_ars4b_odx_app_image(raw_src)
                app_preview = unpacked["app_image"]
                db51_blk = extract_ars4b_odx_db51_block(raw_src)
                odx_drv: bytes | None = unpacked["driver_image"]
                odx_chk: bytes | None = unpacked["check_payload"]
            else:
                app_preview = raw_src
                db51_blk = resolve_companion_db51_for_app_file(path, app_preview)
                odx_drv = None
                odx_chk = None
            insp = inspect_app_patch(app_preview)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, tr("Ошибка чтения файла", "File read error"), str(exc))
            return

        resolved = self._resolve_driver_and_check(odx_driver=odx_drv, odx_check=odx_chk)
        if resolved is None:
            return
        driver, check, _driver_lbl = resolved
        sw_lbl = str((db51_blk or {}).get("sw_version") or insp.get("sw_profile") or "ARS4B")

        xcp_locked = bool(self._status.get("xcp_gate_locked"))
        unlock_x_path: Path | None = None
        unlock_odx_bytes: bytes | None = None
        if xcp_locked:
            unlock_x_path = self._pick_unlock_x_odx_path(start_hint=path)
            if unlock_x_path is None:
                return
            try:
                unlock_odx_bytes = unlock_x_path.read_bytes()
            except OSError as exc:
                QMessageBox.warning(self, tr("Ошибка чтения X-ODX", "X-ODX read error"), str(exc))
                return

        if not run_dialog(
            Ars4bOdxPatchFlashDialog(
                source_name=path.name,
                sw_label=f"SW {sw_lbl}",
                has_db51=db51_blk is not None,
                part_number=self.part_number,
                cp_off=cp_off,
                swap_groups=swap_groups,
                suppress_cp_errors=suppress_cp_errors,
                unlock_x_name=unlock_x_path.name if unlock_x_path is not None else None,
                via_gateway=self._via_gateway,
                parent=self,
            )
        ):
            return

        port, iface, via_gw, gw_br, gw_ch = self._snapshot_routing()
        s_dir = self._ars4b_session_dir("ars4b_patch_flash", dumps=False)
        if s_dir is None:
            return
        bypass = self._draft_bypass_self_check
        unlock_first = unlock_odx_bytes is not None
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            return _call_ars4b(
                can_ars4b_patch_and_flash_image,
                port,
                source_bytes=raw_src,
                unlock_odx_bytes=unlock_odx_bytes,
                unlock_first=unlock_first,
                db51_block=db51_blk,
                driver_image=driver if not is_cont else None,
                check_payload=check if not is_cont else None,
                cp_off=cp_off,
                swap_level=None if swap_groups is None else swap_groups[0],
                swap_groups=swap_groups,
                bypass_self_check=bypass,
                suppress_cp_errors=suppress_cp_errors,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                session_dir=s_dir,
                reporter=rep,
            )

        self.runner.run_task(
            tr(
                f"Патч CP/SWaP и прошивка {path.name}",
                f"Patching CP/SWaP and flashing {path.name}",
            ),
            task,
            on_success=lambda res, g=gen: self._on_odx_patched_and_flashed(res, source_path=path, expected_gen=g),
        )

    def _on_odx_patched_and_flashed(
        self,
        res: dict[str, Any],
        *,
        source_path: Path,
        expected_gen: int | None = None,
    ) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._patch_report = dict(res.get("patch") or {})
        self._last_flash_report = dict(res.get("flash") or {})
        if self._status:
            self._status["xcp_gate_locked"] = False
        cont_sw = str((res.get("container") or {}).get("sw_version") or "").strip()
        if cont_sw and self._passport:
            self._passport["sw_version"] = cont_sw
        patched = res.get("patched_file")
        if patched:
            self._patched_image_path = Path(str(patched))
            self._app_image_path = self._patched_image_path
        self.note.emit(
            tr(
                f"Образ {source_path.name} пропатчен и успешно прошит в радар.",
                f"Image {source_path.name} patched and flashed to the radar.",
            )
        )
        self.refresh()
        self.changed.emit()

    def action_patch_selected_flash_image(self) -> None:
        if self._app_image_path is None:
            return
        self._patch_source_path = self._app_image_path
        self.select("cp_keys")
        self.action_apply_patch()

    def action_inspect_patch(self) -> None:
        if self._patch_source_path is None:
            return
        path = self._patch_source_path
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            rep.info(tr(f"Проверка патча в образе {path.name}", f"Inspecting the patch state in {path.name}"))
            app_bytes, _, _ = self._load_app_bytes_from_file(path)
            return inspect_app_patch(app_bytes)

        self.runner.run_task(
            tr("Проверка состояния патча в образе ARS4B", "Inspecting the ARS4B image patch state"),
            task,
            on_success=lambda res, g=gen: self._on_patch_inspected(res, expected_gen=g),
        )

    def _on_patch_inspected(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._show_text_dialog(
            tr("Отчёт: состояние патча", "Report: patch state"),
            self._format_patch_inspection(res),
        )

    def action_apply_patch(self) -> None:
        if self._patch_source_path is None:
            return
        path = self._patch_source_path
        default_out = path.with_name(f"{path.stem}_cp_swap.bin")
        out_str, _ = QFileDialog.getSaveFileName(
            self,
            tr("Сохранить пропатченный образ", "Save the patched image"),
            str(default_out),
            tr("Бинарные образы (*.bin);;Все файлы (*)", "Binary images (*.bin);;All Files (*)"),
        )
        if not out_str:
            return
        out_path = Path(out_str)
        cp_off = self._draft_cp_off
        suppress_cp_errors = self._draft_suppress_cp_errors
        swap_groups = self._effective_swap_groups()
        bypass = self._draft_bypass_self_check
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            rep.info(tr(f"Патч образа {path.name}", f"Patching {path.name}"))
            raw_src = path.read_bytes()
            db51_blk = extract_ars4b_odx_db51_block(raw_src) if is_ars4b_odx_or_frf_bytes(raw_src) else None
            app_bytes, _, _ = self._load_app_bytes_from_file(path)
            patched, report = apply_app_patch(
                app_bytes,
                cp_off=cp_off,
                swap_level=None if swap_groups is None else swap_groups[0],
                swap_groups=swap_groups,
                bypass_self_check=bypass,
                suppress_cp_errors=suppress_cp_errors,
            )
            if out_path.parent != Path(""):
                out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(patched)
            out = dict(report)
            out["source"] = str(path)
            out["output"] = str(out_path)
            out["bytes"] = len(patched)
            if db51_blk is not None:
                sidecar_path = out_path.with_name(out_path.name + ".db51.json")
                sidecar_path.write_text(
                    json.dumps(serialize_ars4b_db51_sidecar(db51_blk), ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                out["db51_sidecar"] = str(sidecar_path)
            return out

        self.runner.run_task(
            tr("Патч CP / SWaP в образе приложения ARS4B", "Patching CP / SWaP in the ARS4B application image"),
            task,
            on_success=lambda res, g=gen: self._on_patch_applied(res, expected_gen=g),
        )

    def _on_patch_applied(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._patch_report = dict(res)
        out = res.get("output")
        if out:
            self._patched_image_path = Path(str(out))
            self._app_image_path = self._patched_image_path
            self.note.emit(
                tr(
                    f"Пропатченный образ сохранён: {self._patched_image_path.name} — выбран для прошивки.",
                    f"Patched image saved: {self._patched_image_path.name} — selected for flashing.",
                )
            )
        self._show_text_dialog(
            tr("Отчёт: патч CP / SWaP", "Report: CP / SWaP patch"),
            self._format_patch_report(res),
        )
        self.refresh()
        self.changed.emit()

    @staticmethod
    def _format_patch_inspection(rep: dict[str, Any]) -> str:
        state_ru = {"stock": "сток", "patched": "патч", "unexpected": "неожиданно"}
        state_en = {"stock": "stock", "patched": "patched", "unexpected": "unexpected"}
        cp_txt = (
            tr("ОТКЛЮЧЕНА (CP OFF)", "DISABLED (CP OFF)")
            if rep.get("cp_patched")
            else (
                tr("Заводской сток (CP активна по штатной логике)", "Factory stock")
                if rep.get("cp_state") == "stock"
                else tr("Частичный / нестандартный патч", "Partial / non-standard")
            )
        )
        lines = [
            tr(
                f"Точек патча: {rep.get('patched_sites', 0)} патченых, {rep.get('stock_sites', 0)} сток, "
                f"всего {rep.get('total_sites', 0)}",
                f"Patch sites: {rep.get('patched_sites', 0)} patched, {rep.get('stock_sites', 0)} stock, "
                f"{rep.get('total_sites', 0)} total",
            ),
            tr(f"Защита компонентов (CP): {cp_txt}", f"Component Protection (CP): {cp_txt}"),
            tr(
                f"Ошибки автомата CP: {'ПОГАШЕНЫ' if rep.get('cp_errors_suppressed') else 'заводская логика'}",
                f"CP fault codes: {'SUPPRESSED' if rep.get('cp_errors_suppressed') else 'factory behavior'}",
            ),
        ]
        sw_g = rep.get("swap_groups")
        if isinstance(sw_g, list) and len(sw_g) == 4:
            mode_lbl = (
                tr(f"единый уровень {sw_g[0]} для всех 4 групп", f"uniform level {sw_g[0]} across all 4 groups")
                if rep.get("swap_mode") == "uniform"
                else tr("индивидуальная таблица 4 групп", "4-group table")
            )
            lines.append(
                tr(
                    f"Патч SWaP / FeC: АКТИВЕН ({sw_g[0]}, {sw_g[1]}, {sw_g[2]}, {sw_g[3]} — {mode_lbl})",
                    f"SWaP / FeC patch: ACTIVE ({sw_g[0]}, {sw_g[1]}, {sw_g[2]}, {sw_g[3]} — {mode_lbl})",
                )
            )
            sw_rows = rep.get("swap_rows") or ars4b_describe_patched_swap(sw_g)
            for row in sw_rows:
                lines.append(f"  • {row.get('code', '—')} — {row.get('label', '—')} ({row.get('status_text', '')})")
        else:
            lines.append(
                tr(
                    "Патч SWaP / FeC: НЕТ (используются заводские лицензии из NvM)",
                    "SWaP / FeC patch: NONE (factory NvM licenses in effect)",
                )
            )
        lines.append("")
        for site in rep.get("sites") or []:
            state = str(site.get("state") or "")
            label = tr(state_ru.get(state, state), state_en.get(state, state))
            lines.append(f"{site.get('va', '')}  {label:<12} {site.get('current', '')}  {site.get('what', '')}")
        if "crc32_stored" in rep:
            lines.append("")
            lines.append(
                tr(
                    f"CRC-32 дескриптора: сохранён {rep.get('crc32_stored')} / рассчитан {rep.get('crc32_calculated')} "
                    f"({'совпал' if rep.get('crc32_ok') else 'НЕ совпал'})",
                    f"Descriptor CRC-32: stored {rep.get('crc32_stored')} / calculated {rep.get('crc32_calculated')} "
                    f"({'OK' if rep.get('crc32_ok') else 'MISMATCH'})",
                )
            )
        return "\n".join(lines)

    @staticmethod
    def _format_patch_report(rep: dict[str, Any]) -> str:
        applied = ", ".join(str(a) for a in (rep.get("applied") or [])) or "—"
        sw_g = rep.get("swap_groups")
        if isinstance(sw_g, list) and len(sw_g) == 4:
            swap_txt = f"({sw_g[0]}, {sw_g[1]}, {sw_g[2]}, {sw_g[3]})"
        else:
            swap_txt = "—" if rep.get("swap_level") is None else str(rep.get("swap_level"))
        return "\n".join(
            [
                tr(f"Применено: {applied}", f"Applied: {applied}"),
                tr(f"CP OFF: {'да' if rep.get('cp_off') else 'нет'}", f"CP OFF: {'yes' if rep.get('cp_off') else 'no'}"),
                tr(
                    f"Подавление CP-ошибок: {'да' if rep.get('cp_errors_suppressed') else 'нет'}",
                    f"CP DTC suppression: {'yes' if rep.get('cp_errors_suppressed') else 'no'}",
                ),
                tr(f"Группы SWaP / FeC: {swap_txt}", f"SWaP / FeC groups: {swap_txt}"),
                tr(f"CRC-32 сохранён: {rep.get('crc32_stored')}", f"CRC-32 stored: {rep.get('crc32_stored')}"),
                tr(
                    f"CRC-32 рассчитан: {rep.get('crc32_calculated')}",
                    f"CRC-32 calculated: {rep.get('crc32_calculated')}",
                ),
                tr(
                    f"CRC-32 совпал: {'да' if rep.get('crc32_ok') else 'нет'}",
                    f"CRC-32 OK: {'yes' if rep.get('crc32_ok') else 'no'}",
                ),
                tr(f"Исходный образ: {rep.get('source')}", f"Source image: {rep.get('source')}"),
                tr(f"Результат: {rep.get('output')}", f"Result: {rep.get('output')}"),
            ]
        )

    # ────────────────────────────── Live Read / Read→Patch→Flash / Flash ──────────────────────────────

    def _peek_resume_dir(self, kind: str, *, dumps: bool = False, state_file: str = "") -> Path | None:
        base = self.conn.out_dir / self._unit_folder_name() / (DUMPS if dumps else WRITES)
        try:
            cands = sorted(
                (p for p in base.glob(f"*_{kind}") if p.is_dir()),
                key=lambda p: p.name,
                reverse=True,
            )
        except OSError:
            return None
        if state_file:
            for cand in cands:
                try:
                    state = json.loads((cand / state_file).read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                off = int(state.get("off", 0))
                length = int(state.get("length", 0))
                if 0 < off < length:
                    return cand
                if kind == "ars4b_auto" and length > 0 and off == length and (cand / "app.bin").is_file():
                    fl_st_path = cand / "flash_state.json"
                    if fl_st_path.is_file():
                        try:
                            fl_st = json.loads(fl_st_path.read_text(encoding="utf-8"))
                        except (OSError, ValueError):
                            fl_st = {}
                        if fl_st.get("dirty"):
                            return cand
                    else:
                        return cand
        return None

    def _resume_session_dir(self, kind: str, *, dumps: bool = False, state_file: str = "") -> Path | None:
        existing = self._peek_resume_dir(kind, dumps=dumps, state_file=state_file)
        if existing is not None:
            return existing
        return self._ars4b_session_dir(kind, dumps=dumps)

    def _warn_locked_series_app_read(self) -> None:
        sw_now = str(self._passport.get("sw_version") or self._status.get("sw_profile") or "ARS4B")
        QMessageBox.information(
            self,
            tr("Стоковое серийное (не-X) ПО: чтение Application закрыто", "Stock series (non-X) SW: Application read is locked"),
            tr(
                f"На стоковой серийной (не-X) прошивке {sw_now} XCP закрыт заводом (маркер 0x2345) одновременно и в "
                "приложении, и в загрузчике VFBL (FbL).\n\n"
                "• Прошивка инженерного X390.odx открывает XCP и позволяет считать ключи IKA/GFA и DataFlash (NvM), "
                "однако заменяет раздел Application (0x00FC0000) на X390 — поэтому считать оригинальный Application "
                "с непатченого серийного блока по CAN нельзя (берите его из заводского файла .odx / .frf).\n"
                "• Чтобы считать ключи IKA/GFA или DataFlash — нажмите «Открыть XCP через X-ODX и считать IKA/GFA…».\n"
                "• Чтобы пропатчить CP OFF + SWaP на серийном ПО — нажмите «Патч и прошивка из ODX / FRF…».",
                f"On stock series (non-X) firmware {sw_now}, XCP is factory-locked (marker 0x2345) in both the "
                "application and the VFBL (FbL) bootloader.\n\n"
                "• Flashing engineering X390.odx unlocks XCP so you can read IKA/GFA keys and DataFlash (NvM), "
                "but replaces Application (0x00FC0000) with X390 — so stock non-X Application cannot be dumped over "
                "CAN (unpack it from a signed .odx / .frf file instead).\n"
                "• To read IKA/GFA keys or DataFlash — click 'Unlock XCP via X-ODX & read IKA/GFA…'.\n"
                "• To patch CP OFF + SWaP onto series SW — click 'Patch & flash from ODX / FRF…'.",
            ),
        )

    def action_read_app(self, *, with_dflash: bool | None = None) -> None:
        if not ensure_ready(self.conn, self):
            return
        if bool(self._status.get("xcp_gate_locked")):
            self._warn_locked_series_app_read()
            return
        port, iface, via_gw, gw_br, gw_ch = self._snapshot_routing()
        s_dir = self._resume_session_dir("ars4b_app", dumps=True, state_file="app_state.json")
        if s_dir is None:
            return
        eff_dflash = self._draft_with_dflash if with_dflash is None else bool(with_dflash)
        via_vfbl = self._draft_read_via_vfbl
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            return _call_ars4b(
                can_ars4b_read_app,
                port,
                via_vfbl=via_vfbl,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                session_dir=s_dir,
                with_dflash=eff_dflash,
                reporter=rep,
            )

        self.runner.run_task(
            tr(
                "Чтение приложения и DataFlash радара ARS4B" if eff_dflash else "Чтение приложения радара ARS4B",
                "Reading the ARS4B radar application and DataFlash" if eff_dflash else "Reading the ARS4B radar application",
            ),
            task,
            on_success=lambda res, g=gen: self._on_app_read(res, expected_gen=g),
        )

    def _on_app_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._last_app_report = dict(res)
        app_info = res.get("app") or {}
        app_file = app_info.get("file")
        if app_file:
            p = Path(str(app_file))
            if p.is_file():
                self._patch_source_path = p
                if self._app_image_path is None:
                    self._app_image_path = p
                _remember_recent(p.parent)
        self.note.emit(
            tr("Приложение радара считано и проверено по CRC-32.", "Radar application read and verified by CRC-32.")
        )
        self._show_text_dialog(
            tr("Отчёт: чтение приложения ARS4B", "Report: ARS4B application read"),
            self._format_app_read(res),
        )
        self.refresh()
        self.changed.emit()

    def _resolve_driver_and_check(
        self,
        *,
        odx_driver: bytes | None = None,
        odx_check: bytes | None = None,
    ) -> tuple[bytes, bytes, str] | None:
        if self._driver_image_path is not None and self._check_payload_path is not None:
            try:
                return (
                    self._driver_image_path.read_bytes(),
                    self._check_payload_path.read_bytes(),
                    self._driver_image_path.name,
                )
            except OSError as exc:
                QMessageBox.warning(self, tr("Ошибка чтения драйвера", "Driver read error"), str(exc))
                return None
        if odx_driver is not None and odx_check is not None:
            return odx_driver, odx_check, "ODX/FRF DB_30"
        return ARS4B_DB30_STREAM, ARS4B_DB30_CHECK_PAYLOAD, tr("встроенный DB_30", "built-in DB_30")

    def action_read_patch_flash(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        if bool(self._status.get("xcp_gate_locked")):
            sw_now = str(self._passport.get("sw_version") or self._status.get("sw_profile") or "ARS4B")
            ans = QMessageBox.question(
                self,
                tr("Стоковое не-X ПО: используйте патч из ODX / FRF", "Stock non-X SW: use ODX / FRF patch & flash"),
                tr(
                    f"На стоковой серийной (не-X) прошивке {sw_now} XCP закрыт заводом (0x2345), поэтому считать "
                    "текущий Application из радара по CAN нельзя.\n\n"
                    "Выбрать заводской файл .odx / .frf нужной серийной прошивки, чтобы программа автоматически "
                    "открыла XCP через инженерный X-ODX и сразу прошила пропатченное серийное ПО (~2.5 мин)?",
                    f"On stock series (non-X) firmware {sw_now}, XCP is factory-locked (0x2345), so the live "
                    "Application cannot be dumped over CAN.\n\n"
                    "Select a signed .odx / .frf container for the target series firmware so ContiTool can "
                    "automatically unlock XCP via X-ODX and flash the patched series SW (~2.5 min)?",
                ),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.Yes,
            )
            if ans == QMessageBox.StandardButton.Yes:
                self.action_choose_and_patch_flash_file()
            return
        cp_off = self._draft_cp_off
        suppress_cp_errors = self._draft_suppress_cp_errors
        swap_groups = self._effective_swap_groups()
        if not cp_off and not suppress_cp_errors and swap_groups is None:
            QMessageBox.warning(
                self,
                tr("Опции патча выключены", "No patch options selected"),
                tr(
                    "Включите отключение защиты компонентов (CP OFF) и/или активацию SWaP.",
                    "Enable Component Protection deactivation (CP OFF) and/or SWaP activation.",
                ),
            )
            return
        resolved = self._resolve_driver_and_check()
        if resolved is None:
            return
        driver, check, driver_label = resolved
        resume_dir = self._peek_resume_dir("ars4b_auto", dumps=True, state_file="app_state.json")
        if not run_dialog(
            Ars4bAutoPatchDialog(
                driver_name=driver_label,
                part_number=self.part_number,
                cp_off=cp_off,
                swap_groups=swap_groups,
                suppress_cp_errors=suppress_cp_errors,
                resume_dir=resume_dir,
                via_gateway=self._via_gateway,
                parent=self,
            )
        ):
            return
        port, iface, via_gw, gw_br, gw_ch = self._snapshot_routing()
        s_dir = self._resume_session_dir("ars4b_auto", dumps=True, state_file="app_state.json")
        if s_dir is None:
            return
        with_dflash = self._draft_with_dflash
        bypass = self._draft_bypass_self_check
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            return _call_ars4b(
                can_ars4b_read_patch_flash,
                port,
                driver_image=driver,
                check_payload=check,
                cp_off=cp_off,
                swap_level=None if swap_groups is None else swap_groups[0],
                swap_groups=swap_groups,
                bypass_self_check=bypass,
                suppress_cp_errors=suppress_cp_errors,
                with_dflash=with_dflash,
                interface=iface,
                via_gateway=via_gw,
                gateway_bridge=gw_br,
                gateway_channel=gw_ch,
                session_dir=s_dir,
                reporter=rep,
            )

        self.runner.run_task(
            tr(
                "Чтение, патч CP/SWaP и прошивка радара ARS4B",
                "Reading, patching CP/SWaP, and flashing the ARS4B radar",
            ),
            task,
            on_success=lambda res, g=gen: self._on_auto_patched(res, expected_gen=g),
        )

    def _on_auto_patched(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._last_app_report = dict(res.get("read") or {})
        self._patch_report = dict(res.get("patch") or {})
        self._last_flash_report = dict(res.get("flash") or {})
        if self._status:
            self._status["xcp_gate_locked"] = False
        cont_sw = str((res.get("container") or {}).get("sw_version") or "").strip()
        if cont_sw and self._passport:
            self._passport["sw_version"] = cont_sw
        patched = res.get("patched_file")
        if patched:
            self._patched_image_path = Path(str(patched))
        self.note.emit(
            tr(
                "Приложение радара считано, пропатчено и записано.",
                "The radar application was read, patched, and flashed back.",
            )
        )
        self._show_text_dialog(
            tr("Отчёт: деактивация CP и активация SWaP", "Report: CP deactivation & SWaP activation"),
            self._format_auto_patch(res),
        )
        self.refresh()
        self.changed.emit()

    @staticmethod
    def _format_app_read(res: dict[str, Any]) -> str:
        desc = res.get("descriptor") or {}
        app = res.get("app") or {}
        dflash = res.get("dflash") or {}
        lines = [
            tr(
                f"Дескриптор блока: {desc.get('base', '—')} … {desc.get('end', '—')} · "
                f"{desc.get('length', 0)} байт · CRC {desc.get('crc32', '—')}",
                f"Block descriptor: {desc.get('base', '—')} … {desc.get('end', '—')} · "
                f"{desc.get('length', 0)} bytes · CRC {desc.get('crc32', '—')}",
            ),
            tr(f"Приложение: {app.get('file', '—')}", f"Application: {app.get('file', '—')}"),
        ]
        if dflash:
            lines.append(tr(f"DataFlash: {dflash.get('file', '—')}", f"DataFlash: {dflash.get('file', '—')}"))
        lines.append(
            tr(
                f"CRC-32 блока: сохранён {res.get('crc32_stored')} / рассчитан {res.get('crc32_calculated')} "
                f"({'совпал' if res.get('crc32_ok') else 'НЕ совпал'})",
                f"Block CRC-32: stored {res.get('crc32_stored')} / calculated {res.get('crc32_calculated')} "
                f"({'OK' if res.get('crc32_ok') else 'MISMATCH'})",
            )
        )
        patch_state = res.get("patch_state")
        if isinstance(patch_state, dict):
            lines.append("")
            lines.append(Ars4bScreen._format_patch_inspection(patch_state))
        return "\n".join(lines)

    @staticmethod
    def _format_auto_patch(res: dict[str, Any]) -> str:
        read = res.get("read") or {}
        patch = res.get("patch") or {}
        flash = res.get("flash") or {}
        prog = flash.get("program") or {}
        return "\n".join(
            [
                Ars4bScreen._format_app_read(read),
                "",
                tr("Патч:", "Patch:"),
                Ars4bScreen._format_patch_report(patch),
                "",
                tr(
                    f"Пропатченный образ: {res.get('patched_file', '—')}",
                    f"Patched image: {res.get('patched_file', '—')}",
                ),
                tr(
                    f"Запись: стёрто за {flash.get('erase_seconds', 0)} с, записано {prog.get('bytes', 0)} байт "
                    f"за {prog.get('elapsed_sec', 0)} с ({prog.get('bytes_per_sec', 0)} Б/с), launch-gate: "
                    f"{flash.get('launch_gate', '—')}",
                    f"Flash: erased in {flash.get('erase_seconds', 0)} s, programmed {prog.get('bytes', 0)} bytes "
                    f"in {prog.get('elapsed_sec', 0)} s ({prog.get('bytes_per_sec', 0)} B/s), launch gate: "
                    f"{flash.get('launch_gate', '—')}",
                ),
            ]
        )

    def _pick_file(self, title: str, filters: str, start: str = "") -> Path | None:
        path_str, _ = QFileDialog.getOpenFileName(self, title, start, filters)
        if not path_str:
            return None
        return Path(path_str)

    def action_choose_app_image(self) -> None:
        path = self._pick_file(
            tr("Выбрать образ прошивки радара ARS4B", "Select ARS4B radar firmware image"),
            tr(
                "Образы прошивки (*.bin *.odx *.frf);;Все файлы (*)",
                "Firmware images (*.bin *.odx *.frf);;All Files (*)",
            ),
            str(self._app_image_path.parent) if self._app_image_path else "",
        )
        if path is None or not self._validate_raw_binary_file(path):
            return
        self._app_image_path = path
        self.note.emit(tr(f"Выбран образ приложения: {path.name}", f"Application image selected: {path.name}"))
        self._render_page()

    def action_choose_driver_image(self) -> None:
        path = self._pick_file(
            tr("Выбрать A0-поток драйвера флеши DB_30", "Select the DB_30 A0 flash driver stream"),
            tr("A0-поток драйвера (*.raw *.bin);;Все файлы (*)", "A0 driver stream (*.raw *.bin);;All Files (*)"),
            str(self._driver_image_path.parent) if self._driver_image_path else "",
        )
        if path is None:
            return
        self._driver_image_path = path
        self.note.emit(tr(f"Выбран драйвер флеши: {path.name}", f"Flash driver selected: {path.name}"))
        self._render_page()

    def action_choose_check_payload(self) -> None:
        path = self._pick_file(
            tr("Выбрать полезную нагрузку CheckMemory", "Select the CheckMemory payload"),
            tr("Данные (*.bin);;Все файлы (*)", "Data (*.bin);;All Files (*)"),
            str(self._check_payload_path.parent) if self._check_payload_path else "",
        )
        if path is None:
            return
        self._check_payload_path = path
        self.note.emit(tr(f"Выбрана нагрузка CheckMemory: {path.name}", f"CheckMemory payload selected: {path.name}"))
        self._render_page()

    def action_flash_app(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        if self._app_image_path is None:
            QMessageBox.warning(
                self,
                tr("Образ не выбран", "Image not selected"),
                tr(
                    "Выберите файл прошивки приложения (.bin, .odx или .frf) перед прошивкой.",
                    "Select an application firmware file (.bin, .odx, or .frf) before flashing.",
                ),
            )
            return
        try:
            raw_file = self._app_image_path.read_bytes()
            odx_container = raw_file if is_ars4b_odx_or_frf_bytes(raw_file) else None
            image, odx_drv, odx_chk = self._load_app_bytes_from_file(self._app_image_path)
            companion_db51 = (
                resolve_companion_db51_for_app_file(self._app_image_path, image)
                if odx_container is None
                else None
            )
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, tr("Ошибка чтения файла", "File read error"), str(exc))
            return
        if not image:
            QMessageBox.warning(
                self,
                tr("Пустой образ", "Empty image"),
                tr("Файл образа приложения пуст.", "The application image file is empty."),
            )
            return
        resolved = self._resolve_driver_and_check(odx_driver=odx_drv, odx_check=odx_chk)
        if resolved is None:
            return
        driver, check, driver_label = resolved

        if not run_dialog(
            Ars4bFlashDialog(
                image_name=self._app_image_path.name,
                image_bytes=len(image),
                driver_name=driver_label,
                part_number=self.part_number,
                db51_name=str(companion_db51.get("name") or "DB_51FLASHDATA") if companion_db51 is not None else None,
                via_gateway=self._via_gateway,
                parent=self,
            )
        ):
            return

        port, iface, via_gw, gw_br, gw_ch = self._snapshot_routing()
        s_dir = self._ars4b_session_dir("ars4b_flash", dumps=False)
        if s_dir is None:
            return
        gen = self._session_gen

        def task(rep: Any) -> dict[str, Any]:
            kw: dict[str, Any] = {
                "image": image,
                "driver_image": driver,
                "check_payload": check,
                "interface": iface,
                "via_gateway": via_gw,
                "gateway_bridge": gw_br,
                "gateway_channel": gw_ch,
                "session_dir": s_dir,
                "reporter": rep,
            }
            if odx_container is not None:
                kw["odx_container"] = odx_container
            elif companion_db51 is not None:
                kw["db51_block"] = companion_db51
            return _call_ars4b(can_ars4b_flash_app, port, **kw)

        self.runner.run_task(
            tr("Прошивка приложения радара ARS4B", "Flashing the ARS4B radar application"),
            task,
            on_success=lambda res, g=gen: self._on_flashed(res, expected_gen=g),
        )

    def _on_flashed(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        if not self._callback_valid(expected_gen):
            return
        self._last_flash_report = dict(res)
        self.note.emit(tr("Приложение радара ARS4B прошито.", "The ARS4B radar application was flashed."))
        self.refresh()
        self.changed.emit()

    def action_show_flash_result(self) -> None:
        if not self._last_flash_report:
            return
        self._show_json_dialog(
            tr("Отчёт: прошивка приложения", "Report: application flashing"),
            self._last_flash_report,
        )

    # ────────────────────────────── Misc ──────────────────────────────

    def _show_text_dialog(self, title: str, text: str) -> None:
        run_dialog(TextResultDialog(self, title, text, width=780))

    def _show_json_dialog(self, title: str, data: dict[str, Any]) -> None:
        run_dialog(
            TextResultDialog(
                self,
                title,
                json.dumps(data, ensure_ascii=False, indent=2, default=str),
                width=780,
            )
        )

    def action_export_json(self) -> None:
        safe_pn = self.part_number.replace(" ", "_").replace("/", "_")
        path_str, _ = QFileDialog.getSaveFileName(
            self,
            tr("Сохранить данные радара ARS4B в JSON", "Save the ARS4B radar data to JSON"),
            str(self.conn.out_dir / f"ars4b_{safe_pn}_report.json"),
            "JSON (*.json)",
        )
        if not path_str:
            return
        payload = {
            "ecu_kind": "ars4b",
            "passport": self._passport,
            "status": self._status,
            "keys": self._keys,
            "dtcs": self._dtcs or [],
            "memory": self._last_mem_report,
        }
        try:
            Path(path_str).write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            QMessageBox.warning(self, tr("Ошибка сохранения", "Save error"), str(exc))
            return
        self.note.emit(tr(f"Данные радара ARS4B сохранены: {path_str}", f"ARS4B radar data saved: {path_str}"))
