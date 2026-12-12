"""Cluster workspace identity, navigation and pending changes."""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QWidget

from contitool.gui.theme import set_tone
from contitool.gui.widgets.fields import dump_size, ledger_row
from contitool.gui.widgets.page import button, clear_layout, set_pill
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


FPKE_GROUPS = (
    ("analysis", ("secrets", "cp", "keys", "transfer")),
    ("can", ("read", "can_ctrl", "boot", "extra")),
)

REQUIRED_DUMPS = (
    ("dflash", "DataFlash"),
    ("extra", "Extra Area"),
)

OPTIONAL_DUMPS = (
    ("cflash", "CodeFlash"),
    ("uflash", "Uflash"),
    ("bflash", "Bflash"),
)


def nav_title(key: str) -> str:
    return {
        "secrets": tr("Иммобилайзер", "Immobilizer"),
        "cp": tr("Защита компонентов", "Component protection"),
        "keys": tr("Ключи и пробег", "Keys & odometer"),
        "transfer": tr("Перенос из донора", "Donor transfer"),
        "read": tr("Чтение памяти", "Memory read"),
        "can_ctrl": tr("Управление по CAN", "CAN control"),
        "boot": tr("Инженерный загрузчик", "Engineering bootloader"),
        "extra": tr("Процессор и FD11", "MCU & FD11 access"),
    }[key]


def protection_mode(raw_mode: str) -> str:
    if raw_mode == "Command Protection":
        return tr("Защита команд", "Command protection")
    if raw_mode == "ID Code Protection":
        return tr("Защита по ID-коду", "ID code protection")
    return raw_mode or "—"


def build_write_bar(screen: FpkeScreen) -> QWidget:
    bar = QFrame()
    bar.setObjectName("WriteBar")
    lay = QHBoxLayout(bar)
    lay.setContentsMargins(24, 6, 24, 6)
    lay.setSpacing(10)
    screen.lbl_write_bar = QLabel()
    screen.lbl_write_bar.setObjectName("FieldLabel")
    screen.lbl_write_bar.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    lay.addWidget(screen.lbl_write_bar, 1)
    screen.btn_revert_df = button("", "GhostBtn", slot=screen.revert_dflash_edits)
    screen.btn_save_df = button("", slot=screen.save_edited_dflash_as)
    screen.btn_write_ecu = button("", "PrimaryBtn", slot=screen.write_dflash_to_ecu)
    for b in (screen.btn_revert_df, screen.btn_save_df, screen.btn_write_ecu):
        b.setCursor(Qt.CursorShape.PointingHandCursor)
        lay.addWidget(b)
    bar.setVisible(False)
    return bar


def update_write_bar(screen: FpkeScreen) -> None:
    modified = screen.is_dflash_modified
    screen.write_bar.setVisible(modified)
    if not modified:
        return
    busy = screen.runner.is_busy
    short_desc = "DataFlash"
    tip_lines: list[str] = []
    if screen.document.orig_dflash_bytes is not None and screen.document.working_dflash_bytes is not None:
        with contextlib.suppress(Exception):
            chg = screen._summarize_dflash_changes(
                screen.document.orig_dflash_bytes,
                screen.document.working_dflash_bytes,
                screen.document.cflash_bytes,
            )
            if chg.get("short_summary"):
                short_desc = str(chg["short_summary"])
            tip_lines = list(chg.get("lines") or [])
    screen.lbl_write_bar.setText(
        tr(
            f"Не записано в блок: {short_desc}",
            f"Pending write to ECU: {short_desc}",
        )
    )
    screen.lbl_write_bar.setToolTip("\n".join(tip_lines))
    screen.btn_revert_df.setText(tr("Отменить правки", "Discard edits"))
    screen.btn_revert_df.setEnabled(not busy)
    screen.btn_save_df.setText(tr("Сохранить как…", "Save as…"))
    screen.btn_save_df.setEnabled(not busy)
    screen.btn_write_ecu.setText(tr("Записать в блок", "Write to ECU"))
    screen.btn_write_ecu.setEnabled(not busy)


def update_identity(screen: FpkeScreen) -> None:
    vals = {item.get("did", ""): item.get("value", "").strip() for item in screen.document.ident_items}
    meta = (screen.document.dflash_info or {}).get("metadata") or {}

    screen.lbl_pn.setText(screen.part_number)
    sys_txt = vals.get("F197") or "KOMBI FPK_E"
    screen.lbl_sys.set_path(sys_txt)

    is_can = screen.document.source == "can"
    if screen.document.via_gateway:
        screen.pill_source.setText(
            tr(
                f"Через шлюз J533 (RAM-мост ch{screen.document.gateway_channel})",
                f"Via J533 gateway (RAM-Bridge ch{screen.document.gateway_channel})",
            )
            if screen.document.gateway_bridge
            else tr("Через шлюз J533 (UDS)", "Via J533 gateway (UDS)")
        )
        set_tone(screen.pill_source, "ok" if screen.document.gateway_bridge else "info")
    else:
        screen.pill_source.setText(
            tr("Считан по CAN", "Read over CAN") if is_can else tr("Из файлов", "From files")
        )
        set_tone(screen.pill_source, "info" if is_can else "muted")
    screen.lbl_folder.setVisible(bool(screen.document.folder))
    if screen.document.folder:
        screen.lbl_folder.set_path(screen.document.folder.name)
        screen.lbl_folder.setToolTip(str(screen.document.folder))
    else:
        screen.lbl_folder.set_path("")

    screen.btn_can_ctrl.setText(tr("Открыть пульт CAN в новом окне", "Open CAN controls in a new window"))
    screen.btn_can_ctrl.setToolTip(
        tr("Открыть отдельное окно управления по CAN", "Open standalone CAN control window")
    )
    screen.btn_restore.setText(tr("Восстановить блок из копии…", "Restore ECU from backup…"))
    screen.btn_restore.setToolTip(
        tr(
            "Записать сохранённый 64 КБ дамп DataFlash в приборную панель по CAN",
            "Write a saved 64 KB DataFlash backup dump to the cluster over CAN",
        )
    )
    screen.btn_restore.setEnabled(not screen.runner.is_busy)
    screen.btn_export.setText(tr("Сохранить копию дампов…", "Save a copy of the dumps…"))
    screen.btn_export.setToolTip(
        tr("Копирует считанные дампы в выбранную папку", "Copies the dumps to a folder you pick")
    )
    screen.btn_export.setEnabled(bool(screen.document.files))
    screen.btn_report.setText(tr("Подробный отчёт", "Full report"))
    screen.btn_report.setEnabled(
        bool(
            screen.document.dflash_info
            or screen.document.extra_info
            or screen.document.ident_items
            or screen.document.cflash_boot_info
        )
    )
    screen.btn_close.setEnabled(not screen.runner.is_busy)

    top_fields: list[tuple[str, str]] = []
    sw_ver = vals.get("F189") or meta.get("sw_version_eel") or ""
    hw_pn = vals.get("F191") or ""
    hw_ver = vals.get("F1A3") or ""
    vin = meta.get("vin") or vals.get("F190") or ""
    fazit = vals.get("F17C") or ""

    if sw_ver:
        top_fields.append((tr("ВЕРСИЯ ПО", "SOFTWARE"), str(sw_ver)))
    if hw_pn:
        top_fields.append((tr("ОБОРУДОВАНИЕ", "HARDWARE"), f"{hw_pn} / {hw_ver}" if hw_ver else hw_pn))
    if vin:
        top_fields.append(("VIN", str(vin)))
    if meta.get("power_class"):
        top_fields.append(("POWER CLASS", str(meta["power_class"])))
    if meta.get("odometer_km") is not None:
        km_str = f"{int(meta['odometer_km']):,}".replace(",", " ")
        top_fields.append((tr("ПРОБЕГ", "ODOMETER"), tr(f"{km_str} км", f"{km_str} km")))
    if fazit:
        top_fields.append(("FAZIT", fazit))
    if not top_fields:
        top_fields.append((tr("ВАРИАНТ ODX", "ODX VARIANT"), vals.get("F19E") or "EV_DashBoard"))

    mcu_fields: list[tuple[str, str]] = []
    if screen.document.extra_info:
        mcu_fields.append(("IDCODE", screen.document.extra_info.get("idcode_spaced", "—")))
        mcu_fields.append(
            (
                tr("ЗАЩИТА ПРОЦЕССОРА", "MCU PROTECTION"),
                protection_mode(screen.document.extra_info.get("protection_mode", "")),
            )
        )
    screen._set_passport(top_fields, mcu_fields)


def update_navigation(screen: FpkeScreen, *, active_link: Any) -> None:
    screen._group_labels["analysis"].setText(tr("Основное", "Main"))
    screen._group_labels["can"].setText(tr("Сервис", "Service"))

    for key, nav_row in screen.nav_rows.items():
        nav_row.lbl_name.setText(nav_title(key))
        nav_row.set_active(key == screen._key)

    if screen.document.dflash_info:
        immo_cfg = screen.document.dflash_info.get("immo_config") or {}
        pc_hex = immo_cfg.get("power_class_hex")
        if immo_cfg.get("personalized"):
            set_pill(screen.nav_rows["secrets"].pill, pc_hex or tr("ок", "ok"), "ok")
        elif immo_cfg.get("external_immo_5c"):
            set_pill(screen.nav_rows["secrets"].pill, "05 KESSY", "info")
        else:
            set_pill(screen.nav_rows["secrets"].pill, tr("чистый", "blank"), "warn")

        cp_st = screen.document.dflash_info.get("component_protection_state") or {}
        if cp_st.get("active"):
            set_pill(screen.nav_rows["cp"].pill, "SAFE CP", "err")
        elif cp_st.get("adapted") or any(
            it["key_id"] == "ika_cp3" for it in screen.document.dflash_info.get("items", [])
        ):
            set_pill(screen.nav_rows["cp"].pill, tr("адаптир.", "adapted"), "ok")
        else:
            set_pill(screen.nav_rows["cp"].pill, "—", "muted")

        tp = screen.document.dflash_info.get("transponder_records") or {}
        learned = tp.get("learned_keys", 0)
        set_pill(
            screen.nav_rows["keys"].pill,
            tr(f"ключей: {learned}", f"{learned} keys"),
            "ok" if learned else "muted",
        )
        set_pill(
            screen.nav_rows["transfer"].pill,
            tr("донор", "donor") if screen.transfer.donor_passport is not None else "",
            "info" if screen.transfer.donor_passport is not None else "muted",
        )
    else:
        set_pill(screen.nav_rows["secrets"].pill, "—", "muted")
        set_pill(screen.nav_rows["cp"].pill, "—", "muted")
        set_pill(screen.nav_rows["keys"].pill, "—", "muted")
        set_pill(screen.nav_rows["transfer"].pill, "", "muted")

    has_fd11 = bool(
        screen.document.dflash_info
        and any(it["key_id"].startswith("fd11_") for it in screen.document.dflash_info.get("items", []))
    )
    if screen.document.extra_info:
        idauth_ok = bool(
            screen.document.idauth_info and screen.document.idauth_info.get("idst_after_idcode") == "00000000"
        )
        set_pill(
            screen.nav_rows["extra"].pill,
            tr("проверен", "verified") if idauth_ok else tr("загружено", "loaded"),
            "ok",
        )
    elif has_fd11:
        set_pill(screen.nav_rows["extra"].pill, "FD11", "ok")
    else:
        set_pill(screen.nav_rows["extra"].pill, "—", "muted")

    blocker = screen._memory_blocker() if screen.conn.interface else None
    set_pill(
        screen.nav_rows["read"].pill,
        {"adapter": tr("нужен SLCAN", "SLCAN needed"), "gateway": tr("нет RAM-моста", "no RAM bridge")}.get(
            blocker or "", ""
        ),
        "warn" if blocker else "muted",
    )
    kl15_on = bool(active_link and active_link.is_keepalive_running())
    set_pill(
        screen.nav_rows["can_ctrl"].pill,
        tr("KL15 ВКЛ", "KL15 ON") if kl15_on else (tr("связь", "linked") if active_link else ""),
        "ok" if kl15_on else ("info" if active_link else "muted"),
    )

    boot_state = str((screen.document.cflash_boot_info or {}).get("state") or "")
    fbl_key_state = str(((screen.document.dflash_info or {}).get("fbl_rsa_key") or {}).get("state") or "")
    if boot_state == "engineering":
        set_pill(screen.nav_rows["boot"].pill, tr("RSA ОТКЛ", "RSA OFF"), "ok")
    elif fbl_key_state == "custom":
        set_pill(screen.nav_rows["boot"].pill, tr("свой RSA", "custom RSA"), "ok")
    elif boot_state == "stock" or fbl_key_state == "stock":
        set_pill(screen.nav_rows["boot"].pill, tr("заводской", "factory"), "muted")
    else:
        set_pill(screen.nav_rows["boot"].pill, "—", "muted")

    screen.ledger_title.setText(tr("Файлы памяти", "Memory files"))
    clear_layout(screen.ledger)
    for kind, label in REQUIRED_DUMPS:
        p = screen.document.files.get(kind)
        if p is not None and p.is_file():
            sz_txt = dump_size(p)
            if kind == "dflash" and screen.is_dflash_modified:
                sz_txt = f"{sz_txt} • {tr('изм.', 'mod.')}"
                screen.ledger.addWidget(ledger_row(label, sz_txt, "info", str(p)))
            else:
                screen.ledger.addWidget(ledger_row(label, sz_txt, "muted", str(p)))
        else:
            screen.ledger.addWidget(
                ledger_row(label, tr("нет", "missing"), "warn", tr("Файл не загружен", "File not loaded"))
            )
    for kind, label in OPTIONAL_DUMPS:
        p = screen.document.files.get(kind)
        if p is not None and p.is_file():
            sz_txt = dump_size(p)
            if kind == "cflash" and screen.is_cflash_modified:
                sz_txt = f"{sz_txt} • {tr('изм.', 'mod.')}"
                screen.ledger.addWidget(ledger_row(label, sz_txt, "info", str(p)))
            else:
                screen.ledger.addWidget(ledger_row(label, sz_txt, "muted", str(p)))
