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
    ("analysis", ("secrets", "cp", "keys", "transfer", "dataset")),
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
        "secrets": tr("common.immobilizer"),
        "cp": tr("common.component_protection"),
        "keys": tr("ui.cluster.navigation.keys_odometer"),
        "transfer": tr("ui.cluster.navigation.donor_transfer"),
        "dataset": tr("ui.cluster.navigation.vehicle_tank_dataset"),
        "read": tr("ui.cluster.navigation.memory_read"),
        "can_ctrl": tr("common.can_control"),
        "boot": tr("common.engineering_bootloader"),
        "extra": tr("ui.cluster.navigation.mcu_fd11_access"),
    }[key]


def protection_mode(raw_mode: str) -> str:
    if raw_mode == "Command Protection":
        return tr("ui.cluster.navigation.command_protection")
    if raw_mode == "ID Code Protection":
        return tr("ui.cluster.navigation.id_code_protection")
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
        tr("ui.cluster.navigation.pending_write_ecu_short_desc", short_desc=short_desc)
    )
    screen.lbl_write_bar.setToolTip("\n".join(tip_lines))
    screen.btn_revert_df.setText(tr("ui.cluster.navigation.discard_edits"))
    screen.btn_revert_df.setEnabled(not busy)
    screen.btn_save_df.setText(tr("ui.cluster.navigation.save_as"))
    screen.btn_save_df.setEnabled(not busy)
    sup_nav = screen._support_info()
    screen.btn_write_ecu.setText(tr("common.write_ecu"))
    screen.btn_write_ecu.setEnabled(
        not busy and not sup_nav.get("non_continental") and not sup_nav.get("fpk_basic_entry")
    )


def update_identity(screen: FpkeScreen) -> None:
    vals = {item.get("did", ""): item.get("value", "").strip() for item in screen.document.ident_items}
    meta = (screen.document.dflash_info or {}).get("metadata") or {}

    support = screen._support_info()
    other_vendor = bool(support.get("non_continental") or support.get("fpk_basic_entry"))
    screen.lbl_pn.setText(screen.part_number)
    sys_txt = vals.get("F197") or (tr("labels.targets.instrument_cluster") if other_vendor else "KOMBI FPK_E")
    screen.lbl_sys.set_path(sys_txt)

    is_can = screen.document.source == "can"
    if screen.document.via_gateway:
        show_bridge = screen.document.gateway_bridge and not other_vendor
        screen.pill_source.setText(
            tr(
                "ui.cluster.navigation.via_j533_gateway_ram_bridge_ch_gateway",
                gateway_channel=screen.document.gateway_channel,
            )
            if show_bridge
            else tr("common.via_j533_gateway_uds")
        )
        tone = "ok" if show_bridge else "info"
        set_tone(screen.pill_source, tone if support["verified"] else "warn")
    elif is_can and not support["verified"]:
        screen.pill_source.setText(tr("common.direct_can_uds_only") if other_vendor else tr("common.direct_can"))
        set_tone(screen.pill_source, "warn")
    else:
        screen.pill_source.setText(
            tr("common.read_over_can") if is_can else tr("ui.cluster.navigation.files")
        )
        set_tone(screen.pill_source, "info" if is_can else "muted")
    screen.lbl_folder.setVisible(bool(screen.document.folder))
    if screen.document.folder:
        screen.lbl_folder.set_path(screen.document.folder.name)
        screen.lbl_folder.setToolTip(str(screen.document.folder))
    else:
        screen.lbl_folder.set_path("")

    screen.btn_can_ctrl.setText(tr("ui.cluster.navigation.open_can_controls_new_window"))
    screen.btn_can_ctrl.setToolTip(
        tr("ui.cluster.navigation.open_standalone_can_control_window")
    )
    screen.btn_restore.setText(tr("common.restore_ecu_backup"))
    screen.btn_restore.setToolTip(
        tr("ui.cluster.navigation.write_saved_64_kb_dataflash_backup_dump")
    )
    screen.btn_restore.setEnabled(not screen.runner.is_busy and not other_vendor)
    screen.btn_export.setText(tr("ui.cluster.navigation.save_copy_dumps"))
    screen.btn_export.setToolTip(
        tr("ui.cluster.navigation.copies_dumps_folder_you_pick")
    )
    screen.btn_export.setEnabled(bool(screen.document.files))
    screen.btn_report.setText(tr("common.full_report"))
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
        top_fields.append((tr("common.software"), str(sw_ver)))
    if hw_pn:
        top_fields.append((tr("common.hardware"), f"{hw_pn} / {hw_ver}" if hw_ver else hw_pn))
    if vin:
        top_fields.append(("VIN", str(vin)))
    if meta.get("power_class"):
        top_fields.append(("POWER CLASS", str(meta["power_class"])))
    if meta.get("odometer_km") is not None:
        km_str = f"{int(meta['odometer_km']):,}".replace(",", " ")
        top_fields.append((tr("ui.cluster.navigation.odometer"), tr(
            "ui.cluster.navigation.km_str_km",
            km_str=km_str,
        )))
    if fazit:
        top_fields.append(("FAZIT", fazit))
    if not top_fields:
        top_fields.append((tr("ui.cluster.navigation.odx_variant"), vals.get("F19E") or "EV_DashBoard"))

    mcu_fields: list[tuple[str, str]] = []
    if screen.document.extra_info:
        mcu_fields.append(("IDCODE", screen.document.extra_info.get("idcode_spaced", "—")))
        mcu_fields.append(
            (
                tr("ui.cluster.navigation.mcu_protection"),
                protection_mode(screen.document.extra_info.get("protection_mode", "")),
            )
        )
    screen._set_passport(top_fields, mcu_fields)


def update_navigation(screen: FpkeScreen, *, active_link: Any) -> None:
    screen._group_labels["analysis"].setText(tr("common.main"))
    screen._group_labels["can"].setText(tr("common.service"))

    for key, nav_row in screen.nav_rows.items():
        nav_row.lbl_name.setText(nav_title(key))
        nav_row.set_active(key == screen._key)

    if screen.document.dflash_info:
        immo_cfg = screen.document.dflash_info.get("immo_config") or {}
        pc_hex = immo_cfg.get("power_class_hex")
        if immo_cfg.get("personalized"):
            set_pill(screen.nav_rows["secrets"].pill, pc_hex or tr("ui.cluster.navigation.ok"), "ok")
        elif immo_cfg.get("external_immo_5c"):
            set_pill(screen.nav_rows["secrets"].pill, "05 KESSY", "info")
        else:
            set_pill(screen.nav_rows["secrets"].pill, tr("ui.cluster.navigation.blank"), "warn")

        cp_st = screen.document.dflash_info.get("component_protection_state") or {}
        if cp_st.get("active"):
            set_pill(screen.nav_rows["cp"].pill, "SAFE CP", "err")
        elif cp_st.get("adapted") or any(
            it["key_id"] == "ika_cp3" for it in screen.document.dflash_info.get("items", [])
        ):
            set_pill(screen.nav_rows["cp"].pill, tr("ui.cluster.navigation.adapted"), "ok")
        else:
            set_pill(screen.nav_rows["cp"].pill, "—", "muted")

        tp = screen.document.dflash_info.get("transponder_records") or {}
        learned = tp.get("learned_keys", 0)
        set_pill(
            screen.nav_rows["keys"].pill,
            tr("ui.cluster.navigation.learned_keys", learned=learned),
            "ok" if learned else "muted",
        )
        set_pill(
            screen.nav_rows["transfer"].pill,
            tr("ui.cluster.navigation.donor") if screen.transfer.donor_passport is not None else "",
            "info" if screen.transfer.donor_passport is not None else "muted",
        )
        if "dataset" in screen.nav_rows and not screen._is_kombi_mode():
            ds_pill_txt, ds_pill_tone = "—", "muted"
            df_cur = screen.document.working_dflash_bytes
            if df_cur is not None:
                with contextlib.suppress(Exception):
                    from contitool.core.fpke_dataset import analyze_fpke_dataset

                    ds_info = analyze_fpke_dataset(df_cur, screen.document.cflash_bytes)
                    if ds_info.get("supported"):
                        act_k = ds_info.get("active_tank_slot")
                        act_slot = next(
                            (s for s in (ds_info.get("slots") or []) if s.get("slot") == act_k),
                            None,
                        )
                        if act_slot and act_slot.get("populated"):
                            ds_pill_txt = f"{act_slot['max_volume_l']:.0f} L"
                            ds_pill_tone = "ok" if ds_info.get("car_id_valid") else "warn"
                        elif ds_info.get("carline_row") is not None:
                            ds_pill_txt = f"0x{ds_info['carline_row']:02X}"
                            ds_pill_tone = "ok" if ds_info.get("car_id_valid") else "warn"
            set_pill(screen.nav_rows["dataset"].pill, ds_pill_txt, ds_pill_tone)
    else:
        set_pill(screen.nav_rows["secrets"].pill, "—", "muted")
        set_pill(screen.nav_rows["cp"].pill, "—", "muted")
        set_pill(screen.nav_rows["keys"].pill, "—", "muted")
        set_pill(screen.nav_rows["transfer"].pill, "", "muted")
        if "dataset" in screen.nav_rows:
            set_pill(screen.nav_rows["dataset"].pill, "—", "muted")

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
            tr("ui.cluster.navigation.verified") if idauth_ok else tr("ui.cluster.navigation.loaded"),
            "ok",
        )
    elif has_fd11:
        set_pill(screen.nav_rows["extra"].pill, "FD11", "ok")
    else:
        set_pill(screen.nav_rows["extra"].pill, "—", "muted")

    blocker = screen._memory_blocker() if screen.conn.interface else None
    set_pill(
        screen.nav_rows["read"].pill,
        {"adapter": tr("ui.cluster.navigation.slcan_needed"), "gateway": tr("ui.cluster.navigation.no_ram_bridge")}.get(
            blocker or "", ""
        ),
        "warn" if blocker else "muted",
    )
    kl15_on = bool(active_link and active_link.is_keepalive_running())
    set_pill(
        screen.nav_rows["can_ctrl"].pill,
        tr("ui.cluster.navigation.kl15") if kl15_on else (tr("ui.cluster.navigation.linked") if active_link else ""),
        "ok" if kl15_on else ("info" if active_link else "muted"),
    )

    boot_state = str((screen.document.cflash_boot_info or {}).get("state") or "")
    fbl_key_state = str(((screen.document.dflash_info or {}).get("fbl_rsa_key") or {}).get("state") or "")
    if boot_state == "engineering":
        set_pill(screen.nav_rows["boot"].pill, tr("ui.cluster.navigation.rsa_off"), "ok")
    elif fbl_key_state == "custom":
        set_pill(screen.nav_rows["boot"].pill, tr("ui.cluster.navigation.custom_rsa"), "ok")
    elif boot_state == "stock" or fbl_key_state == "stock":
        set_pill(screen.nav_rows["boot"].pill, tr("common.factory"), "muted")
    else:
        set_pill(screen.nav_rows["boot"].pill, "—", "muted")

    screen.ledger_title.setText(tr("common.memory_files"))
    clear_layout(screen.ledger)
    for kind, label in REQUIRED_DUMPS:
        p = screen.document.files.get(kind)
        if p is not None and p.is_file():
            sz_txt = dump_size(p)
            if kind == "dflash" and screen.is_dflash_modified:
                sz_txt = f"{sz_txt} • {tr("ui.cluster.navigation.mod")}"
                screen.ledger.addWidget(ledger_row(label, sz_txt, "info", str(p)))
            else:
                screen.ledger.addWidget(ledger_row(label, sz_txt, "muted", str(p)))
        else:
            screen.ledger.addWidget(
                ledger_row(label, tr("common.missing"), "warn", tr("ui.cluster.navigation.file_not_loaded"))
            )
    for kind, label in OPTIONAL_DUMPS:
        p = screen.document.files.get(kind)
        if p is not None and p.is_file():
            sz_txt = dump_size(p)
            if kind == "cflash" and screen.is_cflash_modified:
                sz_txt = f"{sz_txt} • {tr("ui.cluster.navigation.mod")}"
                screen.ledger.addWidget(ledger_row(label, sz_txt, "info", str(p)))
            else:
                screen.ledger.addWidget(ledger_row(label, sz_txt, "muted", str(p)))
