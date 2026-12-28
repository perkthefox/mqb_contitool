"""Review the identity and support warnings before starting a read or choosing recovery."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QGridLayout, QLabel, QWidget

from contitool.can import unsupported_ecu_reason
from contitool.can.bridge import BRIDGE_NATIVE_INTERFACES
from contitool.can.ecus import cluster_support_info, slave_support_info
from contitool.core.elv import is_elv_ident
from contitool.core.fpke import is_fpke_ident
from contitool.core.kombi import is_kombi_ident
from contitool.gui.connection import CanConnection
from contitool.gui.theme import mono_font
from contitool.gui.widgets.page import Callout, Dialog, button, hint
from contitool.i18n import localized, tr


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
        is_rvc = ecu_kind == "rvc"
        mem_unavail = str(ident.get("memory_unavailable_reason") or "")
        unsupported = str(
            ident.get("unsupported")
            or (
                ""
                if (is_kombi or is_bcm or is_mrr or is_ars4b or is_elv or is_rvc)
                else (unsupported_ecu_reason(ident.get("ident", [])) or "")
            )
        )
        support_warning = str(ident.get("support_warning") or "")
        other_vendor = False
        if is_kombi:
            # A direct identification may omit the scan's capabilities or use an earlier UI language.
            support = cluster_support_info("kombi" if is_v850_kombi else "fpke", ident.get("ident") or [])
            support_warning = support["warning"] or support_warning
            other_vendor = bool(support.get("non_continental") or support.get("fpk_basic_entry"))
            if not unsupported:
                unsupported = support_warning if other_vendor else mem_unavail
        elif support_warning:
            details = slave_support_info(ecu_kind, ident.get("ident") or [])
            if details and details.get("warning"):
                support_warning = str(details["warning"])
        in_fbl = (
            bool(ident.get("in_fbl"))
            and not unsupported
            and not is_kombi
            and not is_bcm
            and not is_mrr
            and not is_ars4b
            and not is_elv
            and not is_rvc
        )
        self.unsupported = unsupported
        self.restore_chosen = False
        if unsupported:
            title = (
                tr("ui.dialog.identified.memory_read_unavailable")
                if (is_bcm or is_mrr or is_ars4b or is_elv or is_kombi)
                else tr("ui.dialog.identified.unsupported_ecu")
            )
            if is_bcm:
                subtitle = tr(
                    "ui.dialog.identified.bcm_09_control_unit_answered_display",
                    display=conn.display(),
                )
            elif is_mrr:
                subtitle = tr(
                    "ui.dialog.identified.acc_radar_13_control_unit_answered_display",
                    display=conn.display(),
                )
            elif is_ars4b:
                subtitle = tr(
                    "ui.dialog.identified.continental_ars4b_acc_radar_13_answered_display",
                    display=conn.display(),
                )
            elif is_elv:
                subtitle = tr(
                    "ui.dialog.identified.elv_2b_steering_column_lock_answered_display",
                    display=conn.display(),
                )
            elif is_v850_kombi and not other_vendor:
                subtitle = tr(
                    "ui.dialog.identified.17_kombi_vdd_v850e2_instrument_cluster_answered",
                    display=conn.display(),
                )
            elif is_kombi:
                subtitle = tr(
                    "ui.dialog.identified.kombi_fpk_e_instrument_cluster_answered_display",
                    display=conn.display(),
                )
            else:
                subtitle = tr(
                    "ui.dialog.identified.unsupported_gateway_hardware_platform_answered",
                    display=conn.display(),
                )
        elif in_fbl:
            title = tr("ui.dialog.identified.ecu_bootloader_mode_fbl")
            subtitle = tr(
                "ui.dialog.identified.ecu_responded_via_display_check_its_identity",
                display=conn.display(),
            )
        elif is_ars4b:
            title = tr("ui.dialog.identified.ecu_found")
            subtitle = tr(
                "ui.dialog.identified.continental_ars4b_acc_radar_13_answered_display",
                display=conn.display(),
            )
        else:
            title = tr("ui.dialog.identified.ecu_found")
            subtitle = tr(
                "ui.dialog.identified.ecu_responded_via_display_check_its_identity",
                display=conn.display(),
            )
        super().__init__(parent, title, subtitle, width=680)
        identity = QFrame()
        identity.setObjectName("IdentitySummary")
        grid = QGridLayout(identity)
        grid.setContentsMargins(16, 13, 16, 13)
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(8)
        for r, item in enumerate(ident.get("ident", [])):
            name = QLabel(localized(item['label_ru'], item['label_en']))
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
        support_tone = str(ident.get("support_warning_tone") or "warn")
        if support_warning and not unsupported:
            sup_box = Callout(support_tone if support_tone in ("warn", "info") else "warn")
            sup_box.label.setTextFormat(Qt.TextFormat.PlainText)
            sup_box.label.setText(support_warning)
            self.body.addWidget(sup_box)
        if unsupported:
            err = Callout("err")
            err.label.setTextFormat(Qt.TextFormat.PlainText)
            err.label.setText(unsupported)
            self.body.addWidget(err)
            self.btn_ok = None
            self.finish(cancel_text=tr("common.close"))
        elif in_fbl:
            warn = Callout("warn")
            warn.label.setText(
                tr("ui.dialog.identified.ecus_application_not_running_after_interrupted")
            )
            self.body.addWidget(warn)
            self.body.addWidget(
                hint(
                    tr("ui.dialog.identified.if_you_click_read_anyway_contitool_will")
                )
            )
            self.btn_read_anyway = button(tr("ui.dialog.identified.read_anyway"), "GhostBtn", slot=self.accept)
            self.btn_ok = button(
                tr("common.write_backup_ecu"),
                "PrimaryBtn",
                slot=self._choose_restore,
            )
            self.finish(self.btn_read_anyway, ok=self.btn_ok)
        elif is_v850_kombi:
            gw_hint = tr("ui.dialog.identified.supplier_level_7_sl_7_will_be")
            self.body.addWidget(hint(gw_hint))
            self.btn_ok = button(tr("common.read_ecu_sl_7"), "PrimaryBtn", slot=self.accept)
            self.finish(ok=self.btn_ok)
        elif is_kombi:
            missing_df_ident = not any(
                it.get("did") == "F189" and str(it.get("value") or "").strip() for it in ident.get("ident", [])
            )
            if missing_df_ident:
                rec_warn = Callout("warn")
                rec_warn.label.setText(
                    tr("ui.dialog.identified.dataflash_identification_did_f187_f189_missing")
                )
                self.body.addWidget(rec_warn)
                self.btn_read_anyway = button(tr("ui.dialog.identified.read_anyway"), "GhostBtn", slot=self.accept)
                self.btn_ok = button(
                    tr("ui.dialog.identified.recover_backup"),
                    "PrimaryBtn",
                    slot=self._choose_restore,
                )
                self.finish(self.btn_read_anyway, ok=self.btn_ok)
            else:
                if ident.get("via_gateway"):
                    gw_hint = tr("ui.dialog.identified.dataflash_64_kb_extra_area_idcode_will")
                else:
                    gw_hint = tr("ui.dialog.identified.dataflash_64_kb_extra_area_idcode_will_2")
                self.body.addWidget(hint(gw_hint))
                self.btn_restore = button(
                    tr("ui.dialog.identified.write_backup"),
                    "GhostBtn",
                    slot=self._choose_restore,
                )
                self.btn_ok = button(tr("common.read_ecu"), "PrimaryBtn", slot=self.accept)
                self.finish(self.btn_restore, ok=self.btn_ok)
        elif is_mrr:
            via_gw = bool(ident.get("via_gateway", False))
            gw_br = bool(ident.get("gateway_bridge", ident.get("bridge_available", False)))
            caps = set(ident.get("capabilities") or ())
            mrr_sup = slave_support_info("mrr", ident.get("ident") or []) or {}
            xcp_supported = bool(mrr_sup.get("xcp_supported", True))
            xcp_ok = xcp_supported and (
                (not via_gw and (conn.interface in BRIDGE_NATIVE_INTERFACES or "memory" in caps))
                or (via_gw and gw_br)
            )
            if mem_unavail and not xcp_ok and mem_unavail != support_warning:
                info_box = Callout("info")
                info_box.label.setText(mem_unavail)
                self.body.addWidget(info_box)
            if xcp_ok:
                mrr_hint = tr("ui.dialog.identified.passport_cp_status_7_code_flash_cp")
            else:
                mrr_hint = tr("ui.dialog.identified.passport_component_protection_status_dtcs_will_be")
            self.body.addWidget(hint(mrr_hint))
            self.btn_ok = button(tr("common.read_ecu"), "PrimaryBtn", slot=self.accept)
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
                ars_hint = tr("ui.dialog.identified.passport_dtcs_cp_swap_state_ika_gfa")
            else:
                ars_hint = tr("ui.dialog.identified.passport_dtcs_will_be_read_over_uds")
            self.body.addWidget(hint(ars_hint))
            self.btn_ok = button(tr("common.read_ecu"), "PrimaryBtn", slot=self.accept)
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
                elv_hint = tr("ui.dialog.identified.passport_32_kb_data_flash_vin_immo")
            elif df_ok:
                elv_hint = tr("ui.dialog.identified.passport_wfs5_status_dtcs_will_be_read")
            elif via_gw:
                elv_hint = tr("ui.dialog.identified.through_gateway_only_uds_status_dtcs_adaptation")
            else:
                elv_hint = tr("ui.dialog.identified.adapter_only_uds_status_dtcs_adaptation_known")
            self.body.addWidget(hint(elv_hint))
            self.btn_ok = button(tr("common.read_ecu"), "PrimaryBtn", slot=self.accept)
            self.finish(ok=self.btn_ok)
        elif is_rvc and (slave_support_info("rvc", ident.get("ident") or []) or {}).get("ident_only"):
            self.btn_ok = None  # nothing to read yet
            self.finish(cancel_text=tr("common.close"))
        elif is_rvc:
            memory = "memory" in set(ident.get("capabilities") or ())
            if mem_unavail and not memory and mem_unavail != support_warning:
                info_box = Callout("info")
                info_box.label.setText(mem_unavail)
                self.body.addWidget(info_box)
            if memory:
                self.body.addWidget(hint(tr("ui.rear_camera.read_hint")))
                if ident.get("via_gateway"):
                    self.body.addWidget(hint(tr("ui.rear_camera.gateway_hint")))
            self.btn_ok = button(tr("common.read_ecu"), "PrimaryBtn", slot=self.accept)
            self.finish(ok=self.btn_ok)
        elif is_bcm:
            if mem_unavail:
                info_box = Callout("info")
                info_box.label.setText(mem_unavail)
                self.body.addWidget(info_box)
            self.body.addWidget(
                hint(
                    tr("ui.dialog.identified.passport_component_protection_status_dtcs_will_be")
                )
            )
            self.btn_ok = button(tr("common.read_ecu"), "PrimaryBtn", slot=self.accept)
            self.finish(ok=self.btn_ok)
        else:
            self.body.addWidget(
                hint(
                    tr("ui.dialog.identified.full_memory_backup_will_be_read_codeflash")
                )
            )
            self.btn_ok = button(tr("common.read_ecu"), "PrimaryBtn", slot=self.accept)
            self.finish(ok=self.btn_ok)

    def _choose_restore(self) -> None:
        self.restore_chosen = True
        self.accept()
