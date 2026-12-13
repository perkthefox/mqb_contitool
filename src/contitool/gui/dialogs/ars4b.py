"""Confirmation dialogs for ARS4B operations."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QWidget

from contitool.core.ars4b import ars4b_describe_swap_groups
from contitool.gui.ars4b.reports import format_size
from contitool.gui.widgets.page import Callout, Dialog, button, hint
from contitool.i18n import localized, tr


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
        title = tr("ui.dialog.ars4b.write_ika_gfa_keys_ars4b_radar")
        subtitle = f"13 ACC Radar · Continental ARS4B · {part_number}"
        super().__init__(parent, title, subtitle, width=620)
        self.body.setSpacing(10)

        lines = []
        if new_ika:
            lines.append(
                tr("ui.dialog.ars4b.new_ika_did_0x00be_new_ika", new_ika=new_ika)
            )
        if new_gfa:
            lines.append(
                tr("ui.dialog.ars4b.target_gfa_did_0x00bd_new_gfa", new_gfa=new_gfa)
            )
        what_html = tr("ui.dialog.ars4b.what_contitool_will_do_encrypt_key_container")
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        if lines:
            lbl_keys = hint("<br>".join(lines))
            lbl_keys.setTextFormat(Qt.TextFormat.RichText)
            self.body.addWidget(lbl_keys)

        warn_box = Callout("warn")
        warn_box.label.setText(
            tr("ui.dialog.ars4b.keep_12_v_power_can_adapter_connected")
        )
        self.body.addWidget(warn_box)

        self.btn_ok = button(tr("ui.dialog.ars4b.write_keys"), "PrimaryBtn", slot=self.accept)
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
        title = tr("ui.dialog.ars4b.flash_ars4b_application")
        subtitle = f"13 ACC Radar · Continental ARS4B · {part_number}"
        super().__init__(parent, title, subtitle, width=650)
        self.body.setSpacing(10)

        db51_clause = (
            tr("ui.dialog.ars4b.program_matching_calibration_block_db51_name_0x51", db51_name=db51_name)
            if db51_name
            else ''
        )
        what_html = tr(
            "ui.dialog.ars4b.what_contitool_will_do_enter_vfbl_bootloader",
            driver_name=driver_name,
            db51_clause=db51_clause,
            image_name=image_name,
            format_size=format_size(image_bytes),
        )
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        if via_gateway:
            gw_box = Callout("warn")
            gw_box.label.setText(
                tr("ui.dialog.ars4b.flashing_via_j533_gateway_ram_bridge_keep")
            )
            self.body.addWidget(gw_box)

        warn_box = Callout("warn")
        warn_box.label.setText(
            tr("ui.dialog.ars4b.keep_12_v_power_can_adapter_connected_2")
        )
        self.body.addWidget(warn_box)

        self.btn_ok = button(tr("ui.dialog.ars4b.flash_radar"), "PrimaryBtn", slot=self.accept)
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
        title = tr("ui.dialog.ars4b.cp_deactivation_swap_activation_code_flash")
        subtitle = f"13 ACC Radar · Continental ARS4B · {part_number}"
        super().__init__(parent, title, subtitle, width=660)
        self.body.setSpacing(10)

        bullets: list[str] = []
        if cp_off:
            bullets.append(
                tr("ui.dialog.ars4b.component_protection_cp_disabled_cp_off")
            )
        if suppress_cp_errors:
            bullets.append(
                tr("ui.dialog.ars4b.cp_fault_codes_suppressed_u110000_u110100_u111400")
            )
        if swap_groups is not None:
            rows = ars4b_describe_swap_groups(swap_groups)
            active_rows = [f"<code>{r['fsid_short']}</code> ({r['label']})" for r in rows if r["active"]]
            sw_summary = (
                "<br>  ".join(active_rows) if active_rows else tr("ui.dialog.ars4b.all_groups_disabled")
            )
            bullets.append(
                tr(
                    "ui.dialog.ars4b.swap_fec_features_swap_groups_swap_groups",
                    swap_groups=swap_groups[0],
                    swap_groups_2=swap_groups[1],
                    swap_groups_3=swap_groups[2],
                    swap_groups_4=swap_groups[3],
                    sw_summary=sw_summary,
                )
            )
        else:
            bullets.append(
                tr("ui.dialog.ars4b.swap_fec_features_unchanged_keep_factory_licenses")
            )

        what_html = tr(
            "ui.dialog.ars4b.what_contitool_will_do_read_current_firmware",
            driver_name=driver_name,
            items='<br>'.join(bullets),
        )
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        if resume_dir is not None:
            res_box = Callout("info")
            res_box.label.setText(
                tr(
                    "ui.dialog.ars4b.interrupted_read_session_found_reading_will_resume",
                    resume_dir_name=resume_dir.name,
                )
            )
            self.body.addWidget(res_box)

        time_box = Callout("info")
        time_box.label.setText(
            tr("ui.dialog.ars4b.estimated_time_reading_1_75_mib_via")
        )
        self.body.addWidget(time_box)

        if via_gateway:
            gw_box = Callout("warn")
            gw_box.label.setText(
                tr("ui.dialog.ars4b.operating_via_j533_gateway_ram_bridge_switch")
            )
            self.body.addWidget(gw_box)

        pwr_box = Callout("warn")
        pwr_box.label.setText(
            tr("ui.dialog.ars4b.keep_12_v_power_can_adapter_connected_3")
        )
        self.body.addWidget(pwr_box)

        self.btn_ok = button(
            tr("ui.dialog.ars4b.read_patch_flash"), "PrimaryBtn", slot=self.accept
        )
        self.finish(ok=self.btn_ok)


class Ars4bUnlockXcpDialog(Dialog):
    """Confirmation before flashing an engineering `X-ODX` over UDS to open XCP (`0xDCBA`) and read keys/NvM."""

    def __init__(
        self,
        *,
        unlock_x_name: str,
        current_sw: str,
        part_number: str,
        target_action: str = "",
        target_action_ru: str = "",
        target_action_en: str = "",
        via_gateway: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        title = tr("ui.dialog.ars4b.unlock_xcp_via_engineering_x_odx")
        subtitle = f"13 ACC Radar · Continental ARS4B · {part_number}"
        super().__init__(parent, title, subtitle, width=660)
        self.body.setSpacing(10)

        what_html = tr(
            "ui.dialog.ars4b.why_x_odx_required_stock_non_x",
            current_sw=current_sw,
            unlock_x_name=unlock_x_name,
            target_action=target_action or localized(target_action_ru, target_action_en),
        )
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        preserve_box = Callout("info")
        preserve_box.label.setText(
            tr("ui.dialog.ars4b.keys_coding_preserved_nvm_fee_clusters_0x00808000")
        )
        self.body.addWidget(preserve_box)

        if via_gateway:
            gw_box = Callout("warn")
            gw_box.label.setText(
                tr("ui.dialog.ars4b.operating_via_j533_gateway_ram_bridge_switch")
            )
            self.body.addWidget(gw_box)

        pwr_box = Callout("warn")
        pwr_box.label.setText(
            tr("ui.dialog.ars4b.keep_12_v_power_can_adapter_connected_4")
        )
        self.body.addWidget(pwr_box)

        self.btn_ok = button(tr("ui.dialog.ars4b.flash_x_odx_read"), "PrimaryBtn", slot=self.accept)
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
        title = tr("ui.dialog.ars4b.direct_patch_flash_odx_frf")
        subtitle = f"13 ACC Radar · Continental ARS4B · {part_number}"
        super().__init__(parent, title, subtitle, width=660)
        self.body.setSpacing(10)

        bullets: list[str] = []
        if unlock_x_name:
            bullets.append(
                tr(
                    "ui.dialog.ars4b.auto_xcp_unlock_stock_non_x_sw",
                    unlock_x_name=unlock_x_name,
                    source_name=source_name,
                )
            )
        if cp_off:
            bullets.append(
                tr("ui.dialog.ars4b.component_protection_cp_disabled_cp_off")
            )
        if suppress_cp_errors:
            bullets.append(
                tr("ui.dialog.ars4b.cp_fault_codes_suppressed_u110000_u110100_u111400")
            )
        if swap_groups is not None:
            rows = ars4b_describe_swap_groups(swap_groups)
            active_rows = [f"<code>{r['fsid_short']}</code> ({r['label']})" for r in rows if r["active"]]
            sw_summary = (
                "<br>  ".join(active_rows) if active_rows else tr("ui.dialog.ars4b.all_groups_disabled")
            )
            bullets.append(
                tr(
                    "ui.dialog.ars4b.swap_fec_features_swap_groups_swap_groups",
                    swap_groups=swap_groups[0],
                    swap_groups_2=swap_groups[1],
                    swap_groups_3=swap_groups[2],
                    swap_groups_4=swap_groups[3],
                    sw_summary=sw_summary,
                )
            )
        else:
            bullets.append(
                tr("ui.dialog.ars4b.swap_fec_features_unchanged_keep_factory_licenses")
            )
        if has_db51:
            bullets.append(
                tr("ui.dialog.ars4b.dataflash_calibration_db_51_0x00800000_programmed")
            )

        timing = (
            tr("ui.dialog.ars4b.2_5_min_including_auto_xcp_unlock")
            if unlock_x_name
            else tr("ui.dialog.ars4b.1_5_min_no_intermediate_x390_flash")
        )
        what_html = tr(
            "ui.dialog.ars4b.what_contitool_will_do_unpack_source_name",
            source_name=source_name,
            sw_label=sw_label,
            timing=timing,
            items='<br>'.join(bullets),
        )
        lbl_what = hint(what_html)
        lbl_what.setTextFormat(Qt.TextFormat.RichText)
        self.body.addWidget(lbl_what)

        if via_gateway:
            gw_box = Callout("warn")
            gw_box.label.setText(
                tr("ui.dialog.ars4b.operating_via_j533_gateway_ram_bridge_switch")
            )
            self.body.addWidget(gw_box)

        pwr_box = Callout("warn")
        pwr_box.label.setText(
            tr("ui.dialog.ars4b.keep_12_v_power_can_adapter_connected_5")
        )
        self.body.addWidget(pwr_box)

        self.btn_ok = button(tr("ui.dialog.ars4b.patch_flash"), "PrimaryBtn", slot=self.accept)
        self.finish(ok=self.btn_ok)
