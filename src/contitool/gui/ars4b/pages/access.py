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
                tr("ui.ars4b.access.engineering_x_sw_sw_disp_xcp_open", sw_disp=sw_disp),
                "ok",
            )
            msg = (
                tr("ui.ars4b.access.factory_engineering_sw_0xdcba_reading_ika_gfa")
                if page_key == "cp_keys"
                else tr("ui.ars4b.access.factory_engineering_sw_0xdcba_240_b_req")
            )
        else:
            badge = status_readout(
                tr("ui.ars4b.access.series_non_x_sw_sw_disp_xcp", sw_disp=sw_disp),
                "ok",
            )
            msg = (
                tr("ui.ars4b.access.series_firmware_unlocked_xcp_gate_0x51cc_0x2345")
                if page_key == "cp_keys"
                else tr("ui.ars4b.access.series_firmware_unlocked_xcp_240_b_req")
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
            tr("ui.ars4b.access.radar_vfbl_bootloader_fbl_sw_sw_disp", sw_disp=sw_disp)
        )
        return box

    # mode == "series_locked": stock unpatched non-X firmware (0155..0401, P380) with FEE block 0x0004 == 0x2345
    sec_mode = compact_section(
        tr("ui.ars4b.access.software_sw_disp_restrictions", sw_disp=sw_disp),
        tr("ui.ars4b.access.how_engineering_x_firmwares_x371_x390_differ"),
    )
    sec_mode.head.addWidget(
        status_readout(tr("ui.ars4b.access.xcp_factory_locked_0x2345"), "warn")
    )

    explain_html = tr("ui.ars4b.access.available_right_now_over_uds_no_xcp")
    lbl_ex = hint(explain_html)
    lbl_ex.setTextFormat(Qt.TextFormat.RichText)
    sec_mode.body.addWidget(lbl_ex)

    btn_unlock_keys = screen._register_can_btn(
        button(
            tr("ui.ars4b.access.unlock_xcp_select_x_odx_read_keys"),
            "PrimaryBtn",
            slot=screen.action_unlock_xcp_and_read_keys,
        ),
        needs_xcp=True,
    )
    btn_auto_series_odx = screen._register_can_btn(
        button(
            tr("ui.ars4b.access.patch_flash_series_odx"),
            slot=screen.action_choose_and_patch_flash_file,
        ),
        needs_xcp=True,
        needs_flash_write=True,
    )
    sec_mode.add_footer(btn_unlock_keys, btn_auto_series_odx)
    return sec_mode
