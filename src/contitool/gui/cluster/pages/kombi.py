"""Layout overrides for the Kombi memory and extra data pages."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QGridLayout, QLabel, QVBoxLayout

from contitool.gui.cluster.pages.memory import add_repair_section
from contitool.gui.theme import mono_font
from contitool.gui.widgets.page import Callout, Section, button, status_readout
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.kombi import KombiScreen


def build_read_page(screen: KombiScreen, lay: QVBoxLayout) -> None:
    busy = screen.runner.is_busy
    iface = screen.conn.interface or "slcan"
    support = screen._support_info()
    adapter_ok = screen._memory_blocker() is None
    other_vendor = bool(support.get("non_continental"))
    native_ok = adapter_ok and not other_vendor

    if not adapter_ok:
        warn = Callout("warn")
        warn.label.setText(
            tr("ui.cluster.kombi.adapter_iface_selected_reading_kombi_vdd_instrument", iface=iface)
        )
        lay.addWidget(warn)

    if other_vendor:
        detail = tr("ui.dialog.identified.memory_read_unavailable")
    elif support["verified"]:
        tot_ids = screen._eel_total_ids()
        detail = tr(
            "ui.cluster.kombi.extracts_personalized_16_byte_fd11_supplier_level",
            tot_ids=tot_ids,
            max_id_hex=f"0x{tot_ids:04X}",
        )
    else:
        detail = tr("ui.dialog.identified.supplier_level_7_sl_7_will_be")
        pool = (screen.document.dflash_info or {}).get("pool") or {}
        if pool.get("total_ids") or screen.document.files.get("eel_logical"):
            # Report the layout already loaded, without promising that the
            # connected unit will allow another read of this size.
            count = screen._eel_total_ids()
            detail += " " + tr("ui.cluster.kombi.loaded_records", count=count, max_id=f"0x{count:04X}")
    sec_full = Section()
    sec_full.set_text(tr("ui.cluster.kombi.read_kombi_vdd_memory_supplier_level_7"), detail)
    if screen.document.via_gateway and native_ok:
        gw_badge = status_readout(
            tr("ui.cluster.kombi.via_j533_gateway_standard_11_bit_uds")
            if support["verified"]
            else tr("common.via_j533_gateway_uds"),
            "ok" if support["verified"] else "warn",
        )
        sec_full.head.addWidget(gw_badge, 0, Qt.AlignmentFlag.AlignVCenter)

    opts = QGridLayout()
    opts.setHorizontalSpacing(24)
    opts.setVerticalSpacing(6)
    chk_cf = QCheckBox(tr("ui.cluster.kombi.codeflash_3_mb_0x00000000_0x002fffff"))
    chk_cf.setChecked(screen.options.cflash)
    chk_cf.toggled.connect(lambda v: setattr(screen.options, "cflash", bool(v)))
    opts.addWidget(chk_cf, 0, 0)
    opts.setColumnStretch(1, 1)
    sec_full.body.addLayout(opts)

    btn_full = button(
        tr("common.read_ecu_sl_7"),
        "PrimaryBtn",
        slot=screen._run_full_read,
    )
    btn_full.setEnabled(not busy and native_ok)
    sec_full.add_footer(btn_full)
    lay.addWidget(sec_full)
    screen._add_write_section(lay, busy=busy, native_ok=native_ok)
    add_repair_section(screen, lay, busy=busy, native_ok=native_ok)


def build_extra_page(screen: KombiScreen, lay: QVBoxLayout) -> None:
    items = (screen.document.dflash_info or {}).get("items") or []
    fd11_id = (screen.document.dflash_info or {}).get("fd11_identifier") or "—"
    sec = Section()
    sec.set_text(
        tr("ui.cluster.kombi.fd11_supplier_keys_eel_0x0063_0x0064"),
        tr("ui.cluster.kombi.personalized_aes_128_supplier_keys_kombi_vdd"),
    )
    grid = QGridLayout()
    grid.setHorizontalSpacing(18)
    grid.setVerticalSpacing(8)

    rows: list[tuple[str, str, bool | None]] = [
        (
            tr("ui.cluster.kombi.fd11_identifier_0x0063_0x02_15_b"),
            fd11_id.upper(),
            True,
        ),
    ]
    for it in items:
        kid = str(it.get("key_id", ""))
        if kid.startswith(("fd11_", "aux_63", "aux_64")):
            rows.append((str(it.get("name", kid)), str(it.get("hex", "")).upper(), it.get("crc_valid")))

    for r_idx, (lbl_txt, val_txt, crc_ok) in enumerate(rows):
        lbl = QLabel(lbl_txt)
        lbl.setObjectName("Hint")
        lbl.setWordWrap(True)
        val = QLabel(val_txt or "—")
        val.setWordWrap(True)
        val.setFont(mono_font(12))
        val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        grid.addWidget(lbl, 2 * r_idx, 0)
        grid.addWidget(val, 2 * r_idx + 1, 0, 1, 2)
        if crc_ok is not None:
            badge = status_readout("CRC32 OK" if crc_ok else "CRC32 ERR", "ok" if crc_ok else "err")
            grid.addWidget(badge, 2 * r_idx, 1)
    grid.setColumnStretch(0, 1)
    sec.body.addLayout(grid)
    lay.addWidget(sec)
