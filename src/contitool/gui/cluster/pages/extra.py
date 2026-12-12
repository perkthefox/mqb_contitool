"""Extra data and configuration summary."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QGridLayout, QLabel, QSizePolicy, QVBoxLayout

from contitool.gui.cluster.fields import compact_section
from contitool.gui.cluster.navigation import protection_mode
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.page import Callout, Section, status_readout
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def build_extra_page(screen: FpkeScreen, lay: QVBoxLayout) -> None:
    by_id = {it["key_id"]: it for it in (screen.document.dflash_info or {}).get("items", [])}
    has_fd11 = "fd11_l0_6" in by_id or "fd11_l7" in by_id

    if not screen.document.extra_info and not has_fd11:
        empty = Callout("info")
        empty.label.setText(
            tr(
                "Область конфигурации <b>Extra Area</b> и ключи <b>FD11</b> ещё не загружены.",
                "The <b>Extra Area</b> MCU configuration and <b>FD11</b> keys are not loaded yet.",
            )
        )
        lay.addWidget(empty)
        return

    if screen.document.extra_info:
        ex = screen.document.extra_info
        sec_ex = compact_section(Section())
        sec_ex.set_text(
            tr("Защита процессора RH850 (Extra Area)", "RH850 MCU security (Extra Area)"),
        )
        ex_box = QFrame()
        ex_box.setObjectName("MetaStrip")
        grid = QGridLayout(ex_box)
        grid.setContentsMargins(12, 8, 12, 8)
        grid.setHorizontalSpacing(20)
        grid.setVerticalSpacing(5)

        rows_data: list[tuple[str, str, str]] = [
            ("IDCODE", ex.get("idcode_spaced", "—"), ""),
        ]
        if screen.document.idauth_info and screen.document.idauth_info.get("idst_after_idcode") is not None:
            ok = screen.document.idauth_info["idst_after_idcode"] == "00000000"
            rows_data.append(
                (
                    tr("Проверка IDCODE", "IDCODE verification"),
                    tr("подтверждён процессором", "verified by MCU") if ok else tr("отклонён", "rejected"),
                    "ok" if ok else "err",
                )
            )
        rows_data.extend(
            [
                (tr("Режим защиты", "Protection mode"), protection_mode(ex.get("protection_mode", "")), ""),
                (
                    tr("Последовательное прогр.", "Serial programming"),
                    tr("разрешено", "enabled")
                    if ex.get("serial_programming_enabled")
                    else tr("запрещено", "disabled"),
                    "ok" if ex.get("serial_programming_enabled") else "warn",
                ),
                (
                    tr("Слово защиты и OPBT0", "Security word & OPBT0"),
                    f"{ex.get('security_raw', '—')}  ·  OPBT0: {ex.get('opbt0', '—')}",
                    "",
                ),
            ]
        )

        for r, (k, v, tone) in enumerate(rows_data):
            lbl_k = QLabel(k)
            lbl_k.setObjectName("FieldKey")
            lbl_v = QLabel(str(v))
            if r == 0 or v.startswith("0x"):
                lbl_v.setFont(mono_font(12, bold=(r == 0)))
            lbl_v.setWordWrap(True)
            lbl_v.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            lbl_v.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            if tone:
                set_tone(lbl_v, tone)
            grid.addWidget(lbl_k, r, 0)
            grid.addWidget(lbl_v, r, 1)
        grid.setColumnStretch(1, 1)
        sec_ex.body.addWidget(ex_box)
        lay.addWidget(sec_ex)

    if has_fd11 and screen.document.dflash_info:
        sec_fd = compact_section(Section())
        sec_fd.set_text(
            tr("Доступ поставщика FD11 (EEL 0x63)", "Continental FD11 access (EEL 0x63)"),
        )
        fd_box = QFrame()
        fd_box.setObjectName("MetaStrip")
        fd_grid = QGridLayout(fd_box)
        fd_grid.setContentsMargins(12, 8, 12, 8)
        fd_grid.setHorizontalSpacing(16)
        fd_grid.setVerticalSpacing(5)
        fd_rows: list[tuple[str, str, bool | None]] = []
        if "fd11_l0_6" in by_id:
            im = by_id["fd11_l0_6"]
            fd_rows.append(
                (tr("Ключ FD11 (уровни 0..6)", "FD11 key (levels 0..6)"), im["hex"].upper(), im.get("crc_valid"))
            )
        if "fd11_l7" in by_id:
            im = by_id["fd11_l7"]
            fd_rows.append(
                (tr("Ключ FD11 (уровень 7)", "FD11 key (level 7)"), im["hex"].upper(), im.get("crc_valid"))
            )
        fd11_id = screen.document.dflash_info.get("fd11_identifier")
        if fd11_id:
            fd_rows.append((tr("Идентификатор FD11", "FD11 identifier"), fd11_id.upper(), None))

        for r, (label, val_hex, crc_ok) in enumerate(fd_rows):
            lk = QLabel(label)
            lk.setObjectName("FieldKey")
            lv = QLabel(val_hex)
            lv.setFont(mono_font(12, bold=(r == 0)))
            lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            fd_grid.addWidget(lk, r, 0)
            fd_grid.addWidget(lv, r, 1)
            if crc_ok is not None:
                lc = status_readout(
                    tr("CRC OK", "CRC OK") if crc_ok else tr("ошибка CRC", "CRC error"), "ok" if crc_ok else "err"
                )
                fd_grid.addWidget(lc, r, 2, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        fd_grid.setColumnStretch(2, 1)
        sec_fd.body.addWidget(fd_box)
        lay.addWidget(sec_fd)
