"""Layout overrides for the Kombi memory and extra data pages."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QGridLayout, QLabel, QVBoxLayout

from contitool.gui.theme import mono_font
from contitool.gui.widgets.page import Callout, Section, button, status_readout
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.kombi import KombiScreen


def build_read_page(screen: KombiScreen, lay: QVBoxLayout) -> None:
    busy = screen.runner.is_busy
    iface = screen.conn.interface or "slcan"
    native_ok = screen._memory_blocker() is None

    if not native_ok:
        warn = Callout("warn")
        warn.label.setText(
            tr(
                f"<b>Выбран адаптер «{iface}».</b> Для чтения приборной панели Kombi VDD требуется CAN-адаптер "
                "(CANable / SLCAN / candleLight, VAS 6154 / VNCI или J2534).",
                f"<b>Adapter “{iface}” is selected.</b> Reading this Kombi VDD instrument cluster requires a CAN adapter "
                "(CANable / SLCAN / candleLight, VAS 6154 / VNCI, or J2534).",
            )
        )
        lay.addWidget(warn)

    tot_ids = screen._eel_total_ids()
    max_id_hex = f"0x{tot_ids:04X}"
    sec_full = Section()
    sec_full.set_text(
        tr("Чтение памяти Kombi VDD (Supplier Level 7)", "Read Kombi VDD memory (Supplier Level 7)"),
        tr(
            "Извлекает индивидуальный 16-байтовый ключ FD11 Supplier Level 7 через буфер подгрузки NVM, "
            f"авторизуется на уровень SL 7 (6E FD 11 07) и считывает все {tot_ids} блоков "
            f"EEL DataFlash (0x0001..{max_id_hex}, включая закрытые блоки WFS5 / иммо / SHE / CP 0x0063..0x006F). "
            "Работает как напрямую по Komfort CAN, так и через любой шлюз J533 по штатному 11-битному UDS.",
            "Extracts the personalized 16-byte FD11 Supplier Level 7 key via the NVM staging buffer, "
            f"authenticates to SL 7 (6E FD 11 07), and reads all {tot_ids} EEL DataFlash "
            f"blocks (0x0001..{max_id_hex}, including WFS5 / immo / SHE / CP blocks 0x0063..0x006F). "
            "Works both directly on Komfort CAN and behind any J533 gateway over standard 11-bit UDS.",
        ),
    )
    if screen.document.via_gateway and native_ok:
        gw_badge = status_readout(
            tr("Через шлюз J533 (штатный 11-бит UDS SL 7)", "Via J533 gateway (standard 11-bit UDS SL 7)"),
            "ok",
        )
        sec_full.head.addWidget(gw_badge, 0, Qt.AlignmentFlag.AlignVCenter)

    opts = QGridLayout()
    opts.setHorizontalSpacing(24)
    opts.setVerticalSpacing(6)
    chk_cf = QCheckBox(tr("CodeFlash (3 МБ, 0x00000000..0x002FFFFF)", "CodeFlash (3 MB, 0x00000000..0x002FFFFF)"))
    chk_cf.setChecked(screen.options.cflash)
    chk_cf.toggled.connect(lambda v: setattr(screen.options, "cflash", bool(v)))
    opts.addWidget(chk_cf, 0, 0)
    opts.setColumnStretch(1, 1)
    sec_full.body.addLayout(opts)

    btn_full = button(
        tr("Считать блок (SL 7)", "Read ECU (SL 7)"),
        "PrimaryBtn",
        slot=screen._run_full_read,
    )
    btn_full.setEnabled(not busy and native_ok)
    sec_full.add_footer(btn_full)
    lay.addWidget(sec_full)
    screen._add_write_section(lay, busy=busy, native_ok=native_ok)


def build_extra_page(screen: KombiScreen, lay: QVBoxLayout) -> None:
    items = (screen.document.dflash_info or {}).get("items") or []
    fd11_id = (screen.document.dflash_info or {}).get("fd11_identifier") or "—"
    sec = Section()
    sec.set_text(
        tr("Ключи поставщика FD11 (EEL 0x0063 / 0x0064)", "FD11 Supplier Keys (EEL 0x0063 / 0x0064)"),
        tr(
            "Индивидуальные AES-128 ключи панели приборов Kombi VDD, извлечённые через буфер подгрузки NVM "
            "0xFEDD5508..0xFEDD5543 (NVM Block 0x5C, flg_e = 0x24) на уровне Supplier Level 7.",
            "Personalized AES-128 supplier keys of the Kombi VDD cluster extracted via the NVM staging buffer "
            "0xFEDD5508..0xFEDD5543 (NVM Block 0x5C, flg_e = 0x24) at Supplier Level 7.",
        ),
    )
    grid = QGridLayout()
    grid.setHorizontalSpacing(18)
    grid.setVerticalSpacing(8)

    rows: list[tuple[str, str, bool | None]] = [
        (
            tr("Идентификатор FD11 (0x0063+0x02, 15 Б)", "FD11 Identifier (0x0063+0x02, 15 B)"),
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
