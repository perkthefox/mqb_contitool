"""Cluster memory selection and recovery controls."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QComboBox, QGridLayout, QHBoxLayout, QLabel, QVBoxLayout

from contitool.can.fpke import FPKE_PROFILES
from contitool.gui.widgets.page import Callout, Section, button, status_readout
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def build_read_page(screen: FpkeScreen, lay: QVBoxLayout) -> None:
    busy = screen.runner.is_busy
    iface = screen.conn.interface or "slcan"
    blocker = screen._memory_blocker()
    native_ok = blocker is None

    if blocker:
        warn = Callout("err")
        if blocker == "gateway":
            warn.label.setText(
                tr(
                    "<b>Чтение памяти уровня 8 через этот шлюз недоступно.</b> "
                    "Для прозрачного RAM-моста требуется шлюз Continental 3Q0 907 530 и адаптер с произвольным "
                    "raw CAN (CANable / SLCAN / candleLight или VNCI, принимающий в RawMode все идентификаторы), "
                    "либо прямое подключение к CAN приборной панели (T18).",
                    "<b>Level-8 memory access is unavailable through this gateway.</b> "
                    "Transparent RAM-bridging requires a Continental 3Q0 907 530 gateway and an adapter with "
                    "arbitrary raw CAN (CANable / SLCAN / candleLight, or a VNCI whose RawMode receives every "
                    "identifier), or a direct connection to the cluster CAN bus (T18).",
                )
            )
        elif screen.document.via_gateway:
            warn.label.setText(
                tr(
                    f"<b>Выбран адаптер «{iface}».</b> Для чтения приборной панели через шлюз J533 нужен адаптер "
                    "с произвольным raw CAN (CANable / SLCAN / candleLight или VAS 6154 / VNCI).",
                    f"<b>Adapter “{iface}” is selected.</b> Reading this instrument cluster through the J533 gateway "
                    "requires an adapter with arbitrary raw CAN (CANable / SLCAN / candleLight, or a VAS 6154 / VNCI).",
                )
            )
        else:
            warn.label.setText(
                tr(
                    f"<b>Выбран адаптер «{iface}».</b> Для чтения приборной панели требуется нативный CAN-адаптер "
                    "(CANable / SLCAN / candleLight).",
                    f"<b>Adapter “{iface}” is selected.</b> Reading this instrument cluster requires a native CAN adapter "
                    "(CANable / SLCAN / candleLight).",
                )
            )
        lay.addWidget(warn)

    live_f189 = next(
        (str(it.get("value") or "").strip() for it in screen.document.ident_items if it.get("did") == "F189"),
        "",
    )
    if screen.document.source == "can" and not screen._is_kombi_mode() and not live_f189:
        sec_rec = Section()
        sec_rec.set_text(
            tr("Восстановление панели из бэкапа DataFlash", "Cluster recovery from DataFlash backup"),
            tr(
                "На подключённой панели отсутствует идентификация DataFlash (DID F189 / F187). "
                "Выберите сохранённый исходный Dflash.bin (64 КБ): ContiTool автоматически определит версию ПО "
                "из бэкапа и восстановит все виртуальные блоки EEL.",
                "DataFlash identification (DID F189 / F187) is missing on the connected cluster. "
                "Select your saved original Dflash.bin (64 KB): ContiTool will detect the SW profile from the backup "
                "and restore all EEL virtual blocks.",
            ),
        )
        rec_row = QHBoxLayout()
        rec_row.setSpacing(12)
        lbl_prof = QLabel(tr("Профиль ПО:", "SW profile:"))
        lbl_prof.setObjectName("FieldLabel")
        cmb_prof = QComboBox()
        cmb_prof.setObjectName("RecProfileCombo")
        cmb_prof.addItem(
            tr("Авто (из файла бэкапа / автоподбор)", "Auto (from backup file / auto-probe)"),
            None,
        )
        for p_key, p_cfg in FPKE_PROFILES.items():
            cmb_prof.addItem(f"{p_key.upper()} — {p_cfg['target_label']}", p_key)
        cur_idx = cmb_prof.findData(screen.document.recovery_sw_profile)
        if cur_idx >= 0:
            cmb_prof.setCurrentIndex(cur_idx)
        cmb_prof.currentIndexChanged.connect(
            lambda _i, c=cmb_prof: setattr(screen.document, "recovery_sw_profile", c.currentData())
        )
        rec_row.addWidget(lbl_prof)
        rec_row.addWidget(cmb_prof, 1)
        sec_rec.body.addLayout(rec_row)
        btn_rec = button(
            tr("Восстановить из бэкапа…", "Recover from backup…"),
            "PrimaryBtn",
            slot=screen.restore_dflash_from_file,
        )
        btn_rec.setEnabled(not busy and native_ok)
        sec_rec.add_footer(btn_rec)
        lay.addWidget(sec_rec)

    _add_full_read(screen, lay, busy=busy, native_ok=native_ok)

    _add_region_list(screen, lay, busy=busy, native_ok=native_ok)
    add_write_section(screen, lay, busy=busy, native_ok=native_ok)


def add_write_section(screen: FpkeScreen, lay: QVBoxLayout, *, busy: bool, native_ok: bool) -> None:
    write = Section()
    write.set_text(
        tr("Запись и восстановление", "Write and restore"),
        tr(
            "Эти команды изменяют память блока. Проверьте номер блока и сохраните исходный дамп.",
            "These actions change ECU memory. Check the part number and save the original dump first.",
        ),
    )
    current = button(
        tr("Записать текущий дамп в блок…", "Write current dump to ECU…"), slot=screen.write_dflash_to_ecu
    )
    current.setEnabled(not busy and native_ok and screen.document.dflash_info is not None)
    restore = button(tr("Восстановить из файла…", "Restore from file…"), slot=screen.restore_dflash_from_file)
    restore.setEnabled(not busy and native_ok)
    write.add_footer(current, restore)
    screen._secondary_section(lay, "write", write)


def _add_full_read(screen: FpkeScreen, lay: QVBoxLayout, *, busy: bool, native_ok: bool) -> None:
    sec_full = Section()
    sec_full.set_text(
        tr("Что включить в копию", "What to include in the backup"),
        tr(
            "DataFlash (64 КБ) и Extra Area (256 Б) входят в копию всегда. Отметьте дополнительные области. Чтение не изменяет блок.",
            "DataFlash (64 KB) and Extra Area (256 B) are always included. Select any other areas you need. Reading leaves the ECU unchanged.",
        ),
    )
    if screen.document.via_gateway and native_ok:
        gw_badge = status_readout(
            tr(
                f"Через шлюз J533 (RAM-мост ch{screen.document.gateway_channel})",
                f"Via J533 gateway (RAM-Bridge ch{screen.document.gateway_channel})",
            ),
            "ok",
        )
        gw_badge.setToolTip(
            tr(
                "На время чтения или записи памяти шлюз J533 автоматически переводится в прозрачный двунаправленный "
                "CAN-мост (Diagnosis CAN ↔ Komfort CAN), а по завершении возвращается в штатный режим.",
                "During memory read or write, the J533 gateway automatically acts as a transparent bidirectional "
                "CAN bridge (Diagnosis CAN ↔ Komfort CAN) and returns to Application mode on completion.",
            )
        )
        sec_full.head.addWidget(gw_badge, 0, Qt.AlignmentFlag.AlignVCenter)

    opts = QGridLayout()
    opts.setHorizontalSpacing(24)
    opts.setVerticalSpacing(6)

    chk_stream = QCheckBox(tr("Ускоренное чтение по CAN", "Fast CAN streaming"))
    chk_stream.setChecked(screen.options.stream)
    chk_stream.toggled.connect(lambda v: setattr(screen.options, "stream", bool(v)))

    chk_uf = QCheckBox(tr("Uflash (32 КБ)", "Uflash (32 KB)"))
    chk_uf.setChecked(screen.options.uflash)
    chk_uf.toggled.connect(lambda v: setattr(screen.options, "uflash", bool(v)))

    chk_bf = QCheckBox(tr("Bflash (96 КБ)", "Bflash (96 KB)"))
    chk_bf.setChecked(screen.options.bflash)
    chk_bf.toggled.connect(lambda v: setattr(screen.options, "bflash", bool(v)))

    chk_cf = QCheckBox(tr("CodeFlash (2 МБ)", "CodeFlash (2 MB)"))
    chk_cf.setChecked(screen.options.cflash)
    chk_cf.toggled.connect(lambda v: setattr(screen.options, "cflash", bool(v)))

    opts.addWidget(chk_stream, 0, 0)
    opts.addWidget(chk_uf, 0, 1)
    opts.addWidget(chk_bf, 1, 0)
    opts.addWidget(chk_cf, 1, 1)
    opts.setColumnStretch(2, 1)
    sec_full.body.addLayout(opts)

    btn_full = button(
        tr("Считать блок", "Read the ECU"),
        "PrimaryBtn",
        slot=screen._run_full_read,
    )
    btn_full.setEnabled(not busy and native_ok)
    sec_full.add_footer(btn_full)
    lay.addWidget(sec_full)


def _add_region_list(screen: FpkeScreen, lay: QVBoxLayout, *, busy: bool, native_ok: bool) -> None:
    sec_ind = Section()
    sec_ind.set_text(tr("Считать отдельную область памяти", "Read a single memory area"))
    btn_df = button(
        tr("DataFlash (64 КБ)", "DataFlash (64 KB)"),
        slot=lambda: screen._run_region_read("dflash", use_stream=False),
    )
    btn_ex = button(
        tr("Extra Area (256 Б)", "Extra Area (256 B)"),
        slot=lambda: screen._run_region_read("extra", use_stream=False),
    )
    btn_uf = button(
        tr("Uflash (32 КБ)", "Uflash (32 KB)"),
        slot=lambda: screen._run_region_read("uflash", use_stream=screen.options.stream),
    )
    btn_bf = button(
        tr("Bflash (96 КБ)", "Bflash (96 KB)"),
        slot=lambda: screen._run_region_read("bflash", use_stream=screen.options.stream),
    )
    btn_cf = button(
        tr("CodeFlash (2 МБ)", "CodeFlash (2 MB)"),
        slot=lambda: screen._run_region_read("cflash", use_stream=screen.options.stream),
    )
    for b in (btn_df, btn_ex, btn_uf, btn_bf, btn_cf):
        b.setEnabled(not busy and native_ok)
    ind_grid = QGridLayout()
    ind_grid.setHorizontalSpacing(8)
    ind_grid.setVerticalSpacing(8)
    ind_grid.addWidget(btn_df, 0, 0)
    ind_grid.addWidget(btn_ex, 0, 1)
    ind_grid.addWidget(btn_uf, 0, 2)
    ind_grid.addWidget(btn_bf, 1, 0)
    ind_grid.addWidget(btn_cf, 1, 1)
    ind_grid.setColumnStretch(3, 1)
    sec_ind.body.addLayout(ind_grid)
    screen._secondary_section(lay, "individual", sec_ind)
