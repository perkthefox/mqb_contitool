"""Bootloader page layout and file controls."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QLabel, QLineEdit, QSizePolicy, QVBoxLayout, QWidget

from contitool.core.fpke import analyze_fpke_dflash_fbl_key
from contitool.gui.cluster.fields import compact_section, copy_hex
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.fields import field_box
from contitool.gui.widgets.page import Callout, Section, button, group_label, status_readout, vdivider
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def build_boot_page(screen: FpkeScreen, lay: QVBoxLayout) -> None:
    busy = screen.runner.is_busy
    df_bytes, _cf_bytes = screen._own_dflash_and_cflash()

    _add_key_section(screen, lay, df_bytes, busy=busy)

    _add_loader_section(screen, lay, busy=busy)


def _add_key_section(screen: FpkeScreen, lay: QVBoxLayout, df_bytes: bytes | None, *, busy: bool) -> None:
    sec_key = compact_section(Section())
    sec_key.set_text(
        tr(
            "Свой ключ FBL RSA-1024 (DataFlash)",
            "Custom FBL RSA-1024 key (DataFlash)",
        ),
        tr(
            "Открытый модуль RSA-1024 (128 Б, e=3) загрузчика BOLO в DataFlash @ 0xFF20ED00. "
            "Записывается по CAN кнопкой «Записать в блок» за < 1 с без правки CodeFlash (разделы AC / RH850).",
            "BOLO bootloader's 128-byte RSA-1024 public modulus (e=3) in DataFlash @ 0xFF20ED00. "
            "Flashes over CAN via “Write to ECU” in < 1 s without editing CodeFlash (AC / RH850 blocks).",
        ),
    )
    fbl_key = analyze_fpke_dflash_fbl_key(df_bytes) if df_bytes is not None else {"state": "missing"}
    k_state = str(fbl_key.get("state") or "missing")
    k_badge_map = {
        "stock": (tr("Заводской ключ VAG", "Factory VAG key"), "info"),
        "custom": (tr("Свой ключ RSA-1024", "Custom RSA-1024 key"), "ok"),
        "blank": (tr("Пусто (FF×128)", "Blank (FF×128)"), "warn"),
        "invalid": (tr("Некорректный модуль", "Invalid modulus"), "err"),
        "missing": (tr("DataFlash не загружен", "DataFlash not loaded"), "muted"),
    }
    k_txt, k_tone = k_badge_map.get(k_state, (k_state, "muted"))
    sec_key.head.addWidget(status_readout(k_txt, k_tone), 0, Qt.AlignmentFlag.AlignVCenter)

    if df_bytes is not None:
        mod_be = str(fbl_key.get("modulus_be_hex") or "")
        mod_le = str(fbl_key.get("modulus_le_hex") or "")
        ver_hex = str(fbl_key.get("key_version_hex") or "—")
        fds_hex = str(fbl_key.get("fds_project_data_hex") or "—")

        meta_strip = QFrame()
        meta_strip.setObjectName("MetaStrip")
        ms_lay = QHBoxLayout(meta_strip)
        ms_lay.setContentsMargins(11, 5, 11, 5)
        ms_lay.setSpacing(12)
        for idx_m, (m_k, m_v, m_tip) in enumerate(
            (
                (
                    tr("АДРЕС", "ADDRESS"),
                    "0xFF20ED00",
                    "0xFF20ED00 (Dflash + 0xED00, 128 B LE, e=3)",
                ),
                (tr("ВЕРСИЯ", "VER"), ver_hex, "0xED80 key version"),
                ("FDS", fds_hex, "FDS project data @ 0xED80"),
            )
        ):
            if idx_m > 0:
                sep_m = vdivider()
                sep_m.setFixedHeight(13)
                ms_lay.addWidget(sep_m, 0, Qt.AlignmentFlag.AlignVCenter)
            pair_lay = QHBoxLayout()
            pair_lay.setContentsMargins(0, 0, 0, 0)
            pair_lay.setSpacing(5)
            lk = group_label(m_k)
            lv = QLabel(m_v)
            lv.setFont(mono_font(11))
            lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            lk.setToolTip(m_tip)
            lv.setToolTip(m_tip)
            pair_lay.addWidget(lk, 0, Qt.AlignmentFlag.AlignVCenter)
            pair_lay.addWidget(lv, 0, Qt.AlignmentFlag.AlignVCenter)
            ms_lay.addLayout(pair_lay)
        ms_lay.addStretch(1)
        sec_key.body.setSpacing(6)
        sec_key.body.setContentsMargins(14, 3, 14, 5)
        sec_key.body.addWidget(meta_strip)

        ed_mod_be = QLineEdit(mod_be)
        ed_mod_be.setReadOnly(True)
        ed_mod_be.setFont(mono_font(11))
        ed_mod_be.setCursorPosition(0)
        btn_cp_be = button(
            tr("Копировать BE", "Copy BE"),
            "InlineBtn",
            slot=lambda: copy_hex(screen, mod_be, "FBL RSA-1024 N (BE)"),
        )
        btn_cp_le = button(
            tr("Копировать LE", "Copy LE"),
            "InlineBtn",
            slot=lambda: copy_hex(screen, mod_le, "FBL RSA-1024 N (LE)"),
        )
        c_mod, _ = field_box(
            tr("МОДУЛЬ RSA-1024 N (128 Б, BIG-ENDIAN)", "RSA-1024 MODULUS N (128 B, BIG-ENDIAN)"),
            ed_mod_be,
            badge_text="128 B",
            badge_tone="ok" if k_state in ("stock", "custom") else "warn",
            trailing=(btn_cp_be, btn_cp_le),
        )
        sec_key.body.addWidget(c_mod)

    btn_gen_key = button(
        tr("Сгенерировать и вшить", "Generate & embed key"),
        "PrimaryBtn" if k_state == "stock" else "",
        slot=screen.generate_and_embed_fbl_rsa_key,
    )
    btn_gen_key.setEnabled(not busy and df_bytes is not None)
    btn_load_key = button(
        tr("Из файла…", "From file…"),
        slot=lambda: screen.embed_fbl_rsa_key_from_file(),
    )
    btn_load_key.setEnabled(not busy and df_bytes is not None)
    btn_sign_odx = button(
        tr("Подписать ODX…", "Sign ODX…"),
        slot=screen.sign_odx_datablock,
    )
    btn_sign_odx.setEnabled(not busy)
    key_btns: list[QWidget] = [btn_gen_key, btn_load_key, btn_sign_odx]
    if k_state != "stock" and df_bytes is not None:
        btn_rest_key = button(
            tr("Вернуть ключ VAG", "Restore VAG key"),
            "GhostBtn",
            slot=screen.restore_stock_fbl_rsa_key,
        )
        btn_rest_key.setEnabled(not busy)
        key_btns.append(btn_rest_key)
    fk_lay = sec_key.add_footer(*key_btns)
    sec_key.body.setContentsMargins(14, 2, 14, 4)
    fk_lay.setContentsMargins(14, 2, 14, 8)
    lay.addWidget(sec_key)


def _add_loader_section(screen: FpkeScreen, lay: QVBoxLayout, *, busy: bool) -> None:
    sec_bolo = compact_section(Section())
    sec_bolo.body.setSpacing(6)
    sec_bolo.body.setContentsMargins(14, 3, 14, 5)
    sec_bolo.set_text(
        tr(
            "Офлайн-патч BOLO (RSA-Free, Cflash.bin)",
            "Offline BOLO patch (RSA-Free, Cflash.bin)",
        ),
        tr(
            "Патчит локальный Cflash.bin (4 байта rsa_verify в потоке LZSS + CRC-32 .MemCheckCrcTblApp[0]) "
            "для записи программатором — отключает проверку RSA на RH850.",
            "Patches local Cflash.bin (4 LZSS rsa_verify bytes + .MemCheckCrcTblApp[0] CRC-32) "
            "for external programmer flashing — disables RSA verification on RH850.",
        ),
    )

    bolo_info = screen.document.cflash_boot_info
    bolo_err = screen.document.cflash_boot_err

    if bolo_info is not None:
        b_state = str(bolo_info.get("state") or "")
        bolo_crc_ok = bool((bolo_info.get("memcheck_bolo_entry") or {}).get("valid"))
        if b_state == "engineering":
            b_lbl, b_tone = tr("Инженерный (RSA ОТКЛ)", "Engineering (RSA OFF)"), ("ok" if bolo_crc_ok else "warn")
        elif b_state == "stock":
            b_lbl, b_tone = tr("Заводской (RSA ВКЛ)", "Factory (RSA ON)"), ("info" if bolo_crc_ok else "warn")
        else:
            b_lbl, b_tone = tr("Нестандартный BOLO", "Modified BOLO"), "warn"
    elif bolo_err:
        b_lbl, b_tone = tr("Ошибка разбора CodeFlash", "CodeFlash parse error"), "err"
    else:
        b_lbl, b_tone = tr("CodeFlash не загружен", "CodeFlash not loaded"), "muted"
    sec_bolo.head.addWidget(status_readout(b_lbl, b_tone), 0, Qt.AlignmentFlag.AlignVCenter)

    if bolo_info is not None:
        b_entry = bolo_info["memcheck_bolo_entry"]
        bolo_crc_ok = bool(b_entry.get("valid"))
        all_crc_ok = bool(bolo_info.get("memcheck_crc_valid"))
        if bolo_crc_ok and all_crc_ok:
            crc_status_txt = tr("BOLO [0] ОК · 6/6 диапазонов", "BOLO [0] OK · 6/6 ranges")
            crc_tone = "ok"
        elif bolo_crc_ok:
            crc_status_txt = tr("BOLO [0] ОК · App [1..5] изм.", "BOLO [0] OK · App [1..5] mod.")
            crc_tone = "warn"
        else:
            crc_status_txt = tr("ошибка CRC BOLO [0]", "BOLO [0] CRC mismatch")
            crc_tone = "err"

        offs_str = ", ".join(bolo_info["patch_cflash_offsets"])
        bolo_box = QFrame()
        bolo_box.setObjectName("MetaStrip")
        grid = QGridLayout(bolo_box)
        grid.setContentsMargins(12, 8, 12, 8)
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(5)
        rows_b = [
            (
                tr("Загрузчик BOLO", "BOLO bootloader"),
                f"BOLO {bolo_info['bolo_version']}  ·  .secinfo @ {bolo_info['secinfo_offset']} → {bolo_info['loader_ram_addr']}",
                "",
                f"0x02FB00 · .secinfo @ {bolo_info['secinfo_offset']} → {bolo_info['loader_ram_addr']}",
            ),
            (
                tr("Проверка rsa_verify", "rsa_verify check"),
                (
                    f"bne @ {bolo_info['rsa_bne_ram_addr']} = {bolo_info['bne_hex']},  "
                    f"cmov @ {bolo_info['rsa_cmov_ram_addr']} = {bolo_info['cmov_hex']}"
                ),
                "ok" if bolo_info["state"] == "engineering" else "",
                ".LOADER_RAM_CODE",
            ),
            (
                tr("Точки патча (LZSS)", "LZSS patch offsets"),
                offs_str,
                "",
                tr("Смещения литералов LZSS в Cflash.bin", "LZSS literal offsets in Cflash.bin"),
            ),
            (
                tr("Самотест CRC-32", "Self-test CRC-32"),
                f"{b_entry['stored_crc']} @ {b_entry['crc_offset']}  ·  {crc_status_txt}",
                crc_tone,
                f".MemCheckCrcTblApp[0]: {b_entry['start']}..+{b_entry['length']}",
            ),
            (
                tr("Ключ .FBL_AESKEY", ".FBL_AESKEY"),
                str(bolo_info["fbl_aes_key_hex"]),
                "",
                "CodeFlash @ 0x02FBE0",
            ),
        ]
        for r, (k, v, tone, tip_txt) in enumerate(rows_b):
            lk = QLabel(k)
            lk.setObjectName("FieldKey")
            lv = QLabel(v)
            lv.setFont(mono_font(11, bold=(r in (1, 3))))
            lv.setWordWrap(True)
            lv.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            if tip_txt:
                lk.setToolTip(tip_txt)
                lv.setToolTip(tip_txt)
            if tone:
                set_tone(lv, tone)
            grid.addWidget(lk, r, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(lv, r, 1, Qt.AlignmentFlag.AlignTop)
        grid.setColumnStretch(1, 1)
        sec_bolo.body.addWidget(bolo_box)
    elif bolo_err:
        err_call = Callout("err")
        err_call.label.setText(bolo_err)
        sec_bolo.body.addWidget(err_call)
    else:
        info_call = Callout("info")
        info_call.label.setText(
            tr(
                "Дамп <b>Cflash.bin</b> (2 МБ) не загружен. Считайте CodeFlash в разделе <b>«Чтение памяти»</b> "
                "или откройте локальный файл кнопкой ниже.",
                "No <b>Cflash.bin</b> (2 MB) loaded. Read CodeFlash in <b>“Memory read”</b> or open a local file below.",
            )
        )
        sec_bolo.body.addWidget(info_call)

    bolo_btns: list[QWidget] = []
    if bolo_info is not None:
        if bolo_info["state"] != "engineering":
            btn_act_bolo = button(
                tr("Пропатчить Cflash.bin (RSA-Free)", "Patch Cflash.bin (RSA-Free)"),
                "PrimaryBtn",
                slot=lambda: screen.apply_cflash_engineering_bootloader(restore_stock=False),
            )
            btn_act_bolo.setEnabled(not busy)
            bolo_btns.append(btn_act_bolo)
        if bolo_info["state"] != "stock":
            btn_rest_bolo = button(
                tr("Вернуть заводской BOLO в Cflash.bin", "Restore factory BOLO in Cflash.bin"),
                "GhostBtn",
                slot=lambda: screen.apply_cflash_engineering_bootloader(restore_stock=True),
            )
            btn_rest_bolo.setEnabled(not busy)
            bolo_btns.append(btn_rest_bolo)
        btn_save_cf = button(
            tr("Сохранить Cflash.bin…", "Save Cflash.bin…"),
            slot=screen.save_cflash_as,
        )
        btn_save_cf.setEnabled(not busy)
        bolo_btns.append(btn_save_cf)

    btn_pick_cf = button(
        tr("Открыть Cflash.bin…", "Open Cflash.bin…"),
        "GhostBtn" if bolo_info is not None else "PrimaryBtn",
        slot=lambda: screen.load_cflash_from_file(),
    )
    btn_pick_cf.setEnabled(not busy)
    bolo_btns.append(btn_pick_cf)
    fb_lay = sec_bolo.add_footer(*bolo_btns)
    sec_bolo.body.setContentsMargins(14, 2, 14, 4)
    fb_lay.setContentsMargins(14, 2, 14, 8)
    lay.addWidget(sec_bolo)
