"""Source and recipient comparison page."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QFrame, QGridLayout, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from contitool.gui.cluster.fields import compact_section, empty_dflash_callout
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.page import Section, button, group_label, status_readout
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.fpke import FpkeScreen


def build_transfer_page(screen: FpkeScreen, lay: QVBoxLayout) -> None:
    if not screen.document.dflash_info:
        empty_dflash_callout(lay)
        return

    df_target, cf_target = screen._own_dflash_and_cflash()
    target_passport = screen._extract_immo_passport(df_target, cf_target) if df_target else None
    donor_passport = screen.transfer.donor_passport

    pair_row = QHBoxLayout()
    pair_row.setSpacing(10)

    # Left Card: Donor (Source)
    sec_donor = _source_section(screen, donor_passport)

    # Right Card: Target (Currently Open Cluster)
    sec_target, cnt_t, t_odo_str = _target_section(screen, target_passport)

    pair_row.addWidget(sec_donor, 1)
    pair_row.addWidget(sec_target, 1)
    lay.addLayout(pair_row)

    sec_apply = compact_section(Section())
    sec_apply.body.setSpacing(4)
    sec_apply.set_text(
        tr("3. Что перенести в текущий дамп", "3. Data to transfer into current dump"),
        tr("Калибровки и кодировка цели сохраняются.", "Target calibration and coding are preserved."),
    )

    im_d = (donor_passport or {}).get("immo") or {}
    meta_d = (donor_passport or {}).get("cluster_metadata") or {}
    cnt_d = im_d.get("counts") or {}
    cp_d = (donor_passport or {}).get("component_protection_separate") or {}

    def _xfer_option_row(
        checked: bool,
        title_txt: str,
        preview_txt: str,
        on_toggle: Callable[[bool], None],
    ) -> QWidget:
        strip = QFrame()
        strip.setObjectName("ResultStrip")
        rl = QHBoxLayout(strip)
        rl.setContentsMargins(10, 3, 10, 3)
        rl.setSpacing(10)
        chk = QCheckBox(title_txt)
        chk.setChecked(checked)
        chk.toggled.connect(on_toggle)
        lbl_p = QLabel(preview_txt)
        lbl_p.setWordWrap(True)
        lbl_p.setFont(mono_font(11))
        lbl_p.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        set_tone(lbl_p, "info" if donor_passport is not None else "muted")
        lbl_p.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        rl.addWidget(chk, 0)
        rl.addWidget(lbl_p, 1)
        return strip

    prev_immo = (
        f"→ VIN: {im_d.get('vin') or '—'}  •  PC: {im_d.get('power_class_hex') or '—'}  •  MAC4: {im_d.get('mac4') or '—'}"
        if donor_passport
        else tr(
            "VIN, CS/Kc, Power Class, VDO CS+, MAC (DASH / ECU / TCU / ELV)",
            "VIN, CS/Kc, Power Class, VDO CS+, MAC IDs",
        )
    )
    sec_apply.body.addWidget(
        _xfer_option_row(
            screen.options.transfer_immo,
            tr("Иммобилайзер (VIN, CS, Power Class, MAC)", "Immobilizer (VIN, CS, Power Class, MAC)"),
            prev_immo,
            lambda v: setattr(screen.options, "transfer_immo", bool(v)),
        )
    )

    active_d_keys = [k for k in (im_d.get("keys") or []) if k]
    prev_keys = (
        tr(
            f"{cnt_t.get('learned_keys', 0)} кл. → {cnt_d.get('learned_keys', 0)}/{cnt_d.get('allowed_keys', 8)} ({', '.join(active_d_keys[:3]) or '—'})",
            f"{cnt_t.get('learned_keys', 0)} keys → {cnt_d.get('learned_keys', 0)}/{cnt_d.get('allowed_keys', 8)} ({', '.join(active_d_keys[:3]) or '—'})",
        )
        if donor_passport
        else tr("8 слотов ID транспондеров и счётчики ключей", "8 transponder ID slots and key counters")
    )
    sec_apply.body.addWidget(
        _xfer_option_row(
            screen.options.transfer_keys,
            tr("Ключи автомобиля (8 слотов и счётчики)", "Vehicle keys (8 slots & counters)"),
            prev_keys,
            lambda v: setattr(screen.options, "transfer_keys", bool(v)),
        )
    )

    d_odo_val = meta_d.get("odometer_km")
    d_odo_preview = (
        tr(f"{int(d_odo_val):,} км", f"{int(d_odo_val):,} km").replace(",", " ") if d_odo_val is not None else "—"
    )
    prev_odo = (
        f"{t_odo_str}  →  {d_odo_preview}"
        if donor_passport
        else tr(
            "Синхронизация 3 копий пробега и сброс ошибок счётчика",
            "Synchronize 3 odometer copies & clear error counter",
        )
    )
    sec_apply.body.addWidget(
        _xfer_option_row(
            screen.options.transfer_odo,
            tr("Пробег со старой панели приборов", "Odometer from donor cluster"),
            prev_odo,
            lambda v: setattr(screen.options, "transfer_odo", bool(v)),
        )
    )

    prev_cp = (
        f"IKA: {(cp_d.get('ika_cp3') or '—')[:16]}…  •  SAFE CP → 0"
        if donor_passport
        else tr(
            "Опционально: ключи IKA (J533) и GFA /1 (BCM 09 / 0x0E)",
            "Optional: IKA (J533) and GFA /1 (BCM 09 / 0x0E) keys",
        )
    )
    sec_apply.body.addWidget(
        _xfer_option_row(
            screen.options.transfer_cp,
            tr("Защита компонентов (ключи IKA / GFA)", "Component Protection (IKA / GFA keys)"),
            prev_cp,
            lambda v: setattr(screen.options, "transfer_cp", bool(v)),
        )
    )

    btn_write_xfer = button(
        tr("Перенести и записать в блок", "Transfer and write to ECU"),
        "PrimaryBtn",
        slot=screen.apply_and_write_donor_transfer,
    )
    btn_write_xfer.setEnabled(donor_passport is not None and not screen.runner.is_busy)
    btn_exec_xfer = button(
        tr("Только в копию дампа", "Apply to copy only"),
        slot=screen.apply_donor_transfer_to_current,
    )
    btn_exec_xfer.setEnabled(donor_passport is not None)
    footer_btns: list[QWidget] = [btn_write_xfer, btn_exec_xfer]
    if donor_passport is not None:
        btn_cmp_pair = button(
            tr("Сверить…", "Compare…"),
            "GhostBtn",
            slot=lambda: screen.compare_immo_with_file(),
        )
        footer_btns.append(btn_cmp_pair)
    if screen.transfer.donor_dflash is not None:
        btn_plan_rep = button(
            tr("План…", "Plan…"),
            "GhostBtn",
            slot=screen.show_transfer_plan_dialog,
        )
        footer_btns.append(btn_plan_rep)
    foot_lay = sec_apply.add_footer(*footer_btns)
    sec_apply.body.setContentsMargins(14, 3, 14, 4)
    foot_lay.setContentsMargins(14, 2, 14, 10)
    lay.addWidget(sec_apply)


def _source_section(screen: FpkeScreen, donor_passport: dict[str, Any] | None) -> Section:
    sec_donor = compact_section(Section())
    sec_donor.set_text(
        tr("1. Донор", "1. Donor"),
    )
    if donor_passport is None:
        sec_donor.head.addWidget(
            status_readout(tr("Не выбран", "Not loaded"), "warn"), 0, Qt.AlignmentFlag.AlignVCenter
        )
        lbl_empty_d = QLabel(
            tr(
                "Загрузите дамп DataFlash (64 КБ) или Immo-паспорт (.json) родной панели приборов.",
                "Load the 64 KB DataFlash dump or Immo passport (.json) of the car's original cluster.",
            )
        )
        lbl_empty_d.setObjectName("Hint")
        lbl_empty_d.setWordWrap(True)
        sec_donor.body.addWidget(lbl_empty_d)
        btn_load_donor = button(
            tr("Выбрать донора…", "Select donor…"),
            "PrimaryBtn",
            slot=screen.pick_donor_source,
        )
        sec_donor.add_footer(btn_load_donor)
    else:
        im_d = donor_passport.get("immo") or {}
        meta_d = donor_passport.get("cluster_metadata") or {}
        cnt_d = im_d.get("counts") or {}
        d_pn = meta_d.get("part_number") or (
            screen.transfer.donor_path.name if screen.transfer.donor_path else tr("Донор", "Donor")
        )
        sec_donor.head.addWidget(
            status_readout(str(d_pn), "info"),
            0,
            Qt.AlignmentFlag.AlignVCenter,
        )
        d_grid = QGridLayout()
        d_grid.setHorizontalSpacing(12)
        d_grid.setVerticalSpacing(3)
        d_odo = meta_d.get("odometer_km")
        d_odo_str = tr(f"{int(d_odo):,} км", f"{int(d_odo):,} km").replace(",", " ") if d_odo is not None else "—"
        d_rows = (
            ("VIN", im_d.get("vin") or "—"),
            ("PC / MAC4", f"{im_d.get('power_class_hex') or '—'}   •   {im_d.get('mac4') or '—'}"),
            ("CS / KC", (im_d.get("cs") or "—")[:16] + ("…" if im_d.get("cs") else "")),
            (
                tr("КЛЮЧИ / КМ", "KEYS / KM"),
                tr(
                    f"{cnt_d.get('learned_keys', 0)}/{cnt_d.get('allowed_keys', 8)} кл.   •   {d_odo_str}",
                    f"{cnt_d.get('learned_keys', 0)}/{cnt_d.get('allowed_keys', 8)} keys   •   {d_odo_str}",
                ),
            ),
        )
        for r_i, (k_txt, v_txt) in enumerate(d_rows):
            lk = group_label(k_txt.upper())
            lv = QLabel(str(v_txt))
            lv.setFont(mono_font(11, bold=(r_i == 0)))
            lv.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            d_grid.addWidget(lk, r_i, 0)
            d_grid.addWidget(lv, r_i, 1)
        d_grid.setColumnStretch(1, 1)
        sec_donor.body.addLayout(d_grid)
    return sec_donor


def _target_section(
    screen: FpkeScreen, target_passport: dict[str, Any] | None
) -> tuple[Section, dict[str, Any], str]:
    sec_target = compact_section(Section())
    sec_target.set_text(
        tr("2. Цель (этот блок)", "2. Target (this unit)"),
    )
    sec_target.head.addWidget(
        status_readout(screen.part_number, "ok"),
        0,
        Qt.AlignmentFlag.AlignVCenter,
    )
    im_t = (target_passport or {}).get("immo") or {}
    meta_t = (target_passport or {}).get("cluster_metadata") or {}
    cnt_t = im_t.get("counts") or {}
    t_odo = meta_t.get("odometer_km")
    t_odo_str = tr(f"{int(t_odo):,} км", f"{int(t_odo):,} km").replace(",", " ") if t_odo is not None else "—"
    t_grid = QGridLayout()
    t_grid.setHorizontalSpacing(12)
    t_grid.setVerticalSpacing(3)
    t_rows = (
        ("VIN", im_t.get("vin") or "—"),
        ("PC / MAC4", f"{im_t.get('power_class_hex') or '—'}   •   {im_t.get('mac4') or '—'}"),
        (
            tr("ПРОШИВКА", "SOFTWARE"),
            tr(
                f"SW {meta_t.get('sw_version_eel') or '—'} (сохраняется)",
                f"SW {meta_t.get('sw_version_eel') or '—'} (preserved)",
            ),
        ),
        (
            tr("КЛЮЧИ / КМ", "KEYS / KM"),
            tr(
                f"{cnt_t.get('learned_keys', 0)}/{cnt_t.get('allowed_keys', 8)} кл.   •   {t_odo_str}",
                f"{cnt_t.get('learned_keys', 0)}/{cnt_t.get('allowed_keys', 8)} keys   •   {t_odo_str}",
            ),
        ),
    )
    for r_i, (k_txt, v_txt) in enumerate(t_rows):
        lk = group_label(k_txt.upper())
        lv = QLabel(str(v_txt))
        lv.setFont(mono_font(11, bold=(r_i == 0)))
        lv.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        lv.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        t_grid.addWidget(lk, r_i, 0)
        t_grid.addWidget(lv, r_i, 1)
    t_grid.setColumnStretch(1, 1)
    sec_target.body.addLayout(t_grid)
    return sec_target, cnt_t, t_odo_str
