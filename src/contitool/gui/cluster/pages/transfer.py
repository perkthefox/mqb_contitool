"""Source and recipient comparison page."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from contitool.coil_state import key_slot_states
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
        tr("ui.cluster.transfer.3_data_transfer_into_current_dump"),
        tr("ui.cluster.transfer.target_calibration_coding_preserved"),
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
        else tr("ui.cluster.transfer.vin_cs_kc_power_class_vdo_cs")
    )
    sec_apply.body.addWidget(
        _xfer_option_row(
            screen.options.transfer_immo,
            tr("ui.cluster.transfer.immobilizer_vin_cs_power_class_mac"),
            prev_immo,
            lambda v: setattr(screen.options, "transfer_immo", bool(v)),
        )
    )

    donor_ids = im_d.get("keys") or []
    donor_learned = cnt_d.get("learned_keys")
    donor_allowed = cnt_d.get("allowed_keys")
    states = key_slot_states(donor_ids, donor_learned, donor_allowed)
    virgin_empty = (
        donor_ids == []
        and donor_learned == 0
        and type(donor_allowed) is int
        and 0 <= donor_allowed <= 8
    )
    if not donor_passport:
        prev_keys = tr("ui.cluster.transfer.8_transponder_id_slots_key_counters")
    elif (not states and not virgin_empty) or "invalid" in states:
        prev_keys = tr("can.coil.incomplete_list")
    else:
        active_d_keys = [key for key, state in zip(donor_ids, states) if state == "active"]
        prev_keys = tr(
            "ui.cluster.transfer.learned_keys_keys_learned_keys_2_allowed",
            learned_keys=cnt_t.get('learned_keys', 0),
            learned_keys_2=cnt_d["learned_keys"],
            allowed_keys=cnt_d["allowed_keys"],
            items=', '.join(active_d_keys[:3]) or '—',
        )
    sec_apply.body.addWidget(
        _xfer_option_row(
            screen.options.transfer_keys,
            tr("ui.cluster.transfer.vehicle_keys_8_slots_counters"),
            prev_keys,
            lambda v: setattr(screen.options, "transfer_keys", bool(v)),
        )
    )

    d_odo_val = meta_d.get("odometer_km")
    d_odo_preview = (
        tr(
            "ui.cluster.transfer.d_odo_val_km",
            d_odo_val=f'{int(d_odo_val):,}',
        ).replace(",", " ") if d_odo_val is not None else "—"
    )
    prev_odo = (
        f"{t_odo_str}  →  {d_odo_preview}"
        if donor_passport
        else tr("ui.cluster.transfer.synchronize_3_odometer_copies_clear_error_counter")
    )
    sec_apply.body.addWidget(
        _xfer_option_row(
            screen.options.transfer_odo,
            tr("ui.cluster.transfer.odometer_donor_cluster"),
            prev_odo,
            lambda v: setattr(screen.options, "transfer_odo", bool(v)),
        )
    )

    prev_cp = (
        f"IKA: {(cp_d.get('ika_cp3') or '—')[:16]}…  •  SAFE CP → 0"
        if donor_passport
        else tr("ui.cluster.transfer.optional_ika_j533_gfa_1_bcm_09")
    )
    sec_apply.body.addWidget(
        _xfer_option_row(
            screen.options.transfer_cp,
            tr("ui.cluster.transfer.component_protection_ika_gfa_keys"),
            prev_cp,
            lambda v: setattr(screen.options, "transfer_cp", bool(v)),
        )
    )

    btn_write_xfer = button(
        tr("ui.cluster.transfer.transfer_write_ecu"),
        "PrimaryBtn",
        slot=screen.apply_and_write_donor_transfer,
    )
    btn_write_xfer.setEnabled(donor_passport is not None and not screen.runner.is_busy)
    btn_exec_xfer = button(
        tr("common.apply_copy_only"),
        slot=screen.apply_donor_transfer_to_current,
    )
    btn_exec_xfer.setEnabled(donor_passport is not None)
    footer_btns: list[QWidget] = [btn_write_xfer, btn_exec_xfer]
    if donor_passport is not None:
        btn_cmp_pair = button(
            tr("ui.cluster.transfer.compare"),
            "GhostBtn",
            slot=lambda: screen.compare_immo_with_file(),
        )
        footer_btns.append(btn_cmp_pair)
    if screen.transfer.donor_dflash is not None:
        btn_plan_rep = button(
            tr("ui.cluster.transfer.plan"),
            "GhostBtn",
            slot=screen.show_transfer_plan_dialog,
        )
        footer_btns.append(btn_plan_rep)
    foot_lay = sec_apply.add_footer(*footer_btns)
    sec_apply.body.setContentsMargins(14, 3, 14, 4)
    foot_lay.setContentsMargins(14, 2, 14, 10)
    lay.addWidget(sec_apply)


def _passport_rows(rows: tuple[tuple[str, Any], ...]) -> QGridLayout:
    """Let translated captions and summaries share the space in either passport."""
    grid = QGridLayout()
    grid.setHorizontalSpacing(12)
    grid.setVerticalSpacing(3)
    grid.setColumnStretch(1, 1)
    for index, (caption, text) in enumerate(rows):
        label = group_label(caption.upper())
        label.setWordWrap(True)
        value = QLabel(str(text))
        value.setFont(mono_font(11, bold=index == 0))
        value.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        value.setWordWrap(True)
        value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        grid.addWidget(label, index, 0)
        grid.addWidget(value, index, 1)
    return grid


def _source_section(screen: FpkeScreen, donor_passport: dict[str, Any] | None) -> Section:
    sec_donor = compact_section(Section())
    sec_donor.set_text(
        tr("ui.cluster.transfer.1_donor"),
    )
    if donor_passport is None:
        sec_donor.head.addWidget(
            status_readout(tr("ui.cluster.transfer.not_loaded"), "warn"), 0, Qt.AlignmentFlag.AlignVCenter
        )
        lbl_empty_d = QLabel(
            tr("ui.cluster.transfer.load_64_kb_dataflash_dump_immo_passport")
        )
        lbl_empty_d.setObjectName("Hint")
        lbl_empty_d.setWordWrap(True)
        sec_donor.body.addWidget(lbl_empty_d)
        btn_load_donor = button(
            tr("ui.cluster.transfer.select_donor"),
            "PrimaryBtn",
            slot=screen.pick_donor_source,
        )
        sec_donor.add_footer(btn_load_donor)
    else:
        im_d = donor_passport.get("immo") or {}
        meta_d = donor_passport.get("cluster_metadata") or {}
        cnt_d = im_d.get("counts") or {}
        d_pn = meta_d.get("part_number") or (
            screen.transfer.donor_path.name if screen.transfer.donor_path else tr("ui.cluster.transfer.donor")
        )
        sec_donor.head.addWidget(
            status_readout(str(d_pn), "info"),
            0,
            Qt.AlignmentFlag.AlignVCenter,
        )
        d_odo = meta_d.get("odometer_km")
        d_odo_str = tr(
            "ui.cluster.transfer.d_odo_km",
            d_odo=f'{int(d_odo):,}',
        ).replace(",", " ") if d_odo is not None else "—"
        d_rows = (
            ("VIN", im_d.get("vin") or "—"),
            ("PC / MAC4", f"{im_d.get('power_class_hex') or '—'}   •   {im_d.get('mac4') or '—'}"),
            ("CS / KC", (im_d.get("cs") or "—")[:16] + ("…" if im_d.get("cs") else "")),
            (
                tr("ui.cluster.transfer.keys_km"),
                tr(
                    "ui.cluster.transfer.learned_keys_allowed_keys_keys_d_odo",
                    learned_keys=cnt_d.get('learned_keys', 0),
                    allowed_keys=cnt_d.get('allowed_keys', 8),
                    d_odo_str=d_odo_str.replace(" ", "\u00a0"),
                ),
            ),
        )
        sec_donor.body.addLayout(_passport_rows(d_rows))
    return sec_donor


def _target_section(
    screen: FpkeScreen, target_passport: dict[str, Any] | None
) -> tuple[Section, dict[str, Any], str]:
    sec_target = compact_section(Section())
    sec_target.set_text(
        tr("ui.cluster.transfer.2_target_unit"),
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
    t_odo_str = tr(
        "ui.cluster.transfer.t_odo_km",
        t_odo=f'{int(t_odo):,}',
    ).replace(",", " ") if t_odo is not None else "—"
    t_rows = (
        ("VIN", im_t.get("vin") or "—"),
        ("PC / MAC4", f"{im_t.get('power_class_hex') or '—'}   •   {im_t.get('mac4') or '—'}"),
        (
            tr("ui.cluster.transfer.software"),
            tr(
                "ui.cluster.transfer.sw_sw_version_eel_preserved",
                sw_version_eel=meta_t.get('sw_version_eel') or '—',
            ),
        ),
        (
            tr("ui.cluster.transfer.keys_km"),
            tr(
                "ui.cluster.transfer.learned_keys_allowed_keys_keys_t_odo",
                learned_keys=cnt_t.get('learned_keys', 0),
                allowed_keys=cnt_t.get('allowed_keys', 8),
                t_odo_str=t_odo_str.replace(" ", "\u00a0"),
            ),
        ),
    )
    sec_target.body.addLayout(_passport_rows(t_rows))
    return sec_target, cnt_t, t_odo_str
