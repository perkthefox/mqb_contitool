"""Layout of the CAN controls shared by FPK_E and Kombi."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from PySide6.QtCore import QRectF, QSize, Qt
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (
    QAbstractButton,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QSizePolicy,
    QSlider,
    QVBoxLayout,
    QWidget,
)

from contitool.can.fpke import FPKE_CAN_PRESETS
from contitool.gui import theme
from contitool.gui.cluster.fields import compact_section
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.page import Section, button, divider, group_label, vdivider
from contitool.i18n import localized, tr

if TYPE_CHECKING:
    from contitool.gui.cluster.can_panel import ClusterCanPanel


class _ToggleSwitch(QAbstractButton):
    """Crisp antialiased vector toggle switch for continuous bench signals (KL15, drive simulation)."""

    def __init__(self, active_color: str = theme.OK, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._active_color = active_color
        self.setCheckable(True)
        self.setFixedSize(40, 22)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def sizeHint(self) -> QSize:
        return QSize(40, 22)

    def paintEvent(self, _event: Any) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        if not self.isEnabled():
            p.setOpacity(0.45)

        on = self.isChecked()
        hover = self.underMouse()
        track = QRectF(1.0, 1.0, self.width() - 2.0, self.height() - 2.0)
        radius = track.height() / 2.0

        bg = QColor(self._active_color if on else ("#292D37" if hover else "#1F222A"))
        border = QColor(self._active_color if on else ("#4A5060" if hover else "#343946"))
        p.setPen(QPen(border, 1.1))
        p.setBrush(bg)
        p.drawRoundedRect(track, radius, radius)

        knob_d = track.height() - 4.4
        knob_x = (track.right() - knob_d - 2.2) if on else (track.left() + 2.2)
        knob_y = track.center().y() - knob_d / 2.0
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#FFFFFF" if on else "#B8BEC9"))
        p.drawEllipse(QRectF(knob_x, knob_y, knob_d, knob_d))
        p.end()


def build_bench_bar(panel: ClusterCanPanel) -> QWidget:
    sec = Section()
    sec.hide_head()
    sec.body.setContentsMargins(16, 10, 16, 10)
    sec.body.setSpacing(8)

    top = QHBoxLayout()
    top.setSpacing(10)

    panel.sw_kl15 = _ToggleSwitch(theme.OK)
    panel.sw_kl15.clicked.connect(panel._on_kl15_toggled)
    panel.lbl_kl15_title = QLabel(tr("ui.cluster.controls.ignition_kl15"))
    panel.lbl_kl15_title.setObjectName("FieldLabel")

    top.addWidget(panel.sw_kl15, 0, Qt.AlignmentFlag.AlignVCenter)
    top.addWidget(panel.lbl_kl15_title, 0, Qt.AlignmentFlag.AlignVCenter)

    sep1 = vdivider()
    sep1.setFixedHeight(18)
    top.addSpacing(6)
    top.addWidget(sep1, 0, Qt.AlignmentFlag.AlignVCenter)
    top.addSpacing(6)

    panel.sw_drive = _ToggleSwitch(theme.ACCENT)
    panel.sw_drive.clicked.connect(panel._on_drive_toggled)
    panel.lbl_drv_title = QLabel(tr("ui.cluster.controls.drive_simulation"))
    panel.lbl_drv_title.setObjectName("FieldLabel")

    top.addWidget(panel.sw_drive, 0, Qt.AlignmentFlag.AlignVCenter)
    top.addWidget(panel.lbl_drv_title, 0, Qt.AlignmentFlag.AlignVCenter)
    top.addStretch(1)

    panel.lbl_access_state = QLabel()
    panel.lbl_access_state.setObjectName("StatusReadout")
    top.addWidget(panel.lbl_access_state, 0, Qt.AlignmentFlag.AlignVCenter)
    sec.body.addLayout(top)

    sec.body.addWidget(divider())

    gauges = QHBoxLayout()
    gauges.setSpacing(8)

    lbl_spd = group_label(tr("common.speed"))
    panel.sld_speed = QSlider(Qt.Orientation.Horizontal)
    panel.sld_speed.setRange(0, 240)
    panel.sld_speed.setSingleStep(5)
    panel.sld_speed.setPageStep(20)
    panel.sld_speed.setValue(0)
    panel.sld_speed.setMinimumWidth(36)
    panel.sld_speed.sliderMoved.connect(panel._on_manual_gauge_moved)
    panel.sld_speed.valueChanged.connect(panel._update_gauge_labels)
    panel.lbl_spd_val = QLabel("0 " + tr("common.km_h"))
    panel.lbl_spd_val.setFont(mono_font(12, bold=True))
    panel.lbl_spd_val.setFixedWidth(
        panel.lbl_spd_val.fontMetrics().horizontalAdvance(tr("ui.cluster.controls.300_km_h")) + 4
    )
    panel.lbl_spd_val.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

    sep2 = vdivider()
    sep2.setFixedHeight(14)

    lbl_rpm = group_label(tr("ui.cluster.controls.rpm"))
    panel.sld_rpm = QSlider(Qt.Orientation.Horizontal)
    panel.sld_rpm.setRange(0, 7000)
    panel.sld_rpm.setSingleStep(100)
    panel.sld_rpm.setPageStep(500)
    panel.sld_rpm.setValue(800)
    panel.sld_rpm.setMinimumWidth(36)
    panel.sld_rpm.sliderMoved.connect(panel._on_manual_gauge_moved)
    panel.sld_rpm.valueChanged.connect(panel._update_gauge_labels)
    panel.lbl_rpm_val = QLabel("800 " + tr("common.rpm"))
    panel.lbl_rpm_val.setFont(mono_font(12, bold=True))
    panel.lbl_rpm_val.setFixedWidth(
        panel.lbl_rpm_val.fontMetrics().horizontalAdvance(tr("ui.cluster.controls.7000_rpm")) + 4
    )
    panel.lbl_rpm_val.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

    panel.btn_auto_sweep = button(tr("ui.cluster.controls.auto_sweep"), "Chip", slot=panel._on_auto_sweep_clicked)
    panel.btn_auto_sweep.setCheckable(True)
    panel.btn_auto_sweep.setChecked(True)
    panel.btn_auto_sweep.setCursor(Qt.CursorShape.PointingHandCursor)

    gauges.addWidget(lbl_spd)
    gauges.addWidget(panel.sld_speed, 1)
    gauges.addWidget(panel.lbl_spd_val)
    gauges.addWidget(sep2, 0, Qt.AlignmentFlag.AlignVCenter)
    gauges.addWidget(lbl_rpm)
    gauges.addWidget(panel.sld_rpm, 1)
    gauges.addWidget(panel.lbl_rpm_val)
    gauges.addWidget(panel.btn_auto_sweep)
    sec.body.addLayout(gauges)
    return sec


def build_mfl_pad(panel: ClusterCanPanel) -> QWidget:
    sec = compact_section(Section())
    sec.set_text(tr("ui.cluster.controls.wheel_buttons"))

    def mfl_btn(label: str, code: int, ev: int, kind: str = "", tip: str = "") -> QWidget:
        b = button(label, kind, slot=lambda c=code, e=ev, t=tip or label: panel._send_mfl(c, e, t))
        b.setCursor(Qt.CursorShape.PointingHandCursor)
        if tip:
            b.setToolTip(tip)
        panel._mfl_buttons.append(b)
        return b

    btn_assist = mfl_btn(
        tr("labels.can.fpke.assistants"),
        0x04,
        0x01,
        "Chip",
        tip=tr("ui.cluster.controls.driver_assistants_menu"),
    )
    sec.head.addWidget(btn_assist, 0, Qt.AlignmentFlag.AlignVCenter)

    well = QFrame()
    well.setObjectName("DpadWell")
    pad = QGridLayout(well)
    pad.setContentsMargins(6, 5, 6, 5)
    pad.setHorizontalSpacing(5)
    pad.setVerticalSpacing(4)

    btn_up = mfl_btn("▲", 0x06, 0x0F, tip=tr("ui.cluster.controls.up"))
    btn_back = mfl_btn(tr("common.back"), 0x01, 0x01)
    btn_ok = mfl_btn("OK", 0x07, 0x01)
    btn_menu = mfl_btn(tr("labels.can.fpke.menu"), 0x02, 0x01)
    btn_down = mfl_btn("▼", 0x06, 0x01, tip=tr("ui.cluster.controls.down"))

    pad.addWidget(btn_up, 0, 1)
    pad.addWidget(btn_back, 1, 0)
    pad.addWidget(btn_ok, 1, 1)
    pad.addWidget(btn_menu, 1, 2)
    pad.addWidget(btn_down, 2, 1)
    for col in range(3):
        pad.setColumnStretch(col, 1)
    sec.body.addWidget(well)
    sec.ensurePolished()
    sec.setFixedWidth(max(224, sec.minimumSizeHint().width()))
    return sec


def build_packet_sender(panel: ClusterCanPanel) -> QWidget:
    sec = compact_section(Section())
    sec.set_text(tr("ui.cluster.controls.can_packet"))

    panel.cmb_preset = QComboBox()
    panel.cmb_preset.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
    panel.cmb_preset.setMinimumContentsLength(10)
    for _key, cid, ext, hex_str, ru_lbl, en_lbl in FPKE_CAN_PRESETS:
        panel.cmb_preset.addItem(localized(ru_lbl, en_lbl), (cid, ext, hex_str))
    panel.cmb_preset.currentIndexChanged.connect(panel._on_preset_selected)
    sec.body.addSpacing(4)
    sec.body.addWidget(panel.cmb_preset)
    sec.body.addSpacing(4)

    send_row = QHBoxLayout()
    send_row.setSpacing(6)
    lbl_id = QLabel("ID")
    lbl_id.setFont(mono_font(11))
    set_tone(lbl_id, "muted")

    panel.ed_can_id = QLineEdit("3C0")
    panel.ed_can_id.setFont(mono_font(12))
    panel.ed_can_id.setFixedWidth(66)
    panel.ed_can_id.setPlaceholderText("ID")
    panel.ed_can_id.returnPressed.connect(panel._send_selected_packet)

    panel.ed_can_data = QLineEdit("00 00 03 00")
    panel.ed_can_data.setFont(mono_font(12))
    panel.ed_can_data.setMinimumWidth(64)
    panel.ed_can_data.setPlaceholderText("00 00 03 00")
    panel.ed_can_data.returnPressed.connect(panel._send_selected_packet)

    panel.btn_send_pkt = button(tr("common.send"), "PrimaryBtn", slot=panel._send_selected_packet)
    panel.btn_send_pkt.setCursor(Qt.CursorShape.PointingHandCursor)

    send_row.addWidget(lbl_id)
    send_row.addWidget(panel.ed_can_id)
    send_row.addWidget(panel.ed_can_data, 1)
    send_row.addWidget(panel.btn_send_pkt)
    sec.body.addLayout(send_row)
    if panel.via_gateway:
        lbl_gw_pkt = QLabel(
            tr("ui.cluster.controls.raw_komfort_can_frames_0x3c0_0x5bf_require")
        )
        lbl_gw_pkt.setObjectName("Hint")
        lbl_gw_pkt.setWordWrap(True)
        sec.body.addWidget(lbl_gw_pkt)
    sec.body.addStretch(1)

    panel._on_preset_selected(0)
    return sec


def build_procedures_section(panel: ClusterCanPanel) -> QWidget:
    sec = Section()
    sec.head.setContentsMargins(14, 8, 14, 2)
    sec.body.setContentsMargins(14, 6, 14, 12)
    sec.body.setSpacing(8)
    sec.set_text(tr("ui.cluster.controls.diagnostics_service"))

    deck_frame = QFrame()
    deck_frame.setObjectName("ProcDeck")
    deck = QHBoxLayout(deck_frame)
    deck.setContentsMargins(0, 0, 0, 0)
    deck.setSpacing(8)

    groups = (
        (
            tr("common.fault_codes"),
            (
                ("read_dtc", tr("common.read_3"), ""),
                ("clear_dtc", tr("common.clear"), "DangerBtn"),
            ),
        ),
        (
            tr("common.immobilizer"),
            (
                ("immo_status", tr("ui.cluster.controls.status"), ""),
                ("key_poll", tr("common.keys"), "GhostBtn"),
            ),
        ),
        (
            tr("common.service"),
            (
                (
                    "ensure_sl7" if panel.kombi_mode else "ensure_level8",
                    tr("ui.cluster.controls.level_sl_7") if panel.kombi_mode else tr("ui.cluster.controls.level_8"),
                    "",
                ),
                ("ecu_reset", tr("common.reset"), "DangerBtn"),
            ),
        ),
    )

    panel._proc_buttons.clear()
    extra_proc_buttons: list[QPushButton] = []
    for idx, (grp_title, actions) in enumerate(groups):
        if idx > 0:
            sep = vdivider()
            sep.setFixedHeight(42)
            deck.addWidget(sep, 0, Qt.AlignmentFlag.AlignVCenter)

        col = QVBoxLayout()
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(6)
        col.addWidget(group_label(grp_title))

        btn_row = QHBoxLayout()
        btn_row.setContentsMargins(0, 0, 0, 0)
        btn_row.setSpacing(5)
        for proc_id, btn_txt, btn_kind in actions:
            b = button(btn_txt, btn_kind, slot=lambda pid=proc_id, t=btn_txt: panel._run_proc(pid, t))
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            panel._proc_buttons.append(b)
            btn_row.addWidget(b)
        if idx == 0:
            b2_txt = tr("ui.cluster.controls.reset_b2000")
            b2 = button(b2_txt, "GhostBtn", slot=lambda pid="reset_b2000", t=b2_txt: panel._run_proc(pid, t))
            b2.setCursor(Qt.CursorShape.PointingHandCursor)
            b2.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            extra_proc_buttons.append(b2)
            btn_row.addWidget(b2)
        btn_row.addStretch(1)
        col.addLayout(btn_row)
        deck.addLayout(col, 1)
    panel._proc_buttons.extend(extra_proc_buttons)

    sec.body.addWidget(deck_frame)

    panel.strip_result = QFrame()
    panel.strip_result.setObjectName("ResultStrip")
    sl = QHBoxLayout(panel.strip_result)
    sl.setContentsMargins(10, 5, 10, 5)
    sl.setSpacing(8)
    panel.lbl_status = QLabel(panel._last_msg)
    panel.lbl_status.setWordWrap(True)
    panel.lbl_status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    panel.lbl_status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    set_tone(panel.lbl_status, panel._last_tone)
    sl.addWidget(panel.lbl_status, 1)

    panel.btn_dtc_details = button(tr("common.list"), "Chip", slot=panel.show_dtc_dialog)
    panel.btn_dtc_details.setCursor(Qt.CursorShape.PointingHandCursor)
    panel.btn_dtc_details.setVisible(bool(panel._last_dtcs))
    sl.addWidget(panel.btn_dtc_details, 0, Qt.AlignmentFlag.AlignVCenter)

    panel.strip_result.setVisible(bool(panel._last_msg))
    sec.make_collapsible(bool(panel._last_msg))
    return sec
