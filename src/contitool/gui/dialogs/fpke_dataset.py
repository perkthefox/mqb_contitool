"""Interactive FPK_E Fuel Tank Calibration editor dialog with live QPainter curve visualization."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFontMetrics, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QSpinBox,
    QTableWidget,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from contitool.core.fpke_dataset import clone_tank_slot_data
from contitool.gui import theme
from contitool.gui.theme import mono_font, set_tone, ui_font
from contitool.gui.widgets.page import Dialog, button, hint, status_readout
from contitool.i18n import tr

_SENSOR_COLORS: tuple[str, ...] = (
    theme.ACCENT_TEXT,  # Sensor 1
    theme.OK,  # Sensor 2
    theme.CAN,  # Sensor 3
    theme.WARN,  # Sensor 4
)


class FuelCurvePlotWidget(QWidget):
    """Lightweight antialiased dark-theme plot of Sensor Ohm→Liters curves and Gauge Display Curve."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._slot_data: dict[str, Any] | None = None
        self._highlight_sensor: int = 0
        self.setMinimumHeight(200)
        self.setMaximumHeight(230)

    def set_slot_data(self, slot_data: dict[str, Any] | None, *, highlight_sensor: int = 0) -> None:
        self._slot_data = slot_data
        self._highlight_sensor = highlight_sensor
        self.update()

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)

        # Card surface
        p.setPen(QPen(QColor(theme.BORDER), 1.0))
        p.setBrush(QColor(theme.BG_INPUT))
        p.drawRoundedRect(rect, 8.0, 8.0)

        if not self._slot_data:
            p.setPen(QColor(theme.TEXT_MUTED))
            p.setFont(ui_font(12))
            p.drawText(rect, Qt.AlignmentFlag.AlignCenter, tr("ui.fpke_dataset.plot_no_data"))
            p.end()
            return

        # Split into two side-by-side panels: left = Sensor Ohm -> Liters, right = Liters -> Gauge %
        gap = 12.0
        half_w = (rect.width() - gap) / 2.0
        left_rect = QRectF(rect.left() + 8.0, rect.top() + 8.0, max(60.0, half_w - 8.0), rect.height() - 16.0)
        right_rect = QRectF(left_rect.right() + gap, rect.top() + 8.0, max(60.0, half_w - 16.0), rect.height() - 16.0)

        self._paint_sensor_panel(p, left_rect)
        self._paint_display_panel(p, right_rect)
        p.end()

    def _paint_grid(
        self,
        p: QPainter,
        plot: QRectF,
        title: str,
        x_label: str,
        y_label: str,
        x_min: float,
        x_max: float,
        y_min: float,
        y_max: float,
    ) -> None:
        p.setFont(ui_font(11, bold=True))
        p.setPen(QColor(theme.TEXT_SECONDARY))
        p.drawText(QRectF(plot.left(), plot.top() - 20.0, plot.width(), 18.0), Qt.AlignmentFlag.AlignLeft, title)

        # Grid lines
        grid_pen = QPen(QColor(theme.BORDER_SUBTLE), 1.0)
        p.setPen(grid_pen)
        for i in range(5):
            fy = plot.bottom() - (i / 4.0) * plot.height()
            p.drawLine(QPointF(plot.left(), fy), QPointF(plot.right(), fy))
            fx = plot.left() + (i / 4.0) * plot.width()
            p.drawLine(QPointF(fx, plot.top()), QPointF(fx, plot.bottom()))

        # Axes border
        p.setPen(QPen(QColor(theme.BORDER_STRONG), 1.0))
        p.drawRect(plot)

        # Tick labels
        p.setFont(mono_font(9))
        p.setPen(QColor(theme.TEXT_MUTED))
        fm = QFontMetrics(p.font())
        for i in (0, 2, 4):
            val_y = y_min + (i / 4.0) * (y_max - y_min)
            fy = plot.bottom() - (i / 4.0) * plot.height()
            txt_y = f"{val_y:.0f}"
            p.drawText(
                QRectF(plot.left() - 36.0, fy - fm.height() / 2.0, 32.0, fm.height()),
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                txt_y,
            )
            val_x = x_min + (i / 4.0) * (x_max - x_min)
            fx = plot.left() + (i / 4.0) * plot.width()
            txt_x = f"{val_x:.0f}"
            p.drawText(
                QRectF(fx - 20.0, plot.bottom() + 2.0, 40.0, fm.height()),
                Qt.AlignmentFlag.AlignCenter,
                txt_x,
            )
        p.setFont(ui_font(9))
        p.drawText(
            QRectF(plot.left(), plot.bottom() + 13.0, plot.width(), 14.0),
            Qt.AlignmentFlag.AlignRight,
            f"{x_label} / {y_label}",
        )

    def _paint_sensor_panel(self, p: QPainter, area: QRectF) -> None:
        assert self._slot_data is not None
        plot = area.adjusted(38.0, 22.0, -8.0, -28.0)
        if plot.width() < 20 or plot.height() < 20:
            return

        sensors = self._slot_data.get("sensors") or []
        active_sensors = [s for s in sensors if s.get("active")]
        xs: list[float] = []
        ys: list[float] = []
        for s in active_sensors:
            xs.extend(float(v) for v in s["ohms"])
            ys.extend(float(v) for v in s["liters"])
        max_vol = float(self._slot_data.get("max_volume_l") or 0.0)
        x_min = 0.0
        x_max = max(max(xs, default=350.0), 100.0)
        y_min = min(min(ys, default=0.0), -5.0)
        y_max = max(max(ys, default=60.0), max_vol * 0.6, 10.0)
        if y_max <= y_min:
            y_max = y_min + 10.0

        self._paint_grid(
            p,
            plot,
            tr("ui.fpke_dataset.plot_sensor_title"),
            tr("ui.fpke_dataset.unit_ohm"),
            tr("ui.fpke_dataset.unit_l"),
            x_min,
            x_max,
            y_min,
            y_max,
        )

        def _pt(x: float, y: float) -> QPointF:
            px = plot.left() + ((x - x_min) / (x_max - x_min)) * plot.width()
            py = plot.bottom() - ((y - y_min) / (y_max - y_min)) * plot.height()
            return QPointF(px, py)

        # Zero-liter baseline
        if y_min < 0.0 < y_max:
            zpen = QPen(QColor(theme.FIELD_EDGE), 1.0, Qt.PenStyle.DashLine)
            p.setPen(zpen)
            zy = _pt(0.0, 0.0).y()
            p.drawLine(QPointF(plot.left(), zy), QPointF(plot.right(), zy))

        for s in active_sensors:
            idx = int(s["index"]) - 1
            col = QColor(_SENSOR_COLORS[idx % len(_SENSOR_COLORS)])
            is_hi = idx == self._highlight_sensor
            if not is_hi:
                col.setAlpha(155)
            path = QPainterPath()
            pts = [_pt(float(ox), float(ly)) for ox, ly in zip(s["ohms"], s["liters"])]
            if not pts:
                continue
            path.moveTo(pts[0])
            for pt in pts[1:]:
                path.lineTo(pt)
            p.setPen(QPen(col, 2.2 if is_hi else 1.4))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(path)
            p.setBrush(col)
            r = 3.2 if is_hi else 2.2
            for pt in pts:
                p.drawEllipse(pt, r, r)

        # Compact legend in top-right corner
        if active_sensors:
            p.setFont(mono_font(9))
            lx = plot.right() - 4.0
            ly = plot.top() + 11.0
            for s in reversed(active_sensors):
                idx = int(s["index"]) - 1
                lbl = f"S{s['index']}"
                w = QFontMetrics(p.font()).horizontalAdvance(lbl) + 12
                lx -= w
                p.setPen(QColor(_SENSOR_COLORS[idx % len(_SENSOR_COLORS)]))
                p.drawText(QPointF(lx + 6, ly), lbl)

    def _paint_display_panel(self, p: QPainter, area: QRectF) -> None:
        assert self._slot_data is not None
        plot = area.adjusted(38.0, 22.0, -8.0, -28.0)
        if plot.width() < 20 or plot.height() < 20:
            return

        dx = [float(v) for v in (self._slot_data.get("display_curve_liters") or [])]
        dy = [float(v) for v in (self._slot_data.get("display_curve_percent") or [])]
        max_vol = float(self._slot_data.get("max_volume_l") or 0.0)
        x_min = 0.0
        x_max = max(max(dx, default=60.0), max_vol, 10.0)
        y_min, y_max = 0.0, 105.0

        self._paint_grid(
            p,
            plot,
            tr("ui.fpke_dataset.plot_gauge_title"),
            tr("ui.fpke_dataset.unit_l"),
            "%",
            x_min,
            x_max,
            y_min,
            y_max,
        )

        def _pt(x: float, y: float) -> QPointF:
            px = plot.left() + ((x - x_min) / (x_max - x_min)) * plot.width()
            py = plot.bottom() - ((y - y_min) / (y_max - y_min)) * plot.height()
            return QPointF(px, py)

        # Draw 8 segment threshold vertical markers
        segs = self._slot_data.get("segment_thresholds_l") or []
        seg_pen = QPen(QColor(theme.WARN), 1.0, Qt.PenStyle.DotLine)
        seg_pen.setColor(QColor(238, 193, 111, 120))
        p.setPen(seg_pen)
        for sv in segs:
            if 0.0 < float(sv) <= x_max:
                sx = _pt(float(sv), 0.0).x()
                p.drawLine(QPointF(sx, plot.top()), QPointF(sx, plot.bottom()))

        # Draw display curve
        if dx and dy and len(dx) == len(dy):
            col = QColor(theme.CAN)
            pts = [_pt(x, max(0.0, min(105.0, y))) for x, y in zip(dx, dy)]
            path = QPainterPath()
            path.moveTo(pts[0])
            for pt in pts[1:]:
                path.lineTo(pt)
            p.setPen(QPen(col, 2.0))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(path)
            p.setBrush(col)
            for pt in pts:
                p.drawEllipse(pt, 2.8, 2.8)


class FpkeFuelTankDialog(Dialog):
    """Interactive multi-slot editor for FPK_E fuel tank calibration records (`EEL 0x0E..0x1D` / `0x0F..0x1E`)."""

    def __init__(
        self,
        parent: QWidget | None,
        dataset_info: dict[str, Any],
        *,
        initial_slot: int | None = None,
    ) -> None:
        super().__init__(
            parent,
            tr("ui.fpke_dataset.tank_dialog_title"),
            tr("ui.fpke_dataset.tank_dialog_subtitle"),
            width=880,
        )
        self._info = dataset_info
        self._loading = False
        self._orig_slots: dict[int, dict[str, Any]] = {
            int(s["slot"]): clone_tank_slot_data(s) for s in (dataset_info.get("slots") or [])
        }
        self._work_slots: dict[int, dict[str, Any]] = {
            k: clone_tank_slot_data(v) for k, v in self._orig_slots.items()
        }
        self._slot_order: list[int] = sorted(self._work_slots.keys())
        self._orig_active_slot: int | None = dataset_info.get("active_tank_slot")
        self._cur_slot: int = (
            initial_slot
            if (initial_slot is not None and initial_slot in self._work_slots)
            else (
                self._orig_active_slot
                if (self._orig_active_slot in self._work_slots)
                else (self._slot_order[0] if self._slot_order else 0)
            )
        )
        self._cur_sensor_idx: int = 0

        self.result_edits: dict[int, dict[str, Any]] = {}
        self.result_active_slot: int | None = None

        self._build_ui()
        self._load_slot_into_ui(self._cur_slot)

    def _slot_label(self, slot_k: int) -> str:
        s = self._work_slots[slot_k]
        e_id, o_id = s.get("even_eel_id"), s.get("odd_eel_id")
        eel_txt = f"0x{e_id:02X}/0x{o_id:02X}" if (e_id is not None and o_id is not None) else ""
        active_mark = f" ★ {tr('ui.fpke_dataset.badge_active')}" if slot_k == self._orig_active_slot else ""
        if s.get("populated"):
            return tr(
                "ui.fpke_dataset.slot_combo_item_populated",
                slot=slot_k,
                eel=eel_txt,
                max_l=f"{s['max_volume_l']:.1f}",
                sensors=s["active_sensor_count"],
                active=active_mark,
            )
        return tr("ui.fpke_dataset.slot_combo_item_empty", slot=slot_k, eel=eel_txt, active=active_mark)

    def _build_ui(self) -> None:
        # Top slot selector & copy controls
        top_row = QHBoxLayout()
        top_row.setSpacing(10)
        lbl_slot = QLabel(tr("ui.fpke_dataset.label_tank_slot"))
        lbl_slot.setObjectName("FieldKey")
        self.cmb_slot = QComboBox()
        self.cmb_slot.setMinimumWidth(340)
        for k in self._slot_order:
            self.cmb_slot.addItem(self._slot_label(k), k)
        self.cmb_slot.currentIndexChanged.connect(self._on_slot_changed)

        self.cmb_copy_src = QComboBox()
        self.cmb_copy_src.setMinimumWidth(140)
        for k in self._slot_order:
            self.cmb_copy_src.addItem(tr("ui.fpke_dataset.slot_short", slot=k), k)
        self.btn_copy_from = button(tr("ui.fpke_dataset.btn_copy_from_slot"), "InlineBtn", slot=self._copy_from_slot)

        self.chk_make_active = QCheckBox(tr("ui.fpke_dataset.chk_set_slot_active"))
        self.chk_make_active.setEnabled(bool((self._info.get("layout") or {}).get("family_supported")))

        top_row.addWidget(lbl_slot)
        top_row.addWidget(self.cmb_slot, 1)
        top_row.addWidget(self.cmb_copy_src)
        top_row.addWidget(self.btn_copy_from)
        self.body.addLayout(top_row)
        self.body.addWidget(self.chk_make_active)

        # Live plot
        self.plot = FuelCurvePlotWidget()
        self.body.addWidget(self.plot)

        # Key volume & threshold strip
        vol_frame = QFrame()
        vol_frame.setObjectName("MetaStrip")
        vgrid = QGridLayout(vol_frame)
        vgrid.setContentsMargins(12, 10, 12, 10)
        vgrid.setHorizontalSpacing(14)
        vgrid.setVerticalSpacing(6)

        def _make_vol_spin(max_val: float, step: float = 0.5) -> QDoubleSpinBox:
            sp = QDoubleSpinBox()
            sp.setDecimals(1)
            sp.setSingleStep(step)
            sp.setRange(0.0, max_val)
            sp.setSuffix(f" {tr('ui.fpke_dataset.unit_l')}")
            sp.valueChanged.connect(self._on_volume_field_changed)
            return sp

        self.sp_max_vol = _make_vol_spin(250.0, 0.5)
        self.sp_full_thresh = _make_vol_spin(250.0, 0.5)
        self.sp_reserve_warn = _make_vol_spin(25.5, 0.5)
        self.sp_range_dead = _make_vol_spin(25.5, 0.2)

        vgrid.addWidget(self._field_key(tr("ui.fpke_dataset.field_max_volume")), 0, 0)
        vgrid.addWidget(self.sp_max_vol, 0, 1)
        vgrid.addWidget(self._field_key(tr("ui.fpke_dataset.field_full_threshold")), 0, 2)
        vgrid.addWidget(self.sp_full_thresh, 0, 3)
        vgrid.addWidget(self._field_key(tr("ui.fpke_dataset.field_reserve_warning")), 1, 0)
        vgrid.addWidget(self.sp_reserve_warn, 1, 1)
        vgrid.addWidget(self._field_key(tr("ui.fpke_dataset.field_range_dead_offset")), 1, 2)
        vgrid.addWidget(self.sp_range_dead, 1, 3)
        self.body.addWidget(vol_frame)

        # Tabbed editors: Sensors vs Gauge Display & Segments
        self.tabs = QTabWidget()

        # Tab 1: Sensor Ohm <-> Liters
        tab_sensors = QWidget()
        s_lay = QVBoxLayout(tab_sensors)
        s_lay.setContentsMargins(10, 10, 10, 10)
        s_lay.setSpacing(8)

        s_bar = QHBoxLayout()
        s_bar.setSpacing(8)
        s_bar.addWidget(self._field_key(tr("ui.fpke_dataset.label_sensor")))
        self.cmb_sensor = QComboBox()
        for i in range(4):
            self.cmb_sensor.addItem(tr("ui.fpke_dataset.sensor_n", num=i + 1), i)
        self.cmb_sensor.currentIndexChanged.connect(self._on_sensor_changed)
        self.lbl_sensor_state = status_readout("", "muted")
        self.btn_zero_sensor = button(tr("ui.fpke_dataset.btn_disable_sensor"), "InlineBtn", slot=self._disable_current_sensor)
        s_bar.addWidget(self.cmb_sensor)
        s_bar.addWidget(self.lbl_sensor_state)
        s_bar.addStretch(1)
        s_bar.addWidget(self.btn_zero_sensor)
        s_lay.addLayout(s_bar)

        self.tbl_sensor = QTableWidget(10, 3)
        self.tbl_sensor.setHorizontalHeaderLabels(
            [
                tr("ui.fpke_dataset.col_point"),
                tr("ui.fpke_dataset.col_resistance_ohm"),
                tr("ui.fpke_dataset.col_volume_l"),
            ]
        )
        self.tbl_sensor.verticalHeader().setVisible(False)
        self.tbl_sensor.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.tbl_sensor.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.tbl_sensor.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.tbl_sensor.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.tbl_sensor.setMinimumHeight(250)
        self._sensor_ohm_spins: list[QSpinBox] = []
        self._sensor_vol_spins: list[QDoubleSpinBox] = []
        for row_i in range(10):
            lbl = QLabel(f"#{row_i + 1}")
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            lbl.setFont(mono_font(11))
            self.tbl_sensor.setCellWidget(row_i, 0, lbl)

            sp_ohm = QSpinBox()
            sp_ohm.setRange(0, 2000)
            sp_ohm.setSuffix(f" {tr('ui.fpke_dataset.unit_ohm')}")
            sp_ohm.valueChanged.connect(self._on_sensor_table_changed)
            self._sensor_ohm_spins.append(sp_ohm)
            self.tbl_sensor.setCellWidget(row_i, 1, sp_ohm)

            sp_lit = QDoubleSpinBox()
            sp_lit.setDecimals(1)
            sp_lit.setSingleStep(0.5)
            sp_lit.setRange(-12.8, 250.0)
            sp_lit.setSuffix(f" {tr('ui.fpke_dataset.unit_l')}")
            sp_lit.valueChanged.connect(self._on_sensor_table_changed)
            self._sensor_vol_spins.append(sp_lit)
            self.tbl_sensor.setCellWidget(row_i, 2, sp_lit)
            self.tbl_sensor.setRowHeight(row_i, 26)
        s_lay.addWidget(self.tbl_sensor)
        s_lay.addWidget(hint(tr("ui.fpke_dataset.sensor_hint")))
        self.tabs.addTab(tab_sensors, tr("ui.fpke_dataset.tab_sensors"))

        # Tab 2: 8-Segment Bars & Display Curve
        tab_gauge = QWidget()
        g_lay = QVBoxLayout(tab_gauge)
        g_lay.setContentsMargins(10, 10, 10, 10)
        g_lay.setSpacing(8)

        g_top = QHBoxLayout()
        g_top.addWidget(hint(tr("ui.fpke_dataset.gauge_hint")), 1)
        self.btn_rescale_gauge = button(
            tr("ui.fpke_dataset.btn_scale_gauge_to_max"),
            "InlineBtn",
            slot=self._rescale_gauge_to_max,
        )
        g_top.addWidget(self.btn_rescale_gauge)
        g_lay.addLayout(g_top)

        tables_row = QHBoxLayout()
        tables_row.setSpacing(12)

        # 8-bar segments table
        self.tbl_bars = QTableWidget(8, 3)
        self.tbl_bars.setHorizontalHeaderLabels(
            [
                tr("ui.fpke_dataset.col_bar"),
                tr("ui.fpke_dataset.col_threshold_l"),
                tr("ui.fpke_dataset.col_hysteresis_l"),
            ]
        )
        self.tbl_bars.verticalHeader().setVisible(False)
        self.tbl_bars.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.tbl_bars.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.tbl_bars.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.tbl_bars.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.tbl_bars.setMinimumHeight(230)
        self._bar_thresh_spins: list[QDoubleSpinBox] = []
        self._bar_hyst_spins: list[QDoubleSpinBox] = []
        for i in range(8):
            lbl = QLabel(f"#{i + 1}")
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            lbl.setFont(mono_font(11))
            self.tbl_bars.setCellWidget(i, 0, lbl)

            sp_t = QDoubleSpinBox()
            sp_t.setDecimals(3)
            sp_t.setSingleStep(0.5)
            sp_t.setRange(0.0, 250.0)
            sp_t.valueChanged.connect(self._on_gauge_table_changed)
            self._bar_thresh_spins.append(sp_t)
            self.tbl_bars.setCellWidget(i, 1, sp_t)

            sp_h = QDoubleSpinBox()
            sp_h.setDecimals(3)
            sp_h.setSingleStep(0.125)
            sp_h.setRange(0.0, 31.875)
            sp_h.valueChanged.connect(self._on_gauge_table_changed)
            self._bar_hyst_spins.append(sp_h)
            self.tbl_bars.setCellWidget(i, 2, sp_h)
            self.tbl_bars.setRowHeight(i, 26)
        tables_row.addWidget(self.tbl_bars, 1)

        # 10-point display curve table
        self.tbl_disp = QTableWidget(10, 3)
        self.tbl_disp.setHorizontalHeaderLabels(
            [
                tr("ui.fpke_dataset.col_point"),
                tr("ui.fpke_dataset.col_volume_l"),
                tr("ui.fpke_dataset.col_gauge_pct"),
            ]
        )
        self.tbl_disp.verticalHeader().setVisible(False)
        self.tbl_disp.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.tbl_disp.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.tbl_disp.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.tbl_disp.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.tbl_disp.setMinimumHeight(230)
        self._disp_x_spins: list[QDoubleSpinBox] = []
        self._disp_y_spins: list[QDoubleSpinBox] = []
        for i in range(10):
            lbl = QLabel(f"#{i + 1}")
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            lbl.setFont(mono_font(11))
            self.tbl_disp.setCellWidget(i, 0, lbl)

            sp_x = QDoubleSpinBox()
            sp_x.setDecimals(1)
            sp_x.setSingleStep(1.0)
            sp_x.setRange(0.0, 250.0)
            sp_x.valueChanged.connect(self._on_gauge_table_changed)
            self._disp_x_spins.append(sp_x)
            self.tbl_disp.setCellWidget(i, 1, sp_x)

            sp_y = QDoubleSpinBox()
            sp_y.setDecimals(1)
            sp_y.setSingleStep(5.0)
            sp_y.setRange(0.0, 120.0)
            sp_y.setSuffix(" %")
            sp_y.valueChanged.connect(self._on_gauge_table_changed)
            self._disp_y_spins.append(sp_y)
            self.tbl_disp.setCellWidget(i, 2, sp_y)
            self.tbl_disp.setRowHeight(i, 26)
        tables_row.addWidget(self.tbl_disp, 1)

        g_lay.addLayout(tables_row)
        self.tabs.addTab(tab_gauge, tr("ui.fpke_dataset.tab_gauge"))
        self.body.addWidget(self.tabs)

        self.btn_reset_slot = button(tr("ui.fpke_dataset.btn_reset_slot"), "GhostBtn", slot=self._reset_current_slot)
        self.btn_apply = button(tr("ui.fpke_dataset.btn_apply_changes"), "PrimaryBtn", slot=self._accept_changes)
        self.finish(self.btn_reset_slot, ok=self.btn_apply)

    @staticmethod
    def _field_key(text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setObjectName("FieldKey")
        return lbl

    def _load_slot_into_ui(self, slot_k: int) -> None:
        if slot_k not in self._work_slots:
            return
        self._loading = True
        try:
            self._cur_slot = slot_k
            idx = self.cmb_slot.findData(slot_k)
            if idx != -1 and self.cmb_slot.currentIndex() != idx:
                self.cmb_slot.setCurrentIndex(idx)
            s = self._work_slots[slot_k]
            self.sp_max_vol.setValue(float(s["max_volume_l"]))
            self.sp_full_thresh.setValue(float(s["full_threshold_l"]))
            self.sp_reserve_warn.setValue(float(s["reserve_warning_l"]))
            self.sp_range_dead.setValue(float(s["range_dead_offset_l"]))

            for i in range(8):
                self._bar_thresh_spins[i].setValue(float(s["segment_thresholds_l"][i]))
                self._bar_hyst_spins[i].setValue(float(s["segment_hysteresis_l"][i]))
            for i in range(10):
                self._disp_x_spins[i].setValue(float(s["display_curve_liters"][i]))
                self._disp_y_spins[i].setValue(float(s["display_curve_percent"][i]))

            self.chk_make_active.setChecked(slot_k == (self.result_active_slot if self.result_active_slot is not None else self._orig_active_slot))
            self._load_sensor_into_ui(self._cur_sensor_idx)
        finally:
            self._loading = False
        self.plot.set_slot_data(self._work_slots[slot_k], highlight_sensor=self._cur_sensor_idx)

    def _load_sensor_into_ui(self, sensor_idx: int) -> None:
        self._cur_sensor_idx = sensor_idx
        s = self._work_slots[self._cur_slot]
        sdata = s["sensors"][sensor_idx]
        prev_loading = self._loading
        self._loading = True
        try:
            for i in range(10):
                self._sensor_ohm_spins[i].setValue(int(sdata["ohms"][i]))
                self._sensor_vol_spins[i].setValue(float(sdata["liters"][i]))
            if sdata["active"]:
                self.lbl_sensor_state.setText(tr("ui.fpke_dataset.sensor_active"))
                set_tone(self.lbl_sensor_state, "ok")
                self.lbl_sensor_state.show()
            else:
                self.lbl_sensor_state.setText(tr("ui.fpke_dataset.sensor_inactive"))
                set_tone(self.lbl_sensor_state, "muted")
                self.lbl_sensor_state.show()
        finally:
            self._loading = prev_loading
        self.plot.set_slot_data(s, highlight_sensor=sensor_idx)

    def _refresh_slot_combo_text(self, slot_k: int) -> None:
        s = self._work_slots[slot_k]
        s["active_sensor_count"] = sum(1 for sn in s["sensors"] if sn["active"])
        s["populated"] = s["max_volume_l"] > 0.0 or s["active_sensor_count"] > 0
        idx = self.cmb_slot.findData(slot_k)
        if idx != -1:
            self.cmb_slot.setItemText(idx, self._slot_label(slot_k))

    def _on_slot_changed(self, _index: int) -> None:
        if self._loading:
            return
        slot_k = self.cmb_slot.currentData()
        if slot_k is not None:
            self._load_slot_into_ui(int(slot_k))

    def _on_sensor_changed(self, _index: int) -> None:
        if self._loading:
            return
        s_idx = self.cmb_sensor.currentData()
        if s_idx is not None:
            self._load_sensor_into_ui(int(s_idx))

    def _on_volume_field_changed(self) -> None:
        if self._loading:
            return
        s = self._work_slots[self._cur_slot]
        s["max_volume_l"] = round(self.sp_max_vol.value(), 1)
        s["full_threshold_l"] = round(self.sp_full_thresh.value(), 1)
        s["reserve_warning_l"] = round(self.sp_reserve_warn.value(), 1)
        s["range_dead_offset_l"] = round(self.sp_range_dead.value(), 1)
        self._refresh_slot_combo_text(self._cur_slot)
        self.plot.set_slot_data(s, highlight_sensor=self._cur_sensor_idx)

    def _on_sensor_table_changed(self) -> None:
        if self._loading:
            return
        s = self._work_slots[self._cur_slot]
        sdata = s["sensors"][self._cur_sensor_idx]
        sdata["ohms"] = [sp.value() for sp in self._sensor_ohm_spins]
        sdata["liters"] = [round(sp.value(), 1) for sp in self._sensor_vol_spins]
        sdata["active"] = any(x != 0 for x in sdata["ohms"]) or any(abs(y) > 1e-6 for y in sdata["liters"])
        self.lbl_sensor_state.setText(
            tr("ui.fpke_dataset.sensor_active") if sdata["active"] else tr("ui.fpke_dataset.sensor_inactive")
        )
        set_tone(self.lbl_sensor_state, "ok" if sdata["active"] else "muted")
        self._refresh_slot_combo_text(self._cur_slot)
        self.plot.set_slot_data(s, highlight_sensor=self._cur_sensor_idx)

    def _on_gauge_table_changed(self) -> None:
        if self._loading:
            return
        s = self._work_slots[self._cur_slot]
        s["segment_thresholds_l"] = [round(sp.value(), 3) for sp in self._bar_thresh_spins]
        s["segment_hysteresis_l"] = [round(sp.value(), 3) for sp in self._bar_hyst_spins]
        s["display_curve_liters"] = [round(sp.value(), 1) for sp in self._disp_x_spins]
        s["display_curve_percent"] = [round(sp.value(), 1) for sp in self._disp_y_spins]
        s["display_curve_y"] = [int(round(pct * 10.0)) + 120 for pct in s["display_curve_percent"]]
        self.plot.set_slot_data(s, highlight_sensor=self._cur_sensor_idx)

    def _disable_current_sensor(self) -> None:
        s = self._work_slots[self._cur_slot]
        sdata = s["sensors"][self._cur_sensor_idx]
        sdata["ohms"] = [0] * 10
        sdata["liters"] = [0.0] * 10
        sdata["active"] = False
        self._load_sensor_into_ui(self._cur_sensor_idx)
        self._refresh_slot_combo_text(self._cur_slot)

    def _copy_from_slot(self) -> None:
        src_k = self.cmb_copy_src.currentData()
        if src_k is None or int(src_k) == self._cur_slot:
            return
        src = clone_tank_slot_data(self._work_slots[int(src_k)])
        dst = self._work_slots[self._cur_slot]
        src["slot"] = self._cur_slot
        src["even_eel_id"] = dst.get("even_eel_id")
        src["odd_eel_id"] = dst.get("odd_eel_id")
        src["is_active"] = dst.get("is_active", False)
        src["is_allowed"] = dst.get("is_allowed", True)
        self._work_slots[self._cur_slot] = src
        self._load_slot_into_ui(self._cur_slot)
        self._refresh_slot_combo_text(self._cur_slot)

    def _rescale_gauge_to_max(self) -> None:
        """Proportionally scale the 8 segment thresholds and display curve X points to match current Max Volume."""
        s = self._work_slots[self._cur_slot]
        new_max = float(s["max_volume_l"])
        if new_max <= 0.0:
            return
        # Determine reference old max from display_curve_liters[6] or segment[7] or orig max
        old_max = float(self._orig_slots[self._cur_slot].get("max_volume_l") or 0.0)
        if old_max <= 0.0:
            old_max = max(float(s["display_curve_liters"][6]), float(s["segment_thresholds_l"][7]), 1.0)
        if old_max <= 0.0:
            return
        ratio = new_max / old_max
        # Scale segments (quantized to 1/8 L) while keeping bar #1 reserve at least ~4.0-6.0 L if previously non-zero
        orig_segs = self._orig_slots[self._cur_slot]["segment_thresholds_l"]
        base_segs = orig_segs if any(v > 0 for v in orig_segs) else s["segment_thresholds_l"]
        if any(v > 0 for v in base_segs):
            s["segment_thresholds_l"] = [
                round(round(float(v) * ratio * 8.0) / 8.0, 3) for v in base_segs
            ]
        else:
            # Uniform 8-bar fallback
            s["segment_thresholds_l"] = [
                round(round((new_max * (i + 1) / 8.0) * 8.0) / 8.0, 3) for i in range(8)
            ]
        orig_dx = self._orig_slots[self._cur_slot]["display_curve_liters"]
        base_dx = orig_dx if any(v > 0 for v in orig_dx) else s["display_curve_liters"]
        if any(v > 0 for v in base_dx):
            s["display_curve_liters"] = [round(float(v) * ratio, 1) for v in base_dx]
        else:
            fracs = (0.0, 0.06, 0.17, 0.30, 0.55, 0.80, 1.0, 1.06, 1.06, 1.06)
            s["display_curve_liters"] = [round(new_max * f, 1) for f in fracs]
        self._load_slot_into_ui(self._cur_slot)

    def _reset_current_slot(self) -> None:
        self._work_slots[self._cur_slot] = clone_tank_slot_data(self._orig_slots[self._cur_slot])
        self._load_slot_into_ui(self._cur_slot)
        self._refresh_slot_combo_text(self._cur_slot)

    def _accept_changes(self) -> None:
        # Collect only slots that actually changed vs original
        edits: dict[int, dict[str, Any]] = {}
        for k in self._slot_order:
            if self._work_slots[k] != self._orig_slots[k]:
                # Sanity check: warn if any active sensor has non-monotonic resistance values
                for sdata in self._work_slots[k]["sensors"]:
                    if sdata["active"]:
                        ohms = sdata["ohms"]
                        if any(ohms[i] > ohms[i + 1] for i in range(9)):
                            ans = QMessageBox.question(
                                self,
                                tr("ui.fpke_dataset.non_monotonic_title"),
                                tr(
                                    "ui.fpke_dataset.non_monotonic_warning",
                                    slot=k,
                                    sensor=sdata["index"],
                                ),
                                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                QMessageBox.StandardButton.No,
                            )
                            if ans != QMessageBox.StandardButton.Yes:
                                return
                            break
                edits[k] = clone_tank_slot_data(self._work_slots[k])
        self.result_edits = edits
        if self.chk_make_active.isEnabled() and self.chk_make_active.isChecked():
            if self._cur_slot != self._orig_active_slot:
                self.result_active_slot = self._cur_slot
        self.accept()
