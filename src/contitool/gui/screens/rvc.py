"""Workspace of the `6C` rear view camera: opened by a read that saves both calibration blocks, then angles and faults."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDoubleSpinBox,
    QFileDialog,
    QGridLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool.can.rvc import (
    RVC_GATEWAY_CHANNEL,
    can_rvc_calibrate,
    can_rvc_clear_faults,
    can_rvc_dump,
    can_rvc_read_dataset,
    can_rvc_status,
    can_rvc_write_dataset,
    rvc_dataset_write_enabled,
    rvc_load_report,
)
from contitool.core.dtc import describe_rvc, group, status_text
from contitool.core.rvc import RVC_MAX_ANGLE, RVC_TYPICAL_ANGLES, RVC_TYPICAL_CARS
from contitool.core.rvc_dataset import (
    RvcDataset,
    rvc_dataset_file,
    rvc_dataset_info,
    rvc_dataset_problems,
    rvc_parse_dataset_file,
    rvc_save_dataset,
)
from contitool.gui.connection import CanConnection, ensure_ready
from contitool.gui.dialogs.rvc_dataset import RvcDatasetDialog
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.commands import CommandMenu
from contitool.gui.widgets.fields import ledger_row, metric_strip
from contitool.gui.widgets.page import Callout, Section, button, clear_layout, hint, row, run_dialog, set_pill
from contitool.gui.widgets.unit_screen import UnitScreen
from contitool.gui.worker import OperationRunner
from contitool.gui.workspace import _remember_recent
from contitool.i18n import subscribe_lang_change, tr
from contitool.storage import new_session, unit_name

ANGLES = ("alpha", "beta", "gamma")
RVC_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("main", ("angles", "dataset", "block")),
    ("service", ("dtc",)),
)
_NO_HEIGHT = 299  # below the allowed range: take the height from the dataset


class RvcScreen(UnitScreen):
    changed = Signal()
    open_terminal_requested = Signal(str)
    note = Signal(str)

    def __init__(self, conn: CanConnection, runner: OperationRunner, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.conn, self.runner = conn, runner
        self._key = "angles"
        self._can_buttons: list[tuple[QPushButton, bool]] = []
        self._reset()
        self._build_workspace("6C", RVC_GROUPS, self._workspace_actions())
        self.conn.changed.connect(self._sync)
        self.runner.busy_changed.connect(lambda _busy: self._sync())
        self._unsub = subscribe_lang_change(lambda _l: _qt_valid(self) and self.refresh())
        self.destroyed.connect(lambda *_a, u=self._unsub: u())
        self.select("angles")
        self.refresh()

    # state ──
    def _reset(self) -> None:
        self._is_open = False
        self._offline = False
        self._via_gateway = False
        self._gateway_channel = RVC_GATEWAY_CHANNEL
        self._memory = False  # the way to the camera carries XCP, and its addresses are known
        self._dump = False  # a rear view camera reached over XCP, also with unknown software
        self.report: dict[str, Any] = {}
        self.folder: Path | None = None
        self.fazit = ""
        self.angles: tuple[float, float, float] = (0.0, 0.0, 0.0)
        self.height_mm: float | None = None
        self.also_clear = True
        self._model = ""
        self.dataset: RvcDataset | None = None  # read from the camera
        self.dataset_file: RvcDataset | None = None  # opened from a file
        self._dataset_name = ""

    @property
    def is_open(self) -> bool:
        return self._is_open

    @property
    def part_number(self) -> str:
        return str((self.report.get("camera") or {}).get("part") or "6C")

    @property
    def status(self) -> dict[str, Any]:
        return self.report.get("status") or {}

    @property
    def banks(self) -> list[dict[str, Any]]:
        return self.report.get("banks") or []

    def open_from_read(
        self,
        report: dict[str, Any],
        folder: Path,
        *,
        via_gateway: bool,
        gateway_channel: int,
        memory: bool,
        dump: bool = False,
        fazit: str = "",
    ) -> None:
        self._reset()
        self._is_open = True
        self.report, self.folder, self.fazit = report, folder, fazit
        self._via_gateway, self._gateway_channel, self._memory = via_gateway, gateway_channel, memory
        self._dump = dump
        self._opened()

    def open_offline(self, folder: Path) -> None:
        report = rvc_load_report(folder)
        self._reset()
        self._is_open = self._offline = True
        self.report, self.folder = report, folder
        self._opened()

    def _opened(self) -> None:
        self.angles = self._read_angles(self.report) or self.angles
        self.select("angles")
        self.refresh()
        self.changed.emit()

    def close_rvc(self) -> None:
        self._reset()
        self.refresh()
        self.changed.emit()

    @staticmethod
    def _read_angles(report: dict[str, Any]) -> tuple[float, float, float] | None:
        """Angles of a finished calibration. A failed one stores its angles too: those must not be used."""
        result = report.get("result")
        if not result or not (report.get("status") or {}).get("calibrated"):
            return None
        alpha, beta, gamma = (float(result[name]) for name in ANGLES)
        return (alpha, beta, gamma) if all(abs(v) <= RVC_MAX_ANGLE for v in (alpha, beta, gamma)) else None

    def _can_enabled(self) -> bool:
        return bool(not self._offline and self.conn.ready and not self.conn.busy_reason() and not self.runner.is_busy)

    def _write_enabled(self) -> bool:
        return self._can_enabled() and self._memory and bool(self.banks)  # never without a saved backup

    def _dump_enabled(self) -> bool:
        return self._can_enabled() and self._dump

    def _dataset_write_enabled(self) -> bool:
        return self._write_enabled() and rvc_dataset_write_enabled() and self._dataset_fits()

    # frame ──
    def _workspace_actions(self) -> CommandMenu:
        return self._device_commands(
            self.action_read_status, self.action_export_json, lambda: self.open_terminal_requested.emit("rvc")
        )

    def select(self, key: str) -> None:
        if key in self._nav_items:
            self.nav.setCurrentItem(self._nav_items[key])

    def refresh(self) -> None:
        self._refresh_identity()
        self._refresh_nav()
        self._render_page()

    def _sync(self) -> None:
        if not self._is_open or not _qt_valid(self):
            return
        self._refresh_identity()
        self._can_buttons = [(b, w) for b, w in self._can_buttons if _qt_valid(b)]
        if self._key == "block" and _qt_valid(self.btn_dump):
            self.btn_dump.setEnabled(self._dump_enabled())
        if self._key == "dataset" and _qt_valid(self.btn_dataset_write):
            self.btn_dataset_write.setEnabled(self._dataset_write_enabled())
        for btn, writes in self._can_buttons:
            btn.setEnabled(self._write_enabled() if writes else self._can_enabled())

    def _can_btn(self, text: str, slot: Any, name: str = "", *, writes: bool = True) -> QPushButton:
        btn = button(text, name, slot=slot)
        self._can_buttons.append((btn, writes))
        btn.setEnabled(self._write_enabled() if writes else self._can_enabled())
        return btn

    def _refresh_identity(self) -> None:
        camera = self.report.get("camera") or {}
        self.lbl_pn.setText(self.part_number)
        self.lbl_sys.set_path(tr("labels.targets.rear_camera"))
        if self._offline:
            self.pill_source.setText(tr("ui.rear_camera.from_folder"))
            set_tone(self.pill_source, "muted")
        elif not self._memory:
            self.pill_source.setText(tr("common.direct_can_uds_only") if not self._via_gateway else tr("can.ecus.via_gateway_uds_only"))
            set_tone(self.pill_source, "warn")
        elif self._via_gateway:
            self.pill_source.setText(tr("can.ecus.via_j533_gateway_ram_bridge_ch_ch", ch=self._gateway_channel))
            set_tone(self.pill_source, "ok")
        else:
            self.pill_source.setText(tr("common.direct_can"))
            set_tone(self.pill_source, "info")
        self.lbl_folder.set_path(str(self.folder or ""))
        self.btn_poll_top.setText(tr("ui.rear_camera.read_status"))
        self.btn_poll_top.setEnabled(self._can_enabled())
        self.btn_export_top.setText(tr("common.save_data_as_json"))
        self.btn_export_top.setEnabled(bool(self.report))
        self.btn_term_top.setText(tr("common.open_can_terminal"))
        self.btn_term_top.setEnabled(not self.runner.is_busy)
        self.btn_close_top.setEnabled(not self.runner.is_busy)
        fields = [(tr("common.software"), str(camera.get("sw") or "—")), ("CAN / XCP", "0x769 · 0x1BFF4E00")]
        if self.fazit:
            fields.append(("FAZIT", self.fazit))
        self._set_passport(fields if self._is_open else ())

    @staticmethod
    def _nav_title(key: str) -> str:
        return {
            "angles": tr("ui.rear_camera.angles"),
            "dataset": tr("ui.rear_camera.dataset"),
            "block": tr("ui.rear_camera.backup"),
            "dtc": tr("common.fault_codes_dtc"),
        }[key]

    def _refresh_nav(self) -> None:
        self._group_labels["main"].setText(tr("common.main"))
        self._group_labels["service"].setText(tr("common.service"))
        for key, entry in self.nav_rows.items():
            entry.lbl_name.setText(self._nav_title(key))
            entry.set_active(key == self._key)
        status = self.status
        good = bool(status.get("calibrated"))
        state = tr("ui.rear_camera.calibrated" if good else "ui.rear_camera.not_calibrated") if status else "—"
        tone = ("ok" if good else "err") if status else "muted"
        set_pill(self.nav_rows["angles"].pill, state, tone)
        read = self.dataset
        set_pill(self.nav_rows["dataset"].pill, read.project or "—" if read else tr("common.not_read"), "ok" if read else "muted")
        saved = bool(self.banks)
        set_pill(self.nav_rows["block"].pill, tr("common.saved" if saved else "common.not_read"), "ok" if saved else "muted")
        dtcs = self._faults()
        set_pill(self.nav_rows["dtc"].pill, "—" if dtcs is None else str(len(dtcs)), "muted" if dtcs is None else "warn" if dtcs else "ok")
        self.ledger_title.setText(tr("ui.rear_camera.data"))
        clear_layout(self.ledger)
        self.ledger.addWidget(ledger_row(tr("ui.rear_camera.angles"), state, tone))
        stored = status.get("b2010_stored")
        self.ledger.addWidget(
            ledger_row("B2010", "—" if stored is None else tr("ui.rear_camera.stored" if stored else "ui.rear_camera.not_stored"),
                       "muted" if stored is None else "err" if stored else "ok")
        )
        self.ledger.addWidget(ledger_row(tr("ui.rear_camera.backup"), "2" if saved else "—", "ok" if saved else "muted"))

    # pages ──
    def _render_page(self) -> None:
        self._can_buttons = []
        page, lay = self._new_page()
        title = QLabel(self._nav_title(self._key))
        title.setObjectName("PageTitle")
        lay.addWidget(title)
        if self._is_open:
            if self._offline:
                self._callout(lay, "info", tr("ui.rear_camera.read_first"))
            elif not self._memory:
                self._callout(lay, "warn", tr("can.rvc.uds_only"))
            {
                "angles": self._angles_page,
                "dataset": self._dataset_page,
                "block": self._block_page,
                "dtc": self._dtc_page,
            }[self._key](lay)
        lay.addStretch(1)
        self.page_area.setWidget(page)

    @staticmethod
    def _callout(lay: QVBoxLayout, tone: str, text: str) -> None:
        box = Callout(tone)
        box.label.setText(text)
        lay.addWidget(box)

    def _angles_page(self, lay: QVBoxLayout) -> None:
        now = Section()
        now.set_text(tr("ui.rear_camera.in_camera"))
        good = bool(self.status.get("calibrated"))
        result = self.report.get("result")
        items = [(
            tr("ui.rear_camera.status"),
            tr("ui.rear_camera.calibrated" if good else "ui.rear_camera.not_calibrated"),
            "ok" if good else "err",
        )]  # fmt: skip
        items += [(tr(f"ui.rear_camera.{n}"), f"{result[n]:.2f}°" if result else "—", "info" if good else "muted") for n in ANGLES]
        now.body.addWidget(metric_strip(items))
        now.add_footer(self._can_btn(tr("ui.rear_camera.read_status"), self.action_read_status, writes=False))
        lay.addWidget(now)

        new = Section()
        new.set_text(tr("ui.rear_camera.new_angles"), tr("ui.rear_camera.new_angles_hint"))
        self.cmb_model = QComboBox()
        self.cmb_model.addItem(tr("ui.rear_camera.own_values"), "")
        for model in RVC_TYPICAL_ANGLES:
            text = tr("ui.rear_camera.typical_for", model=model.capitalize(), count=RVC_TYPICAL_CARS[model])
            self.cmb_model.addItem(text, model)
        self.cmb_model.setCurrentIndex(max(0, self.cmb_model.findData(self._model)))
        self.cmb_model.currentIndexChanged.connect(lambda _i: self._use_model())
        new.body.addLayout(row(self.cmb_model, button(tr("ui.rear_camera.from_other"), slot=self.use_other_camera)))
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        self.fields: dict[str, QDoubleSpinBox] = {}
        for col, (name, value) in enumerate(zip(ANGLES, self.angles, strict=True)):
            field = QDoubleSpinBox()
            field.setRange(-RVC_MAX_ANGLE, RVC_MAX_ANGLE)
            field.setDecimals(2)
            field.setSingleStep(0.1)
            field.setSuffix(" °")
            field.setValue(value)
            field.valueChanged.connect(lambda _v: self._store_draft())
            self.fields[name] = field
            grid.addWidget(QLabel(tr(f"ui.rear_camera.{name}")), 0, col)
            grid.addWidget(field, 1, col)
        self.ed_height = QDoubleSpinBox()
        self.ed_height.setRange(_NO_HEIGHT, 2000)
        self.ed_height.setDecimals(0)
        self.ed_height.setSuffix(" mm")
        self.ed_height.setSpecialValueText(tr("ui.rear_camera.from_dataset"))
        self.ed_height.setValue(self.height_mm or _NO_HEIGHT)
        self.ed_height.valueChanged.connect(lambda _v: self._store_draft())
        grid.addWidget(QLabel(tr("ui.rear_camera.height")), 0, len(ANGLES))
        grid.addWidget(self.ed_height, 1, len(ANGLES))
        new.body.addLayout(grid)
        new.body.addWidget(self._clear_box())
        self.btn_write = self._can_btn(tr("ui.rear_camera.write_angles"), self.write_angles, "PrimaryBtn")
        new.add_footer(self.btn_write)
        lay.addWidget(new)
        self._callout(lay, "warn", tr("cli.rvc.check_lines"))

    def _block_page(self, lay: QVBoxLayout) -> None:
        saved = Section()
        saved.set_text(tr("ui.rear_camera.saved_blocks"), str(self.folder or "") if self.banks else tr("ui.rear_camera.no_backup"))
        for i, bank in enumerate(self.banks):
            text = tr("ui.rear_camera.block_invalid")
            if bank.get("valid"):
                state = tr("ui.rear_camera.calibrated" if bank["calibrated"] else "ui.rear_camera.not_calibrated")
                text = f"#{bank['number']}   ·   {state}   ·   {bank['dataset']}"
            label = QLabel(f"camera_bank{i}.bin      {text}")
            label.setFont(mono_font(12))
            label.setWordWrap(True)
            set_tone(label, "ok" if bank.get("calibrated") else "muted")
            saved.body.addWidget(label)
        self.btn_backup = self._can_btn(tr("ui.rear_camera.save_backup"), self.save_backup)
        saved.add_footer(self.btn_backup)
        lay.addWidget(saved)
        restore = Section()
        restore.set_text(tr("ui.rear_camera.write_saved_title"), tr("ui.rear_camera.write_saved_hint"))
        restore.body.addWidget(self._clear_box())
        self.btn_restore = self._can_btn(tr("ui.rear_camera.write_saved"), self.write_saved, "PrimaryBtn")
        restore.add_footer(self.btn_restore)
        lay.addWidget(restore)
        dump = Section()
        dump.set_text(tr("ui.rear_camera.dump_title"), tr("ui.rear_camera.dump_hint"))
        self.btn_dump = button(tr("ui.rear_camera.dump"), slot=self.save_dump)
        self.btn_dump.setEnabled(self._dump_enabled())
        dump.add_footer(self.btn_dump)
        lay.addWidget(dump)

    # dataset ──
    def _dataset_fits(self) -> bool:
        return self.dataset_file is not None and not rvc_dataset_problems(self.dataset_file.image, self.part_number)

    @staticmethod
    def _dataset_rows(section: Section, dataset: RvcDataset) -> None:
        info = rvc_dataset_info(dataset)
        angles = " / ".join(f"{v:.2f}°" for v in info["angles"])
        for name, value in (
            (tr("ui.rear_camera.dataset_number"), f"{info['number']}   ·   {info['version']}"),
            (tr("ui.rear_camera.dataset_project"), info["project"] or "—"),
            (tr("ui.rear_camera.dataset_part"), info["part"] or "—"),
            (tr("ui.rear_camera.height"), f"{info['height_mm']:.0f} mm"),
            (tr("ui.rear_camera.dataset_angles"), angles),
        ):
            section.body.addWidget(ledger_row(name, value, "muted"))
        good = not info["problems"]
        text = tr("ui.rear_camera.dataset_good") if good else "; ".join(info["problems"])
        label = QLabel(text)
        label.setWordWrap(True)
        set_tone(label, "ok" if good else "err")
        section.body.addWidget(label)

    def _dataset_page(self, lay: QVBoxLayout) -> None:
        now = Section()
        now.set_text(tr("ui.rear_camera.in_camera"), tr("ui.rear_camera.dataset_hint"))
        if self.dataset is not None:
            self._dataset_rows(now, self.dataset)
        self.btn_dataset_read = self._can_btn(tr("ui.rear_camera.dataset_read"), self.read_dataset, "PrimaryBtn")
        self.btn_dataset_save = button(tr("ui.rear_camera.dataset_save"), slot=self.save_dataset)
        self.btn_dataset_save.setEnabled(self.dataset is not None)
        self.btn_dataset_edit = button(tr("ui.rear_camera.dataset_edit"), slot=lambda: self.edit_dataset(self.dataset))
        self.btn_dataset_edit.setEnabled(self.dataset is not None)
        now.add_footer(self.btn_dataset_read, self.btn_dataset_save, self.btn_dataset_edit)
        lay.addWidget(now)
        new = Section()
        new.set_text(tr("ui.rear_camera.dataset_file"), self._dataset_name or tr("ui.rear_camera.dataset_file_hint"))
        if self.dataset_file is not None:
            self._dataset_rows(new, self.dataset_file)
            for problem in rvc_dataset_problems(self.dataset_file.image, self.part_number):
                new.body.addWidget(hint(problem))
            if self.dataset is not None:
                same = self.dataset.image == self.dataset_file.image
                new.body.addWidget(hint(tr("ui.rear_camera.dataset_same" if same else "ui.rear_camera.dataset_differs")))
        self.btn_dataset_write = button(tr("ui.rear_camera.dataset_write"), "PrimaryBtn", slot=self.write_dataset)
        self.btn_dataset_write.setEnabled(self._dataset_write_enabled())
        self.btn_file_edit = button(tr("ui.rear_camera.dataset_edit"), slot=lambda: self.edit_dataset(self.dataset_file))
        self.btn_file_edit.setEnabled(self.dataset_file is not None)
        new.add_footer(
            button(tr("ui.rear_camera.dataset_open"), slot=self.open_dataset), self.btn_file_edit, self.btn_dataset_write
        )
        lay.addWidget(new)
        if not rvc_dataset_write_enabled():
            self._callout(lay, "info", tr("can.rvc.dataset_write_off"))

    def read_dataset(self) -> None:
        if not self._ready(writes=True):
            return
        folder = self._session_dir("camera_dataset", dumps=True)
        if folder is None:
            return
        port, interface = self.conn.port, self.conn.interface
        via_gateway, channel = self._via_gateway, self._gateway_channel

        def done(res: RvcDataset) -> None:
            self.dataset = res
            self.refresh()
            self.note.emit(str(folder))

        self.runner.run_task(
            tr("ui.rear_camera.dataset_read"),
            lambda rep: can_rvc_read_dataset(
                port, folder, interface=interface, via_gateway=via_gateway, gateway_channel=channel, reporter=rep
            ),
            on_success=done,
            resolve_path=lambda _res: folder,
        )

    def save_dataset(self) -> None:
        if self.dataset is None:
            return
        path = QFileDialog.getExistingDirectory(self, tr("ui.rear_camera.dataset_save"), str(self.folder or self.conn.out_dir))
        if not path:
            return
        try:
            files = rvc_save_dataset(Path(path), self.dataset)
        except OSError as exc:
            QMessageBox.critical(self, tr("common.save_error"), str(exc))
            return
        self.note.emit(str(files[0]))

    def edit_dataset(self, dataset: RvcDataset | None) -> None:
        """Edit a copy and save it as a new ODIS file. Writes nothing to the camera."""
        if dataset is None:
            return
        title = tr("ui.dialog.rvc_dataset.title")
        if bad := rvc_dataset_problems(dataset.image):
            QMessageBox.warning(self, title, "\n".join(bad))
            return
        dialog = RvcDatasetDialog(dataset, self)
        if not run_dialog(dialog) or dialog.result_dataset is None:
            return
        name = f"6C_{dialog.result_dataset.part}_{dialog.result_dataset.number}_edited.xml"
        path, _ = QFileDialog.getSaveFileName(
            self, tr("ui.dialog.rvc_dataset.save"), str((self.folder or self.conn.out_dir) / name), "ODIS (*.xml)"
        )
        if not path:
            return
        try:
            Path(path).write_bytes(rvc_dataset_file(dialog.result_dataset))
            self.dataset_file = rvc_parse_dataset_file(Path(path).read_bytes())
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, tr("common.save_error"), str(exc))
            return
        self._dataset_name = Path(path).name
        self.refresh()
        self.note.emit(str(path))
        for note in dialog.notes:
            self.note.emit(note)

    def open_dataset(self) -> None:
        title = tr("ui.rear_camera.dataset_open")
        path, _ = QFileDialog.getOpenFileName(self, title, str(self.folder or self.conn.out_dir), "ODIS (*.xml);;* (*)")
        if not path:
            return
        try:
            self.dataset_file = rvc_parse_dataset_file(Path(path).read_bytes())
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, title, str(exc))
            return
        self._dataset_name = Path(path).name
        self.refresh()

    def write_dataset(self) -> None:
        dataset, title = self.dataset_file, tr("ui.rear_camera.dataset_write")
        if dataset is None or not self._ready(writes=True) or not self._dataset_write_enabled():
            return
        yes, no = QMessageBox.StandardButton.Yes, QMessageBox.StandardButton.No
        text = tr("ui.rear_camera.confirm_dataset", file=self._dataset_name, project=dataset.project)
        if QMessageBox.question(self, title, text, yes | no, no) != yes:
            return
        folder = self._session_dir("camera_dataset", dumps=False)
        if folder is None:
            return
        port, interface = self.conn.port, self.conn.interface
        via_gateway, channel = self._via_gateway, self._gateway_channel

        def done(res: dict[str, Any]) -> None:
            self.report, self.dataset = res, dataset
            self.refresh()
            self.changed.emit()

        self.runner.run_task(
            title,
            lambda rep: can_rvc_write_dataset(
                port,
                folder,
                dataset,
                interface=interface,
                log_path=folder / "can_trace.jsonl",
                via_gateway=via_gateway,
                gateway_channel=channel,
                reporter=rep,
            ),
            on_success=done,
            resolve_path=lambda _res: folder,
        )

    def _codes(self) -> list[tuple[int, int]] | None:
        """(code, status byte) of everything the camera listed. None: not read."""
        dtcs = self.status.get("dtcs")
        if dtcs is None:
            return None
        return [(int(code, 16), int(state, 16)) for code, state in (str(entry).split(":") for entry in dtcs)]

    def _faults(self) -> list[tuple[int, int]] | None:
        """Active faults first, then stored ones. The camera also lists codes it has only not tested yet."""
        codes = self._codes()
        if codes is None:
            return None
        return sorted((c for c in codes if group(c[1]) != "untested"), key=lambda c: group(c[1]) != "active")

    def _dtc_page(self, lay: QVBoxLayout) -> None:
        faults = Section()
        dtcs = self._faults()
        faults.set_text(tr("common.fault_codes_dtc"), "" if dtcs else tr("ui.rear_camera.no_faults") if dtcs == [] else "—")
        self.btn_read_codes = self._can_btn(tr("common.read_fault_codes"), self.action_read_status, "PrimaryBtn", writes=False)
        self.btn_clear_plain = self._can_btn(tr("common.clear_fault_codes"), self.clear_codes, "DangerBtn", writes=False)
        faults.add_footer(self.btn_read_codes, self.btn_clear_plain)
        lay.addWidget(faults)
        for kind, title, tone in (
            ("active", tr("common.active_failing_now"), "err"),
            ("stored", tr("common.stored_failed_earlier"), "warn"),
        ):
            found = [c for c in dtcs or () if (group(c[1]) == "active") == (kind == "active")]
            if not found:
                continue
            block = Section()
            block.set_text(title, "")
            for code, state in found:
                display, text = describe_rvc(code)
                label = QLabel(f"{display}   ·   {text}")
                label.setFont(mono_font(13))
                label.setWordWrap(True)
                set_tone(label, tone)
                block.body.addWidget(label)
                block.body.addWidget(hint(f"{code:06X}   ·   {status_text(state)}"))
            lay.addWidget(block)
        untested = [code for code, state in self._codes() or () if group(state) == "untested"]
        if untested:
            codes = ", ".join(f"{code:06X}" for code in untested)
            faults.body.addWidget(hint(tr("ui.rear_camera.untested_codes", count=len(untested), codes=codes)))
        clear = Section()
        clear.set_text(tr("ui.rear_camera.clear_title"), tr("ui.rear_camera.clear_hint"))
        self.btn_clear = self._can_btn(tr("ui.rear_camera.only_clear"), self.clear_fault, "PrimaryBtn")
        clear.add_footer(self.btn_clear)
        lay.addWidget(clear)

    def _clear_box(self) -> QCheckBox:
        box = QCheckBox(tr("ui.rear_camera.also_clear"))
        box.setChecked(self.also_clear)
        box.toggled.connect(lambda on: setattr(self, "also_clear", on))
        return box

    # angles ──
    def _store_draft(self) -> None:
        alpha, beta, gamma = (round(self.fields[name].value(), 2) for name in ANGLES)
        self.angles = (alpha, beta, gamma)
        height = self.ed_height.value()
        self.height_mm = None if height == _NO_HEIGHT else height

    def _set_angles(self, angles: tuple[float, float, float], model: str = "") -> None:
        self._model = model
        for name, value in zip(ANGLES, angles, strict=True):
            self.fields[name].setValue(value)

    def _use_model(self) -> None:
        model = self.cmb_model.currentData()
        self._model = model
        if model:
            self._set_angles(RVC_TYPICAL_ANGLES[model], model)

    def use_other_camera(self) -> None:
        """Take the angles from the saved read of another car's camera."""
        path, _ = QFileDialog.getOpenFileName(
            self, tr("ui.rear_camera.from_other"), str(self.conn.out_dir), "camera_report.json (camera_report.json)"
        )
        if not path:
            return
        try:
            angles = self._read_angles(rvc_load_report(Path(path).parent))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            QMessageBox.critical(self, tr("common.file_read_error"), str(exc))
            return
        if angles is None:
            QMessageBox.warning(self, tr("ui.rear_camera.from_other"), tr("ui.rear_camera.other_not_calibrated"))
            return
        self.cmb_model.setCurrentIndex(0)
        self._set_angles(angles)

    # operations ──
    def _ready(self, *, writes: bool) -> bool:
        if self.runner.is_busy or self._offline or not self._is_open or not ensure_ready(self.conn, self):
            return False
        return self._write_enabled() if writes else True

    def action_read_status(self) -> None:
        self._status_task(tr("ui.rear_camera.read_status"), can_rvc_status)

    def clear_codes(self) -> None:
        """Like the other modules: the fault memory only, the calibration status stays."""
        self._status_task(tr("common.clear_fault_codes"), can_rvc_clear_faults)

    def _status_task(self, title: str, operation: Any) -> None:
        if not self._ready(writes=False):
            return
        port, interface = self.conn.port, self.conn.interface

        def done(res: dict[str, Any]) -> None:
            self.report = {**self.report, **res}
            self.refresh()
            self.changed.emit()

        self.runner.run_task(
            title,
            lambda rep: operation(port, interface=interface, reporter=rep),
            on_success=done,
        )

    def _session_dir(self, kind: str, *, dumps: bool) -> Path | None:
        unit = unit_name(self.part_number, self.fazit)
        try:
            return new_session(self.conn.out_dir, unit if unit != "unknown" else "rear_camera_6C", kind, dumps=dumps)
        except OSError as exc:
            QMessageBox.warning(self, tr("common.session_folder_error"), str(exc))
            return None

    def _calibrate(self, title: str, kind: str, confirm: str = "", **kwargs: Any) -> None:
        if not self._ready(writes=True):
            return
        yes, no = QMessageBox.StandardButton.Yes, QMessageBox.StandardButton.No
        if confirm and QMessageBox.question(self, title, confirm, yes | no, no) != yes:
            return
        folder = self._session_dir(kind, dumps=not confirm)
        if folder is None:
            return
        port, interface = self.conn.port, self.conn.interface
        via_gateway, channel = self._via_gateway, self._gateway_channel

        def task(rep: Any) -> dict[str, Any]:
            return can_rvc_calibrate(
                port,
                folder,
                interface=interface,
                log_path=folder / "can_trace.jsonl",
                via_gateway=via_gateway,
                gateway_channel=channel,
                reporter=rep,
                **kwargs,
            )

        def done(res: dict[str, Any]) -> None:
            self.report = res
            if not confirm:
                self.folder = folder
                _remember_recent(folder)
            self.refresh()
            self.changed.emit()

        self.runner.run_task(title, task, on_success=done, resolve_path=lambda _res: folder)

    def save_backup(self) -> None:
        self._calibrate(tr("ui.rear_camera.save_backup"), "camera_backup")

    def save_dump(self) -> None:
        """Every memory of the camera to its own file. Reads only."""
        title = tr("ui.rear_camera.dump")
        if not self._ready(writes=False) or not self._dump_enabled():
            return
        yes, no = QMessageBox.StandardButton.Yes, QMessageBox.StandardButton.No
        if QMessageBox.question(self, title, tr("ui.rear_camera.confirm_dump"), yes | no, no) != yes:
            return
        folder = self._session_dir("camera_dump", dumps=True)
        if folder is None:
            return
        port, interface = self.conn.port, self.conn.interface
        via_gateway, channel = self._via_gateway, self._gateway_channel
        # No CAN log: it would be many times the size of the dump.
        self.runner.run_task(
            title,
            lambda rep: can_rvc_dump(
                port, folder, interface=interface, via_gateway=via_gateway, gateway_channel=channel, reporter=rep
            ),
            on_success=lambda _res: self.note.emit(str(folder)),
            resolve_path=lambda _res: folder,
        )

    def write_angles(self) -> None:
        angles = self.angles
        shown = {name: f"{value:.2f}" for name, value in zip(ANGLES, angles, strict=True)}
        self._calibrate(
            tr("ui.rear_camera.write_angles"),
            "camera_angles",
            tr("ui.rear_camera.confirm_angles", **shown),
            angles=angles,
            height=self.height_mm,
            clear_fault=self.also_clear,
        )

    def write_saved(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, tr("ui.rear_camera.write_saved"), str(self.folder or self.conn.out_dir), "camera_bank*.bin (*.bin);;* (*)"
        )
        if not path:
            return
        try:
            block = Path(path).read_bytes()
        except OSError as exc:
            QMessageBox.critical(self, tr("common.file_read_error"), str(exc))
            return
        self._calibrate(
            tr("ui.rear_camera.write_saved"),
            "camera_restore",
            tr("ui.rear_camera.confirm_saved", file=Path(path).name),
            restore=block,
            clear_fault=self.also_clear,
        )

    def clear_fault(self) -> None:
        self._calibrate(
            tr("ui.rear_camera.only_clear"), "camera_clear_fault", tr("ui.rear_camera.confirm_clear"), clear_fault=True
        )

    def action_export_json(self) -> None:
        if not self.report:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, tr("common.save_data_as_json"), f"{self.part_number}_camera.json".replace(" ", ""), "JSON (*.json)"
        )
        if not path:
            return
        try:
            Path(path).write_text(json.dumps(self.report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, tr("common.save_data_as_json"), str(exc))
            return
        self.note.emit(str(path))
