"""Editor of the `6C` rear view camera dataset: one tab per group of fields, saved as a new ODIS file."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QGridLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QWidget,
)

from contitool.core.rvc_dataset import RvcDataset
from contitool.core.rvc_dataset_edit import (
    RVC_EDIT_GROUPS,
    RvcField,
    rvc_dataset_fields,
    rvc_edit_dataset,
    rvc_export_pictures,
)
from contitool.gui import theme
from contitool.gui.theme import set_tone
from contitool.gui.widgets.page import Dialog, button, hint
from contitool.i18n import tr


def _group_title(group: str) -> str:
    return {
        "mounting": tr("ui.dialog.rvc_dataset.mounting"),
        "display": tr("ui.dialog.rvc_dataset.display"),
        "parking": tr("ui.dialog.rvc_dataset.parking"),
        "steering": tr("ui.dialog.rvc_dataset.steering"),
        "electrical": tr("ui.dialog.rvc_dataset.electrical"),
        "calibration": tr("ui.dialog.rvc_dataset.calibration"),
    }[group]


class RvcDatasetDialog(Dialog):
    def __init__(self, dataset: RvcDataset, parent: QWidget | None = None) -> None:
        super().__init__(parent, tr("ui.dialog.rvc_dataset.title"), tr("ui.dialog.rvc_dataset.subtitle"), width=900)
        self.dataset = dataset
        self.result_dataset: RvcDataset | None = None
        self.notes: list[str] = []
        self.pictures: Path | None = None
        self.fields = {field.key: field for field in rvc_dataset_fields(dataset.image)}
        self.items: dict[str, QTableWidgetItem] = {}

        head = QGridLayout()
        head.setHorizontalSpacing(12)
        self.ed_number, self.ed_version, self.ed_project = (
            QLineEdit(text) for text in (dataset.number, dataset.version, dataset.project)
        )
        for column, (title, edit, size) in enumerate((
            (tr("ui.dialog.rvc_dataset.number"), self.ed_number, 11),
            (tr("ui.dialog.rvc_dataset.version"), self.ed_version, 4),
            (tr("ui.rear_camera.dataset_project"), self.ed_project, 12),
        )):
            edit.setMaxLength(size)
            edit.setAccessibleName(title)
            head.addWidget(QLabel(title), 0, column)
            head.addWidget(edit, 1, column)
        self.body.addLayout(head)
        self.chk_lines = QCheckBox(tr("ui.dialog.rvc_dataset.move_lines"))
        self.chk_lines.setChecked(True)
        self.body.addWidget(self.chk_lines)

        self.tabs = QTabWidget()
        self.tables: dict[str, QTableWidget] = {}
        for group in RVC_EDIT_GROUPS:
            self.tables[group] = self._table([f for f in self.fields.values() if f.group == group])
            self.tabs.addTab(self.tables[group], _group_title(group))
        self.tabs.setMinimumHeight(380)
        self.body.addWidget(self.tabs, 1)
        self.lbl_state = QLabel()
        self.lbl_state.setWordWrap(True)
        self.body.addWidget(self.lbl_state)
        self.body.addWidget(hint(tr("ui.dialog.rvc_dataset.hint")))

        self.btn_reset = button(tr("ui.dialog.rvc_dataset.reset"), slot=self.reset)
        self.btn_pictures_out = button(tr("ui.dialog.rvc_dataset.pictures_out"), slot=self.export_pictures)
        self.btn_pictures_in = button(tr("ui.dialog.rvc_dataset.pictures_in"), slot=self.choose_pictures)
        self.btn_ok = button(tr("ui.dialog.rvc_dataset.save"), "PrimaryBtn", slot=self.accept)
        self.finish(self.btn_reset, self.btn_pictures_out, self.btn_pictures_in, ok=self.btn_ok)
        self._check()

    def _table(self, fields: list[RvcField]) -> QTableWidget:
        table = QTableWidget(len(fields), 3)
        table.setHorizontalHeaderLabels(
            [tr("ui.dialog.rvc_dataset.field"), tr("ui.dialog.rvc_dataset.value"), tr("ui.dialog.rvc_dataset.original")]
        )
        table.verticalHeader().setVisible(False)
        for column in range(3):
            table.horizontalHeader().setSectionResizeMode(column, QHeaderView.ResizeMode.Stretch)
        for line, field in enumerate(fields):
            for column, text in enumerate((field.label, field.text, field.text)):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                if column == 1:
                    self.items[field.key] = item
                else:
                    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                table.setItem(line, column, item)
        table.itemChanged.connect(lambda _item: self._check())
        return table

    def changes(self) -> dict[str, tuple[float, ...]]:
        """Changed fields only. Raises `ValueError` for the first value that does not fit."""
        out = {}
        for key, field in self.fields.items():
            text = self.items[key].text()
            if text != field.text and (values := field.parse(text)) != field.values:
                out[key] = values
        return out

    def _check(self) -> None:
        if not hasattr(self, "btn_ok"):
            return
        changed, wrong = 0, ""
        for key, field in self.fields.items():
            item, colour = self.items[key], theme.TEXT
            if item.text() != field.text:
                changed, colour = changed + 1, theme.WARN
                try:
                    field.parse(item.text())
                except ValueError as exc:
                    wrong, colour = wrong or str(exc), theme.ERR
            table = item.tableWidget()
            table.blockSignals(True)
            item.setForeground(QColor(colour))
            table.blockSignals(False)
        text = wrong or tr("ui.dialog.rvc_dataset.changed", count=changed)
        if self.pictures is not None:
            text += f"   ·   PNG: {self.pictures}"
        self.lbl_state.setText(text)
        set_tone(self.lbl_state, "err" if wrong else "warn" if changed else "muted")
        self.btn_ok.setEnabled(not wrong)

    def reset(self) -> None:
        for key, field in self.fields.items():
            self.items[key].setText(field.text)
        self.pictures = None
        self._check()

    def export_pictures(self) -> None:
        path = QFileDialog.getExistingDirectory(self, tr("ui.dialog.rvc_dataset.pictures_out"))
        if not path:
            return
        try:
            count = rvc_export_pictures(self.dataset, Path(path))
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, tr("common.save_error"), str(exc))
            return
        self.lbl_state.setText(tr("ui.dialog.rvc_dataset.pictures_saved", count=count, folder=path))

    def choose_pictures(self) -> None:
        path = QFileDialog.getExistingDirectory(self, tr("ui.dialog.rvc_dataset.pictures_in"))
        if path:
            self.pictures = Path(path)
            self._check()

    def accept(self) -> None:
        try:
            self.result_dataset, self.notes = rvc_edit_dataset(
                self.dataset,
                self.changes(),
                number=self.ed_number.text(),
                version=self.ed_version.text(),
                project=self.ed_project.text(),
                move_lines=self.chk_lines.isChecked(),
                pictures=self.pictures,
            )
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, tr("ui.dialog.rvc_dataset.title"), str(exc))
            return
        super().accept()
