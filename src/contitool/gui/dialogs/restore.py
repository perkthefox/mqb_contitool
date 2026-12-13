"""Pick the backup files to write back into the ECU they were taken from."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCheckBox, QFileDialog, QGridLayout, QLabel, QWidget

from contitool.can import backup_identity
from contitool.core.analyzer import detect_dump_file
from contitool.gui.widgets.page import Callout, Dialog, button, hint
from contitool.gui.workspace import KINDS, NAMES, kind_of, other_ecu_dflash_label
from contitool.i18n import tr


class RestoreDialog(Dialog):
    def __init__(self, parent: QWidget | None = None, start_dir: str = "") -> None:
        super().__init__(
            parent,
            tr("ui.dialog.restore.restore_j533_gateway"),
            tr("ui.dialog.restore.choose_backup_files_gateway_contitool_identifies"),
        )
        self.files: dict[str, Path] = {}
        self._dir = start_dir
        self.body.addWidget(button(tr("ui.dialog.restore.choose_backup_files"), slot=self._pick), 0, Qt.AlignmentFlag.AlignLeft)

        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(6)
        self.boxes: dict[str, QCheckBox] = {}
        self._paths: dict[str, QLabel] = {}
        for row, kind in enumerate(KINDS):
            box = QCheckBox(NAMES[kind])
            box.toggled.connect(lambda _on: self._refresh_ok())
            self.boxes[kind] = box
            self._paths[kind] = path = hint()
            grid.addWidget(box, row, 0)
            grid.addWidget(path, row, 1)
        grid.setColumnStretch(1, 1)
        self.body.addLayout(grid)
        self.lbl_ident = hint()
        self.lbl_rejected = hint()
        self.body.addWidget(self.lbl_ident)
        self.body.addWidget(self.lbl_rejected)
        self.lbl_rejected.hide()

        note = Callout("warn")
        note.label.setText(
            tr("ui.dialog.restore.fazit_vcrn_verified_first_backup_another_ecu")
        )
        self.body.addWidget(note)

        self.ok = button(tr("ui.dialog.restore.write_gateway"), "PrimaryBtn", slot=self.accept)
        self._refresh()  # before finish(): the dialog is sized without the hidden hints
        self.finish(ok=self.ok)

    @property
    def kinds(self) -> list[str]:
        return [k for k, box in self.boxes.items() if box.isChecked() and k in self.files]

    def add_files(self, paths: list[Path]) -> list[str]:
        """Sort the picked files by content; returns the names of files that are not gateway dumps."""
        rejected = []
        for p in paths:
            kind = kind_of(detect_dump_file(p))
            if kind in ("dflash", "uflash"):
                try:
                    if other_ecu_dflash_label(p.read_bytes(), path=p) is not None:
                        kind = None
                except OSError:
                    kind = None
            if kind is None or kind not in self.boxes:
                rejected.append(p.name)
                continue
            self.files[kind] = p
            self.boxes[kind].setChecked(True)
        self.lbl_rejected.setText(
            tr("ui.dialog.restore.skipped_incompatible_gateway_files_items", items=', '.join(rejected))
        )
        self.lbl_rejected.setVisible(bool(rejected))
        self._refresh()
        return rejected

    def _pick(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(
            self, tr("ui.dialog.restore.backup_files"), self._dir, tr("ui.dialog.restore.dumps_bin_all_files")
        )
        if paths:
            self._dir = str(Path(paths[0]).parent)
            self.add_files([Path(p) for p in paths])

    def _refresh(self) -> None:
        for kind, box in self.boxes.items():
            p = self.files.get(kind)
            box.setEnabled(p is not None)
            self._paths[kind].setText(str(p) if p else tr("ui.dialog.restore.not_chosen"))
        if self.files:
            cf, df = self.files.get("cflash"), self.files.get("dflash")
            ident = backup_identity(cf.read_bytes() if cf else None, df.read_bytes() if df else None)
            self.lbl_ident.setText(f"FAZIT: {ident['fazit'] or '—'}    VCRN: {ident['vcrn'] or '—'}")
        self.lbl_ident.setVisible(bool(self.files))
        self._refresh_ok()

    def _refresh_ok(self) -> None:
        self.ok.setEnabled(bool(self.kinds))
