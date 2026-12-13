"""Installed languages, reloadable user packs and a translation template."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QSignalBlocker, Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QComboBox, QFileDialog, QWidget

from contitool.gui.widgets.commands import CommandMenu
from contitool.gui.widgets.page import (
    Dialog,
    TextResultDialog,
    button,
    divider,
    group_label,
    hint,
    run_dialog,
)
from contitool.i18n import (
    available_languages,
    get_lang,
    grouped_number,
    language_coverage,
    language_directory,
    language_problems,
    reload_languages,
    tr,
)
from contitool.localization.catalog import bundled, serialize


class LanguagesDialog(Dialog):
    """Refresh files independently of applying the user's pending language choice."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent, tr("ui.language.title"), width=540)
        self.caption = group_label()
        self.languages = QComboBox()
        self.languages.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.caption.setBuddy(self.languages)
        self.languages.currentIndexChanged.connect(self._selection_changed)
        self.coverage = hint()
        self.custom = group_label()
        self.instructions = hint()
        self.status = hint()
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.details = button("", slot=self._show_problems, symbol="alert")
        for control in (
            self.caption,
            self.languages,
            self.coverage,
            divider(),
            self.custom,
            self.instructions,
            self.status,
            self.details,
        ):
            self.body.addWidget(control)

        self.files = CommandMenu()
        self.open_folder = self.files.add("folder", self._open_folder)
        self.refresh = self.files.add("refresh", self._refresh)
        self.files.separate()
        self.template = self.files.add("save", self._export_template)
        self.apply_button = button("", "PrimaryBtn", slot=self.accept)
        self.finish(self.files, ok=self.apply_button)
        self._populate(get_lang())

    @property
    def language_code(self) -> str:
        return self.languages.currentData() or get_lang()

    def _populate(self, selected: str) -> None:
        self.setWindowTitle(tr("ui.language.title"))
        self._lbl_title.setText(self.windowTitle())
        self.caption.setText(tr("ui.language.choose"))
        self.languages.setAccessibleName(self.caption.text())
        self.custom.setText(tr("ui.language.custom"))
        self.instructions.setText(tr("ui.language.instructions"))
        self.files.setText(tr("ui.language.more"))
        self.open_folder.setText(tr("ui.language.open_folder"))
        self.open_folder.setToolTip(str(language_directory()))
        self.refresh.setText(tr("ui.language.refresh"))
        self.template.setText(tr("ui.language.template"))
        self.apply_button.setText(tr("ui.language.choose_confirm"))
        assert self._btn_cancel is not None
        self._btn_cancel.setText(tr("common.cancel"))
        self.details.setText(tr("ui.language.problems"))
        self.details.setVisible(bool(language_problems()))
        self.status.hide()

        languages = available_languages()
        with QSignalBlocker(self.languages):
            self.languages.clear()
            for code, name in languages.items():
                self.languages.addItem(f"{name}   ·   {code}", code)
            chosen = selected if selected in languages else get_lang()
            self.languages.setCurrentIndex(self.languages.findData(chosen))
        self._selection_changed()

    def _selection_changed(self) -> None:
        code = self.language_code
        if code in bundled():
            description = tr("ui.language.bundled")
        else:
            count, total = language_coverage(code)
            description = tr("ui.language.coverage", count=grouped_number(count), total=grouped_number(total))
            if count != total:
                description += ". " + tr("ui.language.fallback")
        self.coverage.setText(description)
        self.fit_height()

    def _notify(self, text: str) -> None:
        self.status.setText(text)
        self.status.show()
        self.fit_height()

    def _refresh(self) -> None:
        selected = self.language_code
        reload_languages()
        self._populate(selected)
        if not language_problems():
            self._notify(tr("ui.language.refreshed"))

    def _open_folder(self) -> None:
        path = language_directory()
        try:
            path.mkdir(parents=True, exist_ok=True)
            if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(path))):
                self._notify(tr("ui.language.folder_error", reason=path))
        except OSError as exc:
            self._notify(tr("ui.language.folder_error", reason=exc))

    def _export_template(self) -> None:
        filename, _ = QFileDialog.getSaveFileName(
            self, tr("ui.language.template"), "en.json", tr("ui.language.file_type")
        )
        if not filename:
            return
        try:
            Path(filename).write_text(serialize(bundled()["en"]), encoding="utf-8")
        except OSError as exc:
            self._notify(tr("ui.language.template_error", reason=exc))
        else:
            self._notify(tr("ui.language.template_done"))

    def _show_problems(self) -> None:
        problems = language_problems()
        details = "\n\n".join(f"{path}\n" + "\n".join(errors) for path, errors in problems.items())
        run_dialog(TextResultDialog(self, tr("ui.language.problems"), details))
