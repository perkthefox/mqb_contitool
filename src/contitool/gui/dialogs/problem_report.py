"""Offered after anything goes wrong: a report archive with the logs, and a prefilled GitHub issue."""

from __future__ import annotations

import html
import subprocess
import sys
import time
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import QApplication, QCheckBox, QFileDialog, QLabel, QWidget

from contitool.gui.connection import CanConnection
from contitool.gui.theme import set_tone
from contitool.gui.widgets.page import Callout, Dialog, button, hint
from contitool.i18n import tr
from contitool.report import GITHUB_ATTACH_LIMIT, Failure, build_report_zip, environment, issue_body, issue_url


class ProblemReportDialog(Dialog):
    def __init__(
        self, parent: QWidget | None, failure: Failure, conn: CanConnection, log_text: str = "",
        dumps: dict[str, Path] | None = None,
    ) -> None:
        what = failure.title or "ContiTool"
        super().__init__(
            parent,
            tr("ui.dialog.problem_report.report_problem"),
            tr("ui.dialog.problem_report.what_failed", what=what) if failure.message else "",
        )
        self.failure, self.conn, self.log_text, self.dumps = failure, conn, log_text, dumps or {}
        self.report_path: Path | None = None
        if failure.message:
            err = QLabel()
            err.setTextFormat(Qt.TextFormat.PlainText)
            err.setText(failure.message.strip())
            err.setWordWrap(True)
            err.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            set_tone(err, "err")
            self.body.addWidget(err)
        self.body.addWidget(hint(tr(
            "ui.dialog.problem_report.contitool_saves_zip_operation_log_system_details",
        )))
        if getattr(conn, "is_vnci", False):
            self.vnci_callout = Callout("warn")
            self.vnci_callout.label.setText(tr("common.vnci_instability_warning"))
            self.body.addWidget(self.vnci_callout)
        note = Callout("warn")
        note.label.setText(tr("ui.dialog.problem_report.review_zip_before_posting_logs_may_contain"))
        self.body.addWidget(note)
        self.chk_dumps = QCheckBox(tr("ui.dialog.problem_report.attach_memory_dumps"))
        self.body.addWidget(self.chk_dumps)
        dumps_note = hint(tr("ui.dialog.problem_report.dumps_may_contain_vin_fazit_vcrn_vehicle"))
        dumps_note.setWordWrap(True)
        self.body.addWidget(dumps_note)
        self.lbl_status = hint()
        self.lbl_status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lbl_status.hide()
        self.body.addWidget(self.lbl_status)

        self.btn_create = button(tr("ui.dialog.problem_report.save_report"), "PrimaryBtn", slot=self.create)
        self.finish(button(tr("ui.dialog.problem_report.copy_text"), "GhostBtn", slot=self.copy_text),
                    ok=self.btn_create, cancel_text=tr("common.close"))

    def _env(self) -> dict[str, str]:
        return environment(self.conn.interface, self.conn.port, self.conn.title)

    def copy_text(self) -> None:
        QGuiApplication.clipboard().setText(issue_body(self.failure, self._env(), self.log_text))
        self._status(tr("ui.dialog.problem_report.text_copied_clipboard"))

    def create(self, dest: Path | None = None, *, open_browser: bool = True) -> Path | None:
        if dest is None:
            stamp = time.strftime("%Y%m%d_%H%M%S")
            chosen, _f = QFileDialog.getSaveFileName(
                self, tr("ui.dialog.problem_report.save_report_2"), str(self.conn.out_dir / f"contitool_report_{stamp}.zip"), "ZIP (*.zip)"
            )
            if not chosen:
                return None
            dest = Path(chosen)
        env = self._env()
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            self.report_path = build_report_zip(dest, self.failure, env, self.log_text, self.conn.out_dir,
                                                dumps=self.dumps if self.chk_dumps.isChecked() else None)
        except OSError as exc:
            self._status(tr("ui.dialog.problem_report.could_not_save_archive_exc", exc=exc), "err")
            return None
        finally:
            QApplication.restoreOverrideCursor()
        size = dest.stat().st_size
        dest_html = html.escape(str(dest))
        if size > GITHUB_ATTACH_LIMIT:
            self._status(tr(
                "ui.dialog.problem_report.archive_saved_dest_html_it_size_mb",
                dest_html=dest_html,
                size=f'{size / 2 ** 20:.0f}',
            ), "warn")
        else:
            self._status(tr(
                "ui.dialog.problem_report.archive_saved_selected_its_folder_dest_html",
                dest_html=dest_html,
            ), "ok")
        if open_browser:
            QDesktopServices.openUrl(QUrl(issue_url(self.failure, env, self.log_text)))
            _reveal(dest)
        return self.report_path

    def _status(self, text: str, tone: str = "") -> None:
        self.lbl_status.setText(text)
        set_tone(self.lbl_status, tone)
        self.lbl_status.show()
        self.fit_height()


def _reveal(path: Path) -> None:
    """Open the file's folder with the file selected, ready to drag into the browser."""
    try:
        if sys.platform == "win32":
            subprocess.Popen(["explorer", f"/select,{path}"])  # noqa: S603, S607
            return
        if sys.platform == "darwin":
            subprocess.Popen(["open", "-R", str(path)])  # noqa: S603, S607
            return
    except OSError:
        pass
    QDesktopServices.openUrl(QUrl.fromLocalFile(str(path.parent)))
