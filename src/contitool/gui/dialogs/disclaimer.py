"""Shown when the app starts: who should not use it, why not in a working car, and who answers for a bricked ECU."""

from __future__ import annotations

from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QCheckBox, QLabel, QWidget

from contitool import __version__
from contitool.gui.language import save_ui_lang
from contitool.gui.widgets.language import LanguageSwitch
from contitool.gui.widgets.page import Callout, Dialog, button, divider, run_dialog
from contitool.i18n import subscribe_lang_change, tr
from contitool.report import ISSUES_PAGE

_SETTING = "disclaimer/accepted_version"


class DisclaimerDialog(Dialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent, tr("ui.dialog.disclaimer.read_before_you_start"), width=720)

        switch = LanguageSwitch()
        switch.picked.connect(save_ui_lang)
        self.language = switch
        self._lang_buttons = switch.buttons
        self._title_row.addWidget(switch, 0, Qt.AlignmentFlag.AlignVCenter)

        self._risk = Callout("err")
        self.body.addWidget(self._risk)

        self._testing: Callout | None = None
        if "-" in __version__:
            self._testing = Callout("warn")
            self.body.addWidget(self._testing)

        self._lbl_dont = self._text("")
        self._lbl_bench = self._text("")
        self._lbl_liability = self._text("")
        self.body.addWidget(self._lbl_dont)
        self.body.addWidget(self._lbl_bench)
        self.body.addWidget(self._lbl_liability)

        self.chk_agree = QCheckBox()
        self.chk_quiet = QCheckBox()
        self.body.addWidget(divider())
        self.body.addWidget(self.chk_agree)
        self.body.addWidget(self.chk_quiet)

        self.btn_ok = button("", "PrimaryBtn", slot=self.accept)
        self.btn_ok.setEnabled(False)
        self.chk_agree.toggled.connect(self.btn_ok.setEnabled)

        self._retranslate(resize=False)
        self.finish(ok=self.btn_ok, cancel_text=tr("ui.dialog.disclaimer.quit"))
        self._unsub = subscribe_lang_change(lambda _l: self._retranslate(resize=True))

    def _retranslate(self, *, resize: bool) -> None:
        title = tr("ui.dialog.disclaimer.read_before_you_start")
        self.setWindowTitle(title)
        self._lbl_title.setText(title)
        self.language.sync()

        self._risk.label.setText(tr("ui.dialog.disclaimer.contitool_accesses_mqb_ecu_memory_directly_write"))
        if self._testing is not None:
            self._testing.label.setText(tr(
                "ui.dialog.disclaimer.preview_version_version_new_ecus_unverified",
                version=__version__,
            ))
        self._lbl_dont.setText(tr("ui.dialog.disclaimer.do_not_use_program_if_you_unsure"))
        self._lbl_bench.setText(tr("ui.dialog.disclaimer.bench_use_only_work_ecu_removed_regulated"))
        self._lbl_liability.setText(tr(
            "ui.dialog.disclaimer.liability_use_own_risk_author_assumes_no",
            issues_page=ISSUES_PAGE,
        ))
        self.chk_agree.setText(tr("ui.dialog.disclaimer.i_have_read_all_above_understand_risks"))
        self.chk_quiet.setText(tr("ui.dialog.disclaimer.do_not_show_again_until_next_version"))
        self.btn_ok.setText(tr("ui.dialog.disclaimer.continue"))
        if self._btn_cancel is not None:
            self._btn_cancel.setText(tr("ui.dialog.disclaimer.quit"))
        if resize:
            self.fit_height()

    @staticmethod
    def _text(html: str) -> QLabel:
        lbl = QLabel(html)
        lbl.setWordWrap(True)
        lbl.setOpenExternalLinks(True)
        return lbl

    def accept(self) -> None:
        if not self.chk_agree.isChecked():
            return
        if self.chk_quiet.isChecked():
            QSettings().setValue(_SETTING, __version__)
        super().accept()

    def done(self, result: int) -> None:
        self._unsub()
        super().done(result)


def confirm_disclaimer(parent: QWidget | None = None) -> bool:
    """True when the user may go on: accepted now, or chose not to see it again for this version."""
    if str(QSettings().value(_SETTING, "")) == __version__:
        return True
    return bool(run_dialog(DisclaimerDialog(parent)))
