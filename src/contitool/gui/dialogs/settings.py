"""Application settings dialog (update channel selector: stable vs candidate)."""

from __future__ import annotations

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QRadioButton,
    QVBoxLayout,
    QWidget,
)

from contitool import __version__
from contitool.gui import motion
from contitool.gui.update_check import get_update_channel, set_update_channel
from contitool.gui.widgets.page import Callout, Dialog, Section, button, hint
from contitool.i18n import tr
from contitool.updates import CHANNEL_CANDIDATE, CHANNEL_STABLE


class SettingsDialog(Dialog):
    """Settings dialog for selecting the ContiTool auto-update channel (`stable` or `candidate`)."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(
            parent,
            tr("common.settings_2"),
            tr("ui.dialog.settings.installed_version_contitool_version", version=__version__),
            width=560,
        )
        self.initial_channel = get_update_channel()
        self.selected_channel = self.initial_channel
        self.check_now_requested = False

        self.animations = QCheckBox(tr("ui.dialog.settings.smooth_transitions"))
        self.animations.setChecked(bool(QSettings().value(motion.SETTING, True, type=bool)))
        self.body.addWidget(self.animations)
        if motion.reduced_motion():
            self.animations.setChecked(False)
            self.animations.setEnabled(False)
            self.body.addWidget(hint(tr("ui.dialog.settings.reduced_motion_enabled_system_settings")))

        sec = Section()
        sec.set_text(
            tr("ui.dialog.settings.updates"),
            tr("ui.dialog.settings.which_releases_should_contitool_look_github"),
        )

        self._group = QButtonGroup(self)

        self.rb_stable = QRadioButton(tr("ui.dialog.settings.stable_releases"))
        self._group.addButton(self.rb_stable)
        lbl_stable = hint(
            tr("ui.dialog.settings.tested_releases_everyday_use")
        )
        lbl_stable.setContentsMargins(24, 0, 0, 6)

        self.rb_candidate = QRadioButton(tr("ui.dialog.settings.preview_stable_releases"))
        self._group.addButton(self.rb_candidate)
        lbl_cand = hint(
            tr("ui.dialog.settings.get_early_access_new_features_stable_versions")
        )
        lbl_cand.setContentsMargins(24, 0, 0, 2)

        box_lay = QVBoxLayout()
        box_lay.setContentsMargins(0, 2, 0, 2)
        box_lay.setSpacing(5)
        box_lay.addWidget(self.rb_stable)
        box_lay.addWidget(lbl_stable)
        box_lay.addSpacing(6)
        box_lay.addWidget(self.rb_candidate)
        box_lay.addWidget(lbl_cand)
        sec.body.addLayout(box_lay)
        self.body.addWidget(sec)

        self.warn_candidate = Callout("warn")
        self.warn_candidate.label.setText(
            tr("ui.dialog.settings.preview_versions_may_contain_bugs_use_bench")
        )
        self.body.addWidget(self.warn_candidate)

        if self.initial_channel == CHANNEL_CANDIDATE:
            self.rb_candidate.setChecked(True)
        else:
            self.rb_stable.setChecked(True)
        self.rb_stable.toggled.connect(self._sync_ui)
        self.rb_candidate.toggled.connect(self._sync_ui)
        self._sync_ui()

        self.btn_check = button(
            tr("ui.dialog.settings.save_check_updates"),
            "GhostBtn",
            slot=self._save_and_check, symbol="refresh",
        )
        self.btn_save = button(tr("common.save"), "PrimaryBtn", slot=self._save_only)
        self.finish(self.btn_check, ok=self.btn_save)

    def _current_choice(self) -> str:
        return CHANNEL_CANDIDATE if self.rb_candidate.isChecked() else CHANNEL_STABLE

    def _sync_ui(self) -> None:
        self.warn_candidate.setVisible(self.rb_candidate.isChecked())
        if self._btn_cancel is not None:
            self.fit_height()

    def _save_only(self) -> None:
        self._save(check_now=False)

    def _save_and_check(self) -> None:
        self._save(check_now=True)

    def _save(self, *, check_now: bool) -> None:
        if self.animations.isEnabled():
            QSettings().setValue(motion.SETTING, self.animations.isChecked())
        self.selected_channel = set_update_channel(self._current_choice())
        self.check_now_requested = check_now
        self.accept()
