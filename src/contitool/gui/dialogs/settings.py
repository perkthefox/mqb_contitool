"""Application settings dialog (update channel selector: stable vs candidate)."""

from __future__ import annotations

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QButtonGroup, QCheckBox, QRadioButton, QVBoxLayout, QWidget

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
            tr("Настройки", "Settings"),
            tr(
                f"Установлена версия ContiTool {__version__}",
                f"Installed version: ContiTool {__version__}",
            ),
            width=560,
        )
        self.initial_channel = get_update_channel()
        self.selected_channel = self.initial_channel
        self.check_now_requested = False

        self.animations = QCheckBox(tr("Плавные переходы", "Smooth transitions"))
        self.animations.setChecked(QSettings().value(motion.SETTING, True, type=bool))
        self.body.addWidget(self.animations)
        if motion.reduced_motion():
            self.animations.setChecked(False)
            self.animations.setEnabled(False)
            self.body.addWidget(hint(tr(
                "В системе включено уменьшение движения.",
                "Reduced motion is enabled in system settings.",
            )))

        sec = Section()
        sec.set_text(
            tr("Обновления", "Updates"),
            tr(
                "Какие версии предлагать при проверке на GitHub?",
                "Which releases should ContiTool look for on GitHub?",
            ),
        )

        self._group = QButtonGroup(self)

        self.rb_stable = QRadioButton(tr("Стабильные версии", "Stable releases"))
        self._group.addButton(self.rb_stable)
        lbl_stable = hint(
            tr(
                "Проверенные версии для повседневной работы.",
                "Tested releases for everyday use.",
            )
        )
        lbl_stable.setContentsMargins(24, 0, 0, 6)

        self.rb_candidate = QRadioButton(tr("Тестовые и стабильные версии", "Preview and stable releases"))
        self._group.addButton(self.rb_candidate)
        lbl_cand = hint(
            tr(
                "Новые функции до официального выпуска и стабильные версии после выхода.",
                "Get early access to new features and stable versions when released.",
            )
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
            tr(
                "<b>В тестовых версиях возможны ошибки.</b> Работайте на стенде. Перед изменениями сохраните полную резервную копию. "
                "Вы можете вернуться к стабильным версиям в любой момент.",
                "<b>Preview versions may contain bugs.</b> Use a bench and make a full backup before making changes. "
                "You can switch back to stable releases at any time.",
            )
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
            tr("Сохранить и проверить обновления", "Save and check for updates"),
            "GhostBtn",
            slot=self._save_and_check, symbol="refresh",
        )
        self.btn_save = button(tr("Сохранить", "Save"), "PrimaryBtn", slot=self._save_only)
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
