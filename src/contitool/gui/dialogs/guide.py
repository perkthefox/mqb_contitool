"""Bench reference: wiring diagrams (J533 T20 & Kombi T18), programmer rule, IKA keys, and FAQ."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QWidget,
)

from contitool.gui import motion
from contitool.gui.widgets.page import Callout, Dialog, Section, group_label, row
from contitool.gui.widgets.pinout_card import ElvPinoutCard, KombiPinoutCard, MrrPinoutCard, PinoutCard
from contitool.i18n import localized, source_text, tr


def _text() -> QLabel:
    lbl = QLabel()
    lbl.setWordWrap(True)
    lbl.setTextFormat(Qt.TextFormat.RichText)
    lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
    return lbl


class GuideDialog(Dialog):
    """Everything someone needs before touching the ECU or cluster on the bench."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(
            parent,
            tr("common.help"),
            tr("ui.dialog.guide.bench_wiring_diagrams_memory_reading_module_pairing"),
            width=960,
        )
        self._scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        track = QFrame()
        track.setObjectName("ModeTrack")
        track_lay = QHBoxLayout(track)
        track_lay.setContentsMargins(2, 2, 2, 2)
        track_lay.setSpacing(2)

        self.pinout_stack = QStackedWidget()
        self.card_j533 = PinoutCard(stacked=True)
        self.card_kombi = KombiPinoutCard(stacked=True)
        self.card_elv = ElvPinoutCard(stacked=True)
        self.card_mrr = MrrPinoutCard(stacked=True)
        self.pinout_stack.addWidget(self.card_j533)
        self.pinout_stack.addWidget(self.card_kombi)
        self.pinout_stack.addWidget(self.card_elv)
        self.pinout_stack.addWidget(self.card_mrr)

        tabs = QButtonGroup(self)
        self.btn_tab_j533 = QPushButton(tr("ui.dialog.guide.j533_gateway_t20"))
        self.btn_tab_kombi = QPushButton(tr("ui.dialog.guide.instrument_cluster_t18"))
        self.btn_tab_elv = QPushButton(tr("ui.dialog.guide.steering_lock_elv_t4"))
        self.btn_tab_mrr = QPushButton(tr("ui.dialog.guide.mrr_radar_t8"))
        tab_buttons = (self.btn_tab_j533, self.btn_tab_kombi, self.btn_tab_elv, self.btn_tab_mrr)
        for idx, b in enumerate(tab_buttons):
            b.setObjectName("TabBtn")
            b.setCheckable(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.clicked.connect(lambda _c=False, i=idx: self.pinout_stack.setCurrentIndex(i))
            tabs.addButton(b)
            track_lay.addWidget(b)

        # Auto-select the tab matching the currently active ECU in the main window (fpke -> T18; elv -> T4; mrr -> T8; j533/bcm -> T20)
        win: QWidget | None = None
        cur: QWidget | None = parent
        while cur is not None:
            if hasattr(cur, "_active_screen"):
                win = cur
                break
            w = cur.window()
            if w is not None and w is not cur and hasattr(w, "_active_screen"):
                win = w
                break
            cur = cur.parentWidget()
        if win is None and parent is not None:
            win = parent.window()
        active_screen = getattr(win, "_active_screen", "") if win is not None else ""
        tab_idx = 0
        if active_screen in ("fpke", "kombi"):
            tab_idx = 1
        elif active_screen == "elv":
            tab_idx = 2
        elif active_screen == "mrr":
            tab_idx = 3
        elif active_screen in ("j533", "bcm", "bus"):
            tab_idx = 0
        elif active_screen in ("start", "home"):
            start_scr = getattr(win, "start_screen", None)
            sel_fn = getattr(start_scr, "selected_target_kind", None)
            sel_kind = sel_fn() if callable(sel_fn) else ""
            if sel_kind == "fpke":
                tab_idx = 1
            elif sel_kind == "elv":
                tab_idx = 2
            elif sel_kind == "mrr":
                tab_idx = 3
        else:
            is_fpke_fn = getattr(win, "_is_fpke_active", None)
            if callable(is_fpke_fn) and is_fpke_fn():
                tab_idx = 1
        tab_buttons[tab_idx].setChecked(True)
        self.pinout_stack.setCurrentIndex(tab_idx)
        self.pinout_stack.currentChanged.connect(lambda _idx: motion.reveal(self.pinout_stack))

        self.body.addLayout(row(track, 1))
        self.body.addWidget(self.pinout_stack)

        self.body.addWidget(group_label(tr("ui.dialog.guide.programmer_read_j533_gateway")))
        rule = Callout("err")
        rule.label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        rule.label.setText(
            tr("ui.dialog.guide.pick_64_kb_dataflash_profile_chip_marked")
        )
        self.body.addWidget(rule)

        def _card_block(title_ru: str, title_en: str, html_ru: str, html_en: str) -> Section:
            sec = Section()
            sec.set_text(localized(title_ru, title_en))
            lbl = _text()
            lbl.setText(localized(html_ru, html_en))
            sec.body.addWidget(lbl)
            return sec

        self.body.addWidget(
            _card_block(
                source_text("labels.dialog.guide.module_pairing_key_ika", "ru"),
                source_text("labels.dialog.guide.module_pairing_key_ika", "en"),
                source_text("labels.dialog.guide.module_checks_gateway_against_its_own_16", "ru"),
                source_text("labels.dialog.guide.module_checks_gateway_against_its_own_16", "en"),
            )
        )

        self.body.addWidget(
            _card_block(
                source_text("labels.dialog.guide.workflow", "ru"),
                source_text("labels.dialog.guide.workflow", "en"),
                source_text("labels.dialog.guide.1_wire_unit_as_shown_above_configure", "ru"),
                source_text("labels.dialog.guide.1_wire_unit_as_shown_above_configure", "en"),
            )
        )

        self.body.addWidget(
            _card_block(
                source_text("labels.dialog.guide.faq", "ru"),
                source_text("labels.dialog.guide.faq", "en"),
                source_text("labels.dialog.guide.adapter_fpk_e_native_can_canable_slcan", "ru"),
                source_text("labels.dialog.guide.adapter_fpk_e_native_can_canable_slcan", "en"),
            )
        )
        self.body.addStretch(1)

        self.finish(cancel_text=tr("common.close"))
        self.resize(960, 720)
        self._fit_screen()
