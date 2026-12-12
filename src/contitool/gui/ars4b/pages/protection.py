"""Read-only overview and independent tabs for drafts, files and keys."""

from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QTabBar, QVBoxLayout, QWidget

from contitool.gui import motion
from contitool.gui.ars4b.pages.access import build_access_banner
from contitool.gui.ars4b.pages.image import build_local_image
from contitool.gui.ars4b.pages.keys import build_radar_keys
from contitool.gui.ars4b.pages.settings import build_settings
from contitool.gui.screens.ars4b_overview import RadarOverview
from contitool.gui.widgets.page import Callout, Section, hint
from contitool.i18n import tr

if TYPE_CHECKING:
    from contitool.gui.screens.ars4b import Ars4bScreen


def build_protection_page(screen: Ars4bScreen, lay: QVBoxLayout) -> None:
    """Show observed data first. Switching views never starts an operation."""
    lay.setSpacing(12)
    state = screen.session.status
    overview = RadarOverview(
        state, version=str(screen.session.passport.get("sw_version") or "").strip(), offline=screen._offline_mode
    )
    mode, _ = screen._classify_fw_mode()
    access = build_access_banner(screen, page_key="cp_keys")
    if access is not None:
        if mode == "series_locked" and isinstance(access, Section):
            screen._secondary_section(lay, "access", access)
        elif mode in ("engineering_x", "series_open"):
            overview.details.body.addWidget(access)
        else:
            lay.addWidget(access)
    if not screen._offline_mode and screen._xcp_available() and mode not in ("series_locked", "in_vfbl"):
        overview.details.body.addWidget(hint(tr("XCP UPLOAD 0xF5 (240 Б)", "XCP UPLOAD 0xF5 (240 B)")))
    screen._fold_section("technical", overview.details)

    # Keep restrictions, unsupported states and outstanding work outside any hidden view.
    live_cf_patch = state.get("code_flash_patch")
    if isinstance(live_cf_patch, dict) and live_cf_patch.get("swap_legacy_caller"):
        leg_warn = Callout("warn")
        leg_warn.label.setText(
            tr(
                "<b>Устаревший патч SWaP (до rc27).</b> В памяти радара (0x3C00) остались заводские "
                "коды FeC. Они могут отличаться от прошивки и вызывать ошибку U101400.",
                "<b>Legacy SWaP patch (before rc27).</b> The factory FeC codes in radar memory (0x3C00) "
                "can differ from the firmware and cause fault U101400.",
            )
        )
        lay.addWidget(leg_warn)
    resume_auto = screen._peek_resume_dir("ars4b_auto", dumps=True, state_file="app_state.json")
    if resume_auto is not None:
        res_callout = Callout("info")
        res_callout.label.setText(
            tr(
                f"<b>Чтение было прервано.</b> При следующем запуске оно продолжится с сохранённой позиции "
                f"в папке <code>{resume_auto.name}</code>.",
                f"<b>Reading was interrupted.</b> The next read will resume from the position saved "
                f"in <code>{resume_auto.name}</code>.",
            )
        )
        lay.addWidget(res_callout)

    views: list[tuple[str, str, QWidget]] = [
        ("overview", tr("Обзор", "Overview"), overview),
        ("settings", tr("Параметры", "Settings"), build_settings(screen)),
    ]
    if screen.session.patch_source_path is not None or screen.session.patch_report is not None:
        views.append(("file", tr("Файл", "File"), build_local_image(screen)))
    views.append(("keys", tr("Ключи", "Keys"), build_radar_keys(screen)))

    screen.cp_tabs = QTabBar()
    screen.cp_tabs.setObjectName("RadarTabs")
    screen.cp_tabs.setAccessibleName(tr("Разделы защиты компонентов", "Component protection views"))
    screen.cp_tabs.setExpanding(False)
    screen.cp_tabs.setDrawBase(False)
    screen.cp_tabs.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
    lay.addWidget(screen.cp_tabs)
    for key, title, panel in views:
        i = screen.cp_tabs.addTab(title)
        screen.cp_tabs.setTabData(i, key)
        if key == screen._cp_view:
            screen.cp_tabs.setCurrentIndex(i)
        lay.addWidget(panel)

    def activate(index: int, *, animate: bool = True) -> None:
        screen._cp_view = views[index][0]
        for i, (_, _, panel) in enumerate(views):
            panel.setVisible(i == index)
        if animate:
            screen.page_area.verticalScrollBar().setValue(0)
            motion.reveal(views[index][2])

    activate(screen.cp_tabs.currentIndex(), animate=False)
    screen.cp_tabs.currentChanged.connect(activate)
