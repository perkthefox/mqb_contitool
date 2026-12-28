"""QApplication bootstrap for ContiTool Desktop Studio."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from PySide6.QtCore import QLocale, QSettings, Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication

from contitool import __version__, session_log
from contitool.can import dpdu
from contitool.gui.language import LANGUAGE_SETTING as _LANG_SETTING
from contitool.gui.language import QtTranslations, save_ui_lang
from contitool.gui.main_window import MainWindow
from contitool.gui.scroll_guard import install_scroll_guard
from contitool.gui.theme import apply_theme, build_app_icon
from contitool.i18n import lang_from_locale, normalize_lang_code, set_lang

__all__ = ["create_window", "detect_gui_system_lang", "resolve_startup_lang", "run_gui", "save_ui_lang"]

_APP: QApplication | None = None
_QT_TRANSLATIONS: QtTranslations | None = None


def detect_gui_system_lang() -> str:
    """Use the first installed language that matches the OS preferences."""
    loc = QLocale.system()
    ui_langs = list(loc.uiLanguages() or ())
    for language in ui_langs:
        if match := normalize_lang_code(language):
            return match
    if loc.language() == QLocale.Language.Russian:
        return "ru"
    return lang_from_locale(loc.name())


def resolve_startup_lang(*, explicit_lang: str | None = None) -> str:
    """Check CLI/environment overrides, saved selection, then OS language preferences."""
    for candidate in (explicit_lang, os.environ.get("CONTI_CP_LANG")):
        norm = normalize_lang_code(candidate)
        if norm:
            return norm
    saved = normalize_lang_code(str(QSettings().value(_LANG_SETTING, "") or ""))
    if saved:
        return saved
    return detect_gui_system_lang()


def _ensure_app() -> QApplication:
    global _APP, _QT_TRANSLATIONS
    app = QApplication.instance()
    if app is None:
        QGuiApplication.setHighDpiScaleFactorRoundingPolicy(
            Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
        )
        app = QApplication(sys.argv)
    assert isinstance(app, QApplication)
    _APP = app
    app.setApplicationName("ContiTool")
    app.setApplicationVersion(__version__)
    app.setOrganizationName("PerkTheFox")
    app.setWindowIcon(build_app_icon())
    if _QT_TRANSLATIONS is None or _QT_TRANSLATIONS.app is not app:
        _QT_TRANSLATIONS = QtTranslations(app)
    _QT_TRANSLATIONS.bind()
    apply_theme(app)
    install_scroll_guard(app)
    return app


def create_window() -> tuple[QApplication, MainWindow]:
    """Instantiate QApplication (if needed) and MainWindow (used both by app entry & GUI tests)."""
    app = _ensure_app()
    win = MainWindow()
    return app, win


_BUNDLED_DLLS: list[object] = []  # kept loaded for the life of the process


def _use_bundled_openssl() -> None:
    """Windows build: make Qt use the OpenSSL that ships with ContiTool.

    Qt's TLS backend loads OpenSSL by file name (libssl-3-x64.dll), and Windows searches System32 before ContiTool's
    own _internal folder. A copy of another OpenSSL version left there by other software then breaks the first HTTPS
    request, the update check ("The procedure entry point CRYPTO_calloc could not be located"). A DLL loaded once by
    full path is what every later load by name gets, so the bundled pair is loaded first, libcrypto before libssl.
    A DLL that still cannot be loaded fails quietly instead of stopping the program with a system box."""
    if sys.platform != "win32":
        return
    import ctypes

    sem_failcriticalerrors, sem_noopenfileerrorbox = 0x0001, 0x8000
    ctypes.windll.kernel32.SetErrorMode(sem_failcriticalerrors | sem_noopenfileerrorbox)
    base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    for name in ("libcrypto-3-x64.dll", "libssl-3-x64.dll"):
        dll = base / name if (base / name).is_file() else next(base.rglob(name), base / name)
        if dll.is_file():
            try:
                _BUNDLED_DLLS.append(ctypes.WinDLL(str(dll)))
            except OSError:
                pass  # Qt then falls back to Schannel


def run_gui(*, explicit_lang: str | None = None) -> int:
    """Launch the ContiTool Desktop GUI event loop."""
    from contitool.gui.dialogs.disclaimer import confirm_disclaimer
    from contitool.report import failure_from_exception

    _use_bundled_openssl()

    _ensure_app()
    set_lang(resolve_startup_lang(explicit_lang=explicit_lang))
    session_log.start_session(mode="gui", argv=sys.argv[1:])
    app, win = create_window()
    win.show()
    if not confirm_disclaimer(win):
        session_log.stop_session(exit_reason="disclaimer_declined")
        return 0
    if getattr(sys, "frozen", False):  # a release build; one run from source is its own newest version
        win.updates.check(manual=False)
    reporting = False

    def excepthook(exc_type, exc, tb) -> None:  # noqa: ANN001 - any error Qt slots let through: offer a report
        nonlocal reporting
        sys.__excepthook__(exc_type, exc, tb)
        if issubclass(exc_type, Exception):
            session_log.record_exception("gui", exc_type, exc, tb)
        if reporting or not issubclass(exc_type, Exception):
            return
        reporting = True
        try:
            win.offer_problem_report(failure_from_exception(exc_type, exc, tb, win.runner.started_at or win._opened_at))
        finally:
            reporting = False

    sys.excepthook = excepthook
    # The VW driver wants its links stopped before the process goes away: a VCI left with a stale monitor link
    # drops the next session about 2 s after it connects.
    app.aboutToQuit.connect(dpdu.close_session)
    app.aboutToQuit.connect(lambda: session_log.stop_session(exit_reason="quit"))
    return app.exec()
