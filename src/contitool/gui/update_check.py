"""Asks GitHub for the newest release in the background and offers it.

QtNetwork rather than urllib: it takes the system's certificate store (Schannel, Keychain), which a frozen Python
on macOS does not find on its own."""

from __future__ import annotations

import json
import time

from PySide6.QtCore import QObject, QSettings, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtNetwork import QNetworkAccessManager, QNetworkReply, QNetworkRequest
from PySide6.QtWidgets import QMessageBox, QWidget

from contitool import __version__
from contitool.i18n import tr
from contitool.updates import (
    CHANNEL_CANDIDATE,
    CHECK_EVERY,
    Release,
    newer_release,
    normalize_channel,
    releases_api_url,
)

_LAST, _SKIP, _CHANNEL = "updates/last_check", "updates/skip", "updates/channel"


def get_update_channel() -> str:
    """Return the persisted update channel (`stable` or `candidate`), defaulting by build type."""
    return normalize_channel(QSettings().value(_CHANNEL, ""), current=__version__)


def set_update_channel(channel: str) -> str:
    """Persist the chosen update channel; reset cooldown and skipped version if it changed."""
    qs = QSettings()
    prev = get_update_channel()
    chosen = normalize_channel(channel, current=__version__)
    qs.setValue(_CHANNEL, chosen)
    if chosen != prev:
        qs.setValue(_LAST, 0)
        qs.setValue(_SKIP, "")
    return chosen


def channel_label(channel: str) -> str:
    """Human-readable localized name for an update channel."""
    if normalize_channel(channel, current=__version__) == CHANNEL_CANDIDATE:
        return tr("ui.update_check.candidate_release_candidates")
    return tr("ui.update_check.stable")


class UpdateChecker(QObject):
    def __init__(self, window: QWidget) -> None:
        super().__init__(window)
        self._win = window
        self._net = QNetworkAccessManager(self)
        self._busy = False

    def check(self, *, manual: bool) -> None:
        """`manual`: from the menu or Settings — always asks, and reports when up to date or unreachable.
        Otherwise at most once per CHECK_EVERY, silent unless a release the user has not skipped is out."""
        if self._busy or (not manual and time.time() - float(QSettings().value(_LAST, 0) or 0) < CHECK_EVERY):
            return
        self._busy = True
        channel = get_update_channel()
        req = QNetworkRequest(QUrl(releases_api_url(channel)))
        req.setRawHeader(b"Accept", b"application/vnd.github+json")
        req.setRawHeader(b"User-Agent", f"ContiTool/{__version__}".encode())
        req.setTransferTimeout(10_000)
        reply = self._net.get(req)
        reply.finished.connect(lambda: self._done(reply, manual, channel))

    def _done(self, reply: QNetworkReply, manual: bool, channel: str) -> None:
        self._busy = False
        reply.deleteLater()
        try:
            if reply.error() != QNetworkReply.NetworkError.NoError:
                raise ValueError(reply.errorString())
            data = json.loads(bytes(reply.readAll().data()))
        except ValueError as exc:
            if manual:
                QMessageBox.warning(
                    self._win,
                    tr("ui.update_check.checking_updates"),
                    tr("ui.update_check.could_not_reach_github_exc", exc=exc),
                )
            return
        QSettings().setValue(_LAST, time.time())
        release = newer_release(data, __version__, channel=channel)
        if release is None:
            if manual:
                ch_txt = channel_label(channel)
                QMessageBox.information(
                    self._win,
                    tr("ui.update_check.checking_updates"),
                    tr(
                        "ui.update_check.you_have_latest_contitool_version_update_channel",
                        version=__version__,
                        ch_txt=ch_txt,
                    ),
                )
            return
        if manual or QSettings().value(_SKIP, "") != release.version:
            self._offer(release)

    def _offer(self, release: Release) -> None:
        box = QMessageBox(self._win)
        box.setIcon(QMessageBox.Icon.Information)
        box.setWindowTitle(tr("ui.update_check.contitool_update"))
        if release.prerelease:
            box.setText(
                tr(
                    "ui.update_check.contitool_version_release_candidate_out_you_have",
                    version=release.version,
                    version_2=__version__,
                )
            )
            box.setInformativeText(
                tr("ui.update_check.early_preview_build_candidate_channel_some_features")
            )
        else:
            box.setText(
                tr(
                    "ui.update_check.contitool_version_out_you_have_version_2",
                    version=release.version,
                    version_2=__version__,
                )
            )
            box.setInformativeText(
                tr("ui.update_check.download_archive_unpack_it_into_new_folder")
            )
        download = box.addButton(tr("ui.update_check.download"), QMessageBox.ButtonRole.AcceptRole)
        notes = box.addButton(tr("ui.update_check.whats_new"), QMessageBox.ButtonRole.ActionRole)
        skip = box.addButton(tr("ui.update_check.skip_version"), QMessageBox.ButtonRole.DestructiveRole)
        box.addButton(tr("ui.update_check.later"), QMessageBox.ButtonRole.RejectRole)
        box.exec()
        clicked = box.clickedButton()
        if clicked is download:
            QDesktopServices.openUrl(QUrl(release.download))
        elif clicked is notes:
            QDesktopServices.openUrl(QUrl(release.page))
        elif clicked is skip:
            QSettings().setValue(_SKIP, release.version)
