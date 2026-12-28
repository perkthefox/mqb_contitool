"""Small, single-stroke pictograms shared by the shell, workspaces and dialogs."""

from __future__ import annotations

from functools import lru_cache

from PySide6.QtCore import QByteArray, QSize, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QAbstractButton

from contitool.gui import theme

# Each drawing uses a 24 unit viewBox. Keep the stroke independent of the platform font.
_PATHS = {
    "home": "M3 11 12 3 21 11V20H15V14H9V20H3Z",
    "grid": "M3 3H10V10H3ZM14 3H21V10H14ZM3 14H10V21H3ZM14 14H21V21H14Z",
    "network": "M9 2H15V8H9ZM3 16H9V22H3ZM15 16H21V22H15ZM12 8V12M6 16V12H18V16",
    "gateway": "M4 5H20V19H4ZM8 2V5M12 2V5M16 2V5M8 19V22M12 19V22M16 19V22M8 10H16M8 14H11",
    "cluster": "M2 17V13A10 10 0 0 1 22 13V17Q22 19 20 19H4Q2 19 2 17ZM5.8 13A6.2 6.2 0 0 1 12 6.8M11 15L17 9M12 15H11",
    "bcm": "M3 4H21V20H3ZM7 8H12V12H7ZM16 8H17M16 12H17M7 16H17",
    "radar": "M4 20L14.5 9.5M4 20H19M4 20V5M9 5Q19 5 19 15M9 2Q22 2 22 15M9 9Q15 9 15 15",
    "steering": "M21.5 12A9.5 9.5 0 1 1 2.5 12A9.5 9.5 0 1 1 21.5 12ZM3 10H21M3 13Q10 13 10 21M21 13Q14 13 14 21M11.5 13H12.5",
    "camera": "M3 7H7L9 4H15L17 7H21V19H3ZM12 9A4 4 0 1 1 12 17A4 4 0 1 1 12 9",
    "terminal": "M4 4H20Q22 4 22 6V18Q22 20 20 20H4Q2 20 2 18V6Q2 4 4 4ZM6 9L9 12L6 15M12 15H17",
    "route": "M6 19A2 2 0 1 0 6 15A2 2 0 0 0 6 19M18 9A2 2 0 1 0 18 5A2 2 0 0 0 18 9M8 17H15A3 3 0 0 0 15 11H9A3 3 0 0 1 9 7H16",
    "plug": "M8 3V8M16 3V8M5 8H19M6 8V12A6 6 0 0 0 18 12V8M12 18V22",
    "tune": "M3 7H8M13 7H21M3 17H12M17 17H21M8 7A2.5 2.5 0 1 1 13 7A2.5 2.5 0 1 1 8 7M12 17A2.5 2.5 0 1 1 17 17A2.5 2.5 0 1 1 12 17",
    "book": "M12 6Q7 3 2 5V19Q7 17 12 20Q17 17 22 19V5Q17 3 12 6V20",
    "scan": "M9 4H5Q3 4 3 6V9M15 4H19Q21 4 21 6V9M3 15V18Q3 20 5 20H9M21 15V18Q21 20 19 20H15M3 12H21",
    "folder": "M3 6Q3 4 5 4H10L13 7H19Q21 7 21 9V18Q21 20 19 20H5Q3 20 3 18ZM3 10H21",
    "files": "M8 3H16L21 8V17H8ZM16 3V8H21M4 7V21H17",
    "download": "M12 3V15L7 10M12 15L17 10M4 15V20H20V15",
    "upload": "M12 16V3L7 8M12 3L17 8M4 15V20H20V15",
    "history": "M3 11A9 9 0 1 1 5 18M3 5V11H9M12 7V12L15 14",
    "refresh": "M3 10A9 9 0 0 1 20 8M20 3V8H15M21 14A9 9 0 0 1 4 16M4 21V16H9",
    "log": "M7 5H21M7 12H21M7 19H21M3 5H3.2M3 12H3.2M3 19H3.2",
    "copy": "M8 8H20V21H8ZM15 5V3H4V16H5",
    "file": "M5 2H15L20 7V22H5ZM14 2V8H20M9 12H16M9 16H14",
    "chip": "M5 5H19V19H5ZM9 9H15V15H9ZM9 2V5M15 2V5M9 19V22M15 19V22M2 9H5M2 15H5M19 9H22M19 15H22",
    "link": "M10 14L14 10M8 11L5 14A4 4 0 0 0 11 20L14 17M10 7L13 4A4 4 0 0 1 19 10L16 13",
    "shield": "M12 2L20 5V11Q20 18 12 22Q4 18 4 11V5ZM8.5 12L11 14.5L15.5 9.5",
    "key": "M9 14A6 6 0 1 1 14 9L22 17V21H18V18H15V15H12ZM7 7H7.2",
    "wave": "M2 12H6L9 4L14 20L17 12H22",
    "alert": "M12 3L22 20H2ZM12 9V13M12 16V16.25",
    "info": "M21 12A9 9 0 1 1 3 12A9 9 0 1 1 21 12ZM12 11V16M12 7.5V7.7",
    "next": "M9 5L16 12L9 19",
    "back": "M20 12H4M11 5L4 12L11 19",
    "down": "M5 9L12 16L19 9",
    "close": "M6 6L18 18M18 6L6 18",
    "check": "M4 12L9 17L20 6",
    "send": "M3 4L22 12L3 20L6 12ZM6 12H21",
    "pause": "M8 5V19M16 5V19",
    "play": "M6 4L20 12L6 20Z",
    "trash": "M4 6H20M9 6V3H15V6M6 6L7 21H17L18 6M10 10V17M14 10V17",
    "transfer": "M3 7H20L16 3M21 17H4L8 21",
    "search": "M17 10A7 7 0 1 1 3 10A7 7 0 1 1 17 10ZM15 15L21 21",
    "save": "M4 3H17L21 7V21H3V3ZM8 3V9H16V3M7 21V14H17V21",
}


@lru_cache(maxsize=256)
def pixmap(name: str, color: str, size: int) -> QPixmap:
    """Return a high-resolution pixmap with a logical edge of size pixels."""
    data = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
        f'<path d="{_PATHS[name]}" stroke="{color}" stroke-width="1.75" '
        'stroke-linecap="round" stroke-linejoin="round" fill="none"/></svg>'
    )
    pix = QPixmap(size * 2, size * 2)
    pix.fill(Qt.GlobalColor.transparent)
    renderer = QSvgRenderer(QByteArray(data.encode()))
    painter = QPainter(pix)
    renderer.render(painter)
    painter.end()
    pix.setDevicePixelRatio(2)
    return pix


def icon(name: str, color: str = theme.TEXT_SECONDARY, size: int = 18) -> QIcon:
    result = QIcon(pixmap(name, color, size))
    result.addPixmap(pixmap(name, theme.ACCENT_TEXT, size), QIcon.Mode.Normal, QIcon.State.On)
    result.addPixmap(pixmap(name, theme.DISABLED, size), QIcon.Mode.Disabled)
    return result


def decorate(btn: QAbstractButton, name: str, *, size: int = 17, color: str | None = None) -> None:
    if color is None:
        color = theme.ON_ACCENT if btn.objectName() == "PrimaryBtn" else theme.TEXT_SECONDARY
    btn.setIcon(icon(name, color, size))
    btn.setIconSize(QSize(size, size))
