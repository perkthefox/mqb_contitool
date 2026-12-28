"""Shared workspace frame. ECU-specific actions, data and editing stay in each screen."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from contitool.gui import icons, motion, theme
from contitool.gui.widgets.commands import CommandMenu
from contitool.gui.widgets.labels import PathLabel
from contitool.gui.widgets.page import Section, button, clear_layout, group_label, pill
from contitool.i18n import tr

_NAV_SYMBOLS = {
    "cp": "shield",
    "cp_keys": "shield",
    "eng": "wave",
    "swap": "grid",
    "zdc": "tune",
    "dataset": "tune",
    "dtc": "alert",
    "filter": "shield",
    "boot": "chip",
    "hw": "gateway",
    "secrets": "file",
    "keys": "key",
    "transfer": "transfer",
    "read": "download",
    "can_ctrl": "steering",
    "extra": "chip",
    "ffb": "key",
    "memory": "chip",
    "status": "wave",
    "immo": "key",
    "adapt": "link",
    "angles": "tune",
    "block": "file",
}

Field = tuple[str, str] | tuple[str, str, str]
Groups = Sequence[tuple[str, Sequence[str]]]


class _Navigation(QListWidget):
    """Keep the current section visible when the journal changes the available height."""

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        current = self.currentItem()
        if current is not None and not self.viewport().rect().contains(self.visualItemRect(current)):
            self.scrollToItem(current, self.ScrollHint.EnsureVisible)


class NavRow(QWidget):
    """Keep long function names and their changing state on independent lines."""

    def __init__(self, item: QListWidgetItem, key: str) -> None:
        super().__init__()
        self.item = item
        self._icon = _NAV_SYMBOLS[key]
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 0, 9, 0)
        layout.setSpacing(12)
        self.symbol = QLabel()
        layout.addWidget(self.symbol)
        stack = QVBoxLayout()
        stack.setContentsMargins(0, 0, 0, 0)
        stack.setSpacing(2)
        stack.setAlignment(Qt.AlignmentFlag.AlignVCenter)
        self.lbl_name = QLabel()
        self.lbl_name.setObjectName("NavName")
        self.lbl_name.setWordWrap(True)
        self.pill = pill()
        stack.addWidget(self.lbl_name)
        stack.addWidget(self.pill)
        layout.addLayout(stack, 1)

    def set_active(self, active: bool) -> None:
        self.item.setData(Qt.ItemDataRole.AccessibleTextRole, self.lbl_name.text())
        if self.lbl_name.property("active") != active:
            self.lbl_name.setProperty("active", active)
            self.lbl_name.style().unpolish(self.lbl_name)
            self.lbl_name.style().polish(self.lbl_name)
            color = theme.ACCENT_TEXT if active else theme.TEXT_MUTED
            self.symbol.setPixmap(icons.pixmap(self._icon, color, 19))
        self._fit_title()

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._fit_title()

    def _fit_title(self) -> None:
        # The list owns the row height. Allocate only the extra lines the title needs.
        title = self.lbl_name
        if not title.text() or title.width() <= 0:
            return
        extra = max(0, title.heightForWidth(title.width()) - title.fontMetrics().height())
        height = 51 + extra
        if self.item.sizeHint().height() != height:
            self.item.setSizeHint(QSize(0, height))


class UnitScreen(QWidget):
    """One layout for all seven workspaces, including both cluster variants."""

    close_requested = Signal()

    def _device_commands(
        self, poll: Callable[[], object], export: Callable[[], object], terminal: Callable[[], object]
    ) -> CommandMenu:
        menu = CommandMenu()
        self.btn_poll_top = menu.add("refresh", poll)
        self.btn_export_top = menu.add("file", export)
        self.btn_term_top = menu.add("terminal", terminal)
        return menu

    def _build_workspace(self, family: str, groups: Groups, actions: CommandMenu) -> QVBoxLayout:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        self._expanded_sections: set[str] = set()
        self.sec_id = self._identity_bar(family, actions)
        outer.addWidget(self.sec_id)
        split = QHBoxLayout()
        split.setSpacing(0)
        split.addWidget(self._navigation(groups))
        self.page_area = QScrollArea()
        self.page_area.setWidgetResizable(True)
        self.page_area.setFrameShape(QFrame.Shape.NoFrame)
        # Keep both viewports the same width when the journal changes the
        # available height. An inactive scrollbar is transparent in the theme.
        for area in (self.nav, self.page_area):
            area.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        split.addWidget(self.page_area, 1)
        outer.addLayout(split, 1)
        return outer

    def _secondary_section(self, layout: QVBoxLayout, key: str, section: Section) -> None:
        self._fold_section(key, section)
        layout.addWidget(section)

    def _fold_section(self, key: str, section: Section) -> None:
        """Preserve the disclosure state on refresh without saving it to user settings."""

        def remember(opened: bool) -> None:
            if opened:
                self._expanded_sections.add(key)
            else:
                self._expanded_sections.discard(key)

        section.make_collapsible(key in self._expanded_sections, remember)

    def _identity_bar(self, family: str, actions: CommandMenu) -> QFrame:
        bar = QFrame()
        bar.setObjectName("IdentityBar")
        body = QVBoxLayout(bar)
        body.setContentsMargins(22, 12, 22, 12)
        body.setSpacing(0)
        line = QHBoxLayout()
        line.setSpacing(12)
        address = QLabel(family)
        address.setAlignment(Qt.AlignmentFlag.AlignCenter)
        address.setFont(theme.mono_font(16, bold=True))
        address.setObjectName("UnitAddress")
        address.setFixedSize(42, 42)
        line.addWidget(address)
        identity = QVBoxLayout()
        identity.setSpacing(4)
        head = QHBoxLayout()
        head.setSpacing(10)
        self.lbl_pn = QLabel()
        self.lbl_pn.setObjectName("PartNumber")
        self.lbl_pn.setFont(theme.mono_font(17, bold=True))
        self.lbl_pn.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lbl_sys = PathLabel()
        self.lbl_sys.setObjectName("Hint")
        head.addWidget(self.lbl_pn)
        head.addWidget(self.lbl_sys, 1)
        identity.addLayout(head)
        source = QHBoxLayout()
        source.setSpacing(10)
        self.pill_source = QLabel()
        self.pill_source.setObjectName("Hint")
        source.addWidget(self.pill_source)
        self.lbl_folder = PathLabel()
        self.lbl_folder.setObjectName("Hint")
        source.addWidget(self.lbl_folder, 1)
        identity.addLayout(source)
        line.addLayout(identity, 1)

        self.btn_details = button("", "Chip", symbol="info")
        self.btn_details.setCheckable(True)
        line.addWidget(self.btn_details)
        self.action_menu = actions
        line.addWidget(actions)
        self.btn_close = button("", "GhostBtn", slot=self.close_requested.emit, symbol="close")
        self.btn_close_top = self.btn_close
        line.addWidget(self.btn_close)
        body.addLayout(line)

        self.details = motion.Disclosure()
        self.grid_id = QGridLayout(self.details.content)
        self.grid_id.setContentsMargins(0, 14, 0, 3)
        self.grid_id.setHorizontalSpacing(20)
        self.grid_id.setVerticalSpacing(4)
        self.btn_details.toggled.connect(self.details.expand)
        body.addWidget(self.details)
        return bar

    def _set_passport(self, fields: Sequence[Field], extra: Sequence[Field] = ()) -> None:
        """Show addresses and the data source at all times. Expand the full, selectable passport on demand."""
        self.btn_details.setText(tr("common.ecu_details"))
        self.action_menu.setText(tr("common.actions"))
        self.action_menu.setAccessibleName(tr("ui.unit_screen.ecu_actions"))
        self.btn_close.setText(tr("common.close_ecu"))
        self.btn_details.setVisible(bool(fields or extra))
        if not fields and not extra:
            self.btn_details.setChecked(False)
        clear_layout(self.grid_id)
        columns = min(4, max(1, len(fields)))
        for i in range(4):
            self.grid_id.setColumnStretch(i, int(i < columns))
        for i, field in enumerate(fields):
            row, col = divmod(i, columns)
            self._add_field(field, row, col)
        start = (len(fields) + columns - 1) // columns
        for i, field in enumerate(extra):
            self._add_field(field, start + i, 0, span=columns)

    def _add_field(self, field: Field, row: int, col: int, span: int = 1) -> None:
        caption, text = field[:2]
        label = group_label(caption)
        value = QLabel()
        value.setTextFormat(Qt.TextFormat.PlainText)
        value.setText(text)
        value.setFont(theme.mono_font(12))
        value.setWordWrap(True)
        value.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse | Qt.TextInteractionFlag.TextSelectableByKeyboard
        )
        if len(field) == 3 and field[2]:
            theme.set_tone(value, field[2])
        self.grid_id.addWidget(label, 2 * row, col, 1, span)
        self.grid_id.addWidget(value, 2 * row + 1, col, 1, span)

    def _navigation(self, groups: Groups) -> QWidget:
        pane = QFrame()
        pane.setObjectName("NavPane")
        pane.setFixedWidth(266)
        layout = QVBoxLayout(pane)
        layout.setContentsMargins(7, 5, 1, 0)
        layout.setSpacing(4)
        self.nav = _Navigation()
        self._short = False
        self._restore_summary = False
        self.nav.setObjectName("Nav")
        self.nav.setMinimumHeight(66)
        # A document can be populated while still hidden. Relayout embedded rows
        # when the viewport first receives its actual width.
        self.nav.setResizeMode(QListWidget.ResizeMode.Adjust)
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.nav.setVerticalScrollMode(QListWidget.ScrollMode.ScrollPerPixel)
        self.nav_rows: dict[str, NavRow] = {}
        self._nav_items: dict[str, QListWidgetItem] = {}
        self._group_labels: dict[str, QLabel] = {}
        for group, keys in groups:
            heading = QListWidgetItem(self.nav)
            heading.setFlags(Qt.ItemFlag.NoItemFlags)
            heading.setSizeHint(QSize(0, 30))
            label = group_label()
            label.setContentsMargins(12, 5, 0, 0)
            self.nav.setItemWidget(heading, label)
            self._group_labels[group] = label
            for key in keys:
                item = QListWidgetItem(self.nav)
                item.setData(Qt.ItemDataRole.UserRole, key)
                item.setSizeHint(QSize(0, 51))
                entry = NavRow(item, key)
                self.nav.setItemWidget(item, entry)
                self.nav_rows[key] = entry
                self._nav_items[key] = item
        self.nav_selection = motion.Selection(self.nav.viewport())
        self.nav.currentItemChanged.connect(self._on_nav)
        layout.addWidget(self.nav, 1)

        self.nav_dumps = QFrame()
        self.nav_dumps.setObjectName("NavDumps")
        summary = QVBoxLayout(self.nav_dumps)
        summary.setContentsMargins(12, 5, 12, 12)
        summary.setSpacing(0)
        self.ledger_title = button("", "LedgerToggle", symbol="down")
        self.ledger_title.setCheckable(True)
        self.ledger_title.setChecked(True)
        summary.addWidget(self.ledger_title)
        content = motion.Disclosure(expanded=True)
        self.ledger = QVBoxLayout(content.content)
        self.ledger.setContentsMargins(1, 5, 1, 0)
        self.ledger.setSpacing(6)
        self.ledger_title.toggled.connect(content.expand)
        self.ledger_title.toggled.connect(self._show_ledger_indicator)
        self.ledger_title.clicked.connect(self._remember_summary_choice)
        summary.addWidget(content)
        layout.addWidget(self.nav_dumps)
        return pane

    def _remember_summary_choice(self) -> None:
        self._restore_summary = False

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        short = self.height() < 410
        if short == self._short:
            return
        self._short = short
        if short:
            self._restore_summary = self.ledger_title.isChecked()
            self.ledger_title.setChecked(False)
        elif self._restore_summary:
            self.ledger_title.setChecked(True)
            self._restore_summary = False

    def _show_ledger_indicator(self, expanded: bool) -> None:
        icons.decorate(self.ledger_title, "down" if expanded else "next", size=16)

    def _on_nav(self, item: QListWidgetItem | None, prev: QListWidgetItem | None) -> None:
        key = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        if key not in self.nav_rows:
            return
        changed = self._key != key
        self._key = key
        self.nav_selection.follow(self.nav_rows[key])
        for k, entry in self.nav_rows.items():
            entry.set_active(k == key)
        self._render_page()
        if changed:
            motion.reveal(self.page_area.viewport())

    def _render_page(self) -> None:
        raise NotImplementedError

    @staticmethod
    def _new_page() -> tuple[QWidget, QVBoxLayout]:
        """Bound the reading width while keeping wide tables and forms reachable."""
        page = QWidget()
        page.setObjectName("PageCanvas")
        outer = QHBoxLayout(page)
        outer.setContentsMargins(24, 16, 14, 14)
        outer.setSpacing(0)
        column = QWidget()
        column.setMaximumWidth(1100)
        layout = QVBoxLayout(column)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(14)
        outer.addWidget(column, 1)
        outer.addStretch(0)
        return page, layout
