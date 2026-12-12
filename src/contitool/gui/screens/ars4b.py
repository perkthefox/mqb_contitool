"""Controller for the ARS4B workspace."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTabBar,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool.can.ars4b import (
    can_ars4b_flash_app,
    can_ars4b_patch_and_flash_image,
    can_ars4b_read_app,
    can_ars4b_read_keys,
    can_ars4b_read_memory,
    can_ars4b_read_patch_flash,
    can_ars4b_status,
    can_ars4b_write_keys,
)
from contitool.can.bridge import BRIDGE_NATIVE_INTERFACES
from contitool.can.ecus import DiscoveredEcu
from contitool.core.ars4b import ars4b_support_info, is_ars4b_engineering_x_sw
from contitool.gui.ars4b.actions import diagnostics, files, firmware, images, keys, memory, sessions
from contitool.gui.ars4b.navigation import _LEGACY_TAB_ALIASES, ARS4B_GROUPS, update_identity, update_navigation
from contitool.gui.ars4b.navigation import nav_title as _ars4b_nav_title
from contitool.gui.ars4b.pages.diagnostics import build_dtc_page, build_status_page
from contitool.gui.ars4b.pages.memory import build_memory_page
from contitool.gui.ars4b.pages.protection import build_protection_page
from contitool.gui.ars4b.state import RadarDraft, RadarOptions, RadarSession
from contitool.gui.connection import CanConnection, ensure_ready
from contitool.gui.dialogs.ars4b import (
    Ars4bAutoPatchDialog,
    Ars4bFlashDialog,
    Ars4bOdxPatchFlashDialog,
    Ars4bUnlockXcpDialog,
    Ars4bWriteKeysDialog,
)
from contitool.gui.screens.ars4b_overview import protection_badge
from contitool.gui.widgets.commands import CommandMenu
from contitool.gui.widgets.fields import WrappingComboBox
from contitool.gui.widgets.page import Callout, Dialog, TextResultDialog, run_dialog, status_readout
from contitool.gui.widgets.unit_screen import UnitScreen
from contitool.gui.worker import OperationRunner
from contitool.i18n import subscribe_lang_change, tr
from contitool.storage import new_session, unit_name

__all__ = [
    "Ars4bAutoPatchDialog",
    "Ars4bFlashDialog",
    "Ars4bOdxPatchFlashDialog",
    "Ars4bScreen",
    "Ars4bUnlockXcpDialog",
    "Ars4bWriteKeysDialog",
]


def _dpdu_supports_raw_can() -> bool:
    """Return False when an active D-PDU link is proven incapable of arbitrary 29-bit raw CAN."""
    from contitool.can import dpdu

    sess = getattr(dpdu, "_session", None)
    if sess is not None and not getattr(sess, "spent", False):
        return bool(getattr(sess, "every_id_raw", False))
    return True


class Ars4bScreen(UnitScreen):
    """Workspace for VAG MQB 13 ACC Radar — Continental ARS4B (2Q0 907 572)."""

    changed = Signal()
    close_requested = Signal()
    open_terminal_requested = Signal(str)
    note = Signal(str)

    # Page builders bind these controls for the lifetime of the current view.
    cp_tabs: QTabBar
    chk_cp_off: QCheckBox
    chk_suppress_cp_errors: QCheckBox
    chk_swap_keep: QCheckBox
    cmb_swap_preset: WrappingComboBox
    _selection_summary: QLabel
    _group_toggle: QPushButton

    ed_cur_ika: QLineEdit
    ed_new_ika: QLineEdit
    ed_new_gfa: QLineEdit
    chk_wr_reset: QCheckBox
    btn_gfa_from_cluster: QPushButton

    btn_apply_patch: QPushButton
    btn_inspect_patch: QPushButton
    chk_read_via_vfbl: QCheckBox

    def __init__(
        self,
        conn: CanConnection,
        runner: OperationRunner,
        *,
        cluster_provider: Callable[[], dict[str, Any] | None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.conn = conn
        self.runner = runner
        self._cluster_provider = cluster_provider

        self._is_open = False
        self._session_gen: int = 0
        self._offline_mode = False
        self._dpdu_xcp_capable = True
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 2
        self._key = "cp_keys"
        self._cp_view = "overview"
        self._last_rendered_key = ""
        self.session = RadarSession()
        self.draft = RadarDraft()
        self.options = RadarOptions()
        self._unlock_x_odx_path: Path | None = None
        self._can_action_buttons: list[tuple[QPushButton, bool, bool]] = []
        self._swap_group_combos: list[QComboBox] = []

        self._build_workspace("13", ARS4B_GROUPS, self._workspace_actions())
        self.ledger_title.setChecked(False)

        self.conn.changed.connect(self._on_conn_or_busy)
        self.runner.busy_changed.connect(self._on_busy_changed)
        self._unsub = subscribe_lang_change(self._on_lang_changed)
        self.destroyed.connect(lambda *_a, u=self._unsub: u())
        self.select("cp_keys")
        self.refresh()

    @property
    def is_open(self) -> bool:
        return self._is_open

    @property
    def part_number(self) -> str:
        pn = self.session.passport.get("part_number") or self.session.passport.get("hw_part_number")
        if pn:
            return str(pn)
        return tr("Радар ARS4B", "ARS4B Radar")

    @property
    def via_gateway(self) -> bool:
        return self._via_gateway

    @property
    def gateway_bridge(self) -> bool:
        return self._gateway_bridge

    @property
    def gateway_channel(self) -> int:
        return self._gateway_channel

    def _reset_session_state(self) -> None:
        self._cp_view = "overview"
        self._expanded_sections.clear()
        self._last_rendered_key = ""
        self._session_gen += 1
        self._dpdu_xcp_capable = True
        self.session = RadarSession()
        self.draft = RadarDraft()

    def _unit_folder_name(self) -> str:
        hw_pn = str(self.session.passport.get("hw_part_number") or self.session.passport.get("part_number") or "")
        fazit = str(self.session.passport.get("fazit") or "")
        u = unit_name(hw_pn, fazit)
        if u != "unknown":
            return u
        if hw_pn:
            fallback = unit_name(hw_pn, "ARS4B")
            if fallback != "unknown":
                return fallback
        return "ars4b_radar"

    def _ars4b_session_dir(self, kind: str, *, dumps: bool = False) -> Path | None:
        try:
            return new_session(self.conn.out_dir, self._unit_folder_name(), kind, dumps=dumps)
        except OSError as exc:
            QMessageBox.warning(
                self,
                tr("Ошибка создания папки сессии", "Session folder error"),
                str(exc),
            )
            return None

    def _callback_valid(self, expected_gen: int | None) -> bool:
        if not _qt_valid(self) or not self._is_open:
            return False
        return expected_gen is None or self._session_gen == expected_gen

    def select(self, key: str) -> None:
        norm = _LEGACY_TAB_ALIASES.get(key, key)
        if norm in self._nav_items:
            self.nav.setCurrentItem(self._nav_items[norm])

    def open_from_discovered(
        self,
        ecu: DiscoveredEcu | None = None,
        *,
        via_gateway: bool = False,
        gateway_bridge: bool = False,
        gateway_channel: int = 2,
        auto_read: bool = True,
    ) -> None:
        self._reset_session_state()
        self._is_open = True
        self._offline_mode = False
        if ecu is not None:
            self._via_gateway = bool(ecu.via_gateway)
            self._gateway_bridge = bool(ecu.bridge_available)
            self._gateway_channel = 2 if ecu.gateway_channel is None else int(ecu.gateway_channel)
            if ecu.capabilities:
                self._dpdu_xcp_capable = "memory" in ecu.capabilities
            self.session.passport = {
                "part_number": ecu.part_number,
                "sw_version": ecu.sw_version,
                "hw_part_number": ecu.hw_number,
                "hw_version": ecu.hw_version,
                "fazit": ecu.fazit,
                "system_name": ecu.system_name,
                "vin": ecu.vin,
            }
        else:
            self._via_gateway = bool(via_gateway)
            self._gateway_bridge = bool(gateway_bridge)
            self._gateway_channel = int(gateway_channel)
        self._key = "cp_keys"
        self.select("cp_keys")
        self.refresh()
        self.changed.emit()
        if auto_read and self._can_enabled():
            gen = self._session_gen
            QTimer.singleShot(
                0,
                lambda g=gen: self._callback_valid(g) and self.action_read_status(),
            )

    def open_from_status_result(
        self,
        res: dict[str, Any],
        *,
        gateway_bridge: bool = False,
        gateway_channel: int = 2,
    ) -> None:
        self._reset_session_state()
        self._is_open = True
        self._offline_mode = False
        self._via_gateway = bool(res.get("via_gateway", False))
        self._gateway_bridge = bool(gateway_bridge or res.get("gateway_bridged", False))
        self._gateway_channel = int(gateway_channel)
        self._key = "cp_keys"
        self.select("cp_keys")
        self._on_status_read(res)

    def close_ars4b(self) -> None:
        self._is_open = False
        self._offline_mode = False
        self._via_gateway = False
        self._gateway_bridge = False
        self._gateway_channel = 2
        self._key = "cp_keys"
        self._reset_session_state()
        self.changed.emit()

    def set_routing(self, *, via_gateway: bool, gateway_bridge: bool, gateway_channel: int = 2) -> None:
        self._via_gateway = bool(via_gateway)
        self._gateway_bridge = bool(gateway_bridge)
        self._gateway_channel = int(gateway_channel)
        self.refresh()

    def _workspace_actions(self) -> CommandMenu:
        return self._device_commands(
            self.action_read_status, self.action_export_json, lambda: self.open_terminal_requested.emit("ars4b")
        )

    def _register_can_btn(
        self,
        btn: QPushButton,
        *,
        needs_xcp: bool = False,
        needs_flash_write: bool = False,
    ) -> QPushButton:
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._can_action_buttons.append((btn, needs_xcp, needs_flash_write))
        self._apply_btn_enabled(btn, needs_xcp=needs_xcp, needs_flash_write=needs_flash_write)
        return btn

    def _apply_btn_enabled(self, btn: QPushButton, *, needs_xcp: bool, needs_flash_write: bool) -> None:
        can_ok = self._can_enabled()
        xcp_ok = can_ok and self._xcp_available()
        btn.setEnabled(xcp_ok if (needs_flash_write or needs_xcp) else can_ok)

    def _can_enabled(self) -> bool:
        return bool(self.conn.ready and not self.conn.busy_reason() and not self.runner.is_busy)

    def _xcp_available(self) -> bool:
        iface = self.conn.interface or "slcan"
        if self._via_gateway and not self._gateway_bridge:
            return False
        if iface in BRIDGE_NATIVE_INTERFACES:
            return True
        if iface == "dpdu":
            return _dpdu_supports_raw_can() and self._dpdu_xcp_capable
        return False

    def _snapshot_routing(self) -> tuple[str, str, bool, bool, int]:
        return (
            self.conn.port,
            self.conn.interface,
            self._via_gateway,
            self._gateway_bridge,
            self._gateway_channel,
        )

    def _on_conn_or_busy(self) -> None:
        self._dpdu_xcp_capable = True
        if not self._is_open or not _qt_valid(self):
            return
        self._refresh_identity()
        self._sync_action_buttons()

    def _on_busy_changed(self, _busy: bool) -> None:
        if not self._is_open or not _qt_valid(self):
            return
        self._refresh_identity()
        self._sync_action_buttons()

    def _on_lang_changed(self, _lang: str) -> None:
        if not _qt_valid(self):
            return
        self.refresh()

    def _sync_action_buttons(self) -> None:
        alive: list[tuple[QPushButton, bool, bool]] = []
        for btn, needs_xcp, needs_flash_write in self._can_action_buttons:
            if _qt_valid(btn):
                self._apply_btn_enabled(btn, needs_xcp=needs_xcp, needs_flash_write=needs_flash_write)
                alive.append((btn, needs_xcp, needs_flash_write))
        self._can_action_buttons = alive

    def refresh(self) -> None:
        if not _qt_valid(self):
            return
        self._refresh_identity()
        self._refresh_nav()
        self._render_page()

    def _refresh_identity(self) -> None:
        update_identity(self)

    def _refresh_nav(self) -> None:
        update_navigation(self)

    def _render_page(self) -> None:
        self._can_action_buttons = []

        vbar = self.page_area.verticalScrollBar()
        saved_scroll = vbar.value() if self._last_rendered_key == self._key else 0

        page, lay = self._new_page()

        head_row = QHBoxLayout()
        head_row.setContentsMargins(0, 0, 0, 2)
        head_row.setSpacing(10)
        title = QLabel(_ars4b_nav_title(self._key))
        title.setObjectName("PageTitle")
        head_row.addWidget(title)
        head_row.addStretch(1)
        if self._key == "cp_keys":
            head_row.insertWidget(1, protection_badge(self.session.status))
            if not self._offline_mode and not self._xcp_available():
                head_row.addWidget(status_readout(tr("Только UDS", "UDS only"), "warn"))
        elif self._key == "memory":
            if not self._xcp_available():
                head_row.addWidget(
                    status_readout(tr("XCP недоступен (только UDS)", "XCP unavailable (UDS only)"), "warn")
                )
            elif bool(self.session.status.get("xcp_gate_locked")):
                head_row.addWidget(
                    status_readout(
                        tr("Серийное не-X ПО · XCP закрыт (0x2345)", "Series non-X SW · XCP locked (0x2345)"),
                        "warn",
                    )
                )
            elif bool(self.session.passport.get("in_vfbl") or self.session.status.get("in_vfbl")):
                head_row.addWidget(
                    status_readout(
                        tr("Загрузчик VFBL (FbL) · XCP 240 Б", "VFBL Bootloader (FbL) · XCP 240 B"),
                        "info",
                    )
                )
            else:
                head_row.addWidget(status_readout(tr("XCP UPLOAD 0xF5 (240 Б)", "XCP UPLOAD 0xF5 (240 B)"), "ok"))
        lay.addLayout(head_row)

        if self._via_gateway and self._gateway_bridge:
            if self._xcp_available():
                gw_box = Callout("info")
                gw_box.label.setText(
                    tr(
                        f"Блок подключён через шлюз J533: операции XCP (чтение ключей, чтение памяти, прошивка) "
                        f"выполняются через прозрачный RAM-мост J533 ch3 ↔ ch{self._gateway_channel}.",
                        f"Connected via J533 gateway: XCP operations (key read, memory read, flashing) "
                        f"run through the J533 ch3 ↔ ch{self._gateway_channel} RAM bridge.",
                    )
                )
                lay.addWidget(gw_box)
            else:
                gw_box = Callout("warn")
                gw_box.label.setText(
                    tr(
                        f"Шлюз J533 поддерживает RAM-мост ch3 ↔ ch{self._gateway_channel}, но выбранный адаптер "
                        f"(«{self.conn.interface}») не поддерживает мост XCP — нужен нативный raw-CAN адаптер "
                        "или VAS 6154 / VNCI с полным RawMode.",
                        f"The J533 gateway supports the ch3 ↔ ch{self._gateway_channel} RAM bridge, but the selected "
                        f"adapter (“{self.conn.interface}”) cannot carry XCP bridge traffic — a native raw-CAN adapter "
                        "or VAS 6154 / VNCI with full RawMode is required.",
                    )
                )
                lay.addWidget(gw_box)
        elif self._via_gateway:
            gw_box = Callout("warn")
            gw_box.label.setText(
                tr(
                    "Блок найден за шлюзом J533 без поддержки RAM-моста: XCP за шлюзом недоступен. "
                    "Операции XCP (чтение ключей, чтение памяти, прошивка) требуют шлюз Continental 3Q0 907 530 "
                    "с RAM-мостом ch3 ↔ ch2 или прямое подключение к радару.",
                    "The ECU was found behind a J533 gateway without RAM-bridge support: XCP is unavailable behind the gateway. "
                    "XCP operations (key read, memory read, flashing) require a Continental 3Q0 907 530 gateway "
                    "with the ch3 ↔ ch2 RAM bridge or a direct connection to the radar.",
                )
            )
            lay.addWidget(gw_box)

        if self.session.passport:
            sup_info = ars4b_support_info(self._ident_items())
            if sup_info.get("warning"):
                tone = str(sup_info.get("tone") or "warn")
                sup_box = Callout("err" if tone == "error" else tone)
                sup_box.label.setText(str(sup_info["warning"]))
                lay.addWidget(sup_box)

        if self._key == "cp_keys":
            build_protection_page(self, lay)
        elif self._key == "memory":
            build_memory_page(self, lay)
        elif self._key == "status":
            build_status_page(self, lay)
        elif self._key == "dtc":
            build_dtc_page(self, lay)

        lay.addStretch(1)

        self.page_area.setUpdatesEnabled(False)
        try:
            old_page = self.page_area.takeWidget()
            self.page_area.setWidget(page)
            if old_page is not None:
                old_page.hide()
                old_page.setParent(self)
                old_page.deleteLater()
            self._last_rendered_key = self._key
            if saved_scroll:
                self.page_area.verticalScrollBar().setValue(saved_scroll)
        finally:
            self.page_area.setUpdatesEnabled(True)
        if saved_scroll:
            QTimer.singleShot(
                0,
                lambda s=saved_scroll: _qt_valid(self) and self.page_area.verticalScrollBar().setValue(s),
            )

    def _classify_fw_mode(self) -> tuple[str, str]:
        """Classify live radar firmware access mode (`engineering_x`, `series_open`, `series_locked`, `in_vfbl`, `unknown`)."""
        sw = str(self.session.passport.get("sw_version") or self.session.status.get("sw_profile") or "").strip()
        if bool(self.session.passport.get("in_vfbl") or self.session.status.get("in_vfbl")):
            return "in_vfbl", sw
        if bool(self.session.status.get("xcp_gate_locked")):
            return "series_locked", sw
        if not self._offline_mode and is_ars4b_engineering_x_sw(sw):
            return "engineering_x", sw
        if not self._offline_mode and sw and bool(self.session.status):
            return "series_open", sw
        return "unknown", sw

    def _effective_swap_groups(self) -> tuple[int, int, int, int] | None:
        if self.options.swap_keep:
            return None
        g = self.options.swap_groups
        return (int(g[0]), int(g[1]), int(g[2]), int(g[3]))

    def _ident_items(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for did, key in (
            ("F187", "part_number"),
            ("F191", "hw_part_number"),
            ("F189", "sw_version"),
            ("F197", "system_name"),
            ("F17C", "fazit"),
        ):
            val = str(self.session.passport.get(key) or "").strip()
            if val:
                items.append({"did": did, "value": val})
        return items

    def _show_text_dialog(self, title: str, text: str) -> None:
        run_dialog(TextResultDialog(self, title, text, width=780))

    def _show_json_dialog(self, title: str, data: dict[str, Any]) -> None:
        run_dialog(
            TextResultDialog(
                self,
                title,
                json.dumps(data, ensure_ascii=False, indent=2, default=str),
                width=780,
            )
        )

    def require_connection(self) -> bool:
        return ensure_ready(self.conn, self)

    @staticmethod
    def show_dialog(dialog: Dialog) -> int:
        return run_dialog(dialog)

    # Sessions

    def open_offline(self, path: Path | None = None) -> None:
        sessions.open_offline(self, path)

    def _apply_status_result(self, res: dict[str, Any]) -> None:
        sessions.apply_status_result(self, res)

    def _peek_resume_dir(self, kind: str, *, dumps: bool = False, state_file: str = "") -> Path | None:
        return sessions.peek_resume_dir(self, kind, dumps=dumps, state_file=state_file)

    def _resume_session_dir(self, kind: str, *, dumps: bool = False, state_file: str = "") -> Path | None:
        return sessions.resume_session_dir(self, kind, dumps=dumps, state_file=state_file)

    def action_export_json(self) -> None:
        sessions.export_json(self)

    # Diagnostics

    def action_read_status(self) -> None:
        diagnostics.read_status(self, status_task=can_ars4b_status)

    def _on_status_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        diagnostics.on_status_read(self, res, expected_gen=expected_gen)

    def action_read_dtcs(self) -> None:
        diagnostics.read_dtcs(self)

    def action_clear_dtcs(self) -> None:
        diagnostics.clear_dtcs(self)

    # Keys

    def action_unlock_xcp_and_read_keys(self, *, via_vfbl: bool = False) -> None:
        keys.unlock_xcp_and_read_keys(self, via_vfbl=via_vfbl)

    def action_read_keys(self) -> None:
        keys.read_keys(self)

    def action_read_keys_vfbl(self) -> None:
        keys.read_keys_vfbl(self)

    def _start_read_keys_task(
        self,
        *,
        via_vfbl: bool,
        unlock_odx_bytes: bytes | None,
        unlock_first: bool = False,
    ) -> None:
        keys.start_read_keys_task(
            self,
            via_vfbl=via_vfbl,
            unlock_odx_bytes=unlock_odx_bytes,
            unlock_first=unlock_first,
            read_keys_task=can_ars4b_read_keys,
        )

    def _on_keys_read(self, res: dict[str, Any], *, expected_gen: int | None = None) -> None:
        keys.on_keys_read(self, res, expected_gen=expected_gen)

    def action_show_keys_result(self) -> None:
        keys.show_keys_result(self)

    def action_fill_gfa_from_cluster(self) -> None:
        keys.fill_gfa_from_cluster(self)

    def action_write_keys(self) -> None:
        keys.write_keys(self, read_keys_task=can_ars4b_read_keys, write_keys_task=can_ars4b_write_keys)

    # Memory

    def action_read_region(self, region: str) -> None:
        memory.read_region(self, region)

    def action_read_memory(self) -> None:
        memory.read_memory(self, read_memory_task=can_ars4b_read_memory)

    def action_read_app(self, *, with_dflash: bool | None = None) -> None:
        memory.read_app(self, with_dflash=with_dflash, read_app_task=can_ars4b_read_app)

    # Files

    def _inspect_file_cached(self, path: Path) -> dict[str, Any] | None:
        return files.inspect_file_cached(self, path)

    def _pick_unlock_x_odx_path(self, *, start_hint: Path | None = None) -> Path | None:
        return files.pick_unlock_x_odx_path(self, start_hint=start_hint)

    def _validate_raw_binary_file(self, path: Path) -> bool:
        return files.validate_raw_binary_file(self, path)

    @staticmethod
    def _load_app_bytes_from_file(path: Path) -> tuple[bytes, bytes | None, bytes | None]:
        return files.load_app_bytes_from_file(path)

    def action_choose_patch_image(self) -> None:
        files.choose_patch_image(self)

    def action_choose_and_patch_file(self) -> None:
        files.choose_and_patch_file(self)

    def _resolve_driver_and_check(
        self,
        *,
        odx_driver: bytes | None = None,
        odx_check: bytes | None = None,
    ) -> tuple[bytes, bytes, str] | None:
        return files.resolve_driver_and_check(self, odx_driver=odx_driver, odx_check=odx_check)

    def _pick_file(self, title: str, filters: str, start: str = "") -> Path | None:
        return files.pick_file(self, title, filters, start)

    def action_choose_app_image(self) -> None:
        files.choose_app_image(self)

    def action_choose_driver_image(self) -> None:
        files.choose_driver_image(self)

    def action_choose_check_payload(self) -> None:
        files.choose_check_payload(self)

    # Images

    def action_choose_and_patch_flash_file(self) -> None:
        images.choose_and_patch_flash_file(self)

    def action_patch_and_flash_loaded_file(self) -> None:
        images.patch_and_flash_loaded_file(self)

    def action_patch_and_flash_selected_flash_image(self) -> None:
        images.patch_and_flash_selected_flash_image(self)

    def _run_patch_and_flash_for_path(self, path: Path) -> None:
        images.run_patch_and_flash_for_path(self, path, patch_and_flash_image_task=can_ars4b_patch_and_flash_image)

    def action_patch_selected_flash_image(self) -> None:
        images.patch_selected_flash_image(self)

    def action_inspect_patch(self) -> None:
        images.inspect_patch(self)

    def action_apply_patch(self) -> None:
        images.apply_patch(self)

    # Firmware

    def action_read_patch_flash(self) -> None:
        firmware.read_patch_flash(self, read_patch_flash_task=can_ars4b_read_patch_flash)

    def action_flash_app(self) -> None:
        firmware.flash_app(self, flash_app_task=can_ars4b_flash_app)

    def action_show_flash_result(self) -> None:
        firmware.show_flash_result(self)

    # Existing screen attributes expose the same live document to other windows.
    @property
    def _passport(self) -> dict[str, Any]:
        return self.session.passport

    @property
    def _status(self) -> dict[str, Any]:
        return self.session.status

    @property
    def _keys(self) -> dict[str, Any]:
        return self.session.keys

    @property
    def _dtcs(self) -> list[dict[str, Any]] | None:
        return self.session.dtcs

    @property
    def _gate_error(self) -> str | None:
        return self.session.gate_error

    @property
    def _last_mem_report(self) -> dict[str, Any]:
        return self.session.last_mem_report

    @_last_mem_report.setter
    def _last_mem_report(self, value: dict[str, Any]) -> None:
        self.session.last_mem_report = value

    @property
    def _last_flash_report(self) -> dict[str, Any]:
        return self.session.last_flash_report

    @property
    def _last_app_report(self) -> dict[str, Any]:
        return self.session.last_app_report

    @property
    def _app_image_path(self) -> Path | None:
        return self.session.app_image_path

    @_app_image_path.setter
    def _app_image_path(self, value: Path | None) -> None:
        self.session.app_image_path = value

    @property
    def _driver_image_path(self) -> Path | None:
        return self.session.driver_image_path

    @_driver_image_path.setter
    def _driver_image_path(self, value: Path | None) -> None:
        self.session.driver_image_path = value

    @property
    def _check_payload_path(self) -> Path | None:
        return self.session.check_payload_path

    @_check_payload_path.setter
    def _check_payload_path(self, value: Path | None) -> None:
        self.session.check_payload_path = value

    @property
    def _patch_source_path(self) -> Path | None:
        return self.session.patch_source_path

    @_patch_source_path.setter
    def _patch_source_path(self, value: Path | None) -> None:
        self.session.patch_source_path = value

    @property
    def _patched_image_path(self) -> Path | None:
        return self.session.patched_image_path

    @_patched_image_path.setter
    def _patched_image_path(self, value: Path | None) -> None:
        self.session.patched_image_path = value

    @property
    def _patch_report(self) -> dict[str, Any] | None:
        return self.session.patch_report

    @_patch_report.setter
    def _patch_report(self, value: dict[str, Any] | None) -> None:
        self.session.patch_report = value

    @property
    def _draft_cur_ika(self) -> str | None:
        return self.draft.cur_ika

    @_draft_cur_ika.setter
    def _draft_cur_ika(self, value: str | None) -> None:
        self.draft.cur_ika = value

    @property
    def _draft_new_gfa(self) -> str | None:
        return self.draft.new_gfa

    @_draft_new_gfa.setter
    def _draft_new_gfa(self, value: str | None) -> None:
        self.draft.new_gfa = value

    @property
    def _draft_read_via_vfbl(self) -> bool:
        return self.draft.read_via_vfbl

    @_draft_read_via_vfbl.setter
    def _draft_read_via_vfbl(self, value: bool) -> None:
        self.draft.read_via_vfbl = value

    @property
    def _draft_swap_keep(self) -> bool:
        return self.options.swap_keep

    @_draft_swap_keep.setter
    def _draft_swap_keep(self, value: bool) -> None:
        self.options.swap_keep = value
