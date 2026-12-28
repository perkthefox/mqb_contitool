"""The working screen for one gateway: its identity, a list of functions with the selected one explained on
the right, and a panel saying which dumps changed and how each of them gets back into the ECU."""

from __future__ import annotations

from pathlib import Path
import shutil
import time
from typing import Any

from PySide6.QtCore import Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QFontMetrics
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from contitool.can import (
    UflashProtectedError,
    can_activate_swap,
    can_health_check,
    can_learn_mfl_button,
    can_read_eeprom,
    can_read_gateway_coding,
    can_read_opbt,
    can_swap_status,
    can_upload_zdc_datasets,
    can_sync_zdc_coding,
    can_write_cflash,
    can_write_dflash,
    can_clear_diag_filter,
    can_write_eeprom,
    can_write_uflash,
)
from contitool.can.diag_filter import can_read_diag_filter
from contitool.cli.formatting import Style, format_eeprom_report, format_opbt_report
from contitool.core import (
    CFLASH_SIZE,
    FpaDataset,
    MFL_KEYCODE_PRESETS,
    STOCK_FBL_MODULUS,
    STOCK_SWAP_MODULUS,
    UNSUPPORTED_DATASET_RU,
    UNSUPPORTED_DATASET_WARNING,
    UnrecognisedUflashError,
    ZDC_UDS_UPLOAD_MAP,
    ZdcAutoParamConfig,
    analyze_eeprom,
    analyze_opbt,
    apply_cflash_rsa_modulus,
    apply_dflash_swap_fecs,
    apply_dflash_swap_rsa_modulus,
    apply_engineering_patch,
    apply_odis_zdc_file,
    bind_cp_turnkey,
    build_odis_zdc_file,
    build_signed_fsc,
    chip_id_lot_ascii,
    clear_dflash_slots,
    export_zdc_block,
    fecs_required_by_dataset,
    format_chip_id,
    format_idcode,
    generate_rsa1024_e3_keypair,
    load_rsa1024_key_material,
    parameterize_dflash_for_fecs,
    populated_zdc_blocks,
    parse_bem_block,
    parse_mke_block,
    parse_odis_zdc_blocks,
    parse_range_block,
    parse_ssa_block,
    parse_zdc_passport,
    save_rsa1024_keypair_bundle,
    sign_fbl_odx_application,
    split_cflash_or_app,
    sync_gateway_coding_for_zdc,
)
from contitool.core import dtc
from contitool.core.constants import DFLASH_FSC_BASE_OFF, DFLASH_FSC_STRIDE, DFLASH_SWAP_NVM_OFF, FBL_MOD_OFFSET, ZDC_DATASET_SPECS
from contitool.gui.connection import CanConnection, ensure_ready
from contitool.gui.dialogs.cp import CpBindDialog
from contitool.gui.dialogs.crypto import FscDialog, OdxSignDialog, RsaKeyDialog, SwapActivateDialog
from contitool.gui.dialogs.zdc import (
    BemEditorDialog,
    FpaEditorDialog,
    MkeEditorDialog,
    RangeEditorDialog,
    SsaEditorDialog,
    ZdcPassportBlocksDialog,
)
from contitool.gui.screens import status
from contitool.gui.screens.status import State
from contitool.gui.theme import mono_font, set_tone
from contitool.gui.widgets.page import (
    Callout,
    TextResultDialog,
    button,
    clear_layout,
    divider,
    group_label,
    hint,
    row,
    run_dialog,
    set_pill,
    status_readout,
)
from contitool.gui.widgets.action_row import ActionRow
from contitool.gui.widgets.fields import dump_size, ledger_row
from contitool.gui.widgets.commands import CommandMenu, PageActions
from contitool.gui.widgets.setting_row import SettingRow
from contitool.gui.widgets.unit_screen import UnitScreen
from contitool.gui.worker import OperationRunner
from contitool.gui.workspace import CANDIDATES, KINDS, NAMES, OPTIONAL_KINDS, Workspace
from contitool.storage import AREA_FILES, changed_ranges, has_full_read, new_session, record_flashed, unit_of_cflash
from contitool.i18n import localized, subscribe_lang_change, tr

GROUPS = (("main", ("cp", "eng", "swap", "zdc", "dtc", "filter")), ("service", ("boot", "hw")))


def _restart_note() -> str:
    """After a dataset change: the gateway restarts itself, the other modules (the head unit above all) do not."""
    return tr("ui.ecu.cycle_power_ignition_so_all_modules_reload")


def _title(key: str) -> str:
    return {
        "cp": tr("ui.ecu.ika_cp_adaptation"),
        "eng": tr("ui.ecu.extended_diagnostics"),
        "swap": tr("ui.ecu.swap_fec_activation"),
        "zdc": tr("ui.ecu.parameterization"),
        "dtc": tr("common.fault_codes_dtc"),
        "filter": tr("ui.ecu.diagnostic_filter"),
        "boot": tr("ui.ecu.bootloader_signing"),
        "hw": tr("ui.ecu.eeprom_opbt"),
    }[key]


class EcuScreen(UnitScreen):
    """Identity card, function list + page, and the changed-dumps panel for the open gateway."""

    report_requested = Signal()
    restore_requested = Signal()
    terminal_requested = Signal(str)  # a UDS request to open in the CAN terminal
    note = Signal(str)  # a line for the log

    def __init__(
        self,
        ws: Workspace,
        conn: CanConnection,
        runner: OperationRunner,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.ws = ws
        self.conn = conn
        self.runner = runner
        self._key = "cp"
        self._dtc: list[dict[str, Any]] | None = None
        self._show_untested = False
        self._dtc_at = ""
        self._filter: dict[str, Any] | None = None  # last answer of can_read_diag_filter
        self._filter_at = ""
        self._swap_live: list[dict[str, Any]] | None = None  # last UDS 22 3C 00 answer
        self._swap_at = ""
        self._key_file: Path | None = None  # last key generated or picked, offered again when signing
        self._folder: Path | None = None  # the gateway the three above belong to
        self._page_actions = PageActions(self)

        outer = self._build_workspace("19", GROUPS, self._workspace_actions())
        self.changes = self._build_changes()
        outer.addWidget(self.changes)

        ws.changed.connect(self._on_workspace_changed)
        conn.changed.connect(self.refresh)
        runner.busy_changed.connect(lambda _b: self.refresh())
        self._unsub = subscribe_lang_change(lambda _l: self.refresh())
        self.destroyed.connect(lambda *_a, u=self._unsub: u())
        self.refresh()

    # ────────────────────────────── layout ──────────────────────────────
    @property
    def actions(self) -> PageActions:
        return self._page_actions

    def _workspace_actions(self) -> CommandMenu:
        menu = CommandMenu()
        self.btn_report = menu.add("file", self.report_requested.emit)
        self.btn_export = menu.add("folder", self.export_backup)
        menu.separate()
        self.btn_restore = menu.add("history", self.restore_requested.emit)
        return menu

    def _build_changes(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("WriteBar")
        lay = QVBoxLayout(bar)
        lay.setContentsMargins(24, 10, 24, 10)
        lay.setSpacing(6)
        top = QHBoxLayout()
        top.setSpacing(8)
        self.lbl_changes = QLabel()
        self.lbl_changes.setObjectName("FieldLabel")
        top.addWidget(self.lbl_changes)
        top.addStretch(1)
        self.btn_revert = button("", "GhostBtn", slot=self._revert)
        self.btn_save = button("", slot=self._save_dumps)
        self.btn_write = button("", "PrimaryBtn", slot=self._write_pending)
        self.btn_write_df = button("", slot=self._write_to_ecu)  # dataset-only edits: the RAM-Loader way
        for b in (self.btn_revert, self.btn_save, self.btn_write_df, self.btn_write):
            top.addWidget(b)
        lay.addLayout(top)
        self.grid_changes = QGridLayout()
        self.grid_changes.setHorizontalSpacing(16)
        self.grid_changes.setVerticalSpacing(3)
        lay.addLayout(self.grid_changes)
        bar.setVisible(False)
        return bar

    # ────────────────────────────── state ──────────────────────────────
    def _on_workspace_changed(self) -> None:
        if self.ws.folder != self._folder:  # another ECU (or none): forget what belonged to the last one
            self._folder = self.ws.folder
            self._dtc, self._key_file, self._swap_live = None, None, None
            self._filter = None
        self.refresh()

    def _here(self, fn: Any) -> Any:
        """`fn` as on_success of a task on the open ECU: dropped if another one (or none) is open when it ends."""
        folder = self.ws.folder
        return lambda res: fn(res) if self.ws.folder == folder else None

    def refresh(self) -> None:
        if not self.ws.is_open:
            return
        self._refresh_identity()
        self._refresh_nav()
        self._render_page()
        self._refresh_changes()

    def select(self, key: str) -> None:
        self.nav.setCurrentItem(self._nav_items[key])

    def _refresh_identity(self) -> None:
        self.lbl_pn.setText(self.ws.part_number or tr("ui.ecu.unknown_ecu"))
        cf_inf = self.ws.info("cflash")
        sys_name = (cf_inf.cflash_info.system_name if (cf_inf and cf_inf.cflash_info) else "").strip()
        self.lbl_sys.set_path(sys_name)
        self.lbl_sys.setVisible(bool(sys_name))
        folder = self.ws.folder
        is_can = self.ws.source == "can"
        self.pill_source.setText(
            tr("common.read_over_can") if is_can else tr("ui.ecu.opened_files")
        )
        set_tone(self.pill_source, "info" if is_can else "muted")
        self.lbl_folder.setVisible(bool(folder))
        if folder:
            self.lbl_folder.set_path(folder.name)
            self.lbl_folder.setToolTip(str(folder))
        else:
            self.lbl_folder.set_path("")
        self.btn_export.setText(tr("ui.ecu.save_original_dumps"))
        self.btn_export.setToolTip(tr("ui.ecu.copies_dumps_as_read_folder_you_pick"))
        self.btn_restore.setText(tr("common.restore_ecu_backup"))
        self.btn_restore.setEnabled(not self.runner.is_busy)
        self.btn_report.setText(tr("common.full_report"))
        self.btn_close.setEnabled(not self.runner.is_busy)

        rows = status.passport_rows(self.ws)
        top_rows = [r for r in rows if r[0] not in ("IDCODE", "CHIP ID")]
        mcu_rows = [r for r in rows if r[0] in ("IDCODE", "CHIP ID")]
        self._set_passport(top_rows, mcu_rows)

        self.ledger_title.setText(tr("common.memory_files"))
        clear_layout(self.ledger)
        for k in KINDS:
            p_k = self.ws.path(k)
            if p_k is not None:
                self.ledger.addWidget(ledger_row(NAMES[k], dump_size(p_k), "ok", str(p_k)))
            else:
                self.ledger.addWidget(
                    ledger_row(NAMES[k], tr("common.missing"), "warn", tr("ui.ecu.not_folder"))
                )
        for k in OPTIONAL_KINDS:
            p_opt = self.ws.path(k)
            if p_opt is not None:
                self.ledger.addWidget(ledger_row(NAMES[k], dump_size(p_opt), "ok", str(p_opt)))
            elif k in self.ws.read_warnings:
                self.ledger.addWidget(
                    ledger_row(NAMES[k], tr("ui.ecu.warning"), "warn", self.ws.read_warnings[k])
                )

    def _state(self, key: str) -> State:
        if key == "cp":
            return status.component_protection(self.ws)
        if key == "eng":
            return status.engineering(self.ws)
        if key == "swap":
            return status.swap_features(self.ws)
        if key == "zdc":
            return status.parameterization(self.ws)
        if key == "boot":
            return status.bootloader(self.ws)
        if key == "hw":
            return status.hardware_extras(self.ws)
        if key == "filter":
            if self._filter is None:
                return State(tr("ui.ecu.request"), "muted")
            if self._filter["status"].filter_on:
                return State(tr("ui.ecu.filter_on"), "warn")
            return State(tr("ui.ecu.filter_off"), "ok")
        if self._dtc is None:
            return State(tr("ui.ecu.request"), "muted")
        groups = self._dtc_groups()
        if groups["active"]:
            return State(tr("ui.ecu.active_count_active", active_count=len(groups['active'])), "err")
        if groups["stored"]:
            return State(tr("ui.ecu.stored_count_stored", stored_count=len(groups['stored'])), "warn")
        return State(tr("ui.ecu.none"), "ok")

    def _dtc_groups(self) -> dict[str, list[tuple[int, int]]]:
        """(code, status) of the last read, split into active / stored / untested."""
        groups: dict[str, list[tuple[int, int]]] = {"active": [], "stored": [], "untested": []}
        for r in self._dtc or []:
            code, st = int(str(r.get("dtc", "0")), 16), int(str(r.get("status", "0")), 16)
            groups[dtc.group(st)].append((code, st))
        return groups

    def _refresh_nav(self) -> None:
        self._group_labels["main"].setText(tr("ui.ecu.functions"))
        self._group_labels["service"].setText(tr("common.service"))
        for key, nav_row in self.nav_rows.items():
            st = self._state(key)
            nav_row.lbl_name.setText(_title(key))
            nav_row.set_active(key == self._key)
            set_pill(nav_row.pill, st.text, st.tone)
        if self.nav.currentItem() is not self._nav_items[self._key]:
            self.nav.setCurrentItem(self._nav_items[self._key])

    # ────────────────────────────── page building blocks ──────────────────────────────
    def _render_page(self) -> None:
        if not self.ws.is_open:
            return
        page, lay = self._new_page()
        self._page_actions = PageActions(self)
        pages = {
            "cp": self._page_cp,
            "eng": self._page_eng,
            "swap": self._page_swap,
            "zdc": self._page_zdc,
            "dtc": self._page_dtc,
            "filter": self._page_filter,
            "boot": self._page_boot,
            "hw": self._page_hw,
        }
        pages[self._key](lay)
        lay.addStretch(1)
        self.page_area.setWidget(page)  # the scroll area deletes the previous page

    def _head(self, lay: QVBoxLayout, key: str) -> State:
        st = self._state(key)
        h = QHBoxLayout()
        h.setSpacing(12)
        t = QLabel(_title(key))
        t.setObjectName("PageTitle")
        h.addWidget(t)
        h.addStretch(1)
        h.addWidget(status_readout(st.text, st.tone), 0, Qt.AlignmentFlag.AlignVCenter)
        lay.addLayout(h)
        return st

    @staticmethod
    def _label(text: str, *, primary: bool = False) -> QLabel:
        lbl = QLabel(text)
        lbl.setWordWrap(True)
        if not primary:
            lbl.setObjectName("Hint")
        return lbl

    def _text(self, lay: QVBoxLayout, text: str, *, primary: bool = False) -> QLabel:
        lbl = self._label(text, primary=primary)
        lay.addWidget(lbl)
        return lbl

    def _btn(self, key: str, text: str, slot: Any, kind: str = "", enabled: bool = True, tip: str = "") -> QPushButton:
        b = button(text, kind, slot=slot)
        b.setCursor(Qt.CursorShape.PointingHandCursor)
        b.setEnabled(enabled and not self.runner.is_busy)
        b.setToolTip(tip)
        self.actions[key] = b
        return b

    def _block(
        self, lay: QVBoxLayout, title: str, state: State | None, text: str, *btns: QPushButton, num: str = ""
    ) -> None:
        """Unified single-surface architectural card: aligned right status readout, inline action (1 btn) or bottom row (2+ btns)."""
        frame = QFrame()
        frame.setObjectName("Step")
        outer = QVBoxLayout(frame)
        outer.setContentsMargins(18, 13, 18, 14)
        outer.setSpacing(7)

        h = QHBoxLayout()
        h.setSpacing(9)
        if num:
            n = QLabel(num)
            n.setObjectName("StepNum")
            n.setFixedSize(20, 20)
            n.setAlignment(Qt.AlignmentFlag.AlignCenter)
            h.addWidget(n, 0, Qt.AlignmentFlag.AlignVCenter)
        t = QLabel(title)
        t.setObjectName("SectionTitle")
        h.addWidget(t, 0, Qt.AlignmentFlag.AlignVCenter)
        h.addStretch(1)
        if state is not None:
            h.addWidget(status_readout(state.text, state.tone), 0, Qt.AlignmentFlag.AlignVCenter)
        outer.addLayout(h)

        if len(btns) == 1 and not num and text:
            row_lay = QHBoxLayout()
            row_lay.setSpacing(20)
            row_lay.addWidget(self._label(text), 1)
            btns[0].setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            row_lay.addWidget(btns[0], 0, Qt.AlignmentFlag.AlignVCenter)
            outer.addLayout(row_lay)
        else:
            if text:
                outer.addWidget(self._label(text))
            if btns:
                outer.addSpacing(3)
                f_lay = ActionRow()
                for b in btns:
                    f_lay.addWidget(b)
                outer.addLayout(f_lay)
        lay.addWidget(frame)

    @staticmethod
    def _table(lay: QVBoxLayout, title: str, rows: list[tuple[str, ...]], muted: bool = False) -> None:
        """Clean single-surface inspector table with subtle hairline dividers."""
        frame = QFrame()
        frame.setObjectName("Step")
        outer = QVBoxLayout(frame)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        hdr = QFrame()
        hdr.setObjectName("TableHead")
        h = QHBoxLayout(hdr)
        h.setContentsMargins(18, 10, 18, 8)
        h.setSpacing(8)
        h.addWidget(group_label(title.upper()))
        h.addStretch(1)
        cnt = QLabel(str(len(rows)))
        cnt.setFont(mono_font(11))
        cnt.setObjectName("Hint")
        h.addWidget(cnt)
        outer.addWidget(hdr)

        col0_font = mono_font(12)
        fm = QFontMetrics(col0_font)
        col0_w = min(max((fm.horizontalAdvance(c[0]) for c in rows if c), default=100) + 14, 240)
        col0_w = max(col0_w, 125)

        for idx, cells in enumerate(rows):
            r_frame = QFrame()
            r_frame.setObjectName("TableRow")
            if idx == len(rows) - 1:
                r_frame.setProperty("last", True)
            rl = QHBoxLayout(r_frame)
            rl.setContentsMargins(18, 7, 18, 7)
            rl.setSpacing(16)

            lbl0 = QLabel(cells[0] if cells else "")
            lbl0.setFont(col0_font)
            lbl0.setFixedWidth(col0_w)
            lbl0.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            if muted:
                lbl0.setObjectName("Hint")
            rl.addWidget(lbl0, 0, Qt.AlignmentFlag.AlignTop)

            lbl1 = QLabel(cells[1] if len(cells) > 1 else "")
            lbl1.setWordWrap(True)
            lbl1.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            if muted:
                lbl1.setObjectName("Hint")
            rl.addWidget(lbl1, 1)

            if len(cells) > 2 and cells[2]:
                lbl2 = QLabel(cells[2])
                lbl2.setFont(mono_font(11))
                lbl2.setObjectName("Hint")
                lbl2.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop)
                rl.addWidget(lbl2, 0, Qt.AlignmentFlag.AlignTop)
            outer.addWidget(r_frame)
        lay.addWidget(frame)

    @staticmethod
    def _note(lay: QVBoxLayout, text: str, tone: str = "info") -> None:
        c = Callout(tone)
        c.label.setTextFormat(Qt.TextFormat.PlainText)
        c.label.setText(text)
        lay.addWidget(c)

    def _need(self, *kinds: str) -> tuple[bool, str]:
        missing = [NAMES[k] for k in kinds if self.ws.path(k) is None]
        if not missing:
            return True, ""
        return False, tr("ui.ecu.requires_dump_items", items=', '.join(missing))

    # ────────────────────────────── pages ──────────────────────────────
    def _page_cp(self, lay: QVBoxLayout) -> None:
        st = self._head(lay, "cp")
        self._text(
            lay,
            tr("ui.ecu.bind_donor_modules_head_unit_cluster_amplifier"),
        )
        self._note(
            lay,
            tr("ui.ecu.requires_modules_16_byte_ika_key_its"),
            tone="warn",
        )
        inf = self.ws.info("dflash")
        bound = [
            (s.spec.ecu_addr, localized(s.spec.short_ru, s.spec.short_en))
            for s in ((inf.dflash_slots or []) if inf else [])
            if s.spec.slot > 0 and not s.empty and s.kind == "PLAIN"
        ]
        if bound:
            self._table(lay, tr("ui.ecu.bound_key"), bound)
        ok, tip = self._need("cflash", "dflash")
        self._block(
            lay,
            tr("ui.ecu.slave_module_ika_table"),
            None,
            st.detail
            or tr("ui.ecu.configure_slave_module_slots_codeflash_dataflash"),
            self._btn("cp", tr("ui.ecu.adapt_modules"), self._bind_modules, "PrimaryBtn", ok, tip),
        )
        self._note(
            lay,
            tr("ui.ecu.codeflash_dataflash_edits_go_into_gateway_via"),
        )

    def _page_eng(self, lay: QVBoxLayout) -> None:
        st = self._head(lay, "eng")
        desc = tr("ui.ecu.enables_factory_engineering_services_0x80_0x81_0x83")
        if st.key == "partial" and st.detail:
            desc = f"{desc}\n\n{st.detail}"
        ok, tip = self._need("cflash")
        if st.key == "on":
            btns = [self._btn("eng_off", tr("ui.ecu.turn_off"), lambda: self._patch_engineering(True), "", ok, tip)]
        else:
            btns = [self._btn("eng_on", tr("ui.ecu.enable_working_copy"), lambda: self._patch_engineering(False), "PrimaryBtn", ok, tip)]
            if st.key == "partial":
                btns.append(
                    self._btn("eng_off", tr("ui.ecu.restore_factory_2"), lambda: self._patch_engineering(True), "GhostBtn", ok)
                )
        self._block(
            lay,
            tr("ui.ecu.engineering_services_ram_loader"),
            None,
            desc,
            *btns,
        )
        self._note(lay, tr("ui.ecu.only_codeflash_changes_write_it_ecu_write"))

    def _page_swap(self, lay: QVBoxLayout) -> None:
        st = self._head(lay, "swap")
        self._text(
            lay,
            tr("ui.ecu.enable_swap_features_gra_mke_fpa_driving"),
        )
        self._swap_live_block(lay)
        features = status.active_features_detailed(self.ws)
        foreign = status.foreign_features_detailed(self.ws)
        if features:
            self._table(
                lay,
                tr("ui.ecu.enabled_dataflash"),
                [
                    (
                        code,
                        name,
                        ("Multi-FSC" if factory else "RSA-FSC")
                        + (tr("ui.ecu.dataset") if ds_ok else tr("ui.ecu.not_dataset")),
                    )
                    for _, code, name, factory, ds_ok in features
                ],
            )
        elif not foreign:
            self._text(lay, st.detail or tr("ui.ecu.no_features_enabled"), primary=True)

        if foreign:
            vcrns = ", ".join(dict.fromkeys(v for _, _, _, v, _ in foreign if v))
            vins = ", ".join(dict.fromkeys(v for _, _, _, _, v in foreign if v))
            vin_part = f", VIN {vins}" if vins else ""
            self._note(
                lay,
                tr(
                    "ui.ecu.found_foreign_count_certificate_s_another_ecu",
                    foreign_count=len(foreign),
                    vcrns=vcrns,
                    vin_part=vin_part,
                ),
                tone="warn",
            )
            self._table(
                lay,
                tr("ui.ecu.rejected_slots_dataflash_foreign_vcrn"),
                [
                    (
                        code,
                        name,
                        f"VCRN {vcrn}" + (f" · VIN {dvin}" if dvin else ""),
                    )
                    for _, code, name, vcrn, dvin in foreign
                ],
            )

        unsup_active = status.unsupported_active_fecs(self.ws)
        if unsup_active:
            unsup_hex = ", ".join(f"{c:08X}" for c in unsup_active)
            self._note(
                lay,
                f"{localized(UNSUPPORTED_DATASET_RU, UNSUPPORTED_DATASET_WARNING)}\n"
                + tr("ui.ecu.active_codes_unsup_hex_not_supported_current", unsup_hex=unsup_hex),
                tone="warn",
            )
            lay.addLayout(
                row(
                    self._btn(
                        "swap_autoparam_now",
                        tr("ui.ecu.parameterize_active_swap"),
                        self._parameterize_for_active_swap,
                        "PrimaryBtn",
                    ),
                    self._btn(
                        "swap_goto_zdc",
                        tr("ui.ecu.open_parameterization"),
                        lambda: self.select("zdc"),
                        "GhostBtn",
                    ),
                )
            )

        df_inf = self.ws.info("dflash")
        sw_info = df_inf.dflash_swap if df_inf else None
        ok_df, tip_df = self._need("dflash")
        if ok_df and (sw_info is None or not sw_info.initialized or not sw_info.magic_ok):
            ok_df = False
            tip_df = tr("ui.ecu.swap_nvm_0x7c_dataflash_empty_boot_gateway")
        self._block(
            lay,
            tr("ui.ecu.activation_dataflash"),
            status.dataset_state(self.ws),
            tr("ui.ecu.writes_selected_fecs_multi_fsc_slots_checks"),
            self._btn(
                "swap_direct",
                tr("ui.ecu.configure_swap_features"),
                self._activate_swap_direct,
                "PrimaryBtn",
                ok_df,
                tip_df,
            ),
        )

        lay.addWidget(divider())
        lay.addWidget(
            group_label(
                tr("ui.ecu.advanced_uds_certificates_custom_rsa_1024_key")
            )
        )

        key = status.swap_key(self.ws)
        own = key.key == "custom"
        ok, tip = self._need("cflash")
        key_btns = [
            self._btn(
                "swap_key",
                tr("ui.ecu.replace_key") if own else tr("ui.ecu.embed_key"),
                lambda: self._replace_key("swap"),
                "" if own else "",
                ok,
                tip,
            )
        ]
        if own:
            key_btns.append(self._btn("swap_stock", tr("common.restore_vag_key"), lambda: self._restore_key("swap"), "GhostBtn", ok))
        self._block(
            lay,
            tr("ui.ecu.key_gateway"),
            key,
            tr("ui.ecu.embeds_rsa_1024_public_key_codeflash_swap"),
            *key_btns,
            num="1",
        )
        self._block(
            lay,
            tr("ui.ecu.feature_certificate"),
            None,
            tr("ui.ecu.signs_certificate_key_ecus_vcrn_vin"),
            self._btn(
                "fsc",
                tr("ui.ecu.issue_certificate"),
                self._issue_certificate,
                "PrimaryBtn" if own else "",
                own,
                "" if own else tr("ui.ecu.embed_key_first_step_1"),
            ),
            num="2",
        )
        self._block(
            lay,
            tr("ui.ecu.sending_ecu"),
            None,
            tr("ui.ecu.send_certificate_module_19_via_uds_31"),
            num="3",
        )

    def _swap_live_block(self, lay: QVBoxLayout) -> None:
        """What the gateway itself reports for every feature (UDS 22 3C 00): the proof that a patch was accepted."""
        btn = self._btn(
            "swap_check",
            tr("ui.ecu.check_ecu") if self._swap_live is None else tr("ui.ecu.check_again"),
            self._swap_check,
            "" if self._swap_live is None else "GhostBtn",
        )
        if self._swap_live is None:
            self._block(
                lay,
                tr("ui.ecu.state_ecu"),
                None,
                tr("ui.ecu.reads_live_fec_status_over_uds_22"),
                btn,
            )
            return

        frame = QFrame()
        frame.setObjectName("Step")
        outer = QVBoxLayout(frame)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        hdr = QFrame()
        hdr.setObjectName("TableHead")
        h = QHBoxLayout(hdr)
        h.setContentsMargins(18, 12, 18, 10)
        h.setSpacing(10)
        t = QLabel(tr("ui.ecu.state_ecu"))
        t.setObjectName("FieldLabel")
        h.addWidget(t)
        h.addStretch(1)
        h.addWidget(hint(tr("ui.ecu.checked_swap", swap_at=self._swap_at)))
        h.addWidget(btn)
        outer.addWidget(hdr)

        body = QWidget()
        g = QGridLayout(body)
        g.setContentsMargins(18, 12, 18, 16)
        g.setHorizontalSpacing(14)
        g.setVerticalSpacing(7)
        summary = status.swap_live_summary(self._swap_live, self.ws)
        box = Callout("info" if summary.tone == "muted" else summary.tone)
        box.label.setTextFormat(Qt.TextFormat.PlainText)
        box.label.setText(("✓  " if summary.key == "on" else "✕  " if summary.key == "err" else "") + summary.text)
        box.label.setObjectName("FieldLabel")
        g.addWidget(box, 0, 0, 1, 3)

        def code_label(code: int) -> QLabel:
            num = hint(f"{code:08X}")
            num.setFont(mono_font(12))
            return num

        states = [(status.swap_live_state(f["status"]), f["fsid"]) for f in self._swap_live]
        r = 1
        for st, code in sorted((s for s in states if s[0].key != "off"), key=lambda x: (x[0].key != "on", x[1])):
            g.addWidget(status_readout(st.text, st.tone), r, 0, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
            cell = QVBoxLayout()
            cell.setSpacing(1)
            cell.addWidget(self._label(status.fec_name(code), primary=True))
            if st.detail:
                why = hint(st.detail)
                why.setWordWrap(True)
                set_tone(why, "err")
                cell.addWidget(why)
            g.addLayout(cell, r, 1)
            g.addWidget(code_label(code), r, 2, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop)
            r += 1
        off = sorted(code for st, code in states if st.key == "off")
        if off:
            head = group_label(
                tr("ui.ecu.not_activated_off_count_supported_ecu_no", off_count=len(off))
            )
            head.setContentsMargins(0, 8, 0, 0)
            g.addWidget(head, r, 0, 1, 3)
            for r, code in enumerate(off, start=r + 1):
                g.addWidget(self._label(status.fec_name(code)), r, 1)
                g.addWidget(code_label(code), r, 2, Qt.AlignmentFlag.AlignRight)
        g.setColumnStretch(1, 1)
        outer.addWidget(body)
        lay.addWidget(frame)

    def _page_zdc(self, lay: QVBoxLayout) -> None:
        st = self._head(lay, "zdc")
        ok_df, tip_df = self._need("dflash")
        df_path = self.ws.path("dflash")
        raw_df = df_path.read_bytes() if (ok_df and df_path is not None and df_path.is_file()) else None

        unsup_active = status.unsupported_active_fecs(self.ws)
        if st.detail and not (unsup_active and raw_df is not None):
            self._text(lay, st.detail, primary=True)
        if unsup_active and raw_df is not None:
            unsup_names = ", ".join(status.fec_name(c) for c in unsup_active)
            self._note(
                lay,
                tr("ui.ecu.some_enabled_features_unsup_names_missing_zdc", unsup_names=unsup_names),
                tone="warn",
            )
            lay.addLayout(
                row(
                    self._btn(
                        "zdc_fix_swap",
                        tr("ui.ecu.add_settings_dump"),
                        self._parameterize_for_active_swap,
                        "PrimaryBtn",
                        ok_df,
                        tip_df,
                    )
                )
            )

        if raw_df is not None:
            pp = parse_zdc_passport(raw_df)
            fpa = FpaDataset.from_dflash(raw_df)
            if fpa.crc_ok and not fpa.is_passive_base:
                act_profs = [s.name_en for s in fpa.slots() if s.selectable]  # as the head unit labels them
                bcfg = fpa.button_config()
                wheel_short = f"0x{bcfg.mfl_keycode:02X}"
                for kcode, kru, ken in MFL_KEYCODE_PRESETS:
                    if kcode == bcfg.mfl_keycode:
                        wheel_short = localized(kru.split(' (')[0], ken.split(' (')[0])
                        break
                btn_map = {
                    "none": tr("ui.ecu.head_unit_screen_only"),
                    "console": tr("ui.ecu.mode_button"),
                    "mfl": tr("ui.ecu.wheel_button_wheel_short", wheel_short=wheel_short),
                    "both": tr("ui.ecu.mode_wheel_wheel_short", wheel_short=wheel_short),
                }
                kl15_ok = fpa.all_active_profiles_persist_kl15
                fpa_st = State(
                    tr("ui.ecu.act_profs_count_modes", act_profs_count=len(act_profs)),
                    "ok",
                    key="on",
                )
                fpa_desc = tr(
                    "ui.ecu.menu_items_switching_get_after_ignition_off",
                    items=', '.join(act_profs),
                    get=btn_map.get(bcfg.mode, bcfg.mode),
                    kl15_ok=(tr("ui.ecu.profile_kept") if kl15_ok else tr("ui.ecu.back_normal")),
                )
            elif fpa.crc_ok:
                fpa_st = State(tr("ui.ecu.disabled"), "muted", key="off")
                fpa_desc = tr("ui.ecu.base_dataset_has_no_profiles_choose_driving")
            else:
                fpa_st = State(tr("ui.ecu.not_set_2"), "warn", key="off")
                fpa_desc = tr("ui.ecu.choose_template_driving_modes_functions_mode")

            mke = parse_mke_block(raw_df)
            mke_st = (
                State(tr("ui.ecu.speed_kmh_km_h", speed_on_kmh=mke.speed_on_kmh), "ok", key="on")
                if (mke.crc_ok and mke.plausible)
                else State(tr("ui.ecu.not_set"), "muted", key="off")
            )

            ssa = parse_ssa_block(raw_df)
            if ssa.crc_ok:
                ssa_lbl = {
                    0: tr("ui.ecu.reasons_only"),
                    1: tr("ui.ecu.standard"),
                    2: tr("ui.ecu.detailed"),
                    3: tr("ui.ecu.hidden"),
                }.get(ssa.bap_output_mode, tr("ui.ecu.enabled"))
                ssa_st = State(ssa_lbl, "ok", key="on")
            else:
                ssa_st = State(tr("ui.ecu.not_set_2"), "muted", key="off")

            rng = parse_range_block(raw_df)
            if not rng.supported:
                rng_st = State(tr("ui.ecu.not_set"), "muted", key="off")
            elif rng.warn_enabled:
                rng_st = State(tr("ui.ecu.range_warning_from_km", km=rng.warn_on_km), "ok", key="on")
            else:
                rng_st = State(tr("ui.ecu.range_warning_off"), "ok", key="on")

            bem = parse_bem_block(raw_df)
            bem_pop = sum(1 for s in bem.slots if not s.empty)
            bem_st = (
                State(tr("ui.ecu.bem_pop_models", bem_pop=bem_pop), "ok", key="on")
                if bem.crc_ok
                else State(tr("ui.ecu.not_set"), "muted", key="off")
            )
            pp_st = (
                State(f"{pp.dataset_pn} ({pp.dataset_ver})", "ok", key="on")
                if pp.crc_ok
                else State(tr("ui.ecu.not_set_3"), "muted", key="off")
            )
        else:
            fpa_st = mke_st = ssa_st = rng_st = bem_st = pp_st = status.parameterization(self.ws)
            fpa_desc = tr("ui.ecu.load_dataflash_dump_configure_driving_profiles")

        settings = QFrame()
        settings.setObjectName("SettingsList")
        rows = QVBoxLayout(settings)
        rows.setContentsMargins(3, 3, 3, 3)
        rows.setSpacing(0)
        options = (
            ("zdc_fpa", "steering", tr("common.driving_profiles_buttons"),
             fpa_desc, fpa_st, self._open_fpa_editor),
            ("zdc_mke", "wave", tr("ui.ecu.fatigue_detection_mke"),
             tr("ui.ecu.set_activation_speed_length_break_resets_warning"),
             mke_st, self._open_mke_editor),
            ("zdc_ssa", "refresh", tr("common.start_stop_messages"),
             tr("ui.ecu.choose_which_engine_stop_restart_messages_appear"),
             ssa_st, self._open_ssa_editor),
            ("zdc_range", "route", tr("common.electric_range"),
             tr("ui.ecu.range_warning_and_calculation"),
             rng_st, self._open_range_editor),
            ("zdc_bem", "plug", tr("common.alternator_charging_bem"),
             tr("ui.ecu.select_14_v_bosch_valeo_denso_alternator"),
             bem_st, self._open_bem_editor),
            ("zdc_passport", "file", tr("ui.ecu.zdc_identity_sections"),
             tr("ui.ecu.dataset_number_version_contents"),
             pp_st, self._open_passport_editor),
        )
        unconfigured = st.key == "off"
        for key, symbol, title, desc, state, slot in options:
            if rows.count():
                rows.addWidget(divider())
            value = "" if unconfigured and state.key == "off" else state.text
            option = SettingRow(title, desc, symbol, value, state.tone, slot)
            option.setEnabled(ok_df and not self.runner.is_busy)
            option.setToolTip(tip_df)
            rows.addWidget(option)
            self.actions[key] = option
        lay.addWidget(settings)

        tools = CommandMenu(tr("ui.ecu.files_checks"))
        ready = ok_df and not self.runner.is_busy
        self.actions["zdc_import_odis"] = tools.add(
            "download", self._import_odis_zdc, tr("ui.ecu.import_odis"),
            enabled=ready, tip=tip_df,
        )
        self.actions["zdc_export"] = tools.add(
            "folder", self._export_zdc, tr("ui.ecu.export_zdc_folder"),
            enabled=ready, tip=tip_df,
        )
        tools.separate()
        self.actions["zdc_learn_mfl"] = tools.add(
            "steering", self._test_mfl_button_live,
            tr("ui.ecu.test_steering_wheel_button_over_can"),
            enabled=not self.runner.is_busy,
        )
        upload = self._btn(
            "zdc_can_upload", tr("ui.ecu.write_settings_gateway"),
            self._upload_zdc_over_can, "" if unsup_active or unconfigured else "PrimaryBtn", ok_df,
            tip_df or tr("ui.ecu.write_over_uds_10_40_access_20103"),
        )
        # The pending-changes bar already provides this command after a ZDC edit.
        if self._dataset_only_edit():
            upload.hide()
        lay.addLayout(row(tools, 1, upload))
        self._text(lay, tr("ui.ecu.edits_stay_copy_dump_writing_gateway_requires"))


    def _page_dtc(self, lay: QVBoxLayout) -> None:
        self._head(lay, "dtc")
        dtc_st = State(tr("ui.ecu.read_dtc", dtc_at=self._dtc_at), "info") if self._dtc is not None else None
        self._block(
            lay,
            tr("ui.ecu.gateway_fault_memory"),
            dtc_st,
            tr("ui.ecu.fault_codes_stored_ecu_connect_can_adapter"),
            self._btn("dtc", tr("common.read_fault_codes"), lambda: self._dtc_run(False), "PrimaryBtn"),
            self._btn("dtc_clear", tr("common.clear_fault_codes"), lambda: self._dtc_run(True), "DangerBtn"),
        )
        if self._dtc is None:
            return
        groups = self._dtc_groups()
        faults = len(groups["active"]) + len(groups["stored"])
        summary = self._text(
            lay,
            tr(
                "ui.ecu.read_dtc_active_count_active_stored_count",
                dtc_at=self._dtc_at,
                active_count=len(groups['active']),
                stored_count=len(groups['stored']),
                untested_count=len(groups['untested']),
            ),
            primary=True,
        )
        if not faults:
            summary.setText(tr("ui.ecu.no_faults_read_dtc", dtc_at=self._dtc_at))
            set_tone(summary, "ok")

        def rows(items: list[tuple[int, int]], status: str = "") -> list[tuple[str, ...]]:
            out = []
            for code, st in items:
                display, text = dtc.describe(code)
                out.append((display or f"{code:06X}", text, f"{status or dtc.status_text(st)}, {code:06X}"))
            return out

        if groups["active"]:
            self._table(lay, tr("common.active_failing_now"), rows(groups["active"]))
        if groups["stored"]:
            self._table(lay, tr("common.stored_failed_earlier"), rows(groups["stored"]))
        if groups["untested"]:
            n = len(groups["untested"])
            toggle = self._btn(
                "dtc_untested",
                tr("ui.ecu.hide_checks_not_run_yet_n", n=n)
                if self._show_untested
                else tr("ui.ecu.show_checks_not_run_yet_n", n=n),
                self._toggle_untested,
                "GhostBtn",
            )
            lay.addLayout(row(toggle))
            if self._show_untested:
                self._text(
                    lay,
                    tr("ui.ecu.these_not_faults_they_checks_ecu_has"),
                )
                self._table(
                    lay,
                    tr("ui.ecu.checks_ecu_has_not_run_yet"),
                    rows(groups["untested"], tr("ui.ecu.check_not_run")),
                    muted=True,
                )

    def _toggle_untested(self) -> None:
        self._show_untested = not self._show_untested
        self._render_page()

    def _page_filter(self, lay: QVBoxLayout) -> None:
        self._head(lay, "filter")
        read = State(tr("ui.ecu.read_dtc", dtc_at=self._filter_at), "info") if self._filter is not None else None
        self._block(
            lay,
            tr("ui.ecu.gateway_diagnostic_filter"),
            read,
            tr("ui.ecu.diagnostic_filter_description"),
            self._btn("filter_read", tr("ui.ecu.read_diagnostic_filter"), self._read_diag_filter, "PrimaryBtn"),
            self._btn("filter_clear", tr("ui.ecu.filter_clear"), self._clear_diag_filter, "DangerBtn"),
        )
        if self._filter is None:
            return

        def reason(n: int) -> str:
            names = {0: tr("ui.ecu.filter_reason_none"), 1: tr("ui.ecu.filter_reason_bonnet")}
            return names.get(n, tr("ui.ecu.filter_reason_n", n=n))

        st, history = self._filter["status"], self._filter["history"]
        self._table(
            lay,
            tr("ui.ecu.filter_status"),
            [
                (tr("ui.ecu.filter_function"), tr("ui.ecu.filter_activated") if st.active else tr("ui.ecu.filter_not_activated")),
                (tr("ui.ecu.filter_now"), tr("ui.ecu.filter_on") if st.filter_on else tr("ui.ecu.filter_off")),
                (tr("ui.ecu.filter_km_left"), tr("ui.ecu.filter_km_value", km=st.km_left)),
                (tr("ui.ecu.filter_reason"), reason(st.reason)),
            ],
        )
        if history is None:
            self._note(lay, tr("ui.ecu.filter_history_not_read"), "warn")
        elif not history:
            self._text(lay, tr("ui.ecu.filter_history_empty"))
        else:
            self._table(
                lay,
                tr("ui.ecu.filter_history"),
                [(ev.when, reason(ev.reason), tr("ui.ecu.filter_km_value", km=ev.km)) for ev in history],
            )

    def _page_boot(self, lay: QVBoxLayout) -> None:
        st = self._head(lay, "boot")
        uf_inf = self.ws.info("uflash")
        uf_off = uf_inf.uflash_info.rsa_cmp_offset if (uf_inf and uf_inf.uflash_info) else None
        addr_lbl = f"0x{0x01000000 + uf_off:08X}" if uf_off is not None else "0x0100342A / 0x01003444"
        self._text(
            lay,
            tr("ui.ecu.engineering_bootloader_uflash_bypasses_vag", addr_lbl=addr_lbl),
        )
        btns = []
        if st.key != "open":
            btns.append(
                self._btn("boot_on", tr("ui.ecu.activate_engineering"), lambda: self._flash_bootloader(True), "PrimaryBtn")
            )
        if st.key != "stock":
            btns.append(
                self._btn("boot_off", tr("ui.ecu.restore_factory"), lambda: self._flash_bootloader(False), "GhostBtn")
            )
        self._block(
            lay,
            tr("common.engineering_bootloader"),
            st,
            tr("ui.ecu.rewrites_uflash_via_faci_readback_verification")
            + ("" if st.known else "\n" + tr("ui.ecu.state_read_uflash_dump")),
            *btns,
        )

        fbl = status.fbl_key(self.ws)
        ok, tip = self._need("cflash")
        btns = [
            self._btn("fbl_key", tr("ui.ecu.embed_key"), lambda: self._replace_key("fbl"), "", ok, tip),
            self._btn("odx", tr("ui.ecu.sign_firmware_odx"), self._sign_odx, "", ok, tip),
        ]
        if fbl.key == "custom":
            btns.append(self._btn("fbl_stock", tr("common.restore_vag_key"), lambda: self._restore_key("fbl"), "GhostBtn", ok))
        self._block(
            lay,
            tr("ui.ecu.fbl_key_odx_odis"),
            fbl,
            tr("ui.ecu.alternative_engineering_bootloader_embeds_rsa_1024"),
            *btns,
        )

    def _page_hw(self, lay: QVBoxLayout) -> None:
        self._head(lay, "hw")
        self._text(
            lay,
            tr("ui.ecu.diagnostic_viewer_external_st_m95640_spi_eeprom"),
        )
        self._note(
            lay,
            tr("ui.ecu.read_only_writing_opbt_external_eeprom_disabled"),
        )
        if self.ws.read_warnings:
            warn_lines = [w for w in self.ws.read_warnings.values() if w]
            if warn_lines:
                self._note(lay, "\n\n".join(warn_lines), tone="warn")

        cf_path = self.ws.path("cflash")
        try:
            cf_bytes = cf_path.read_bytes() if cf_path is not None else None
        except OSError:
            cf_bytes = None

        # ── External SPI EEPROM (ST M95640, 8 KB) ──
        ee_path = self.ws.path("eeprom")
        ee_summary = None
        if ee_path is not None:
            try:
                ee_summary = analyze_eeprom(ee_path.read_bytes(), cf_bytes)
            except (OSError, ValueError):
                ee_summary = None
        if ee_summary is not None:
            ee_state = State(
                tr("ui.ecu.8_kb_loaded"),
                "ok" if ee_summary.crc_bad_count == 0 and not ee_summary.blank else "warn",
            )
        elif "eeprom" in self.ws.read_warnings:
            ee_state = State(tr("ui.ecu.read_warning"), "warn")
        else:
            ee_state = State(tr("ui.ecu.not_loaded"), "muted")

        ee_btns = [
            self._btn(
                "hw_read_eeprom",
                tr("ui.ecu.read_eeprom_over_can"),
                self._read_eeprom_live,
                "PrimaryBtn" if ee_path is None else "",
            ),
            self._btn(
                "hw_open_eeprom",
                tr("ui.ecu.open_eeprom"),
                lambda: self._pick_optional_file("eeprom"),
            ),
        ]
        if ee_path is not None:
            ee_btns.append(
                self._btn(
                    "hw_report_eeprom",
                    tr("ui.ecu.full_eeprom_report"),
                    self._show_eeprom_report,
                )
            )
        ee_btns.append(
            self._btn(
                "hw_write_eeprom",
                tr("ui.ecu.write_eeprom_file"),
                self._write_eeprom_live,
            )
        )
        self._block(
            lay,
            tr("ui.ecu.external_spi_eeprom_st_m95640_8_kb"),
            ee_state,
            tr("ui.ecu.read_over_csih1_via_ram_loader_included"),
            *ee_btns,
        )
        if ee_summary is not None:
            ee_rows: list[tuple[str, ...]] = []
            pn_sw = (ee_summary.part_number or "—") + (f"  SW {ee_summary.sw_version}" if ee_summary.sw_version else "")
            ee_rows.append((tr("common.passport_nvm_0x00"), pn_sw, f"{ee_summary.asam_id or '—'} {ee_summary.odx_version}".strip()))
            src_lbl = tr("common.cflash_nvm_table") if ee_summary.from_cflash_table else tr("ui.ecu.tlv_scan")
            ee_rows.append(
                (
                    tr("ui.ecu.records_crc_16"),
                    f"CRC OK: {ee_summary.crc_ok_count}, CRC ERR: {ee_summary.crc_bad_count}",
                    f"{src_lbl}, {tr("common.erased")}: {ee_summary.erased_count}",
                )
            )
            if ee_summary.vin:
                ee_rows.append(("VIN (NvM 0x0F)", ee_summary.vin, ""))
            if ee_summary.long_coding:
                lc_spaced = " ".join(f"{b:02X}" for b in ee_summary.long_coding)
                ee_rows.append((tr("ui.ecu.coding_0x0600"), lc_spaced, "NvM 0x0D"))
            if ee_summary.prog_date or ee_summary.prog_counter is not None or ee_summary.workshop_hex:
                cnt_txt = f"#{ee_summary.prog_counter}" if ee_summary.prog_counter is not None else ""
                ee_rows.append(
                    (
                        tr("ui.ecu.flashing_f199_f198"),
                        f"{ee_summary.prog_date or '—'} {cnt_txt}".strip(),
                        ee_summary.workshop_hex or "",
                    )
                )
            if ee_summary.bem_capacity_ah is not None or ee_summary.bem_vendor or ee_summary.bem_serial:
                cap_txt = f"{ee_summary.bem_capacity_ah} Ah" if ee_summary.bem_capacity_ah is not None else "—"
                ee_rows.append(
                    (
                        tr("ui.ecu.bem_battery_0x27"),
                        f"{cap_txt}  {ee_summary.bem_vendor}".strip(),
                        f"SN {ee_summary.bem_serial}" if ee_summary.bem_serial else "",
                    )
                )
            if ee_summary.nvm_5e_present and ee_summary.learned_cp_mask is not None:
                slots_txt = ", ".join(s.ecu_addr for s in ee_summary.learned_cp_slots) or tr("ui.ecu.no_slaves")
                m_txt = tr("ui.ecu.master_cp_learned") if ee_summary.master_cp_learned else tr("ui.ecu.master_cp_no")
                if ee_summary.showroom_mode_active:
                    m_txt += ", Showroom ON"
                ee_rows.append(
                    (
                        tr("ui.ecu.cp_nvm_0x5e"),
                        f"0x{ee_summary.learned_cp_mask:03X} ({len(ee_summary.learned_cp_slots)}/12: {slots_txt})",
                        m_txt,
                    )
                )
                if ee_summary.eng_disable_mask is not None:
                    f_txt = (
                        f"0x80={'ON' if ee_summary.feat_80_enabled else 'OFF'}, "
                        f"0x81={'ON' if ee_summary.feat_81_enabled else 'OFF'}, "
                        f"0x83={'ON' if ee_summary.feat_83_enabled else 'OFF'}"
                    )
                    ee_rows.append(
                        (
                            tr("ui.ecu.engineering_mask"),
                            f"0x{ee_summary.eng_disable_mask:04X}",
                            f_txt,
                        )
                    )
            self._table(lay, tr("ui.ecu.external_eeprom_summary"), ee_rows)

        # ── Renesas RH850/F1L Option Bytes (OPBT0..OPBT8, 36 B) & MCU Identity ──
        op_path = self.ws.path("opbt")
        op_summary = None
        if op_path is not None:
            try:
                op_summary = analyze_opbt(
                    op_path.read_bytes(),
                    extra_idcode=self.ws.extra_idcode,
                    chip_id=self.ws.chip_id,
                )
            except (OSError, ValueError):
                op_summary = None
        if op_summary is not None:
            op_state = State(
                f"{len(op_summary.words)} × 32-bit",
                "ok" if op_summary.reserved_bits_ok and not op_summary.blank else "warn",
            )
        elif "opbt" in self.ws.read_warnings:
            op_state = State(tr("ui.ecu.read_warning"), "warn")
        else:
            op_state = State(tr("ui.ecu.not_loaded"), "muted")

        op_btns = [
            self._btn(
                "hw_read_opbt",
                tr("ui.ecu.read_opbt_over_can"),
                self._read_opbt_live,
                "PrimaryBtn" if ee_path is not None and op_path is None else "",
            ),
            self._btn(
                "hw_open_opbt",
                tr("ui.ecu.open_opbt"),
                lambda: self._pick_optional_file("opbt"),
            ),
        ]
        if op_path is not None:
            op_btns.append(
                self._btn(
                    "hw_report_opbt",
                    tr("ui.ecu.full_opbt_report"),
                    self._show_opbt_report,
                )
            )
        self._block(
            lay,
            tr("ui.ecu.rh850_f1l_option_bytes_opbt0_opbt8_36"),
            op_state,
            tr("ui.ecu.read_via_extra_area_flash_window_bfaselr"),
            *op_btns,
        )

        cf_inf = self.ws.info("cflash")
        cf_idcode = cf_inf.cflash_info.idcode if (cf_inf and cf_inf.cflash_info) else b""
        extra_idcode = op_summary.idcode if op_summary is not None else self.ws.extra_idcode
        chip_id = op_summary.chip_id if op_summary is not None else self.ws.chip_id
        mcu_id_rows: list[tuple[str, ...]] = []
        if cf_idcode:
            mcu_id_rows.append(("IDCODE (CFlash @ 0x0000AB00)", format_idcode(cf_idcode), "SELFID / FACI (16 B)"))
        if extra_idcode:
            if cf_idcode:
                id_note = (
                    tr("ui.ecu.matches_cflash_0xab00")
                    if extra_idcode == cf_idcode
                    else tr("ui.ecu.mismatch_vs_cflash")
                )
            else:
                id_note = "Extra Area + 0x50 (16 B)"
            mcu_id_rows.append(("IDCODE (Extra Area @ 0xFF300050)", format_idcode(extra_idcode), id_note))
        if chip_id:
            lot = (op_summary.chip_id_lot if op_summary is not None else "") or chip_id_lot_ascii(chip_id)
            lot_note = f"Lot: {lot} (SCDS 32 B)" if lot else "SCDS @ 0xFFCD00E0 (32 B)"
            mcu_id_rows.append(("CHIP ID (@ 0xFFCD00E0)", format_chip_id(chip_id), lot_note))

        if op_summary is not None:
            op_rows: list[tuple[str, ...]] = [
                *mcu_id_rows,
                (
                    "OPBT0",
                    f"0x{op_summary.opbt0:08X}",
                    tr("ui.ecu.reserved_bits_ok")
                    if op_summary.reserved_bits_ok
                    else tr("ui.ecu.non_standard_bits"),
                ),
            ]
            if len(op_summary.words) >= 2:
                op_rows.append(("OPBT1", f"0x{op_summary.words[1]:08X}", tr("ui.ecu.clock_pll0")))
            if op_summary.opbt8 is not None:
                icus_txt = (
                    tr("ui.ecu.icu_s_active")
                    if op_summary.icus_activated
                    else tr("ui.ecu.icu_s_disabled_bit_31_1")
                )
                op_rows.append(("OPBT8 (ICU-S)", f"0x{op_summary.opbt8:08X}", icus_txt))
            for fld in op_summary.fields:
                op_rows.append((f"[{fld.bits}] {fld.name}", fld.value_text, f"0x{fld.raw_value:X}"))
            self._table(lay, tr("ui.ecu.decoded_opbt"), op_rows)
        elif mcu_id_rows:
            self._table(lay, tr("ui.ecu.rh850_mcu_identifiers"), mcu_id_rows)

    def _pick_optional_file(self, kind: str) -> None:
        title = (
            tr("ui.ecu.external_m95640_eeprom_dump_8_kb")
            if kind == "eeprom"
            else tr("ui.ecu.rh850_opbt_dump_32_36_256_b")
        )
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            title,
            str(self.ws.folder or Path.cwd()),
            "Binary (*.bin *.raw);;All Files (*)",
        )
        if not chosen:
            return
        err = self.ws.replace(kind, Path(chosen))
        if err is not None:
            QMessageBox.warning(self, title, err)

    def _adopt_optional_read(self, kind: str, session_file: Path) -> None:
        if not session_file.is_file():
            return
        target = session_file
        if self.ws.folder is not None and self.ws.folder.is_dir():
            cand = self.ws.folder / CANDIDATES[kind][0]
            try:
                if session_file.resolve() != cand.resolve():
                    shutil.copy2(session_file, cand)
                target = cand
                if kind == "opbt":
                    meta_src = session_file.parent / "read_opbt.json"
                    meta_dst = self.ws.folder / "read_opbt.json"
                    if meta_src.is_file() and meta_src.resolve() != meta_dst.resolve():
                        shutil.copy2(meta_src, meta_dst)
            except OSError:
                target = session_file
        self.ws.replace(kind, target)
        self.note.emit(tr("ui.ecu.read_loaded_target", target=target))

    def _read_eeprom_live(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        sdir = self._session("read_eeprom")
        out_file = sdir / "Eeprom.bin"
        cf_path = self.ws.path("cflash")
        try:
            cf_bytes = cf_path.read_bytes() if cf_path is not None else None
        except OSError:
            cf_bytes = None
        self.runner.run_task(
            tr("ui.ecu.reading_external_m95640_eeprom_8_kb"),
            lambda rep: can_read_eeprom(
                port,
                out_file,
                interface=iface,
                session_dir=sdir,
                cflash_bytes=cf_bytes,
                reporter=rep,
            ),
            on_success=self._here(lambda _res: self._adopt_optional_read("eeprom", out_file)),
        )

    def _write_eeprom_live(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        title = tr("ui.ecu.write_eeprom_file")
        chosen, _ = QFileDialog.getOpenFileName(
            self,
            title,
            str(self.ws.path("eeprom") or self.ws.folder or Path.cwd()),
            "Binary (*.bin *.raw);;All Files (*)",
        )
        if not chosen:
            return
        if QMessageBox.question(
            self,
            title,
            tr("ui.ecu.write_eeprom_confirm", file=chosen),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        port, iface = self.conn.port, self.conn.interface
        sdir = self._session("write_eeprom")

        def done(_res: dict[str, Any]) -> None:
            readback = sdir / "Eeprom_readback.bin"  # absent when the ECU already held this image
            # Not _adopt_optional_read: that would overwrite Eeprom.bin of the open dump, which may be the backup
            self.ws.replace("eeprom", readback if readback.is_file() else sdir / "backup" / "Eeprom_before.bin")

        self.runner.run_task(
            tr("ui.ecu.writing_eeprom"),
            lambda rep: can_write_eeprom(port, Path(chosen), interface=iface, session_dir=sdir, reporter=rep),
            on_success=self._here(done),
        )

    def _read_opbt_live(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        sdir = self._session("read_opbt")
        out_file = sdir / "Opbt.bin"
        self.runner.run_task(
            tr("ui.ecu.reading_rh850_option_bytes_opbt_36_b"),
            lambda rep: can_read_opbt(
                port,
                out_file,
                interface=iface,
                session_dir=sdir,
                reporter=rep,
            ),
            on_success=self._here(lambda _res: self._adopt_optional_read("opbt", out_file)),
        )

    def _show_eeprom_report(self) -> None:
        p = self.ws.path("eeprom")
        if p is None:
            return
        cf_path = self.ws.path("cflash")
        cf_bytes = cf_path.read_bytes() if cf_path is not None and cf_path.is_file() else None
        txt = format_eeprom_report(analyze_eeprom(p.read_bytes(), cf_bytes), Style(False), str(p))
        run_dialog(TextResultDialog(self, tr("ui.ecu.full_eeprom_report"), txt, self.ws.part_number))

    def _show_opbt_report(self) -> None:
        p = self.ws.path("opbt")
        if p is None:
            return
        oinfo = analyze_opbt(
            p.read_bytes(),
            extra_idcode=self.ws.extra_idcode,
            chip_id=self.ws.chip_id,
        )
        txt = format_opbt_report(oinfo, Style(False), str(p))
        run_dialog(TextResultDialog(self, tr("ui.ecu.full_opbt_report"), txt, self.ws.part_number))

    # ────────────────────────────── changed dumps ──────────────────────────────
    def _fbl_key_changed(self) -> bool:
        """True when the edited CodeFlash carries another FBL key at 0xA2F7 (written via FACI boot block)."""
        cur, orig = self.ws.path("cflash"), self.ws.original.get("cflash")
        if cur is None or orig is None or cur == orig:
            return False
        try:
            if cur.stat().st_size != CFLASH_SIZE or orig.stat().st_size != CFLASH_SIZE:
                return False
            with cur.open("rb") as a, orig.open("rb") as b:
                a.seek(FBL_MOD_OFFSET)
                b.seek(FBL_MOD_OFFSET)
                return a.read(128) != b.read(128)
        except OSError:
            return False

    def _dataset_only_edit(self) -> bool:
        """Only DataFlash is waiting and every edit lies inside a ZDC dataset block that the UDS upload writes, and
        that block is not erased in the edited file: then it goes in the standard way, as datasets over UDS. An erased
        block, the passport or any byte between blocks goes through the RAM-Loader (the upload skips all of those)."""
        if not self.ws.pending("dflash") or any(self.ws.pending(k) for k in KINDS if k != "dflash"):
            return False
        cur, orig = self.ws.path("dflash"), self.ws.original.get("dflash")
        try:
            key = (str(cur), str(orig), cur.stat().st_mtime_ns, orig.stat().st_mtime_ns)  # type: ignore[union-attr]
        except (AttributeError, OSError):
            return False
        if self._dataset_only_cache[0] == key:
            return self._dataset_only_cache[1]
        try:
            a, b = orig.read_bytes(), cur.read_bytes()  # type: ignore[union-attr]
        except OSError:
            return False
        blocks = [(off, off + size) for idx, _n, off, size, _r, _e in ZDC_DATASET_SPECS
                  if idx in ZDC_UDS_UPLOAD_MAP and any(v != 0xFF for v in b[off : off + size])]
        ok = len(a) == len(b) and all(any(lo <= s0 and e0 <= hi for lo, hi in blocks) for s0, e0 in changed_ranges(a, b))
        self._dataset_only_cache = (key, ok)
        return ok

    _dataset_only_cache: tuple[tuple | None, bool] = (None, False)

    def _write_pending(self) -> None:
        if self._dataset_only_edit():
            self._upload_zdc_over_can()
        else:
            self._write_to_ecu()

    def change_state(self, kind: str) -> tuple[str, str, str]:
        """(tag, tone, how it gets into the ECU) for one loaded dump."""
        if not self.ws.modified(kind):
            return tr("ui.ecu.unchanged"), "muted", tr("ui.ecu.nothing_write")
        if not self.ws.pending(kind):
            return tr("ui.ecu.written"), "ok", tr("ui.ecu.already_ecu")
        if kind == "cflash" and self._fbl_key_changed():
            return (
                tr("ui.ecu.changed"),
                "info",
                tr("ui.ecu.written_over_can_write_ecu_including_fbl"),
            )
        if kind == "dflash" and self._dataset_only_edit():
            return (
                tr("ui.ecu.changed"),
                "info",
                tr("ui.ecu.only_datasets_changed_written_standard_way_over"),
            )
        return tr("ui.ecu.changed"), "info", tr("ui.ecu.written_over_can_write_ecu")

    def _refresh_changes(self) -> None:
        changed = [k for k in KINDS if self.ws.modified(k)]
        self.changes.setVisible(bool(changed))
        if not changed:
            return
        self.lbl_changes.setText(tr("ui.ecu.changed_dumps"))
        clear_layout(self.grid_changes)
        for r, kind in enumerate(k for k in KINDS if self.ws.path(k) is not None):
            tag, tone, how = self.change_state(kind)
            name = QLabel(NAMES[kind])
            name.setObjectName("FieldLabel")
            self.grid_changes.addWidget(name, r, 0)
            self.grid_changes.addWidget(status_readout(tag, tone), r, 1, Qt.AlignmentFlag.AlignLeft)
            self.grid_changes.addWidget(hint(how), r, 2)
        self.grid_changes.setColumnStretch(2, 1)

        busy = self.runner.is_busy
        self.btn_save.setText(tr("ui.ecu.save_files"))
        self.btn_save.setToolTip(tr("ui.ecu.copies_changed_dumps_folder_you_pick"))
        self.btn_revert.setText(tr("ui.ecu.discard_changes"))
        dataset_only = self._dataset_only_edit()
        self.btn_write.setText(tr("ui.ecu.write_datasets_over_can") if dataset_only
                               else tr("common.write_ecu"))
        self.btn_write_df.setText(tr("ui.ecu.write_whole_dataflash"))
        self.btn_write_df.setToolTip(tr("ui.ecu.through_ram_loader_like_write_ecu"))
        self.btn_write_df.setVisible(dataset_only)
        self.btn_write_df.setEnabled(not busy)
        can_write = any(self.ws.pending(k) for k in KINDS)
        self.btn_write.setEnabled(can_write and not busy)
        self.btn_write.setToolTip(
            ""
            if can_write
            else tr("ui.ecu.all_changed_dumps_already_ecu")
        )
        self.btn_save.setEnabled(not busy)
        self.btn_revert.setEnabled(not busy)

    def _save_dumps(self) -> None:
        changed = [k for k in KINDS if self.ws.modified(k)]
        chosen = QFileDialog.getExistingDirectory(
            self, tr("ui.ecu.where_save_changed_dumps"), str(self.ws.folder or Path.cwd())
        )
        if not chosen or not changed:
            return
        dest = Path(chosen)
        targets = {k: dest / self.ws.original[k].name for k in changed}
        if any(t.resolve() == self.ws.original[k].resolve() for k, t in targets.items()):
            QMessageBox.warning(
                self,
                tr("ui.ecu.folder_original_dumps"),
                tr("ui.ecu.original_dumps_never_overwritten_pick_another"),
            )
            return
        copies = {k: t for k, t in targets.items() if t.resolve() != self.ws.path(k).resolve()}
        existing = [t.name for t in copies.values() if t.exists()]
        if existing and QMessageBox.question(
            self,
            tr("ui.ecu.files_already_exist"),
            tr("ui.ecu.folder_already_has_items_replace", items=', '.join(existing)),
        ) != QMessageBox.StandardButton.Yes:
            return
        for k, t in copies.items():
            shutil.copy2(self.ws.path(k), t)
        names = ", ".join(t.name for t in targets.values())
        self.note.emit(tr("ui.ecu.changed_dumps_saved_dest_names", dest=dest, names=names))

    def export_backup(self) -> None:
        """Copy the dumps as they were read (not the edited copies) into a new folder where the user wants them."""
        if not self.ws.original:
            return
        chosen = QFileDialog.getExistingDirectory(self, tr("ui.ecu.where_export_backup"), str(Path.home()))
        if not chosen:
            return
        name = f"{self.ws.part_number or 'J533'}_{time.strftime('%Y-%m-%d_%H-%M')}"
        dest, n = Path(chosen) / name, 2
        while dest.exists():
            dest, n = Path(chosen) / f"{name}_{n}", n + 1
        dest.mkdir(parents=True)
        for kind, src in self.ws.original.items():
            shutil.copy2(src, dest / CANDIDATES[kind][0])  # standard names, so "Open dump folder" finds them
        if self.ws.folder is not None and (self.ws.folder / "manifest.json").is_file():
            shutil.copy2(self.ws.folder / "manifest.json", dest / "manifest.json")  # read session: SHA-256 of every area
        self.note.emit(tr("ui.ecu.backup_exported_dest", dest=dest))

    # ────────────────────────────── edits ──────────────────────────────
    def _edit(self, title: str, kind: str, fn: Any) -> None:
        """Run `fn(raw, reporter) -> new bytes` on one dump and adopt the result as the current file."""
        src = self.ws.path(kind)
        if src is None:
            return
        out = self.ws.edit_path(kind)

        def task(rep: Any) -> Path:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(fn(src.read_bytes(), rep))
            rep.success(tr("ui.ecu.saved_out", out=out))
            return out

        self.runner.run_task(title, task, on_success=self._here(lambda p: self.ws.commit(kind, p)))

    def _bind_modules(self) -> None:
        inf = self.ws.info("dflash")
        dlg = CpBindDialog((inf.dflash_slots or []) if inf else [], self)
        if not run_dialog(dlg):
            return
        banks, key, force = dlg.banks, dlg.key, dlg.force_mask

        if dlg.action == "clear":
            self._edit(
                tr("ui.ecu.erasing_banks"),
                "dflash",
                lambda raw, rep: clear_dflash_slots(raw, banks, reporter=rep),
            )
            return

        cf_src, df_src = self.ws.path("cflash"), self.ws.path("dflash")
        if cf_src is None or df_src is None:
            return
        cf_out, df_out = self.ws.edit_path("cflash"), self.ws.edit_path("dflash")
        updates = [(s, key) for s in banks]

        def task(rep: Any) -> Path:
            cf_out.parent.mkdir(parents=True, exist_ok=True)
            new_cf, new_df, _ = bind_cp_turnkey(
                cf_src.read_bytes(),
                df_src.read_bytes(),
                updates,
                force_bypass_eeprom_mask=force,
                reporter=rep,
            )
            cf_out.write_bytes(new_cf)
            df_out.write_bytes(new_df)
            return cf_out

        def done(_p: Path) -> None:
            self.ws.commit("cflash", cf_out)
            self.ws.commit("dflash", df_out)

        addrs = ", ".join(s.ecu_addr for s in banks)
        self.runner.run_task(tr(
            "ui.ecu.ika_cp_adaptation_addrs",
            addrs=addrs,
        ), task, on_success=self._here(done))

    def _patch_engineering(self, restore: bool) -> None:
        self._edit(
            tr("ui.ecu.restoring_factory_diagnostics")
            if restore
            else tr("ui.ecu.enabling_extended_diagnostics"),
            "cflash",
            lambda raw, rep: apply_engineering_patch(raw, restore_stock=restore, reporter=rep)[0],
        )

    def _activate_swap_direct(self) -> None:
        inf = self.ws.info("dflash")
        sw = inf.dflash_swap if inf else None
        ds = inf.dflash_datasets if inf else None
        if sw is None or not sw.initialized:
            return
        dlg = SwapActivateDialog(sw, ds, self)
        if run_dialog(dlg):
            self._apply_swap_direct(dlg.selected_fecs, dlg.vin, auto_param=dlg.auto_param_config())

    def _apply_swap_direct(
        self,
        selected_fecs: list[int],
        vin: str | None = None,
        auto_param: ZdcAutoParamConfig | None = None,
    ) -> None:
        """Apply direct Multi-FSC activation/deactivation (and optional 1-click ZDC parameterization) to DataFlash."""

        def _patch_fn(raw: bytes, rep: Any) -> bytes:
            if auto_param is not None and auto_param.enabled:
                raw, _ = parameterize_dflash_for_fecs(raw, selected_fecs, auto_param, reporter=rep)
            return apply_dflash_swap_fecs(
                raw,
                enable_fecs=selected_fecs,
                vin=vin,
                preserve_existing_active=False,
                reporter=rep,
            )[0]

        self._edit(
            tr("ui.ecu.fec_activation_dataflash"),
            "dflash",
            _patch_fn,
        )

    def _parameterize_for_active_swap(self) -> None:
        inf = self.ws.info("dflash")
        sw = inf.dflash_swap if inf else None
        if sw is None or not sw.active_fscs:
            return
        fecs = [f.fec_code for f in sw.active_fscs]
        self._edit(
            tr("ui.ecu.zdc_parameterization_enabled_fecs"),
            "dflash",
            lambda raw, rep: parameterize_dflash_for_fecs(raw, fecs, ZdcAutoParamConfig(enabled=True), reporter=rep)[0],
        )

    def _open_fpa_editor(self) -> None:
        src = self.ws.path("dflash")
        if src is None:
            return
        dlg = FpaEditorDialog(src.read_bytes(), self.conn, self.runner, self)
        if run_dialog(dlg):
            new_df = dlg.result_dflash()
            self._edit(tr("ui.ecu.saving_fpa_parameterization_zdc_4"), "dflash", lambda _r, _rep: new_df)

    def _open_mke_editor(self) -> None:
        src = self.ws.path("dflash")
        if src is None:
            return
        dlg = MkeEditorDialog(src.read_bytes(), self)
        if run_dialog(dlg):
            new_df = dlg.result_dflash()
            self._edit(tr("ui.ecu.saving_mke_parameters_zdc_1"), "dflash", lambda _r, _rep: new_df)

    def _open_ssa_editor(self) -> None:
        src = self.ws.path("dflash")
        if src is None:
            return
        dlg = SsaEditorDialog(src.read_bytes(), self)
        if run_dialog(dlg):
            new_df = dlg.result_dflash()
            self._edit(
                tr("ui.ecu.saving_start_stop_hmi_parameters_zdc_2"),
                "dflash",
                lambda _r, _rep: new_df,
            )

    def _open_range_editor(self) -> None:
        src = self.ws.path("dflash")
        if src is None:
            return
        dlg = RangeEditorDialog(src.read_bytes(), self)
        if run_dialog(dlg):
            new_df = dlg.result_dflash()
            self._edit(
                tr("ui.ecu.saving_range_parameters_zdc_3"),
                "dflash",
                lambda _r, _rep: new_df,
            )

    def _open_bem_editor(self) -> None:
        src = self.ws.path("dflash")
        if src is None:
            return
        dlg = BemEditorDialog(src.read_bytes(), self)
        if run_dialog(dlg):
            new_df = dlg.result_dflash()
            self._edit(tr("ui.ecu.saving_bem_alternator_models_zdc_6"), "dflash", lambda _r, _rep: new_df)

    def _open_passport_editor(self) -> None:
        src = self.ws.path("dflash")
        if src is None:
            return
        dlg = ZdcPassportBlocksDialog(src.read_bytes(), self)
        if run_dialog(dlg):
            new_df = dlg.result_dflash()
            self._edit(tr("ui.ecu.updating_zdc_passport_blocks"), "dflash", lambda _r, _rep: new_df)

    def _export_zdc(self) -> None:
        src = self.ws.path("dflash")
        if src is None:
            return
        try:
            df = src.read_bytes()
        except OSError as exc:
            QMessageBox.warning(self, tr("ui.ecu.dataset_export_error"), str(exc))
            return
        blocks = populated_zdc_blocks(df)
        if not blocks:
            QMessageBox.information(self, tr("ui.ecu.dataset_export"),
                                    tr("ui.ecu.dataflash_holds_no_populated_zdc_blocks"))
            return
        chosen = QFileDialog.getExistingDirectory(
            self, tr("ui.ecu.where_save_datasets"), str(self.ws.folder or Path.home()))
        if not chosen:
            return
        dest, n = Path(chosen) / f"ZDC_{self.ws.part_number or 'J533'}_{time.strftime('%Y-%m-%d_%H-%M')}", 2
        while dest.exists():
            dest, n = Path(chosen) / f"ZDC_{self.ws.part_number or 'J533'}_{time.strftime('%Y-%m-%d_%H-%M')}_{n}", n + 1
        try:
            dest.mkdir(parents=True)
            codes = {spec[0]: spec[1] for spec in ZDC_DATASET_SPECS}
            for idx in blocks:
                name = f"ZDC{idx}_{codes.get(idx, 'BLOCK')}"
                (dest / f"{name}.xml").write_bytes(build_odis_zdc_file(df, idx))
                (dest / f"{name}.bin").write_bytes(export_zdc_block(df, idx))
            (dest / "ZDC_area_0000-303F.bin").write_bytes(df[:0x3040])  # passport and all blocks, as DataFlash holds them
        except OSError as exc:
            QMessageBox.warning(self, tr("ui.ecu.dataset_export_error"), str(exc))
            return
        self.note.emit(tr("ui.ecu.datasets_saved_blocks_count_blocks_dest", blocks_count=len(blocks), dest=dest))
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(dest)))

    def _import_odis_zdc(self) -> None:
        src, _ = QFileDialog.getOpenFileName(
            self, tr("ui.ecu.odis_parameterization_file"), str(self.ws.folder or Path.home()),
            "ODIS XML (*.xml);;All files (*)")
        if not src:
            return
        try:
            blocks = parse_odis_zdc_blocks(Path(src).read_bytes())
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, tr("ui.ecu.odis_file_import"), str(exc))
            return

        def write_blocks(raw: bytes, rep: Any) -> bytes:
            for block in blocks:
                raw = apply_odis_zdc_file(raw, block, reporter=rep)
            return raw

        self._edit(
            tr(
                "ui.ecu.importing_odis_dataset_into_zdc_zdc_idx",
                zdc_idx=", ".join(str(b.zdc_idx) for b in blocks),
                dataset_pn=blocks[0].dataset_pn,
            ),
            "dflash",
            write_blocks,
        )

    def _upload_zdc_over_can(self) -> None:
        """Datasets into the gateway the way a workshop does it: first see which SWaP features and coding the ECU
        has, switch on what the datasets need, upload them over the gateway's own UDS, align the coding, then offer
        to clear the trouble codes."""
        src = self.ws.path("dflash")
        if src is None or not ensure_ready(self.conn, self):
            return
        df_bytes = src.read_bytes()
        port, iface = self.conn.port, self.conn.interface

        def precheck(rep: Any) -> dict[str, Any]:
            features = can_swap_status(port, interface=iface, reporter=rep)["features"]
            return {"features": features, **can_read_gateway_coding(port, interface=iface, reporter=rep)}

        self.runner.run_task(
            tr("ui.ecu.checking_ecu_before_dataset_upload"),
            precheck,
            # the runner is still busy inside on_success: plan once it has finished
            on_success=self._here(lambda pre: QTimer.singleShot(0, lambda: self._zdc_upload_plan(df_bytes, pre))),
        )

    def _zdc_blocks_to_upload(self, df_bytes: bytes) -> list[int]:
        """Upload only the ZDC blocks edited since the base DataFlash read; fall back to all populated blocks when
        uploading an untouched standalone dump directly."""
        non_empty = [i for i in sorted(ZDC_UDS_UPLOAD_MAP) if any(b != 0xFF for b in export_zdc_block(df_bytes, i))]
        orig = self.ws.original.get("dflash")
        if orig is not None:
            try:
                orig_bytes = orig.read_bytes()
            except OSError:
                orig_bytes = b""
            if len(orig_bytes) == len(df_bytes):
                changed = [i for i in non_empty if export_zdc_block(df_bytes, i) != export_zdc_block(orig_bytes, i)]
                if changed:
                    return changed
        return non_empty

    def _zdc_upload_plan(self, df_bytes: bytes, pre: dict[str, Any]) -> None:
        self._swap_live, self._swap_at = list(pre["features"]), time.strftime("%H:%M")
        active = {f["fsid"] for f in pre["features"] if status.swap_live_state(f["status"]).key == "on"}
        blocks = self._zdc_blocks_to_upload(df_bytes)
        required = fecs_required_by_dataset(df_bytes, blocks=blocks)
        missing = [c for c in required if c not in active]
        coding = bytes(pre["coding"])
        want = sync_gateway_coding_for_zdc(df_bytes, coding, blocks=blocks)
        diff = [i for i in range(len(want)) if want[i] != coding[i]]
        lines = []
        if missing:
            names = "\n".join(f"• {status.fec_name(c)}" for c in missing)
            lines.append(tr("ui.ecu.part_dataset_has_no_active_fec_ecu", names=names))
        elif required:
            lines.append(tr("ui.ecu.every_swap_feature_dataset_needs_active_ecu"))
        blk = ", ".join(f"ZDC #{i}" for i in blocks)
        lines.append(tr("ui.ecu.datasets_blk_standard_way_over_uds_10", blk=blk))
        if diff:
            ch = ", ".join(f"{i}: {coding[i]:02X} → {want[i]:02X}" for i in diff)
            lines.append(tr("ui.ecu.coding_0x0600_after_upload_byte_ch", ch=ch))
        else:
            lines.append(tr("ui.ecu.coding_0x0600_already_fits"))
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Question)
        box.setWindowTitle(tr("ui.ecu.dataset_upload_over_can"))
        box.setText("\n\n".join(lines))
        act = box.addButton(tr("ui.ecu.activate_swap_upload"), QMessageBox.ButtonRole.AcceptRole) if missing else None
        only = box.addButton(tr("ui.ecu.upload_only") if missing else tr("ui.ecu.upload"),
                             QMessageBox.ButtonRole.ActionRole if missing else QMessageBox.ButtonRole.AcceptRole)
        box.addButton(tr("common.cancel"), QMessageBox.ButtonRole.RejectRole)
        box.exec()
        clicked = box.clickedButton()
        if clicked is not None and clicked in (act, only):
            self._zdc_upload_run(df_bytes, missing if clicked is act else [], blocks=blocks)
        else:
            self.refresh()

    def _zdc_upload_run(self, df_bytes: bytes, activate: list[int], *, blocks: list[int] | None = None) -> None:
        port, iface = self.conn.port, self.conn.interface
        sdir = self._session("zdc_upload")
        cf_path = self.ws.path("cflash")
        try:
            cflash_bytes = cf_path.read_bytes() if cf_path is not None else None
        except OSError:
            cflash_bytes = None

        def task(rep: Any) -> dict[str, Any]:
            out: dict[str, Any] = {"session_dir": str(sdir)}
            if activate:
                out["swap"] = can_activate_swap(port, activate, interface=iface, session_dir=sdir / "swap", reporter=rep)
            out["upload"] = can_upload_zdc_datasets(
                port,
                df_bytes,
                blocks=blocks,
                cflash_bytes=cflash_bytes,
                interface=iface,
                session_dir=sdir / "upload",
                reporter=rep,
            )
            out["features"] = can_swap_status(port, interface=iface, reporter=rep)["features"]  # did the ECU take them?
            return out

        def done(res: dict[str, Any]) -> None:
            self._swap_live, self._swap_at = list(res["features"]), time.strftime("%H:%M")
            cur = self.ws.path("dflash")
            if self._dataset_only_edit() and cur is not None and cur.read_bytes() == df_bytes:
                self.ws.mark_written(["dflash"])  # the ECU holds this file's datasets, and nothing else was edited
            QTimer.singleShot(0, lambda: self._offer_dtc_clear(res, activate))

        self.runner.run_task(tr("ui.ecu.dataset_upload_over_can"), task, on_success=self._here(done))

    def _offer_dtc_clear(self, res: dict[str, Any], activated: list[int]) -> None:
        active = {f["fsid"] for f in res["features"] if status.swap_live_state(f["status"]).key == "on"}
        refused = [c for c in activated if c not in active]
        text = tr("ui.ecu.datasets_uploaded")
        if refused:
            names = ", ".join(status.fec_name(c) for c in refused)
            text += tr("ui.ecu.ecu_did_not_accept_fec_names_details", names=names)
        elif activated:
            text += tr("ui.ecu.fecs_it_needs_active_ecu")
        text += "\n\n" + _restart_note()
        text += tr("ui.ecu.clear_trouble_codes_ecu_after_dataset_change")
        if QMessageBox.question(self, tr("ui.ecu.dataset_upload_over_can"), text) == QMessageBox.StandardButton.Yes:
            self._dtc_run(clear=True)
        else:
            self.refresh()

    def _test_mfl_button_live(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface

        def show_res(res: dict[str, Any]) -> None:
            if res.get("captured") and res.get("keycode"):
                kc = int(res["keycode"])
                QMessageBox.information(
                    self,
                    tr("ui.ecu.steering_wheel_button_captured"),
                    tr(
                        "ui.ecu.mfl_tastencode_0x_kc_label_0x1f07_frame",
                        kc=f'{kc:02X}',
                        label=localized(res.get('label_ru', ''), res.get('label_en', '')),
                        raw_1f07=res.get('raw_1f07', ''),
                    ),
                )
            elif res.get("gra_button_detected"):
                QMessageBox.warning(
                    self,
                    tr("ui.ecu.cruise_control_line_gra_neu"),
                    tr("ui.ecu.pressed_button_belongs_cruise_control_travel_assist"),
                )
            else:
                QMessageBox.information(
                    self,
                    tr("common.no_button_press_detected"),
                    tr("ui.ecu.no_steering_wheel_button_press_was_detected"),
                )

        self.runner.run_task(
            tr("ui.ecu.waiting_steering_wheel_button_press_12_s"),
            lambda rep: can_learn_mfl_button(port, interface=iface, reporter=rep),
            on_success=self._here(show_res),
        )

    def _replace_key(self, target: str) -> None:
        dlg = RsaKeyDialog(target, self)
        if run_dialog(dlg):
            self._set_key(target, dlg.key_path)

    def _restore_key(self, target: str) -> None:
        self._set_key(target, STOCK_SWAP_MODULUS if target == "swap" else STOCK_FBL_MODULUS)

    def _set_key(self, target: str, source: Path | bytes | None) -> None:
        """Embed a public modulus for `target` (swap | fbl). `source`: None = new keypair, a key file, or raw modulus."""
        cf_src, df_src = self.ws.path("cflash"), self.ws.path("dflash")
        if cf_src is None:
            return
        swap = target == "swap"
        cf_out = self.ws.edit_path("cflash")
        df_out = self.ws.edit_path("dflash") if df_src is not None and swap else None
        # A fresh name every time: overwriting an earlier private key would lose a key the gateway may already trust.
        bundle = (self.ws.folder or Path.cwd()) / "ContiTool_keys" / f"j533_{target}_{time.strftime('%Y%m%d_%H%M%S')}.json"

        def task(rep: Any) -> Path:
            if source is None:
                kp = generate_rsa1024_e3_keypair(reporter=rep)
                for p in save_rsa1024_keypair_bundle(bundle, kp):
                    rep.success(tr("ui.cluster.boot.key_saved_p", p=p))
                modulus, _ = load_rsa1024_key_material(bundle)
            elif isinstance(source, Path):
                modulus, _ = load_rsa1024_key_material(source)
            else:
                modulus = source
            cf_out.parent.mkdir(parents=True, exist_ok=True)
            new_cf, _, _ = apply_cflash_rsa_modulus(cf_src.read_bytes(), modulus, patch_swap=swap, patch_fbl=not swap, reporter=rep)
            cf_out.write_bytes(new_cf)
            if df_out is not None and df_src is not None:
                new_df, _, _ = apply_dflash_swap_rsa_modulus(df_src.read_bytes(), modulus, reporter=rep)
                df_out.write_bytes(new_df)
            return cf_out

        def done(_p: Path) -> None:
            if source is None:
                self._key_file = bundle
            elif isinstance(source, Path):
                self._key_file = source
            self.ws.commit("cflash", cf_out)
            if df_out is not None and df_out.is_file():
                self.ws.commit("dflash", df_out)

        if isinstance(source, bytes):
            title = tr("ui.ecu.restoring_vag_key")
        else:
            title = tr("common.swap_key") if swap else tr("common.fbl_key")
        self.runner.run_task(title, task, on_success=self._here(done))

    # ────────────────────────────── certificates ──────────────────────────────
    def _issue_certificate(self) -> None:
        inf = self.ws.info("dflash")
        sw = inf.dflash_swap if inf else None
        dlg = FscDialog(sw.vcrn.hex().upper() if sw and sw.vcrn else "", sw.vin if sw else "", self._key_file, self)
        if not run_dialog(dlg):
            return
        key_path, fec, vcrn, vin = dlg.key_path, dlg.fec_code, dlg.vcrn, dlg.vin
        if key_path is None or fec is None:
            return
        out_file = (self.ws.folder or Path.cwd()) / f"FSC_{fec:08X}.fsc"

        def task(rep: Any) -> bytes:
            modulus, d_int = load_rsa1024_key_material(key_path)
            if d_int is None:
                raise ValueError(
                    tr("ui.ecu.file_has_no_private_key_part_nothing")
                )
            fsc = build_signed_fsc(fec, vcrn, vin, modulus, d_int, reporter=rep)
            out_file.write_bytes(fsc)
            rep.success(tr("ui.ecu.saved_out_file", out_file=out_file))
            return fsc

        def done(fsc: bytes) -> None:
            self._key_file = key_path
            command = f"3101065500{fsc.hex().upper()}"
            holder: list[TextResultDialog] = []

            def to_terminal() -> None:
                holder[0].accept()
                self.terminal_requested.emit(command)

            dlg_res = TextResultDialog(
                self,
                tr("ui.ecu.certificate_ready"),
                f"# {out_file}\n{fsc.hex().upper()}\n\n# UDS RoutineControl 0x0655\n{command}",
                tr("ui.ecu.send_second_line_module_19_can_terminal"),
                actions=(button(tr("ui.ecu.open_can_terminal"), slot=to_terminal),),
            )
            holder.append(dlg_res)
            run_dialog(dlg_res)

        # the runner is still busy inside on_success: show the result (it can open the terminal) once it has finished
        self.runner.run_task(tr("ui.ecu.signing_certificate_fec", fec=f'{fec:08X}'), task,
                             on_success=lambda fsc: QTimer.singleShot(0, lambda: done(fsc)))

    def _sign_odx(self) -> None:
        dlg = OdxSignDialog(self._key_file, self)
        if not run_dialog(dlg):
            return
        key_path, cf_src = dlg.key_path, self.ws.path("cflash")
        if key_path is None or cf_src is None:
            return

        def task(rep: Any) -> bytes:
            modulus, d_int = load_rsa1024_key_material(key_path)
            if d_int is None:
                raise ValueError(
                    tr("ui.ecu.file_has_no_private_key_part_nothing_2")
                )
            return sign_fbl_odx_application(cf_src.read_bytes(), modulus, d_int, reporter=rep)

        def done(sig: bytes) -> None:
            self._key_file = key_path
            run_dialog(
                TextResultDialog(
                    self,
                    tr("ui.ecu.firmware_signature"),
                    f'<FW-SIGNATURE TYPE="A_BYTEFIELD">{sig.hex().upper()}</FW-SIGNATURE>',
                    tr("ui.ecu.paste_line_into_odx_container"),
                )
            )

        # the runner is still busy inside on_success: show the modal result once it has finished
        self.runner.run_task(
            tr("ui.ecu.signing_firmware_odx"),
            task,
            on_success=self._here(lambda sig: QTimer.singleShot(0, lambda s=sig: done(s))),
        )

    # ────────────────────────────── bench ──────────────────────────────
    def _dtc_run(self, clear: bool) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        sdir = self._session("dtc")

        def done(res: dict[str, Any]) -> None:
            self._dtc = list(res.get("dtc_records") or [])
            self._dtc_at = time.strftime("%H:%M")
            self._key = "dtc"
            self.refresh()

        self.runner.run_task(
            tr("ui.ecu.clearing_trouble_codes") if clear else tr("ui.ecu.reading_trouble_codes"),
            lambda rep: can_health_check(port, interface=iface, session_dir=sdir, clear_dtc=clear, reporter=rep),
            on_success=self._here(done),
        )

    def _read_diag_filter(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface

        def done(res: dict[str, Any]) -> None:
            self._filter, self._filter_at = res, time.strftime("%H:%M")
            self._key = "filter"
            self.refresh()

        self.runner.run_task(
            tr("ui.ecu.reading_diagnostic_filter"),
            lambda rep: can_read_diag_filter(port, interface=iface, reporter=rep),
            on_success=self._here(done),
        )

    def _clear_diag_filter(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        if QMessageBox.question(
            self,
            tr("ui.ecu.filter_clear"),
            tr("ui.ecu.filter_clear_confirm"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        port, iface = self.conn.port, self.conn.interface
        sdir = self._session("clear_diag_filter")

        def done(_res: dict[str, Any]) -> None:
            self._filter = None  # what was read before no longer applies
            self._key = "filter"
            self.refresh()
            self.note.emit(tr("ui.ecu.filter_cleared", folder=sdir / "backup"))

        self.runner.run_task(
            tr("ui.ecu.filter_clearing"),
            lambda rep: can_clear_diag_filter(port, interface=iface, session_dir=sdir, reporter=rep),
            on_success=self._here(done),
        )

    def _swap_check(self) -> None:
        if not ensure_ready(self.conn, self):
            return
        port, iface = self.conn.port, self.conn.interface
        self.runner.run_task(
            tr("ui.ecu.checking_swap_features_ecu"),
            lambda rep: can_swap_status(port, interface=iface, reporter=rep),
            on_success=self._here(self._swap_done),
        )

    def _swap_done(self, res: dict[str, Any]) -> None:
        self._swap_live = list(res.get("features") or [])
        self._swap_at = time.strftime("%H:%M")
        self._key = "swap"
        self.refresh()

    def _swap_area_changed(self) -> bool:
        """True when the edited DataFlash differs from the original in the SWaP NvM or its 15 certificate slots."""
        cur, orig = self.ws.path("dflash"), self.ws.original.get("dflash")
        if cur is None or orig is None or cur == orig:
            return False
        end = DFLASH_FSC_BASE_OFF + 15 * DFLASH_FSC_STRIDE
        try:
            return cur.read_bytes()[DFLASH_SWAP_NVM_OFF:end] != orig.read_bytes()[DFLASH_SWAP_NVM_OFF:end]
        except OSError:
            return False

    def _session(self, kind: str) -> Path:
        """A writes/ session in the folder of the gateway the loaded dumps belong to (storage.py)."""
        cf = self.ws.original.get("cflash")
        return new_session(self.conn.out_dir, unit_of_cflash(cf.read_bytes() if cf else None), kind)

    @staticmethod
    def _record_flashed(unit_dir: Path, sdir: Path, now_files: dict[str, Path | None], base_files: dict[str, Path]) -> Path:
        """What the ECU holds after the write, as the gateway's dumps/<date>_flashed: for each area written its readback
        (what the ECU answered, verified against what was meant), the loaded file for the rest. A bootloader that went
        in on the way (the engineering one) shows up the same way."""
        files: dict[str, Path] = {}
        for kind, name in zip(KINDS, AREA_FILES):
            rb = sdir / kind / name.replace(".bin", "_readback.bin")
            src = rb if rb.is_file() else now_files.get(kind)
            if src is not None:
                files[name] = src
        return record_flashed(unit_dir, files, sdir, base_files)

    def _adopt_uflash(self, session_dir: Path) -> None:
        """After a bootloader write, show the Uflash actually read back from the ECU."""
        rb = session_dir / "Uflash_readback.bin"
        if rb.is_file():
            self.ws.replace("uflash", rb)

    def _flash_bootloader(self, engineering: bool) -> None:
        """Activate the engineering bootloader or restore the factory one, directly on the ECU through FACI."""
        if not ensure_ready(self.conn, self):
            return
        question = (
            tr("ui.ecu.activate_engineering_bootloader_ecu")
            if engineering
            else tr("ui.ecu.restore_factory_bootloader_ecu")
        )
        if QMessageBox.question(
            self,
            tr("ui.ecu.bootloader"),
            question
            + tr("ui.ecu.uflash_rewritten_through_faci_it_read_first"),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        port, iface = self.conn.port, self.conn.interface
        sdir = self._session("bootloader")
        have_read = has_full_read(sdir.parent.parent)  # a full copy only for a gateway never read completely
        self.runner.run_task(
            tr("ui.ecu.activating_engineering_bootloader")
            if engineering
            else tr("ui.ecu.restoring_factory_bootloader"),
            lambda rep: can_write_uflash(port, restore_stock=not engineering, interface=iface, session_dir=sdir,
                                         skip_full_backup=have_read, reporter=rep),
            on_success=self._here(lambda _r: self._adopt_uflash(sdir)),
        )

    def _revert(self) -> None:
        ans = QMessageBox.question(
            self,
            tr("ui.ecu.discard_changes"),
            tr("ui.ecu.go_back_original_dumps_edited_copies_stay"),
        )
        if ans == QMessageBox.StandardButton.Yes:
            self.ws.revert()

    def _write_to_ecu(self) -> None:
        pending_kinds = [k for k in ("cflash", "dflash") if self.ws.pending(k)]  # Uflash goes via "Bootloader & signing"
        if not pending_kinds or not ensure_ready(self.conn, self):
            return
        target_names = ", ".join(NAMES[k] for k in pending_kinds)
        text = tr("ui.ecu.be_written_target_names_each_area_read", target_names=target_names)
        if QMessageBox.question(
            self,
            tr("ui.ecu.write_ecu"),
            text,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return

        port, iface = self.conn.port, self.conn.interface
        sdir = self._session("write")
        unit_dir = sdir.parent.parent
        now_files = {k: self.ws.path(k) for k in KINDS}  # what each area is if this write does not touch it
        base_files = {CANDIDATES[k][0]: p for k, p in self.ws.original.items()}
        cf_path = self.ws.path("cflash") if "cflash" in pending_kinds else None
        df_path = self.ws.path("dflash") if "dflash" in pending_kinds else None
        cf_orig = self.ws.original.get("cflash")
        df_orig = self.ws.original.get("dflash")  # the backup the edits were made on: only the edits are written
        check_swap = df_path is not None and self._swap_area_changed()

        have_read = has_full_read(unit_dir)  # then each write reads only its own area

        def task(rep: Any) -> dict[str, Any]:
            out: dict[str, Any] = {"session_dir": str(sdir)}
            did_backup = have_read
            app_changed = cf_path is not None and (
                cf_orig is None
                or split_cflash_or_app(cf_path.read_bytes())[1] != split_cflash_or_app(cf_orig.read_bytes())[1]
            )
            use_raw_faci = False
            if app_changed:
                # UDS programming of the application needs the engineering bootloader; if Uflash is OTP-protected or
                # an unrecognised build, fall back automatically to direct FACI programming of changed CodeFlash blocks.
                try:
                    out["uflash"] = can_write_uflash(
                        port,
                        restore_stock=False,
                        interface=iface,
                        session_dir=sdir / "uflash",
                        skip_full_backup=did_backup,
                        return_to_app=(df_path is None),
                        reporter=rep,
                    )
                    did_backup = did_backup or not bool(out["uflash"].get("step3_skipped_backup"))
                except (UflashProtectedError, UnrecognisedUflashError) as uf_exc:
                    use_raw_faci = True
                    out["uflash_skipped"] = str(uf_exc)
                    rep.warning(
                        tr("ui.ecu.uflash_bootloader_cannot_be_rewritten_uf_exc", uf_exc=uf_exc)
                    )

            if df_path is not None:
                out["dflash"] = can_write_dflash(
                    port,
                    df_path,
                    base_dflash=df_orig.read_bytes() if df_orig is not None else None,
                    interface=iface,
                    session_dir=sdir / "dflash",
                    skip_full_backup=did_backup,
                    return_to_app=(cf_path is None),
                    reporter=rep,
                )
                did_backup = True

            if cf_path is not None:
                cflash_extra_kw = {"raw_faci": True} if use_raw_faci else {}
                out["cflash"] = can_write_cflash(
                    port,
                    cf_path,
                    interface=iface,
                    session_dir=sdir / "cflash",
                    skip_backup=did_backup,  # a full read is on file, or the bootloader / DataFlash step took one
                    reporter=rep,
                    **cflash_extra_kw,
                )
                zdc_blocks = out.get("dflash", {}).get("zdc_blocks_written")
                if zdc_blocks:  # DataFlash went first without the application; its coding is due now
                    try:
                        out["auto_coding"] = can_sync_zdc_coding(port, df_path.read_bytes(), zdc_blocks, interface=iface, reporter=rep)
                    except Exception as exc:  # noqa: BLE001 — both areas are written and verified; only the coding is left
                        rep.warning(tr(
                            "ui.ecu.write_succeeded_but_coding_0x0600_zdc_datasets",
                            zdc_blocks=zdc_blocks,
                            exc=exc,
                        ))
            out["flashed"] = str(self._record_flashed(unit_dir, sdir, now_files, base_files))
            if check_swap:
                try:
                    out["swap"] = can_swap_status(port, interface=iface, reporter=rep)
                except Exception as exc:  # noqa: BLE001 — the write itself succeeded; this was only the confirmation
                    rep.warning(
                        tr("ui.ecu.write_succeeded_but_swap_state_could_not", exc=exc)
                    )
            return out

        def done(r: dict[str, Any]) -> None:
            flashed = Path(r["flashed"])
            self._folder = flashed  # the same ECU as it now is: what belongs to it stays
            self.ws.open_folder(flashed, source="can")  # what the ECU now holds; nothing left pending
            self.note.emit(tr("ui.ecu.opened_dumps_as_ecu_now_holds_them", flashed=flashed))
            if "swap" in r:
                self._swap_done(r["swap"])
            if r.get("dflash", {}).get("zdc_blocks_written"):  # the runner is still busy here: tell once it is done
                QTimer.singleShot(0, lambda: QMessageBox.information(self, tr("ui.ecu.write_ecu"), _restart_note()))

        self.runner.run_task(
            tr("ui.ecu.writing_ecu_target_names", target_names=target_names),
            task,
            on_success=self._here(done),
        )
