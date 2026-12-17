"""Cluster session dialog and its asynchronous event handlers."""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from typing import Any, ClassVar

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import (
    QFrame,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QWidget,
)
from shiboken6 import isValid as _qt_valid

from contitool.can.fpke import (
    can_fpke_run_level8_action,
    fpke_coil_poll_transponder,
    fpke_extract_live_s0_s1_from_coil,
    fpke_learn_next_key_on_coil,
    fpke_prepare_additive_coil_learning,
    fpke_start_coil_key_learning,
    fpke_start_relearn_existing_keys_mode3,
)
from contitool.core.fpke import (
    fpke_compute_dealer_key_sync,
    fpke_s0_s1_from_dealer_key_sync,
)
from contitool.gui.cluster.learning_form import build_form
from contitool.gui.cluster.services import ClusterServices
from contitool.gui.connection import CanConnection
from contitool.gui.theme import set_tone
from contitool.gui.widgets.labels import WrapCheckBox
from contitool.gui.widgets.page import Dialog
from contitool.gui.worker import OperationRunner
from contitool.i18n import tr


class ClusterLearningDialog(Dialog):
    """Step-by-step wizard for learning blank Megamos AES transponders via the stock 125 kHz LF coil."""

    note = Signal(str)

    # Supplied by the concrete Qt entry point in screens.fpke.
    services: ClassVar[Callable[[], ClusterServices]]

    # Controls created by cluster.learning_form.
    strip_status: QFrame
    lbl_live_status: QLabel
    lbl_crc_state: QLabel
    lbl_slots_preview: QLabel
    ed_s0: QLineEdit
    ed_s1: QLineEdit
    spn_target_keys: QSpinBox
    chk_sync_ch3: WrapCheckBox
    btn_poll_coil: QPushButton
    btn_extract_s01: QPushButton
    btn_calc_sync: QPushButton
    btn_prepare_additive: QPushButton
    btn_start_02f7: QPushButton
    btn_relearn_mode3: QPushButton
    btn_learn_key: QPushButton
    btn_finish_learn: QPushButton

    def __init__(
        self,
        conn: CanConnection,
        runner: OperationRunner,
        *,
        dflash_info: dict[str, Any],
        part_number: str = "83A920700E",
        initial_s0_hex: str = "",
        initial_s1_hex: str = "",
        initial_elv_cs_hex: str = "",
        on_s0_s1_cached: Callable[[str, str], None] | None = None,
        on_learned_keys_synced: Callable[[list[str], int, int], None] | None = None,
        via_gateway: bool = False,
        gateway_bridge: bool = False,
        gateway_channel: int = 0,
        kombi_mode: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        self.via_gateway = bool(via_gateway)
        self.gateway_bridge = bool(gateway_bridge)
        self.gateway_channel = int(gateway_channel)
        self._kombi_mode = bool(kombi_mode)
        self._dflash_info = dflash_info
        self._initial_elv_cs_hex = initial_elv_cs_hex
        by_id = {it["key_id"]: it for it in dflash_info.get("items", [])}
        meta = dflash_info.get("metadata") or {}
        immo_cfg = dflash_info.get("immo_config") or {}
        slots = dflash_info.get("slot_secrets") or {}
        tp = dflash_info.get("transponder_records") or {}

        self._vin = str(meta.get("vin") or "")
        self._kc_hex = str((by_id.get("kc") or {}).get("hex") or "").upper()
        self._fd11_l7_hex = str((by_id.get("fd11_l7") or {}).get("hex") or "").lower()
        self._fd11_id_hex = str(dflash_info.get("fd11_identifier") or "").lower()
        self._power_class = int(immo_cfg.get("power_class") or 0)
        self._partner_mask = int(immo_cfg.get("partners_mask") or 0x01)
        raw_kt = immo_cfg.get("key_transport_raw")
        if raw_kt is None:
            raw_kt = (0x80 if immo_cfg.get("key_over_can") else 0x00) | (
                0x40 if immo_cfg.get("restart_window_disabled") else 0x00
            )
        self._key_flags = int(raw_kt or 0x00)
        self._status_5302 = int(immo_cfg.get("identity_counter") or 0x00)
        self._expected_crc_a = str(slots.get("A_crc32_le") or "").upper()
        self._expected_crc_b = str(slots.get("B_crc32_le") or "").upper()
        cur_learned = int(tp.get("learned_keys") or 0)
        self._existing_key_ids = [
            str(k.get("display_id") or "").upper()
            for k in (tp.get("key_ids") or [])[:cur_learned]
            if k.get("present") and k.get("display_id")
        ]

        subtitle = tr(
            "ui.dialog.cluster_learning.part_number_stock_125_khz_lf_coil",
            part_number=part_number,
            vin=self._vin or '—',
            power_class=f'{self._power_class:02X}',
        )
        super().__init__(
            parent,
            tr("ui.dialog.cluster_learning.key_learning_via_stock_lf_coil"),
            subtitle,
            width=760,
        )
        self.conn = conn
        self.runner = runner
        self._active_coil_learn_mode: int | None = None
        self._additive_preserved_keys: int = 0
        self._on_s0_s1_cached = on_s0_s1_cached
        self._on_learned_keys_synced = on_learned_keys_synced
        build_form(
            self,
            slots=slots,
            meta=meta,
            part_number=part_number,
            initial_s0_hex=initial_s0_hex,
            initial_s1_hex=initial_s1_hex,
            cur_learned=cur_learned,
        )
        self.ed_s0.textChanged.connect(lambda _t: self._update_s01_validation())
        self.ed_s1.textChanged.connect(lambda _t: self._update_s01_validation())
        self.runner.busy_changed.connect(self._on_runner_busy)
        self._on_runner_busy(self.runner.is_busy)

        self.finish(cancel_text=tr("common.close"))
        self.resize(self.width(), self.height() + 26)
        self._fit_screen()

    def done(self, result: int) -> None:
        with contextlib.suppress(RuntimeError, TypeError):
            self.runner.busy_changed.disconnect(self._on_runner_busy)
        super().done(result)

    def _on_runner_busy(self, _busy: bool) -> None:
        if not _qt_valid(self):
            return
        idle = not self.runner.is_busy
        for btn in (
            self.btn_poll_coil,
            self.btn_extract_s01,
            self.btn_calc_sync,
            self.btn_learn_key,
            self.btn_finish_learn,
        ):
            if _qt_valid(btn):
                btn.setEnabled(idle)
        if hasattr(self, "btn_relearn_mode3") and _qt_valid(self.btn_relearn_mode3):
            kc_valid = len(self._kc_hex) == 32 and self._kc_hex not in ("00" * 16, "FF" * 16, "AA" * 16)
            self.btn_relearn_mode3.setEnabled(idle and kc_valid)
        self._update_s01_validation()

    def open_sync_calculator(self) -> None:
        from contitool.gui.dialogs.sync_calculator import ClusterSyncCalculatorDialog

        def _apply_calculated(s0_hex: str, s1_hex: str) -> None:
            self.ed_s0.setText(s0_hex)
            self.ed_s1.setText(s1_hex)
            if self._on_s0_s1_cached is not None:
                self._on_s0_s1_cached(s0_hex, s1_hex)

        dlg = ClusterSyncCalculatorDialog(
            self,
            conn=self.conn,
            runner=self.runner,
            dflash_info=self._dflash_info,
            initial_elv_cs_hex=self._initial_elv_cs_hex,
            via_gateway=self.via_gateway,
            on_apply_s0_s1=_apply_calculated,
        )
        dlg.note.connect(self.note.emit)
        self.services().run_dialog(dlg)

    def _clean_hex(self, txt: str) -> str:
        return "".join(txt.split()).replace("0x", "").replace("0X", "").upper()

    def _ecu_kind(self) -> str:
        return "kombi" if self._kombi_mode else "fpke"

    def _update_s01_validation(self) -> None:
        services = self.services()
        if not _qt_valid(self):
            return
        s0_h = self._clean_hex(self.ed_s0.text())
        s1_h = self._clean_hex(self.ed_s1.text())
        if len(self._kc_hex) == 32 and not getattr(self, "_decoding_dealer_sync", False):
            for cand_sync in (s0_h, s1_h):
                if len(cand_sync) == 64 and all(c in "0123456789ABCDEF" for c in cand_sync):
                    with contextlib.suppress(ValueError):
                        dec_s0, dec_s1 = fpke_s0_s1_from_dealer_key_sync(self._kc_hex, cand_sync)
                        s0_h = dec_s0.hex().upper()
                        s1_h = dec_s1.hex().upper()
                        self._decoding_dealer_sync = True
                        try:
                            self.ed_s0.setText(s0_h)
                            self.ed_s1.setText(s1_h)
                        finally:
                            self._decoding_dealer_sync = False
                    break
        if len(s0_h) != 32 or len(s1_h) != 32 or not all(c in "0123456789ABCDEF" for c in s0_h + s1_h):
            self.lbl_crc_state.setText(tr("ui.dialog.cluster_learning.s0_s1_missing"))
            set_tone(self.lbl_crc_state, "warn")
            self.lbl_slots_preview.setText(
                tr(
                    "ui.dialog.cluster_learning.expected_crc_32_0x68_expected_crc_b",
                    expected_crc_a=self._expected_crc_a or '—',
                    expected_crc_b=self._expected_crc_b or '—',
                )
            )
            self.btn_prepare_additive.setEnabled(False)
            self.btn_start_02f7.setEnabled(False)
            return

        try:
            ver = services.validate(
                bytes.fromhex(s0_h),
                bytes.fromhex(s1_h),
                self._expected_crc_a or None,
                self._expected_crc_b or None,
            )
        except ValueError:
            self.lbl_crc_state.setText(tr("ui.dialog.cluster_learning.invalid_s0_s1_crc"))
            set_tone(self.lbl_crc_state, "err")
            self.lbl_slots_preview.setText(
                tr(
                    "ui.dialog.cluster_learning.expected_crc_32_0x68_expected_crc_b",
                    expected_crc_a=self._expected_crc_a or '—',
                    expected_crc_b=self._expected_crc_b or '—',
                )
            )
            self.btn_prepare_additive.setEnabled(False)
            self.btn_start_02f7.setEnabled(False)
            return
        preview_text = tr(
            "ui.dialog.cluster_learning.slot_preview",
            slot_a=ver["slot_a_hex"],
            crc_a=ver["crc_a_le_hex"],
            slot_b=ver["slot_b_hex"],
            crc_b=ver["crc_b_le_hex"],
        )
        if len(self._kc_hex) == 32:
            with contextlib.suppress(ValueError):
                sync_hex = fpke_compute_dealer_key_sync(self._kc_hex, s0_h, s1_h).hex().upper()
                preview_text += f"\nDealer Sync (32 B): {sync_hex}"
        self.lbl_slots_preview.setText(preview_text)
        if ver["valid"]:
            self.lbl_crc_state.setText(tr("ui.dialog.cluster_learning.crc_b_match_0x68"))
            set_tone(self.lbl_crc_state, "ok")
            idle = not self.runner.is_busy
            self.btn_prepare_additive.setEnabled(idle)
            self.btn_start_02f7.setEnabled(idle)
            if self._on_s0_s1_cached is not None:
                self._on_s0_s1_cached(s0_h, s1_h)
        else:
            self.lbl_crc_state.setText(tr("ui.dialog.cluster_learning.crc_b_mismatch"))
            set_tone(self.lbl_crc_state, "err")
            self.btn_prepare_additive.setEnabled(False)
            self.btn_start_02f7.setEnabled(False)

    def _prepare_link_params(self) -> tuple[Any | None, str, str, bool] | None:
        services = self.services()
        port = self.conn.port
        iface = self.conn.interface or "slcan"
        via_gw = bool(self.via_gateway or (iface == "dpdu" and not self._kombi_mode))
        existing = services.active_link(port or None, iface or None, ecu_kind=self._ecu_kind())
        if existing is not None and existing.via_gateway == via_gw:
            return existing, port, iface, via_gw
        if not services.ensure_ready(self.conn, self):
            return None
        if not _qt_valid(self):
            return None
        eff_iface = self.conn.interface or "slcan"
        eff_via_gw = bool(self.via_gateway or (eff_iface == "dpdu" and not self._kombi_mode))
        return None, self.conn.port, eff_iface, eff_via_gw

    def _run_l8_task(
        self,
        title: str,
        fn: Callable[[Any, Any], dict[str, Any]],
        on_done: Callable[[dict[str, Any]], None],
        *,
        needs_level8: bool = True,
    ) -> None:
        services = self.services()
        if self.runner.is_busy:
            return
        saved_learn_mode = self._active_coil_learn_mode
        saved_kc_bytes = (
            bytes.fromhex(self._kc_hex)
            if len(self._kc_hex) == 32 and all(c in "0123456789ABCDEF" for c in self._kc_hex)
            else None
        )

        def _seed_link_state(lnk: Any) -> None:
            if saved_learn_mode is not None and getattr(lnk, "_active_coil_learn_mode", None) is None:
                lnk._active_coil_learn_mode = saved_learn_mode
            if saved_kc_bytes is not None and getattr(lnk, "_active_coil_kc", None) is None:
                lnk._active_coil_kc = saved_kc_bytes

        if (self.via_gateway or (self.conn.interface or "slcan") == "dpdu") and needs_level8 and not self._kombi_mode:
            if not services.ensure_ready(self.conn, self):
                return
            port = self.conn.port
            iface = self.conn.interface or "slcan"
            via_gw = self.via_gateway
            gw_br = self.gateway_bridge
            gw_ch = self.gateway_channel

            def task(rep: Any) -> dict[str, Any]:
                def _wrapped(lnk: Any, inner_rep: Any) -> dict[str, Any]:
                    _seed_link_state(lnk)
                    return fn(lnk, inner_rep)

                return can_fpke_run_level8_action(
                    port,
                    _wrapped,
                    interface=iface,
                    via_gateway=via_gw,
                    gateway_bridge=gw_br,
                    gateway_channel=gw_ch,
                    reporter=rep,
                )
        elif self._kombi_mode and self.via_gateway:
            if not services.ensure_ready(self.conn, self):
                return
            port = self.conn.port
            iface = self.conn.interface or "slcan"

            def task(rep: Any) -> dict[str, Any]:
                from contitool.can.kombi import _managed_kombi_session

                with _managed_kombi_session(port, interface=iface, keep_open=False, via_gateway=True) as lnk:
                    _seed_link_state(lnk)
                    return fn(lnk, rep)
        else:
            params = self._prepare_link_params()
            if params is None:
                return
            existing, port, iface, via_gw = params

            ecu_kind = self._ecu_kind()

            def task(rep: Any) -> dict[str, Any]:
                lnk = (
                    existing
                    if existing is not None
                    else services.open_link(port, interface=iface, via_gateway=via_gw, ecu_kind=ecu_kind)
                )
                _seed_link_state(lnk)
                return fn(lnk, rep)

        self.runner.run_task(
            title,
            task,
            on_success=lambda res: QTimer.singleShot(0, lambda r=res: on_done(r)),
        )

    def _set_status(self, msg: str, tone: str = "info") -> None:
        if not _qt_valid(self) or not _qt_valid(self.lbl_live_status):
            return
        self.lbl_live_status.setText(msg)
        set_tone(self.lbl_live_status, tone)
        self.note.emit(msg)

    def run_poll_coil(self) -> None:
        services = self.services()
        if self.runner.is_busy:
            return
        if self._kombi_mode and self.via_gateway:
            if not services.ensure_ready(self.conn, self):
                return
            port = self.conn.port
            iface = self.conn.interface or "slcan"

            def task(rep: Any) -> dict[str, Any]:
                from contitool.can.kombi import _managed_kombi_session

                with _managed_kombi_session(port, interface=iface, keep_open=False, via_gateway=True) as lnk:
                    return fpke_coil_poll_transponder(lnk, reporter=rep)
        else:
            params = self._prepare_link_params()
            if params is None:
                return
            existing, port, iface, via_gw = params

            ecu_kind = self._ecu_kind()

            def task(rep: Any) -> dict[str, Any]:
                lnk = (
                    existing
                    if existing is not None
                    else services.open_link(port, interface=iface, via_gateway=via_gw, ecu_kind=ecu_kind)
                )
                return fpke_coil_poll_transponder(lnk, reporter=rep)

        def done(res: dict[str, Any]) -> None:
            if not _qt_valid(self):
                return
            ids = ", ".join(res.get("learned_key_ids") or [])
            summary = str(res.get("summary") or "")
            if ids:
                summary += f" • ID: {ids}"
            tone = (
                "warn"
                if (res.get("coil_key_id") and res.get("transponder_locked") and not res.get("transponder_known"))
                else ("ok" if res.get("coil_key_id") else "info")
            )
            self._set_status(summary, tone)

        self.runner.run_task(
            tr("ui.dialog.cluster_learning.polling_stock_lf_coil_02e4_02ed"),
            task,
            on_success=lambda res: QTimer.singleShot(0, lambda r=res: done(r)),
        )

    def run_extract_s0_s1(self) -> None:
        exp_a = self._expected_crc_a or None
        exp_b = self._expected_crc_b or None
        is_kombi = self._kombi_mode

        def done(res: dict[str, Any]) -> None:
            if not _qt_valid(self):
                return
            self.ed_s0.setText(str(res.get("s0_hex") or ""))
            self.ed_s1.setText(str(res.get("s1_hex") or ""))
            self._update_s01_validation()
            self._set_status(str(res.get("summary") or ""), "ok")

        def _extract_fn(lnk: Any, rep: Any) -> dict[str, Any]:
            if is_kombi:
                from contitool.can.kombi import kombi_extract_live_s0_s1_from_coil

                return kombi_extract_live_s0_s1_from_coil(
                    lnk,
                    expected_crc_a_le=exp_a,
                    expected_crc_b_le=exp_b,
                    sl7_key=self._fd11_l7_hex or None,
                    expected_fd11_id=self._fd11_id_hex or None,
                    reporter=rep,
                )
            return fpke_extract_live_s0_s1_from_coil(
                lnk,
                expected_crc_a_le=exp_a,
                expected_crc_b_le=exp_b,
                reporter=rep,
            )

        self._run_l8_task(
            tr("ui.dialog.cluster_learning.extracting_s0_s1_cluster_ram"),
            _extract_fn,
            done,
        )

    def run_prepare_additive_mode4(self) -> None:
        s0_h = self._clean_hex(self.ed_s0.text())
        s1_h = self._clean_hex(self.ed_s1.text())
        target_n = self.spn_target_keys.value()
        existing_ids = list(self._existing_key_ids)
        is_kombi = self._kombi_mode

        def done(res: dict[str, Any]) -> None:
            if not _qt_valid(self):
                return
            self._active_coil_learn_mode = 5
            self._additive_preserved_keys = int(res.get("preserved_keys") or 0)
            self._set_status(str(res.get("summary") or ""), "ok")

        def _prepare_fn(lnk: Any, rep: Any) -> dict[str, Any]:
            if is_kombi:
                from contitool.can.kombi import kombi_prepare_additive_coil_learning

                return kombi_prepare_additive_coil_learning(
                    lnk,
                    s0_hex=s0_h,
                    s1_hex=s1_h,
                    kc_hex=self._kc_hex,
                    allowed_keys=target_n,
                    existing_key_display_ids=existing_ids,
                    expected_crc_a_le=self._expected_crc_a or None,
                    expected_crc_b_le=self._expected_crc_b or None,
                    sl7_key=self._fd11_l7_hex or None,
                    expected_fd11_id=self._fd11_id_hex or None,
                    reporter=rep,
                )
            return fpke_prepare_additive_coil_learning(
                lnk,
                s0_hex=s0_h,
                s1_hex=s1_h,
                kc_hex=self._kc_hex,
                allowed_keys=target_n,
                existing_key_display_ids=existing_ids,
                expected_crc_a_le=self._expected_crc_a or None,
                expected_crc_b_le=self._expected_crc_b or None,
                reporter=rep,
            )

        self._run_l8_task(
            tr("ui.dialog.cluster_learning.activating_additive_learning_mode_5_ram_keeping"),
            _prepare_fn,
            done,
        )

    def run_start_learning_02f7(self) -> None:
        if self.runner.is_busy:
            return
        target_n = self.spn_target_keys.value()
        ans = QMessageBox.warning(
            self,
            tr("ui.dialog.cluster_learning.overwrite_all_keys_2e_02f7"),
            tr("ui.dialog.cluster_learning.command_2e_02f7_will_erase_all_existing", target_n=target_n),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes or self.runner.is_busy:
            return
        s0_h = self._clean_hex(self.ed_s0.text())
        s1_h = self._clean_hex(self.ed_s1.text())

        def done(res: dict[str, Any]) -> None:
            if not _qt_valid(self):
                return
            self._active_coil_learn_mode = 2
            self._additive_preserved_keys = 0
            self._set_status(str(res.get("summary") or ""), "ok")

        self._run_l8_task(
            tr("ui.dialog.cluster_learning.opening_key_learning_session_2e_02f7"),
            lambda lnk, rep: fpke_start_coil_key_learning(
                lnk,
                vin=self._vin,
                s0_hex=s0_h,
                s1_hex=s1_h,
                kc_hex=self._kc_hex,
                power_class=self._power_class,
                allowed_keys=target_n,
                partner_mask=self._partner_mask,
                key_flags=self._key_flags,
                status_5302=self._status_5302,
                expected_crc_a_le=self._expected_crc_a or None,
                expected_crc_b_le=self._expected_crc_b or None,
                reporter=rep,
            ),
            done,
            needs_level8=False,
        )

    def run_start_relearn_mode3(self) -> None:
        if self.runner.is_busy:
            return
        target_n = self.spn_target_keys.value()
        ans = QMessageBox.warning(
            self,
            tr("ui.dialog.cluster_learning.relearn_existing_keys_odis_mode3_title"),
            tr(
                "ui.dialog.cluster_learning.relearn_existing_keys_odis_mode3_confirm",
                target_n=target_n,
            ),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes or self.runner.is_busy:
            return

        def done(res: dict[str, Any]) -> None:
            if not _qt_valid(self):
                return
            self._active_coil_learn_mode = 3
            self._additive_preserved_keys = 0
            tone = "warn" if res.get("own_locked_0x9911_recovered") else "ok"
            self._set_status(str(res.get("summary") or ""), tone)

        self._run_l8_task(
            tr("ui.dialog.cluster_learning.opening_odis_mode3_relearn_session"),
            lambda lnk, rep: fpke_start_relearn_existing_keys_mode3(
                lnk,
                kc_hex=self._kc_hex,
                allowed_keys=target_n,
                sl7_key=self._fd11_l7_hex or None,
                expected_fd11_id=self._fd11_id_hex or None,
                reporter=rep,
            ),
            done,
            needs_level8=False,
        )

    def run_learn_next_key(self) -> None:
        def done(res: dict[str, Any]) -> None:
            if not _qt_valid(self):
                return
            tone = "warn" if res.get("own_locked_0x9911_recovered") else "ok"
            self._set_status(str(res.get("summary") or ""), tone)

        self._run_l8_task(
            tr("ui.dialog.cluster_learning.learning_key_stock_lf_coil_2e_02e1"),
            lambda lnk, rep: fpke_learn_next_key_on_coil(
                lnk,
                param=0x01,
                kc_hex=self._kc_hex,
                sl7_key=self._fd11_l7_hex or None,
                expected_fd11_id=self._fd11_id_hex or None,
                reporter=rep,
            ),
            done,
            needs_level8=False,
        )

    def run_finish_learning(self) -> None:
        if self.runner.is_busy:
            return
        services = self.services()
        sync_ch3 = self.chk_sync_ch3.isChecked()
        if sync_ch3 and self._active_coil_learn_mode == 5 and self._additive_preserved_keys > 0:
            ans = QMessageBox.question(
                self,
                tr("ui.dialog.cluster_learning.additive_ch3_overwrite_warn_title"),
                tr(
                    "ui.dialog.cluster_learning.additive_ch3_overwrite_warn_body",
                    preserved_keys=self._additive_preserved_keys,
                ),
                QMessageBox.StandardButton.Yes
                | QMessageBox.StandardButton.No
                | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.Yes,
            )
            if ans == QMessageBox.StandardButton.Cancel or self.runner.is_busy:
                return
            if ans == QMessageBox.StandardButton.Yes:
                self.chk_sync_ch3.setChecked(False)
                sync_ch3 = False
        is_kombi = self._kombi_mode

        def done(res: dict[str, Any]) -> None:
            if not _qt_valid(self):
                return
            self._active_coil_learn_mode = None
            self._additive_preserved_keys = 0
            self._set_status(str(res.get("summary") or ""), "ok")
            learned_ids = list(res.get("learned_key_ids") or [])
            learned_cnt = int(res.get("learned_keys") or len(learned_ids))
            if learned_ids and self._on_learned_keys_synced is not None:
                self._on_learned_keys_synced(learned_ids, learned_cnt, learned_cnt)

        def _finish_fn(lnk: Any, rep: Any) -> dict[str, Any]:
            if is_kombi:
                from contitool.can.kombi import kombi_finish_coil_key_learning

                return kombi_finish_coil_key_learning(
                    lnk,
                    sync_channel3=sync_ch3,
                    restore_key_flags=self._key_flags,
                    kc_hex=self._kc_hex,
                    sl7_key=self._fd11_l7_hex or None,
                    expected_fd11_id=self._fd11_id_hex or None,
                    reporter=rep,
                )
            return services.finish(
                lnk,
                sync_channel3=sync_ch3,
                restore_key_flags=self._key_flags,
                kc_hex=self._kc_hex,
                reporter=rep,
            )

        self._run_l8_task(
            tr("ui.dialog.cluster_learning.finishing_key_learning_2e_02e1_80_00"),
            _finish_fn,
            done,
            needs_level8=bool((self._key_flags & 0x80) and self.gateway_bridge and not is_kombi),
        )
