"""Exercise the actual learning dialog and worker with in-memory operation results."""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import nullcontext
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from PySide6.QtWidgets import QApplication

from contitool.can import kombi
from contitool.coil_state import CoilProgress
from contitool.core.fpke import fpke_verify_s0_s1
from contitool.gui.connection import CanConnection
from contitool.gui.dialogs import cluster_learning
from contitool.gui.screens import fpke
from contitool.gui.worker import OperationRunner
from contitool.progress import OperationCancelledError

_IDS = ["11223344", "55667788", "1234ABCD"]


def _result(label: str, count: int, *, finished: bool = False) -> dict:
    poll = {
        "ok": True,
        "learned_keys": count,
        "learned_key_ids": _IDS[:count],
        "remaining_keys": 0 if finished else 3 - count,
        "mode_family": 2 if finished else 3,
    }
    return {**poll, "summary": label, "poll": poll}


def _wait(dlg: fpke.FpkeCoilKeyLearnDialog) -> None:
    deadline = time.monotonic() + 5.0
    while dlg.runner.is_busy and time.monotonic() < deadline:
        QApplication.processEvents()
        time.sleep(0.001)
    assert not dlg.runner.is_busy
    assert not dlg._own_task


@pytest.fixture
def wizard(monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    app = QApplication.instance() or QApplication([])
    conn = CanConnection()
    conn.interface, conn.port = "sim", "port-A"
    links = [SimpleNamespace() for _ in range(3)]
    sessions = Mock(side_effect=[nullcontext(link) for link in links])
    prepare = Mock(return_value=dict(_result("prepared", 2), preserved_keys=2))
    add = Mock(return_value=_result("added", 3))
    finish = Mock(return_value=_result("finished", 3, finished=True))
    sync = Mock(return_value=True)
    monkeypatch.setattr(fpke, "ensure_ready", lambda *_: True)
    monkeypatch.setattr(kombi, "_managed_kombi_session", sessions)
    monkeypatch.setattr(kombi, "kombi_prepare_additive_coil_learning", prepare)
    monkeypatch.setattr(cluster_learning, "fpke_learn_next_key_on_coil", add)
    monkeypatch.setattr(kombi, "kombi_finish_coil_key_learning", finish)
    a, b = bytes(range(16)), bytes(range(16, 32))
    crc = fpke_verify_s0_s1(a, b)
    dlg = fpke.FpkeCoilKeyLearnDialog(
        conn, OperationRunner(), part_number="5NA920740B", via_gateway=True, kombi_mode=True,
        initial_s0_hex=a.hex(), initial_s1_hex=b.hex(), on_learned_keys_synced=sync,
        dflash_info={
            "slot_secrets": {"A_crc32_le": crc["crc_a_le_hex"], "B_crc32_le": crc["crc_b_le_hex"]},
            "transponder_records": {
                "learned_keys": 2, "key_ids": [{"present": True, "display_id": key} for key in _IDS[:2]],
            },
        },
    )
    dlg.show()
    app.processEvents()
    try:
        yield SimpleNamespace(dlg=dlg, links=links, prepare=prepare, add=add, finish=finish, sync=sync)
    finally:
        _wait(dlg)
        dlg.close()
        dlg.deleteLater()
        app.processEvents()


def _prepare(wizard: SimpleNamespace) -> None:
    dlg = wizard.dlg
    assert not dlg.btn_learn_key.isEnabled()
    dlg.run_learn_next_key()
    wizard.add.assert_not_called()
    dlg.btn_prepare_additive.click()
    _wait(dlg)
    assert dlg.btn_learn_key.isEnabled()


def test_missing_crc_or_rejected_preparation_cannot_arm_step_two(wizard: SimpleNamespace) -> None:
    dlg = wizard.dlg
    expected = dlg._expected_crc_b
    dlg._expected_crc_b = ""
    dlg._update_s01_validation()
    assert not dlg.btn_prepare_additive.isEnabled()
    dlg.run_prepare_additive_mode4()
    wizard.prepare.assert_not_called()
    dlg._expected_crc_b = expected
    dlg._update_s01_validation()
    wizard.prepare.side_effect = TimeoutError("no response")
    dlg.btn_prepare_additive.click()
    _wait(dlg)
    wizard.prepare.assert_called_once()
    assert not dlg.btn_learn_key.isEnabled()
    dlg.run_learn_next_key()
    wizard.add.assert_not_called()


@pytest.mark.parametrize("live_flags", [0, 0xC0])
def test_gateway_progress_and_live_kessy_survive_link_replacement(wizard: SimpleNamespace, live_flags: int) -> None:
    dlg = wizard.dlg
    dlg._key_flags = 0 if live_flags else 0x80  # stale dump has the opposite setting
    wizard.links[0]._saved_coil_key_flags = (None, live_flags) if live_flags else None
    wizard.prepare.return_value["kessy_preserved"] = bool(live_flags)
    _prepare(wizard)
    dlg.btn_learn_key.click()
    _wait(dlg)
    assert wizard.links[1]._coil_progress == CoilProgress(tuple(_IDS[:2]), 1)
    assert not dlg.btn_learn_key.isEnabled()
    dlg.btn_finish_learn.click()
    _wait(dlg)
    assert wizard.links[2]._coil_progress == CoilProgress(tuple(_IDS), 0)
    assert wizard.finish.call_args.kwargs["restore_key_flags"] == live_flags
    wizard.sync.assert_called_once_with(_IDS, 3, 3)
    assert dlg.btn_prepare_additive.isEnabled() and not dlg.btn_learn_key.isEnabled()


@pytest.mark.parametrize("error", [RuntimeError, OperationCancelledError])
@pytest.mark.parametrize("live_flags", [0, 0xC0])
def test_failed_gateway_preparation_keeps_live_flags_for_finish(
    wizard: SimpleNamespace, error: type[BaseException], live_flags: int,
) -> None:
    dlg = wizard.dlg
    dlg._key_flags = 0 if live_flags else 0x80
    wizard.links[0]._saved_coil_key_flags = (None, live_flags)
    wizard.prepare.side_effect = error("lost confirmation")
    dlg.btn_prepare_additive.click()
    _wait(dlg)
    assert not dlg.btn_learn_key.isEnabled() and not dlg.btn_prepare_additive.isEnabled()
    dlg.btn_finish_learn.click()
    _wait(dlg)
    assert wizard.finish.call_args.kwargs["restore_key_flags"] == live_flags


@pytest.mark.parametrize("error", [RuntimeError, OperationCancelledError])
def test_failed_or_cancelled_addition_blocks_replay(wizard: SimpleNamespace, error: type[BaseException]) -> None:
    _prepare(wizard)
    dlg = wizard.dlg
    wizard.add.side_effect = error("interrupted")
    dlg.btn_learn_key.click()
    _wait(dlg)
    assert dlg.runner.was_cancelled == (error is OperationCancelledError)
    assert not dlg.btn_learn_key.isEnabled() and dlg.btn_finish_learn.isEnabled()
    dlg.run_learn_next_key()
    wizard.add.assert_called_once()
    wizard.sync.assert_not_called()


def test_disconnecting_and_reconnecting_during_preparation_requires_rechecking(wizard: SimpleNamespace) -> None:
    dlg = wizard.dlg
    gate = Event()
    wizard.prepare.side_effect = lambda *a, **kw: gate.wait(5) and _result("prepared", 2)
    try:
        dlg.btn_prepare_additive.click()
        assert dlg.runner.is_busy
        for port in ("port-B", "port-A"):
            dlg.conn.port = port
            dlg.conn.changed.emit()
    finally:
        gate.set()
    _wait(dlg)
    assert not dlg.btn_learn_key.isEnabled()
    dlg.run_learn_next_key()
    wizard.add.assert_not_called()


@pytest.mark.parametrize("changed", ["mode", "progress", "port", "target"])
def test_changed_learning_context_blocks_submission(wizard: SimpleNamespace, changed: str) -> None:
    _prepare(wizard)
    dlg = wizard.dlg
    if changed == "mode":
        wizard.links[1]._active_coil_learn_mode = 3
    elif changed == "progress":
        wizard.links[1]._coil_progress = CoilProgress(tuple(_IDS), 0)
    elif changed == "port":
        dlg.conn.port = "port-B"
        dlg.conn.changed.emit()
    else:
        dlg.spn_target_keys.setValue(4)
    dlg.run_learn_next_key()
    _wait(dlg)
    assert not dlg.btn_learn_key.isEnabled()
    wizard.add.assert_not_called()


def test_close_during_finish_waits_for_local_update(wizard: SimpleNamespace) -> None:
    dlg = wizard.dlg
    _prepare(wizard)
    dlg.btn_learn_key.click()
    _wait(dlg)
    gate = Event()
    during_finish = []

    def finish(*_a, **_kw):
        assert gate.wait(5)
        return _result("finished", 3, finished=True)

    def on_result(*_args):
        # OperationRunner emits this signal before it invokes the result callback.
        dlg.reject()
        during_finish.append((dlg.isVisible(), wizard.sync.call_count))

    dlg.runner.operation_finished.connect(on_result)
    wizard.finish.side_effect = finish
    try:
        dlg.btn_finish_learn.click()
        assert dlg.runner.is_busy and not dlg._btn_cancel.isEnabled()
        dlg.reject()
        assert dlg.isVisible()
    finally:
        gate.set()
    _wait(dlg)
    assert during_finish == [(True, 0)]
    wizard.sync.assert_called_once_with(_IDS, 3, 3)
    assert dlg._btn_cancel.isEnabled()
    dlg.reject()
    assert not dlg.isVisible()


def test_clean_nrc25_keeps_retry_and_poll_rearms_step_two_and_finish_survives_port_change(
    wizard: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    dlg = wizard.dlg
    _prepare(wizard)

    # 1. Clean UDS NRC 0x25 rejection (where fpke_learn_next_key_on_coil clears _coil_attempt_uncertain) keeps retry enabled!
    def clean_reject(lnk, **_kw):
        lnk._coil_attempt_uncertain = False
        raise RuntimeError("NRC 0x25 / 7f2e25")

    wizard.add.side_effect = clean_reject
    dlg.btn_learn_key.click()
    _wait(dlg)
    assert dlg.btn_learn_key.isEnabled()

    # 2. Uncertain timeout disarms Step 2, then Poll LF coil confirming mode 3 / remaining=1 re-arms Step 2!
    wizard.add.side_effect = TimeoutError("lost frame")
    dlg.btn_learn_key.click()
    _wait(dlg)
    assert not dlg.btn_learn_key.isEnabled()

    extra_links = [SimpleNamespace(), SimpleNamespace()]
    monkeypatch.setattr(kombi, "_managed_kombi_session", Mock(side_effect=[nullcontext(l) for l in extra_links]))
    monkeypatch.setattr(cluster_learning, "fpke_coil_poll_transponder", Mock(return_value=_result("polled", 2)["poll"]))
    dlg.btn_poll_coil.click()
    _wait(dlg)
    assert dlg.btn_learn_key.isEnabled()

    # 3. Changing COM port (USB re-enumeration) must NOT lock out "3. Finish learning"!
    dlg.conn.port = "port-B"
    dlg.conn.changed.emit()
    assert not dlg.btn_learn_key.isEnabled()
    assert dlg.btn_finish_learn.isEnabled()
    dlg.btn_finish_learn.click()
    _wait(dlg)
    wizard.finish.assert_called_once()
