"""ELV/BCM session and result boundaries. No CAN adapter or vehicle data required."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Iterator
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock

import pytest
from PySide6.QtWidgets import QApplication, QPushButton
from test_elv_2q0_files import LABEL, _image
from test_elv_spc import _FakeSpcLink

from contitool.can import bcm as bcm_can
from contitool.can import elv as elv_can
from contitool.gui.connection import CanConnection
from contitool.gui.screens import bcm, elv
from contitool.gui.worker import OperationRunner
from contitool.i18n import get_lang, set_lang, tr
from contitool.progress import OperationReporter

_SPC = {"part_number": "2Q0905861B", "sw_version": "0040", "serial": "SYNTH-A"}
_OTHER = {"part_number": "3Q0905861", "sw_version": "0032", "serial": "SYNTH-B"}


@pytest.fixture
def screens() -> Iterator[tuple[elv.ElvScreen, bcm.BcmScreen]]:
    app = QApplication.instance() or QApplication([])
    conn, runner = CanConnection(), OperationRunner()
    conn.interface, conn.port = "sim", "isolated"
    lock = elv.ElvScreen(conn, runner)
    body = bcm.BcmScreen(conn, runner)
    try:
        yield lock, body
    finally:
        for screen in (lock, body):
            screen.close()
            screen.deleteLater()
        app.processEvents()


@pytest.mark.parametrize("changed", [_OTHER, {"sw_version": "0041"}, {"serial": "SYNTH-B"}])
def test_elv_status_change_drops_stale_data_but_same_unit_keeps_dump(
    screens, changed, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    screen, _ = screens
    path = tmp_path / "read.bin"
    image = _image(LABEL, LABEL)
    path.write_bytes(image)
    screen.open_from_read_result(
        {"passport": _SPC, "status": {"mode": 1}, "dtcs": [], "dflash_bytes": image,
         "dflash_analysis": {"file_identity": _SPC}},
        dflash_path=path,
    )
    screen.open_from_read_result({"passport": dict(_SPC), "status": {"mode": 1}})
    assert screen._dflash_path == path and screen._dflash_bytes == image
    screen.select("adapt")
    screen._ed_vin.setText("Z" * 17)
    screen.open_from_read_result({"passport": {**_SPC, **changed}, "status": {}})
    assert screen._dflash_path is None and screen._dflash_bytes is None
    assert screen._spc_dflash_analysis is None and screen._dtcs is None
    assert screen._current_mode() is None
    assert not screen._draft_vin and not screen._ed_vin.text()
    dialog = Mock()
    monkeypatch.setattr(elv.QFileDialog, "getSaveFileName", dialog)
    screen.action_save_dflash()
    dialog.assert_not_called()
    assert path.read_bytes() == image


@pytest.mark.parametrize("case", ["match", "hash", "missing", "part", "size", "variant", "nested"])
def test_elv_only_joins_matching_binary_and_report(screens, tmp_path: Path, case: str) -> None:
    screen, _ = screens
    notes = []
    screen.note.connect(notes.append)
    image = _image(LABEL, LABEL)
    path = tmp_path / elv.ELV_SPC_DFLASH_FILENAMES[0]
    path.write_bytes(image)
    report = tmp_path / elv.ELV_SPC_REPORT_FILENAMES[0]
    data = {
        "ecu_kind": "elv", "variant": elv.ELV_VARIANT_SPC560D, "passport": _SPC,
        "dflash_size": len(image), "dflash_sha256": hashlib.sha256(image).hexdigest(),
        "status": {"mode": 2},
    }
    if case == "hash":
        data["dflash_sha256"] = "0" * 64
    elif case == "missing":
        del data["dflash_sha256"]
    elif case == "part":
        data["passport"] = _OTHER
    elif case == "size":
        data["dflash_size"] = len(image) // 2
    elif case == "variant":
        data["variant"] = elv.ELV_VARIANT_V850
    elif case == "nested":
        data["dflash_analysis"] = {"sha256": "0" * 64}
    report.write_text(json.dumps(data), encoding="utf-8")
    screen.open_from_dflash_file(path)
    assert screen.part_number == _SPC["part_number"]
    assert screen._dflash_bytes == image
    assert (screen._report_path == report) == (case == "match")
    assert (screen._status.get("mode") == 2) == (case == "match")
    screen.open_from_report_file(report)
    assert screen._report_path == report and screen._status["mode"] == 2
    assert (screen._dflash_bytes == image) == (case == "match")
    assert notes.count(tr("ui.elv.sibling_unconfirmed")) == (0 if case == "match" else 2)


def test_elv_cache_uses_content_not_size(screens, monkeypatch: pytest.MonkeyPatch) -> None:
    screen, _ = screens
    current = {"dflash_bytes": b"synthetic", "cflash_bytes": b"A"}
    screen._cluster_provider = lambda: current
    read = Mock(side_effect=[{"part_number": "fixture-A"}, {"part_number": "fixture-B"}])
    monkeypatch.setattr(elv, "elv_extract_cluster_material", read)
    assert screen._refresh_cluster_from_provider()
    assert screen._refresh_cluster_from_provider() and read.call_count == 1
    current["cflash_bytes"] = b"B"
    assert screen._refresh_cluster_from_provider() and read.call_count == 2
    assert screen._cluster_material == {"part_number": "fixture-B"}


def test_bcm_lost_workspace_invalidates_only_inherited_drafts(screens, monkeypatch: pytest.MonkeyPatch) -> None:
    _, screen = screens
    source = {"dflash_bytes": b"synthetic"}
    screen._cluster_provider = lambda: source
    monkeypatch.setattr(bcm, "bcm_extract_cluster_ffb_material", Mock(return_value={"part_number": "fixture"}))
    monkeypatch.setattr(bcm, "bcm_merge_cluster_and_bcm_ffb_keys", Mock(return_value=([], "none")))
    screen.open_from_discovered(None, auto_read=False)
    assert screen._cluster_material == {"part_number": "fixture"}
    screen._draft_ffb_rows[0].update(source="cluster", serial="inherited")
    screen._draft_ffb_rows[1].update(source="manual", serial="typed")
    screen._draft_ffb_rows[2].update(source="bcm", serial="live")
    screen._ffb_drafts_dirty = True
    source.clear()
    screen.refresh()
    assert screen._cluster_material is None
    assert [row["serial"] for row in screen._draft_ffb_rows[:3]] == ["", "typed", "live"]
    screen._cluster_source_manual = True
    screen._cluster_material = {"part_number": "manual"}
    screen._sync_cluster_material_if_available()
    assert screen._cluster_material == {"part_number": "manual"}


@pytest.mark.parametrize("kind", ["elv", "bcm"])
@pytest.mark.parametrize("change", ["same", "port", "gateway"])
def test_pending_status_callback_belongs_to_original_route(screens, monkeypatch, kind: str, change: str) -> None:
    lock, body = screens
    if kind == "elv":
        screen = lock
        screen.open_from_read_result({"passport": _SPC})
    else:
        screen = body
        screen.open_from_discovered(None, auto_read=False)
    monkeypatch.setattr(elv if kind == "elv" else bcm, "ensure_ready", lambda *_: True)
    schedule = Mock(return_value=True)
    monkeypatch.setattr(screen.runner, "run_task", schedule)
    screen.action_read_status()
    done = schedule.call_args.kwargs["on_success"]
    if change == "port":
        screen.conn.port = "different"
        screen.conn.changed.emit()
    else:
        screen.set_routing(via_gateway=change == "gateway", gateway_bridge=False)
    done({"status": {"probe": True}})
    assert bool(screen._status.get("probe")) == (change == "same")


@pytest.mark.parametrize("raw", [None, b"", b"\x59\x02", b"\x59\x01\xff", b"\x59\x02\xff\x11"])
def test_unconfirmed_elv_faults_do_not_look_empty(raw: bytes | None, monkeypatch: pytest.MonkeyPatch) -> None:
    link = _FakeSpcLink(bytes(64))
    request = Mock(side_effect=TimeoutError() if raw is None else None, return_value=raw)
    monkeypatch.setattr(link, "request_uds", request)
    assert elv_can._read_elv_dtcs_in_session(link) is None
    assert request.call_count == (2 if raw is None else 1)
    request.side_effect = None
    request.return_value = b"\x59\x02\xff"
    assert elv_can._read_elv_dtcs_in_session(link) == []


def test_elv_missing_dtc_confirmation_cannot_mark_clear_as_verified(screens, monkeypatch) -> None:
    screen, _ = screens
    link = _FakeSpcLink(bytes(64))
    monkeypatch.setattr(elv_can, "_managed_elv_session", lambda *_a, **_kw: nullcontext((link, False)))
    monkeypatch.setattr(link, "probe_uds_channel", lambda **_kw: (True, False))
    monkeypatch.setattr(link, "request_uds", Mock(side_effect=TimeoutError()))
    logs = []
    result = elv_can.can_elv_status("sim", reporter=OperationReporter(on_log=logs.append))
    assert result["dtcs"] is None
    assert any(line.message == tr("can.elv.dtc_unconfirmed") for line in logs)
    screen.open_from_read_result({"passport": _SPC, "dtcs": []})
    screen.open_from_read_result(result)
    assert screen._dtcs is None
    monkeypatch.setattr(link, "request_uds", Mock(side_effect=[b"\x54", TimeoutError(), TimeoutError()]))
    with pytest.raises(RuntimeError) as err:
        elv_can.can_elv_clear_dtc("sim")
    assert str(err.value) == tr("can.elv.dtc_unconfirmed")


@pytest.mark.parametrize("language", ["en", "ru", "tr", "zh"])
@pytest.mark.parametrize("action,operation", [
    ("action_can_adapt", "can_elv_adapt"),
    ("action_can_virginize", "can_elv_virginize"),
    ("action_can_reset_idac", "can_elv_reset_idac"),
    ("action_write_coding", "can_elv_write_coding"),
])
def test_failed_elv_verification_is_a_worker_failure(
    screens, language, action, operation, tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    screen, _ = screens
    old_lang = get_lang()
    set_lang(language)
    try:
        screen.open_from_read_result({"passport": _SPC, "status": {"mode": 2}})
        events = []
        screen.runner.operation_finished.connect(lambda ok, *_: events.append(ok))
        result = Mock(return_value={"ok": False, "post_passport": _OTHER, "passport": _OTHER, "post_status": {"mode": 1}})
        monkeypatch.setattr(elv, operation, result)
        monkeypatch.setattr(screen, "_create_session_dir", lambda *_a, **_kw: tmp_path)
        monkeypatch.setattr(screen, "_parse_adapt_form", lambda **_kw: ("Z" * 17, "", 0, 0, 0, None, None))
        monkeypatch.setattr(elv, "ensure_ready", lambda *_: True)

        def accept(dialog):
            if action == "action_write_coding":
                next(btn for btn in dialog.findChildren(QPushButton) if btn.text() == tr("ui.elv.write_coding_0600")).click()
            return True

        monkeypatch.setattr(elv, "run_dialog", accept)
        getattr(screen, action)()
        deadline = time.monotonic() + 3.0
        while screen.runner.is_busy and time.monotonic() < deadline:
            QApplication.processEvents()
            time.sleep(0.001)
        assert not screen.runner.is_busy
        result.assert_called_once()
        assert events == [False]
        assert screen.runner.last_failure is not None
        expected = {
            "can_elv_adapt": tr("ui.elv.post_adaptation_verification_failed"),
            "can_elv_virginize": tr("ui.elv.virgin_verification_failed"),
            "can_elv_reset_idac": tr("ui.elv.idac_reset_verification_failed"),
            "can_elv_write_coding": tr("can.workflows.coding_0x0600_readback_mismatch_verify", verify="—"),
        }
        assert get_lang() == language and expected[operation] in screen.runner.last_failure.message
        assert screen._passport == _SPC and screen._status == {"mode": 2}
    finally:
        set_lang(old_lang)


def test_bcm_new_passport_on_same_route_does_not_inherit_the_last_report(screens) -> None:
    _, screen = screens
    first = {"part_number": "5Q0937084EA", "sw_version": "0511", "fazit": "SYNTH-A"}
    second = {"part_number": "5Q0937084DG", "sw_version": "0312"}
    screen.open_from_read_result(
        {"passport": first, "dtcs": [], "report_txt_path": "synthetic.txt", "via_gateway": True},
        gateway_channel=1,
    )
    generation = screen._session_gen
    screen._on_status_read({"passport": first, "status": {}}, expected_gen=generation)
    assert screen._last_report_path == "synthetic.txt" and screen._dtcs == []
    screen._on_status_read({"passport": second, "status": {}}, expected_gen=generation)
    assert screen._passport == second
    assert not screen._last_report_path and screen._dtcs is None
    assert screen.via_gateway and screen.gateway_channel == 1
    screen._on_status_read({"passport": first, "status": {}}, expected_gen=generation)
    assert screen._passport == second


@pytest.fixture
def bcm_session(monkeypatch: pytest.MonkeyPatch) -> Mock:
    link = Mock(spec=bcm_can.BcmCanLink)
    link.via_gateway = False
    monkeypatch.setattr(bcm_can, "_managed_bcm_session", lambda *_a, **_kw: nullcontext((link, False)))
    monkeypatch.setattr(bcm_can, "_is_in_memory_bus", lambda _: True)
    monkeypatch.setattr(bcm_can, "_enter_bcm_diagnostic_session", lambda *_a, **_kw: True)
    return link


@pytest.mark.parametrize("language", ["en", "ru", "tr", "zh"])
def test_bcm_clear_timeout_cannot_confirm_zero_faults(bcm_session: Mock, monkeypatch, language: str) -> None:
    previous = get_lang()
    set_lang(language)
    try:
        logs = []
        lost = TimeoutError("simulated DTC timeout")
        read = Mock(side_effect=[lost, []])
        monkeypatch.setattr(bcm_can, "_read_bcm_dtcs_in_session", read)
        with pytest.raises(RuntimeError) as err:
            bcm_can.can_bcm_clear_dtcs("sim", reporter=OperationReporter(on_log=logs.append))
        assert err.value.__cause__ is lost and str(err.value) == tr("can.bcm.dtc_unconfirmed")
        assert bcm_session.request_uds.call_count == 1
        assert not any(line.level == "success" for line in logs)
        assert bcm_can.can_bcm_clear_dtcs("sim")["remaining_count"] == 0
    finally:
        set_lang(previous)


@pytest.mark.parametrize("snapshot", [({}, b""), ({1: b""}, b"\x01\x00\x00")])
def test_bcm_zero_data_backup_does_not_replace_a_previous_copy(bcm_session: Mock, monkeypatch, tmp_path, snapshot) -> None:
    previous = tmp_path / "bcm_nvm_logical.bin"
    previous.write_bytes(b"previous")
    passport = {"part_number": "5Q0937084EA", "sw_version": "0511"}
    monkeypatch.setattr(bcm_can, "_read_bcm_passport_in_session", lambda _: passport)
    monkeypatch.setattr(bcm_can, "_read_bcm_status_in_session", lambda *_a, **_kw: {})
    monkeypatch.setattr(bcm_can, "_read_bcm_nvm_snapshot_in_4f", Mock(return_value=snapshot))
    with pytest.raises(RuntimeError) as err:
        bcm_can.can_bcm_read_nvm_backup("sim", session_dir=tmp_path)
    assert str(err.value) == tr("can.bcm.empty_nvm_backup")
    assert previous.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [previous]
    bcm_session.write_nvm_block.assert_not_called()


@pytest.mark.parametrize("reply", [
    b"", b"\x59\x02", b"\x59\x01\xff", b"\x58\x02\xff", b"\x59\x02\xff\x01",
    b"\x59\x02\xff\x01\x02\x03\x09\x12\x34",
])
@pytest.mark.parametrize("path", ["fpke", "kombi", "bcm", "scan"])
def test_partial_fault_list_never_confirms_an_empty_or_partial_result(
    path: str, reply: bytes, bcm_session, monkeypatch
) -> None:
    from contitool.can import ecus, fpke, kombi
    from contitool.can.transport import UnexpectedUdsResponse

    link = Mock(spec=fpke.FpkeCanLink, via_gateway=False) if path in ("fpke", "kombi") else bcm_session
    link.bus = object()
    monkeypatch.setattr(ecus, "J533CanLink", lambda *args, **kw: nullcontext(link))
    monkeypatch.setattr(bcm_can, "_keep_bcm_gateway_bus_awake", Mock())

    def read():
        if path == "bcm":
            return bcm_can._read_bcm_dtcs_in_session(link)
        if path == "scan":
            return ecus.can_uds_read_dtc("sim", 1, 2, ecu_kind="bcm", bus=link.bus)["dtcs"]
        proc = fpke.fpke_run_procedure if path == "fpke" else kombi.kombi_run_procedure
        return proc(link, "read_dtc")["dtcs"]

    link.request_uds.return_value = reply
    with pytest.raises(UnexpectedUdsResponse) as err:
        read()
    assert str(err.value) == tr("can.ecus.incomplete_dtc_response")
    assert link.request_uds.call_count == (2 if path == "scan" else 1)
    link.request_uds.return_value = b"\x59\x02\xff"
    assert read() == []
    link.request_uds.return_value += b"\x01\x02\x03\x09"
    assert len(read()) == 1


@pytest.mark.parametrize("action", ["read", "repair", "write"])
def test_bcm_unavailable_faults_survive_in_saved_reports_without_claiming_repair(
    action, bcm_session, monkeypatch, tmp_path
) -> None:
    logs = []
    lost = TimeoutError()
    snapshot = ({0xA1: bytes(12)}, b"\xa1\x00\x0c" + bytes(12))
    monkeypatch.setattr(bcm_can, "_read_bcm_passport_in_session", lambda _: {"part_number": "5Q0937084EA", "sw_version": "0511"})
    monkeypatch.setattr(bcm_can, "_read_bcm_status_in_session", lambda *_a, **_kw: {})
    monkeypatch.setattr(bcm_can, "_read_bcm_nvm_snapshot_in_4f", Mock(return_value=snapshot))
    monkeypatch.setattr(bcm_can, "_read_bcm_dtcs_in_session", Mock(side_effect=lost))
    monkeypatch.setattr(bcm_can, "_keep_bcm_gateway_bus_awake", Mock())
    params = {"session_dir": tmp_path, "reporter": OperationReporter(on_log=logs.append)}
    if action == "read":
        result = bcm_can.can_bcm_read_all("sim", **params)
        assert result["dtcs"] is None and result["dtc_warning"] == "TimeoutError"
        bcm_session.write_nvm_block.assert_not_called()
    else:
        with pytest.raises(RuntimeError) as err:
            if action == "repair":
                bcm_can.can_bcm_repair_nvm_and_b2000("sim", hard_reset=False, **params)
            else:
                bcm_can.can_bcm_write_nvm_backup("sim", snapshot[1], hard_reset=False, **params)
        assert err.value.__cause__ is lost and str(err.value) == tr("can.bcm.dtc_after_write_unknown")
        assert bcm_session.write_nvm_block.call_count == 1
        assert not any(line.level == "success" for line in logs)

    report = json.loads((tmp_path / "bcm_report.json").read_text(encoding="utf-8"))
    assert report["dtc_warning"] in (tmp_path / "bcm_report.txt").read_text(encoding="utf-8")
    if action == "read":
        assert report["dtcs"] is None
    else:
        assert report["dtcs_after"] is None
        assert Path(report[f"pre_{action}_bin_path"]).read_bytes() == snapshot[1]
        if action == "repair":
            assert report["dtcs_before"] is None and report["b2000_before"] is None
            assert report["b2000_after"] is None and report["b2000_cleared"] is None
            assert report["rewritten_count"] == 1
        else:
            assert report["written_count"] == 1


@pytest.mark.parametrize(("which", "action", "function"), [
    ("bcm", "action_read_dtc", "can_uds_read_dtc"),
    ("bcm", "action_clear_dtc", "can_bcm_clear_dtcs"),
    ("bcm", "action_read_all", "can_bcm_read_all"),
    ("elv", "action_read_status", "can_elv_status"),
    ("elv", "action_clear_dtc", "can_elv_clear_dtc"),
])
def test_fault_timeout_drops_previous_green_result(screens, monkeypatch, which, action, function):
    module, screen = (elv, screens[0]) if which == "elv" else (bcm, screens[1])
    screen.open_from_read_result({"passport": _SPC if which == "elv" else {"serial": "SYNTH"}, "dtcs": []})
    assert screen.nav_rows["dtc"].pill.property("tone") == "ok"
    monkeypatch.setattr(module, "ensure_ready", lambda *_: True)
    failed = Mock(side_effect=TimeoutError("synthetic"))
    monkeypatch.setattr(module, function, failed)
    getattr(screen, action)()
    deadline = time.monotonic() + 4
    while screen.runner.is_busy and time.monotonic() < deadline:
        QApplication.processEvents()
        time.sleep(0.002)
    assert not screen.runner.is_busy and screen.runner.last_failure.message == "synthetic"
    assert screen._dtcs is None and screen.nav_rows["dtc"].pill.property("tone") == "muted"
    failed.assert_called_once()


@pytest.mark.parametrize(("handler", "field"), [
    ("_on_all_read", "dtcs"), ("_on_dtc_read", "dtcs"), ("_on_nvm_repair_or_write_done", "dtcs_after")
])
def test_bcm_display_distinguishes_empty_list_from_missing_and_legacy_timeout(screens, handler, field):
    screen = screens[1]
    screen.open_from_read_result({"passport": {"serial": "SYNTH"}, "dtcs": []})
    callback = getattr(screen, handler)
    for result in ({field: None}, {field: [], "dtc_warning": "timeout"}, {field: [], "ok": False}, {field: [None]}):
        callback(result)
        assert screen._dtcs is None and screen.nav_rows["dtc"].pill.property("tone") == "muted"
        callback({field: []})
        assert screen._dtcs == [] and screen.nav_rows["dtc"].pill.property("tone") == "ok"
