"""Offline safeguards for copying the confirmed cluster list into the current document."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest
from PySide6.QtWidgets import QApplication
from test_fpke import build_synthetic_fpke_dflash
from test_kombi import _build_synthetic_kombi_records

from contitool.core.kombi import build_kombi_eel_dflash
from contitool.gui.cluster.actions import files, kombi
from contitool.gui.connection import CanConnection
from contitool.gui.screens import fpke
from contitool.gui.screens.kombi import KombiScreen
from contitool.gui.worker import OperationRunner


@pytest.fixture(params=[KombiScreen, fpke.FpkeScreen], ids=["kombi", "fpke"])
def cluster(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[fpke.FpkeScreen]:
    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(files, "_remember_recent", lambda *_: None)
    monkeypatch.setattr(kombi, "_remember_recent", lambda *_: None)
    monkeypatch.setattr(fpke, "get_active_fpke_link", lambda **_: None)
    monkeypatch.setattr(fpke, "close_active_fpke_link", lambda: None)
    screen = request.param(CanConnection(), OperationRunner())
    path = tmp_path / "cluster.bin"
    if isinstance(screen, KombiScreen):
        path.write_bytes(build_kombi_eel_dflash(_build_synthetic_kombi_records()))
    else:
        path.write_bytes(build_synthetic_fpke_dflash())
    screen.open_from_files({"dflash": path})
    try:
        yield screen
    finally:
        screen.close()
        screen.deleteLater()
        app.processEvents()


def _wizard(screen: fpke.FpkeScreen) -> fpke.FpkeCoilKeyLearnDialog:
    with patch.object(fpke, "run_dialog", return_value=0) as run:
        screen.open_coil_key_learn_dialog()
    return run.call_args.args[0]


def _learned(screen: fpke.FpkeScreen) -> list[str]:
    records = screen.document.dflash_info["transponder_records"]
    return [k["display_id"] for k in records["key_ids"][:records["learned_keys"]]]


def test_sync_preserves_original_and_prior_edits_after_reopen(cluster: fpke.FpkeScreen) -> None:
    doc = cluster.document
    original = doc.orig_dflash_path
    data = original.read_bytes()
    edited = cluster._apply_dflash_edits(data, vin="TESTVIN0000000099")
    cluster._commit_dflash_bytes(edited, "edit")
    work_path = doc.working_dflash_path
    assert work_path != original and work_path.read_bytes() == edited

    dlg = _wizard(cluster)
    ids = _learned(cluster) + ["11223344"]
    assert dlg._on_learned_keys_synced(ids, 3, 3) is True
    assert original.read_bytes() == doc.orig_dflash_bytes == data
    assert doc.working_dflash_path == doc.files["dflash"] == work_path
    assert work_path.read_bytes() == doc.working_dflash_bytes != edited
    assert doc.is_dflash_modified
    cluster.open_from_files({"dflash": original})
    assert cluster.document.working_dflash_path == work_path
    assert cluster.document.dflash_info["metadata"]["vin"] == "TESTVIN0000000099"
    assert _learned(cluster) == ids


def test_clean_sync_reopens_next_to_source_even_with_separate_report_folder(
    cluster: fpke.FpkeScreen, tmp_path: Path
) -> None:
    original = cluster.document.orig_dflash_path
    data = original.read_bytes()
    report_dir = tmp_path / "report"
    report_dir.mkdir()
    cluster.open_from_files({"dflash": original}, folder=report_dir)
    dlg = _wizard(cluster)
    ids = _learned(cluster) + ["11223344"]
    assert dlg._on_learned_keys_synced(ids, 3, 3) is True
    path = original.parent / "ContiTool_edited" / cluster._edited_dflash_name()
    assert path.read_bytes() == cluster.document.working_dflash_bytes
    assert original.read_bytes() == data == cluster.document.orig_dflash_bytes
    assert not cluster.document.is_dflash_modified  # Already written to ECU via coil; no WriteBar warning!
    assert cluster.document.files["dflash"] == path
    assert not (report_dir / "ContiTool_edited").exists()
    cluster.open_from_files({"dflash": original})
    assert cluster.document.working_dflash_path == path
    assert _learned(cluster) == ids


def test_invalid_sync_cannot_replace_existing_file(cluster: fpke.FpkeScreen) -> None:
    doc = cluster.document
    initial = doc.orig_dflash_bytes
    edited = cluster._apply_dflash_edits(initial, vin="TESTVIN0000000011")
    cluster._commit_dflash_bytes(edited, "edit")
    work_path = doc.working_dflash_path
    ids = _learned(cluster)
    dlg = _wizard(cluster)
    with patch.object(files, "atomic_write") as write:
        for invalid, learned, allowed in (
            ([], 0, 0), (ids, 0, 2), (ids, 3, 3), (ids + [ids[0]], 3, 3),
            (ids, 2, 1), (ids, 2, 9), (ids + ["FFFFFFFF"], 3, 3),
        ):
            assert dlg._on_learned_keys_synced(invalid, learned, allowed) is False
        write.assert_not_called()
    assert doc.orig_dflash_path.read_bytes() == doc.orig_dflash_bytes == initial
    assert doc.working_dflash_path == work_path
    assert work_path.read_bytes() == doc.working_dflash_bytes == edited
    assert _learned(cluster) == ids


def test_disk_failure_keeps_document_unchanged(cluster: fpke.FpkeScreen) -> None:
    doc = cluster.document
    original = doc.orig_dflash_path
    before = original.read_bytes()
    dlg = _wizard(cluster)
    with (
        patch.object(files, "atomic_write", side_effect=OSError("disk full")),
        patch.object(files.QMessageBox, "warning") as warn,
    ):
        assert dlg._on_learned_keys_synced(_learned(cluster) + ["11223344"], 3, 3) is False
        warn.assert_called_once()
    assert doc.orig_dflash_bytes == doc.working_dflash_bytes == original.read_bytes() == before
    assert doc.files["dflash"] == doc.working_dflash_path == original
    assert not doc.is_dflash_modified


def test_unreadable_edit_is_rejected_before_save(cluster: fpke.FpkeScreen) -> None:
    doc = cluster.document
    before = doc.orig_dflash_bytes
    dlg = _wizard(cluster)
    with (
        patch.object(cluster, "_analyze_dflash", side_effect=ValueError("invalid test data")),
        patch.object(files, "atomic_write") as write,
    ):
        assert dlg._on_learned_keys_synced(_learned(cluster) + ["11223344"], 3, 3) is False
        write.assert_not_called()
    assert doc.working_dflash_bytes == doc.orig_dflash_bytes == before
    assert doc.working_dflash_path == doc.orig_dflash_path


def test_edit_path_cannot_alias_original(cluster: fpke.FpkeScreen, tmp_path: Path) -> None:
    # Use the standard filename on both screens so the alias points to the original.
    original = tmp_path / "Dflash.bin"
    before = cluster.document.orig_dflash_bytes
    original.write_bytes(before)
    cluster.open_from_files({"dflash": original})
    try:
        (tmp_path / "ContiTool_edited").symlink_to(tmp_path, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks are unavailable on this system")
    dlg = _wizard(cluster)
    with patch.object(files.QMessageBox, "warning") as warn:
        assert dlg._on_learned_keys_synced(_learned(cluster) + ["11223344"], 3, 3) is False
        warn.assert_called_once()
    assert original.read_bytes() == cluster.document.working_dflash_bytes == before


def test_session_change_discards_cache_and_late_results(cluster: fpke.FpkeScreen, tmp_path: Path) -> None:
    doc = cluster.document
    old = _wizard(cluster)
    first, second = "11" * 16, "22" * 16
    old._on_s0_s1_cached(first, second)
    assert (cluster._cached_s0_hex, cluster._cached_s1_hex) == (first, second)
    other = tmp_path / "second" / "cluster.bin"
    other.parent.mkdir()
    other.write_bytes(cluster._apply_dflash_edits(doc.orig_dflash_bytes, vin="TESTVIN0000000077"))
    cluster.open_from_files({"dflash": other})
    assert cluster.document is not doc
    assert not cluster._cached_s0_hex and not cluster._cached_s1_hex
    old._on_s0_s1_cached(first, second)
    assert not cluster._cached_s0_hex and not cluster._cached_s1_hex
    assert old._on_learned_keys_synced(_learned(cluster) + ["11223344"], 3, 3) is False
    assert other.read_bytes() == cluster.document.working_dflash_bytes
    assert not (other.parent / "ContiTool_edited").exists()
    current = _wizard(cluster)
    current._on_s0_s1_cached(first, second)
    cluster.close_kombi()
    assert not cluster._cached_s0_hex and not cluster._cached_s1_hex


def test_ident_change_invalidates_callbacks_on_same_document(cluster: fpke.FpkeScreen) -> None:
    doc = cluster.document
    before = doc.working_dflash_bytes
    old = _wizard(cluster)
    with patch.object(fpke, "run_dialog", return_value=0) as run:
        cluster.open_sync_calculator_dialog()
    cache = run.call_args.args[0]._on_apply_s0_s1
    cache("11" * 16, "22" * 16)
    assert cluster._cached_s0_hex and cluster._cached_s1_hex
    cluster.open_from_ident({"ident": []})
    assert cluster.document is doc
    assert not cluster._cached_s0_hex and not cluster._cached_s1_hex
    cache("11" * 16, "22" * 16)
    assert not cluster._cached_s0_hex and not cluster._cached_s1_hex
    assert old._on_learned_keys_synced(_learned(cluster), 2, 2) is False
    assert doc.working_dflash_bytes == before


@pytest.mark.parametrize("operation", ["save_edited_dflash_as", "export_immo_passport", "export_mqb_immo_file"])
def test_cluster_export_protects_original_and_working_copy(cluster, operation):
    doc = cluster.document
    before = doc.orig_dflash_path.read_bytes()
    edited = cluster._apply_dflash_edits(before, vin="TESTVIN0000000099")
    assert cluster._commit_dflash_bytes(edited, "edit")
    for path in (doc.working_dflash_path, doc.orig_dflash_path):
        with (
            patch.object(files.QFileDialog, "getSaveFileName", return_value=(str(path), "")),
            patch.object(files.QMessageBox, "warning") as warn,
        ):
            getattr(files, operation)(cluster)
        warn.assert_called_once()
        assert doc.orig_dflash_path.read_bytes() == before
        assert doc.working_dflash_path.read_bytes() == edited


def test_failed_revert_does_not_discard_edits_in_memory(cluster):
    doc = cluster.document
    before = doc.orig_dflash_path.read_bytes()
    edited = cluster._apply_dflash_edits(before, vin="TESTVIN0000000099")
    assert cluster._commit_dflash_bytes(edited, "edit")
    path = doc.working_dflash_path
    with (
        patch.object(Path, "unlink", side_effect=PermissionError("read-only")),
        patch.object(files.QMessageBox, "warning") as warn,
    ):
        files.revert_dflash_edits(cluster)
    warn.assert_called_once()
    assert doc.is_dflash_modified and doc.working_dflash_path == path
    assert path.read_bytes() == doc.working_dflash_bytes == edited
    assert doc.orig_dflash_path.read_bytes() == before
    files.revert_dflash_edits(cluster)
    assert not path.exists()
    assert doc.working_dflash_bytes == before and not doc.is_dflash_modified


def test_backup_export_cannot_overwrite_the_edited_dump(cluster):
    doc = cluster.document
    before = doc.orig_dflash_path.read_bytes()
    edited = cluster._apply_dflash_edits(before, vin="TESTVIN0000000099")
    assert cluster._commit_dflash_bytes(edited, "edit")
    with (
        patch.object(files.QFileDialog, "getExistingDirectory", return_value=str(doc.working_dflash_path.parent)),
        patch.object(files.QMessageBox, "warning") as warn,
    ):
        files.export_backup(cluster)
    assert doc.working_dflash_path.read_bytes() == edited
    assert doc.orig_dflash_path.read_bytes() == before
    if doc.working_dflash_path.name == doc.orig_dflash_path.name:
        warn.assert_called_once()


def test_duplicate_backup_names_are_detected_before_copying_anything(cluster, tmp_path):
    doc = cluster.document
    external = tmp_path / "additional"
    external.mkdir()
    another = external / doc.orig_dflash_path.name
    another.write_bytes(b"synthetic extra area")
    doc.files["extra"] = another
    dest = tmp_path / "backup"
    dest.mkdir()
    with (
        patch.object(files.QFileDialog, "getExistingDirectory", return_value=str(dest)),
        patch.object(files.QMessageBox, "warning") as warn,
    ):
        files.export_backup(cluster)
    warn.assert_called_once()
    assert not list(dest.iterdir())


def test_invalid_passport_does_not_replace_selected_document(cluster, tmp_path):
    original = cluster.document.orig_dflash_path
    invalid = tmp_path / "not-a-passport.json"
    invalid.write_text('{"immo": {}}', encoding="utf-8")
    with pytest.raises(ValueError):
        cluster.set_donor_source(invalid)
    assert cluster.transfer.donor_path is None
    assert cluster.document.orig_dflash_path == original
    cluster.transfer.donor_passport = {"immo": {}}
    with patch.object(files.QMessageBox, "warning") as warn:
        files.compare_immo_with_file(cluster)
    warn.assert_called_once()


@pytest.mark.parametrize("valid", [False, True])
def test_report_from_adjacent_file_must_match_the_selected_dump(cluster, tmp_path, valid):
    import hashlib
    import json

    original = cluster.document.orig_dflash_path
    metadata = tmp_path / "report.json"
    ident = [{"did": "F187", "value": "TEST-UNIT-02"}]
    digest = hashlib.sha256(original.read_bytes() if valid else b"another panel").hexdigest()
    metadata.write_text(json.dumps({"ident": ident, "dflash": {"sha256": digest}}), encoding="utf-8")
    cluster.open_from_files({"dflash": original, "report": metadata})
    assert cluster.document.ident_items == (ident if valid else [])
    assert cluster.document.working_dflash_bytes == original.read_bytes()
