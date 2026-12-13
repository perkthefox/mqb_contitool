from __future__ import annotations

import json
from pathlib import Path

import pytest

from contitool.gui.ars4b.state import RadarDraft, RadarOptions, RadarSession
from contitool.gui.cluster.actions.files import read_session_report
from contitool.gui.cluster.state import ClusterDocument, ClusterOptions, TransferState


def _open(
    document: ClusterDocument,
    *,
    source: str = "can",
    via_gateway: bool | None = None,
    gateway_channel: int | None = None,
) -> ClusterDocument:
    return ClusterDocument.from_files(
        document,
        {},
        folder=None,
        source=source,
        via_gateway=via_gateway,
        gateway_bridge=None,
        gateway_channel=gateway_channel,
    )


def test_cluster_distinguishes_continuing_a_read_from_opening_a_folder(tmp_path: Path) -> None:
    document = ClusterDocument(
        is_open=True,
        source="can",
        via_gateway=True,
        gateway_bridge=True,
        gateway_channel=3,
        ident_items=[{"name": "example"}],
        idauth_info={"source": "bench"},
        files={"dflash": tmp_path / "old.bin"},
        orig_dflash_bytes=b"original",
        working_dflash_bytes=b"changed",
        cflash_dirty=True,
    )
    assert document.is_dflash_modified
    continued = _open(document)
    assert (continued.via_gateway, continued.gateway_bridge, continued.gateway_channel) == (True, True, 3)
    assert continued.ident_items == document.ident_items
    assert continued.idauth_info == document.idauth_info
    assert not continued.is_dflash_modified and not continued.cflash_dirty
    assert not continued.files and continued.working_dflash_bytes is None
    local = _open(document, source="files")
    assert (local.via_gateway, local.gateway_bridge, local.gateway_channel) == (False, False, 0)
    assert not local.ident_items and local.idauth_info is None
    assert document.is_dflash_modified and document.files


def test_cluster_metadata_respects_explicit_route_and_identification(tmp_path: Path) -> None:
    current = ClusterDocument(source="can", via_gateway=True, ident_items=[{"name": "live"}])
    source = tmp_path / "report.json"
    source.write_text(json.dumps({"ident": [{"name": "saved"}], "via_gateway": True}), encoding="utf-8")
    opened = _open(current, via_gateway=False, gateway_channel=0)
    read_session_report(opened, source, via_gateway=False)
    assert not opened.via_gateway and opened.gateway_channel == 0
    assert opened.ident_items == [{"name": "live"}]
    restored = _open(ClusterDocument())
    read_session_report(restored, source, via_gateway=None)
    assert restored.via_gateway and restored.ident_items == [{"name": "saved"}]
    local = _open(current, source="disk")
    read_session_report(local, source, via_gateway=None)
    assert local.ident_items == [{"name": "saved"}] and not local.via_gateway


@pytest.mark.parametrize("data", [None, b"{", b"[]", b"null", b"\\xff"])
def test_optional_metadata_does_not_block_local_documents(tmp_path: Path, data: bytes | None) -> None:
    source = tmp_path / "report.json"
    if data is not None:
        source.write_bytes(data)
    current = ClusterDocument(source="disk", files={"dflash": tmp_path / "data.bin"})
    assert not read_session_report(current, source, via_gateway=None)
    assert current.files == {"dflash": tmp_path / "data.bin"}


def test_report_attachments_distinguish_original_edited_and_missing_files(tmp_path: Path) -> None:
    original = tmp_path / "loaded" / "data.bin"
    edited = tmp_path / "edited" / "data.bin"
    code = tmp_path / "code.bin"
    for path in (original, edited, code):
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"test")
    current = ClusterDocument(
        files={"dflash": edited, "cflash": code, "extra": tmp_path / "missing.bin"},
        orig_dflash_path=original,
        working_dflash_path=edited,
        orig_dflash_bytes=b"a",
        working_dflash_bytes=b"b",
        orig_cflash_path=code,
        working_cflash_path=code,
        orig_cflash_bytes=b"x",
        cflash_bytes=b"x",
    )
    expected = {"loaded/data.bin": original, "edited/data.bin": edited, "loaded/code.bin": code}
    assert current.report_files(include_code_edits=True) == expected
    assert current.report_files(include_code_edits=False) == expected
    current.cflash_bytes = b"y"
    assert current.report_files(include_code_edits=True) == {**expected, "edited/code.bin": code}
    assert current.report_files(include_code_edits=False) == expected
    current.working_dflash_bytes = b"a"
    assert "edited/data.bin" not in current.report_files(include_code_edits=False)


def test_documents_and_form_values_are_per_instance(tmp_path: Path) -> None:
    first = ClusterDocument()
    first.files["sample"] = tmp_path / "test.bin"
    first.ident_items.append({"name": "sample"})
    assert not ClusterDocument().files and not ClusterDocument().ident_items
    radar = RadarSession()
    radar.status["test"] = True
    assert not RadarSession().status
    choices = RadarOptions()
    choices.swap_groups.clear()
    assert RadarOptions().swap_groups
    assert not RadarDraft().addr
    assert not ClusterOptions().stream
    assert TransferState().donor_path is None


def test_radar_only_offers_existing_session_file(tmp_path: Path) -> None:
    path = tmp_path / "sample.bin"
    current = RadarSession(last_mem_report={"file": str(path)})
    assert current.report_files() == {}
    path.write_bytes(b"sample")
    assert current.report_files() == {"loaded/sample.bin": path}
    assert RadarSession().report_files() == {}
