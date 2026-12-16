"""Offline ELV identification. Fixtures contain only synthetic data and model labels."""

import json

import pytest

from contitool.cli.main import main
from contitool.core.elv import elv_detect_folder_files
from contitool.core.elv_spc import (
    ELV_SPC_ASAM_ODX,
    ELV_SPC_DFLASH_SIZE,
    elv_is_spc_dflash_bytes,
    elv_spc_analyze_dflash,
)


def _image(*labels: bytes) -> bytes:
    buf = bytearray(b"\xff" * ELV_SPC_DFLASH_SIZE)
    for i, label in enumerate(labels):
        start = 1024 + i * 512
        buf[start:start + len(label)] = label
    return bytes(buf)


LABEL = b"2Q0905861B H09EV_ELVMarqMQBA0"


def test_2q0_identification_does_not_depend_on_filename_or_an_eee_decoder(tmp_path, capsys):
    data = _image(LABEL, LABEL, LABEL)
    assert elv_is_spc_dflash_bytes(data)
    result = elv_spc_analyze_dflash(data)
    assert not result["eee_layout_detected"]
    assert result["record_format_decoded"] is False
    assert result["file_identity"] == {
        "part_number": "2Q0905861B", "hw_version": "H09", "asam_odx": ELV_SPC_ASAM_ODX,
    }
    path = tmp_path / "renamed.bin"
    path.write_bytes(data)
    assert elv_detect_folder_files(tmp_path)["dflash"] == path
    assert main(["elv", "inspect", "--dflash", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["file_identity"] == result["file_identity"]
    assert path.read_bytes() == data


@pytest.mark.parametrize("labels", [
    (), (LABEL,), (LABEL, LABEL.replace(b"H09", b"H11")),
    (LABEL, LABEL.replace(b"1B ", b"1C ")),
    (LABEL, LABEL, LABEL.replace(b"2Q0", b"3Q0")),
    (b"2Q0905861B",) * 3, (b"EV_ELVMarqMQBA0",) * 3,
    (LABEL.replace(b"1B ", b"1Z "),) * 2,
    (LABEL.replace(b"1B ", b"1 "),) * 2,
    (LABEL.replace(b"MQBA0", b"MQBA01"),) * 2,
    (b"prefix" + LABEL,) * 2,
])
def test_insufficient_or_conflicting_labels_cannot_identify_a_generic_bin(labels):
    data = _image(*labels)
    assert not elv_is_spc_dflash_bytes(data, filename="Dflash.bin")
    assert not elv_spc_analyze_dflash(data).get("file_identity")


def test_wrong_length_does_not_match_even_with_repeated_labels():
    data = _image(LABEL, LABEL)
    assert not elv_is_spc_dflash_bytes(data[:-1])
    assert not elv_is_spc_dflash_bytes(data * 4)


def test_gui_routes_renamed_2q0_dump_to_elv_and_saves_exact_bytes(tmp_path, monkeypatch):
    from contitool.gui.app import create_window
    from contitool.gui.screens import elv

    data = _image(LABEL, LABEL)
    path, saved = tmp_path / "Dflash.bin", tmp_path / "copy.bin"
    path.write_bytes(data)
    assert elv_is_spc_dflash_bytes(data, filename=path.name)
    app, window = create_window()
    try:
        window._load_paths([path])
        app.processEvents()
        screen = window.elv_screen
        assert window._active_screen == "elv"
        assert not window.ws.is_open
        assert screen._offline_mode and screen.lbl_pn.text() == "2Q0905861B"
        assert "sw_version" not in screen._passport
        monkeypatch.setattr(elv.QFileDialog, "getSaveFileName", lambda *_: (str(saved), ""))
        screen.action_save_dflash()
        assert saved.read_bytes() == path.read_bytes() == data
    finally:
        window.close()
        app.processEvents()
