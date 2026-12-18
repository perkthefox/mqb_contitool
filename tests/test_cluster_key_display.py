"""Screen and CLI labels must match the slots in the current offline observation."""

from __future__ import annotations

from copy import deepcopy

import pytest
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QVBoxLayout, QWidget
from test_fpke import build_synthetic_fpke_dflash
from test_kombi import _build_synthetic_kombi_records

from contitool.coil_state import key_slot_states
from contitool.core.fpke import (
    analyze_fpke_dflash,
    format_fpke_report,
    parse_fpke_transponders,
)
from contitool.core.kombi import (
    analyze_kombi_dflash,
    build_kombi_eel_dflash,
    format_kombi_report,
)
from contitool.gui.cluster.pages.protection import build_keys_page
from contitool.gui.cluster.pages.transfer import build_transfer_page
from contitool.gui.connection import CanConnection
from contitool.gui.screens.fpke import FpkeScreen
from contitool.gui.worker import OperationRunner
from contitool.i18n import set_lang, tr


@pytest.mark.parametrize(
    ("slots", "learned", "allowed", "expected"),
    [
        (["AA123456", None], 1, 1, ("active", "empty")),
        (["AA123456", "BB654321"], 1, 2, ("active", "outside_learned_count")),
        (["AA123456", "aa123456"], 2, 2, ("invalid", "invalid")),
        (["00000000", None], 1, 2, ("invalid", "empty")),
        ([None, "BB654321"], 1, 2, ("invalid", "outside_learned_count")),
        (["AA123456", "FFFFFFFF"], 2, 2, ("active", "invalid")),
        (["AA123456", "BB654321"], 2, 1, ("invalid", "invalid")),
        (["AA123456"], 2, 2, ("invalid",)),
        (["AA123456"], "1", 1, ("invalid",)),
    ],
)
def test_slot_labels_are_positional(slots, learned, allowed, expected):
    assert key_slot_states(slots, learned, allowed) == expected


def _records(slot_one: str, slot_two: str, count: int):
    slots = bytes.fromhex(slot_one)[::-1] + bytes.fromhex(slot_two)[::-1]
    return parse_fpke_transponders(b"\x27\x00" + slots.ljust(32, b"\xff") + bytes([2, count, 0, 0, 0]), None)


@pytest.mark.parametrize("language", ["ru", "en", "tr", "zh"])
@pytest.mark.parametrize("kombi", [False, True])
def test_both_reports_distinguish_missing_invalid_and_unregistered_ids(kombi, language):
    assert set_lang(language) == language
    assert tr("common.invalid_key_id") != "common.invalid_key_id"
    if kombi:
        info = analyze_kombi_dflash(build_kombi_eel_dflash(_build_synthetic_kombi_records()))
        formatter = format_kombi_report
    else:
        info = analyze_fpke_dflash(build_synthetic_fpke_dflash())
        formatter = format_fpke_report
    info["transponder_records"] = parse_fpke_transponders(None, None)
    assert tr("common.not_read_yet") in formatter(dflash_info=info)

    for bad in ("00000000", "FFFFFFFF", "AA123456"):
        info["transponder_records"] = _records("AA123456", bad, 2)
        snapshot = deepcopy(info["transponder_records"])
        report = formatter(dflash_info=info)
        assert info["transponder_records"] == snapshot
        assert tr("can.coil.incomplete_list") in report
        assert any("Key 2:" in line and tr("common.invalid_key_id") in line for line in report.splitlines())
    info["transponder_records"] = _records("AA123456", "BB654321", 1)
    lines = formatter(dflash_info=info).splitlines()
    assert any("AA123456" in line and "BB654321" not in line for line in lines)
    assert any("BB654321" in line and tr("core.fpke.outside_learned_count") in line for line in lines)


@pytest.mark.parametrize("language", ["ru", "en", "tr", "zh"])
def test_key_badges_react_to_repeated_ids_and_transfer_preview_excludes_spares(language):
    assert set_lang(language) == language
    app = QApplication.instance() or QApplication([])
    screen = FpkeScreen(CanConnection(), OperationRunner())
    keys, transfer = QWidget(), QWidget()
    try:
        screen.document.dflash_info = analyze_fpke_dflash(build_synthetic_fpke_dflash())
        screen.document.dflash_info["transponder_records"] = _records("AA123456", "BB654321", 2)
        build_keys_page(screen, QVBoxLayout(keys))
        edits = [e for e in keys.findChildren(QLineEdit) if e.text() in ("AA123456", "BB654321")]
        assert len(edits) == 2
        edits[1].setText(edits[0].text().lower())
        assert all(e.property("tone") == "err" for e in edits)
        edits[1].setText("00000000")
        assert edits[1].property("tone") == "err" and edits[0].property("tone") != "err"
        assert any(label.text() == tr("common.invalid_key_id") for label in keys.findChildren(QLabel))

        screen.transfer.donor_passport = {
            "immo": {"counts": {"learned_keys": 1, "allowed_keys": 2}, "keys": ["AA123456", "BB654321"]},
        }
        build_transfer_page(screen, QVBoxLayout(transfer))
        texts = [label.text() for label in transfer.findChildren(QLabel)]
        assert any("AA123456" in text for text in texts)
        assert not any("BB654321" in text for text in texts)
    finally:
        for widget in (keys, transfer, screen):
            widget.close()
            widget.deleteLater()
        app.processEvents()
