"""Headless GUI tests for the Continental ARS4B radar workspace (2Q0 907 572).

The radar answers on the same UDS IDs as the Bosch MRR (0x757 -> 0x7C1), so the passport is what
tells the two platforms apart. These tests cover that split end to end: identification, the
"unsupported ECU" dialog, the start-screen read path, and the new working screen itself.
"""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import can  # noqa: E402
import pytest  # noqa: E402

from contitool.can import can_identify  # noqa: E402
from contitool.can.ecus import DiscoveredEcu  # noqa: E402
from contitool.i18n import set_lang  # noqa: E402

ARS4B_IDENT = {
    0xF187: b"2Q0907572AA",
    0xF191: b"2Q0907572AA",
    0xF189: b"X390",
    0xF197: b"EV_ACCMRRCONTIVW376",
    0xF19E: b"EV_ACCMRRCONTIVW376",
    0xF17C: b"EV_ACCMRRCONTIVW376",
}

BOSCH_IDENT = {
    0xF187: b"3Q0907572A",
    0xF191: b"3Q0907572B ",
    0xF189: b"0130",
    0xF197: b"ACC_RADAR_MQB",
}


class FakeRadar:
    """Answers UDS on 0x757 -> 0x7C1 with ISO-TP framing, like the 13 ACC radars do."""

    def __init__(self, ident_map: dict[int, bytes] | None = None) -> None:
        self.rx: list[can.Message] = []
        self.ident_map = ARS4B_IDENT if ident_map is None else ident_map

    def _reply(self, payload: bytes) -> None:
        if len(payload) <= 7:
            self.rx.append(can.Message(arbitration_id=0x7C1, is_extended_id=False, data=bytes([len(payload)]) + payload.ljust(7, b"\xaa")))
            return
        self.rx.append(can.Message(arbitration_id=0x7C1, is_extended_id=False, data=bytes([0x10 | (len(payload) >> 8), len(payload) & 0xFF]) + payload[:6]))
        for seq, off in enumerate(range(6, len(payload), 7), start=1):
            self.rx.append(
                can.Message(arbitration_id=0x7C1, is_extended_id=False, data=bytes([0x20 | (seq & 0x0F)]) + payload[off : off + 7].ljust(7, b"\xaa"))
            )

    def send(self, msg: can.Message, timeout: float | None = None) -> None:
        data = bytes(msg.data)
        if msg.arbitration_id != 0x757 or data[0] >> 4 != 0:
            return  # flow control frames and every other identifier
        req = data[1 : 1 + (data[0] & 0x0F)]
        if req == b"\x10\x03":
            self._reply(b"\x50\x03\x00\x32\x01\xf4")
        elif req == b"\x3e\x00":
            self._reply(b"\x7e\x00")
        elif req[0] == 0x22:
            did = int.from_bytes(req[1:3], "big")
            if did in self.ident_map:
                self._reply(b"\x62" + req[1:3] + self.ident_map[did])
            else:
                self._reply(b"\x7f\x22\x31")

    def recv(self, timeout: float | None = None) -> can.Message | None:
        if self.rx:
            return self.rx.pop(0)
        return None

    def shutdown(self) -> None:
        pass


def _ars4b_ident_dict() -> dict:
    ident = [
        {"did": "F187", "label_ru": "Номер детали", "label_en": "Part number", "value": "2Q0907572AA"},
        {"did": "F189", "label_ru": "Версия ПО", "label_en": "Software version", "value": "X390"},
        {"did": "F197", "label_ru": "Имя системы", "label_en": "System name", "value": "EV_ACCMRRCONTIVW376"},
    ]
    return {
        "responding": True,
        "ecu_kind": "ars4b",
        "diag_addr": "13",
        "uds_tx_id": "0x757",
        "uds_rx_id": "0x7C1",
        "ident": ident,
        "via_gateway": False,
        "gateway_channel": None,
        "bridge_available": False,
        "capabilities": ["uds", "memory", "dtc", "terminal"],
        "officially_supported": True,
    }


def _run_pending(app, win, timeout_ms: int = 8000) -> None:
    """Wait for the current background operation to finish."""
    from PySide6.QtCore import QEventLoop, QTimer

    loop = QEventLoop()
    win.runner.operation_finished.connect(loop.quit)
    QTimer.singleShot(timeout_ms, loop.quit)
    loop.exec()
    app.processEvents()


def _synthetic_app_image() -> bytes:
    """A stock application image: valid GRMSTRM header, block descriptor, and factory X390 patch sites."""
    import struct

    from contitool.core.ars4b import (
        ARS4B_APP_BASE,
        ARS4B_APP_CRC_FIELD_OFFSET,
        ARS4B_APP_DESCRIPTOR_OFFSET,
        ARS4B_APP_PATCH_SITES,
        ARS4B_DESCRIPTOR_MARKER,
        ARS4B_DESCRIPTOR_TAIL,
        app_offset,
        block_crc32,
    )

    image = bytearray(b"\xff" * 0x130000)
    image[0x040010:0x040018] = b"GRMSTRM\x00"
    for site in ARS4B_APP_PATCH_SITES:
        off = app_offset(site.va)
        image[off : off + len(site.stock)] = site.stock
    struct.pack_into(
        ">IIIIII",
        image,
        ARS4B_APP_DESCRIPTOR_OFFSET,
        ARS4B_DESCRIPTOR_MARKER,
        ARS4B_APP_BASE,
        ARS4B_APP_BASE + len(image) - 1,
        0x04C11DB7,
        0,
        ARS4B_DESCRIPTOR_TAIL,
    )
    image[ARS4B_APP_CRC_FIELD_OFFSET : ARS4B_APP_CRC_FIELD_OFFSET + 4] = b"\x00\x00\x00\x00"
    crc = block_crc32(image, ARS4B_APP_CRC_FIELD_OFFSET)
    image[ARS4B_APP_CRC_FIELD_OFFSET : ARS4B_APP_CRC_FIELD_OFFSET + 4] = crc.to_bytes(4, "big")
    return bytes(image)


def _discovered_ars4b() -> DiscoveredEcu:
    return DiscoveredEcu(
        kind="ars4b",
        diag_addr="13",
        uds_tx_id=0x757,
        uds_rx_id=0x7C1,
        ident=[
            {"did": "F187", "label_ru": "Номер детали", "label_en": "Part number", "value": "2Q0907572AA"},
            {"did": "F189", "label_ru": "Версия ПО", "label_en": "Software version", "value": "X390"},
            {"did": "F197", "label_ru": "Имя системы", "label_en": "System name", "value": "EV_ACCMRRCONTIVW376"},
        ],
        capabilities=("uds", "memory", "dtc", "terminal"),
    )


def test_identification_tells_the_continental_radar_from_the_bosch_one() -> None:
    set_lang("en")
    continental = can_identify("fake", bus=FakeRadar(), target="mrr")
    assert continental["ecu_kind"] == "ars4b"
    assert continental["diag_addr"] == "13"
    assert continental["uds_tx_id"] == "0x757" and continental["uds_rx_id"] == "0x7C1"
    assert "unsupported" not in continental
    assert continental["officially_supported"] is True

    # The Bosch platform keeps its own verdict: the gate is not weakened.
    bosch = can_identify("fake", bus=FakeRadar(ident_map=BOSCH_IDENT), target="mrr")
    assert bosch["ecu_kind"] == "mrr"


def test_identification_accepts_the_ars4b_target() -> None:
    set_lang("en")
    res = can_identify("fake", bus=FakeRadar(), target="ars4b")
    assert res["ecu_kind"] == "ars4b"
    assert res["responding"] is True


def test_the_found_dialog_calls_a_continental_radar_a_radar_not_an_unsupported_gateway() -> None:
    set_lang("en")
    from PySide6.QtWidgets import QLabel

    from contitool.gui import main_window
    from contitool.gui.app import create_window

    app, win = create_window()
    dlg = main_window.EcuFoundDialog(_ars4b_ident_dict(), win.conn, win)
    assert dlg.unsupported == ""
    texts = [w.text() for w in dlg.findChildren(QLabel)]
    assert not any("unsupported gateway hardware platform" in t for t in texts)
    assert any("ARS4B" in t for t in texts)
    dlg.close()
    win.close()


def test_the_found_dialog_still_blocks_a_bosch_unit_the_platform_gate_rejects() -> None:
    set_lang("en")
    from contitool.gui import main_window
    from contitool.gui.app import create_window

    app, win = create_window()
    ident = _ars4b_ident_dict()
    ident["ecu_kind"] = "j533"
    ident["ident"] = [{"did": "F187", "label_ru": "Номер детали", "label_en": "Part number", "value": "5Q0907530AD"}]
    dlg = main_window.EcuFoundDialog(ident, win.conn, win)
    assert dlg.unsupported
    dlg.close()
    win.close()


def test_the_start_screen_read_opens_the_ars4b_workspace(monkeypatch) -> None:
    from PySide6.QtCore import QEventLoop, QTimer

    from contitool.gui import main_window
    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    monkeypatch.setattr(main_window, "ensure_ready", lambda *_a: True)
    monkeypatch.setattr(main_window.EcuFoundDialog, "exec", lambda self: 1)

    status = {
        "ecu": "13_ARS4B",
        "ecu_kind": "ars4b",
        "passport": {"part_number": "2Q0907572AA", "sw_version": "X390", "system_name": "EV_ACCMRRCONTIVW376"},
        "dtcs": [{"code": "0xC12345", "status": "0x08"}],
        "state": {
            "ika_hex": "00112233445566778899AABBCCDDEEFF",
            "gfa_hex": "FFEEDDCCBBAA99887766554433221100",
            "cp_counter": 3,
            "cp_active": False,
            "swap_table": [],
        },
        "gate_error": None,
    }
    monkeypatch.setattr(main_window, "can_ars4b_status", lambda *a, **k: dict(status))
    win.conn.out_dir = Path(os.environ.get("CONTI_TEST_OUT", "/tmp"))  # session folders go somewhere harmless

    win._confirm_read(_ars4b_ident_dict())
    loop = QEventLoop()
    win.runner.operation_finished.connect(loop.quit)
    QTimer.singleShot(8000, loop.quit)
    loop.exec()
    for _ in range(20):
        app.processEvents()

    assert win.ars4b_screen.is_open
    assert win._active_screen == "ars4b"
    assert win.stack.currentWidget() is win.ars4b_screen
    assert win.ars4b_screen.part_number == "2Q0907572AA"
    assert win.ars4b_screen._status.get("cp_counter") == 3
    win.close()


def test_the_ars4b_screen_renders_every_page_headless() -> None:
    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    screen = win.ars4b_screen
    screen.open_from_status_result(
        {
            "passport": {"part_number": "2Q0907572AA", "sw_version": "X390"},
            "dtcs": [],
            "state": {
                "ika_hex": "00112233445566778899AABBCCDDEEFF",
                "gfa_hex": "FFEEDDCCBBAA99887766554433221100",
                "ks_meta_hex": "00" * 16,
                "cp_counter": 0,
                "cp_active": False,
                "swap_table": [{"index": 0, "key": "00" * 16, "level": 2, "licensed": True}],
            },
        }
    )
    app.processEvents()
    for key in ("cp_keys", "memory", "status", "dtc"):
        screen.select(key)
        app.processEvents()
        assert screen._key == key
        assert screen.page_area.widget() is not None
    # Legacy aliases map cleanly to the new 4-tab layout
    screen.select("keys")
    assert screen._key == "cp_keys"
    screen.select("patch")
    assert screen._key == "cp_keys"
    screen.select("flash")
    assert screen._key == "memory"
    assert screen.nav_rows["cp_keys"].lbl_name.text() == "Component protection"
    assert screen.nav_rows["dtc"].lbl_name.text() == "Fault codes (DTC)"
    win.close()


def test_the_ars4b_screen_never_logs_the_key_values() -> None:
    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    screen = win.ars4b_screen
    notes: list[str] = []
    screen.note.connect(notes.append)
    ika = "00112233445566778899AABBCCDDEEFF"
    screen.open_from_status_result(
        {
            "passport": {"part_number": "2Q0907572AA"},
            "dtcs": [],
            "state": {"ika_hex": ika, "gfa_hex": "FF" * 16, "cp_counter": 0, "cp_active": False, "swap_table": []},
        }
    )
    app.processEvents()
    assert not any(ika.upper() in n for n in notes)
    win.close()


def test_flashing_the_application_needs_the_files_and_an_explicit_confirmation(monkeypatch, tmp_path: Path) -> None:
    from PySide6.QtWidgets import QMessageBox

    from contitool.gui.screens import ars4b as ars4b_mod
    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    screen = win.ars4b_screen
    screen.open_from_status_result({"passport": {"part_number": "2Q0907572AA"}, "dtcs": [], "state": {}})
    app.processEvents()

    calls: list[dict] = []
    monkeypatch.setattr(ars4b_mod, "ensure_ready", lambda *_a: True)
    monkeypatch.setattr(ars4b_mod, "can_ars4b_flash_app", lambda *a, **k: calls.append(k) or {})
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: QMessageBox.StandardButton.Ok)

    # 1. no files selected -> refused, nothing is sent to the radar
    screen.action_flash_app()
    app.processEvents()
    assert calls == []

    image = tmp_path / "app.bin"
    image.write_bytes(b"\x01" * 16)
    driver = tmp_path / "db30.bin"
    driver.write_bytes(b"\x02" * 8)
    check = tmp_path / "check.bin"
    check.write_bytes(b"\x03" * 4)
    screen._app_image_path = image
    screen._driver_image_path = driver
    screen._check_payload_path = check

    # 2. the confirmation dialog is cancelled -> still nothing is sent
    monkeypatch.setattr(ars4b_mod, "run_dialog", lambda dlg: 0)
    screen.action_flash_app()
    app.processEvents()
    assert calls == []

    # 3. the confirmation dialog is accepted -> the flash runs
    monkeypatch.setattr(ars4b_mod, "run_dialog", lambda dlg: 1)
    screen.action_flash_app()
    _run_pending(app, win)
    assert len(calls) == 1
    assert calls[0]["image"] == b"\x01" * 16
    assert calls[0]["driver_image"] == b"\x02" * 8
    assert calls[0]["check_payload"] == b"\x03" * 4
    win.close()


def test_the_patch_state_can_be_inspected_offline(monkeypatch, tmp_path: Path) -> None:
    from contitool.gui.screens import ars4b as ars4b_mod
    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    screen = win.ars4b_screen
    screen.open_from_status_result({"passport": {"part_number": "2Q0907572AA"}, "dtcs": [], "state": {}})
    app.processEvents()

    shown: list[str] = []
    monkeypatch.setattr(ars4b_mod, "run_dialog", lambda dlg: shown.append(dlg.txt.toPlainText()) or 1)

    img = tmp_path / "app.bin"
    img.write_bytes(_synthetic_app_image())
    screen._patch_source_path = img
    screen.action_inspect_patch()
    _run_pending(app, win)

    assert shown
    text = shown[-1]
    assert "stock" in text
    assert "CRC-32" in text
    assert "CP_IsActive" in text
    win.close()


def test_patching_cp_and_swap_saves_an_image_the_flash_action_picks_up(monkeypatch, tmp_path: Path) -> None:
    from PySide6.QtWidgets import QFileDialog

    from contitool.gui.screens import ars4b as ars4b_mod
    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    screen = win.ars4b_screen
    screen.open_from_status_result({"passport": {"part_number": "2Q0907572AA"}, "dtcs": [], "state": {}})
    app.processEvents()

    monkeypatch.setattr(ars4b_mod, "run_dialog", lambda dlg: 1)
    img = tmp_path / "app.bin"
    img.write_bytes(_synthetic_app_image())
    out = tmp_path / "app_cp_swap.bin"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))

    screen._patch_source_path = img
    screen.action_apply_patch()
    _run_pending(app, win)

    assert out.is_file()
    report = screen._patch_report
    assert report is not None
    assert report["cp_off"] is True
    assert report["swap_groups"] == [8, 3, 5, 7]
    assert report["swap_level"] == 8
    assert report["crc32_ok"] is True
    assert "CP_IsActive" in report["applied"]
    assert "SWaP groups" in report["applied"]
    # the patched file becomes the image the flash action sends
    assert screen._app_image_path == out
    win.close()


def test_the_swap_level_can_be_left_alone(monkeypatch, tmp_path: Path) -> None:
    from PySide6.QtWidgets import QFileDialog

    from contitool.gui.screens import ars4b as ars4b_mod
    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    screen = win.ars4b_screen
    screen.open_from_status_result({"passport": {"part_number": "2Q0907572AA"}, "dtcs": [], "state": {}})
    app.processEvents()

    monkeypatch.setattr(ars4b_mod, "run_dialog", lambda dlg: 1)
    img = tmp_path / "app.bin"
    img.write_bytes(_synthetic_app_image())
    out = tmp_path / "app_cp_only.bin"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(out), ""))

    screen._patch_source_path = img
    screen._draft_swap_keep = True
    screen.action_apply_patch()
    _run_pending(app, win)

    report = screen._patch_report
    assert report is not None
    assert report["swap_level"] is None
    assert not any("SWaP" in a for a in report["applied"])
    win.close()


def test_reading_the_application_from_the_unit_warns_about_the_hours_it_takes(monkeypatch, tmp_path: Path) -> None:
    from PySide6.QtWidgets import QLabel

    from contitool.gui.screens import ars4b as ars4b_mod
    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    win.conn.out_dir = tmp_path
    screen = win.ars4b_screen
    screen.open_from_status_result({"passport": {"part_number": "2Q0907572AA"}, "dtcs": [], "state": {}})
    app.processEvents()

    # the memory page explains XCP UPLOAD timing and fallback behavior
    screen.select("memory")
    app.processEvents()
    texts = [w.text() for w in screen.page_area.widget().findChildren(QLabel)]
    assert any("hours" in t for t in texts)

    shown: list[str] = []
    monkeypatch.setattr(ars4b_mod, "run_dialog", lambda dlg: shown.append(dlg.txt.toPlainText()) or 1)
    monkeypatch.setattr(ars4b_mod, "ensure_ready", lambda *_a: True)

    calls: list[dict] = []

    def _read_app(port, **kw):
        calls.append(kw)
        return {
            "ecu": "13_ARS4B",
            "ecu_kind": "ars4b",
            "descriptor": {
                "base": "0x00FC0000",
                "end": "0x010D7EFB",
                "length": 0x117EFC,
                "crc32": "0x12345678",
            },
            "app": {"file": str(tmp_path / "app.bin")},
            "dflash": {"file": str(tmp_path / "dflash.bin")},
            "crc32_stored": "0x12345678",
            "crc32_calculated": "0x12345678",
            "crc32_ok": True,
            "patch_state": {
                "sites": [],
                "patched_sites": 0,
                "stock_sites": 8,
                "total_sites": 8,
                "crc32_stored": "0x12345678",
                "crc32_calculated": "0x12345678",
                "crc32_ok": True,
            },
        }

    monkeypatch.setattr(ars4b_mod, "can_ars4b_read_app", _read_app)
    screen.action_read_app()
    _run_pending(app, win)

    assert len(calls) == 1
    assert calls[0]["with_dflash"] is True
    assert shown and "CRC-32" in shown[-1]
    win.close()


def test_read_patch_flash_uses_builtin_db30_and_requires_confirmation(monkeypatch, tmp_path: Path) -> None:
    from PySide6.QtWidgets import QMessageBox

    from contitool.core.ars4b import ARS4B_DB30_CHECK_PAYLOAD, ARS4B_DB30_STREAM
    from contitool.gui.screens import ars4b as ars4b_mod
    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    win.conn.out_dir = tmp_path
    screen = win.ars4b_screen
    screen.open_from_status_result({"passport": {"part_number": "2Q0907572AA"}, "dtcs": [], "state": {}})
    app.processEvents()

    calls: list[dict] = []
    monkeypatch.setattr(ars4b_mod, "ensure_ready", lambda *_a: True)
    monkeypatch.setattr(ars4b_mod, "can_ars4b_read_patch_flash", lambda *a, **k: calls.append(k) or {})
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: QMessageBox.StandardButton.Ok)

    # 1. the confirmation dialog is cancelled -> nothing is sent to the radar
    monkeypatch.setattr(ars4b_mod, "run_dialog", lambda dlg: 0)
    screen.action_read_patch_flash()
    app.processEvents()
    assert calls == []

    # 2. the confirmation dialog is accepted -> built-in signed DB_30 and 4-group SWaP run without file pickers
    monkeypatch.setattr(ars4b_mod, "run_dialog", lambda dlg: 1)
    screen.action_read_patch_flash()
    _run_pending(app, win)
    assert len(calls) == 1
    assert calls[0]["driver_image"] == ARS4B_DB30_STREAM
    assert calls[0]["check_payload"] == ARS4B_DB30_CHECK_PAYLOAD
    assert calls[0]["cp_off"] is True
    assert calls[0]["swap_groups"] == (8, 3, 5, 7)
    assert calls[0]["bypass_self_check"] is True
    win.close()


def test_cp_keys_page_renders_swap_presets_groups_and_dtc_tab_decodes_odis() -> None:
    from PySide6.QtWidgets import QCheckBox, QComboBox, QLabel, QPushButton

    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    screen = win.ars4b_screen
    screen.open_from_status_result(
        {
            "passport": {"part_number": "2Q0907572AA", "sw_version": "X390"},
            "dtcs": [
                {"code": "0xEA6100", "status": "0x09"},
                {"code": "0x000401", "status": "0x08"},
            ],
            "state": {
                "cp_counter": 35,
                "cp_active": True,
                "swap_table": [
                    {"index": 0, "key": "100090", "level": 3, "licensed": True},
                    {"index": 1, "key": "000000", "level": 0, "licensed": False},
                    {"index": 2, "key": "100092", "level": 3, "licensed": True},
                    {"index": 3, "key": "000000", "level": 0, "licensed": False},
                ],
            },
        }
    )
    screen.select("cp_keys")
    app.processEvents()

    canvas = screen.page_area.widget()
    assert canvas is not None
    checkboxes = set(canvas.findChildren(QCheckBox))
    combos = set(canvas.findChildren(QComboBox))
    btn_texts = [b.text() for b in canvas.findChildren(QPushButton)]
    lbl_texts = [w.text() for w in canvas.findChildren(QLabel)]

    assert screen.chk_cp_off in checkboxes
    assert screen.chk_swap_keep in checkboxes
    assert screen.cmb_swap_preset in combos
    assert len(screen._swap_group_combos) == 4
    assert all(c in combos for c in screen._swap_group_combos)
    assert "Deactivate CP / activate SWaP…" in btn_texts
    assert any("10009003" in t for t in lbl_texts)

    # DTC tab renders decoded ODIS codes and descriptions
    screen.select("dtc")
    app.processEvents()
    dtc_texts = [w.text() for w in screen.page_area.widget().findChildren(QLabel)]
    assert any("U110100" in t for t in dtc_texts)
    assert any("Component protection active" in t for t in dtc_texts)
    assert any("U112100" in t for t in dtc_texts)
    assert any("AIRBAG_01" in t for t in dtc_texts)
    win.close()


def test_hex_and_s19_ascii_images_are_rejected_and_driver_accepts_raw(monkeypatch, tmp_path: Path) -> None:
    from PySide6.QtWidgets import QFileDialog, QMessageBox

    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    screen = win.ars4b_screen
    screen.open_from_status_result({"passport": {"part_number": "2Q0907572AA"}, "dtcs": [], "state": {}})
    app.processEvents()

    warnings: list[str] = []
    monkeypatch.setattr(
        QMessageBox,
        "warning",
        lambda _parent, _title, text, *_a: warnings.append(str(text)) or QMessageBox.StandardButton.Ok,
    )
    seen_filters: list[str] = []

    hex_file = tmp_path / "app.hex"
    hex_file.write_bytes(b":0200000400FCFE\r\n:00000001FF\r\n")
    s19_file = tmp_path / "app.s19"
    s19_file.write_bytes(b"S00600004844521B\nS31500FC000000000000\n")
    bin_file = tmp_path / "app.bin"
    bin_file.write_bytes(b"\xff" * 64)
    raw_drv = tmp_path / "DB_30ERASEPROGRROUTI.raw"
    raw_drv.write_bytes(b"\xa0" * 688)

    # Intel HEX rejected in patch image picker
    monkeypatch.setattr(
        QFileDialog,
        "getOpenFileName",
        lambda _p, _t, _s, flt: (seen_filters.append(flt) or str(hex_file), ""),
    )
    screen.action_choose_patch_image()
    assert screen._patch_source_path is None
    assert len(warnings) == 1
    assert ".hex" not in seen_filters[-1] and "*.bin" in seen_filters[-1]

    # Motorola S-record rejected in app flash picker
    monkeypatch.setattr(
        QFileDialog,
        "getOpenFileName",
        lambda _p, _t, _s, flt: (seen_filters.append(flt) or str(s19_file), ""),
    )
    screen.action_choose_app_image()
    assert screen._app_image_path is None
    assert len(warnings) == 2

    # Raw .bin accepted
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda _p, _t, _s, flt: (str(bin_file), ""))
    screen.action_choose_app_image()
    assert screen._app_image_path == bin_file

    # Driver picker lists *.raw *.bin
    monkeypatch.setattr(
        QFileDialog,
        "getOpenFileName",
        lambda _p, _t, _s, flt: (seen_filters.append(flt) or str(raw_drv), ""),
    )
    screen.action_choose_driver_image()
    assert screen._driver_image_path == raw_drv
    assert "*.raw" in seen_filters[-1]
    win.close()


def test_read_patch_flash_resumes_interrupted_auto_session_and_cli_resumes(monkeypatch, tmp_path: Path) -> None:
    import json

    from contitool.cli.main import _ars4b_cli_resume_session_dir
    from contitool.gui.app import create_window
    from contitool.gui.screens import ars4b as ars4b_mod
    from contitool.storage import DUMPS

    set_lang("en")
    app, win = create_window()
    win.conn.out_dir = tmp_path
    screen = win.ars4b_screen
    screen.open_from_status_result(
        {"passport": {"part_number": "2Q0907572AA", "fazit": "CONTI-001"}, "dtcs": [], "state": {}}
    )
    app.processEvents()

    partial_dir = tmp_path / screen._unit_folder_name() / DUMPS / "20261209_120000_ars4b_auto"
    partial_dir.mkdir(parents=True)
    (partial_dir / "app.bin").write_bytes(b"\xaa" * 4096)
    (partial_dir / "app_state.json").write_text(
        json.dumps({"address": 0x00FC0000, "length": 0x117EFC, "off": 4096}),
        encoding="utf-8",
    )

    driver = tmp_path / "db30.raw"
    driver.write_bytes(b"\x02" * 8)
    check = tmp_path / "check.bin"
    check.write_bytes(b"\x03" * 4)
    screen._driver_image_path = driver
    screen._check_payload_path = check

    calls: list[dict] = []
    monkeypatch.setattr(ars4b_mod, "ensure_ready", lambda *_a: True)
    monkeypatch.setattr(ars4b_mod, "run_dialog", lambda _dlg: 1)
    monkeypatch.setattr(ars4b_mod, "can_ars4b_read_patch_flash", lambda *_a, **k: calls.append(k) or {})

    screen.action_read_patch_flash()
    _run_pending(app, win)
    assert len(calls) == 1
    assert calls[0]["session_dir"] == partial_dir
    win.close()

    # CLI resume helper reuses direct folder with app_state.json or incomplete ars4b_auto_* child
    cli_root = tmp_path / "cli_runs"
    cli_sub = cli_root / "ars4b_auto_20261209_130000"
    cli_sub.mkdir(parents=True)
    (cli_sub / "app_state.json").write_text(json.dumps({"off": 8192, "length": 0x117EFC}), encoding="utf-8")
    assert _ars4b_cli_resume_session_dir(cli_sub, "ars4b_auto") == cli_sub
    assert _ars4b_cli_resume_session_dir(cli_root, "ars4b_auto") == cli_sub


def test_write_keys_refuses_unverified_ram_layout_when_current_ika_blank(monkeypatch) -> None:
    from contitool.gui.app import create_window
    from contitool.gui.screens import ars4b as ars4b_mod

    set_lang("en")
    app, win = create_window()
    screen = win.ars4b_screen
    screen.open_from_status_result(
        {"passport": {"part_number": "2Q0907572K", "sw_version": "0231"}, "dtcs": [], "state": {}}
    )
    screen.select("keys")
    app.processEvents()

    screen.ed_cur_ika.setText("")
    screen.ed_new_gfa.setText("11" * 16)

    write_calls: list[dict] = []
    monkeypatch.setattr(ars4b_mod, "ensure_ready", lambda *_a: True)
    monkeypatch.setattr(ars4b_mod, "run_dialog", lambda _dlg: 1)
    monkeypatch.setattr(
        ars4b_mod,
        "can_ars4b_read_keys",
        lambda *_a, **_k: {"ika_hex": "22" * 16, "ram_layout_valid": False},
    )
    monkeypatch.setattr(ars4b_mod, "can_ars4b_write_keys", lambda *_a, **k: write_calls.append(k) or {})

    monkeypatch.setattr(win, "offer_problem_report", lambda *_a, **_k: None)
    outcomes: list[tuple[bool, str]] = []
    win.runner.operation_finished.connect(lambda ok, msg, _p: outcomes.append((bool(ok), str(msg))))
    screen.action_write_keys()
    _run_pending(app, win)

    assert write_calls == []
    assert outcomes and outcomes[-1][0] is False
    assert "ram_layout_valid" in outcomes[-1][1] or "not verified" in outcomes[-1][1]
    win.close()


def test_gateway_bridge_and_dpdu_xcp_availability(monkeypatch) -> None:
    from PySide6.QtWidgets import QLabel

    from contitool.can import dpdu
    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    screen = win.ars4b_screen

    # Behind gateway without bridge -> warn callout, XCP disabled
    win.conn.interface = "slcan"
    screen.open_from_discovered(via_gateway=True, gateway_bridge=False, auto_read=False)
    app.processEvents()
    assert screen._xcp_available() is False
    texts_no_br = [w.text() for w in screen.page_area.widget().findChildren(QLabel)]
    assert any("XCP is unavailable behind the gateway" in t for t in texts_no_br)

    # Behind gateway WITH bridge on native adapter -> info callout, XCP enabled
    screen.set_routing(via_gateway=True, gateway_bridge=True, gateway_channel=2)
    app.processEvents()
    assert screen._xcp_available() is True
    texts_br = [w.text() for w in screen.page_area.widget().findChildren(QLabel)]
    assert any("RAM bridge" in t for t in texts_br)
    assert not any("XCP is unavailable behind the gateway" in t for t in texts_br)

    # Behind gateway WITH bridge on D-PDU: enabled when RawMode supports every CAN ID, disabled when not (or on J2534)
    class _FakeDpduSession:
        spent = False
        every_id_raw = True

    monkeypatch.setattr(dpdu, "_session", _FakeDpduSession())
    win.conn.interface = "dpdu"
    assert screen._xcp_available() is True

    _FakeDpduSession.every_id_raw = False
    assert screen._xcp_available() is False
    screen._render_page()
    app.processEvents()
    texts_dpdu_no_raw = [w.text() for w in screen.page_area.widget().findChildren(QLabel)]
    assert any("cannot carry XCP bridge traffic" in t for t in texts_dpdu_no_raw)

    win.conn.interface = "j2534"
    assert screen._xcp_available() is False

    # Direct connection on D-PDU checks active session's every_id_raw capability
    win.conn.interface = "dpdu"
    screen.set_routing(via_gateway=False, gateway_bridge=False)
    assert screen._xcp_available() is False
    _FakeDpduSession.every_id_raw = True
    assert screen._xcp_available() is True

    # Pure-UDS .odx/.frf flashing button stays enabled even when XCP is unavailable (e.g. gateway without bridge)
    monkeypatch.setattr(screen, "_can_enabled", lambda: True)
    win.conn.interface = "slcan"
    odx_dummy = win.ars4b_screen._app_image_path = Path("/tmp/FL_2Q0907572AA_X390___S.odx")
    assert odx_dummy.suffix == ".odx"
    screen.set_routing(via_gateway=True, gateway_bridge=False)
    screen.select("memory")
    app.processEvents()
    from PySide6.QtWidgets import QPushButton

    mem_btns = {b.text(): b for b in screen.page_area.widget().findChildren(QPushButton)}
    assert mem_btns["Flash to radar…"].isEnabled() is True
    assert mem_btns["Patch CP/SWaP & flash…"].isEnabled() is False

    # When no file is selected, 'Patch CP/SWaP & flash…' stays disabled even after _sync_action_buttons()
    win.ars4b_screen._app_image_path = None
    screen.set_routing(via_gateway=False, gateway_bridge=False)
    win.conn.interface = "slcan"
    screen._render_page()
    screen._sync_action_buttons()
    app.processEvents()
    mem_btns2 = {b.text(): b for b in screen.page_area.widget().findChildren(QPushButton)}
    assert mem_btns2["Patch CP/SWaP & flash…"].isEnabled() is False
    win.close()


def test_terminal_set_target_ecu_ars4b_selects_radar_13() -> None:
    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()
    win.terminal.set_target_ecu("j533")
    assert win.terminal.cmb_target.currentIndex() == 0

    win.terminal.set_target_ecu("ars4b")
    app.processEvents()
    assert win.terminal.cmb_target.currentIndex() == 3
    assert win.terminal.ed_tx.text() == "757"
    assert win.terminal.ed_rx.text() == "7C1"
    win.close()


def test_cluster_provider_button_fills_target_gfa() -> None:
    from contitool.gui.app import create_window
    from contitool.gui.screens.ars4b import Ars4bScreen

    set_lang("en")
    app, win = create_window()
    expected_gfa = "A1B2C3D4E5F60718293A4B5C6D7E8F90"
    custom_screen = Ars4bScreen(
        win.conn,
        win.runner,
        cluster_provider=lambda: {"gfa_hex": expected_gfa.lower()},
    )
    custom_screen.open_from_status_result({"passport": {"part_number": "2Q0907572AA"}, "dtcs": [], "state": {}})
    custom_screen.select("keys")
    app.processEvents()

    assert hasattr(custom_screen, "btn_gfa_from_cluster")
    assert custom_screen.btn_gfa_from_cluster.text() == "From 17 FPK_E"
    custom_screen.btn_gfa_from_cluster.click()
    app.processEvents()
    assert custom_screen.ed_new_gfa.text() == expected_gfa
    custom_screen.close()
    win.close()


def test_other_ecu_dflash_label_rejects_64k_ars4b_grmstrm_dump(tmp_path: Path) -> None:
    from contitool.gui.workspace import Workspace, other_ecu_dflash_label

    set_lang("en")
    raw = bytearray(b"\xff" * 65536)
    raw[:8] = b"GRMSTRM\x00"
    raw[0x10:0x14] = (0x00800000).to_bytes(4, "big")
    raw[0x20:0x2C] = b"ARS410_DFLSH"

    assert other_ecu_dflash_label(bytes(raw)) == "13 ARS4B"

    df_file = tmp_path / "Dflash.bin"
    df_file.write_bytes(bytes(raw))
    ws = Workspace()
    rejected = ws.open_files([df_file])
    assert "Dflash.bin" in rejected
    assert not ws.is_open


def test_main_window_open_folder_opens_ars4b_session_and_offline_app_bin(tmp_path: Path) -> None:
    import json

    from contitool.gui.app import create_window

    set_lang("en")
    app, win = create_window()

    # 1. Session folder containing ars4b_read_report.json opens Ars4bScreen
    sess_dir = tmp_path / "20261209_140000_ars4b_read"
    sess_dir.mkdir()
    report_data = {
        "ecu": "13_ARS4B",
        "ecu_kind": "ars4b",
        "passport": {"part_number": "2Q0907572AA", "sw_version": "X390", "system_name": "EV_ACCMRRCONTIVW376"},
        "dtcs": [{"code": "0xC11100", "status": "0x09"}],
        "state": {
            "ika_hex": "00112233445566778899AABBCCDDEEFF",
            "gfa_hex": "FFEEDDCCBBAA99887766554433221100",
            "cp_counter": 0,
            "cp_active": False,
            "swap_table": [],
        },
    }
    (sess_dir / "ars4b_read_report.json").write_text(json.dumps(report_data), encoding="utf-8")

    win.open_folder(str(sess_dir))
    app.processEvents()

    assert win._active_screen == "ars4b"
    assert win.ars4b_screen.is_open
    assert win.stack.currentWidget() is win.ars4b_screen
    assert win.ars4b_screen.part_number == "2Q0907572AA"
    assert win.ars4b_screen._key == "status"

    # 2. Opening an ARS4B application binary offline selects the "cp_keys" tab with source & flash image preloaded
    app_dir = tmp_path / "offline_app"
    app_dir.mkdir()
    app_bin = app_dir / "app.bin"
    app_bin.write_bytes(_synthetic_app_image())

    win.open_folder(str(app_dir))
    app.processEvents()

    assert win._active_screen == "ars4b"
    assert win.ars4b_screen.is_open
    assert win.ars4b_screen._key == "cp_keys"
    assert win.ars4b_screen._patch_source_path == app_bin
    assert win.ars4b_screen._app_image_path == app_bin
    win.close()


def test_cli_ars4b_and_mainwindow_forward_gateway_bridge_args(monkeypatch, tmp_path: Path) -> None:
    import importlib
    import json

    from PySide6.QtCore import QEventLoop, QTimer

    from contitool.gui import main_window
    from contitool.gui.app import create_window

    cli_main = importlib.import_module("contitool.cli.main")

    set_lang("en")

    # 1. CLI --via-gateway --gateway-channel forwards routing kwargs and resumes incomplete read-app folder
    cli_calls: list[dict] = []
    monkeypatch.setattr(cli_main, "can_ars4b_read_app", lambda port, **kw: cli_calls.append({"port": port, **kw}) or {"ok": True})
    resume_root = tmp_path / "cli_out"
    partial_app = resume_root / "ars4b_app_20261209_150000"
    partial_app.mkdir(parents=True)
    (partial_app / "app_state.json").write_text(json.dumps({"off": 1024, "length": 8192}), encoding="utf-8")

    parser = cli_main.build_arg_parser()
    args = parser.parse_args(
        [
            "ars4b",
            "read-app",
            "--port",
            "/dev/ttyFAKE",
            "--via-gateway",
            "--gateway-channel",
            "2",
            "--output-dir",
            str(resume_root),
        ]
    )
    rc = cli_main.cmd_ars4b(args)
    assert rc == 0
    assert len(cli_calls) == 1
    assert cli_calls[0]["via_gateway"] is True
    assert cli_calls[0]["gateway_bridge"] is True
    assert cli_calls[0]["gateway_channel"] == 2
    assert cli_calls[0]["session_dir"] == partial_app

    # 2. MainWindow._read_ars4b_over_can forwards bridge routing to can_ars4b_status & Ars4bScreen
    app, win = create_window()
    win.conn.out_dir = tmp_path / "gui_out"
    monkeypatch.setattr(main_window, "ensure_ready", lambda *_a: True)
    monkeypatch.setattr(main_window.EcuFoundDialog, "exec", lambda self: 1)

    mw_calls: list[dict] = []

    def _fake_status(port, **kw):
        mw_calls.append(kw)
        return {
            "ecu": "13_ARS4B",
            "ecu_kind": "ars4b",
            "passport": {"part_number": "2Q0907572AA", "sw_version": "X390"},
            "dtcs": [],
            "state": {},
            "gate_error": None,
        }

    monkeypatch.setattr(main_window, "can_ars4b_status", _fake_status)
    ident = _ars4b_ident_dict()
    ident["via_gateway"] = True
    ident["bridge_available"] = True
    ident["gateway_channel"] = 2

    win._confirm_read(ident)
    loop = QEventLoop()
    win.runner.operation_finished.connect(loop.quit)
    QTimer.singleShot(8000, loop.quit)
    loop.exec()
    for _ in range(20):
        app.processEvents()

    assert len(mw_calls) == 1
    assert mw_calls[0]["via_gateway"] is True
    assert mw_calls[0]["gateway_bridge"] is True
    assert mw_calls[0]["gateway_channel"] == 2
    assert win.ars4b_screen.via_gateway is True
    assert win.ars4b_screen.gateway_bridge is True
    assert win.ars4b_screen.gateway_channel == 2

    # 3. MainWindow._load_paths routes dropped ARS4B app.bin directly to Ars4bScreen cp_keys tab
    app_bin = tmp_path / "dropped_ars4b_app.bin"
    app_bin.write_bytes(_synthetic_app_image())
    win._load_paths([app_bin])
    app.processEvents()
    assert win._active_screen == "ars4b"
    assert win.ars4b_screen._key == "cp_keys"
    assert win.ars4b_screen._patch_source_path == app_bin
    win.close()


def test_ars4b_screen_renders_uds_fallback_status_on_series_0397() -> None:
    from PySide6.QtWidgets import QLabel

    from contitool.core.ars4b import parse_uds_swap_3c00
    from contitool.gui.app import create_window

    set_lang("ru")
    app, win = create_window()
    scr = win.ars4b_screen
    scr.open_from_status_result(
        {
            "passport": {
                "part_number": "2Q0907572AB",
                "hw_part_number": "2Q0907572B",
                "sw_version": "0397",
                "hw_version": "H07",
                "system_name": "ACCCONTIMQB",
                "asam_odx": "EV_ACCMRRCONTIVW376",
            },
            "dtcs": [],
            "state": {
                "state_source": "uds",
                "xcp_gate_locked": True,
                "sw_profile": "0397",
                "ram_layout_valid": True,
                "cp_active": False,
                "cp_counter": None,
                "cp_source_counter": None,
                "vcrn_hex": "A1B2C3D4E5",
                "swap_table": parse_uds_swap_3c00(bytes.fromhex("10009003ff10009203ff")),
            },
            "gate_error": None,
        }
    )
    app.processEvents()
    assert scr.nav_rows["cp_keys"].pill.text() == "CP в норме"
    for page_key in ("cp_keys", "status", "memory", "dtc"):
        scr.select(page_key)
        app.processEvents()
        txt = "\n".join(lbl.text() for lbl in scr.page_area.findChildren(QLabel))
        if page_key in ("cp_keys", "status"):
            assert "10009003" in txt and "10009203" in txt
        if page_key == "status":
            assert "A1B2C3D4E5" in txt
            assert "22 3C00" in txt
    assert scr._gate_error is None
    win.close()


def test_ars4b_screen_direct_odx_patch_and_flash_and_db51_sidecar_roundtrip(
    tmp_path: Path,
    monkeypatch,
) -> None:
    from PySide6.QtWidgets import QFileDialog

    from contitool.core import ars4b as core_ars4b
    from contitool.gui.app import create_window
    from contitool.gui.screens import ars4b as ars4b_mod

    set_lang("ru")
    app_raw = bytearray(_synthetic_app_image())
    sig30 = core_ars4b.ARS4B_DB30_CHECK_PAYLOAD[:128].hex()
    crc30 = core_ars4b.ARS4B_DB30_CHECK_PAYLOAD[128:].hex()
    db51_stream = b"\x00\x01\x00\x00" + (b"\x51" * 128)
    odx_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<ODX><FLASH ID="F"><ECU-MEMS><ECU-MEM ID="EM"><SHORT-NAME>EMEM_2Q0907572AB_0397___S</SHORT-NAME><MEM>
  <SESSIONS><SESSION ID="S"><SECURITYS>
    <SECURITY><SECURITY-METHOD>ALFID</SECURITY-METHOD><FW-SIGNATURE>0141</FW-SIGNATURE></SECURITY>
    <SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{sig30}</FW-SIGNATURE><FW-CHECKSUM>{crc30}</FW-CHECKSUM><VALIDITY-FOR>DB_30ERASEPROGRROUTI</VALIDITY-FOR></SECURITY>
    <SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{'50' * 128}</FW-SIGNATURE><FW-CHECKSUM>11223344</FW-CHECKSUM><VALIDITY-FOR>DB_50FLASHDATA</VALIDITY-FOR></SECURITY>
    <SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{'51' * 128}</FW-SIGNATURE><FW-CHECKSUM>55667788</FW-CHECKSUM><VALIDITY-FOR>DB_51FLASHDATA</VALIDITY-FOR></SECURITY>
  </SECURITYS></SESSION></SESSIONS>
  <DATABLOCKS>
    <DATABLOCK ID="EM.DB_30ERASEPROGRROUTI" TYPE="ERASE_PROGRAMMING_ROUTINE"><SHORT-NAME>DB_30ERASEPROGRROUTI</SHORT-NAME><FLASHDATA-REF ID-REF="FD30"/><SEGMENTS><SEGMENT ID="S30"><SOURCE-START-ADDRESS>30</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>812</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>
    <DATABLOCK ID="EM.DB_50FLASHDATA" TYPE="FLASH_DATA"><SHORT-NAME>DB_50FLASHDATA</SHORT-NAME><FLASHDATA-REF ID-REF="FD50"/><SEGMENTS><SEGMENT ID="S50"><SOURCE-START-ADDRESS>50</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>{len(app_raw)}</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>
    <DATABLOCK ID="EM.DB_51FLASHDATA" TYPE="FLASH_DATA"><SHORT-NAME>DB_51FLASHDATA</SHORT-NAME><FLASHDATA-REF ID-REF="FD51"/><SEGMENTS><SEGMENT ID="S51"><SOURCE-START-ADDRESS>51</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>32728</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>
  </DATABLOCKS>
  <FLASHDATAS>
    <FLASHDATA ID="FD30"><SHORT-NAME>FD_30</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{core_ars4b.ARS4B_DB30_STREAM.hex()}</DATA></FLASHDATA>
    <FLASHDATA ID="FD50"><SHORT-NAME>FD_50</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>00</ENCRYPT-COMPRESS-METHOD><DATA>{bytes(app_raw).hex()}</DATA></FLASHDATA>
    <FLASHDATA ID="FD51"><SHORT-NAME>FD_51</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{db51_stream.hex()}</DATA></FLASHDATA>
  </FLASHDATAS>
</MEM></ECU-MEM></ECU-MEMS></FLASH></ODX>""".encode("utf-8")

    odx_file = tmp_path / "FL_2Q0907572AB_0397___S.odx"
    odx_file.write_bytes(odx_xml)
    saved_bin = tmp_path / "FL_2Q0907572AB_0397___S_cp_swap.bin"

    app, win = create_window()
    win.conn.out_dir = tmp_path / "out"
    scr = win.ars4b_screen
    scr.open_offline(odx_file)
    app.processEvents()

    monkeypatch.setattr(ars4b_mod, "ensure_ready", lambda *_a: True)
    monkeypatch.setattr(ars4b_mod, "run_dialog", lambda _dlg: 1)

    # 1. One-click "Пропатчить и прошить в радар" from loaded ODX calls can_ars4b_patch_and_flash_image with DB_51
    pf_calls: list[dict] = []
    monkeypatch.setattr(
        ars4b_mod,
        "can_ars4b_patch_and_flash_image",
        lambda port, **kw: pf_calls.append({"port": port, **kw})
        or {"patch": {"cp_off": True}, "flash": {"image_bytes": len(app_raw)}},
    )
    scr.action_patch_and_flash_loaded_file()
    _run_pending(app, win)
    assert len(pf_calls) == 1
    assert pf_calls[0]["db51_block"] is not None
    assert pf_calls[0]["db51_block"]["block_id"] == 0x51

    # 2. Saving patched .bin from ODX writes companion .db51.json, and flashing that .bin forwards db51_block!
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **k: (str(saved_bin), "Binary (*.bin)"))
    scr.action_apply_patch()
    _run_pending(app, win)
    assert saved_bin.is_file()
    assert saved_bin.with_name(saved_bin.name + ".db51.json").is_file()

    fl_calls: list[dict] = []
    monkeypatch.setattr(
        ars4b_mod,
        "can_ars4b_flash_app",
        lambda port, **kw: fl_calls.append({"port": port, **kw}) or {"image_bytes": len(app_raw)},
    )
    scr.action_flash_app()
    _run_pending(app, win)
    assert len(fl_calls) == 1
    assert "odx_container" not in fl_calls[0]
    assert fl_calls[0]["db51_block"]["block_id"] == 0x51
    assert fl_calls[0]["db51_block"]["stream"] == db51_stream
    win.close()


def test_ars4b_screen_x_vs_non_x_banners_vfbl_reading_and_auto_x_odx_unlock(
    tmp_path: Path,
    monkeypatch,
) -> None:
    from PySide6.QtWidgets import QLabel

    from contitool.core import ars4b as core_ars4b
    from contitool.gui.app import create_window
    from contitool.gui.screens import ars4b as ars4b_mod

    set_lang("ru")
    app, win = create_window()
    win.conn.out_dir = tmp_path / "out"
    scr = win.ars4b_screen

    # 1. Engineering X390 -> engineering_x mode
    scr.open_from_status_result(
        {
            "passport": {"part_number": "2Q0907572AA", "sw_version": "X390"},
            "dtcs": [],
            "state": {"cp_active": False, "cp_counter": 0, "swap_table": []},
        }
    )
    app.processEvents()
    assert scr._classify_fw_mode() == ("engineering_x", "X390")
    txt_x = "\n".join(lbl.text() for lbl in scr.page_area.findChildren(QLabel))
    assert "Инженерное X-ПО X390" in txt_x

    # 2. Unlocked/patched Series 0397 -> series_open mode
    scr.open_from_status_result(
        {
            "passport": {"part_number": "2Q0907572AB", "sw_version": "0397"},
            "dtcs": [],
            "state": {"cp_active": False, "cp_counter": 0, "xcp_gate_locked": False, "swap_table": []},
        }
    )
    app.processEvents()
    assert scr._classify_fw_mode() == ("series_open", "0397")
    txt_open = "\n".join(lbl.text() for lbl in scr.page_area.findChildren(QLabel))
    assert "Серийное не-X ПО 0397 · XCP открыт" in txt_open

    # 3. VFBL (FbL) mode + explicit Read via VFBL (FbL) action
    scr.open_from_status_result(
        {
            "passport": {"part_number": "2Q0907572AB", "sw_version": "0397", "in_vfbl": True},
            "dtcs": [],
            "state": {
                "state_source": "vfbl_nvm",
                "in_vfbl": True,
                "ika_hex": "11" * 16,
                "gfa_hex": "22" * 16,
                "cp_source_counter": 31,
                "ram_layout_valid": True,
            },
        }
    )
    app.processEvents()
    assert scr._classify_fw_mode() == ("in_vfbl", "0397")
    txt_vfbl = "\n".join(lbl.text() for lbl in scr.page_area.findChildren(QLabel))
    assert "VFBL NvM (FEE · CRC-16 OK)" in txt_vfbl

    monkeypatch.setattr(ars4b_mod, "ensure_ready", lambda *_a: True)
    monkeypatch.setattr(ars4b_mod, "run_dialog", lambda _dlg: 1)

    key_calls: list[dict] = []
    monkeypatch.setattr(
        ars4b_mod,
        "can_ars4b_read_keys",
        lambda port, **kw: key_calls.append(kw)
        or {
            "passport": {"part_number": "2Q0907572AB", "sw_version": "0397"},
            "state_source": "vfbl_nvm",
            "ika_hex": "33" * 16,
            "gfa_hex": "44" * 16,
            "ram_layout_valid": True,
        },
    )
    scr.action_read_keys_vfbl()
    _run_pending(app, win)
    assert len(key_calls) == 1 and key_calls[0]["via_vfbl"] is True

    # Memory tab VFBL checkbox forwards via_vfbl=True
    scr.select("memory")
    app.processEvents()
    scr.chk_read_via_vfbl.setChecked(True)
    assert scr._draft_read_via_vfbl is True
    mem_calls: list[dict] = []
    monkeypatch.setattr(
        ars4b_mod,
        "can_ars4b_read_memory",
        lambda port, **kw: mem_calls.append(kw) or {"region": "dflash", "read_mode": "vfbl", "length": 65536},
    )
    scr.action_read_region("dflash")
    _run_pending(app, win)
    assert len(mem_calls) == 1 and mem_calls[0]["via_vfbl"] is True

    # 4. Locked stock Series 0397 -> series_locked banner + always asks user explicitly via QFileDialog for X-ODX!
    from PySide6.QtWidgets import QFileDialog

    scr.open_from_status_result(
        {
            "passport": {"part_number": "2Q0907572AB", "sw_version": "0397"},
            "dtcs": [],
            "state": {"state_source": "uds", "xcp_gate_locked": True, "cp_active": False, "swap_table": []},
        }
    )
    app.processEvents()
    assert scr._classify_fw_mode() == ("series_locked", "0397")
    txt_locked = "\n".join(lbl.text() for lbl in scr.page_area.findChildren(QLabel))
    assert "0x2345" in txt_locked and "VFBL (FbL)" in txt_locked

    # Verify zero horizontal content clipping across all 4 tabs & both languages at default and compact window sizes
    win.show()
    win.stack.setCurrentWidget(scr)
    for lang_check in ("ru", "en"):
        set_lang(lang_check)
        scr.refresh()
        for win_w in (1180, 1000):
            win.resize(win_w, 820)
            for tab in ("cp_keys", "memory", "status", "dtc"):
                scr.select(tab)
                app.processEvents()
                assert scr.page_area.widget().width() <= scr.page_area.viewport().width()
    set_lang("en")
    scr.refresh()
    scr.select("cp_keys")
    app.processEvents()

    app_raw = bytearray(_synthetic_app_image())
    sig30 = core_ars4b.ARS4B_DB30_CHECK_PAYLOAD[:128].hex()
    crc30 = core_ars4b.ARS4B_DB30_CHECK_PAYLOAD[128:].hex()
    db51_stream = b"\x00\x01\x00\x00" + (b"\x51" * 64)

    def _mk_odx(emem: str) -> bytes:
        return f"""<?xml version="1.0" encoding="UTF-8"?>
<ODX><FLASH ID="F"><ECU-MEMS><ECU-MEM ID="EM"><SHORT-NAME>{emem}</SHORT-NAME><MEM>
  <SESSIONS><SESSION ID="S"><SECURITYS>
    <SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{sig30}</FW-SIGNATURE><FW-CHECKSUM>{crc30}</FW-CHECKSUM><VALIDITY-FOR>DB_30ERASEPROGRROUTI</VALIDITY-FOR></SECURITY>
    <SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{'50' * 128}</FW-SIGNATURE><FW-CHECKSUM>11223344</FW-CHECKSUM><VALIDITY-FOR>DB_50FLASHDATA</VALIDITY-FOR></SECURITY>
    <SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_with_CRC32_S</SECURITY-METHOD><FW-SIGNATURE>{'51' * 128}</FW-SIGNATURE><FW-CHECKSUM>55667788</FW-CHECKSUM><VALIDITY-FOR>DB_51FLASHDATA</VALIDITY-FOR></SECURITY>
  </SECURITYS></SESSION></SESSIONS>
  <DATABLOCKS>
    <DATABLOCK ID="EM.DB_30" TYPE="ERASE_PROGRAMMING_ROUTINE"><SHORT-NAME>DB_30ERASEPROGRROUTI</SHORT-NAME><FLASHDATA-REF ID-REF="FD30"/><SEGMENTS><SEGMENT ID="S30"><SOURCE-START-ADDRESS>30</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>812</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>
    <DATABLOCK ID="EM.DB_50" TYPE="FLASH_DATA"><SHORT-NAME>DB_50FLASHDATA</SHORT-NAME><FLASHDATA-REF ID-REF="FD50"/><SEGMENTS><SEGMENT ID="S50"><SOURCE-START-ADDRESS>50</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>{len(app_raw)}</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>
    <DATABLOCK ID="EM.DB_51" TYPE="FLASH_DATA"><SHORT-NAME>DB_51FLASHDATA</SHORT-NAME><FLASHDATA-REF ID-REF="FD51"/><SEGMENTS><SEGMENT ID="S51"><SOURCE-START-ADDRESS>51</SOURCE-START-ADDRESS><UNCOMPRESSED-SIZE>32728</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>
  </DATABLOCKS>
  <FLASHDATAS>
    <FLASHDATA ID="FD30"><SHORT-NAME>FD_30</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{core_ars4b.ARS4B_DB30_STREAM.hex()}</DATA></FLASHDATA>
    <FLASHDATA ID="FD50"><SHORT-NAME>FD_50</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>00</ENCRYPT-COMPRESS-METHOD><DATA>{bytes(app_raw).hex()}</DATA></FLASHDATA>
    <FLASHDATA ID="FD51"><SHORT-NAME>FD_51</SHORT-NAME><ENCRYPT-COMPRESS-METHOD>A0</ENCRYPT-COMPRESS-METHOD><DATA>{db51_stream.hex()}</DATA></FLASHDATA>
  </FLASHDATAS>
</MEM></ECU-MEM></ECU-MEMS></FLASH></ODX>""".encode("utf-8")

    odx_dir = tmp_path / "fw_pack"
    odx_dir.mkdir()
    series_odx = odx_dir / "FL_2Q0907572AB_0397___S.odx"
    eng_x_odx = odx_dir / "FL_2Q0907572AA_X390___S.odx"
    series_odx.write_bytes(_mk_odx("EMEM_2Q0907572AB_0397___S"))
    eng_x_odx.write_bytes(_mk_odx("EMEM_2Q0907572AA_X390___S"))

    # Even though FL_2Q0907572AA_X390___S.odx sits in the same folder, ContiTool must ask the user explicitly!
    picker_prompts: list[str] = []
    monkeypatch.setattr(
        QFileDialog,
        "getOpenFileName",
        lambda _p, title, *_a: (picker_prompts.append(title) or "", ""),
    )
    pf_locked_calls: list[dict] = []
    monkeypatch.setattr(
        ars4b_mod,
        "can_ars4b_patch_and_flash_image",
        lambda port, **kw: pf_locked_calls.append(kw)
        or {"patch": {"cp_off": True}, "flash": {"image_bytes": len(app_raw)}, "container": {"sw_version": "0397"}},
    )
    scr._patch_source_path = series_odx
    # User cancels X-ODX file dialog -> nothing is flashed!
    scr.action_patch_and_flash_loaded_file()
    app.processEvents()
    assert len(picker_prompts) == 1
    assert pf_locked_calls == []

    # User explicitly picks eng_x_odx -> forwards unlock_odx_bytes and unlock_first=True
    monkeypatch.setattr(
        QFileDialog,
        "getOpenFileName",
        lambda _p, title, *_a: (picker_prompts.append(title) or str(eng_x_odx), ""),
    )
    scr.action_patch_and_flash_loaded_file()
    _run_pending(app, win)
    assert len(picker_prompts) == 2
    assert len(pf_locked_calls) == 1
    assert pf_locked_calls[0]["unlock_odx_bytes"] == eng_x_odx.read_bytes()
    assert pf_locked_calls[0]["unlock_first"] is True
    assert scr._status["xcp_gate_locked"] is False
    win.close()


def test_ars4b_screen_warns_when_live_radar_has_legacy_pre_rc27_swap_patch() -> None:
    from PySide6.QtWidgets import QLabel

    from contitool.gui.app import create_window

    set_lang("ru")
    app, win = create_window()
    scr = win.ars4b_screen
    scr.open_from_status_result(
        {
            "passport": {"part_number": "2Q0907572AA", "sw_version": "0396", "hw_version": "H03"},
            "dtcs": [],
            "state": {
                "cp_active": False,
                "cp_counter": 0,
                "xcp_gate_locked": False,
                "swap_table": [
                    {"index": 0, "key": "100090", "level": 3, "licensed": True},
                    {"index": 1, "key": "100092", "level": 4, "licensed": True},
                ],
                "code_flash_patch": {
                    "cp_patched": True,
                    "swap_patched": False,
                    "swap_legacy_caller": True,
                    "swap_legacy_groups": [8, 3, 5, 7],
                    "swap_state": "legacy",
                    "patched_sites": 7,
                    "total_sites": 8,
                },
            },
        }
    )
    app.processEvents()
    page_text = " ".join(lbl.text() for lbl in scr.findChildren(QLabel))
    assert "U101400" in page_text and "0x3C00" in page_text
    assert "8, 3, 5, 7" in page_text
    win.close()




