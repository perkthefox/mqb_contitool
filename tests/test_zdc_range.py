"""Range prediction of electric cars (`ZDC #3`): parsing, editing and the dialog, on made-up block contents."""

from __future__ import annotations

import copy

import pytest

from contitool.core import apply_range_config, export_zdc_block, import_zdc_block, parse_range_block, parse_zdc_passport


def _with_range(df: bytes, tag: bytes = b"5J00") -> bytes:
    raw = bytearray((i * 7 + 3) & 0xFF for i in range(1024))
    raw[:4] = tag
    for off, width, value in (
        (0x186, 1, 1), (0x188, 2, 40 * 16 + 5), (0x18A, 2, 60 * 16), (0x193, 1, 1),
        (0x194, 2, 1500 * 16), (0x178, 2, 8 * 16), (0x11E, 2, 20), (0x136, 2, 30), (0x14A, 2, 10),
    ):
        raw[off : off + width] = value.to_bytes(width, "big")
    return import_zdc_block(df, 3, bytes(raw))


def test_parse_range_block(synth_dflash) -> None:
    cfg = parse_range_block(_with_range(synth_dflash))
    assert cfg.supported and cfg.crc_ok and cfg.version_tag == "5J00"
    assert (cfg.warn_enabled, cfg.warn_on_km, cfg.warn_off_km) == (1, 40, 60)
    assert (cfg.mass_kg, cfg.smoothing_s, cfg.route_source) == (1500, 8, 1)
    assert (cfg.climate_max_w, cfg.ac_max_w, cfg.dcdc_max_w) == (1000, 1500, 500)


def test_apply_changes_only_edited_fields(synth_dflash) -> None:
    df = _with_range(synth_dflash)
    cfg = parse_range_block(df)
    assert apply_range_config(df, cfg) == df  # 40 5/16 km is shown as 40 and still not rounded away

    edited = copy.copy(cfg)
    edited.warn_off_km, edited.ac_max_w = 70, 2000
    out = apply_range_config(df, edited)
    assert parse_range_block(out).supported
    before, after = export_zdc_block(df, 3), export_zdc_block(out, 3)
    changed = {i for i in range(1020) if before[i] != after[i]}
    assert changed and changed <= {0x18A, 0x18B, 0x136, 0x137}
    assert after[0x18A:0x18C] == (70 * 16).to_bytes(2, "big")
    assert after[0x136:0x138] == (40).to_bytes(2, "big")
    assert out[:0x0A00] == df[:0x0A00] and out[0x0E00:] == df[0x0E00:]


def test_apply_refuses_bad_input(synth_dflash) -> None:
    df = _with_range(synth_dflash)
    cfg = parse_range_block(df)
    cfg.warn_off_km = cfg.warn_on_km - 1
    with pytest.raises(ValueError):
        apply_range_config(df, cfg)
    cfg = parse_range_block(df)
    cfg.mass_kg = 4096
    with pytest.raises(ValueError):
        apply_range_config(df, cfg)

    damaged = bytearray(df)
    damaged[0x0A20] ^= 1
    empty = bytearray(df)
    empty[0x0A00:0x0E00] = b"\xff" * 0x400
    for bad in (bytes(damaged), bytes(empty), _with_range(synth_dflash, b"0711")):
        assert not parse_range_block(bad).supported
        with pytest.raises(ValueError):
            apply_range_config(bad, parse_range_block(df))


def test_range_dialog(synth_dflash) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from contitool.gui.dialogs.zdc import RangeEditorDialog

    app = QApplication.instance() or QApplication([])
    df = _with_range(synth_dflash)
    dlg = RangeEditorDialog(df)
    assert dlg.btn_ok.isEnabled()
    assert export_zdc_block(dlg.result_dflash(), 3) == export_zdc_block(df, 3)
    dlg.btn_adv.setChecked(True)
    dlg._spins["warn_on_km"].setValue(80)
    assert dlg._spins["warn_off_km"].value() == 80  # never below the first limit
    # Typing a lower off-limit directly and saving without blurring must settle both spinboxes before reading
    dlg._spins["warn_off_km"].lineEdit().setText("25")
    settled = parse_range_block(dlg.result_dflash())
    assert (settled.warn_on_km, settled.warn_off_km) == (25, 25)
    dlg._spins["warn_on_km"].setValue(80)
    dlg.cmb_route.setCurrentIndex(0)
    dlg.chk_warn.setChecked(False)
    out = dlg.result_dflash()
    dlg.close()
    cfg = parse_range_block(out)
    assert (cfg.warn_enabled, cfg.warn_on_km, cfg.warn_off_km, cfg.route_source) == (0, 80, 80, 0)
    assert parse_zdc_passport(out).crc_ok

    empty = bytearray(df)
    empty[0x0A00:0x0E00] = b"\xff" * 0x400
    dlg = RangeEditorDialog(bytes(empty))
    assert not dlg.btn_ok.isEnabled()
    dlg.close()
    app.processEvents()
