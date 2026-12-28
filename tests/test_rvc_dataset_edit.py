"""6C dataset editor. The made-up dataset has no guide lines, so moving them is checked on original files only."""

from __future__ import annotations

import pytest
from PySide6.QtWidgets import QApplication, QMessageBox
from test_rvc_dataset import OLD as PLAIN

from contitool.core import rvc_dataset as ds
from contitool.core import rvc_dataset_blocks as blocks
from contitool.core.rvc_dataset_edit import RVC_EDIT_GROUPS, rvc_dataset_fields, rvc_edit_dataset


def _consistent() -> ds.RvcDataset:
    """The made-up dataset with a mounting whose numbers belong together, and the two parts the editor also checks."""
    img, area = bytearray(PLAIN.image), blocks.HEAD
    car = blocks.struct_read(img, area, blocks.CAR)
    car.update(camera_height_mm=850.0, camera_alpha_beta_gamma_deg=[30.0, 0.0, 0.0], camera_behind_rear_axle_mm=900.0,
               rear_overhang_mm=1000.0, camera_height_part_1_mm=800.0, camera_height_part_2_mm=50.0)
    blocks.fix_mounting(car)
    blocks.struct_write(img, area, blocks.CAR, car)
    for start, end in ((0, 0x1E2), (0x200, 0x1692), (0x20004, 0x20090)):
        if start:
            img[area + start : area + end] = bytes(end - start)
        img[area + start : area + end] = blocks.with_crc(bytes(img[area + start : area + end - 2]))
    blocks.seal(img)
    return ds.RvcDataset(bytes(img), PLAIN.number, PLAIN.version)


OLD = _consistent()


def test_every_part_is_rebuilt_exactly() -> None:
    assert blocks.from_json(blocks.to_json(OLD.image)) == OLD.image


def test_fields_read_back_as_shown() -> None:
    fields = rvc_dataset_fields(OLD.image)
    assert {f.group for f in fields} == set(RVC_EDIT_GROUPS) and len({f.key for f in fields}) == len(fields)
    assert not [f.key for f in fields if "matrix" in f.key or "part_number" in f.key or "software" in f.key]
    for field in fields:
        if field.kind != "f":
            assert field.parse(field.text) == field.values


def test_an_edit_changes_only_its_field_and_checksums() -> None:
    new, _ = rvc_edit_dataset(OLD, {"header.did_0501_brightness": (70,)}, number="V03935257ZZ", project="EDIT_1")
    assert not ds.rvc_dataset_problems(new.image) and new.number == "V03935257ZZ" and new.project == "EDIT_1"
    changed = {i for i, (a, b) in enumerate(zip(OLD.image, new.image, strict=True)) if a != b}
    code = range(0x400 + 0x2FFF0, 0x400 + 0x30000)
    assert 0x22 in changed and changed <= {0x22, *range(0x3F0, 0x3F4), *code}
    again = ds.rvc_parse_dataset_file(ds.rvc_dataset_file(new))
    assert again.image == new.image
    back, _ = rvc_edit_dataset(new, {"header.did_0501_brightness": (OLD.image[0x22],)}, project=OLD.project)
    assert back.image == OLD.image


@pytest.mark.parametrize("text", ["", "x", "300", "-1", "1, 2", "1.5"])
def test_wrong_values_are_refused(text: str) -> None:
    field = next(f for f in rvc_dataset_fields(OLD.image) if f.key == "header.did_0501_brightness")
    with pytest.raises(ValueError):
        field.parse(text)


def test_a_new_height_changes_the_camera_matrix() -> None:
    new, notes = rvc_edit_dataset(OLD, {"car.camera_height_mm": (900.0,)}, move_lines=False)
    car = blocks.struct_read(new.image, blocks.HEAD, blocks.CAR)
    assert car["camera_height_mm"] == 900 and car["camera_height_part_2_mm"] == 100
    assert car["nominal_camera_translation_mm"] != blocks.struct_read(OLD.image, blocks.HEAD, blocks.CAR)["camera_translation_mm"]
    assert notes and ds.rvc_dataset_info(new)["height_mm"] == 900 and not ds.rvc_dataset_problems(new.image)


def test_locked_fields_and_wrong_names_are_refused() -> None:
    for kwargs in ({"changes": {"header.layout_stamp": (1,)}}, {"changes": {}, "number": "toolongnumber"},
                   {"changes": {}, "version": "1"}, {"changes": {}, "project": "ä"}):
        with pytest.raises(ValueError):
            rvc_edit_dataset(OLD, **kwargs)


def test_the_window_marks_changes_and_blocks_wrong_values(monkeypatch: pytest.MonkeyPatch) -> None:
    from contitool.gui.app import _ensure_app
    from contitool.gui.dialogs.rvc_dataset import RvcDatasetDialog

    _ensure_app()
    monkeypatch.setattr(QMessageBox, "warning", lambda *a: pytest.fail(a[-1]))
    dialog = RvcDatasetDialog(OLD)
    item = dialog.items["header.did_0501_brightness"]
    assert dialog.changes() == {} and dialog.btn_ok.isEnabled()
    item.setText("999")
    assert not dialog.btn_ok.isEnabled()
    item.setText("70")
    assert dialog.btn_ok.isEnabled() and dialog.changes() == {"header.did_0501_brightness": (70,)}
    dialog.reset()
    assert dialog.changes() == {}
    item.setText("70")
    dialog.accept()
    assert dialog.result_dataset is not None and dialog.result_dataset.image[0x22] == 70
    dialog.deleteLater()
    QApplication.processEvents()


def test_pictures_are_saved_and_loaded_in_the_colours_of_the_screen(tmp_path):
    """The camera stores blue, green, red: 10 24 E6 is the red line next to the car."""
    from contitool.core import rvc_dataset_blocks as blocks

    picture = {"offset": "0", "palette": [["#000000", 0], ["#1024e6", 15], ["#42beff", 5], ["#42beff", 5]], "shape": ["0:1 1:2 2:3 3:1"]}
    png = tmp_path / "0.png"
    assert blocks.png_write(png, picture)
    clear, red, _, orange, *_ = blocks.png_read(png)[0]
    assert clear[3] == 0 and red == (0xE6, 0x24, 0x10, 255) and orange == (0xFF, 0xBE, 0x42, 85)
    assert not blocks.picture_from_png(picture, png)  # loading it unchanged changes nothing
