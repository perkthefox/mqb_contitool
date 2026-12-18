"""Verify offline export, malformed passport and support-report handling."""

from __future__ import annotations

import json
import time
import urllib.parse
import zipfile

import pytest
from test_fpke import build_synthetic_fpke_dflash
from test_kombi import _build_synthetic_kombi_records

from contitool import report
from contitool.cli.main import main
from contitool.cluster_files import read_immo_passport, require_separate_output
from contitool.core.fpke import compare_fpke_immo_passports, extract_fpke_immo_passport
from contitool.core.kombi import build_kombi_eel_dflash
from contitool.i18n import tr


@pytest.fixture(params=["kombi", "fpke"])
def source(tmp_path, request):
    family = request.param
    data = build_kombi_eel_dflash(_build_synthetic_kombi_records()) if family == "kombi" else build_synthetic_fpke_dflash()
    path = tmp_path / "input.bin"
    path.write_bytes(data)
    return family, path


@pytest.mark.parametrize("operation", ["export-immo", "export-mqb-immo", "plan-transfer"])
@pytest.mark.parametrize("collision", ["same", "other", "hardlink"])
def test_cli_export_does_not_replace_an_input(source, operation, collision, tmp_path, capsys):
    family, path = source
    other = tmp_path / "other.bin"
    other.write_bytes(path.read_bytes())
    target = path
    if collision == "hardlink":
        target = tmp_path / "link.bin"
        target.hardlink_to(path)
    elif collision == "other":
        target = other
    option = "--dflash-b" if operation == "plan-transfer" else "--cflash"
    old = path.read_bytes()
    status = main(["--no-color", family, operation, "--dflash", str(path), option, str(other), "-o", str(target)])
    output = capsys.readouterr()
    assert status == 1 and tr("common.cluster_output_conflict") in output.err
    assert "Traceback" not in output.err
    assert path.read_bytes() == other.read_bytes() == target.read_bytes() == old


def test_alias_protection_checks_symlinks(tmp_path):
    path = tmp_path / "input.bin"
    path.write_bytes(b"synthetic")
    link = tmp_path / "result.json"
    try:
        link.symlink_to(path)
    except OSError:
        pytest.skip("Cannot create symlinks on this platform")
    with pytest.raises(ValueError):
        require_separate_output(link, path)


@pytest.mark.parametrize("text", ["{", "{}", '{"immo":{}}', '{"immo":false}', '{"immo":"unexpected"}'])
def test_cli_compare_handles_malformed_passport_as_user_input(source, tmp_path, text, capsys):
    family, path = source
    passport = tmp_path / "bad.json"
    passport.write_text(text, encoding="utf-8")
    code = main(["--no-color", family, "compare-immo", "--dflash", str(path), "--dflash-b", str(passport)])
    output = capsys.readouterr()
    assert code == 1 and "Traceback" not in output.err and passport.name in output.err


def test_missing_hash_is_not_proof_of_file_equality():
    passport = extract_fpke_immo_passport(build_synthetic_fpke_dflash())
    assert compare_fpke_immo_passports(passport, passport)["dflash_sha256_equal"]
    passport.pop("dflash_sha256")
    assert not compare_fpke_immo_passports(passport, passport)["dflash_sha256_equal"]
    del passport["immo"]["counts"]
    with pytest.raises(ValueError) as err:
        compare_fpke_immo_passports(passport, passport)
    assert str(err.value) == tr("core.fpke.immo_comparison_incomplete")


@pytest.mark.parametrize(("section", "field", "invalid"), [
    ("immo", "cs", {"unexpected": True}),
    ("immo", "keys", [{}, []] + [None] * 6),
    ("cluster_metadata", "odometer_km", "bad-value"),
    ("immo", "partners", [True]),
])
def test_invalid_nested_passport_data_is_rejected_before_selecting_it(tmp_path, section, field, invalid):
    passport = extract_fpke_immo_passport(build_synthetic_fpke_dflash())
    path = tmp_path / "input.json"
    path.write_text(json.dumps(passport), encoding="utf-8-sig")
    assert read_immo_passport(path)["schema"] == passport["schema"]
    passport[section][field] = invalid
    path.write_text(json.dumps(passport), encoding="utf-8")
    with pytest.raises(ValueError) as err:
        read_immo_passport(path)
    assert str(err.value) == tr("ui.cluster.transfer.file_path_name_not_contitool_immo_passport", path_name=path.name)


def test_export_with_separate_destination_remains_readable(source, tmp_path, capsys):
    family, path = source
    target = tmp_path / "new" / "passport.json"
    before = path.read_bytes()
    assert main([family, "export-immo", "--dflash", str(path), "-o", str(target)]) == 0
    assert read_immo_passport(target)["schema"] == f"contitool.{family}.immo_passport.v1"
    assert main([family, "compare-immo", "--dflash", str(path), "--dflash-b", str(target)]) == 0
    capsys.readouterr()
    assert path.read_bytes() == before


def test_default_issue_and_zip_keep_diagnostics_without_raw_session_data(tmp_path):
    marker = "A1" * 16
    frame = "B2" * 8
    log = f"CS={marker}\nkc_hex={marker}\nCAN | tx=2 rx=3\n"
    failure = report.Failure("test", "x" * 80 + f" K_c={marker}", started=time.time())
    folder = tmp_path / "sessions"
    folder.mkdir()
    (folder / "can.jsonl").write_text(json.dumps({"id": "0x123", "direction": "rx", "dlc": 8, "data": frame}) + "\n")
    (folder / "after.jsonl").write_text(json.dumps({"id": "0x123", "direction": "tx", "data": frame}) + "\n")
    for name in ("fpke_report.json", "kombi_report.json"):
        (folder / name).write_text(json.dumps({
            "access": {"key_hex": marker}, "secrets": {"items": [{"hex": marker}]},
            "sw_profile": "sample",
            "dflash": {"size": 1234, "fd11_subblocks": {"test": {"payload_hex": marker}}},
            "extra": {"idcode_spaced": "A1 " * 16},
            "extra_analysis": {"idcode_spaced": "A1 " * 16},
            "steps": [{"payload_hex": marker}, {"unknown": {"access": {"raw": marker}}}],
        }))
    (folder / "renamed.json").write_text(json.dumps({"schema": "contitool.fpke.immo_passport.v1", "immo": {"cs": marker}}))
    (folder / "example_immo_passport.json").write_text("{}")
    (folder / "elv_report.json").write_text(json.dumps({"seed10_hex": marker}))
    url = urllib.parse.unquote_plus(report.issue_url(failure, {}, log))
    assert marker[:8] not in url and "CAN | tx=2 rx=3" in url
    archive = report.build_report_zip(tmp_path / "out.zip", failure, {}, log, folder, driver_dirs=[])
    with zipfile.ZipFile(archive) as z:
        assert not any(n.endswith(("renamed.json", "example_immo_passport.json", "elv_report.json")) for n in z.namelist())
        assert all(marker.encode() not in z.read(n) for n in z.namelist())
        assert all(b"A1 " * 16 not in z.read(n) for n in z.namelist())
        assert json.loads(z.read("sessions/kombi_report.json"))["dflash"]["size"] == 1234
        # CAN frame payload data must remain intact in can.jsonl for UDS/CAN diagnostics.
        can_row = json.loads(z.read("sessions/can.jsonl"))
        assert can_row["dlc"] == 8 and can_row["data"] == frame
    assert marker in (folder / "kombi_report.json").read_text()
    assert frame in (folder / "can.jsonl").read_text()


def test_report_omits_renamed_exports_raw_files_and_symlinks(tmp_path):
    folder = tmp_path / "reports"
    folder.mkdir()
    marker = "A7" * 16
    summary = f"Sync (32 B) : {marker * 2}\n  Sync0 (P7): {marker}\n  Sync1 (P8): {marker}\nSlot A      : {marker}"
    (folder / "output.txt").write_text(summary)
    (folder / "output.json").write_text(json.dumps({"provided_cs": {"example": marker}}))
    (folder / "data.dat").write_bytes(marker.encode())
    external = tmp_path / "external.bin"
    external.write_bytes(marker.encode())
    try:
        (folder / "link.log").symlink_to(external)
    except OSError:
        pass
    failure = report.Failure("test", "synthetic", started=time.time())
    with zipfile.ZipFile(report.build_report_zip(tmp_path / "out.zip", failure, {}, summary, folder, driver_dirs=[])) as z:
        assert not any(n.startswith("sessions/") for n in z.namelist())
        assert all(marker.encode() not in z.read(n) for n in z.namelist())
