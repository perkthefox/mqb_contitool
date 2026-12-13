"""Local release scripts. No publication, real signing or installed PyInstaller required."""

from __future__ import annotations

import io
import runpy
import subprocess
import sys
import types
import zipfile
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def test_release_notes_use_an_exact_version_heading() -> None:
    notes = runpy.run_path(str(SCRIPTS / "release_notes.py"))
    entry = notes["changelog_entry"]
    changelog = (
        "## Unreleased\nPending\n\n"
        "## 2.3.0-rc27 — Preview\nCandidate\n\n"
        "## 2.3.0 — Stable\nStable changes\n### Details\nMore\n\n"
        "## 2.2.0\nPrevious\n"
    )
    assert entry(changelog, "v2.3.0") == "Stable changes\n### Details\nMore"
    assert entry(changelog, "v2.3.0-rc27") == "Candidate"
    assert entry(changelog, "v2.3.0-rc2") == ""
    assert entry("## 2.3.0-rc27\nCandidate\n", "v2.3.0") == ""
    assert entry("## 2.3.0\n## 2.2.0\nPrevious", "v2.3.0") == ""


def test_rebuilding_an_older_release_does_not_compare_against_the_newest_tag() -> None:
    previous = runpy.run_path(str(SCRIPTS / "release_notes.py"))["previous_tag"]
    tags = ["v2.3.0", "v2.3.0-rc27", "test", "v2.3.0-rc26"]
    assert previous(tags, tags[1]) == "v2.3.0-rc26"
    assert not previous(tags, tags[-1])
    assert not previous([], tags[0])


@pytest.mark.parametrize(("tag", "prerelease"), [("v2.3.0-rc27", True), ("v2.3.0", False)])
def test_release_outputs_append_and_preserve_existing_steps(tmp_path: Path, tag: str, prerelease: bool) -> None:
    emit = runpy.run_path(str(SCRIPTS / "release_notes.py"))["write_outputs"]
    target = tmp_path / "output"
    target.write_text("previous=ok\n", encoding="utf-8")
    emit(target, tag, has_notes=False)
    values = dict(line.split("=", 1) for line in target.read_text(encoding="utf-8").splitlines())
    assert values["previous"] == "ok"
    assert values["has_changelog"] == "false"
    assert values["is_prerelease"] == str(prerelease).lower()
    assert values["make_latest"] == str(not prerelease).lower()
    assert values["release_name"].startswith(tag)


def test_translation_kit_runs_without_the_app_and_matches_both_guides(tmp_path: Path) -> None:
    from contitool import __version__

    def package() -> bytes:
        subprocess.run(
            [sys.executable, "-I", "-S", str(SCRIPTS / "build_release.py"), "--translation-kit", str(tmp_path)],
            cwd=tmp_path,
            check=True,
        )
        return (tmp_path / f"ContiTool-v{__version__}-translations.zip").read_bytes()

    binary = package()
    assert package() == binary
    with zipfile.ZipFile(io.BytesIO(binary)) as kit:
        assert kit.testzip() is None
        kit.extractall(tmp_path)
    root = tmp_path / "ContiTool-translations"
    example = (root / "examples/fr.json").read_text(encoding="utf-8").strip()
    for name in ("TRANSLATING.md", "TRANSLATING.en.md"):
        assert example in (root / name).read_text(encoding="utf-8")
    assert (root / "translations.schema.json").is_file()
    assert (root / "LICENSE").is_file()
    for args in (["--strict"], ["examples/fr.json"]):
        subprocess.run(
            [sys.executable, "-I", "-S", "scripts/translations.py", "check", *args],
            cwd=root,
            check=True,
        )


def test_build_isolates_pyinstaller_work_and_keeps_other_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "path", sys.path.copy())
    build = runpy.run_path(str(SCRIPTS / "build_release.py"))["build"]
    calls = []

    def fake_packager(args: list[str]) -> None:
        calls.append(args)
        bundle = tmp_path / "dist" / "ContiTool"
        bundle.mkdir(exist_ok=True)
        (bundle / "ContiTool").write_bytes(b"test")

    installer = types.ModuleType("PyInstaller")
    entry = types.ModuleType("PyInstaller.__main__")
    monkeypatch.setattr(entry, "run", fake_packager, raising=False)
    monkeypatch.setattr(installer, "__main__", entry, raising=False)
    monkeypatch.setitem(sys.modules, "PyInstaller", installer)
    monkeypatch.setitem(sys.modules, "PyInstaller.__main__", entry)
    monkeypatch.setitem(build.__globals__, "ROOT_DIR", tmp_path)
    monkeypatch.setitem(build.__globals__, "SRC_DIR", tmp_path / "src")
    monkeypatch.setitem(build.__globals__, "_generate_icons", lambda _path: None)
    monkeypatch.setitem(build.__globals__, "LEGAL_FILES", ())
    monkeypatch.setitem(
        build.__globals__, "platform", types.SimpleNamespace(system=lambda: "Linux", machine=lambda: "x86_64")
    )

    keep = [tmp_path / "build/reskin/preview.png", tmp_path / "dist/earlier.whl"]
    for path in keep:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"preserve")
    build()
    build(clean=True)
    assert len(calls) == 2
    assert "--clean" not in calls[0] and "--clean" in calls[1]
    for args in calls:
        assert f"--workpath={tmp_path / 'build/standalone/pyi'}" in args
        assert any("locales" in arg and "*.json" in arg for arg in args)
    for path in keep:
        assert path.read_bytes() == b"preserve"
