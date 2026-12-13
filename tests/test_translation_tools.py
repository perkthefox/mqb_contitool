"""Translator workflow and the user-facing CLI's early language selection."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from contitool import i18n
from contitool.localization.__main__ import main
from contitool.localization.catalog import (
    PACK_DIRECTORY_ENV,
    Catalog,
    bundled,
    read_catalog,
    serialize,
)


def test_example_in_both_translation_guides_is_installable(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    samples = []
    for name in ("TRANSLATING.md", "TRANSLATING.en.md"):
        guide = (root / name).read_text(encoding="utf-8")
        blocks = re.findall(r"```json\n(.*?)\n```", guide, re.DOTALL)
        assert len(blocks) == 1
        samples.append(blocks[0])
    assert samples[0] == samples[1]
    example = tmp_path / "fr.json"
    example.write_text(samples[0], encoding="utf-8")
    assert main(["check", str(example)]) == 0
    assert read_catalog(example).messages["ui.start.scan_bus"] == "Analyser le bus CAN"


def test_empty_template_is_editable_without_overwriting_existing_work(tmp_path: Path) -> None:
    command = ["create", "fr", "--name", "Français", "--output", str(tmp_path)]
    assert main(command) == 0
    pack = tmp_path / "fr.json"
    initial = read_catalog(pack)
    assert initial.language == "fr"
    assert initial.name == "Français"
    assert initial.messages == dict.fromkeys(bundled()["en"].messages, "")
    assert main(["check", str(pack)]) == 0
    assert main(["check", "--strict", str(pack)]) == 1
    data = json.loads(pack.read_text(encoding="utf-8"))
    data["messages"]["common.cancel"] = "Annuler"
    pack.write_text(json.dumps(data), encoding="utf-8")
    assert main(command) == 1
    assert read_catalog(pack).messages["common.cancel"] == "Annuler"


def test_scope_can_limit_work_to_named_sections(tmp_path: Path) -> None:
    args = ["create", "fr", "--name", "Français", "--output", str(tmp_path), "--base", "en"]
    assert main([*args, "--scope", "missing.section"]) == 1
    assert main([*args, "--scope", "common", "--scope", "ui.start"]) == 0
    messages = read_catalog(tmp_path / "fr.json").messages
    assert messages["common.file"] == "File"
    assert messages["ui.start.open_recent"] == "Open {folder}"
    assert all(key.startswith(("common.", "ui.start.")) for key in messages)


def test_seeded_template_and_strict_validation(tmp_path: Path) -> None:
    assert main(["create", "pt_br", "--name", "Português", "--base", "ru", "--output", str(tmp_path)]) == 0
    path = tmp_path / "pt-BR.json"
    assert read_catalog(path).messages == bundled()["ru"].messages
    assert main(["check", str(path), "--strict"]) == 0
    assert main(["check", "--strict"]) == 0
    assert main(["create", "ru", "--name", "Replacement", "--output", str(tmp_path)]) == 1
    assert main(["create", "../it", "--name", "Example", "--output", str(tmp_path)]) == 1


def test_sync_keeps_existing_translation_and_only_writes_a_new_file(tmp_path: Path) -> None:
    old = tmp_path / "fr.json"
    original = serialize(Catalog("fr", "Français", {"common.cancel": "Annuler", "old.message": "Ancien"}))
    old.write_text(original, encoding="utf-8")
    assert main(["check", str(old)]) == 1
    assert main(["sync", str(old), "--output", str(tmp_path)]) == 1
    folder = tmp_path / "updated"
    assert main(["sync", str(old), "--output", str(folder)]) == 0
    assert old.read_text(encoding="utf-8") == original
    output = read_catalog(folder / "fr.json")
    assert output.name == "Français"
    assert output.messages["common.cancel"] == "Annuler"
    assert output.messages["ui.start.open_recent"] == ""
    assert output.messages.keys() == bundled()["en"].messages.keys()
    assert main(["check", str(folder / "fr.json")]) == 0


def test_invalid_placeholder_reports_key_and_blocks_sync(tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    path = tmp_path / "fr.json"
    path.write_text(serialize(Catalog("fr", "Français", {"ui.start.open_recent": "{path}"})), encoding="utf-8")
    assert main(["check", str(path)]) == 1
    assert "ui.start.open_recent" in capsys.readouterr().err
    assert main(["sync", str(path), "--output", str(tmp_path / "new")]) == 1
    assert not (tmp_path / "new" / "fr.json").exists()


def test_discovery_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.setenv(PACK_DIRECTORY_ENV, str(tmp_path))
    assert main(["path"]) == 0
    assert Path(capsys.readouterr().out.strip()) == tmp_path.resolve()
    assert main(["list"]) == 0
    installed = capsys.readouterr().out
    assert "ru\tРусский" in installed and "en\tEnglish" in installed
    (tmp_path / "fr.json").write_text("{", encoding="utf-8")
    assert main(["list"]) == 1
    assert "fr.json" in capsys.readouterr().err


def test_cli_supports_language_selection_before_and_after_subcommand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from contitool.cli.main import main as run

    previous = i18n.get_lang()
    pack = Catalog(
        "fr",
        "Français",
        {
            "cli.help.usage": "Utilisation",
            "cli.help.show": "Afficher l’aide",
            "cli.main.disable_ansi_colors": "Sans couleur à 100 %",
            "cli.main.launch_contitool_desktop_gui_default_when_run": "Ouvrir la fenêtre",
        },
    )
    (tmp_path / "fr.json").write_text(serialize(pack), encoding="utf-8")
    try:
        with monkeypatch.context() as environment:
            environment.setenv(PACK_DIRECTORY_ENV, str(tmp_path))
            i18n.reload_languages()
            for argv in (["--lang=fr", "--help"], ["gui", "--lang", "fr", "--help"], ["-lfr", "gui", "-h"]):
                with pytest.raises(SystemExit) as result:
                    run(argv)
                assert result.value.code == 0
                text = capsys.readouterr().out
                assert "Utilisation" in text and "Afficher l’aide" in text
                assert "Ouvrir la fenêtre" in text and "Sans couleur à 100 %" in text
            with pytest.raises(SystemExit) as result:
                run(["--lang", "unknown", "--help"])
            assert result.value.code == 2
            assert "fr" in capsys.readouterr().err
    finally:
        i18n.reload_languages()
        i18n.set_lang(previous)
