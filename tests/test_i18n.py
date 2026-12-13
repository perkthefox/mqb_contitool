"""Catalog and runtime contracts, including old bilingual records in exported reports."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest

from contitool import i18n
from contitool.core import dtc
from contitool.localization.catalog import (
    BUNDLED_DIR,
    PACK_DIRECTORY_ENV,
    Catalog,
    bundled,
    canonical_code,
    check_message,
    read_catalog,
    serialize,
    validate_catalog,
)


@pytest.fixture
def packs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    previous = i18n.get_lang()
    with monkeypatch.context() as environment:
        environment.setenv(PACK_DIRECTORY_ENV, str(tmp_path))
        i18n.reload_languages()
        yield tmp_path
    i18n.reload_languages()
    i18n.set_lang(previous)


def install(directory: Path, code: str, **messages: str) -> Path:
    path = directory / f"{code}.json"
    path.write_text(serialize(Catalog(code, code.upper(), messages)), encoding="utf-8")
    return path


def test_bundled_languages_have_one_contract() -> None:
    reference = bundled()["en"]
    paths = sorted(BUNDLED_DIR.glob("*.json"))
    codes = {read_catalog(path).language for path in paths}
    assert {"ru", "en", "tr", "zh"} <= codes
    assert len(codes) == len(paths)
    assert set(i18n.available_languages()) == codes
    assert not i18n.language_problems()
    for path in paths:
        catalog = read_catalog(path)
        assert path.name == f"{catalog.language}.json"
        valid, issues = validate_catalog(catalog, reference)
        assert not issues.errors, issues.errors[:5]
        assert not issues.unknown, issues.unknown[:5]
        assert not issues.missing, issues.missing[:5]
        assert valid.messages == catalog.messages
        assert path.read_text(encoding="utf-8") == serialize(catalog)


def test_all_generated_diagnostic_codes_keep_their_source_descriptions() -> None:
    tables = {
        "j533": dtc.J533_DTCS,
        "bcm": dtc.BCM_DTCS,
        "ars4b": dtc.ARS4B_DTCS,
        "elv": dtc.ELV_DTCS,
        "mrr": dtc.MRR_DTCS,
        "fpke": dtc.FPKE_DTCS,
    }
    expected = set()
    for family, table in tables.items():
        for code, (_display, russian, english) in table.items():
            key = f"dtc.{family}.{code:06x}"
            assert i18n.source_pair(key) == (russian, english)
            expected.add(key)
    assert {key for key in bundled()["en"].messages if key.startswith("dtc.")} == expected


def test_discovery_locale_variants_and_fallback(packs: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    install(packs, "pt", **{"common.file": "Ficheiro", "common.cancel": "Cancelar"})
    install(packs, "pt-BR", **{"common.file": "Arquivo", "ui.start.open_recent": "{folder} — Abrir"})
    languages = i18n.reload_languages()
    assert languages["pt-BR"] == "PT-BR"
    assert i18n.lang_from_locale("pt_BR.UTF-8") == "pt-BR"
    assert i18n.lang_from_locale("pt_PT") == "pt"
    assert i18n.detect_early_cli_lang(["gui", "--lang=pt_BR"]) == "pt-BR"
    assert i18n.detect_early_cli_lang(["-lpt_BR", "gui"]) == "pt-BR"
    monkeypatch.setenv("CONTI_CP_LANG", "pt-BR")
    assert i18n.detect_system_lang() == "pt-BR"
    assert i18n.set_lang("pt_br") == "pt-BR"
    assert i18n.tr("common.file") == "Arquivo"
    assert i18n.tr("common.cancel") == "Cancelar"
    assert i18n.tr("ui.start.scan_bus") == "Scan CAN bus"
    assert i18n.tr("ui.start.open_recent", folder="ABC {123}") == "ABC {123} — Abrir"
    assert i18n.tr("custom.unknown") == "custom.unknown"
    assert i18n.tr("неизвестно", "legacy") == "legacy"
    assert i18n.tr("Файл", "File") == "Arquivo"
    assert i18n.language_coverage("pt-BR") == (2, len(bundled()["en"].messages))


def test_refresh_notifies_open_windows_and_removal_selects_english(packs: Path) -> None:
    path = install(packs, "fr", **{"common.file": "Fichier"})
    i18n.reload_languages()
    events = []
    unsubscribe = i18n.subscribe_lang_change(lambda code: events.append((code, i18n.tr("common.file"))))
    try:
        i18n.set_lang("fr")
        i18n.set_lang("fr")
        install(packs, "fr", **{"common.file": "Fichiers"})
        i18n.reload_languages()
        path.unlink()
        i18n.reload_languages()
        assert events == [("fr", "Fichier"), ("fr", "Fichiers"), ("en", "File")]
        assert i18n.normalize_lang_code("fr") is None
        with pytest.raises(ValueError):
            i18n.set_lang("fr")
    finally:
        unsubscribe()


def test_listener_registration_is_safe_during_notification(packs: Path) -> None:
    i18n.set_lang("ru")
    seen: list[str] = []
    cleanups = []

    def first(code: str) -> None:
        seen.append(code)
        unsubscribe()
        cleanups.append(i18n.subscribe_lang_change(lambda new: seen.append(new + "!")))

    unsubscribe = i18n.subscribe_lang_change(first)
    try:
        i18n.set_lang("en")
        i18n.set_lang("ru")
        assert seen == ["en", "ru!"]
    finally:
        unsubscribe()
        for cleanup in cleanups:
            cleanup()


def test_broken_packs_do_not_mask_good_messages_or_replace_builtins(packs: Path) -> None:
    invalid = install(
        packs,
        "fr",
        **{
            "common.file": "Fichier",
            "common.cancel": "",
            "ui.start.open_recent": "Ouvrir {file}",
            "ui.start.scan_bus": "<img src='http://invalid.local/'>",
            "common.new_key": "Test",
        },
    )
    duplicate = install(packs, "en", **{"common.file": "Bad override"})
    malformed = packs / "es.json"
    malformed.write_text("bad JSON", encoding="utf-8")
    empty = install(packs, "it", **{"common.file": ""})
    i18n.reload_languages()
    assert {invalid, duplicate, malformed, empty} <= i18n.language_problems().keys()
    assert "it" not in i18n.available_languages()
    i18n.set_lang("fr")
    assert i18n.tr("common.file") == "Fichier"
    assert i18n.tr("common.cancel") == "Cancel"
    assert i18n.tr("ui.start.open_recent", folder="logs") == "Open logs"
    assert i18n.tr("ui.start.scan_bus") == "Scan CAN bus"
    i18n.set_lang("en")
    assert i18n.tr("common.file") == "File"


def test_language_specific_display_preserves_exported_records_and_codes(packs: Path) -> None:
    code, (display, _, _) = next(iter(dtc.J533_DTCS.items()))
    install(
        packs,
        "fr",
        **{
            f"dtc.j533.{code:06x}": "Défaut",
            "common.ecu_code": "Calculateur 0x{code}",
            "labels.targets.full_can_bus": "Bus CAN complet",
        },
    )
    record = i18n.source_pair("common.ecu_code", code="11")
    assert json.loads(json.dumps(record)) == ["Блок 0x11", "ECU 0x11"]
    i18n.reload_languages()
    i18n.set_lang("fr")
    assert dtc.describe(code) == (display, "Défaut")
    assert i18n.localized(*deepcopy(record)) == "Calculateur 0x11"
    assert i18n.localized(*i18n.source_pair("labels.targets.full_can_bus")) == "Bus CAN complet"
    assert i18n.source_text("common.file", "ru") == "Файл"


def test_loaded_diagnostics_use_the_current_language_without_rewriting_history(packs: Path) -> None:
    from contitool.gui.diagnostics import display_fault

    i18n.set_lang("en")
    code, (display, russian, english) = next(iter(dtc.BCM_DTCS.items()))
    recorded = {
        "code": f"0x{code:06X}",
        "display": display,
        "description": english,
        "status": "0x0B",
        "status_text": dtc.status_text(11),
    }
    saved = recorded.copy()
    i18n.set_lang("ru")
    current = display_fault(recorded, "bcm")
    assert current["description"] == russian
    assert current["status_text"] == dtc.status_text(11)
    assert recorded == saved
    vendor = {"description": "OEM", "code": "unrecognized", "status_text": "Custom status"}
    assert display_fault(vendor, "bcm") == vendor


def test_saved_radar_rows_retranslate_only_the_captions(packs: Path) -> None:
    from contitool.core.ars4b import ars4b_describe_patched_swap
    from contitool.gui.ars4b.reports import feature_rows

    i18n.set_lang("en")
    groups = [0, 0, 0, 0]
    saved = ars4b_describe_patched_swap(groups)
    original = deepcopy(saved)
    i18n.set_lang("ru")
    current = feature_rows({"swap_rows": saved, "swap_groups": groups})
    assert current == ars4b_describe_patched_swap(groups)
    assert saved == original
    assert current[0]["status_text"] != original[0]["status_text"]
    assert feature_rows({"swap_rows": saved}) == original
    foreign = [{"code": "vendor", "label": "Custom label"}]
    assert feature_rows({"swap_rows": foreign, "swap_groups": groups}) == foreign


@pytest.mark.parametrize("value", ["", "../ru", "fr.json", "fr////", "a", "foo-", "EN@extra", "zh_CN/.."])
def test_locale_codes_are_not_filenames(value: str) -> None:
    assert canonical_code(value) is None


def test_catalog_meta_and_duplicate_keys(tmp_path: Path) -> None:
    pack = Catalog("zh-Hant-TW", "繁體中文", {"common.file": "檔案"})
    path = tmp_path / "zh-Hant-TW.json"
    path.write_text(serialize(pack), encoding="utf-8-sig")
    assert read_catalog(path) == pack
    for raw in (
        '{"version": 1, "version": 1}',
        '{"version": 1,"language":"zh-Hant-TW","name":"中文","messages":{"k":"1","k":"2"}}',
        serialize(pack).replace('"version": 1', '"version": true'),
        serialize(pack).replace('"version": 1', '"version": 99'),
        serialize(pack).replace("zh-Hant-TW", "es"),
        serialize(pack).replace("繁體中文", ""),
        '{"version":1,"language":"zh-Hant-TW","name":"中文","messages":[]}',
    ):
        path.write_text(raw, encoding="utf-8")
        with pytest.raises(ValueError):
            read_catalog(path)


@pytest.mark.parametrize(
    "unsafe",
    (
        "{other}",
        "{value.error}",
        "{value[0]}",
        "{value!r}",
        "{value:>4000}",
        "{}",
        "{0}",
        "{",
        "{value}\x00",
        "{value}\ud800",
        "<b>{value}",
        '<a href="other">{value}</a>',
        "",
    ),
)
def test_translation_cannot_inject_format_expressions_or_links(unsafe: str) -> None:
    with pytest.raises(ValueError):
        check_message("Current: {value}", unsafe)


def test_markup_preserves_link_and_allows_named_values_to_move() -> None:
    source = '<a href="{url}">{name}</a><br>{count}'
    check_message(source, '{count}<br><a href="{url}">{name}</a>')
    with pytest.raises(ValueError):
        check_message(source, '<a href="other">{name}</a><br>{count}{url}')
