"""Runtime language selection shared by the GUI, CLI and background reports."""

from __future__ import annotations

import locale
import os
import re
import types
import weakref
from collections.abc import Callable
from functools import cache
from pathlib import Path

from contitool.localization.catalog import (
    Library,
    bundled,
    canonical_code,
    load_library,
    user_directory,
)

_LANG = "ru"
_LIBRARY: Library | None = None
_LISTENERS: list[Callable[[str], None] | weakref.WeakMethod] = []
_ALIASES = {
    "rus": "ru", "russian": "ru", "р": "ru", "ру": "ru", "рус": "ru", "русский": "ru", "1": "ru",
    "eng": "en", "english": "en", "англ": "en", "2": "en",
    "tur": "tr", "turkish": "tr", "türkçe": "tr",
    "zho": "zh", "chinese": "zh", "中文": "zh", "简体中文": "zh",
}


def _library() -> Library:
    global _LIBRARY
    if _LIBRARY is None:
        _LIBRARY = load_library()
    return _LIBRARY


def available_languages() -> dict[str, str]:
    """Installed codes and native display names. Built-ins appear first."""
    return {code: catalog.name for code, catalog in _library().catalogs.items()}


def language_coverage(code: str) -> tuple[int, int]:
    """Translated messages in this pack and total English reference messages."""
    catalogs = _library().catalogs
    return len(catalogs[code].messages), len(catalogs["en"].messages)


def language_directory() -> Path:
    return user_directory()


def language_problems() -> dict[Path, list[str]]:
    return {path: list(errors) for path, errors in _library().problems.items()}


def normalize_lang_code(raw: str | None) -> str | None:
    if not raw:
        return None
    value = raw.strip().lower()
    value = _ALIASES.get(value, value)
    code = canonical_code(value)
    if not code:
        return None
    available = _library().catalogs
    while True:
        if code in available:
            return code
        if "-" not in code:
            return None
        code = code.rsplit("-", 1)[0]


def _notify() -> None:
    # Widgets can be created or destroyed by a callback. Retain newly added subscriptions.
    for entry in tuple(_LISTENERS):
        if entry not in _LISTENERS:
            continue
        callback = entry() if isinstance(entry, weakref.WeakMethod) else entry
        if callback is not None:
            try:
                callback(_LANG)
                continue
            except RuntimeError:
                # The native Qt object may already have been deleted.
                pass
        if entry in _LISTENERS:
            _LISTENERS.remove(entry)


def reload_languages() -> dict[str, str]:
    """Rescan user packs and refresh the current language, including edits to the same file."""
    global _LIBRARY, _LANG
    _LIBRARY = load_library()
    _LANG = normalize_lang_code(_LANG) or "en"
    _notify()
    return available_languages()


def set_lang(lang: str) -> str:
    global _LANG
    code = normalize_lang_code(lang)
    if not code:
        raise ValueError(f"Unsupported language / Неподдерживаемый язык: {lang!r} ({', '.join(available_languages())})")
    if code != _LANG:
        _LANG = code
        _notify()
    return code


def get_lang() -> str:
    return _LANG


def _lookup(key: str, language: str) -> str:
    catalogs = _library().catalogs
    while True:
        catalog = catalogs.get(language)
        if catalog is not None and key in catalog.messages:
            return catalog.messages[key]
        if "-" not in language:
            break
        language = language.rsplit("-", 1)[0]
    return catalogs["en"].messages.get(key, key)


def grouped_number(value: int) -> str:
    """Preserve grouping of decimal sizes in translated prose without touching protocol values."""
    language = get_lang().split("-", 1)[0]
    separator = {"ru": " ", "tr": "."}.get(language, ",")
    return f"{value:,}".replace(",", separator)


def source_text(key: str, language: str) -> str:
    """Read an explicit language for a field in a bilingual data record."""
    return bundled()[language].messages[key]


class _FormattedLabel(str):
    """Keep the original message alongside a formatted label in a bilingual data record.

    Records have a public pair of plain text columns. A rendered value such as "ECU
    0x11" cannot be mapped back to its template after a language switch. Retain the
    arguments on that record only, without an unbounded cache of device data.
    """

    key: str
    fields: dict[str, object]


def source_pair(key: str, /, **fields: object) -> tuple[str, str]:
    """Preserve both source strings where an exported record carries RU and EN fields."""
    catalogs = bundled()
    ru = catalogs["ru"].messages[key]
    en = catalogs["en"].messages[key]
    if fields:
        label = _FormattedLabel(en.format_map(fields))
        label.key = key
        label.fields = fields
        return ru.format_map(fields), label
    return ru, en


@cache
def _pair_keys() -> dict[tuple[str, str], str]:
    # Only needed for third-party locales and legacy data tables with two string columns.
    keys = {}
    for key in bundled()["en"].messages:
        keys.setdefault(source_pair(key), key)
    return keys


def localized(ru: str, en: str) -> str:
    """Resolve a bilingual label from a data record, including legacy reports."""
    language = _LANG
    if language == "ru":
        return ru
    if language == "en":
        return en
    if not isinstance(ru, str) or not isinstance(en, str):
        return en
    if isinstance(en, _FormattedLabel):
        return _lookup(en.key, language).format_map(en.fields)
    key = _pair_keys().get((ru, en))
    return _lookup(key, language) if key else en


def tr(ru: str, en: str | None = None, **fields: object) -> str:
    """Translate a message key and its named values, or a legacy Russian/English pair.

    Keep both original parameter names for callers using tr(ru=..., en=...).
    Without the second argument, the first is a catalog key.
    """
    if en is not None:
        return localized(ru, en)
    text = _lookup(ru, _LANG)
    return text.format_map(fields) if fields else text


def subscribe_lang_change(callback: Callable[[str], None]) -> Callable[[], None]:
    """Register a callback invoked whenever the current language or its catalog changes."""
    entry: Callable[[str], None] | weakref.WeakMethod = (
        weakref.WeakMethod(callback) if isinstance(callback, types.MethodType) else callback
    )
    _LISTENERS.append(entry)

    def unsubscribe() -> None:
        if entry in _LISTENERS:
            _LISTENERS.remove(entry)

    return unsubscribe


def lang_from_locale(locale_name: str | None) -> str:
    """Match the most specific installed locale, with English as the final fallback."""
    raw = re.split(r"[.\s@]", (locale_name or "").strip(), maxsplit=1)[0]
    candidate = normalize_lang_code(raw)
    if candidate:
        return candidate
    return normalize_lang_code(re.split(r"[-_]", raw, maxsplit=1)[0]) or "en"


def detect_system_lang(locale_name: str | None = None) -> str:
    if locale_name is not None:
        return lang_from_locale(locale_name)
    env_override = normalize_lang_code(os.environ.get("CONTI_CP_LANG"))
    if env_override:
        return env_override
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        val = (os.environ.get(var) or "").strip()
        if val and val.lower() not in ("c", "posix", "c.utf-8", "c.utf8"):
            return lang_from_locale(val)
    try:
        loc_code, _ = locale.getlocale()
    except ValueError:
        loc_code = None
    return lang_from_locale(loc_code)


def detect_early_cli_lang(argv: list[str]) -> str | None:
    """Apply the language before argparse builds translated help."""
    for i, tok in enumerate(argv):
        if tok in ("-l", "--lang") and i + 1 < len(argv):
            got = normalize_lang_code(argv[i + 1])
        elif tok.startswith("--lang="):
            got = normalize_lang_code(tok.split("=", 1)[1])
        elif tok.startswith("-l") and not tok.startswith("--"):
            got = normalize_lang_code(tok[2:])
        else:
            continue
        if got:
            return got
    return normalize_lang_code(os.environ.get("CONTI_CP_LANG"))
