"""Read UTF-8 language packs for the GUI and CLI without importing Qt."""

from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from string import Formatter

SCHEMA_VERSION = 1
BUNDLED_DIR = Path(__file__).resolve().parents[1] / "locales"
BASE_LANGUAGES = ("ru", "en")
PACK_DIRECTORY_ENV = "CONTI_CP_LANG_DIR"
_CODE = re.compile(r"[a-zA-Z]{2,3}(?:[-_][a-zA-Z]{4})?(?:[-_](?:[a-zA-Z]{2}|[0-9]{3}))?")
_FIELD = re.compile(r"[a-z][a-z0-9_]*")
_TAG = re.compile(r"</?[A-Za-z][A-Za-z0-9]*(?:\s+[^<>]*?)?\s*/?>")
_FORMATTER = Formatter()


@dataclass(frozen=True, slots=True)
class Catalog:
    language: str
    name: str
    messages: dict[str, str] = field(repr=False)


@dataclass(slots=True)
class Validation:
    errors: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Library:
    catalogs: dict[str, Catalog]
    problems: dict[Path, list[str]] = field(default_factory=dict)


def user_directory() -> Path:
    """A writable location outside the signed application and the installation tree."""
    override = os.environ.get(PACK_DIRECTORY_ENV, "").strip()
    if override:
        return Path(override).expanduser().resolve()
    if sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support"
    elif sys.platform == "win32":
        root = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    else:
        root = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return root / "ContiTool" / "translations"


def canonical_code(value: str) -> str | None:
    """Normalize language, optional script and optional territory, e.g. zh-Hant-TW."""
    if not _CODE.fullmatch(value):
        return None
    language, *parts = value.replace("_", "-").split("-")
    return "-".join([language.lower(), *(s.title() if len(s) == 4 else s.upper() for s in parts)])


def _unique(items: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def read_catalog(path: Path) -> Catalog:
    """Reject ambiguous files before any of their contents enter the interface."""
    if not path.is_file():
        raise ValueError("expected a regular file")
    if path.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("language pack exceeds 16 MiB")
    obj = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique)
    if not isinstance(obj, dict) or type(obj.get("version")) is not int or obj["version"] != SCHEMA_VERSION:
        raise ValueError(f"expected a JSON object with version {SCHEMA_VERSION}")
    language = obj.get("language")
    if not isinstance(language, str) or not (code := canonical_code(language)):
        raise ValueError("invalid language code")
    if code != canonical_code(path.stem):
        raise ValueError(f"expected filename {code}.json")
    name = obj.get("name")
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 60 or not name.isprintable():
        raise ValueError("expected a short native language name")
    messages = obj.get("messages")
    if not isinstance(messages, dict) or any(not key.isprintable() for key in messages):
        raise ValueError("expected a messages object with printable keys")
    return Catalog(code, name.strip(), messages)


def placeholders(text: str) -> set[str]:
    """Accept plain named values only. Formatting of identifiers belongs in Python."""
    names = set()
    for _, name, spec, conversion in _FORMATTER.parse(text):
        if name is None:
            continue
        if not _FIELD.fullmatch(name) or spec or conversion:
            raise ValueError(f"invalid placeholder {{{name}}}")
        names.add(name)
    return names


def _markup(text: str) -> Counter[str]:
    """Allow emphasis to move. Keep line breaks and link targets intact."""
    tags = Counter(_TAG.findall(text))
    for tag in ("b", "i", "code"):
        if tags.pop(f"<{tag}>", 0) != tags.pop(f"</{tag}>", 0):
            raise ValueError(f"unbalanced <{tag}> tags")
    # <name> in command examples is a localized argument, not an HTML element.
    tags.pop("<name>", None)
    return tags


def check_message(reference: str, text: str) -> None:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("expected non-empty text")
    if "\x00" in text:
        raise ValueError("embedded null character")
    # JSON escape sequences may encode an unpaired UTF-16 surrogate.
    text.encode("utf-8")
    names = placeholders(reference)
    translated = placeholders(text)
    if names != translated:
        missing = sorted(names - translated)
        extra = sorted(translated - names)
        raise ValueError(f"placeholder mismatch (missing {missing}, unexpected {extra})")
    if _markup(reference) != _markup(text):
        raise ValueError("preserve the original markup and link targets")


def validate_catalog(catalog: Catalog, reference: Catalog) -> tuple[Catalog, Validation]:
    """Return a usable subset and diagnostics. Missing or broken messages fall back individually."""
    issues = Validation()
    accepted = {}
    for key, value in catalog.messages.items():
        if key not in reference.messages:
            issues.unknown.append(key)
            continue
        if value == "":
            continue
        try:
            check_message(reference.messages[key], value)
        except ValueError as exc:
            issues.errors.append(f"{key}: {exc}")
        else:
            accepted[key] = value
    issues.missing = sorted(reference.messages.keys() - accepted.keys())
    return Catalog(catalog.language, catalog.name, accepted), issues


def _discover(root: Path, result: Library) -> None:
    try:
        paths = sorted(root.glob("*.json"))
    except OSError as exc:
        result.problems[root] = [str(exc)]
        return
    for path in paths:
        if root == BUNDLED_DIR and path.stem in BASE_LANGUAGES:
            continue
        try:
            candidate = read_catalog(path)
            if candidate.language in result.catalogs:
                raise ValueError(f"language {candidate.language!r} is already installed")
            valid, issues = validate_catalog(candidate, result.catalogs["en"])
            if issues.errors or issues.unknown:
                result.problems[path] = [*issues.errors, *(f"unknown message {key}" for key in issues.unknown)]
            if valid.messages:
                result.catalogs[valid.language] = valid
            else:
                result.problems.setdefault(path, []).append("no usable translations")
        except (OSError, ValueError, RecursionError) as exc:
            result.problems[path] = [str(exc)]


@cache
def _packaged() -> Library:
    """Read packaged resources once. Only user files change while the app runs."""
    sources = {code: read_catalog(BUNDLED_DIR / f"{code}.json") for code in BASE_LANGUAGES}
    result = Library(sources)
    _discover(BUNDLED_DIR, result)
    return result


def bundled() -> dict[str, Catalog]:
    return _packaged().catalogs


def load_library() -> Library:
    """Build a complete snapshot before publishing it to GUI and worker threads."""
    packaged = _packaged()
    result = Library(dict(packaged.catalogs), dict(packaged.problems))
    root = user_directory()
    if root != BUNDLED_DIR:
        _discover(root, result)
    return result


def serialize(catalog: Catalog) -> str:
    """Deterministic output for translators, code review and the built-in template export."""
    data = {
        "version": SCHEMA_VERSION,
        "language": catalog.language,
        "name": catalog.name,
        "messages": dict(sorted(catalog.messages.items())),
    }
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"
