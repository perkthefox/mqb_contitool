"""Offline language-pack tools. Run with python -m contitool.localization."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from contitool.localization.catalog import (
    BUNDLED_DIR,
    Catalog,
    bundled,
    canonical_code,
    load_library,
    read_catalog,
    serialize,
    user_directory,
    validate_catalog,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="contitool-i18n", description="Manage ContiTool JSON translations offline."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="Show installed languages, coverage and file errors.")
    commands.add_parser("path", help="Print the user translations folder.")
    create = commands.add_parser("create", help="Start a new pack. Empty translations fall back to English.")
    create.add_argument("language", help="Language code, e.g. fr or pt-BR.")
    create.add_argument("--name", required=True, help="Name in the language itself, e.g. Français.")
    create.add_argument(
        "--scope",
        action="append",
        metavar="PREFIX",
        help="Limit to a section, e.g. common or ui.start. Can be repeated.",
    )
    create.add_argument(
        "--base", choices=("empty", "en", "ru"), default="empty", help="Fill entries from a catalog."
    )
    create.add_argument("--output", type=Path, default=Path.cwd(), metavar="DIR", help="Destination directory.")
    check = commands.add_parser("check", help="Check JSON, entries, placeholders and markup.")
    check.add_argument("files", nargs="*", type=Path, help="Packs to validate. Defaults to all bundled files.")
    check.add_argument("--strict", action="store_true", help="Also fail on missing or untranslated messages.")
    check.add_argument("--missing", action="store_true", help="List every untranslated key.")
    sync = commands.add_parser("sync", help="Copy a pack to a new directory, adding empty entries for new keys.")
    sync.add_argument("file", type=Path)
    sync.add_argument("--output", type=Path, required=True, metavar="DIR", help="A separate output directory.")
    return parser


def _write_new(pack: Catalog, directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{pack.language}.json"
    with path.open("x", encoding="utf-8", newline="\n") as dest:
        dest.write(serialize(pack))
    print(path)


def _create(args: argparse.Namespace) -> None:
    code = canonical_code(args.language)
    if not code or code in bundled():
        raise ValueError("use a new language code, e.g. fr, pt-BR or zh-Hant")
    name = args.name.strip()
    if not 1 <= len(name) <= 60 or not name.isprintable():
        raise ValueError("expected a short native language name")
    if args.base == "empty":
        messages = dict.fromkeys(bundled()["en"].messages, "")
    else:
        messages = bundled()[args.base].messages
    if args.scope:
        selected = {}
        for prefix in args.scope:
            subset = {k: v for k, v in messages.items() if k.startswith(prefix.rstrip(".") + ".")}
            if not subset:
                raise ValueError(f"unknown section: {prefix}")
            selected.update(subset)
        messages = selected
    _write_new(Catalog(code, name, messages), args.output)


def _sync(path: Path, directory: Path) -> None:
    original = read_catalog(path)
    reference = bundled()["en"]
    _, issues = validate_catalog(original, reference)
    if issues.errors:
        raise ValueError("\n".join(issues.errors))
    messages = {key: original.messages.get(key, "") for key in reference.messages}
    _write_new(Catalog(original.language, original.name, messages), directory)
    print(f"{len(issues.missing)} untranslated, {len(issues.unknown)} obsolete. The original is unchanged.")
    for key in issues.unknown:
        print(f"  obsolete: {key}")


def _check(args: argparse.Namespace) -> int:
    paths = args.files or sorted(BUNDLED_DIR.glob("*.json"))
    reference = bundled()["en"]
    failed = False
    for path in paths:
        try:
            pack = read_catalog(path)
        except (OSError, ValueError, RecursionError) as exc:
            print(f"{path}: {exc}", file=sys.stderr)
            failed = True
            continue
        usable, issues = validate_catalog(pack, reference)
        print(
            f"{path.name}: {len(usable.messages)}/{len(reference.messages)} translated, "
            f"{len(issues.missing)} missing, {len(issues.unknown)} unknown, {len(issues.errors)} invalid"
        )
        for error in issues.errors:
            print(f"  {error}", file=sys.stderr)
        for key in issues.unknown:
            print(f"  unknown: {key}", file=sys.stderr)
        if args.missing:
            for key in issues.missing:
                print(f"  missing: {key}")
        if issues.errors or issues.unknown or (args.strict and issues.missing):
            failed = True
    return int(failed)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "path":
            print(user_directory())
        elif args.command == "list":
            library = load_library()
            total = len(library.catalogs["en"].messages)
            for code, pack in library.catalogs.items():
                print(f"{code}\t{pack.name}\t{len(pack.messages)}/{total}")
            for path, problems in library.problems.items():
                for problem in problems:
                    print(f"{path}: {problem}", file=sys.stderr)
            return int(bool(library.problems))
        elif args.command == "create":
            _create(args)
        elif args.command == "check":
            return _check(args)
        elif args.command == "sync":
            _sync(args.file, args.output)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"contitool-i18n: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
