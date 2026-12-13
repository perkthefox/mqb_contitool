"""Prepare release notes and GitHub Actions outputs from an exact changelog heading."""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Sequence
from pathlib import Path


def changelog_entry(changelog: str, tag: str) -> str:
    version = re.escape(tag.removeprefix("v"))
    # A word boundary would also match 2.3.0-rc1 when releasing 2.3.0.
    heading = rf"^##[ \t]+{version}(?=[ \t]|$)[^\n]*\n"
    entry = re.search(heading + r"(.*?)(?=^##[ \t]|\Z)", changelog, flags=re.MULTILINE | re.DOTALL)
    return entry.group(1).strip() if entry else ""


def previous_tag(tags: Sequence[str], current: str) -> str:
    """On a rerun, a newer tag must not become the left side of the comparison."""
    if current not in tags:
        return ""
    return next((tag for tag in tags[tags.index(current) + 1 :] if tag.startswith("v")), "")


def write_outputs(destination: Path, tag: str, *, has_notes: bool) -> None:
    prerelease = "-" in tag
    suffix = " — Release Candidate" if "-rc" in tag else " — Pre-release" if prerelease else ""
    with destination.open("a", encoding="utf-8") as file:
        file.write(f"has_changelog={str(has_notes).lower()}\n")
        file.write(f"is_prerelease={str(prerelease).lower()}\n")
        file.write(f"make_latest={str(not prerelease).lower()}\n")
        file.write(f"release_name={tag}{suffix}\n")


def main() -> None:
    tag = os.environ["GITHUB_REF_NAME"]
    notes = changelog_entry(Path("CHANGELOG.md").read_text(encoding="utf-8"), tag)
    if notes:
        tags = subprocess.run(
            ["git", "tag", "--sort=-creatordate"], capture_output=True, text=True, check=True
        ).stdout.splitlines()
        previous = previous_tag(tags, tag)
        if previous:
            repo = os.environ["GITHUB_REPOSITORY"]
            notes += f"\n\n[Full changelog](https://github.com/{repo}/compare/{previous}...{tag})"
        Path("release_notes.md").write_text(notes + "\n", encoding="utf-8")
    write_outputs(Path(os.environ["GITHUB_OUTPUT"]), tag, has_notes=bool(notes))


if __name__ == "__main__":
    main()
