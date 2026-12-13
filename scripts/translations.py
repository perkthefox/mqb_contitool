"""Run the translation tools from a source checkout or the standalone translation kit."""

from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from contitool.localization.__main__ import main as manage_translations

    return manage_translations()


if __name__ == "__main__":
    raise SystemExit(main())
