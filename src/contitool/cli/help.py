"""Locale-aware CLI help, without changing argparse or gettext process-wide."""

from __future__ import annotations

import argparse
import sys
from gettext import gettext
from typing import Any, NoReturn

from contitool.i18n import tr


class HelpFormatter(argparse.HelpFormatter):
    def start_section(self, heading: str | None) -> None:
        if heading == gettext("positional arguments"):
            heading = tr("cli.help.commands")
        elif heading == gettext("options"):
            heading = tr("cli.help.options")
        super().start_section(heading)

    def add_usage(self, usage, actions, groups, prefix=None) -> None:
        if prefix is None:
            prefix = tr("cli.help.usage") + ": "
        super().add_usage(usage, actions, groups, prefix)


class ArgumentParser(argparse.ArgumentParser):
    """Subparsers inherit this class and keep their own translated help action."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        show_help = kwargs.pop("add_help", True)
        kwargs.setdefault("formatter_class", HelpFormatter)
        super().__init__(*args, **kwargs, add_help=False)
        if show_help:
            self.add_argument("-h", "--help", action="help", help=tr("cli.help.show"))

    def add_argument(self, *args: Any, **kwargs: Any) -> argparse.Action:
        # A percent sign in a translation is literal, never an argparse format expression.
        if "help" in kwargs and kwargs["help"] is not None:
            kwargs["help"] = kwargs["help"].replace("%", "%%")
        return super().add_argument(*args, **kwargs)

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: {tr('cli.help.error')}: {message}\n")
