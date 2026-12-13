"""Bindings shared by the independent CAN panel and modal cluster tools."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class ClusterServices:
    """Resolve the current callbacks at command time, before starting any worker."""

    active_link: Callable[..., Any]
    open_link: Callable[..., Any]
    ensure_ready: Callable[..., bool]
    run_dialog: Callable[..., int]
    validate: Callable[..., Any]
    finish: Callable[..., Any]
