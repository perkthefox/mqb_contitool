"""Compatibility with the supported adapter call signatures."""

from __future__ import annotations

import inspect
from collections.abc import Callable
from typing import Any


def call_ars4b(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Forward gateway routing kwargs to `can_ars4b_*` when `fn` accepts them."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        params = {}
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if not has_varkw and params:
        for opt_k in (
            "via_gateway",
            "gateway_bridge",
            "gateway_channel",
            "swap_groups",
            "odx_container",
            "db51_block",
            "via_vfbl",
            "unlock_odx_bytes",
            "unlock_first",
        ):
            if opt_k in kwargs and opt_k not in params:
                kwargs.pop(opt_k)
    return fn(*args, **kwargs)
