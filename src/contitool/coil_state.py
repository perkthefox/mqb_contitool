"""Verify the cluster's existing observations without sending requests to the vehicle."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from contitool.i18n import tr


@dataclass(frozen=True, slots=True)
class CoilProgress:
    """Last complete list confirmed during this learning session."""

    ids: tuple[str, ...]
    remaining: int


def valid_key_ids(ids: Sequence[str], learned: int) -> bool:
    if type(learned) is not int or not 0 <= learned <= 8 or not isinstance(ids, (tuple, list)):
        return False
    if len(ids) != learned:
        return False
    seen: set[str] = set()
    for key in ids:
        if not isinstance(key, str) or not re.fullmatch(r"[a-fA-F0-9]{8}", key):
            return False
        key = key.upper()
        if key in ("00000000", "FFFFFFFF") or key in seen:
            return False
        seen.add(key)
    return True


def key_slot_states(ids: Sequence[str | None], learned: int, allowed: int) -> tuple[str, ...]:
    """Classify display slots in place, keeping holes and repeated IDs visible."""
    if not isinstance(ids, (tuple, list)):
        return ()
    counts_ok = (
        type(learned) is int and type(allowed) is int
        and 0 <= learned <= allowed <= 8 and learned <= len(ids) <= 8
    )
    normalized = [value.upper() if isinstance(value, str) else value for value in ids[:8]]
    states = []
    for position, key in enumerate(normalized):
        if not counts_ok:
            states.append("invalid")
        elif key in (None, "", "00000000", "FFFFFFFF"):
            states.append("invalid" if position < learned else "empty")
        elif not isinstance(key, str) or not valid_key_ids([key], 1) or normalized.count(key) != 1:
            states.append("invalid")
        else:
            states.append("active" if position < learned else "outside_learned_count")
    return tuple(states)


def checked_progress(poll: dict[str, Any]) -> CoilProgress:
    ids = poll.get("learned_key_ids")
    learned = poll.get("learned_keys")
    remaining = poll.get("remaining_keys")
    if (
        not valid_key_ids(ids, learned)
        or type(remaining) is not int
        or not 0 <= remaining <= 8 - learned
    ):
        if poll.get("key_ids_kl15_off") and type(learned) is int and learned > 0:
            raise RuntimeError(tr("can.coil.key_ids_kl15_off"))
        raise RuntimeError(tr("can.coil.incomplete_list"))
    return CoilProgress(tuple(key.upper() for key in ids), remaining)


def validate_record(record: bytes | bytearray, before: CoilProgress | None) -> None:
    """Refuse to replace a blank/corrupt record or one whose active learned keys disagree with live UDS."""
    if len(record) != 37 or bytes(record) in (bytes(37), b"\xff" * 37, b"\xaa" * 37):
        raise RuntimeError(tr("can.coil.source_mismatch"))
    count = record[0x21] & 0x0F
    slots = [record[start : start + 4][::-1].hex().upper() for start in range(0, 32, 4)]
    # Firmware only uses slots[:count]; trailing slots[count:] often retain old UIDs after Mode 3 re-learning fewer keys.
    if not valid_key_ids(slots[:count], count) or (before is not None and tuple(slots[:count]) != before.ids):
        raise RuntimeError(tr("can.coil.source_mismatch"))


def validate_additive_source(
    poll: dict[str, Any],
    record: bytes | bytearray,
    existing_key_display_ids: Sequence[str] | None,
) -> None:
    """Require live UDS and live EEL 0x0067 active key IDs to agree before opening additive mode."""
    del existing_key_display_ids  # Live 02E5.. + live EEL 0x0067 + live EEL 0x0068 CRCs are authoritative; an older open dump must not block learning.
    before = checked_progress(poll)
    if poll.get("mode_family") not in (2, 3):
        raise RuntimeError(tr("can.kombi.additive_already_active"))
    validate_record(record, before)


def confirm_additive(
    link: Any, pre_poll: dict[str, Any], poll: dict[str, Any], target_allowed: int
) -> None:
    before = checked_progress(pre_poll)
    after = checked_progress(poll)
    if (
        poll.get("mode_family") != 3
        or after.ids != before.ids
        or not after.remaining
        or len(after.ids) + after.remaining != target_allowed
    ):
        raise RuntimeError(tr("can.coil.preparation_unconfirmed"))
    link._coil_progress = after
    link._coil_attempt_uncertain = False


def confirm_addition(previous: CoilProgress | None, poll: dict[str, Any], *, mode: int = 5) -> CoilProgress:
    """The ID in the coil may already be the next key. Compare the registered slots."""
    after = checked_progress(poll)
    # A tester-stepped session can return to mode 2 between keys. Additive
    # mode must remain in the learning family while there are free slots.
    valid_modes = (3,) if after.remaining and mode != 2 else (2, 3)
    if (
        previous is None
        or not previous.remaining
        or after.remaining != previous.remaining - 1
        or len(after.ids) != len(previous.ids) + 1
        or after.ids[:-1] != previous.ids
        or poll.get("mode_family") not in valid_modes
    ):
        raise RuntimeError(tr("can.coil.addition_unconfirmed"))
    return after


def confirm_open(poll: dict[str, Any], target: int, *, first_registered: bool) -> CoilProgress:
    progress = checked_progress(poll)
    if (
        len(progress.ids) != int(first_registered)
        or len(progress.ids) + progress.remaining != target
        or poll.get("mode_family") not in (2, 3)
    ):
        raise RuntimeError(tr("can.coil.preparation_unconfirmed"))
    return progress


def check_finish_list(previous: CoilProgress | None, poll: dict[str, Any]) -> None:
    after = checked_progress(poll)
    if not after.ids or (previous is not None and after.ids != previous.ids):
        raise RuntimeError(tr("can.coil.finish_unconfirmed"))


def confirm_finish(previous: CoilProgress | None, poll: dict[str, Any]) -> None:
    check_finish_list(previous, poll)
    if poll.get("mode_family") != 2 or poll["remaining_keys"] != 0:
        raise RuntimeError(tr("can.coil.finish_unconfirmed"))
