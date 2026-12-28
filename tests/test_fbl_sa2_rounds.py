"""The FBL's SA2 loop count comes from the ECU's own CodeFlash: 11 on most gateways, 12 on 3Q0907530D HW 621."""

from __future__ import annotations

import pytest

from contitool.can import workflows
from contitool.can.payloads import FBL_SA2_SCRIPT_OFFSET, fbl_sa2, fbl_sa2_rounds, fbl_sa2_rounds_by_sw

_CLEAR = bytes.fromhex("814a0a8400000001871edc6f41")
_SET = bytes.fromhex("814a07871edc6f416b059300000001")


def _boot(rounds: int) -> bytes:
    script = _CLEAR * 2 + _SET + _CLEAR * 4 + _SET + bytes([0x68, rounds]) + bytes.fromhex("84803614234a058704000200494c")
    return (b"\xff" * FBL_SA2_SCRIPT_OFFSET + script).ljust(0xC200, b"\xff")


def _run_script(code: bytes, seed: int) -> int:
    """Independent SA2 interpreter: the script itself is the reference for fbl_sa2()."""
    r, carry, i, loop = seed, 0, 0, [0, 0]
    while True:
        op, arg = code[i], int.from_bytes(code[i + 1 : i + 5], "big")
        if op == 0x81:
            carry = r >> 31
            r, i = ((r << 1) | carry) & 0xFFFFFFFF, i + 1
        elif op == 0x84:
            carry, r, i = int(r < arg), (r - arg) & 0xFFFFFFFF, i + 5
        elif op == 0x87:
            r, i = r ^ arg, i + 5
        elif op == 0x93:
            carry, r, i = (r + arg) >> 32, (r + arg) & 0xFFFFFFFF, i + 5
        elif op == 0x4A:
            i += 2 + (0 if carry else code[i + 1])
        elif op == 0x6B:
            i += 2 + code[i + 1]
        elif op == 0x68:
            loop, i = [i + 2, code[i + 1]], i + 2
        elif op == 0x49:
            loop[1] -= 1
            i = loop[0] if loop[1] else i + 1
        else:
            assert op == 0x4C
            return r


@pytest.mark.parametrize("rounds", [11, 12])
def test_key_matches_the_units_own_script(rounds: int) -> None:
    boot = _boot(rounds)
    assert fbl_sa2_rounds(boot) == rounds
    for seed in (0x00000001, 0x04E1B341, 0x12345678, 0x7CF1DE2B, 0xDEADBEEF, 0xFFFFFFFF):
        assert fbl_sa2(seed, rounds) == _run_script(boot[FBL_SA2_SCRIPT_OFFSET:], seed)


def test_logged_seeds() -> None:
    assert fbl_sa2(0x7CF1DE2B) == 0x1A5F1697  # accepted by a 3Q0907530E
    assert fbl_sa2(0x04E1B341, 11) == 0x1C701CA4  # refused by a 3Q0907530D HW 621 with 7F 27 35
    assert fbl_sa2(0x04E1B341, 12) == 0x983A0A81


def test_unknown_or_missing_script_gives_no_count() -> None:
    changed = bytearray(_boot(12))
    changed[FBL_SA2_SCRIPT_OFFSET + 9] ^= 1
    for image in (None, b"", b"\xff" * 0xC200, bytes(changed), _boot(12)[: FBL_SA2_SCRIPT_OFFSET + 40], _boot(0)):
        assert fbl_sa2_rounds(image) is None


@pytest.mark.parametrize(("rounds", "key"), [(None, 0x1C701CA4), (12, 0x983A0A81)])
def test_programming_sends_the_key_for_the_given_count(monkeypatch, rounds: int | None, key: int) -> None:
    class _Stop(Exception):
        pass

    class _Link:
        def request_uds(self, req: bytes, expected_sid: int | None = None, **_kw) -> bytes:
            assert req == b"\x27\x12" + key.to_bytes(4, "big")
            raise _Stop

    monkeypatch.setattr(workflows, "_enter_fbl_uds_programming", lambda *_a, **_kw: None)
    monkeypatch.setattr(workflows, "_fbl_seed", lambda *_a, **_kw: bytes.fromhex("671104e1b341"))
    with pytest.raises(_Stop):
        workflows._program_application_uds(_Link(), b"\x00" * workflows.APP_SIZE, sa2_rounds=rounds)  # type: ignore[arg-type]


def test_restore_takes_the_count_from_the_backup(monkeypatch, tmp_path) -> None:
    import contextlib

    seen: dict[str, object] = {}
    monkeypatch.setattr(workflows, "app_crc", lambda _app: (0, 0))
    monkeypatch.setattr(workflows, "split_cflash_or_app", lambda raw: (raw[:0xC200], bytearray(raw[0xC200:])))
    monkeypatch.setattr(workflows, "J533CanLink", lambda *_a, **_kw: contextlib.nullcontext(object()))
    monkeypatch.setattr(workflows, "_probe_app_or_fbl", lambda *_a, **_kw: None)
    monkeypatch.setattr(workflows, "_program_application_uds", lambda *_a, **kw: seen.update(kw) or {})
    workflows._restore_app_over_uds("fake", _boot(12) + b"\x00" * 64, "slcan", tmp_path, workflows.NULL_REPORTER)
    assert seen["sa2_rounds"] == 12


def test_count_assumed_from_the_software_version() -> None:
    assert fbl_sa2_rounds_by_sw("6383") == 12
    for sw in ("5463", "5388", "", "6", "63A3"):
        assert fbl_sa2_rounds_by_sw(sw) == 11


def test_shifted_script_offset_in_boot_area_is_found() -> None:
    script = _CLEAR * 2 + _SET + _CLEAR * 4 + _SET + bytes([0x68, 12]) + bytes.fromhex("84803614234a058704000200494c")
    shifted = (b"\xff" * (FBL_SA2_SCRIPT_OFFSET + 0x40) + script).ljust(0xC200, b"\xff")
    assert fbl_sa2_rounds(shifted) == 12
    # Two matching scripts in boot area is ambiguous -> refused
    ambiguous = bytearray(shifted)
    ambiguous[0x9000 : 0x9000 + len(script)] = script
    assert fbl_sa2_rounds(bytes(ambiguous)) is None


@pytest.mark.parametrize(("initial", "expected_alt"), [(11, 12), (12, 11)])
def test_guessed_rounds_retry_alternate_count_on_invalid_key(
    monkeypatch: pytest.MonkeyPatch, initial: int, expected_alt: int
) -> None:
    from contitool.can.transport import UdsNegativeResponse

    class _Stop(Exception):
        pass

    sent_keys: list[int] = []
    seed = 0x04E1B341

    class _Link:
        def request_uds(self, req: bytes, expected_sid: int | None = None, **_kw) -> bytes:
            if req[:2] == b"\x27\x12":
                key = int.from_bytes(req[2:6], "big")
                sent_keys.append(key)
                if key == fbl_sa2(seed, initial):
                    raise UdsNegativeResponse(0x27, 0x35, b"\x7f\x27\x35")
                assert key == fbl_sa2(seed, expected_alt)
                return b"\x67\x12"
            raise _Stop

    monkeypatch.setattr(workflows, "_enter_fbl_uds_programming", lambda *_a, **_kw: None)
    monkeypatch.setattr(workflows, "_fbl_seed", lambda *_a, **_kw: b"\x67\x11" + seed.to_bytes(4, "big"))

    # Without allow_sa2_round_retry (proven from CodeFlash), 7F 27 35 propagates immediately
    with pytest.raises(UdsNegativeResponse):
        workflows._program_application_uds(
            _Link(), b"\x00" * workflows.APP_SIZE, sa2_rounds=initial, allow_sa2_round_retry=False  # type: ignore[arg-type]
        )
    assert sent_keys == [fbl_sa2(seed, initial)]

    # With allow_sa2_round_retry (heuristic / missing boot area), tries the alternate count and proceeds
    sent_keys.clear()
    with pytest.raises(_Stop):
        workflows._program_application_uds(
            _Link(), b"\x00" * workflows.APP_SIZE, sa2_rounds=initial, allow_sa2_round_retry=True  # type: ignore[arg-type]
        )
    assert sent_keys == [fbl_sa2(seed, initial), fbl_sa2(seed, expected_alt)]
