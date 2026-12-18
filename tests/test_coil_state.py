"""Replayed diagnostic responses only. No adapter, authorization, or customer data."""

from __future__ import annotations

import struct
from types import SimpleNamespace

import pytest

from contitool.can import fpke, kombi
from contitool.can.transport import UdsNegativeResponse
from contitool.coil_state import (
    CoilProgress,
    confirm_addition,
    confirm_finish,
    valid_key_ids,
    validate_record,
)
from contitool.core.kombi import (
    EEL_KOMBI_0310_IDS,
    get_kombi_sw_profile,
)
from contitool.i18n import tr
from contitool.progress import OperationReporter

OLD = ("00110011", "00220022")
NEW = "00330033"


def poll(ids=OLD, remaining=1, mode=3):
    return {
        "learned_key_ids": list(ids), "learned_keys": len(ids),
        "remaining_keys": remaining, "mode_family": mode,
    }


@pytest.mark.parametrize("ids", [
    ["00000000"], ["FFFFFFFF"], ["ABCDFFFF", "abcdffff"], ["bad"], ["12 34 56"], [None],
])
def test_invalid_lists_never_confirm_an_update(ids):
    assert not valid_key_ids(ids, len(ids))


@pytest.mark.parametrize("observed", [
    poll(),
    poll(OLD, 0),
    poll((*OLD, NEW), 1),
    poll((*OLD, NEW), 0, 1),
    poll((OLD[1], OLD[0], NEW), 0),
    poll((*OLD, OLD[1]), 0),
    poll((OLD[0], "00440044", NEW), 0),
    poll((*OLD, NEW, "00440044"), 0),
    dict(poll(OLD, 0), learned_keys=3),
])
def test_positive_response_cannot_substitute_for_new_slot(observed):
    with pytest.raises(RuntimeError):
        confirm_addition(CoilProgress(OLD, 1), observed)


def test_next_coil_id_can_differ_from_the_registered_key():
    observed = dict(poll((*OLD, NEW), 0, 2), coil_key_id="00440044")
    result = confirm_addition(CoilProgress(OLD, 1), observed)
    assert result == CoilProgress((*OLD, NEW), 0)
    confirm_finish(result, observed)


def test_only_tester_stepped_mode_can_report_family_two_between_keys():
    previous = CoilProgress(OLD, 2)
    observed = poll((*OLD, NEW), 1, 2)
    assert confirm_addition(previous, observed, mode=2).remaining == 1
    with pytest.raises(RuntimeError):
        confirm_addition(previous, observed, mode=5)


@pytest.mark.parametrize("observed", [
    poll(OLD, 0, 3), poll(OLD, 1, 2), poll(OLD[:1], 0, 2), poll((), 0, 2),
    poll((OLD[0], NEW), 0, 2), dict(poll(OLD, 0, 2), learned_keys=3),
])
def test_finish_requires_normal_state_and_the_confirmed_list(observed):
    with pytest.raises(RuntimeError):
        confirm_finish(CoilProgress(OLD, 1), observed)


class Replay:
    via_gateway = False

    def __init__(self):
        self._active_coil_learn_mode = 5
        self._coil_progress = CoilProgress(OLD, 1)
        self.negative = None
        self.attempts = 0
        self.replies = {
            0x02ED: bytes([3, 0, 3, 1, 2, 1, 0, 0, 0, 0]),
            0x02EF: bytes(6),
            0x02E0: bytes(4),
            0x02EE: bytes(10),
            0x02E4: bytes.fromhex(NEW),
            0x02E5: bytes.fromhex(OLD[0]),
            0x02E6: bytes.fromhex(OLD[1]),
        }

    def start_keepalive(self):
        pass

    def request_uds(self, req, expected_sid, **kwargs):
        if req[0] == 0x10:
            return bytes([expected_sid]) + req[1:2]
        if req[0] == 0x2E:
            self.attempts += 1
            if self.negative is not None:
                raise self.negative
            return bytes([expected_sid]) + req[1:3]
        assert req[0] == 0x22
        data = self.replies[int.from_bytes(req[1:3], "big")]
        if isinstance(data, Exception):
            raise data
        return bytes([expected_sid]) + req[1:3] + data


def test_no_success_or_blind_retry_if_positive_response_but_nothing_changed():
    link = Replay()
    logs = []
    with pytest.raises(RuntimeError) as err:
        fpke.fpke_learn_next_key_on_coil(link, reporter=OperationReporter(on_log=logs.append))
    assert str(err.value) == tr("can.coil.addition_unconfirmed")
    assert all(entry.level != "success" for entry in logs)
    with pytest.raises(RuntimeError) as retry:
        fpke.fpke_learn_next_key_on_coil(link)
    assert str(retry.value) == tr("can.coil.check_session")
    assert link.attempts == 1


@pytest.mark.parametrize("did", [0x02E4, 0x02EE, 0x02ED, 0x02E6])
@pytest.mark.parametrize("response", [TimeoutError("private content"), b""])
def test_failed_followup_preserves_original_rejection(did, response):
    link = Replay()
    link.negative = UdsNegativeResponse(0x2E, 0x25, b"\x7f\x2e\x25")
    link.replies[did] = response
    log = []
    with pytest.raises(RuntimeError) as err:
        fpke.fpke_learn_next_key_on_coil(link, reporter=OperationReporter(on_log=log.append))
    assert err.value.__cause__ is link.negative
    assert str(err.value) == tr("can.coil.nrc25_unconfirmed")
    messages = [entry.message for entry in log]
    assert tr("can.coil.nrc25_poll") in messages
    assert all("private content" not in msg and tr("can.fpke.no_chip_detected_coil") not in msg for msg in messages)
    assert link.attempts == 1


def test_short_transponder_status_does_not_identify_a_chip():
    link = Replay()
    link.replies[0x02EE] = b"\xbc\x00"
    result = fpke.fpke_coil_poll_transponder(link)
    assert not result["ok"] and not result["transponder_own_unlisted"]
    assert result["slaves_02ee"] is None


def test_unlisted_current_id_cannot_be_declared_known_by_a_stale_status():
    link = Replay()
    link.replies[0x02EE] = bytes([0xFC]) + bytes(9)
    result = fpke.fpke_coil_poll_transponder(link)
    assert not result["ok"] and not result["transponder_known"]
    assert not result["transponder_own_unlisted"]
    assert tr("can.fpke.known_learned") not in result["summary"]
    link.negative = UdsNegativeResponse(0x2E, 0x25, b"\x7f\x2e\x25")
    with pytest.raises(RuntimeError) as err:
        fpke.fpke_learn_next_key_on_coil(link)
    assert str(err.value) == tr("can.coil.nrc25_unconfirmed")


@pytest.mark.parametrize("did", [0x02ED, 0x02E0])
@pytest.mark.parametrize("reply", [b"", b"\x62\x00\x01" + bytes(10)])
def test_invalid_status_or_echo_stops_finish_before_a_write(monkeypatch, did, reply):
    link = Replay()
    original = link.request_uds

    def request(req, *args, **kwargs):
        if req == b"\x22" + did.to_bytes(2, "big"):
            return reply
        return original(req, *args, **kwargs)

    monkeypatch.setattr(link, "request_uds", request)
    with pytest.raises(RuntimeError) as err:
        fpke._try_exit_learning_via_02e1_02(
            link, bytes(range(16)), sync_channel3=False, reporter=OperationReporter()
        )
    assert str(err.value) == tr("can.coil.invalid_reply", did=f"{did:04X}")
    assert link.attempts == 0


@pytest.mark.parametrize("finish", [fpke.fpke_finish_coil_key_learning, kombi.kombi_finish_coil_key_learning])
def test_clean_nrc25_rejection_allows_retry_and_preserves_list_for_finish(finish):
    link = Replay()
    link.negative = UdsNegativeResponse(0x2E, 0x25, b"\x7f\x2e\x25")
    with pytest.raises(RuntimeError, match="0x25"):
        fpke.fpke_learn_next_key_on_coil(link)
    # Follow-up poll confirmed unchanged progress -> technician can reposition the key and retry 40 01!
    assert not link._coil_attempt_uncertain
    with pytest.raises(RuntimeError, match="0x25"):
        fpke.fpke_learn_next_key_on_coil(link)
    assert link.attempts == 2 and link._coil_progress.ids == OLD
    link.negative = None
    link.replies[0x02ED] = bytes([2, 0, 3, 1, 1, 0, 0, 0, 0, 0])
    link.replies[0x02E5] = bytes.fromhex(NEW)
    with pytest.raises(RuntimeError) as err:
        finish(link)
    assert str(err.value) == tr("can.coil.finish_unconfirmed")
    assert link._coil_progress.ids == OLD


@pytest.mark.parametrize("finish", [fpke.fpke_finish_coil_key_learning, kombi.kombi_finish_coil_key_learning])
def test_lost_finish_ack_does_not_cause_a_second_attempt(finish):
    link = Replay()
    link.negative = TimeoutError("lost confirmation")
    with pytest.raises(TimeoutError):
        finish(link)
    assert link.attempts == 1 and link._coil_attempt_uncertain
    assert link._coil_progress.ids == OLD


def test_8byte_02ee_and_02e4_nrc22_and_cached_learned_02e4_succeed():
    # 1. 6-partner V850E2 Kombi (SW 2220/2210) returns 8 bytes for DID 0x02EE, and real clusters return NRC 0x22 for 0x02E4 when no key is in coil.
    link = Replay()
    link.replies[0x02EE] = bytes(8)
    link.replies[0x02E4] = UdsNegativeResponse(0x22, 0x22, b"\x7f\x22\x22")
    res = fpke.fpke_coil_poll_transponder(link)
    assert res["ok"] is True
    assert res["coil_key_id"] is None
    assert res["slaves_02ee"] is not None
    assert tr("can.fpke.no_chip_detected_coil") in res["summary"]

    # 2. Cached learned key ID in 0x02E4 when chip is lifted off coil (0x02EE == 0x00) must not fail poll["ok"].
    link.replies[0x02E4] = bytes.fromhex(OLD[0])
    res2 = fpke.fpke_coil_poll_transponder(link)
    assert res2["ok"] is True
    assert res2["transponder_known"] is True


def test_stale_trailing_uid_after_learned_count_is_accepted_by_validate_record():
    # After Mode 3 re-learning fewer keys (e.g. 2 -> 1), firmware leaves the old 2nd UID in slot[1] while count=1.
    record = b"".join(bytes.fromhex(key)[::-1] for key in OLD) + b"\xff" * 24 + bytes([1, 1, 0, 0, 0])
    validate_record(record, CoilProgress(OLD[:1], 0))
    # Active slot mismatch or blank record must still be rejected.
    with pytest.raises(RuntimeError) as err:
        validate_record(record, CoilProgress((NEW,), 0))
    assert str(err.value) == tr("can.coil.source_mismatch")


@pytest.mark.parametrize("status", [
    bytes([3, 0, 0, 0, 1]), bytes([3, 0, 0, 0, 1, 0x81, 0, 0, 0, 0]),
    bytes([3, 0, 0, 0, 2, 1, 3, 0, 0, 0]), bytes([3, 0, 0, 0, 8, 1, 0, 0, 0, 0]),
])
def test_contradictory_or_short_status_is_not_a_valid_observation(status):
    link = Replay()
    link.replies[0x02ED] = status
    with pytest.raises(RuntimeError, match="02ED"):
        fpke.fpke_coil_poll_transponder(link)


@pytest.mark.parametrize("finish", [fpke.fpke_finish_coil_key_learning, kombi.kombi_finish_coil_key_learning])
def test_incomplete_finish_keeps_the_last_confirmed_state(finish):
    link = Replay()
    link.replies[0x02ED] = bytes([2, 0, 3, 1, 2, 0, 0, 0, 0, 0])
    link.replies[0x02E6] = TimeoutError()
    logs = []
    with pytest.raises(RuntimeError) as err:
        finish(link, reporter=OperationReporter(on_log=logs.append))
    assert str(err.value) == tr("can.coil.incomplete_list")
    assert link._active_coil_learn_mode == 5
    assert link._coil_progress == CoilProgress(OLD, 1)
    assert not any(entry.level == "success" for entry in logs)


def descriptors(table):
    return b"".join(struct.pack("<HH", i, table[i]) for i in sorted(table))


@pytest.mark.parametrize("part_did", ["F187", "F191"])
def test_identification_change_drops_stale_link_state_without_reclassifying_unknown_panel(part_did):
    link = SimpleNamespace(
        _last_ident_pn="5NA920850B", _last_ident_sw="0310", _kombi_fe30_checked=True,
        _coil_progress=CoilProgress(OLD, 1), _active_coil_learn_mode=5,
    )
    link._kombi_sw_profile = get_kombi_sw_profile("0310", "5NA920850B")
    observed = kombi._get_link_kombi_profile(link, ident=[
        {"did": part_did, "value": "5JA920740B"}, {"did": "F189", "value": "2318"},
    ])
    assert observed == get_kombi_sw_profile("2318", "5JA920740B")
    assert not link._kombi_fe30_checked
    assert link._coil_progress is None and link._active_coil_learn_mode is None


@pytest.mark.parametrize("fault", ["wrong_count", "truncated", "timeout", "wrong_id", "no_error"])
def test_only_publish_a_complete_descriptor_table(monkeypatch, fault):
    profile = get_kombi_sw_profile("0310", "5NA920740B")
    original = profile.copy()
    data = descriptors(EEL_KOMBI_0310_IDS)
    count = 2 if fault == "wrong_count" else len(data) // 4
    header = b"\x62\xfe\x30" + struct.pack(">IH6xI2x", 0x24000, count, 0xFEDC8900)
    link = SimpleNamespace(
        _last_ident_pn="5NA920740B", _last_ident_sw="0310",
        request_uds=lambda *a, **kw: header,
    )
    saved = []

    def read_table(*args, **kwargs):
        if fault == "timeout":
            raise TimeoutError
        if fault == "wrong_id":
            return bytes(2) + data[2:]
        return data[:-3] if fault == "truncated" else data

    monkeypatch.setattr(kombi, "_read_chunked_0x23", read_table)
    monkeypatch.setattr(kombi, "_save_discovered_kombi_layout", lambda *args: saved.append(True))
    kombi._discover_live_kombi_eel_layout(link, profile)
    if fault == "no_error":
        assert saved == [True] and profile["secdata_derived"] is True
        assert profile["ram_eel_phys_table_addr"] == 0xFEDC8900
    else:
        assert profile == original and not saved
