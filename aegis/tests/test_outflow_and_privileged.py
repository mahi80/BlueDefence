"""Outflow guard, outflow circuit breaker, privileged-identity guard — what fires, and what must not."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from aegis.agents.orchestrator import treasury
from aegis.agents.orchestrator.privileged import is_privileged_event, privileged_chain
from aegis.agents.orchestrator.treasury import BOOK, is_treasury_outflow, treasury_outflow_chain
from aegis.agents.response.breaker import OutflowBreaker
from aegis.agents.shared.evidence_chain import RecommendedAction


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    BOOK.reset()
    for k in ("AEGIS_HIGH_VALUE_INR", "AEGIS_OUTFLOW_BURST_N", "AEGIS_OUTFLOW_WINDOW_S", "AEGIS_TREASURY_ACCOUNTS",
              "AEGIS_OUTFLOW_MAX_FUTURE_SKEW_S", "AEGIS_OUTFLOW_MAX_SENDERS", "AEGIS_OUTFLOW_SPLIT_FLOOR_INR",
              "AEGIS_PRIVILEGED_USERS", "AEGIS_PRIVILEGED_HOSTS", "AEGIS_CROWN_JEWELS"):
        monkeypatch.delenv(k, raising=False)
    yield
    BOOK.reset()


def _txn(i, amount=4e9, *, sender="ACC-TREASURY-NOSTRO-01", new=True, minute=0, user="svc_payments_signer"):
    return {"id": f"T{i}", "source": "Core Banking (txn stream)", "rail": "SWIFT", "amount_inr": amount,
            "user_id": user, "sender_account": sender, "beneficiary_account": f"ACC-NEW-{i}", "new_beneficiary": new,
            "sender_geo": "IN", "beneficiary_geo": "HK", "timestamp": f"2026-10-29T20:{minute:02d}:00+00:00"}


# ---- outflow guard -------------------------------------------------------

def test_small_or_known_beneficiary_transfers_stay_with_the_transaction_specialist():
    assert not is_treasury_outflow(_txn(1, amount=5e6))                 # under INR 1 crore
    assert not is_treasury_outflow(_txn(2, new=False))                  # routine payment to a known payee
    assert not is_treasury_outflow({"id": "x", "source": "Okta"})


def test_unknown_beneficiary_fails_closed():
    a = _txn(1)
    del a["new_beneficiary"]                                            # no flag: the register decides, unknown = new
    assert is_treasury_outflow(a)


def test_single_large_transfer_is_held_for_a_human_and_burst_becomes_a_drain():
    c1 = treasury_outflow_chain(_txn(1, minute=5))
    assert (c1.investigated_by, c1.verdict, c1.confidence) == ("treasury", "suspicious", 0.85)
    assert [(a.action_type, a.requires_hitl) for a in c1.recommended_actions][0] == ("hold", True)
    assert not c1.metadata.get("outflow_breaker")
    treasury_outflow_chain(_txn(2, minute=6))
    c3 = treasury_outflow_chain(_txn(3, minute=7))
    assert (c3.verdict, c3.confidence) == ("malicious", 0.95)
    assert c3.metadata["outflow_breaker"] is True and c3.metadata["treasury"]["count"] == 3
    hold = c3.recommended_actions[0]
    assert (hold.action_type, hold.target, hold.requires_hitl) == ("hold", "outbound:ACC-TREASURY-NOSTRO-01", False)


def test_burst_window_and_dedup():
    treasury_outflow_chain(_txn(1, minute=0))
    treasury_outflow_chain(_txn(1, minute=0))                            # same transaction replayed: counted once
    c = treasury_outflow_chain(_txn(2, minute=59))                        # 59 min later: outside the 30-min window
    assert c.metadata["treasury"]["count"] == 1 and not c.metadata.get("outflow_breaker")


def test_customer_account_large_new_payee_is_suspicious_not_treasury():
    c = treasury_outflow_chain(_txn(1, sender="ACC-CUST-889", user="u_123"))
    assert (c.verdict, c.confidence) == ("suspicious", 0.75) and c.metadata["treasury"]["treasury_sender"] is False


def _at_epoch(i, ts, *, sender="ACC-TREASURY-NOSTRO-01"):
    from datetime import datetime, timezone
    stamp = datetime.fromtimestamp(ts, timezone.utc).isoformat()
    return _txn(i, minute=0, sender=sender) | {"timestamp": stamp}


def test_out_of_order_event_is_quarantined_and_cannot_create_false_burst():
    first = treasury_outflow_chain(_at_epoch(1, 1_000_000))
    late = treasury_outflow_chain(_at_epoch(2, 991_000))
    third = treasury_outflow_chain(_at_epoch(3, 1_000_001))
    assert first.verdict == "suspicious"
    assert late.metadata["treasury"]["timestamp_valid"] is False
    assert third.verdict == "suspicious"
    assert not third.metadata.get("outflow_breaker")
    assert third.metadata["treasury"]["count"] == 2


def test_replay_after_window_expiry_does_not_reenter_burst_ledger():
    a = _at_epoch(1, 1_000_000)
    b = _at_epoch(2, 1_000_100)
    c = _at_epoch(3, 1_010_000)
    treasury_outflow_chain(a)
    treasury_outflow_chain(b)
    latest = treasury_outflow_chain(c)
    replay_a = treasury_outflow_chain(a)
    replay_b = treasury_outflow_chain(b)
    assert latest.verdict == "suspicious"
    assert not latest.metadata.get("outflow_breaker")
    assert replay_a.metadata["treasury"]["timestamp_valid"] is False
    assert replay_b.metadata["treasury"]["timestamp_valid"] is False


def test_missing_timestamp_is_not_replaced_with_wall_clock():
    event = _txn(1)
    event.pop("timestamp")
    assert is_treasury_outflow(event)  # candidate is routed to explicit timestamp quarantine
    chain = treasury_outflow_chain(event)
    assert chain.metadata["treasury"]["timestamp_valid"] is False
    assert not chain.metadata["treasury"]["burst"]


def test_events_24_hours_apart_do_not_form_a_burst():
    first = treasury_outflow_chain(_at_epoch(1, 1_000_000))
    second = treasury_outflow_chain(_at_epoch(2, 1_086_400))
    third = treasury_outflow_chain(_at_epoch(3, 1_172_800))
    assert all(c.verdict == "suspicious" for c in (first, second, third))
    assert all(not c.metadata.get("outflow_breaker") for c in (first, second, third))
    assert third.metadata["treasury"]["count"] == 1


def test_quarantined_stale_payment_is_human_held_and_never_breaker_eligible():
    treasury_outflow_chain(_at_epoch(1, 1_000_000))
    late = treasury_outflow_chain(_at_epoch(2, 991_000))
    meta = late.metadata["treasury"]
    assert (late.verdict, late.confidence) == ("suspicious", 0.85)
    assert meta["timestamp_valid"] is False and meta["timestamp_reason"] == "out_of_order"
    assert meta["burst"] is False and not late.metadata.get("outflow_breaker")
    hold = next(a for a in late.recommended_actions if a.action_type == "hold")
    assert (hold.target, hold.requires_hitl) == ("txn:T2", True)
    assert all(a.requires_hitl for a in late.recommended_actions)
    # The live breaker may only take the burst outbound hold; a quarantined payment stays human-held.
    assert not OutflowBreaker(mode="live").check(hold, late)[0]


def test_missing_or_malformed_timestamps_are_human_held_and_cannot_form_burst():
    for bad in (None, "", "not-a-timestamp", True, float("nan")):
        BOOK.reset()
        for i in range(1, 4):
            event = _txn(i, minute=0)
            if bad is None:
                event.pop("timestamp")
            else:
                event["timestamp"] = bad
            assert is_treasury_outflow(event) is True
            chain = treasury_outflow_chain(event)
            meta = chain.metadata["treasury"]
            assert (chain.verdict, chain.confidence) == ("suspicious", 0.85)
            assert meta["timestamp_valid"] is False and meta["timestamp_reason"] == "missing"
            assert meta["burst"] is False and meta["count"] == 0
            assert not chain.metadata.get("outflow_breaker")
            hold = next(a for a in chain.recommended_actions if a.action_type == "hold")
            assert hold.requires_hitl is True and hold.target == f"txn:T{i}"


@pytest.mark.parametrize("naive", ["2026-10-29T20:05:00", "2026-10-29 20:05:00.123456"])
def test_timezone_naive_timestamp_is_rejected_not_assumed_utc(naive):
    event = _txn(1, minute=5) | {"timestamp": naive}
    assert is_treasury_outflow(event) is True
    chain = treasury_outflow_chain(event)
    meta = chain.metadata["treasury"]
    assert (chain.verdict, chain.confidence) == ("suspicious", 0.85)
    assert meta["timestamp_valid"] is False and meta["timestamp_reason"] == "naive_timestamp"
    assert meta["burst"] is False and meta["count"] == 0 and meta["auto_blocked"] is False
    assert not chain.metadata.get("outflow_breaker")
    hold = next(a for a in chain.recommended_actions if a.action_type == "hold")
    assert hold.requires_hitl is True and hold.target == "txn:T1"


def test_naive_timestamps_cannot_form_a_burst_or_advance_the_watermark():
    for i, minute in ((1, 45), (2, 46), (3, 47)):
        event = _txn(i, minute=minute)
        event["timestamp"] = f"2026-10-29T20:{minute:02d}:00"
        chain = treasury_outflow_chain(event)
        assert chain.metadata["treasury"]["timestamp_reason"] == "naive_timestamp"
        assert chain.metadata["treasury"]["count"] == 0 and not chain.metadata.get("outflow_breaker")
    # If any naive event had raised the watermark to 20:45+, this 20:00 event would be quarantined as stale.
    valid = treasury_outflow_chain(_txn(4, minute=0))
    assert valid.metadata["treasury"]["count"] == 1
    assert "timestamp_valid" not in valid.metadata["treasury"] and not valid.metadata.get("outflow_breaker")


def test_unix_milliseconds_are_normalized_to_seconds_and_match_second_timestamps(monkeypatch):
    monkeypatch.setattr(treasury, "_wall_now", lambda: 1_800_000_000.0)
    base = 1_790_000_000
    first = treasury_outflow_chain(_at_epoch(1, base))
    second = treasury_outflow_chain(_txn(2, minute=0) | {"timestamp": (base + 60) * 1000})
    third = treasury_outflow_chain(_txn(3, minute=0) | {"timestamp": base + 120})
    assert [c.metadata["treasury"]["count"] for c in (first, second, third)] == [1, 2, 3]
    assert "timestamp_valid" not in second.metadata["treasury"] and "timestamp_valid" not in third.metadata["treasury"]
    assert third.verdict == "malicious" and third.metadata["outflow_breaker"] is True


def test_same_instant_in_seconds_and_milliseconds_dedupes(monkeypatch):
    monkeypatch.setattr(treasury, "_wall_now", lambda: 1_800_000_000.0)
    base = 1_790_000_000
    a = treasury_outflow_chain(_txn(4, minute=0) | {"timestamp": base})
    b = treasury_outflow_chain(_txn(4, minute=0) | {"timestamp": base * 1000})
    assert a.metadata["treasury"]["count"] == 1
    assert b.metadata["treasury"]["count"] == 1 and "timestamp_valid" not in b.metadata["treasury"]
    assert not b.metadata.get("outflow_breaker")
    id_less_a = _txn(5, minute=0) | {"timestamp": base}
    id_less_b = _txn(5, minute=0) | {"timestamp": base * 1000}
    id_less_a.pop("id")
    id_less_b.pop("id")
    assert treasury._txn_id(id_less_a) == treasury._txn_id(id_less_b)


@pytest.mark.parametrize("value,reason", [
    (10**14, "timestamp_unit"),
    (1_790_000_000 * 1_000_000, "timestamp_unit"),
    (1e300, "timestamp_unit"),
    (10**1000, "timestamp_unit"),
    (-5, "invalid_timestamp"),
])
def test_unsupported_or_extreme_numeric_timestamps_are_quarantined(value, reason):
    event = _txn(1, minute=0) | {"timestamp": value}
    assert is_treasury_outflow(event) is True
    chain = treasury_outflow_chain(event)
    meta = chain.metadata["treasury"]
    assert meta["timestamp_valid"] is False and meta["timestamp_reason"] == reason
    assert meta["burst"] is False and meta["count"] == 0 and meta["auto_blocked"] is False
    assert not chain.metadata.get("outflow_breaker")


@pytest.mark.parametrize("key,value", [
    ("utr", "UTR-SYN-0001"),
    ("utr_number", "UTR-SYN-0002"),
    ("source_event_id", "SRC-EVT-9"),
    ("event_id", "EVT-9"),
    ("source_id", "src-9"),
])
def test_id_less_deduplication_prefers_utr_and_source_event_ids(key, value):
    first = _txn(1, minute=0)
    second = _txn(2, minute=10)
    first.pop("id")
    second.pop("id")
    first[key] = value
    second[key] = value
    second["beneficiary_account"] = "ACC-DIFFERENT-INCIDENTAL"
    assert treasury._txn_id(first) == value == treasury._txn_id(second)
    c1 = treasury_outflow_chain(first)
    c2 = treasury_outflow_chain(second)
    assert c1.metadata["treasury"]["count"] == 1
    assert c2.metadata["treasury"]["count"] == 1 and not c2.metadata.get("outflow_breaker")
    hold = next(a for a in c1.recommended_actions if a.action_type == "hold")
    assert hold.target == f"txn:{value}"


@pytest.mark.parametrize("offset_ts", [
    "2026-10-29T20:05:00Z",
    "2026-10-30T01:35:00+05:30",
    "2026-10-29T15:05:00-05:00",
])
def test_equivalent_timestamps_with_different_timezone_offsets_dedupe_and_compare(offset_ts):
    event = _txn(1, minute=5)
    event.pop("id")
    assert event["timestamp"] == "2026-10-29T20:05:00+00:00"
    other = {**event, "timestamp": offset_ts}
    assert treasury._txn_id(event) == treasury._txn_id(other)
    first = treasury_outflow_chain(event)
    second = treasury_outflow_chain(other)
    assert first.metadata["treasury"]["count"] == 1
    assert second.metadata["treasury"]["count"] == 1 and not second.metadata.get("outflow_breaker")
    assert "timestamp_valid" not in second.metadata["treasury"]


def test_burst_window_orders_aware_timestamps_across_timezone_offsets():
    first = _txn(1, minute=5)
    second = _txn(2, minute=6) | {"timestamp": "2026-10-30T01:36:00+05:30"}
    third = _txn(3, minute=7) | {"timestamp": "2026-10-29T15:07:00-05:00"}
    chains = [treasury_outflow_chain(event) for event in (first, second, third)]
    assert [c.metadata["treasury"]["count"] for c in chains] == [1, 2, 3]
    assert all("timestamp_valid" not in c.metadata["treasury"] for c in chains)
    assert chains[-1].verdict == "malicious" and chains[-1].metadata["outflow_breaker"] is True


def test_quarantine_hold_wording_is_a_recommendation_not_an_applied_block():
    scenarios = []
    missing = _txn(1, minute=0)
    missing.pop("timestamp")
    scenarios.append(treasury_outflow_chain(missing))
    scenarios.append(treasury_outflow_chain(_txn(2, minute=1) | {"timestamp": "2026-10-29T20:00:00"}))
    scenarios.append(treasury_outflow_chain(_txn(3, minute=2) | {"timestamp": "2099-01-01T00:00:00Z"}))
    BOOK.reset()
    treasury_outflow_chain(_txn(4, minute=45))
    late = treasury_outflow_chain(_txn(5, minute=0))
    scenarios.append(late)
    for chain in scenarios:
        meta = chain.metadata["treasury"]
        assert meta["timestamp_valid"] is False and meta["auto_blocked"] is False
        hold = next(a for a in chain.recommended_actions if a.action_type == "hold")
        assert hold.requires_hitl is True
        texts = " ".join(
            [e.signal for e in chain.evidence]
            + [r.observation for r in chain.reasoning]
            + [a.reasoning for a in chain.recommended_actions]
        ).lower()
        assert "recommend" in hold.reasoning.lower()
        assert "no automatic block" in texts
        for bad in ("payment held", "payment blocked", "payment has been held", "payment has been blocked",
                    "already blocked", "hold this transfer pending"):
            assert bad not in texts


@pytest.mark.parametrize("where,exc", [
    ("timestamp", OverflowError("timestamp overflow")),
    ("timestamp", OSError("timestamp out of range")),
    ("timestamp", ValueError("invalid timestamp")),
    ("utcoffset", OSError("utcoffset out of range")),
    ("fromisoformat", OSError("parser out of range")),
])
def test_datetime_conversion_exceptions_are_quarantined_safely(monkeypatch, where, exc):
    import datetime as dt

    class _Parsed:
        tzinfo = object()

        def utcoffset(self):
            if where == "utcoffset":
                raise exc
            return dt.timedelta(0)

        def timestamp(self):
            if where == "timestamp":
                raise exc
            return 0.0

    class _BrokenDateTime:
        @staticmethod
        def fromisoformat(_raw):
            if where == "fromisoformat":
                raise exc
            return _Parsed()

    monkeypatch.setattr(treasury, "datetime", _BrokenDateTime)
    event = _txn(1, minute=0)
    assert is_treasury_outflow(event) is True
    chain = treasury_outflow_chain(event)
    meta = chain.metadata["treasury"]
    assert meta["timestamp_valid"] is False and meta["timestamp_reason"] == "invalid_timestamp"
    assert meta["burst"] is False and meta["count"] == 0 and meta["auto_blocked"] is False
    assert not chain.metadata.get("outflow_breaker")
    hold = next(a for a in chain.recommended_actions if a.action_type == "hold")
    assert hold.requires_hitl is True


@pytest.mark.parametrize("ts", [
    "0001-01-01T00:00:00+00:00",
    "9999-12-31T23:59:59.999999+00:00",
    "9999-12-31T23:59:59-14:00",
])
def test_extreme_iso_dates_are_quarantined_without_raising(ts):
    event = _txn(1, minute=0) | {"timestamp": ts}
    assert is_treasury_outflow(event) is True
    chain = treasury_outflow_chain(event)
    meta = chain.metadata["treasury"]
    assert meta["timestamp_valid"] is False and meta["timestamp_reason"] == "invalid_timestamp"
    assert meta["burst"] is False and meta["count"] == 0 and not chain.metadata.get("outflow_breaker")


def test_timestamp_helpers_reject_booleans_numeric_strings_and_nonfinite_values_directly():
    assert treasury._numeric_ts(True)[0] is None
    assert treasury._numeric_ts(False)[0] is None
    assert treasury._numeric_ts("1790000000")[0] is None
    assert treasury._numeric_ts(float("nan"))[0] is None
    assert treasury._numeric_ts(float("inf"))[0] is None
    assert treasury._numeric_ts(float("-inf"))[0] is None
    assert treasury._iso_ts(1790000000)[0] is None
    assert treasury._ts_problem(True) == "invalid_timestamp"
    assert treasury._ts_problem(-1.0) == "invalid_timestamp"
    assert treasury._ts_problem(float("nan")) == "invalid_timestamp"
    assert treasury._ts_problem(float("inf")) == "invalid_timestamp"
    assert treasury._parse_ts(None) == (None, "missing")
    assert treasury._parse_ts({"timestamp": "1790000000"}) == (None, "missing")


def test_numeric_timestamp_unit_boundaries_are_explicit():
    assert treasury._numeric_ts(0) == (0.0, None)
    assert treasury._numeric_ts(-0.0) == (0.0, None)
    assert treasury._numeric_ts(99_999_999_999) == (99_999_999_999.0, None)
    assert treasury._numeric_ts(100_000_000_000) == (100_000_000.0, None)
    assert treasury._numeric_ts(99_999_999_999_999) == (pytest.approx(99_999_999_999.999), None)
    assert treasury._numeric_ts(100_000_000_000_000) == (None, "timestamp_unit")
    # Numeric magnitudes in [1e11, 1e14) are milliseconds by contract, including the seconds-form max epoch.
    assert treasury._numeric_ts(treasury._MAX_EPOCH_S) == (pytest.approx(treasury._MAX_EPOCH_S / 1000.0), None)
    assert treasury._numeric_ts(treasury._MAX_EPOCH_S * 1000) == (None, "timestamp_unit")
    assert treasury._numeric_ts(-1) == (None, "invalid_timestamp")


@pytest.mark.parametrize("bad", [
    "2026-10-29T20:05:00+05:75",
    "2026-10-29T20:05:00+0560",
    "2026-10-29T20:05:00+05:30:99",
])
def test_invalid_timezone_offsets_are_rejected_not_silently_normalized(bad):
    assert treasury._parse_ts({"timestamp": bad}) == (None, "missing")
    event = _txn(1, minute=5) | {"timestamp": bad}
    assert is_treasury_outflow(event) is True
    chain = treasury_outflow_chain(event)
    meta = chain.metadata["treasury"]
    assert meta["timestamp_valid"] is False and meta["timestamp_reason"] == "missing"
    assert meta["burst"] is False and meta["count"] == 0 and not chain.metadata.get("outflow_breaker")
    hold = next(a for a in chain.recommended_actions if a.action_type == "hold")
    assert hold.requires_hitl is True


def test_year_9999_utc_boundary_is_supported_and_past_it_is_rejected():
    assert treasury._iso_ts("9999-12-31T23:59:59+00:00") == (treasury._MAX_EPOCH_S, None)
    assert treasury._iso_ts("9999-12-31T23:59:59+05:30")[1] is None
    assert treasury._iso_ts("9999-12-31T23:59:59-00:01") == (None, "invalid_timestamp")
    assert treasury._iso_ts("0001-01-01T00:00:00+00:00") == (None, "invalid_timestamp")


def test_multiple_timestamp_fields_use_a_later_valid_value_after_an_invalid_first():
    valid = treasury._parse_ts({"event_time": "2026-10-29T20:00:00Z"})
    assert valid[1] is None
    assert treasury._parse_ts({
        "timestamp": "not-a-timestamp",
        "event_time": "2026-10-29T20:00:00Z",
    }) == valid
    assert treasury._parse_ts({
        "timestamp": "2026-10-29T20:00:00",
        "event_time": "2026-10-29T20:00:00Z",
    }) == valid
    assert treasury._parse_ts({
        "timestamp": True,
        "event_time": float("nan"),
        "@timestamp": "2026-10-29T20:00:00Z",
    }) == valid
    assert treasury._parse_ts({}) == (None, "missing")


@pytest.mark.parametrize("first,second", [
    ({"user_id": "u|ACC", "sender_account": "S"}, {"user_id": "u", "sender_account": "ACC|S"}),
    ({"beneficiary_account": "B|N", "beneficiary": "Name"},
     {"beneficiary_account": "B", "beneficiary": "N|Name"}),
    ({"rail": "SWIFT|UTR", "utr": "U1"}, {"rail": "SWIFT", "utr": "UTR|U1"}),
])
def test_id_less_digest_does_not_collide_when_fields_contain_delimiter(first, second):
    base = {
        "amount_inr": 4e9,
        "timestamp": "2026-10-29T20:00:00Z",
        "beneficiary_account": "ACC-NEW-1",
        "beneficiary": "New Payee",
        "rail": "SWIFT",
        "utr": "",
        "reference": "",
    }
    a = base | first
    b = base | second
    assert treasury._txn_id(a) != treasury._txn_id(b)


def test_id_less_digest_is_stable_for_missing_or_malformed_optional_fields():
    base = {"amount_inr": 4e9, "timestamp": "2026-10-29T20:00:00Z",
            "user_id": "svc_payments_signer", "sender_account": "ACC-TREASURY-NOSTRO-01",
            "beneficiary_account": "ACC-NEW-1", "rail": "SWIFT"}
    explicit_none = base | {"beneficiary": None, "utr": None, "reference": None,
                            "id": None, "transaction_id": {"malformed": True}}
    missing = dict(base)
    missing["id"] = ["not", "a", "scalar"]
    assert treasury._txn_id(explicit_none) == treasury._txn_id(missing)
    assert treasury._txn_id(base | {"reference": {"b": 2, "a": 1}}) == treasury._txn_id(base | {"reference": {"a": 1, "b": 2}})
    assert treasury._txn_id(explicit_none).startswith("anon-")


def test_explicit_scalar_ids_still_win_over_the_digest_and_malformed_ids_are_skipped():
    event = _txn(1, minute=0)
    assert treasury._txn_id(event) == "T1"
    assert treasury._txn_id(event | {"id": True, "utr": "UTR-77"}) == "UTR-77"
    assert treasury._txn_id(event | {"id": {"not": "scalar"}, "utr": 12345}) == "12345"
    assert treasury._txn_id(event | {"id": ["not", "scalar"], "utr": float("nan"), "reference": "REF-9"}) == "REF-9"


def test_future_dated_event_is_quarantined_and_cannot_poison_watermark(monkeypatch):
    monkeypatch.setattr(treasury, "_wall_now", lambda: 1_000_000.0)
    future = treasury_outflow_chain(_at_epoch(1, 1_086_401))        # > default 86400 s skew ahead
    meta = future.metadata["treasury"]
    assert meta["timestamp_valid"] is False and meta["timestamp_reason"] == "future_skew"
    assert meta["burst"] is False and not future.metadata.get("outflow_breaker")
    hold = next(a for a in future.recommended_actions if a.action_type == "hold")
    assert hold.requires_hitl is True and hold.target == "txn:T1"

    # The rejected event did not touch the ledger: three ordinary events still burst normally.
    chains = [treasury_outflow_chain(_at_epoch(i, 1_000_000 + i * 10)) for i in (2, 3, 4)]
    assert [c.verdict for c in chains] == ["suspicious", "suspicious", "malicious"]
    assert chains[-1].metadata["treasury"]["count"] == 3
    assert chains[-1].metadata["outflow_breaker"] is True


def test_future_skew_limit_is_configurable(monkeypatch):
    monkeypatch.setattr(treasury, "_wall_now", lambda: 1_000_000.0)
    monkeypatch.setenv("AEGIS_OUTFLOW_MAX_FUTURE_SKEW_S", "5")
    near = treasury_outflow_chain(_at_epoch(1, 1_000_004))
    too_far = treasury_outflow_chain(_at_epoch(2, 1_000_006))
    assert near.metadata["treasury"].get("timestamp_valid") is not False
    assert too_far.metadata["treasury"]["timestamp_reason"] == "future_skew"


def test_duplicate_txn_with_newer_timestamp_does_not_advance_watermark():
    first = treasury_outflow_chain(_at_epoch(1, 1_000_000))
    duplicate = treasury_outflow_chain(_at_epoch(1, 1_005_000))   # same id, much newer timestamp
    assert first.metadata["treasury"]["count"] == 1
    assert "timestamp_valid" not in duplicate.metadata["treasury"]
    assert duplicate.metadata["treasury"]["count"] == 1
    assert not duplicate.metadata.get("outflow_breaker")
    # T2 would be stale if the duplicate had moved the watermark to 1_005_000.
    second = treasury_outflow_chain(_at_epoch(2, 1_001_500))
    assert "timestamp_valid" not in second.metadata["treasury"]
    assert second.metadata["treasury"]["count"] == 2
    third = treasury_outflow_chain(_at_epoch(3, 1_001_600))
    assert third.verdict == "malicious" and third.metadata["outflow_breaker"] is True
    assert third.metadata["treasury"]["count"] == 3


def test_late_but_within_window_event_counts_and_stale_event_does_not():
    first = treasury_outflow_chain(_at_epoch(1, 1_002_000))
    late_ok = treasury_outflow_chain(_at_epoch(2, 1_001_500))      # 500 s late, inside 1800 s window
    assert first.metadata["treasury"]["count"] == 1
    assert "timestamp_valid" not in late_ok.metadata["treasury"]
    assert late_ok.metadata["treasury"]["count"] == 2
    stale = treasury_outflow_chain(_at_epoch(3, 1_000_199))        # 1801 s behind watermark
    assert stale.metadata["treasury"]["timestamp_reason"] == "out_of_order"
    assert stale.metadata["treasury"]["count"] == 0
    third = treasury_outflow_chain(_at_epoch(4, 1_002_100))
    assert third.metadata["treasury"]["count"] == 3
    assert third.verdict == "malicious" and third.metadata["outflow_breaker"] is True


def test_observe_reports_stale_atomically_without_mutating_state():
    book = treasury._OutflowBook()
    assert book.observe("S", 1000.0, 2e7, "a", 600.0)[0] == "ok"
    assert book.observe("S", 100.0, 2e7, "b", 600.0) == ("stale", 0, 0.0, 0, 0.0)
    led = book._by_sender["S"]
    assert set(led.high) == {"a"} and led.max_event_ts == 1000.0
    assert "b" not in led.seen


def test_concurrent_unique_payments_are_serialized_and_burst_once():
    events = [_at_epoch(i, 1_000_000 + i) for i in (1, 2, 3)]
    barrier = threading.Barrier(len(events))

    def run(event):
        barrier.wait(timeout=5)
        return treasury_outflow_chain(event)

    with ThreadPoolExecutor(max_workers=len(events)) as pool:
        chains = list(pool.map(run, events))
    assert all("timestamp_valid" not in c.metadata["treasury"] for c in chains)
    assert sum(1 for c in chains if c.metadata.get("outflow_breaker") is True) == 1
    assert [c.verdict for c in chains].count("malicious") == 1
    assert max(c.metadata["treasury"]["count"] for c in chains) == 3


def test_concurrent_duplicate_alerts_count_once_and_never_burst():
    event = _at_epoch(1, 1_000_000)
    barrier = threading.Barrier(3)

    def run(_):
        barrier.wait(timeout=5)
        return treasury_outflow_chain(event)

    with ThreadPoolExecutor(max_workers=3) as pool:
        chains = list(pool.map(run, range(3)))
    assert all(c.metadata["treasury"]["count"] == 1 for c in chains)
    assert all(c.verdict == "suspicious" and not c.metadata.get("outflow_breaker") for c in chains)


def test_ledger_caps_evict_oldest_by_event_time_and_expire(monkeypatch):
    monkeypatch.setattr(treasury, "_MAX_HIGH", 3)
    monkeypatch.setattr(treasury, "_MAX_SMALL", 2)
    monkeypatch.setattr(treasury, "_MAX_SEEN", 2)
    book = treasury._OutflowBook()
    for i in range(5):
        book.add("S", 1000.0 + i, 2e7, f"h{i}", 3600.0)
    led = book._by_sender["S"]
    assert set(led.high) == {"h2", "h3", "h4"}
    assert set(led.seen) == {"h3", "h4"}                  # bounded seen-id retention (last two by event time)
    for i in range(4):
        book.add("S", 1001.0 + i * 0.1, 1e6, f"s{i}", 3600.0)
    led = book._by_sender["S"]
    assert set(led.small) == {"s2", "s3"}
    assert led.small_total == pytest.approx(2e6)
    # A later event more than one window ahead expires both active tables and their totals.
    n, total, n_high, high_total = book.add_detail("S", 5000.0, 2e7, "later", 3600.0)
    led = book._by_sender["S"]
    assert set(led.high) == {"later"} and not led.small and led.small_total == 0
    assert set(led.seen) == {"h4", "later"}
    assert (n, total, n_high, high_total) == (1, 2e7, 1, 2e7)


# ---- breaker -------------------------------------------------------------

def _burst_chain():
    for i, m in ((1, 0), (2, 1)):
        treasury_outflow_chain(_txn(i, minute=m))
    return treasury_outflow_chain(_txn(3, minute=2))


def test_breaker_only_takes_the_burst_hold_on_outbound():
    br = OutflowBreaker(mode="live")
    c = _burst_chain()
    ok, _ = br.check(c.recommended_actions[0], c)
    assert ok
    single = treasury_outflow_chain(_txn(9, minute=40))                  # a lone transfer: never auto
    assert not br.check(single.recommended_actions[0], single)[0]
    wide = RecommendedAction(action_type="hold", target="all-payments", requires_hitl=False, confidence=0.95, reasoning="x")
    assert not br.check(wide, c)[0]                                      # nothing wider than one sender
    c.metadata["vote_concur"] = False
    assert not br.check(c.recommended_actions[0], c)[0]                  # a dissenting voter keeps it human


def test_breaker_budget_and_off(monkeypatch):
    br = OutflowBreaker(mode="live", max_per_hour=1)
    c = _burst_chain()
    assert br.check(c.recommended_actions[0], c)[0]
    br.take()
    assert not br.check(c.recommended_actions[0], c)[0]
    assert not OutflowBreaker(mode="off").check(c.recommended_actions[0], c)[0]
    monkeypatch.setenv("AEGIS_OUTFLOW_BREAKER", "live")
    assert OutflowBreaker.from_env().mode == "live"
    monkeypatch.delenv("AEGIS_OUTFLOW_BREAKER")
    assert OutflowBreaker.from_env().mode == "shadow"                     # shadow by default


class _StubConnectors:
    """Records what the response agent asked for; ``active`` decides whether the vendor placed it."""

    def __init__(self, active: bool):
        self.active, self.applied, self.previewed = active, [], []

    def apply(self, action, **kw):
        from types import SimpleNamespace
        self.applied.append((action.action_type, str(action.target), kw.get("approver"), kw.get("ttl_sec")))
        return SimpleNamespace(status="applied" if self.active else "dry_run", active=self.active,
                               connector="stub-soar", detail="held", error="")

    def preview(self, action, **kw):
        self.previewed.append((action.action_type, str(action.target), kw.get("approver")))


def test_response_agent_runs_the_burst_hold_only_when_live():
    import io
    from aegis.agents.response.agent import ResponseAgent

    def dispatch(mode, active=True, chain=None):
        BOOK.reset()
        c = chain or _burst_chain()
        stub = _StubConnectors(active)
        agent = ResponseAgent(hitl_stream=io.StringIO(), breaker=OutflowBreaker(mode=mode, ttl_sec=3600), connectors=stub)
        return agent._dispatch(c.recommended_actions[0], c), stub

    done, stub = dispatch("live")                                       # live: placed now, with the TTL, by the breaker
    assert done.status == "executed" and stub.applied == [("hold", "outbound:ACC-TREASURY-NOSTRO-01", "aegis:breaker", 3600)]
    done, stub = dispatch("live", active=False)                         # vendor did not place it: still a human's
    assert done.status == "queued_for_hitl"
    done, stub = dispatch("shadow")                                     # shadow: recorded, not placed, human decides
    assert done.status == "queued_for_hitl" and stub.applied == []
    assert stub.previewed == [("hold", "outbound:ACC-TREASURY-NOSTRO-01", "aegis:breaker-shadow")]
    BOOK.reset()
    single = treasury_outflow_chain(_txn(9, minute=40))
    done, stub = dispatch("live", chain=single)                         # a lone transfer's hold never runs by itself
    assert done.status == "queued_for_hitl" and stub.applied == []


# ---- privileged guard ----------------------------------------------------

def _edr(**kw):
    a = {"id": "E1", "source": "CrowdStrike Falcon", "event": "tamper_protection_disabled", "host": "DEVOPS-LT-07",
         "user": "u_devops_12", "host_role": "laptop", "prior_event_30m": "credential_store_access"}
    a.update(kw)
    return a


def test_engineer_laptop_compromise_is_a_crown_jewel_incident(monkeypatch):
    assert not is_privileged_event(_edr())                               # not configured as privileged: not this path
    monkeypatch.setenv("AEGIS_PRIVILEGED_HOSTS", "DEVOPS-LT-07")
    c = privileged_chain(_edr())
    assert (c.investigated_by, c.verdict, c.confidence) == ("privileged", "malicious", 0.92)
    acts = {(a.action_type, a.target, a.requires_hitl) for a in c.recommended_actions}
    assert {("isolate", "DEVOPS-LT-07", True), ("revoke_sessions", "u_devops_12", True),
            ("rotate_credential", "u_devops_12", True)} <= acts


def test_role_tag_marks_an_engineer_and_maintenance_is_not_compromise():
    assert is_privileged_event(_edr(host="X", user="u_9", user_role="DevSecOps engineer"))
    assert not is_privileged_event(_edr(host="X", user="u_9", user_role="DevSecOps",
                                        context={"maintenance_window": {"ticket": "CHG-1", "covers_host": True}}))


def _exec(**kw):
    a = {"id": "K1", "source": "Kubernetes Audit", "user": "u_devops_12", "verb": "create", "resource": "pods/exec",
         "namespace": "payments", "name": "withdrawal-signer-0", "change_ticket": None, "outside_change_window": True,
         "first_seen_source_ip_for_user": True}
    a.update(kw)
    return a


def test_crown_jewel_access_scored_on_its_signals(monkeypatch):
    monkeypatch.setenv("AEGIS_PRIVILEGED_USERS", "u_devops_12")
    c = privileged_chain(_exec())
    assert (c.verdict, c.confidence) == ("malicious", 0.88)
    assert ("revoke_sessions", "u_devops_12") in {(a.action_type, a.target) for a in c.recommended_actions}
    ok = privileged_chain(_exec(change_ticket="CHG-7781", outside_change_window=False, first_seen_source_ip_for_user=False))
    assert ok.verdict == "benign" and [a.action_type for a in ok.recommended_actions] == ["monitor"]
    assert not is_privileged_event(_exec(namespace="marketing", name="cms-0"))      # not a crown jewel


def test_signer_policy_change_without_controls_holds_its_payments():
    a = {"id": "P1", "source": "Payment Signer (HSM audit)", "event": "signing_policy_changed",
         "actor": "svc-withdrawal-signer", "change": "allowlist +18", "change_ticket": None,
         "outside_change_window": True, "dual_control": False, "user": "u_devops_12"}
    assert is_privileged_event(a)
    c = privileged_chain(a)
    assert (c.verdict, c.confidence) == ("malicious", 0.93)
    hold = next(x for x in c.recommended_actions if x.action_type == "hold")
    assert hold.target == "outbound:svc-withdrawal-signer" and hold.requires_hitl is True   # a human holds this one
    approved = privileged_chain({**a, "change_ticket": "CHG-9", "outside_change_window": False, "dual_control": True})
    assert approved.verdict == "benign"
