"""Outflow guard fast path: high-value transfers to new beneficiaries, and the burst that is a drain.

The fraud toolkit is built for customer fraud — mule lists, structuring just under thresholds,
velocity against a customer's own baseline. A compromised **payment signer** looks nothing like
that: a treasury or service account with no customer baseline sends very large transfers to
beneficiaries nobody has paid before, many in a few minutes (the Oct 2026 Binance drain: ~USD 6.3B
in ~20 minutes, every transfer signed by the exchange's own signer). Each tool then reports
"nothing known", and nothing known used to read as "normal". This path fails **closed**:

    a transfer of at least AEGIS_HIGH_VALUE_INR (default INR 1 crore) to a beneficiary not known
    to be existing                                               -> this path
      from a treasury / nostro / settlement / service account     suspicious 0.85, hold it (human)
      from any other account                                      suspicious 0.75, hold it (human)
    AEGIS_OUTFLOW_BURST_N (3) such transfers from one sender within
    AEGIS_OUTFLOW_WINDOW_S (1800 s)                                malicious 0.95, the drain pattern:
                                                                  hold ALL outbound from the sender

The burst ``hold`` on ``outbound:<sender>`` is the one the outflow circuit breaker may run without
waiting (``aegis/agents/response/breaker.py``, ``AEGIS_OUTFLOW_BREAKER``, shadow by default); every
other hold waits for a human, as ``hold`` always has. A transfer to a known beneficiary, or under the
threshold, is not this path's — the transaction specialist keeps it.

Event-time rules (single-process ledger, in memory only): transfers are ordered by their own event
timestamp, never arrival time. ISO-8601 timestamps must carry an explicit timezone offset; timezone-naive
timestamps are rejected rather than assumed UTC. Numeric timestamps are interpreted as Unix seconds, or
normalized from Unix milliseconds when their magnitude is in the millisecond range; unsupported or
ambiguous units are rejected. An event with a missing, malformed, naive, unsupported-unit or unconvertible
timestamp, one dated further ahead than ``AEGIS_OUTFLOW_MAX_FUTURE_SKEW_S`` (default 86400 s), or one more
than one active window behind the sender's newest event is **quarantined**: it never enters the burst
ledger, never raises a burst or ``outflow_breaker``, and still produces a human-approval ``hold``
recommendation on ``txn:<id>`` (no automatic block is applied). Transaction ids prefer explicit
transaction, UTR and source event identifiers over a canonical-field digest (aware timestamps are
normalized to epoch seconds so equivalent offsets hash equally). Transaction ids are deduplicated for
24 h of event time and duplicates never advance the watermark or expire state. The ledger is bounded per
sender (high-value, split-size and seen-id tables) and senders are capped by
``AEGIS_OUTFLOW_MAX_SENDERS`` (default 100000); state is not shared across processes or restarts.

Treasury senders: ``AEGIS_TREASURY_ACCOUNTS`` (comma-separated ids or prefixes) plus any account id
containing TREASURY, NOSTRO, VOSTRO or SETTLEMENT; a sending user id starting ``svc_`` is a service
identity and counts the same.
"""

from __future__ import annotations

import hashlib
import heapq
import json
import math
import os
import re
import threading
import time
from datetime import datetime
from typing import Any

from ..shared.bounded import BoundedDict
from ..shared.evidence_chain import (
    EvidenceChain,
    EvidenceItem,
    ReasoningStep,
    RecommendedAction,
)

_TREASURY_MARKERS = ("TREASURY", "NOSTRO", "VOSTRO", "SETTLEMENT")
_SENDER_KEYS = ("sender_account", "debit_account", "from_account", "source_account")


def _num(v: Any) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if f == f and f not in (float("inf"), float("-inf")) else None


def high_value_inr() -> float:
    return _num(os.environ.get("AEGIS_HIGH_VALUE_INR")) or 1e7


def _burst_n() -> int:
    try:
        return max(2, int(os.environ.get("AEGIS_OUTFLOW_BURST_N", "3")))
    except ValueError:
        return 3


def _window_s() -> float:
    return _num(os.environ.get("AEGIS_OUTFLOW_WINDOW_S")) or 1800.0


def _treasury_list() -> tuple[str, ...]:
    return tuple(x.strip().upper() for x in os.environ.get("AEGIS_TREASURY_ACCOUNTS", "").split(",") if x.strip())


def _sender(alert: dict) -> str:
    for k in _SENDER_KEYS:
        v = alert.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return str(alert.get("user_id") or alert.get("user") or "unknown")


def is_treasury_sender(alert: dict) -> bool:
    acct = _sender(alert).upper()
    if any(m in acct for m in _TREASURY_MARKERS) or any(acct.startswith(p) for p in _treasury_list()):
        return True
    return str(alert.get("user_id") or "").lower().startswith("svc_")


def _beneficiary_known(alert: dict) -> bool | None:
    """True / False from the fraud toolkit's beneficiary register; None if it could not say."""
    try:
        from ..transaction import tools
        for r in tools.run_all_tools(alert):
            if r.name == "beneficiary_risk":
                known = r.data.get("known")
                if known is not None:
                    return bool(known)
                # the register only sets known=False for an account it has never seen; a registered payee comes back
                # with its profile and no "known" key. Being in the register is not enough: a payee first seen within
                # the register's new-payee window (7 days), a sanctioned one or one in a high-risk geography still
                # counts as new, so the gate stays closed for a mule added yesterday (#62 had let any profile pass).
                if "is_new_beneficiary" in r.data:
                    risky = bool(r.data.get("is_new_beneficiary") or r.data.get("sanctioned") or r.data.get("is_high_risk_geo"))
                    return not risky
                return None
    except Exception:  # noqa: BLE001 — a toolkit failure must not open the gate
        return None
    return None


def is_new_beneficiary(alert: dict) -> bool:
    """Fail closed: an explicit ``new_beneficiary`` flag, or a beneficiary the register does not know."""
    if alert.get("new_beneficiary") is True:
        return True
    if alert.get("new_beneficiary") is False:
        return False
    return _beneficiary_known(alert) is not True


def _wall_now() -> float:
    """Wall clock used only for the gross future-timestamp guard; tests may monkeypatch it."""
    return time.time()


def _max_future_skew_s() -> float:
    raw = os.environ.get("AEGIS_OUTFLOW_MAX_FUTURE_SKEW_S")
    val = _num(raw) if raw is not None else None
    return val if val is not None and val >= 0 else 86400.0


_TIMESTAMP_KEYS = ("timestamp", "event_time", "@timestamp")
# Numeric epoch units are explicit: values below 1e11 are Unix seconds (covers dates through year 5138);
# values in [1e11, 1e14) are Unix milliseconds and are normalized to seconds. Larger magnitudes (microseconds,
# nanoseconds or nonsense) are rejected instead of being guessed. Pre-1970 and post-year-9999 epochs are invalid.
_EPOCH_MS_MIN = 1e11
_EPOCH_MS_MAX = 1e14
_MAX_EPOCH_S = 253402300799.0  # 9999-12-31T23:59:59Z
_OFFSET_RE = re.compile(r"([+-])([0-9]{2}):?([0-9]{2})(?::?([0-9]{2}))?$")


def _valid_offset_suffix(raw: str) -> bool:
    """Reject malformed numeric offsets that ``fromisoformat`` would silently normalize (e.g. +05:75)."""
    if raw.endswith(("Z", "z")):
        return True
    match = _OFFSET_RE.search(raw)
    if match is None:
        return True
    hours, minutes, seconds = int(match.group(2)), int(match.group(3)), match.group(4)
    return hours < 24 and minutes < 60 and (seconds is None or int(seconds) < 60)


def _numeric_ts(v: Any) -> tuple[float | None, str | None]:
    """Accept only JSON-number epoch values; booleans and numeric strings are not silently coerced."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None, "timestamp_unit"
    try:
        f = float(v)
    except (OverflowError, TypeError, ValueError):
        return None, "timestamp_unit"
    if not math.isfinite(f):
        return None, "missing"
    if f < 0:
        return None, "invalid_timestamp"
    if abs(f) >= _EPOCH_MS_MIN:
        if abs(f) >= _EPOCH_MS_MAX:
            return None, "timestamp_unit"
        f /= 1000.0
    if f > _MAX_EPOCH_S:
        return None, "invalid_timestamp"
    return f, None


def _iso_ts(raw: str) -> tuple[float | None, str | None]:
    if not isinstance(raw, str):
        return None, "missing"
    stripped = raw.strip()
    if not _valid_offset_suffix(stripped):
        return None, "missing"
    try:
        parsed = datetime.fromisoformat(stripped.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None, "missing"
    except (OSError, OverflowError):
        return None, "invalid_timestamp"
    try:
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None, "naive_timestamp"
    except (OSError, OverflowError, ValueError):
        return None, "invalid_timestamp"
    try:
        epoch = parsed.timestamp()
    except (OSError, OverflowError, ValueError):
        return None, "invalid_timestamp"
    if not math.isfinite(epoch) or epoch < 0 or epoch > _MAX_EPOCH_S:
        return None, "invalid_timestamp"
    return epoch, None


def _parse_ts(alert: dict) -> tuple[float | None, str | None]:
    """Return ``(normalized Unix seconds, rejection reason)`` for the event timestamp.

    ISO-8601 input must include an explicit offset; timezone-naive timestamps are rejected rather than
    silently assumed UTC. Numeric input supports Unix seconds and milliseconds only. Missing/malformed
    input keeps the historical ``"missing"`` reason; other failures are distinguished for quarantine
    evidence. Conversion errors (overflow/OS range) never escape as exceptions.
    """
    if not isinstance(alert, dict):
        return None, "missing"
    reason: str | None = None
    for k in _TIMESTAMP_KEYS:
        v = alert.get(k)
        if isinstance(v, bool) or v is None:
            continue
        if isinstance(v, (int, float)):
            ts, why = _numeric_ts(v)
        elif isinstance(v, str):
            if not v.strip():
                continue
            ts, why = _iso_ts(v)
        else:
            continue
        if ts is not None:
            return ts, None
        reason = why or reason
    return None, reason or "missing"


def _ts(alert: dict) -> float | None:
    """Return authoritative event time in Unix seconds; invalid timestamps are never replaced by arrival time."""
    return _parse_ts(alert)[0]


def _ts_problem(ts: float | None) -> str | None:
    """Why an event time cannot enter the burst ledger, or None when usable.

    A grossly future-dated event would otherwise raise the sender watermark past later legitimate events
    and quarantine the whole stream; ``AEGIS_OUTFLOW_MAX_FUTURE_SKEW_S`` (default 86400 s) bounds that.
    """
    if ts is None:
        return "missing"
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts) or ts < 0:
        return "invalid_timestamp"
    if ts > _wall_now() + _max_future_skew_s():
        return "future_skew"
    return None


class _Ledger:
    """One sender's window: high-value and split-size transfers kept apart, so a payout run of thousands of small
    transfers cannot evict the high-value ones (a 1,000-entry deque did: a 3 x INR 2 crore drain with a 1,098-payout
    run between the transfers read as no burst — review round 5 Y5-5).

    Each table is a dict keyed by transaction id with a parallel min-heap on event time, so expiry and bounded
    eviction are O(log n) amortised instead of rebuilding/sorting the whole ledger on every event. Lazy heap
    entries are validated against the dict value (``ts`` must match) before deletion."""

    __slots__ = ("high", "small", "small_total", "split_alert_txn", "split_alerted_at", "seen", "max_event_ts",
                 "_high_heap", "_small_heap", "_seen_heap")

    def __init__(self) -> None:
        self.high: dict[str, tuple[float, float]] = {}     # txn id -> (event ts, amount)
        self.small: dict[str, tuple[float, float]] = {}
        self.small_total = 0.0
        self.split_alerted_at: float | None = None   # when this window's split total last raised a chain
        self.split_alert_txn = ""                     # the transfer that raised it (re-evaluating it says True again)
        self.seen: dict[str, float] = {}             # dedupe retention is independent of the active burst window
        self.max_event_ts: float | None = None
        self._high_heap: list[tuple[float, str]] = []
        self._small_heap: list[tuple[float, str]] = []
        self._seen_heap: list[tuple[float, str]] = []

    def _evict_expired(self, table: dict[str, tuple[float, float]], heap: list[tuple[float, str]],
                       cutoff: float, *, track_small: bool) -> None:
        while heap and heap[0][0] < cutoff:
            stale_ts, tid = heapq.heappop(heap)
            cur = table.get(tid)
            if cur is not None and cur[0] == stale_ts:
                del table[tid]
                if track_small:
                    self.small_total -= cur[1]
        if track_small and self.small_total < 0:
            self.small_total = 0.0

    def _evict_over_cap(self, table: dict[str, tuple[float, float]], heap: list[tuple[float, str]],
                        cap: int, *, track_small: bool) -> None:
        while len(table) > cap and heap:
            stale_ts, tid = heapq.heappop(heap)
            cur = table.get(tid)
            if cur is not None and cur[0] == stale_ts:
                del table[tid]
                if track_small:
                    self.small_total -= cur[1]
        if track_small and self.small_total < 0:
            self.small_total = 0.0

    def expire(self, now: float, window: float) -> None:
        """Evict by event time, not insertion order; late records cannot pin expired entries."""
        cutoff = now - window
        self._evict_expired(self.high, self._high_heap, cutoff, track_small=False)
        self._evict_expired(self.small, self._small_heap, cutoff, track_small=True)
        # Retain transaction identities for 24h of event time even after they leave the burst window.
        dedupe_cutoff = now - _SEEN_TTL_S
        while self._seen_heap and self._seen_heap[0][0] < dedupe_cutoff:
            seen_ts, tid = heapq.heappop(self._seen_heap)
            if self.seen.get(tid) == seen_ts:
                del self.seen[tid]
        if self.split_alerted_at is not None and self.split_alerted_at < cutoff:
            self.split_alerted_at = None

    def remember(self, txn_id: str, ts: float) -> None:
        self.seen[txn_id] = ts
        heapq.heappush(self._seen_heap, (ts, txn_id))
        while len(self.seen) > _MAX_SEEN and self._seen_heap:
            seen_ts, tid = heapq.heappop(self._seen_heap)
            if self.seen.get(tid) == seen_ts:
                del self.seen[tid]

    def record(self, txn_id: str, ts: float, amount: float, line: float) -> None:
        if amount >= line:
            self.high[txn_id] = (ts, amount)
            heapq.heappush(self._high_heap, (ts, txn_id))
            self._evict_over_cap(self.high, self._high_heap, _MAX_HIGH, track_small=False)
        else:
            old = self.small.get(txn_id)
            if old is not None:
                self.small_total -= old[1]
            self.small[txn_id] = (ts, amount)
            self.small_total += amount
            heapq.heappush(self._small_heap, (ts, txn_id))
            self._evict_over_cap(self.small, self._small_heap, _MAX_SMALL, track_small=True)

    def empty(self) -> bool:
        return not self.high and not self.small and not self.seen


_MAX_HIGH, _MAX_SMALL = 1000, 50_000
_MAX_SEEN = 100_000
_SEEN_TTL_S = 86400.0


class _OutflowBook:
    """Per-sender ledger of recent transfers to new beneficiaries (in-process)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # senders with a transfer in the window; the least recently active is evicted past the cap, and a sender
        # whose window empties is dropped (the defaultdict used to keep every sender ever seen)
        self._by_sender: BoundedDict = BoundedDict(int(os.environ.get("AEGIS_OUTFLOW_MAX_SENDERS", "100000")))

    def _ledger(self, sender: str) -> _Ledger:
        led = self._by_sender.get(sender)
        if led is None:
            led = self._by_sender[sender] = _Ledger()
        else:
            self._by_sender.move_to_end(sender)
        return led

    def add(self, sender: str, ts: float, amount: float, txn_id: str, window: float) -> tuple[int, float]:
        """(transfers, total) in the window — every recorded transfer, split-size ones included."""
        n, total, _nh, _th = self.add_detail(sender, ts, amount, txn_id, window)
        return n, total

    def is_stale(self, sender: str, ts: float, window: float) -> bool:
        """True when an event is more than one active window behind the sender watermark."""
        with self._lock:
            led = self._by_sender.get(sender)
            return bool(led and led.max_event_ts is not None and ts < led.max_event_ts - window)

    def observe(self, sender: str, ts: float, amount: float, txn_id: str, window: float
                ) -> tuple[str, int, float, int, float]:
        """Atomically record a transfer and return ``(status, transfers, total, high_transfers, high_total)``.

        ``status`` is ``"stale"`` when ``ts`` is more than one active window behind the sender's event-time
        watermark; a stale event never touches ledger state. A duplicate transaction id also never touches state
        (it does not advance the watermark or expire entries). Both decisions happen under one lock so a chain
        cannot observe a stale check and then record against a newer concurrent event."""
        line = high_value_inr()
        with self._lock:
            led = self._ledger(sender)
            if led.max_event_ts is not None and ts < led.max_event_ts - window:
                return "stale", 0, 0.0, 0, 0.0
            # A seen-id entry can expire before an active entry when the configured window exceeds the 24 h
            # dedupe retention; table membership keeps that active transaction deduplicated too.
            if txn_id not in led.seen and txn_id not in led.high and txn_id not in led.small:
                if led.max_event_ts is None or ts > led.max_event_ts:
                    led.max_event_ts = ts
                led.expire(led.max_event_ts, window)
                led.remember(txn_id, ts)
                led.record(txn_id, ts, amount, line)
            high_total = sum(a for _, a in led.high.values())
            n, total = len(led.high) + len(led.small), high_total + max(0.0, led.small_total)
            out = ("ok", n, total, len(led.high), high_total)
            if led.empty():
                self._by_sender.pop(sender, None)
            return out

    def add_detail(self, sender: str, ts: float, amount: float, txn_id: str, window: float
                   ) -> tuple[int, float, int, float]:
        """(transfers, total, high-value transfers, high-value total) in the event-time window."""
        _status, n, total, n_high, high_total = self.observe(sender, ts, amount, txn_id, window)
        return n, total, n_high, high_total

    def claim_split_alert(self, sender: str, ts: float, window: float, txn: str = "") -> bool:
        """True the first time in a window that the split total raises a chain for ``sender``; False after. A
        payout run of 400 small transfers used to raise 201 chains, one per transfer past the line (Y5-5).
        Evaluating the SAME transfer again gives the same answer: storm mode asks ``is_fast_path`` and then
        ``_route`` asks again, and the second question used to find the claim spent (review round 7 O-2)."""
        with self._lock:
            led = self._by_sender.get(sender)
            if led is None:
                return True
            if led.split_alerted_at is not None and ts - led.split_alerted_at < window:
                return bool(txn) and led.split_alert_txn == txn
            led.split_alerted_at = ts
            led.split_alert_txn = txn
            return True

    def reset(self) -> None:
        with self._lock:
            self._by_sender.clear()


BOOK = _OutflowBook()


def split_floor_inr(alert: dict | None = None) -> float:
    """Transfers from this size up go into the ledger even below the high-value line (default: 1/20 of it). A
    treasury / service sender has no customer baseline, and IMPS caps a transfer at INR 5 lakh — exactly the
    default floor — so every one of its transfers to a new beneficiary is recorded (review round 4 S4-2)."""
    if alert is not None and is_treasury_sender(alert):
        return 0.0
    return _num(os.environ.get("AEGIS_OUTFLOW_SPLIT_FLOOR_INR")) or high_value_inr() / 20


_TXN_ID_KEYS = (
    "id", "txn_id", "transaction_id", "transactionId", "payment_id", "paymentId",
    "utr", "utr_number", "rrn",
    "source_event_id", "sourceEventId", "event_id", "eventId", "source_id", "sourceId",
    "bank_reference", "bank_ref", "reference",
)


def _canonical_text(value: Any) -> str:
    """Stable text for a digest field, including missing/None and malformed structured values."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, (set, frozenset)):
        return "set:" + json.dumps(sorted(_canonical_text(x) for x in value),
                                   ensure_ascii=False, separators=(",", ":"))
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        return repr(value)


def _txn_id(alert: dict) -> str:
    """The transfer's id; prefer explicit transaction/UTR/source-event ids, then a canonical digest.

    Every id-less transfer used to be "unknown", so the ledger counted the first and dropped the rest as
    duplicates (review round 3 G7-16). The digest normalises aware timestamps to Unix seconds so the same
    instant written with different timezone offsets still identifies one transfer. Fields are encoded as
    a JSON array rather than concatenated with a delimiter, so values containing that delimiter cannot
    collide with a different field split, and missing/malformed optional fields serialize deterministically.
    """
    if not isinstance(alert, dict):
        alert = {}
    for k in _TXN_ID_KEYS:
        v = alert.get(k)
        if isinstance(v, bool) or v is None or not isinstance(v, (str, int)):
            continue
        tid = str(v).strip()
        if tid:
            return tid
    ts, _reason = _parse_ts(alert)
    if ts is not None:
        time_key = f"epoch:{ts:.6f}"
    else:
        raw_ts = next((_canonical_text(alert.get(k)) for k in _TIMESTAMP_KEYS
                       if alert.get(k) not in (None, "")), "")
        time_key = f"raw:{raw_ts}"
    amount = _num(alert.get("amount_inr"))
    amount_key = repr(amount) if amount is not None else _canonical_text(alert.get("amount_inr"))
    fields = (
        _canonical_text(alert.get("user_id")), _sender(alert),
        _canonical_text(alert.get("beneficiary_account")), _canonical_text(alert.get("beneficiary")),
        amount_key, time_key, _canonical_text(alert.get("rail")),
        _canonical_text(alert.get("utr")), _canonical_text(alert.get("reference")),
    )
    key = json.dumps(fields, ensure_ascii=False, separators=(",", ":"))
    return "anon-" + hashlib.sha256(key.encode()).hexdigest()[:16]


def is_treasury_outflow(alert: dict) -> bool:
    """A high-value transfer to a new beneficiary — or a run of smaller ones that adds up to one. Only transfers
    at or above the line used to enter the ledger, so a drain split into 20 x INR 9 lakh never reached it
    (review round 3 G7-16). Smaller transfers (from ``split_floor_inr``) are recorded, and the alert fires once
    the window's total to new beneficiaries crosses the line."""
    if not isinstance(alert, dict):
        return False
    amount = _num(alert.get("amount_inr"))
    if amount is None or amount <= 0 or amount < split_floor_inr(alert):
        return False
    if not is_new_beneficiary(alert):
        return False
    ts, _reason = _parse_ts(alert)
    if ts is None or _ts_problem(ts) is not None:
        return True  # route candidate to the timestamp-quarantine chain; never silently drop it
    if amount >= high_value_inr():
        return True
    sender = _sender(alert)
    window = _window_s()
    txn = _txn_id(alert)
    status, _n, total, _nh, _th = BOOK.observe(sender, ts, amount, txn, window)
    if status == "stale":
        return True  # route stale candidate to the timestamp-quarantine chain
    # once per window per sender: the split total crossing the line is one finding, not one per later transfer
    return total >= high_value_inr() and BOOK.claim_split_alert(sender, ts, window, txn)


def _crore(inr: float) -> str:
    return f"INR {inr / 1e7:,.1f} crore"


def _quarantine_chain(alert: dict, *, sender: str, txn: str, treasury: bool, amount: float, reason: str
                      ) -> EvidenceChain:
    """A timestamp-invalid candidate is still a high-value new-beneficiary transfer: recommend a human hold and
    keep it out of burst aggregation. No automatic block is applied; it never sets ``outflow_breaker``."""
    conf = 0.85 if treasury else 0.75
    why = {
        "missing": "missing or malformed event timestamp",
        "naive_timestamp": "timezone-naive event timestamp (an explicit timezone offset is required)",
        "timestamp_unit": "unsupported or out-of-range numeric event timestamp unit (expected Unix seconds or milliseconds)",
        "invalid_timestamp": "event timestamp could not be safely converted",
        "future_skew": "event timestamp is further in the future than the allowed clock skew",
        "out_of_order": "event timestamp is older than the sender watermark by more than the active window",
    }.get(reason, "invalid event timestamp")
    why += "; excluded from burst aggregation and recommended for human review only (no automatic block applied)"
    chain = EvidenceChain(alert_id=txn, investigated_by="treasury", verdict="suspicious", confidence=conf)
    chain.evidence.append(EvidenceItem(
        source=str(alert.get("source") or "txn_stream"), weight="high",
        signal=f"{_crore(amount)} from {sender} to new beneficiary {alert.get('beneficiary_account', '?')} — {why}",
        raw_data={"amount_inr": amount, "sender": sender, "beneficiary": alert.get("beneficiary_account"),
                  "rail": alert.get("rail"), "treasury_sender": treasury,
                  "timestamp": alert.get("timestamp") or alert.get("event_time") or alert.get("@timestamp")}))
    chain.reasoning.append(ReasoningStep(step=1, action="Outflow guard timestamp quarantine", observation=why,
                                         conclusion="suspicious"))
    chain.recommended_actions.append(RecommendedAction(
        action_type="hold", target=f"txn:{txn}", requires_hitl=True, confidence=conf,
        reasoning=("Recommend a human hold on this transfer pending a call-back to a known contact; no automatic "
                   "block has been applied and it cannot be burst-aggregated until a valid event timestamp is available")))
    chain.recommended_actions.append(RecommendedAction(
        action_type="escalate_to_fraud_team", target=sender, requires_hitl=True, confidence=conf,
        reasoning="Verify the new beneficiary and event timestamp out of band before release"))
    chain.metadata["treasury"] = {"sender": sender, "treasury_sender": treasury, "timestamp_valid": False,
                                  "timestamp_reason": reason, "burst": False, "count": 0, "window_s": _window_s(),
                                  "total_inr": 0.0, "offshore": False, "auto_blocked": False}
    return chain.finalize()


def treasury_outflow_chain(alert: dict) -> EvidenceChain:
    amount = _num(alert.get("amount_inr")) or 0.0
    sender, txn = _sender(alert), _txn_id(alert)
    treasury = is_treasury_sender(alert)
    ts, parse_reason = _parse_ts(alert)
    problem = parse_reason or _ts_problem(ts)
    if problem is not None:
        return _quarantine_chain(alert, sender=sender, txn=txn, treasury=treasury, amount=amount,
                                 reason=problem)
    window = _window_s()
    status, count, total, n_high, high_total = BOOK.observe(sender, ts, amount, txn, window)
    if status == "stale":
        return _quarantine_chain(alert, sender=sender, txn=txn, treasury=treasury, amount=amount,
                                 reason="out_of_order")
    # Only transfers at or above the line count toward the drain burst that the breaker may hold on its own: three
    # ordinary INR 34 lakh supplier payments are not a drain (review round 4 S4-1). Splits below the line still
    # raise a human-review chain once they add up to the line.
    burst = n_high >= _burst_n() and high_total >= high_value_inr()
    s_geo, b_geo = str(alert.get("sender_geo") or ""), str(alert.get("beneficiary_geo") or "")
    offshore = bool(s_geo and b_geo and s_geo != b_geo)
    window_min = window / 60

    if burst:
        verdict, conf = "malicious", 0.95
        why = (f"{n_high} high-value transfers to new beneficiaries from {sender} within {window_min:.0f} min "
               f"({_crore(high_total)}) — the shape of a drain by a compromised signer")
    elif treasury:
        verdict, conf = "suspicious", 0.85
        why = f"{_crore(amount)} from treasury / service account {sender} to a new beneficiary"
    else:
        verdict, conf = "suspicious", 0.75
        why = f"{_crore(amount)} to a new beneficiary"
    if not burst and amount < high_value_inr():
        why += f" — one of {count} transfers to new beneficiaries in {window_min:.0f} min totalling {_crore(total)} (split below the high-value line)"

    chain = EvidenceChain(alert_id=txn, investigated_by="treasury", verdict=verdict, confidence=conf)
    chain.evidence.append(EvidenceItem(
        source=str(alert.get("source") or "txn_stream"), weight="high",
        signal=f"{_crore(amount)} via {alert.get('rail', '?')} from {sender} to new beneficiary "
               f"{alert.get('beneficiary_account', '?')}" + (f" ({s_geo} → {b_geo})" if offshore else ""),
        raw_data={"amount_inr": amount, "sender": sender, "beneficiary": alert.get("beneficiary_account"),
                  "rail": alert.get("rail"), "treasury_sender": treasury, "offshore": offshore}))
    chain.evidence.append(EvidenceItem(
        source="outflow_ledger", weight="high" if burst else "medium",
        signal=f"{count} high-value new-beneficiary transfer(s) from {sender} in the last {window_min:.0f} min, {_crore(total)}"))
    if treasury:
        chain.evidence.append(EvidenceItem(source="sender_profile", weight="medium",
                                           signal=f"{sender} is a treasury / service account: no customer baseline, "
                                                  "so velocity and rail checks cannot speak for it"))
    chain.reasoning.append(ReasoningStep(step=1, action="Outflow guard fast path (no LLM verdict)", observation=why,
                                         conclusion=verdict))

    if burst:
        chain.recommended_actions.append(RecommendedAction(
            action_type="hold", target=f"outbound:{sender}", requires_hitl=False, confidence=conf,
            reasoning=(f"Hold ALL outbound payments from {sender}: {why}. Reversible — release once the signer "
                       "is verified clean. Runs without waiting only when the outflow circuit breaker is live.")))
        chain.recommended_actions.append(RecommendedAction(
            action_type="escalate_to_fraud_team", target=sender, requires_hitl=True, confidence=conf,
            reasoning="Recall the transfers already sent (SWIFT gpi recall / beneficiary-bank freeze) — minutes matter"))
        chain.recommended_actions.append(RecommendedAction(
            action_type="escalate", target=txn, requires_hitl=True, confidence=conf,
            reasoning=("Treat the payment signer as compromised: check its audit log for policy or allowlist changes "
                       "and who had interactive access to it in the last 48 h")))
    else:
        chain.recommended_actions.append(RecommendedAction(
            action_type="hold", target=f"txn:{txn}", requires_hitl=True, confidence=conf,
            reasoning=f"Recommend a human hold on this transfer pending a call-back to a known contact: {why}"))
        chain.recommended_actions.append(RecommendedAction(
            action_type="escalate_to_fraud_team", target=sender, requires_hitl=True, confidence=conf,
            reasoning="Verify the new beneficiary out of band before release"))
    chain.metadata["treasury"] = {"sender": sender, "treasury_sender": treasury, "burst": burst, "count": count,
                                  "window_s": _window_s(), "total_inr": total, "offshore": offshore}
    if burst:
        chain.metadata["outflow_breaker"] = True
    return chain.finalize()


__all__ = [
    "BOOK",
    "high_value_inr",
    "is_new_beneficiary",
    "is_treasury_outflow",
    "is_treasury_sender",
    "split_floor_inr",
    "treasury_outflow_chain",
]
