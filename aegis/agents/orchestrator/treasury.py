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

Treasury senders: ``AEGIS_TREASURY_ACCOUNTS`` (comma-separated ids or prefixes) plus any account id
containing TREASURY, NOSTRO, VOSTRO or SETTLEMENT; a sending user id starting ``svc_`` is a service
identity and counts the same.
"""

from __future__ import annotations

import os
import threading
from collections import OrderedDict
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


def _ts(alert: dict) -> float | None:
    """Return authoritative event time; missing or malformed timestamps are never replaced by arrival time."""
    for k in ("timestamp", "event_time", "@timestamp"):
        v = alert.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return float(v)
        if isinstance(v, str) and v.strip():
            try:
                parsed = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    from datetime import timezone
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.timestamp()
            except ValueError:
                continue
    return None


class _Ledger:
    """One sender's window: high-value and split-size transfers kept apart, so a payout run of thousands of small
    transfers cannot evict the high-value ones (a 1,000-entry deque did: a 3 x INR 2 crore drain with a 1,098-payout
    run between the transfers read as no burst — review round 5 Y5-5)."""

    __slots__ = ("high", "small", "small_total", "split_alert_txn", "split_alerted_at", "seen", "max_event_ts")

    def __init__(self) -> None:
        self.high: OrderedDict[str, tuple[float, float]] = OrderedDict()     # txn id -> (ts, amount), oldest first
        self.small: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self.small_total = 0.0
        self.split_alerted_at: float | None = None   # when this window's split total last raised a chain
        self.split_alert_txn = ""                     # the transfer that raised it (re-evaluating it says True again)
        self.seen: OrderedDict[str, float] = OrderedDict()  # dedupe retention is independent of the active burst window
        self.max_event_ts: float | None = None

    def expire(self, now: float, window: float) -> None:
        """Evict by event time, not insertion order; late records cannot pin expired entries."""
        cutoff = now - window
        self.high = OrderedDict((k, v) for k, v in self.high.items() if v[0] >= cutoff)
        self.small = OrderedDict((k, v) for k, v in self.small.items() if v[0] >= cutoff)
        self.small_total = sum(amount for _, amount in self.small.values())
        # Retain transaction identities for 24h even after they leave the burst window.
        dedupe_cutoff = now - 86400.0
        self.seen = OrderedDict((k, ts) for k, ts in self.seen.items() if ts >= dedupe_cutoff)
        if self.split_alerted_at is not None and self.split_alerted_at < cutoff:
            self.split_alerted_at = None

    def empty(self) -> bool:
        return not self.high and not self.small and not self.seen


_MAX_HIGH, _MAX_SMALL = 1000, 50_000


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
        """Reject an event arriving more than one active window behind the sender watermark."""
        with self._lock:
            led = self._by_sender.get(sender)
            return bool(led and led.max_event_ts is not None and ts < led.max_event_ts - window)

    def add_detail(self, sender: str, ts: float, amount: float, txn_id: str, window: float
                   ) -> tuple[int, float, int, float]:
        """(transfers, total, high-value transfers, high-value total) in the event-time window."""
        line = high_value_inr()
        with self._lock:
            led = self._ledger(sender)
            if led.max_event_ts is not None and ts < led.max_event_ts - window:
                return (0, 0.0, 0, 0.0)
            newest = max(ts, led.max_event_ts if led.max_event_ts is not None else ts)
            led.max_event_ts = newest
            led.expire(newest, window)
            if txn_id not in led.seen:
                led.seen[txn_id] = ts
                while len(led.seen) > 100_000:
                    led.seen.popitem(last=False)
                if amount >= line:
                    led.high[txn_id] = (ts, amount)
                else:
                    led.small[txn_id] = (ts, amount)
                    led.small_total += amount
                while len(led.high) > _MAX_HIGH:
                    led.high.popitem(last=False)
                while len(led.small) > _MAX_SMALL:
                    _, (_, a) = led.small.popitem(last=False)
                    led.small_total -= a
                # Keep bounded eviction order aligned with event time even when records arrive out of order.
                led.high = OrderedDict(sorted(led.high.items(), key=lambda item: item[1][0]))
                led.small = OrderedDict(sorted(led.small.items(), key=lambda item: item[1][0]))
            high_total = sum(a for _, a in led.high.values())
            n, total = len(led.high) + len(led.small), high_total + max(0.0, led.small_total)
            out = (n, total, len(led.high), high_total)
            if led.empty():
                self._by_sender.pop(sender, None)
            return out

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


def _txn_id(alert: dict) -> str:
    """The transfer's id; without one, a digest of what identifies it. Every id-less transfer used to be
    "unknown", so the ledger counted the first and dropped the rest as duplicates (review round 3 G7-16)."""
    tid = alert.get("id") or alert.get("txn_id") or alert.get("transaction_id")
    if tid:
        return str(tid)
    import hashlib
    key = "|".join(str(alert.get(k, "")) for k in ("user_id", "sender_account", "beneficiary_account", "beneficiary",
                                                      "amount_inr", "timestamp", "event_time", "utr", "reference"))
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
    ts = _ts(alert)
    if ts is None:
        return True  # route candidate to the timestamp-quarantine chain; never silently drop it
    sender = _sender(alert)
    if BOOK.is_stale(sender, ts, _window_s()):
        return True  # route stale candidate to the timestamp-quarantine chain
    if amount >= high_value_inr():
        return True
    _n, total = BOOK.add(sender, ts, amount, _txn_id(alert), _window_s())
    # once per window per sender: the split total crossing the line is one finding, not one per later transfer
    return total >= high_value_inr() and BOOK.claim_split_alert(sender, ts, _window_s(), _txn_id(alert))


def _crore(inr: float) -> str:
    return f"INR {inr / 1e7:,.1f} crore"


def treasury_outflow_chain(alert: dict) -> EvidenceChain:
    amount = _num(alert.get("amount_inr")) or 0.0
    sender, txn = _sender(alert), _txn_id(alert)
    treasury = is_treasury_sender(alert)
    ts = _ts(alert)
    stale = ts is not None and BOOK.is_stale(sender, ts, _window_s())
    if ts is None or stale:
        chain = EvidenceChain(alert_id=txn, investigated_by="treasury", verdict="suspicious", confidence=0.50)
        reason = ("missing or malformed event timestamp" if ts is None else
                  "event timestamp is older than the sender watermark by more than the active window")
        reason += "; payment quarantined from burst aggregation"
        chain.evidence.append(EvidenceItem(source=str(alert.get("source") or "txn_stream"), weight="medium",
                                           signal=reason, raw_data={"timestamp": alert.get("timestamp") or alert.get("event_time")}))
        chain.reasoning.append(ReasoningStep(step=1, action="Treasury timestamp guard", observation=reason,
                                             conclusion="suspicious"))
        chain.metadata["treasury"] = {"sender": sender, "timestamp_valid": False,
                                      "timestamp_reason": "missing" if ts is None else "out_of_order",
                                      "burst": False, "count": 0}
        return chain.finalize()
    count, total, n_high, high_total = BOOK.add_detail(sender, ts, amount, txn, _window_s())
    # Only transfers at or above the line count toward the drain burst that the breaker may hold on its own: three
    # ordinary INR 34 lakh supplier payments are not a drain (review round 4 S4-1). Splits below the line still
    # raise a human-held chain once they add up to the line.
    burst = n_high >= _burst_n() and high_total >= high_value_inr()
    s_geo, b_geo = str(alert.get("sender_geo") or ""), str(alert.get("beneficiary_geo") or "")
    offshore = bool(s_geo and b_geo and s_geo != b_geo)
    window_min = _window_s() / 60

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
            reasoning=f"Hold this transfer pending a call-back to a known contact: {why}"))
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
