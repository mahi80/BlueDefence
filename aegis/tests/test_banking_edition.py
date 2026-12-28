"""Regression tests for the Indian Banking Security Edition's existing treasury fast path.

Synthetic events only; no bank or customer data and no live connector calls.
"""
from __future__ import annotations

from aegis.agents.orchestrator import treasury


def _event(txn_id: str, *, amount: int = 12_500_000, ts: str = "2026-01-12T09:00:00+00:00") -> dict:
    return {
        "id": txn_id,
        "timestamp": ts,
        "sender_account": "TREASURY-SYN-01",
        "user_id": "svc_synthetic_payments",
        "beneficiary_account": f"SYN-BEN-{txn_id}",
        "new_beneficiary": True,
        "amount_inr": amount,
        "rail": "RTGS",
        "sender_geo": "IN",
        "beneficiary_geo": "IN",
    }


def test_single_high_value_treasury_transfer_is_held_for_human(monkeypatch):
    monkeypatch.setenv("AEGIS_HIGH_VALUE_INR", "10000000")
    monkeypatch.setenv("AEGIS_OUTFLOW_WINDOW_S", "1800")
    treasury.BOOK.reset()

    alert = _event("SYN-TXN-SINGLE")
    assert treasury.is_treasury_outflow(alert) is True
    chain = treasury.treasury_outflow_chain(alert)

    assert chain.verdict == "suspicious"
    hold = next(a for a in chain.recommended_actions if a.action_type == "hold")
    assert hold.requires_hitl is True
    assert hold.target == "txn:SYN-TXN-SINGLE"


def test_three_high_value_new_beneficiary_transfers_raise_drain_signal(monkeypatch):
    monkeypatch.setenv("AEGIS_HIGH_VALUE_INR", "10000000")
    monkeypatch.setenv("AEGIS_OUTFLOW_BURST_N", "3")
    monkeypatch.setenv("AEGIS_OUTFLOW_WINDOW_S", "1800")
    treasury.BOOK.reset()

    chains = []
    for i, minute in enumerate((0, 2, 4), start=1):
        ts = f"2026-01-12T09:{minute:02d}:00+00:00"
        alert = _event(f"SYN-TXN-BURST-{i}", ts=ts)
        assert treasury.is_treasury_outflow(alert) is True
        chains.append(treasury.treasury_outflow_chain(alert))

    final = chains[-1]
    assert final.verdict == "malicious"
    assert final.metadata["treasury"]["burst"] is True
    assert final.metadata["outflow_breaker"] is True
    hold = next(a for a in final.recommended_actions if a.action_type == "hold")
    assert hold.target == "outbound:TREASURY-SYN-01"
    assert hold.requires_hitl is False  # only the configured live breaker may act; default remains shadow


def test_known_beneficiary_does_not_enter_new_beneficiary_fast_path(monkeypatch):
    monkeypatch.setenv("AEGIS_HIGH_VALUE_INR", "10000000")
    treasury.BOOK.reset()

    alert = _event("SYN-TXN-KNOWN")
    alert["new_beneficiary"] = False
    assert treasury.is_treasury_outflow(alert) is False
