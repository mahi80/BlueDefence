"""Tests for the executable offline Indian banking scenario runner."""
from __future__ import annotations

import json

from aegis.agents.orchestrator import treasury
from aegis.eval.banking_scenario import run_scenario


def test_synthetic_scenario_runs_payment_events_through_real_treasury_path(monkeypatch, tmp_path):
    monkeypatch.setenv("AEGIS_HIGH_VALUE_INR", "10000000")
    monkeypatch.setenv("AEGIS_OUTFLOW_BURST_N", "3")
    monkeypatch.setenv("AEGIS_OUTFLOW_WINDOW_S", "1800")

    result = run_scenario()
    assert result["live_enforcement"] is False
    assert result["execution_mode"] == "offline_deterministic_treasury_only"
    assert result["summary"]["payment_stages"] == 3
    assert result["summary"]["treasury_matches"] == 3
    assert result["summary"]["final_payment_verdict"] == "malicious"
    assert result["summary"]["non_payment_stages_are_context_only"] is True

    final_payment = [
        stage for stage in result["stages"]
        if stage["event_type"] == "payment.initiated"
    ][-1]
    assert any(
        action["type"] == "hold"
        and action["target"] == "outbound:TREASURY-SYN-01"
        for action in final_payment["actions"]
    )
    assert any(action["requires_hitl"] for action in final_payment["actions"])


def test_runner_can_write_json_report(monkeypatch, tmp_path):
    monkeypatch.setenv("AEGIS_HIGH_VALUE_INR", "10000000")
    monkeypatch.setenv("AEGIS_OUTFLOW_BURST_N", "3")
    monkeypatch.setenv("AEGIS_OUTFLOW_WINDOW_S", "1800")
    from aegis.eval.banking_scenario import main

    output = tmp_path / "report.json"
    assert main(["--output", str(output)]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["summary"]["final_payment_verdict"] == "malicious"
