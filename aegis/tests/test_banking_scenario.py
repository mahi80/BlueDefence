"""Tests for the offline deterministic Indian banking scenario runner."""
from __future__ import annotations

import json

from aegis.eval.banking_scenario import run_scenario


def test_synthetic_scenario_uses_existing_fast_paths(monkeypatch):
    monkeypatch.setenv("AEGIS_HIGH_VALUE_INR", "10000000")
    monkeypatch.setenv("AEGIS_OUTFLOW_BURST_N", "3")
    monkeypatch.setenv("AEGIS_OUTFLOW_WINDOW_S", "1800")
    monkeypatch.setenv("AEGIS_CROWN_JEWELS", "payment,signer,hsm,swift,treasury,vault,kms,core-banking")
    monkeypatch.setenv("AEGIS_PRIVILEGED_USERS", "syn-svc-payments")
    monkeypatch.setenv("AEGIS_PRIVILEGED_HOSTS", "syn-payment-ops-01")

    result = run_scenario()
    assert result["live_enforcement"] is False
    assert result["execution_mode"] == "offline_deterministic_fast_paths"
    assert result["summary"]["payment_stages"] == 3
    assert result["summary"]["treasury_matches"] == 3
    assert result["summary"]["detected_stages"] == 6
    assert result["summary"]["context_only_stages"] == 2
    assert result["summary"]["final_payment_verdict"] == "malicious"
    assert result["summary"]["production_connectors_invoked"] is False

    by_id = {stage["stage_id"]: stage for stage in result["stages"]}
    assert by_id["S1"]["detector"] == "privileged"
    assert by_id["S1"]["verdict"] == "malicious"
    assert by_id["S2"]["detector"] == "object_walk"
    assert by_id["S2"]["verdict"] == "malicious"
    assert by_id["S3"]["detector"] == "privileged"
    assert by_id["S3"]["verdict"] == "malicious"
    final_payment = by_id["S5B"]
    assert final_payment["detector"] == "treasury"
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
    monkeypatch.setenv("AEGIS_PRIVILEGED_USERS", "syn-svc-payments")
    monkeypatch.setenv("AEGIS_PRIVILEGED_HOSTS", "syn-payment-ops-01")
    from aegis.eval.banking_scenario import main

    output = tmp_path / "report.json"
    assert main(["--output", str(output)]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["summary"]["final_payment_verdict"] == "malicious"
