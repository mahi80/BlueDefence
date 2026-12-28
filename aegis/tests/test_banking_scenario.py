"""Tests for the honest, offline banking fixture contract checker."""
from __future__ import annotations

import json

from aegis.eval.banking_scenario import _canonical_alert, run_scenario


def test_scenario_runner_does_not_claim_detector_execution():
    result = run_scenario()
    assert result["execution_mode"] == "fixture_contract_check_only"
    assert result["detectors_executed"] is False
    assert result["live_enforcement"] is False
    assert result["summary"]["payment_stages"] == 3
    assert result["summary"]["detected_stages"] == 0
    assert result["summary"]["treasury_matches"] == 0
    assert result["summary"]["final_payment_verdict"] is None
    assert result["summary"]["production_connectors_invoked"] is False
    assert all(not stage["detected"] and stage["verdict"] == "not_evaluated" for stage in result["stages"])


def test_fixture_adapter_preserves_benign_and_adverse_fields_without_fabrication():
    benign_stages = [
        {"id": "S1", "source": "idp", "timestamp": "2026-01-12T09:00:00Z",
         "event": {"event": "beneficiary_allowlist_updated", "target": "payment signer",
                   "ticket_id": "CHG-123", "outside_change_window": False, "dual_control": True}},
        {"id": "S2", "source": "api_gateway", "timestamp": "2026-01-12T09:02:00Z",
         "event": {"request_count": 240, "authorization_denials": 0, "distinct_object_ids": 240}},
        {"id": "S3", "source": "edr", "timestamp": "2026-01-12T09:04:00Z",
         "event": {"event": "process_started", "source": "endpoint_sensor", "host_role": "finance",
                   "host_id": "SYN-HOST-01"}},
    ]
    expected = [
        {"event": "beneficiary_allowlist_updated", "target": "payment signer", "ticket_id": "CHG-123",
         "outside_change_window": False, "dual_control": True, "timestamp": "2026-01-12T09:00:00Z"},
        {"request_count": 240, "authorization_denials": 0, "distinct_object_ids": 240,
         "timestamp": "2026-01-12T09:02:00Z"},
        {"event": "process_started", "source": "endpoint_sensor", "host_role": "finance",
         "host_id": "SYN-HOST-01", "timestamp": "2026-01-12T09:04:00Z"},
    ]
    assert [_canonical_alert(stage) for stage in benign_stages] == expected


def test_scenario_payment_timestamps_are_promoted_from_stage():
    result = run_scenario()
    by_id = {stage["stage_id"]: stage for stage in result["stages"]}
    assert by_id["S4"]["event_fields"]["timestamp"] == "2026-01-12T09:06:00Z"
    assert by_id["S5"]["event_fields"]["timestamp"] == "2026-01-12T09:08:00Z"
    assert by_id["S5B"]["event_fields"]["timestamp"] == "2026-01-12T09:10:00Z"


def test_real_object_walk_detector_generates_behavioural_alert_without_ownership():
    from aegis.agents.api_abuse.object_walk import ObjectWalkDetector

    detector = ObjectWalkDetector(window_s=120, distinct_min=10, reemit_s=60)
    alert = None
    for i in range(12):
        alert = detector.observe({
            "principal": "synthetic-principal",
            "path": f"/v1/customer-records/{100001 + i}",
            "method": "GET",
            "status": 404,
            "client_ip": "198.51.100.24",
            "ts": 1000.0 + i * 0.2,
            "request_id": f"synthetic-request-{i}",
        }) or alert
    assert alert is not None
    assert alert["alert_type"] == "object_walk"
    assert alert["object_walk"]["level"] == "behavioural"
    assert alert["object_walk"]["ownership_source"] == "none"

    from aegis.agents.orchestrator.bola import object_walk_chain
    chain = object_walk_chain(alert)
    assert chain.verdict == "suspicious"


def test_benign_privileged_control_change_stays_benign():
    from aegis.agents.orchestrator.privileged import is_privileged_event, privileged_chain

    alert = {
        "id": "S1-BENIGN",
        "source": "iam_audit",
        "event": "beneficiary_allowlist_updated",
        "target": "payment signer",
        "change_ticket": "CHG-SYN-123",
        "outside_change_window": False,
        "dual_control": True,
    }
    assert is_privileged_event(alert)
    assert privileged_chain(alert).verdict == "benign"


def test_benign_endpoint_event_does_not_enter_privileged_path():
    from aegis.agents.orchestrator.privileged import is_privileged_event

    alert = {
        "id": "S3-BENIGN",
        "source": "endpoint_sensor",
        "event": "process_started",
        "host": "SYN-HOST-01",
        "host_role": "finance",
        "user_id": "SYN-USER-01",
    }
    assert not is_privileged_event(alert)


def test_runner_can_write_json_report(tmp_path):
    from aegis.eval.banking_scenario import main

    output = tmp_path / "report.json"
    assert main(["--output", str(output)]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["detectors_executed"] is False
    assert report["summary"]["detected_stages"] == 0
