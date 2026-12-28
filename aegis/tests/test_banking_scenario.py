"""Tests for the honest, offline banking fixture contract checker."""
from __future__ import annotations

import json

import pytest

from aegis.eval.banking_scenario import (
    DEFAULT_SCENARIO,
    _canonical_alert,
    _stage_issues,
    _timestamp_issue,
    run_scenario,
)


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


def test_scenario_fixture_is_structurally_valid_and_ordered():
    report = run_scenario()
    assert report["fixture_valid"] is True
    assert report["summary"]["contract_check_stages"] == report["summary"]["total_stages"] == 8
    assert report["summary"]["stages_with_issues"] == 0
    assert all(not stage["field_issues"] for stage in report["stages"])

    scenario = json.loads(DEFAULT_SCENARIO.read_text(encoding="utf-8"))
    stages = scenario["stages"]
    timestamps = [stage["timestamp"] for stage in stages]
    assert timestamps == sorted(timestamps) and len(set(timestamps)) == len(timestamps)
    by_id = {stage["id"]: stage for stage in stages}
    assert by_id["S4"]["expected"]["verdict"] == "suspicious"
    assert by_id["S5"]["expected"]["verdict"] == "suspicious"
    assert by_id["S5B"]["expected"]["verdict"] == "malicious"
    assert "outbound hold" not in by_id["S5"]["expected"]["handling"].lower()
    assert by_id["S6"]["event"]["requested_action"] == "hold outbound:TREASURY-SYN-01"
    assert by_id["S7"]["event"]["target"] == "outbound:TREASURY-SYN-01"
    payments = [stage for stage in stages if stage["event_type"] == "payment.initiated"]
    assert [stage["event"]["sender_account"] for stage in payments] == ["TREASURY-SYN-01"] * 3


def test_runner_reports_structural_issues_without_claiming_detection(tmp_path):
    fixture = {
        "scenario_id": "BAD-FIXTURE",
        "stages": [
            {"id": "S1", "source": "x", "event_type": "y", "timestamp": "not-a-time", "event": {}},
            "not-an-object",
        ],
    }
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")
    report = run_scenario(path)
    assert report["fixture_valid"] is False
    assert report["detectors_executed"] is False and report["live_enforcement"] is False
    assert report["summary"]["contract_check_stages"] == 2
    assert report["summary"]["stages_with_issues"] == 2
    assert report["summary"]["detected_stages"] == 0
    assert report["summary"]["final_payment_verdict"] is None
    assert all(
        stage["evaluation"] == "contract_check_only"
        and stage["verdict"] == "not_evaluated"
        and stage["detected"] is False
        for stage in report["stages"]
    )
    assert "timestamp is not ISO-8601" in report["stages"][0]["field_issues"]
    assert "missing or invalid event object" in report["stages"][0]["field_issues"]
    assert "stage is not an object" in report["stages"][1]["field_issues"]


def test_canonical_alert_prefers_event_timestamp_and_does_not_mutate_stage():
    stage = {
        "timestamp": "2026-01-12T09:00:00Z",
        "event": {"alert_id": "A", "timestamp": "2026-01-12T08:59:00Z"},
    }
    snapshot = json.loads(json.dumps(stage))
    alert = _canonical_alert(stage)
    assert alert["timestamp"] == "2026-01-12T08:59:00Z"
    assert stage == snapshot


def _valid_stage(timestamp="2026-01-12T09:00:00Z", event=None):
    return {
        "id": "S1",
        "source": "txn_stream",
        "event_type": "payment.initiated",
        "timestamp": timestamp,
        "event": event if event is not None else {"amount_inr": 10_000_000},
    }


def test_fixture_timestamp_contract_accepts_utc_z():
    assert _stage_issues(_valid_stage("2026-01-12T09:00:00Z")) == []
    assert _timestamp_issue("2026-01-12T09:00:00Z") is None


def test_fixture_timestamp_contract_accepts_positive_offset():
    assert _stage_issues(_valid_stage("2026-01-12T14:30:00+05:30")) == []
    assert _timestamp_issue("2026-01-12T14:30:00+05:30") is None


def test_fixture_timestamp_contract_accepts_negative_offset():
    assert _stage_issues(_valid_stage("2026-01-12T04:00:00-05:00")) == []
    assert _timestamp_issue("2026-01-12T04:00:00-05:00") is None


@pytest.mark.parametrize("timestamp", ["2026-01-12T09:00:00", "2026-01-12 09:00:00.123456"])
def test_fixture_timestamp_contract_rejects_naive_iso_timestamps(timestamp):
    issues = _stage_issues(_valid_stage(timestamp))
    assert issues == ["timestamp is timezone-naive (explicit timezone offset required)"]


@pytest.mark.parametrize("timestamp", ["", "   ", None, 1_790_000_000])
def test_fixture_timestamp_contract_rejects_empty_or_non_string_timestamps(timestamp):
    assert "missing or invalid timestamp" in _stage_issues(_valid_stage(timestamp))


@pytest.mark.parametrize("timestamp", [
    "not-a-timestamp",
    "2026-13-01T00:00:00Z",
    "2026-01-12T25:00:00Z",
    "2026-01-12T09:00:00+05:30junk",
])
def test_fixture_timestamp_contract_rejects_malformed_timestamps(timestamp):
    assert "timestamp is not ISO-8601" in _stage_issues(_valid_stage(timestamp))


@pytest.mark.parametrize("timestamp", [
    "2026-01-12T09:00:00+24:00",
    "2026-01-12T09:00:00+25:00",
    "2026-01-12T09:00:00+05:75",
    "2026-01-12T09:00:00+0560",
    "2026-01-12T09:00:00+05:30:99",
    "2026-01-12T09:00:00Z+05:30",
])
def test_fixture_timestamp_contract_rejects_invalid_timezone_offsets(timestamp):
    assert "timestamp is not ISO-8601" in _stage_issues(_valid_stage(timestamp))


def test_fixture_timestamp_contract_accepts_supported_year_9999_boundary():
    assert _timestamp_issue("9999-12-31T23:59:59+00:00") is None
    assert _timestamp_issue("9999-12-31T23:59:59+05:30") is None


@pytest.mark.parametrize("timestamp", [
    "0001-01-01T00:00:00Z",
    "0001-01-01T00:00:00+14:00",
    "9999-12-31T23:59:59.999999Z",
    "9999-12-31T23:59:59-01:00",
    "9999-12-31T23:59:59-14:00",
])
def test_fixture_timestamp_contract_handles_extreme_datetimes_safely(timestamp):
    issues = _stage_issues(_valid_stage(timestamp))
    assert len(issues) == 1
    assert issues[0].startswith("timestamp ")
    assert "outside the supported range" in issues[0] or "safely converted" in issues[0]


def test_fixture_event_timestamp_must_also_have_an_explicit_offset():
    event = {"amount_inr": 10_000_000, "timestamp": "2026-01-12T09:00:00"}
    issues = _stage_issues(_valid_stage(event=event))
    assert any("event timestamp" in issue and "timezone-naive" in issue for issue in issues)


def test_invalid_fixture_timestamps_are_contract_issues_not_detections(tmp_path):
    fixture = {
        "scenario_id": "INVALID-TIMESTAMP",
        "stages": [
            _valid_stage("2026-01-12T09:00:00") | {"id": "S1"},
            _valid_stage("0001-01-01T00:00:00Z") | {"id": "S2"},
        ],
    }
    path = tmp_path / "invalid_timestamps.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")
    report = run_scenario(path)
    assert report["fixture_valid"] is False
    assert report["detectors_executed"] is False
    assert report["live_enforcement"] is False
    assert report["summary"]["detected_stages"] == 0
    assert report["summary"]["treasury_matches"] == 0
    assert report["summary"]["final_payment_verdict"] is None
    assert report["summary"]["production_connectors_invoked"] is False
    assert report["summary"]["stages_with_issues"] == 2
    assert any("timezone-naive" in issue for issue in report["stages"][0]["field_issues"])
    assert any("timestamp" in issue for issue in report["stages"][1]["field_issues"])
    assert all(
        stage["evaluation"] == "contract_check_only"
        and stage["detected"] is False
        and stage["verdict"] == "not_evaluated"
        for stage in report["stages"]
    )


def test_scenario_runner_never_invokes_detectors_or_enforcement(tmp_path, monkeypatch):
    import aegis.eval.banking_scenario as banking_scenario
    from aegis.agents.api_abuse.object_walk import ObjectWalkDetector
    from aegis.agents.orchestrator import treasury
    from aegis.agents.orchestrator.agent import SOCOrchestrator
    from aegis.agents.response.breaker import OutflowBreaker

    def fail(*args, **kwargs):
        raise AssertionError("fixture checker must not call detectors or enforcement")

    monkeypatch.setattr(SOCOrchestrator, "handle", fail)
    monkeypatch.setattr(treasury, "is_treasury_outflow", fail)
    monkeypatch.setattr(treasury, "treasury_outflow_chain", fail)
    monkeypatch.setattr(ObjectWalkDetector, "observe", fail)
    monkeypatch.setattr(OutflowBreaker, "check", fail)
    output = tmp_path / "report.json"
    assert banking_scenario.main(["--output", str(output)]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["execution_mode"] == "fixture_contract_check_only"
    assert report["detectors_executed"] is False
    assert report["live_enforcement"] is False
    assert report["summary"]["detected_stages"] == 0
    assert report["summary"]["final_payment_verdict"] is None
    assert report["summary"]["production_connectors_invoked"] is False
