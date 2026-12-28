"""Validate the shape of a synthetic banking fixture without claiming detections.

The scenario contains source-like example fields, not raw production telemetry. This
runner checks that each stage is structurally readable and preserves its event fields.
It deliberately does not call detectors, orchestrator routing, audit sealing, HITL,
breakers, or connectors. No live integration or production readiness is implied.
"""
from __future__ import annotations

import argparse
import json
import math
import re
from datetime import datetime
from pathlib import Path
from typing import Any

DEFAULT_SCENARIO = Path(__file__).resolve().parents[2] / "docs" / "banking" / "axis_style_synthetic_scenario.json"
_MAX_EPOCH_S = 253402300799.0  # 9999-12-31T23:59:59Z
_OFFSET_RE = re.compile(r"([+-])([0-9]{2}):?([0-9]{2})(?::?([0-9]{2}))?$")


def _valid_offset_suffix(value: str) -> bool:
    """Reject malformed numeric offsets that ``fromisoformat`` would silently normalize (e.g. +05:75)."""
    if value.endswith(("Z", "z")):
        return True
    match = _OFFSET_RE.search(value)
    if match is None:
        return True
    hours, minutes, seconds = int(match.group(2)), int(match.group(3)), match.group(4)
    return hours < 24 and minutes < 60 and (seconds is None or int(seconds) < 60)


def _canonical_alert(stage: dict[str, Any]) -> dict[str, Any]:
    """Return fixture event fields faithfully; only promote the stage timestamp when absent."""
    event = dict(stage.get("event") or {})
    if "timestamp" not in event and stage.get("timestamp") is not None:
        event["timestamp"] = stage["timestamp"]
    return event


def _timestamp_issue(value: str) -> str | None:
    """Check that a fixture timestamp is timezone-aware and safely convertible."""
    if not isinstance(value, str):
        return "timestamp is not ISO-8601"
    stripped = value.strip()
    if not _valid_offset_suffix(stripped):
        return "timestamp is not ISO-8601"
    try:
        parsed = datetime.fromisoformat(stripped.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return "timestamp is not ISO-8601"
    except (OSError, OverflowError):
        return "timestamp could not be safely converted"
    try:
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return "timestamp is timezone-naive (explicit timezone offset required)"
        epoch = parsed.timestamp()
    except (OSError, OverflowError, ValueError):
        return "timestamp could not be safely converted"
    if not math.isfinite(epoch) or epoch < 0 or epoch > _MAX_EPOCH_S:
        return "timestamp is outside the supported range"
    return None


def _stage_issues(stage: Any) -> list[str]:
    """Structural contract checks only; never a detection verdict."""
    if not isinstance(stage, dict):
        return ["stage is not an object"]
    issues: list[str] = []
    for key in ("id", "source", "event_type"):
        value = stage.get(key)
        if not isinstance(value, str) or not value.strip():
            issues.append(f"missing or invalid {key}")
    ts = stage.get("timestamp")
    if not isinstance(ts, str) or not ts.strip():
        issues.append("missing or invalid timestamp")
    else:
        issue = _timestamp_issue(ts)
        if issue:
            issues.append(issue)
    event = stage.get("event")
    if not isinstance(event, dict) or not event:
        issues.append("missing or invalid event object")
    else:
        for key in ("timestamp", "event_time", "@timestamp"):
            if key in event and event.get(key) is not None:
                ev_ts = event.get(key)
                if not isinstance(ev_ts, str) or not ev_ts.strip():
                    issues.append(f"event {key} is missing or invalid")
                    continue
                issue = _timestamp_issue(ev_ts)
                if issue:
                    issues.append(f"event {key}: {issue}")
    return issues


def run_scenario(path: Path = DEFAULT_SCENARIO) -> dict[str, Any]:
    scenario = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(scenario, dict):
        raise ValueError("banking scenario fixture must be a JSON object")
    raw_stages = scenario.get("stages")
    fixture_issues: list[str] = []
    if not isinstance(raw_stages, list):
        fixture_issues.append("stages is not a list")
        raw_stages = []
    evaluated = []
    for stage in raw_stages:
        event = _canonical_alert(stage) if isinstance(stage, dict) else {}
        issues = _stage_issues(stage)
        evaluated.append({
            "stage_id": stage.get("id") if isinstance(stage, dict) else None,
            "name": stage.get("name") if isinstance(stage, dict) else None,
            "source": stage.get("source") if isinstance(stage, dict) else None,
            "event_type": stage.get("event_type") if isinstance(stage, dict) else None,
            "evaluation": "contract_check_only",
            "field_issues": issues,
            "detected": False,
            "verdict": "not_evaluated",
            "event_fields": event,
        })
    stages_with_issues = sum(1 for row in evaluated if row["field_issues"])
    return {
        "scenario_id": scenario.get("scenario_id"),
        "classification": scenario.get("classification"),
        "disclaimer": scenario.get("disclaimer"),
        "execution_mode": "fixture_contract_check_only",
        "fixture_valid": not fixture_issues and stages_with_issues == 0,
        "fixture_issues": fixture_issues,
        "detectors_executed": False,
        "live_enforcement": False,
        "stages": evaluated,
        "summary": {
            "total_stages": len(evaluated),
            "payment_stages": sum(r.get("event_type") == "payment.initiated" for r in evaluated),
            "contract_check_stages": len(evaluated),
            "stages_with_issues": stages_with_issues,
            "detected_stages": 0,
            "treasury_matches": 0,
            "final_payment_verdict": None,
            "detectors_executed": False,
            "production_connectors_invoked": False,
            "live_enforcement": False,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the synthetic Indian banking fixture contract")
    parser.add_argument("--scenario", type=Path, default=DEFAULT_SCENARIO)
    parser.add_argument("--output", type=Path, help="Optional JSON output path")
    args = parser.parse_args(argv)
    result = run_scenario(args.scenario)
    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
