"""Validate the shape of a synthetic banking fixture without claiming detections.

The scenario contains source-like example fields, not raw production telemetry. This
runner checks that each stage is structurally readable and preserves its event fields.
It deliberately does not call detectors, orchestrator routing, audit sealing, HITL,
breakers, or connectors. No live integration or production readiness is implied.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

DEFAULT_SCENARIO = Path(__file__).resolve().parents[2] / "docs" / "banking" / "axis_style_synthetic_scenario.json"


def _canonical_alert(stage: dict[str, Any]) -> dict[str, Any]:
    """Return fixture event fields faithfully; only promote the stage timestamp when absent."""
    event = dict(stage.get("event") or {})
    if "timestamp" not in event and stage.get("timestamp") is not None:
        event["timestamp"] = stage["timestamp"]
    return event


def run_scenario(path: Path = DEFAULT_SCENARIO) -> dict[str, Any]:
    scenario = json.loads(path.read_text(encoding="utf-8"))
    evaluated = []
    for stage in scenario.get("stages", []):
        event = _canonical_alert(stage)
        evaluated.append({
            "stage_id": stage.get("id"),
            "name": stage.get("name"),
            "source": stage.get("source"),
            "event_type": stage.get("event_type"),
            "evaluation": "contract_check_only",
            "detected": False,
            "verdict": "not_evaluated",
            "event_fields": event,
        })
    return {
        "scenario_id": scenario.get("scenario_id"),
        "classification": scenario.get("classification"),
        "disclaimer": scenario.get("disclaimer"),
        "execution_mode": "fixture_contract_check_only",
        "detectors_executed": False,
        "live_enforcement": False,
        "stages": evaluated,
        "summary": {
            "total_stages": len(evaluated),
            "payment_stages": sum(r.get("event_type") == "payment.initiated" for r in evaluated),
            "detected_stages": 0,
            "treasury_matches": 0,
            "final_payment_verdict": None,
            "context_only_stages": len(evaluated),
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
