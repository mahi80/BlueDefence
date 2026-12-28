"""Run the banking synthetic scenario through the existing deterministic treasury detector.

This runner intentionally does not pretend the unconnected identity/API/EDR fixture
events have been ingested by their production adapters. It evaluates payment events
using the real treasury fast path and reports the remaining stages as context only.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from aegis.agents.orchestrator import treasury

DEFAULT_SCENARIO = Path(__file__).resolve().parents[2] / "docs" / "banking" / "axis_style_synthetic_scenario.json"


def run_scenario(path: Path = DEFAULT_SCENARIO) -> dict[str, Any]:
    scenario = json.loads(path.read_text(encoding="utf-8"))
    treasury.BOOK.reset()
    evaluated = []
    payment_results = []

    for stage in scenario.get("stages", []):
        row: dict[str, Any] = {
            "stage_id": stage.get("id"),
            "name": stage.get("name"),
            "source": stage.get("source"),
            "event_type": stage.get("event_type"),
            "evaluation": "context_only",
        }
        if stage.get("event_type") == "payment.initiated":
            alert = dict(stage.get("event") or {})
            alert.setdefault("source", stage.get("source"))
            matched = treasury.is_treasury_outflow(alert)
            row["evaluation"] = "treasury_fast_path"
            row["detected"] = bool(matched)
            if matched:
                chain = treasury.treasury_outflow_chain(alert)
                actions = [
                    {
                        "type": action.action_type,
                        "target": action.target,
                        "requires_hitl": action.requires_hitl,
                        "confidence": action.confidence,
                    }
                    for action in chain.recommended_actions
                ]
                row["verdict"] = str(getattr(chain.verdict, "value", chain.verdict))
                row["confidence"] = chain.confidence
                row["actions"] = actions
                row["evidence_sources"] = [item.source for item in chain.evidence]
                payment_results.append(row)
            else:
                row["verdict"] = "not_matched"
        evaluated.append(row)

    detected = [r for r in payment_results if r.get("detected")]
    return {
        "scenario_id": scenario.get("scenario_id"),
        "classification": scenario.get("classification"),
        "disclaimer": scenario.get("disclaimer"),
        "execution_mode": "offline_deterministic_treasury_only",
        "live_enforcement": False,
        "stages": evaluated,
        "summary": {
            "total_stages": len(evaluated),
            "payment_stages": sum(r.get("event_type") == "payment.initiated" for r in evaluated),
            "treasury_matches": len(detected),
            "final_payment_verdict": detected[-1].get("verdict") if detected else None,
            "non_payment_stages_are_context_only": True,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the synthetic Indian banking scenario")
    parser.add_argument("--scenario", type=Path, default=DEFAULT_SCENARIO)
    parser.add_argument("--output", type=Path, help="Optional JSON output path")
    args = parser.parse_args(argv)
    result = run_scenario(args.scenario)
    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
