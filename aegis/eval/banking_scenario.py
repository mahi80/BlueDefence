"""Run the synthetic banking scenario through AEGIS deterministic fast paths.

This is a local fixture adapter, not a production source connector. It maps the
scenario's synthetic IdP/API/EDR records into the canonical alert shapes consumed
by existing AEGIS fast paths, then evaluates payment records with the treasury
guard. No LLM, network, vendor API, or live enforcement is invoked.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from aegis.agents.orchestrator.bola import is_object_walk, object_walk_chain
from aegis.agents.orchestrator.privileged import is_privileged_event, privileged_chain
from aegis.agents.orchestrator import treasury

DEFAULT_SCENARIO = Path(__file__).resolve().parents[2] / "docs" / "banking" / "axis_style_synthetic_scenario.json"


def _canonical_alert(stage: dict[str, Any]) -> dict[str, Any]:
    """Translate a synthetic source event into an existing AEGIS detector contract."""
    event = dict(stage.get("event") or {})
    source = stage.get("source")
    if source == "idp":
        return {
            "id": event.get("alert_id", stage.get("id")),
            "source": "iam_audit",
            "event": "beneficiary_allowlist_updated",
            "target": "payment signer",
            "actor": event.get("user_id", "SYN-SVC-PAYMENTS"),
            "user_id": event.get("user_id", "SYN-SVC-PAYMENTS"),
            "change_ticket": event.get("ticket_id"),
            "outside_change_window": True,
            "dual_control": False,
        }
    if source == "api_gateway":
        return {
            "id": event.get("alert_id", stage.get("id")),
            "source": "api_gateway",
            "alert_type": "object_walk",
            "principal_id": event.get("principal", "SYN-SVC-PAYMENTS"),
            "user_id": event.get("principal", "SYN-SVC-PAYMENTS"),
            "source_ip": event.get("source_ip", "198.51.100.24"),
            "object_walk": {
                "level": "attempted",
                "object_type": "customer-record",
                "template": event.get("route_template", "/v1/customer-records/{id}"),
                "distinct_objects": event.get("distinct_object_ids", 0),
                "cross_owner_success": 0,
                "cross_owner_attempts": event.get("authorization_denials", 0),
                "own_objects": 0,
                "not_found_ratio": 1.0,
                "sequential_ids": True,
                "median_gap_s": 0.2,
                "client_ips": [event.get("source_ip", "198.51.100.24")],
                "window_s": 120,
                "ownership_source": "synthetic_fixture",
            },
        }
    if source == "edr":
        return {
            "id": event.get("alert_id", stage.get("id")),
            "source": "crowdstrike",
            "event": "credential_store_read",
            "host": event.get("host_id", "SYN-PAYMENT-OPS-01"),
            "host_role": "DevOps",
            "user_id": event.get("user_id", "SYN-SVC-PAYMENTS"),
        }
    if source == "core_banking":
        event.setdefault("source", source)
        return event
    return {"id": stage.get("id"), "source": str(source or "synthetic")}


def _chain_result(chain: Any, detector: str) -> dict[str, Any]:
    return {
        "detected": True,
        "detector": detector,
        "verdict": str(getattr(chain.verdict, "value", chain.verdict)),
        "confidence": chain.confidence,
        "actions": [
            {
                "type": action.action_type,
                "target": action.target,
                "requires_hitl": action.requires_hitl,
                "confidence": action.confidence,
            }
            for action in chain.recommended_actions
        ],
        "evidence_sources": [item.source for item in chain.evidence],
    }


def run_scenario(path: Path = DEFAULT_SCENARIO) -> dict[str, Any]:
    scenario = json.loads(path.read_text(encoding="utf-8"))
    treasury.BOOK.reset()
    evaluated = []
    payment_results = []
    detected_count = 0

    for stage in scenario.get("stages", []):
        alert = _canonical_alert(stage)
        row: dict[str, Any] = {
            "stage_id": stage.get("id"),
            "name": stage.get("name"),
            "source": stage.get("source"),
            "event_type": stage.get("event_type"),
            "evaluation": "context_only",
            "detected": False,
        }
        chain = None
        detector = None
        if is_privileged_event(alert):
            chain, detector = privileged_chain(alert), "privileged"
        elif is_object_walk(alert):
            chain, detector = object_walk_chain(alert), "object_walk"
        elif stage.get("event_type") == "payment.initiated" and treasury.is_treasury_outflow(alert):
            chain, detector = treasury.treasury_outflow_chain(alert), "treasury"

        if chain is not None:
            row.update(_chain_result(chain, detector))
            row["evaluation"] = "deterministic_fast_path"
            detected_count += 1
            if detector == "treasury":
                payment_results.append(row)
        elif stage.get("event_type") == "payment.initiated":
            row["evaluation"] = "treasury_fast_path"
            row["verdict"] = "not_matched"
        evaluated.append(row)

    detected_payments = [r for r in payment_results if r.get("detected")]
    return {
        "scenario_id": scenario.get("scenario_id"),
        "classification": scenario.get("classification"),
        "disclaimer": scenario.get("disclaimer"),
        "execution_mode": "offline_deterministic_fast_paths",
        "live_enforcement": False,
        "stages": evaluated,
        "summary": {
            "total_stages": len(evaluated),
            "payment_stages": sum(r.get("event_type") == "payment.initiated" for r in evaluated),
            "detected_stages": detected_count,
            "treasury_matches": len(detected_payments),
            "final_payment_verdict": detected_payments[-1].get("verdict") if detected_payments else None,
            "context_only_stages": sum(r["evaluation"] == "context_only" for r in evaluated),
            "production_connectors_invoked": False,
            "live_enforcement": False,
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
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
