"""Management dashboard projections from the CBOM; no additional scanning."""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Any

def build_dashboard(document: dict[str, Any]) -> dict[str, Any]:
    components = document.get("components", [])
    priorities = ("ACT NOW", "ACT", "SCHEDULE", "MONITOR")
    by_priority = {p: sum(1 for c in components if c.get("risk", {}).get("priority") == p) for p in priorities}
    by_algorithm: dict[str, int] = {}
    for component in components:
        name = str(component.get("name", "Unknown"))
        by_algorithm[name] = by_algorithm.get(name, 0) + 1
    top = sorted(components, key=lambda c: c.get("risk", {}).get("score", 0), reverse=True)[:10]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": document.get("metadata", {}).get("scope"),
        "kpis": {
            "crypto_findings": len(components),
            "classical_candidates": sum(1 for c in components if c.get("cryptoProperties", {}).get("quantumVulnerable") is True),
            "pqc_candidates": sum(1 for c in components if c.get("cryptoProperties", {}).get("quantumVulnerable") is False),
            "certificates_observed": len(document.get("certificates", [])),
            "tls_endpoint_assessed": bool(document.get("tls_endpoint")),\n            "applications_in_scope": document.get("application_register", {}).get("coverage", {}).get("application_count", 0),\n            "findings_with_application_owner": document.get("application_register", {}).get("coverage", {}).get("mapped_findings", 0),\n            "unassigned_findings": document.get("application_register", {}).get("coverage", {}).get("unassigned_findings", 0),
        },
        "priority_distribution": by_priority,
        "algorithm_distribution": by_algorithm,
        "top_migration_candidates": [
            {
                "bom_ref": c.get("bom-ref"),
                "algorithm": c.get("name"),
                "file": c.get("evidence", {}).get("file"),
                "line": c.get("evidence", {}).get("line"),
                "score": c.get("risk", {}).get("score"),
                "priority": c.get("risk", {}).get("priority"),
                "reasons": c.get("risk", {}).get("reasons", []),
                "confidence": c.get("risk", {}).get("confidence"),
            } for c in top
        ],
        "disclaimer": "Inventory indicators and heuristic priorities only. Validate findings, ownership, exposure, criticality and data lifetime with system owners before making migration decisions.",
    }
