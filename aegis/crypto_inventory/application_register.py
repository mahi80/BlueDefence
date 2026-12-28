"""Bank application/owner context mapping for CBOM findings.

The registry is operator-supplied. It is not a CMDB connector and does not
claim to discover or verify application ownership.
"""
from __future__ import annotations
from typing import Any

ALLOWED = {
    "exposure": {"internet", "external", "partner", "internal", "isolated", "unknown"},
    "criticality": {"critical", "high", "medium", "low", "unknown"},
    "data_lifetime": {"10y+", "5-10y", "1-5y", "<1y", "unknown"},
    "migration_status": {"not_started", "discovery", "planned", "pilot", "in_progress", "validated", "blocked", "unknown"},
}

def load_asset_register(raw: Any) -> dict[str, dict[str, Any]]:
    """Validate mapping keyed by CBOM bom-ref; reject malformed owner metadata."""
    if not isinstance(raw, dict):
        raise ValueError("asset register must be a JSON object keyed by bom-ref")
    validated: dict[str, dict[str, Any]] = {}
    for bom_ref, entry in raw.items():
        if not isinstance(bom_ref, str) or not bom_ref.strip() or not isinstance(entry, dict):
            raise ValueError("each asset register entry must map a non-empty bom-ref to an object")
        item = dict(entry)
        for field, values in ALLOWED.items():
            value = item.get(field, "unknown")
            if not isinstance(value, str) or value.lower() not in values:
                raise ValueError(f"{bom_ref}: unsupported {field} value {value!r}")
            item[field] = value.lower()
        for field in ("application_id", "application_name", "business_owner", "technical_owner",
                      "vendor", "hsm", "pqc_support", "crypto_agility"):
            value = item.get(field)
            if value is not None and (not isinstance(value, str) or len(value) > 200):
                raise ValueError(f"{bom_ref}: {field} must be a string of at most 200 characters")
        validated[bom_ref] = item
    return validated

def build_application_register(components: list[dict[str, Any]], registry: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Summarise findings by application and owner; expose missing ownership."""
    grouped: dict[str, dict[str, Any]] = {}
    unassigned = []
    for component in components:
        ref = component.get("bom-ref", "")
        asset = registry.get(ref, {})
        app_id = asset.get("application_id") or "UNASSIGNED"
        app_name = asset.get("application_name") or "Unassigned application"
        owner = asset.get("business_owner") or "Unassigned owner"
        if app_id == "UNASSIGNED":
            unassigned.append(ref)
        row = grouped.setdefault(app_id, {
            "application_id": app_id,
            "application_name": app_name,
            "business_owner": owner,
            "technical_owners": set(),
            "findings": 0,
            "classical_candidates": 0,
            "pqc_candidates": 0,
            "highest_priority": "MONITOR",
            "migration_statuses": set(),
            "vendor_dependencies": set(),
            "hsm_dependencies": set(),
            "pqc_support": set(),
            "crypto_agility": set(),
            "findings_detail": [],
        })
        row["findings"] += 1
        row["technical_owners"].add(asset.get("technical_owner") or "Unassigned technical owner")
        row["migration_statuses"].add(asset.get("migration_status", "unknown"))
        for field, target in (("vendor", "vendor_dependencies"), ("hsm", "hsm_dependencies"), ("pqc_support", "pqc_support"), ("crypto_agility", "crypto_agility")):
            value = asset.get(field)
            if value:
                row[target].add(str(value))
        classical = component.get("cryptoProperties", {}).get("quantumVulnerable") is True
        row["classical_candidates"] += int(classical)
        row["pqc_candidates"] += int(component.get("cryptoProperties", {}).get("quantumVulnerable") is False)
        priority = component.get("risk", {}).get("priority", "MONITOR")
        order = {"ACT NOW": 4, "ACT": 3, "SCHEDULE": 2, "MONITOR": 1}
        if order.get(priority, 0) > order.get(row["highest_priority"], 0):
            row["highest_priority"] = priority
        row["findings_detail"].append({
            "bom_ref": ref,
            "algorithm": component.get("name"),
            "priority": priority,
            "score": component.get("risk", {}).get("score"),
            "migration_status": asset.get("migration_status", "unknown"),
        })
    for row in grouped.values():
        for field in ("technical_owners", "migration_statuses", "vendor_dependencies", "hsm_dependencies", "pqc_support", "crypto_agility"):
            row[field] = sorted(row[field])
    return {
        "applications": sorted(grouped.values(), key=lambda x: ({"ACT NOW": 4, "ACT": 3, "SCHEDULE": 2, "MONITOR": 1}.get(x["highest_priority"], 0), x["findings"]), reverse=True),
        "unassigned_findings": unassigned,
        "coverage": {
            "total_findings": len(components),
            "mapped_findings": len(components) - len(unassigned),
            "unassigned_findings": len(unassigned),
            "application_count": len(grouped),
        },
        "limitations": "Ownership and dependency attributes are operator-supplied and unverified; validate against the authoritative CMDB/service catalogue.",
    }
