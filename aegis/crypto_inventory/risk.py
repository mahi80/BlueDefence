"""Explainable quantum-migration prioritisation for crypto inventory findings."""
from __future__ import annotations
from typing import Any

def score_finding(component: dict[str, Any], asset: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return a transparent 0-100 prioritisation score; not a compliance verdict."""
    asset = asset or {}
    crypto = component.get("cryptoProperties", {})
    vulnerable = crypto.get("quantumVulnerable")
    score, reasons = 0, []
    if vulnerable is True:
        score += 35
        reasons.append("Classical public-key/key-agreement algorithm is a quantum-vulnerability candidate (+35)")
    elif vulnerable is False:
        reasons.append("PQC algorithm reference detected; implementation and parameter set still need validation")
    else:
        reasons.append("Algorithm risk is unknown; manual cryptographic review required")

    exposure = str(asset.get("exposure", "unknown")).lower()
    exposure_points = {"internet": 20, "external": 20, "partner": 15, "internal": 8, "isolated": 2, "unknown": 5}
    score += exposure_points.get(exposure, 5)
    reasons.append(f"Exposure={exposure} (+{exposure_points.get(exposure, 5)})")

    criticality = str(asset.get("criticality", "unknown")).lower()
    criticality_points = {"critical": 20, "high": 15, "medium": 8, "low": 2, "unknown": 5}
    score += criticality_points.get(criticality, 5)
    reasons.append(f"Criticality={criticality} (+{criticality_points.get(criticality, 5)})")

    data_lifetime = str(asset.get("data_lifetime", "unknown")).lower()
    lifetime_points = {"10y+": 15, "5-10y": 12, "1-5y": 7, "<1y": 2, "unknown": 5}
    score += lifetime_points.get(data_lifetime, 5)
    reasons.append(f"Data confidentiality lifetime={data_lifetime} (+{lifetime_points.get(data_lifetime, 5)})")

    score = min(score, 100)
    priority = "ACT NOW" if score >= 75 else "ACT" if score >= 55 else "SCHEDULE" if score >= 35 else "MONITOR"
    return {
        "score": score,
        "priority": priority,
        "reasons": reasons,
        "confidence": "low" if vulnerable is not True else "medium",
        "limitations": "Prioritisation aid only; validate actual usage, protocol negotiation, asset context and migration constraints with owners.",
    }

def prioritise_inventory(document: dict[str, Any], asset_context: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """Attach scores to components using optional context keyed by bom-ref."""
    asset_context = asset_context or {}
    enriched = []
    for component in document.get("components", []):
        item = dict(component)
        item["risk"] = score_finding(component, asset_context.get(component.get("bom-ref", "")))
        enriched.append(item)
    result = dict(document)
    result["components"] = sorted(enriched, key=lambda x: x["risk"]["score"], reverse=True)
    result["risk_summary"] = {
        level: sum(1 for item in enriched if item["risk"]["priority"] == level)
        for level in ("ACT NOW", "ACT", "SCHEDULE", "MONITOR")
    }
    return result
