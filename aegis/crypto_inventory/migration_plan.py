"""Human-governed PQC migration work-package planner.

Recommendations are candidate families, not automatic one-for-one substitutions.
No configuration changes or key operations are performed.
"""
from __future__ import annotations
from typing import Any

SIGNATURE_ALGORITHMS = {"RSA", "DSA", "ECDSA"}
KEY_ESTABLISHMENT_ALGORITHMS = {"ECDH", "DH"}
DUAL_PURPOSE_ALGORITHMS = {"RSA"}

def _candidate_targets(name: str, asset: dict[str, Any]) -> list[dict[str, str]]:
    targets = []
    if name in KEY_ESTABLISHMENT_ALGORITHMS or name == "RSA":
        targets.append({
            "standard": "NIST FIPS 203",
            "family": "ML-KEM",
            "purpose": "key establishment / encapsulation",
            "qualification": "Assess protocol support, hybrid deployment, peer interoperability and approved parameter set.",
        })
    if name in SIGNATURE_ALGORITHMS:
        targets.extend([
            {
                "standard": "NIST FIPS 204",
                "family": "ML-DSA",
                "purpose": "digital signatures",
                "qualification": "Assess certificate profile, signing service, HSM/provider support and relying-party interoperability.",
            },
            {
                "standard": "NIST FIPS 205",
                "family": "SLH-DSA",
                "purpose": "digital signatures",
                "qualification": "Evaluate as an alternative signature family where size/performance and policy fit.",
            },
        ])
    if not targets:
        targets.append({
            "standard": "To be determined",
            "family": "Manual cryptographic review",
            "purpose": "unclassified or non-standard cryptographic usage",
            "qualification": "Identify actual primitive, protocol role and security requirements before selecting a PQC approach.",
        })
    if name == "RSA":
        targets.append({
            "standard": "Role-dependent",
            "family": "Separate key-establishment and signature decisions",
            "purpose": "RSA can be used for different purposes; static token discovery cannot infer the role.",
            "qualification": "Do not choose ML-KEM or ML-DSA until actual runtime use and protocol role are confirmed.",
        })
    return targets

def build_migration_plan(components: list[dict[str, Any]], asset_register: dict[str, dict[str, Any]]) -> dict[str, Any]:
    packages = []
    for component in components:
        crypto = component.get("cryptoProperties", {})
        if crypto.get("quantumVulnerable") is not True:
            continue
        ref = component.get("bom-ref", "")
        asset = asset_register.get(ref, {})
        name = str(component.get("name", "Unknown")).upper()
        risk = component.get("risk", {})
        packages.append({
            "work_package_id": f"QSS-{ref}",
            "bom_ref": ref,
            "application_id": asset.get("application_id", "UNASSIGNED"),
            "application_name": asset.get("application_name", "Unassigned application"),
            "business_owner": asset.get("business_owner", "Unassigned owner"),
            "technical_owner": asset.get("technical_owner", "Unassigned technical owner"),
            "algorithm_observed": name,
            "risk_score": risk.get("score"),
            "priority": risk.get("priority", "MANUAL REVIEW"),
            "current_status": asset.get("migration_status", "unknown"),
            "candidate_targets": _candidate_targets(name, asset),
            "declared_dependencies": {
                "vendor": asset.get("vendor", "unknown"),
                "hsm": asset.get("hsm", "unknown"),
                "pqc_support": asset.get("pqc_support", "unknown"),
                "crypto_agility": asset.get("crypto_agility", "unknown"),
            },
            "required_gates": [
                "Confirm the finding is active runtime cryptography and identify its exact protocol role.",
                "Confirm data sensitivity lifetime, application owner, system boundary and regulatory constraints.",
                "Validate target algorithm, parameter set, library/provider, HSM and certificate/protocol interoperability.",
                "Run functional, performance, load, resilience and cross-vendor interoperability tests in non-production.",
                "Obtain security architecture, application owner and change-management approval.",
                "Deploy through a controlled change window with monitored rollback and evidence capture.",
                "Verify post-change cryptographic inventory and close only after owner sign-off.",
            ],
            "rollback_requirements": [
                "Document the approved rollback configuration and compatibility constraints before deployment.",
                "Preserve required legacy interoperability only under an approved, time-bounded exception.",
                "Define stop conditions, monitoring signals, decision owner and recovery rehearsal.",
                "Never downgrade cryptography automatically or silently.",
            ],
            "approval_required": True,
            "execution_mode": "planning_only",
        })
    packages.sort(key=lambda p: ({"ACT NOW": 4, "ACT": 3, "SCHEDULE": 2}.get(p["priority"], 1), p["risk_score"] or 0), reverse=True)
    return {
        "plan_version": "0.1",
        "execution_mode": "planning_only",
        "work_packages": packages,
        "summary": {
            "packages": len(packages),
            "act_now": sum(p["priority"] == "ACT NOW" for p in packages),
            "act": sum(p["priority"] == "ACT" for p in packages),
            "schedule": sum(p["priority"] == "SCHEDULE" for p in packages),
            "unassigned_owner": sum(p["business_owner"] == "Unassigned owner" for p in packages),
            "approval_required": sum(p["approval_required"] for p in packages),
        },
        "limitations": "Candidate planning only. Static inventory cannot establish runtime use or safely prescribe a one-for-one algorithm replacement. All mappings and work packages require system-owner and security-architecture validation.",
    }
