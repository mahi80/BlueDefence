from aegis.crypto_inventory.migration_plan import build_migration_plan

def test_rsa_plan_keeps_key_establishment_and_signature_roles_separate():
    components = [{
        "bom-ref": "rsa-1",
        "name": "RSA",
        "cryptoProperties": {"quantumVulnerable": True},
        "risk": {"score": 90, "priority": "ACT NOW"},
    }]
    registry = {"rsa-1": {
        "application_id": "PAY-1",
        "application_name": "Payments",
        "business_owner": "Payments owner",
        "technical_owner": "Payments engineering",
        "migration_status": "discovery",
        "vendor": "Vendor X",
        "hsm": "HSM Y",
    }}
    plan = build_migration_plan(components, registry)
    package = plan["work_packages"][0]
    families = {item["family"] for item in package["candidate_targets"]}
    assert "ML-KEM" in families
    assert "ML-DSA" in families
    assert package["approval_required"] is True
    assert package["execution_mode"] == "planning_only"
    assert plan["summary"]["act_now"] == 1

def test_unknown_owner_is_visible_and_non_classical_finding_not_planned():
    plan = build_migration_plan([
        {"bom-ref": "pqc", "name": "ML-KEM", "cryptoProperties": {"quantumVulnerable": False}},
        {"bom-ref": "ecc", "name": "ECDH", "cryptoProperties": {"quantumVulnerable": True}},
    ], {})
    assert len(plan["work_packages"]) == 1
    assert plan["summary"]["unassigned_owner"] == 1
    assert plan["work_packages"][0]["business_owner"] == "Unassigned owner"
    assert plan["work_packages"][0]["execution_mode"] == "planning_only"
