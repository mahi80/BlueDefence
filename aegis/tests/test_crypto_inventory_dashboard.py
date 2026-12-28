from aegis.crypto_inventory.dashboard import build_dashboard
from aegis.crypto_inventory.risk import prioritise_inventory, score_finding

def test_default_risk_context_is_explicit_and_scored():
    result = score_finding({"cryptoProperties": {"quantumVulnerable": False}})
    assert result["score"] == 18
    assert result["priority"] == "MONITOR"

def test_context_changes_priority_and_dashboard_reports_kpis():
    document = {"metadata": {"scope": "/bank"}, "components": [
        {"bom-ref": "c1", "name": "RSA", "evidence": {"file": "app.py", "line": 4},
         "cryptoProperties": {"quantumVulnerable": True}},
    ], "certificates": [{"file": "server.crt"}]}
    enriched = prioritise_inventory(document, {"c1": {
        "exposure": "internet", "criticality": "critical", "data_lifetime": "10y+"
    }})
    dashboard = build_dashboard(enriched)
    assert dashboard["kpis"]["crypto_findings"] == 1
    assert dashboard["kpis"]["classical_candidates"] == 1
    assert dashboard["kpis"]["certificates_observed"] == 1
    assert dashboard["priority_distribution"]["ACT NOW"] == 1
    assert dashboard["top_migration_candidates"][0]["bom_ref"] == "c1"
