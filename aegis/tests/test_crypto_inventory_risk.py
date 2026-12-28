from aegis.crypto_inventory.risk import score_finding, prioritise_inventory

def test_quantum_vulnerable_internet_critical_long_lived_data_is_act_now():
    finding = {"bom-ref": "x", "cryptoProperties": {"quantumVulnerable": True}}
    result = score_finding(finding, {"exposure": "internet", "criticality": "critical", "data_lifetime": "10y+"})
    assert result["score"] == 90
    assert result["priority"] == "ACT NOW"
    assert result["reasons"]

def test_pqc_reference_is_not_scored_as_quantum_vulnerable():
    finding = {"bom-ref": "pqc", "cryptoProperties": {"quantumVulnerable": False}}
    result = score_finding(finding)
    assert result["score"] == 15
    assert result["priority"] == "MONITOR"

def test_unknown_algorithm_is_not_silently_marked_safe():
    result = score_finding({"cryptoProperties": {}})
    assert result["confidence"] == "low"
    assert "unknown" in result["reasons"][0].lower()

def test_prioritise_inventory_sorts_and_summarises():
    document = {"components": [
        {"bom-ref": "low", "cryptoProperties": {"quantumVulnerable": False}},
        {"bom-ref": "high", "cryptoProperties": {"quantumVulnerable": True}},
    ]}
    result = prioritise_inventory(document, {"high": {"exposure": "internet", "criticality": "critical", "data_lifetime": "10y+"}})
    assert result["components"][0]["bom-ref"] == "high"
    assert result["risk_summary"]["ACT NOW"] == 1
