from aegis.crypto_inventory.application_register import load_asset_register, build_application_register

def test_registry_maps_findings_to_application_and_owner():
    registry = load_asset_register({
        "c1": {
            "application_id": "PAY-001",
            "application_name": "Payments",
            "business_owner": "Payments Director",
            "technical_owner": "Payments Platform",
            "exposure": "internet",
            "criticality": "critical",
            "data_lifetime": "10y+",
            "migration_status": "planned",
            "vendor": "Core vendor",
            "hsm": "HSM-A",
            "pqc_support": "roadmap-confirmed",
            "crypto_agility": "partial"
        }
    })
    components = [{
        "bom-ref": "c1",
        "name": "RSA",
        "cryptoProperties": {"quantumVulnerable": True},
        "risk": {"score": 90, "priority": "ACT NOW"}
    }]
    result = build_application_register(components, registry)
    app = result["applications"][0]
    assert app["application_id"] == "PAY-001"
    assert app["business_owner"] == "Payments Director"
    assert app["highest_priority"] == "ACT NOW"
    assert result["coverage"]["mapped_findings"] == 1
    assert result["coverage"]["unassigned_findings"] == 0

def test_unmapped_findings_are_reported_not_hidden():
    result = build_application_register([{"bom-ref": "missing", "risk": {"priority": "ACT"}}], {})
    assert result["coverage"]["unassigned_findings"] == 1
    assert result["unassigned_findings"] == ["missing"]

def test_registry_rejects_invalid_controlled_values():
    try:
        load_asset_register({"c1": {"exposure": "internet-ish"}})
    except ValueError as exc:
        assert "exposure" in str(exc)
    else:
        raise AssertionError("expected invalid exposure to be rejected")

def test_registry_rejects_untyped_dependency_fields():
    for field, value in (("vendor", 123), ("hsm", {"name": "HSM"}), ("pqc_support", ["yes"]), ("crypto_agility", "x" * 201)):
        try:
            load_asset_register({"c1": {field: value}})
        except ValueError as exc:
            assert field in str(exc)
        else:
            raise AssertionError(f"expected invalid {field} to be rejected")
