import json

import pytest

from aegis.crypto_inventory.migration_governance import (
    GovernanceError, create_migration_case, migration_case_status,
    record_approval, record_evidence,
)

@pytest.fixture
def ledger_key(monkeypatch):
    monkeypatch.setenv("AEGIS_QSS_GOVERNANCE_KEY", "test-only-governance-key-32-bytes-minimum")

def test_two_person_approval_requires_evidence_and_ticket(tmp_path, ledger_key):
    path = tmp_path / "qss-ledger.jsonl"
    package = {"work_package_id": "QSS-rsa-1", "application_id": "PAY-1"}
    create_migration_case(path, package, authenticated_actor_id="svc-owner-1", change_ticket="CHG-100")
    with pytest.raises(GovernanceError, match="missing evidence"):
        record_approval(path, "QSS-rsa-1", role="security_architecture",
                        authenticated_actor_id="security-1", decision="approve", reason="Reviewed")
    evidence = {
        "runtime_use_confirmed": "evidence://runtime",
        "protocol_role_confirmed": "evidence://protocol",
        "vendor_hsm_compatibility": "evidence://vendor-hsm",
        "nonproduction_test_results": "evidence://test-results",
        "rollback_plan": "evidence://rollback",
        "change_ticket": "CHG-100",
    }
    record_evidence(path, "QSS-rsa-1", authenticated_actor_id="engineer-1", evidence=evidence)
    record_approval(path, "QSS-rsa-1", role="security_architecture",
                    authenticated_actor_id="security-1", decision="approve", reason="Architecture accepted")
    with pytest.raises(GovernanceError, match="distinct"):
        record_approval(path, "QSS-rsa-1", role="business_owner",
                        authenticated_actor_id="security-1", decision="approve", reason="Same person")
    record_approval(path, "QSS-rsa-1", role="business_owner",
                    authenticated_actor_id="business-1", decision="approve", reason="Business accepted")
    state = migration_case_status(path, "QSS-rsa-1")
    assert state["status"] == "approved"
    assert state["approvals"]["security_architecture"]["actor_id"] == "security-1"
    assert state["approvals"]["business_owner"]["actor_id"] == "business-1"

def test_tampered_ledger_fails_closed(tmp_path, ledger_key):
    path = tmp_path / "qss-ledger.jsonl"
    create_migration_case(path, {"work_package_id": "QSS-1"},
                          authenticated_actor_id="owner-1", change_ticket="CHG-1")
    row = json.loads(path.read_text())
    row["status"] = "approved"
    path.write_text(json.dumps(row) + "\n")
    with pytest.raises(GovernanceError, match="integrity"):
        migration_case_status(path, "QSS-1")

def test_missing_key_and_identity_fail_closed(tmp_path, monkeypatch):
    monkeypatch.delenv("AEGIS_QSS_GOVERNANCE_KEY", raising=False)
    with pytest.raises(GovernanceError, match="32 bytes"):
        create_migration_case(tmp_path / "ledger", {"work_package_id": "QSS-1"},
                              authenticated_actor_id="owner-1", change_ticket="CHG-1")
    monkeypatch.setenv("AEGIS_QSS_GOVERNANCE_KEY", "test-only-governance-key-32-bytes-minimum")
    with pytest.raises(GovernanceError, match="actor ID"):
        create_migration_case(tmp_path / "ledger", {"work_package_id": "QSS-1"},
                              authenticated_actor_id="", change_ticket="CHG-1")
