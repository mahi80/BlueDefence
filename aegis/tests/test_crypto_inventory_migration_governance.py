import json
import threading
from uuid import uuid4

import pytest

from aegis.crypto_inventory.migration_governance import (
    GovernanceError, create_migration_case, migration_case_status,
    reconcile_audit_mirroring, record_approval, record_evidence,
)

class FakeAuditLog:
    """Minimal AuditLog stand-in exposing only what the governance mirror uses."""
    def __init__(self, fail_times: int = 0):
        self.entries: list[dict] = []
        self.fail_times = fail_times

    def append(self, chain):
        if self.fail_times:
            self.fail_times -= 1
            raise OSError("simulated audit write failure")
        self.entries.append(chain.model_dump(mode="json"))
        return chain

    def iter_entries(self, *, all_files: bool = True):
        return iter(list(self.entries))

FULL_EVIDENCE = {
    "runtime_use_confirmed": "evidence://runtime",
    "protocol_role_confirmed": "evidence://protocol",
    "vendor_hsm_compatibility": "evidence://vendor-hsm",
    "nonproduction_test_results": "evidence://test-results",
    "rollback_plan": "evidence://rollback",
    "change_ticket": "CHG-100",
}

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

def test_evidence_recorded_in_separate_calls_is_merged(tmp_path, ledger_key):
    path = tmp_path / "qss-ledger.jsonl"
    create_migration_case(path, {"work_package_id": "QSS-2"},
                          authenticated_actor_id="owner-1", change_ticket="CHG-2")
    record_evidence(path, "QSS-2", authenticated_actor_id="engineer-1", evidence={
        "runtime_use_confirmed": "evidence://runtime",
        "protocol_role_confirmed": "evidence://protocol",
        "vendor_hsm_compatibility": "evidence://vendor-hsm",
        "nonproduction_test_results": "evidence://test-results",
    })
    record_evidence(path, "QSS-2", authenticated_actor_id="engineer-1", evidence={
        "rollback_plan": "evidence://rollback",
        "change_ticket": "CHG-2",
    })
    assert set(migration_case_status(path, "QSS-2")["evidence"]) == set(FULL_EVIDENCE)
    record_approval(path, "QSS-2", role="security_architecture",
                    authenticated_actor_id="security-1", decision="approve", reason="Architecture accepted")
    record_approval(path, "QSS-2", role="business_owner",
                    authenticated_actor_id="business-1", decision="approve", reason="Business accepted")
    assert migration_case_status(path, "QSS-2")["status"] == "approved"

def test_concurrent_same_actor_cannot_approve_both_roles(tmp_path, ledger_key):
    path = tmp_path / "qss-ledger.jsonl"
    for _ in range(5):
        case_id = f"QSS-race-{uuid4().hex[:8]}"
        create_migration_case(path, {"work_package_id": case_id},
                              authenticated_actor_id="owner-1", change_ticket="CHG-100")
        record_evidence(path, case_id, authenticated_actor_id="engineer-1", evidence=FULL_EVIDENCE)
        start = threading.Barrier(2)
        outcomes: dict[str, str] = {}
        def approve(role: str) -> None:
            start.wait(timeout=5)
            try:
                record_approval(path, case_id, role=role, authenticated_actor_id="same-person",
                                decision="approve", reason="same human, both roles")
                outcomes[role] = "approved"
            except GovernanceError as exc:
                outcomes[role] = f"blocked: {exc}"
        threads = [threading.Thread(target=approve, args=(role,))
                   for role in ("security_architecture", "business_owner")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        assert sorted(outcomes.values()) == [
            "approved",
            "blocked: two-person rule: approvers must be distinct authenticated identities",
        ]
        state = migration_case_status(path, case_id)
        assert state["status"] == "awaiting_second_approval"
        assert len(state["approvals"]) == 1

def test_reconcile_audit_mirroring_after_failed_mirror(tmp_path, ledger_key):
    path = tmp_path / "qss-ledger.jsonl"
    create_migration_case(path, {"work_package_id": "QSS-4"},
                          authenticated_actor_id="owner-1", change_ticket="CHG-100")
    audit = FakeAuditLog(fail_times=1)
    with pytest.raises(GovernanceError, match="reconcile_audit_mirroring"):
        record_evidence(path, "QSS-4", authenticated_actor_id="engineer-1",
                        evidence=FULL_EVIDENCE, audit_log=audit)
    assert audit.entries == []
    result = reconcile_audit_mirroring(path, audit_log=audit)
    assert result == {"mirrored": 2, "already_present": 0}
    events = [entry["metadata"]["qss_migration_governance"]["event"] for entry in audit.entries]
    assert events == ["case_created", "evidence_recorded"]
    assert reconcile_audit_mirroring(path, audit_log=audit) == {"mirrored": 0, "already_present": 2}
    assert len(audit.entries) == 2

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
