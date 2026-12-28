"""Fail-closed governance ledger for QSS migration work packages.

This records planning and approvals only. It never performs cryptographic changes.
The caller must authenticate approvers and pass their stable identity; this module
does not trust display names as authentication.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows development hosts
    fcntl = None
try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX hosts
    msvcrt = None

LOCK_TIMEOUT_SECONDS = 10.0
GENESIS = "0" * 64
APPROVAL_ROLES = {"security_architecture", "business_owner"}
TERMINAL = {"rejected", "cancelled"}
REQUIRED_EVIDENCE = {
    "runtime_use_confirmed", "protocol_role_confirmed", "vendor_hsm_compatibility",
    "nonproduction_test_results", "rollback_plan", "change_ticket",
}

class GovernanceError(ValueError):
    """A migration governance precondition was not met."""

def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def _key() -> bytes:
    value = os.environ.get("AEGIS_QSS_GOVERNANCE_KEY", "")
    if len(value.encode()) < 32:
        raise GovernanceError("AEGIS_QSS_GOVERNANCE_KEY must contain at least 32 bytes")
    return value.encode()

def _read(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    previous = GENESIS
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            digest = row.pop("record_hash")
            signature = row.pop("record_hmac")
        except (ValueError, KeyError, TypeError) as exc:
            raise GovernanceError(f"ledger row {number} is malformed") from exc
        if row.get("previous_hash") != previous:
            raise GovernanceError(f"ledger chain broken at row {number}")
        expected = hashlib.sha256(previous.encode() + _canonical(row)).hexdigest()
        expected_sig = hmac.new(_key(), expected.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(str(digest), expected) or not hmac.compare_digest(str(signature), expected_sig):
            raise GovernanceError(f"ledger integrity check failed at row {number}")
        row["record_hash"] = digest
        row["record_hmac"] = signature
        rows.append(row)
        previous = digest
    return rows

@contextlib.contextmanager
def _ledger_lock(path: Path):
    lock_path = path.with_name(path.name + ".lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    locked = False
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
        elif msvcrt is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
            while True:
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise GovernanceError("could not acquire QSS ledger lock within timeout") from exc
                    time.sleep(0.05)
        yield
    finally:
        if locked:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
            elif msvcrt is not None:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)

def _append_locked(path: Path, rows: list[dict[str, Any]], event: dict[str, Any]) -> dict[str, Any]:
    previous = rows[-1]["record_hash"] if rows else GENESIS
    body = {"event_id": uuid.uuid4().hex, "recorded_at": time.time(),
            "previous_hash": previous, **event}
    digest = hashlib.sha256(previous.encode() + _canonical(body)).hexdigest()
    signature = hmac.new(_key(), digest.encode(), hashlib.sha256).hexdigest()
    stored = {**body, "record_hash": digest, "record_hmac": signature}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(stored, sort_keys=True) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    return stored

def _transaction(path: Path, build_event: Any) -> dict[str, Any]:
    """Validate state and append the event under one exclusive ledger lock."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with _ledger_lock(path):
        rows = _read(path)
        event = build_event(rows)
        return _append_locked(path, rows, event)

def _mirror_aegis_audit(audit_log: Any, stored: dict[str, Any]) -> None:
    """Mirror QSS governance events into AEGIS's existing hash-chained decision audit."""
    if audit_log is None:
        return
    try:
        from aegis.agents.shared.evidence_chain import EvidenceChain
        chain = EvidenceChain(
            alert_id=str(stored.get("work_package_id", "qss-migration")),
            investigated_by="qss-migration-governance",
            verdict="uncertain",
            confidence=1.0,
        )
        chain.metadata["qss_migration_governance"] = {
            "event": stored.get("event"),
            "event_id": stored.get("event_id"),
            "work_package_id": stored.get("work_package_id"),
            "actor_id": stored.get("actor_id"),
            "role": stored.get("role"),
            "decision": stored.get("decision"),
            "status": stored.get("status"),
            "change_ticket": stored.get("change_ticket"),
            "ledger_record_hash": stored.get("record_hash"),
        }
        audit_log.append(chain)
    except Exception as exc:
        raise GovernanceError(
            "QSS ledger event was persisted, but AEGIS audit mirroring failed; run reconcile_audit_mirroring"
        ) from exc

def reconcile_audit_mirroring(path: str | Path, *, audit_log: Any, work_package_id: str | None = None) -> dict[str, int]:
    """Mirror ledger events whose AEGIS audit entry is missing (for example after a failed mirror).

    Safe to call repeatedly: events already present in the audit log (matched by event_id
    in the mirrored metadata) are not appended again. Raises GovernanceError if mirroring
    fails for any event.
    """
    if audit_log is None or not callable(getattr(audit_log, "iter_entries", None)):
        raise GovernanceError("audit_log with iter_entries() is required for reconciliation")
    rows = _read(Path(path))
    present: set[str] = set()
    for entry in audit_log.iter_entries(all_files=True):
        meta = (entry.get("metadata") or {}).get("qss_migration_governance") or {}
        event_id = meta.get("event_id")
        if event_id:
            present.add(str(event_id))
    mirrored = 0
    already_present = 0
    for row in rows:
        if work_package_id is not None and row.get("work_package_id") != work_package_id:
            continue
        if row.get("event_id") in present:
            already_present += 1
            continue
        _mirror_aegis_audit(audit_log, row)
        present.add(str(row.get("event_id")))
        mirrored += 1
    return {"mirrored": mirrored, "already_present": already_present}

def _latest(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    state: dict[str, dict[str, Any]] = {}
    for row in rows:
        package = row.get("work_package_id")
        if package:
            previous = state.get(package, {})
            merged = {**previous, **row}
            for field in ("evidence", "approvals"):
                if isinstance(row.get(field), dict):
                    merged[field] = {**previous.get(field, {}), **row[field]}
            state[package] = merged
    return state

def create_migration_case(path: str | Path, package: dict[str, Any], *,
                          authenticated_actor_id: str, change_ticket: str, audit_log: Any = None) -> dict[str, Any]:
    """Register a work package. Actor identity must come from the authenticated caller."""
    if not authenticated_actor_id.strip() or not change_ticket.strip():
        raise GovernanceError("authenticated actor ID and change-ticket reference are required")
    package_id = str(package.get("work_package_id", "")).strip()
    if not package_id:
        raise GovernanceError("work_package_id is required")
    def build_event(rows: list[dict[str, Any]]) -> dict[str, Any]:
        if package_id in _latest(rows):
            raise GovernanceError(f"migration case already exists: {package_id}")
        return {
            "event": "case_created", "work_package_id": package_id,
            "actor_id": authenticated_actor_id, "change_ticket": change_ticket,
            "package_snapshot": package, "status": "proposed",
            "approvals": {}, "evidence": {},
        }
    stored = _transaction(Path(path), build_event)
    _mirror_aegis_audit(audit_log, stored)
    return stored

def record_evidence(path: str | Path, work_package_id: str, *,
                    authenticated_actor_id: str, evidence: dict[str, Any], audit_log: Any = None) -> dict[str, Any]:
    if not authenticated_actor_id.strip():
        raise GovernanceError("authenticated actor ID is required")
    unknown = set(evidence) - REQUIRED_EVIDENCE
    if unknown:
        raise GovernanceError(f"unsupported evidence fields: {sorted(unknown)}")
    if not evidence:
        raise GovernanceError("at least one evidence item is required")
    if any(not isinstance(v, str) or not v.strip() for v in evidence.values()):
        raise GovernanceError("evidence values must be non-empty references or summaries")
    def build_event(rows: list[dict[str, Any]]) -> dict[str, Any]:
        state = _latest(rows).get(work_package_id)
        if not state or state.get("status") in TERMINAL:
            raise GovernanceError("case missing or terminal")
        return {"event": "evidence_recorded", "work_package_id": work_package_id,
                "actor_id": authenticated_actor_id, "evidence": evidence}
    stored = _transaction(Path(path), build_event)
    _mirror_aegis_audit(audit_log, stored)
    return stored

def record_approval(path: str | Path, work_package_id: str, *, role: str,
                    authenticated_actor_id: str, decision: str, reason: str, audit_log: Any = None) -> dict[str, Any]:
    """Require two distinct authenticated people; approver identity is never self-asserted by UI text."""
    if role not in APPROVAL_ROLES or decision not in {"approve", "reject"}:
        raise GovernanceError("role or decision is not permitted")
    if not authenticated_actor_id.strip() or not reason.strip():
        raise GovernanceError("authenticated actor ID and decision reason are required")
    def build_event(rows: list[dict[str, Any]]) -> dict[str, Any]:
        state = _latest(rows).get(work_package_id)
        if not state or state.get("status") in TERMINAL:
            raise GovernanceError("case missing or terminal")
        if state.get("status") == "approved":
            raise GovernanceError("case is already approved")
        approvals = state.get("approvals", {})
        if role in approvals:
            raise GovernanceError(f"{role} has already decided")
        if any(item.get("actor_id") == authenticated_actor_id for item in approvals.values()):
            raise GovernanceError("two-person rule: approvers must be distinct authenticated identities")
        if decision == "approve":
            evidence = state.get("evidence", {})
            missing = REQUIRED_EVIDENCE - set(evidence)
            if missing:
                raise GovernanceError(f"approval blocked; missing evidence: {sorted(missing)}")
        new_approvals = {**approvals, role: {"actor_id": authenticated_actor_id,
                                             "decision": decision, "reason": reason}}
        rejected = decision == "reject"
        approved = (not rejected and all(r in new_approvals and new_approvals[r]["decision"] == "approve"
                                         for r in APPROVAL_ROLES))
        return {"event": "approval_decided", "work_package_id": work_package_id,
                "actor_id": authenticated_actor_id, "role": role,
                "decision": decision, "reason": reason,
                "approvals": new_approvals,
                "status": "rejected" if rejected else "approved" if approved else "awaiting_second_approval"}
    stored = _transaction(Path(path), build_event)
    _mirror_aegis_audit(audit_log, stored)
    return stored

def cancel_migration_case(path: str | Path, work_package_id: str, *,
                          authenticated_actor_id: str, reason: str, audit_log: Any = None) -> dict[str, Any]:
    if not authenticated_actor_id.strip() or not reason.strip():
        raise GovernanceError("authenticated actor ID and cancellation reason are required")
    def build_event(rows: list[dict[str, Any]]) -> dict[str, Any]:
        state = _latest(rows).get(work_package_id)
        if not state or state.get("status") in TERMINAL:
            raise GovernanceError("case missing or already terminal")
        return {"event": "case_cancelled", "work_package_id": work_package_id,
                "actor_id": authenticated_actor_id, "reason": reason, "status": "cancelled"}
    stored = _transaction(Path(path), build_event)
    _mirror_aegis_audit(audit_log, stored)
    return stored

def migration_case_status(path: str | Path, work_package_id: str) -> dict[str, Any]:
    state = _latest(_read(Path(path))).get(work_package_id)
    if not state:
        raise GovernanceError("migration case not found")
    return state
