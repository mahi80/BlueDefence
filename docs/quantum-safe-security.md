# Quantum-Safe Security (QSS) — BlueDefence capability

**Status:** initial implementation — static cryptographic discovery / CBOM only.  
**Default posture:** read-only; no certificate, key, TLS, VPN or application changes.

## Objective

Give bank security and technology teams an evidence-backed inventory of cryptographic usage so they can prioritise quantum-risk assessment and plan crypto-agile migration. QSS complements AEGIS; it does not replace SOC detection or claim to certify a system as quantum-safe.

## Release 0.1 — implemented

- Scan source and configuration text for classical public-key/key-agreement candidates (RSA, ECDSA, ECDH, DSA, finite-field DH) and PQC candidates (ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS).
- Emit a JSON CBOM with file/line evidence, quantum-vulnerability candidate flag, review status and summary counts.
- Exclude binary files, common generated/vendor directories and private-key filenames; never include matched source lines in output.
- Treat every hit as a candidate requiring owner validation. Static matches can be comments, docs or dead code.

## Run locally

    python -m aegis.crypto_inventory ./path/to/repository --output ./artifacts/cbom.json

No cloud credentials or network access are required. The scanner reads files only.

## Release 0.2 — next

1. Add certificate metadata parsing (issuer, subject, validity, public-key algorithm and size) without exporting private-key material.
2. Add structured parsers for Java keystores metadata, OpenSSL config, Kubernetes TLS references, cloud KMS exports and load-balancer/VPN inventories.
3. Add owner, business service, environment, data lifetime and dependency mapping to CBOM records.
4. Add confidence grading and deduplication across code/config/certificate evidence.

## Release 0.3 — bank readiness

- Map findings to asset criticality, exposure, data confidentiality lifetime and vendor support.
- Produce a readiness evidence pack, with framework mapping verified against current official publications.
- Track migration waves, exceptions, owners, approvals, test evidence and rollback plans.

## PQC algorithm mapping

| Standard | Purpose | Inventory category |
|---|---|---|
| NIST FIPS 203 / ML-KEM | Key encapsulation | Key establishment |
| NIST FIPS 204 / ML-DSA | Digital signatures | Signature |
| NIST FIPS 205 / SLH-DSA | Stateless hash-based signatures | Signature |

The inventory preserves algorithm names and parameter sets as observed. It does not prescribe one-for-one replacements: protocol, library, HSM, certificate, peer and regulator compatibility require assessment.

## Safety and governance

- Discovery is passive and read-only.
- Findings are candidates, not confirmed vulnerabilities.
- No key contents, passwords, source-line contents or customer payloads are written to the CBOM.
- Migration actions remain recommendations until a separately designed approval workflow, compatibility testing and rollback controls exist.
- Absence of a finding does not prove an environment is quantum-safe.

## Acceptance criteria

- Deterministic tests for algorithm recognition, classification and output.
- Secret/source-line exclusion test.
- CLI works offline on a local directory.
- Output explicitly records scanner limitations and requires human review.

## Release 0.2 — implemented additions

- Parse public X.509 certificate metadata from PEM/CRT/CER/DER using the optional `crypto-inventory` extra. Private-key material is never parsed, retained or returned; a file with a certificate extension that actually contains a private key fails to parse and is skipped without its content being echoed. If certificate files are found while the extra is missing, the CLI warns on stderr and records a `warnings` entry in the CBOM instead of silently reporting zero certificates.
- Record subject, issuer, serial, SHA-256 fingerprint, public-key family/size and validity dates. This is metadata extraction, not certificate-chain or revocation validation.
- Optionally perform a normal, certificate-validating TLS client handshake to one operator-specified hostname. No port-range or network discovery is performed, and link-local targets (such as cloud metadata addresses) are refused before any connection is made. The probe is for operator CLI use only; do not expose it through an unauthenticated network API without an explicit host allowlist.
- Add transparent 0–100 migration-priority scoring with reasons based on algorithm class, declared exposure, business criticality and confidentiality lifetime.

### Extended commands

```bash
pip install -e ".[crypto-inventory]"
python -m aegis.crypto_inventory ./bank-project --output ./artifacts/cbom.json
python -m aegis.crypto_inventory ./bank-project --tls-host api.bank.example --tls-port 443 --output ./artifacts/cbom.json
```

The TLS probe is opt-in and contacts only the supplied hostname. The standard Python TLS API does not expose every negotiated group, signature scheme or hybrid key-share detail, so the result must not be represented as a complete PQC/TLS audit.

### Risk scoring model

The score is a transparent triage heuristic, not a cryptographic strength metric or regulatory rating:
- classical public-key/key-agreement candidate: +35
- exposure: internet/external +20, partner +15, internal +8, isolated +2, unknown +5
- business criticality: critical +20, high +15, medium +8, low +2, unknown +5
- confidentiality lifetime: 10y+ +15, 5–10y +12, 1–5y +7, under 1y +2, unknown +5
- score capped at 100; ACT NOW ≥75, ACT ≥55, SCHEDULE ≥35, otherwise MONITOR.

The CLI currently uses unknown/default asset context unless a future integration supplies verified owner metadata. Do not interpret its default score as a bank-specific risk assessment.

## Management dashboard and bank-owned context

The CBOM now includes a machine-readable `dashboard` projection: inventory KPIs, classical/PQC candidate counts, certificate count, algorithm distribution, priority distribution and the ten highest-scoring findings with reasons.

Bank asset context is supplied separately as JSON keyed by the exact `bom-ref`. Example:

```json
{
  "crypto-<finding-id>": {
    "exposure": "internet",
    "criticality": "critical",
    "data_lifetime": "10y+"
  }
}
```

Supported values:
- exposure: `internet`, `external`, `partner`, `internal`, `isolated`, `unknown`
- criticality: `critical`, `high`, `medium`, `low`, `unknown`
- data_lifetime: `10y+`, `5-10y`, `1-5y`, `<1y`, `unknown`

Run with context:

```bash
python -m aegis.crypto_inventory ./bank-project --asset-context ./bank-asset-context.json --output ./artifacts/cbom.json
```

The context file is operator-provided, not discovered or verified by the scanner. Treat the dashboard as a reporting projection over candidate findings, not a live bank posture score. Integrations should map findings to application/service ownership and validate context with asset owners before operational use.

## Banking application and ownership mapping

The `--asset-context` JSON file now acts as a lightweight, operator-maintained mapping from each CBOM `bom-ref` to its application, business owner, technical owner and migration dependencies. It is not a live CMDB connector.

Example:

```json
{
  "crypto-<finding-id>": {
    "application_id": "PAY-001",
    "application_name": "Payments",
    "business_owner": "Payments Director",
    "technical_owner": "Payments Platform",
    "exposure": "internet",
    "criticality": "critical",
    "data_lifetime": "10y+",
    "migration_status": "discovery",
    "vendor": "Core banking vendor",
    "hsm": "HSM platform name",
    "pqc_support": "vendor-roadmap-unknown",
    "crypto_agility": "partial"
  }
}
```

The output adds an `application_register` section grouped by application, showing finding counts, classical/PQC candidates, highest priority, technical owners, migration status and declared vendor/HSM/PQC-support/crypto-agility dependencies. It explicitly lists findings without application mapping; they are never silently dropped.

Controlled values:
- `migration_status`: `not_started`, `discovery`, `planned`, `pilot`, `in_progress`, `validated`, `blocked`, `unknown`.
- `exposure`, `criticality`, `data_lifetime`: use the values defined in the risk-scoring section.

The dashboard includes application count, mapped finding count and unassigned finding count. All owner and dependency fields are supplied by the operator and must be reconciled with the bank's authoritative CMDB/service catalogue. No live CMDB integration or automatic migration execution is included in this phase.

## PQC migration planner — planning-only

The CBOM now includes a `migration_plan` section with a work package for each classical public-key/key-agreement candidate. Each package carries the finding reference, application and owner mapping, risk priority, declared vendor/HSM/PQC/crypto-agility dependencies, candidate PQC families, test gates, approval checkpoints and rollback requirements.

Candidate family guidance:
- ECDH and finite-field DH: assess ML-KEM (FIPS 203) for key establishment, including protocol/hybrid and peer compatibility.
- DSA/ECDSA: assess ML-DSA (FIPS 204) and, where appropriate, SLH-DSA (FIPS 205) for signatures.
- RSA: preserve both possible roles in the work package. RSA may be used for signatures or key establishment; static text discovery cannot tell which. Do not select a replacement until runtime use and protocol role are confirmed.
- Other or unknown primitives: manual cryptographic review before target selection.

Each work package requires runtime confirmation, protocol and parameter-set selection, library/HSM/vendor validation, non-production functional/performance/interoperability testing, security and business approvals, controlled deployment, evidence capture and a rehearsed rollback plan.

**No live migration is performed.** The plan is a proposal and must not be treated as an implementation instruction. It intentionally avoids generated configuration changes, key generation, certificate issuance, or production deployment. Approval and execution workflows will require a separate AEGIS integration with authenticated identities, policy checks, change tickets, immutable audit evidence and explicit human confirmation.

## AEGIS migration governance and approval ledger

QSS migration governance is implemented as a planning/approval ledger and can mirror every recorded event into the existing AEGIS `AuditLog` by passing the live audit-log instance as `audit_log=` to the governance functions. The QSS ledger is append-only JSONL, mode 0600 on creation, fsynced per event, protected by a SHA-256 hash chain and HMAC using `AEGIS_QSS_GOVERNANCE_KEY` (minimum 32 bytes). A missing key or integrity failure blocks the workflow.

### Governance contract

- Every case is tied to a migration work-package ID and a change-ticket reference.
- Evidence is recorded by reference/summary, not by copying secrets or private keys into the ledger.
- Approval requires all six evidence categories: runtime use confirmed, protocol role confirmed, vendor/HSM compatibility, non-production test results, rollback plan and change ticket.
- Two distinct authenticated identities are required: `security_architecture` and `business_owner`.
- A role can decide only once; rejection/cancellation are terminal.
- AEGIS audit mirroring failure raises an error and holds the workflow even though the QSS ledger event is already durable. Do not retry the original operation (the ledger event already exists); call `reconcile_audit_mirroring(ledger_path, audit_log=...)`, which mirrors only ledger events missing from the audit log (matched by `event_id`) and can be called repeatedly.
- Evidence may be recorded across multiple calls; categories are merged. State validation and the ledger append run under one exclusive lock (a cross-process file lock on both POSIX and Windows), so the two-person rule cannot be raced. Approval evidence must still be completed before either approval is recorded.
- The module accepts `authenticated_actor_id` from its caller. It does **not** authenticate users, establish RBAC, validate ticket existence, store evidence blobs, or execute a migration. Production API integration must derive actor IDs from AEGIS's authenticated identity/session, enforce role membership server-side, serialize case mutations, and use a protected secret manager for the HMAC key.

Example integration (inside an authenticated AEGIS service handler):

```python
from aegis.crypto_inventory.migration_governance import (
    create_migration_case, record_evidence, record_approval,
)

create_migration_case(
    ledger_path, work_package,
    authenticated_actor_id=session.subject,
    change_ticket=validated_change_ticket,
    audit_log=pipeline.audit,
)
record_evidence(
    ledger_path, work_package["work_package_id"],
    authenticated_actor_id=session.subject,
    evidence={"runtime_use_confirmed": "evidence://ticket/attachment/1"},
    audit_log=pipeline.audit,
)
record_approval(
    ledger_path, work_package["work_package_id"],
    role=server_authorized_role,
    authenticated_actor_id=session.subject,
    decision="approve", reason="Reviewed against attached evidence",
    audit_log=pipeline.audit,
)
```

This is a governance foundation, not a production execution endpoint. An approved case means the two required roles approved the documented plan; it does not authorize an automated cryptographic change. Execution remains outside this module and requires a separately reviewed change executor with explicit change-window controls, authenticated confirmation, rollback and post-change verification.
