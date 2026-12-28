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
