# Indian Banking Security Edition

Status: **integration blueprint + deterministic treasury regression coverage**. This is an extension of the existing AEGIS pipeline, not a parallel SOC.

This pack is designed for an Indian-bank pilot. It reuses the current transaction specialist, treasury outflow fast path, API-abuse, identity/privileged, NDR, WAF, SIEM, evidence-chain, HITL and response-connector paths.

## What already exists

| Banking control | Existing AEGIS implementation | Production dependency / limitation |
|---|---|---|
| UPI / NEFT / RTGS / IMPS / SWIFT transaction context | `aegis/agents/transaction/tools.py` | Replace demo baselines and stand-in account/beneficiary data with bank-approved feature and risk services. |
| Mule / beneficiary / velocity / rail / AML structuring | Transaction specialist and tools | Account graph, sanctions/PEP, customer baselines and AML platform adapters are bank-specific. |
| Treasury and payment-signer outflow guard | `aegis/agents/orchestrator/treasury.py` | Feed authoritative payment events; verify sender/beneficiary identity and event ordering. |
| Split-transfer aggregation | Treasury outflow ledger | Validate deduplication keys, clock quality, replay and retention against the bank's stream. |
| API abuse / object walking | API-abuse specialist and BOLA fast path | Requires API gateway principal, object ownership and request telemetry for confirmed BOLA. |
| Privileged access / crown jewels | Privileged-event fast path | Requires IdP, EDR, PAM, HSM/signer and change-ticket integrations. |
| Egress / beaconing / exfiltration | NDR / egress detector | Requires Zeek/Suricata/proxy metadata at a useful network vantage point. |
| Investigation and containment | Agent Q, swarm, evidence chain, HITL, WAF/SOAR connectors | Live vendor smoke tests and a bank-controlled shadow period are mandatory before enforcement. |

Do not describe these capabilities as having detected the Axis Bank incident. The public disclosure did not identify its attack vector; this pack uses synthetic events only.

## Banking pilot scope

**Phase A — safe read-only onboarding**
1. Agree the event contract and data-processing boundaries with the bank's CISO, SOC, DPO and application owners.
2. Connect one read-only feed first: WAF/API gateway or SIEM. Add transaction events only after data-owner approval.
3. Use pseudonymised account, customer, device and beneficiary identifiers. Never ingest PINs, CVVs, passwords, OTPs, card PANs, private keys or payment credentials.
4. Replay 60–90 days of approved historical security events and 200–500 analyst-labelled cases where available.
5. Run shadow-only for at least two weeks; compare AEGIS recommendations with analyst decisions.

**Phase B — banking-specific feed coverage**
- Payment switch / core banking: transaction lifecycle, rail, amount, sender and beneficiary token, status, timestamp, channel, device/session risk and bank-generated risk features.
- UPI: switch/PSP events and device/session risk. Do not assume raw UPI identifiers are safe to export.
- NEFT/RTGS/IMPS: initiation, beneficiary maintenance, approval, release and reversal events.
- SWIFT: Alliance Access security/audit events, RMA changes, LAU failures and payment-control events.
- Identity/PAM/EDR: privileged logins, MFA changes, service-account activity, signer/HSM access and endpoint detections.
- API/WAF/NDR: gateway principal, route template, response status, WAF disposition, JA3/JA4 where licensed and available, and egress metadata.

**Phase C — controlled response**
- Default to shadow mode.
- Step-up/challenge or narrow temporary WAF blocks only after evidence-backed validation and explicit bank authorization.
- Holds, account locks, session revocations, host isolation, signer/key operations and payment release decisions remain behind the bank's human approval and dual-control process.
- Never let an LLM alone release, reverse, block or approve a payment.

## Synthetic Axis-style incident exercise

The accompanying `axis_style_synthetic_scenario.json` is an invented exercise, not a reconstruction of Axis Bank's event. It exercises these stages:

1. Credential/session anomaly from an approved synthetic identity feed.
2. API object-walk / customer-record harvesting signal.
3. Endpoint or privileged-access corroboration.
4. Suspicious outbound transfer to a new beneficiary.
5. Repeated high-value transfers from a payment/treasury identity.
6. Agent Q evidence correlation, blast-radius investigation and analyst approval.
7. Reversible containment in a mock tenant, with receipts and audit evidence.

The current deterministic treasury fast path can be regression-tested without a model or external credentials. The full multi-source story requires the corresponding source adapters and a scenario runner wired to the bank's test tenants; do not claim the JSON file by itself proves end-to-end detection.

## Acceptance gates

| Gate | Minimum evidence before a bank pilot is called successful |
|---|---|
| Feed integrity | Source timestamps, stable event IDs, dedupe, replay safety, missing-feed alarms and documented latency. |
| Detection | Per-scenario precision/recall and false-positive analysis on held-out bank-approved data; no synthetic-only accuracy claims. |
| Payment safety | Known-beneficiary and legitimate payroll/vendor controls remain clean; split-transfer and burst tests trigger the intended review path. |
| Response safety | Shadow receipts first; approvals, dual control, TTL, rollback and protected-target checks verified against mock tenants, then bank sandbox. |
| Auditability | Evidence chain links, source references, decision rationale, approver identity, action receipt and rollback record are replayable. |
| Resilience | Model, SIEM, connector, dashboard, clock and audit-store failures fail safe and remain visible. |
| Privacy | Data minimisation, tokenisation, retention, access control, residency and contribution opt-in approved by the bank. |

Suggested pilot measures (agree thresholds with the bank before day one): confirmed-incident recall on replay, false positives per 1,000 events, analyst time saved, time-to-triage, feed-to-verdict latency, containment precision and rollback success.

## Fixture runner scope

The scenario runner is deliberately limited to a fixture contract check. It validates that each stage is structurally readable (id, source, event_type, a timezone-aware ISO-8601 timestamp with an explicit offset, and a non-empty event object; any timestamp fields inside the event object must also be timezone-aware), records any `field_issues` (including naive, malformed, out-of-range or unconvertible timestamps) without producing detections, and preserves the scenario's event fields while promoting a stage timestamp only when the event itself has none. It does not evaluate the fixture's `expected` blocks and does not invoke detectors, Orchestrator.handle, audit sealing, contracts.gate, autonomy/breaker, HITL or connectors. It must not be described as a detection exercise or end-to-end correlation.

## Run the fixture contract check

From the repository root:

```bash
python -m aegis.eval.banking_scenario
```

The report labels every stage `contract_check_only`, sets `fixture_valid` from the structural checks, reports zero detections and `final_payment_verdict: null`, and makes no detector-performance claim. The API object-walk detector has separate unit coverage using synthetic request records and no ownership source.

The treasury outflow ledger is in-process and single-process only. Its bounded state is not shared across workers or hosts; do not run multiple independent workers as if they shared a consistent burst view. A production deployment needs an authoritative stream partitioning and shared idempotency/watermark design validated with the bank.

Ledger event-time policy (implemented and regression-tested in `aegis/agents/orchestrator/treasury.py`):

- Burst aggregation uses each transfer's own event timestamp, never arrival time. Missing or malformed timestamps are not replaced with wall-clock time. ISO-8601 timestamps must include an explicit, valid timezone offset; timezone-naive timestamps and malformed offsets that a parser might normalize (such as `+05:75`) are rejected rather than assumed or rewritten. Numeric timestamps are defined as Unix seconds below `1e11`, or Unix milliseconds in `[1e11, 1e14)` normalized by dividing by 1000; negative, out-of-range (`>=1e14`, pre-1970 or post-year-9999) or unconvertible values are rejected.
- An event more than one active window (`AEGIS_OUTFLOW_WINDOW_S`, default 1800 s) behind the sender's newest event, dated beyond `AEGIS_OUTFLOW_MAX_FUTURE_SKEW_S` (default 86400 s) ahead of wall clock, or with a missing, malformed, timezone-naive, unsupported-unit or unconvertible timestamp is quarantined: it never enters the burst ledger, never raises a burst or `outflow_breaker`, and still produces a human-approval `hold` recommendation on `txn:<id>` plus `escalate_to_fraud_team`. The hold is a recommendation only; no automatic block is applied.
- Transaction ids prefer explicit transaction, UTR and source event identifiers; without one, a canonical-field digest normalizes aware timestamps to epoch seconds so equivalent timezone offsets identify the same transfer. Transaction ids are deduplicated for 24 h of event time; duplicate ids never advance the watermark or expire state, and stale/replayed events cannot re-enter an expired window.
- State is bounded per sender (high-value, split-size and seen-id tables) and by `AEGIS_OUTFLOW_MAX_SENDERS` (default 100000), with event-time expiry and eviction. A sender evicted from the bounded book loses its local history; dedupe retention and skew assumptions must be re-validated against the bank's payment stream.

## Run the deterministic regression

From the repository root:

```bash
python -m pytest aegis/tests/test_banking_edition.py aegis/tests/test_banking_scenario.py aegis/tests/test_outflow_and_privileged.py aegis/tests/test_object_walk.py -q

python -m aegis.eval.banking_scenario
```

These tests validate treasury event-time and replay guards, the real API object-walk detector in isolation, and the fixture contract checker. They do not validate live bank connectors, a payment network, cross-source production correlation, or the undisclosed Axis Bank incident.

## Current gaps to close before production claims

- Replace demo beneficiary/account graph and velocity baselines with bank-owned, access-controlled services.
- Add authenticated, schema-versioned adapters for bank payment and identity sources; test replay, idempotency, ordering and clock skew.
- Confirm how UPI/IMPS/NEFT/RTGS event semantics and reversal/settlement states map to the bank's source systems.
- Run live sandbox smoke tests for each selected WAF/SOAR/EDR connector.
- Evaluate low-and-slow, distributed multi-account and mule-network patterns on bank-approved data.
- Complete model-risk, privacy, legal, CERT-In/RBI incident-process and third-party risk reviews with the institution. This document is not a compliance certification.

## Scope boundary

AEGIS is a detection, investigation and response-assistance layer. It is not a core-banking transaction authorization engine, AML filing system, payment switch, fraud-loss guarantee or replacement for the bank's existing controls. AEGIS recommendations must not independently authorize a payment.
