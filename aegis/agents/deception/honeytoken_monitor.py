"""Honeytoken / decoy monitor — separate fast path.

A reasoning attacker probes the environment. We plant fake artifacts
(API keys, admin URLs, decoy DB names, fake credentials) that no
legitimate user/process should ever touch. Any access = high-confidence
intrusion signal — bypasses orchestrator triage.

Production: tokens registered in Thinkst Canary or canarytokens.org;
they fire webhooks on touch. Walking skeleton: in-memory registry
matched against incoming alerts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..shared.client_actions import client_actions
from ..shared.evidence_chain import (
    EvidenceChain,
    EvidenceItem,
    ReasoningStep,
    RecommendedAction,
)


@dataclass
class Honeytoken:
    id: str
    kind: str  # "url" | "api_key" | "credential" | "db_name" | ...
    value: str
    description: str


# Stand-in registry. Production planting is a separate provisioning step.
_DEFAULT_REGISTRY: list[Honeytoken] = [
    Honeytoken("ht_001", "url", "/admin-internal-debug",
               "Fake admin endpoint; no human or service should ever hit it."),
    Honeytoken("ht_002", "url", "/.git/config",
               "Decoy .git path; benign clients never request it."),
    Honeytoken("ht_003", "api_key", "AKIA_DECOY_8X4F7Q2N",
               "Fake AWS-shaped key seeded in honeydoc; use = compromise."),
    Honeytoken("ht_004", "credential", "svc_banking_legacy",
               "Decoy service account; any auth attempt = compromise signal."),
    Honeytoken("ht_005", "db_name", "old_payments_archive_2019",
               "Decoy DB name in connection-string config files."),
]


def registry_with_stacks(stacks: list[str] | None = None, base: list[Honeytoken] | None = None) -> list[Honeytoken]:
    """Default registry plus the 2.8d per-stack canaries (fake source map, decoy bundle key,
    dummy admin/export route, ...) for each framework the bank runs. ``stacks`` may also come
    from ``AEGIS_STACKS`` (comma-separated)."""
    import os
    from ..vuln_discovery.client_exposure import canaries_for
    out = list(base if base is not None else _DEFAULT_REGISTRY)
    stacks = stacks if stacks is not None else [s for s in os.environ.get("AEGIS_STACKS", "").split(",") if s.strip()]
    seen = {t.value for t in out}
    # decoy cloud keys planted where an intruder harvests them (web.config, a backup, .aws/credentials)
    for i, k in enumerate(x.strip() for x in os.environ.get("AEGIS_CANARY_AWS_KEYS", "").split(",")):
        if len(k) >= 8 and k not in seen and i < 64:
            seen.add(k); out.append(Honeytoken(f"ht_aws_{i:02d}", "api_key", k,
                                               "Decoy cloud access key (AEGIS_CANARY_AWS_KEYS); use = compromise."))
    for s in stacks:
        for t in canaries_for(s.strip()):
            if t.value not in seen:
                seen.add(t.value); out.append(t)
    return out


# where a decoy can show up: the WAF ingest renames username -> user_id, Imperva maps qstr / postbody / ref to
# query_string / post_body / referrer, AWS WAF puts the matched request part in matched_data, and a decoy key is
# most often presented in a request header (review round 7 D-2, round 8 D8-4)
_FIELDS = ("payload", "url", "uri", "path", "request_uri", "username", "user_id", "user", "principal", "account",
           "query", "query_string", "post_body", "body", "request_body", "raw", "db_name", "database", "cmdline",
           "user_agent", "referrer", "referer", "matched_data", "host", "cookie")
_HEADER_FIELDS = ("headers", "request_headers", "http_headers")
#: each field (and each header) is bounded on its own: an attacker's 200 KB payload or query string cannot push
#: another field's decoy out of a shared haystack
_FIELD_CAP = 65536
_MAX_HEADERS = 512


def _values(alert: dict):
    """Every place a decoy can show up, one bounded string per field / header."""
    for f in _FIELDS:
        v = alert.get(f)
        if v not in (None, ""):
            yield str(v)[:_FIELD_CAP]
    # cloud audit events: the decoy is the access key (or user) the CALLER presented, nested under userIdentity
    for ev in (alert, alert.get("event")):
        ui = ev.get("userIdentity") if isinstance(ev, dict) else None
        if isinstance(ui, dict):
            for f in ("accessKeyId", "userName", "arn", "principalId"):
                v = ui.get(f)
                if v not in (None, ""):
                    yield str(v)[:_FIELD_CAP]
    for hf in _HEADER_FIELDS:
        hv = alert.get(hf)
        if isinstance(hv, dict):
            for k, v in list(hv.items())[:_MAX_HEADERS]:
                yield f"{k}: {v}"[:_FIELD_CAP]
        elif isinstance(hv, (list, tuple)):
            for x in hv[:_MAX_HEADERS]:
                if isinstance(x, dict) and "name" in x:            # AWS WAF / API-gateway [{name, value}] form
                    yield f"{x.get('name')}: {x.get('value')}"[:_FIELD_CAP]
                else:
                    yield str(x)[:_FIELD_CAP]
        elif hv:
            yield str(hv)[:_FIELD_CAP]


def _haystack(alert: dict) -> str:
    """Kept for callers that want one string; matching is per field (see _values)."""
    return " ".join(_values(alert))


_DOT_SEG = re.compile(r"/\.(?=/|$)")
_DOTDOT_SEG = re.compile(r"/[^/]+/\.\.(?=/|$)")


def _normalise(s: str) -> str:
    import unicodedata
    from urllib.parse import unquote
    out = s
    for _ in range(3):                                   # double-encoding: %252e → %2e → .
        nxt = unquote(out)
        if nxt == out:
            break
        out = nxt
    out = unicodedata.normalize("NFKC", out)             # fullwidth ／ ． → / .
    out = re.sub(r"/{2,}", "/", out.replace("\\", "/"))
    # RFC 3986 dot-segments: /.git/./config and /.git/x/../config are /.git/config (bounded passes)
    for _ in range(16):
        nxt = _DOTDOT_SEG.sub("", _DOT_SEG.sub("", out), count=64)
        if nxt == out:
            break
        out = nxt
    return out.lower()


class HoneytokenMonitor:
    name = "deception"

    def __init__(self, registry: list[Honeytoken] | None = None):
        self._registry = registry or registry_with_stacks()

    def alert_touches_decoy(self, alert: dict) -> bool:
        return self._match(alert) is not None

    def _match(self, alert: dict) -> Honeytoken | None:
        vals = list(_values(alert))
        norms = [_normalise(v) for v in vals]
        for token in self._registry:
            tnorm = _normalise(token.value)
            # URL paths and account names compare case-insensitively after percent-decoding, NFKC, collapsing
            # repeated slashes and resolving dot-segments: `/Admin-Internal-Debug`, `/%2egit/config`,
            # `/.git//config`, `/.git/x/../config`, `/．git/config`, `SVC_BANKING_LEGACY` all touch the decoy
            # (review round 7 D-2, round 8 D8-4). Keys / DB names keep an exact, case-sensitive match too.
            if any(token.value in v for v in vals) or any(tnorm in n for n in norms):
                return token
        return None

    def build_chain(self, alert: dict) -> EvidenceChain:
        token = self._match(alert)
        chain = EvidenceChain(
            alert_id=alert.get("id", "unknown"),
            investigated_by=self.name,
            verdict="malicious",
            confidence=0.97,
        )
        chain.evidence.append(
            EvidenceItem(
                source="honeytoken_monitor",
                signal=f"Honeytoken {token.id} ({token.kind}) touched",
                weight="high",
                raw_data={
                    "token_id": token.id,
                    "kind": token.kind,
                    "description": token.description,
                },
            )
        )
        chain.reasoning.append(
            ReasoningStep(
                step=1,
                action="Match alert content against decoy registry",
                observation=f"Touched {token.id}: {token.description}",
                conclusion="Legitimate users never touch decoys; treat as confirmed intrusion.",
            )
        )
        # the client, not just its current IP: a rotating agent walks around a single IP block
        # (found by the purple-team benchmark); same safety rules as the adaptive fast path
        actions = client_actions(alert, confidence=0.97, why=f"Honeytoken {token.id} touched", evidence=chain.evidence)
        if not actions:
            actions = [RecommendedAction(action_type="block", target=str(alert.get("source_ip") or "unknown"),
                                         reasoning=f"Honeytoken touch is high-confidence intrusion signal ({token.id})",
                                         requires_hitl=True, confidence=0.97)]
        chain.recommended_actions.extend(actions)
        chain.recommended_actions.append(
            RecommendedAction(
                action_type="isolate",
                target=str(alert.get("user_id") or "unknown_principal"),
                reasoning="Suspend the principal that touched the decoy",
                requires_hitl=True,
                confidence=0.97,
            )
        )
        return chain.finalize()
