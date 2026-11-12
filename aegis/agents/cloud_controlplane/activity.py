"""Behaviour over time on the cloud control plane: what one identity did in the last half hour.

The checks in ``tools.py`` score ONE event: a policy that grants ``*``, a trail being stopped. An automated
intrusion with stolen keys (the AntiFox chain reported by Arctic Wolf, and every tool like it) does nothing that
is alarming one call at a time: ``ListUsers``, ``DescribeInstances``, ``ListSecrets``, ``GetSecretValue``,
``GetObject`` are what administrators and applications do all day. What gives it away is the SHAPE:

- **enumeration burst** — hundreds of read-only calls across many services inside minutes, a good share of them
  denied, because the tool is asking "what can this key do?" rather than doing a job;
- **credentials used from the wrong place** — an EC2 instance role's session seen from an address that is not the
  bank's egress, or the same session from several addresses;
- **secret harvesting** — one identity reading many different secrets, or reading one straight after a burst;
- **S3 theft / destruction** — bulk object reads, copies to another account, mass deletes.

``CloudActivityTracker`` keeps a bounded sliding window per identity (event time, not wall clock, so a replayed
log scores the same as a live one) and the checks below read it. Nothing here calls a cloud API: the input is the
CloudTrail / OCSF API-activity records the bank already ships to its SIEM. S3 object-level calls only appear when
the bank has CloudTrail **data events** enabled for the bucket — without them phase 4 on S3 is invisible to any
tool, this one included.

Events redelivered by an at-least-once source are counted once (``eventID``). State is in-process and bounded: a
restart forgets the window, which costs at most one window of history.
"""
from __future__ import annotations

import ipaddress
import os
import re
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

WINDOW_S = 1800.0                     # the report's "hundreds of calls within ~30 minutes"
_MAX_IDENTITIES = 4096
_MAX_EVENTS_PER_IDENTITY = 4000
_MAX_SEEN_IDS = 50_000
_STR_CAP = 256

_READ_PREFIXES = ("List", "Describe", "Get", "Head", "BatchGet", "Search", "Lookup")
#: reads of DATA, not of the account's shape: they are counted by the secrets / S3 checks, never as enumeration
_DATA_READS = frozenset({
    "GetObject", "HeadObject", "GetObjectAttributes", "GetObjectAcl", "GetObjectTagging", "GetObjectVersion",
    "GetSecretValue", "BatchGetSecretValue", "GetParameter", "GetParameters", "GetParametersByPath",
    "GetSessionToken", "GetFederationToken", "GetAuthorizationToken", "GetRecords", "GetShardIterator",
    "GetItem", "BatchGetItem", "GetQueryResults", "GetMetricData", "GetLogEvents",
})
#: services an attacker mapping privileges goes to and a workload role rarely does
_SENSITIVE_SERVICES = frozenset({"iam", "sts", "kms", "secretsmanager", "ssm", "organizations", "bedrock",
                                 "sso", "identitystore", "account", "cloudtrail", "guardduty"})
_SECRET_READS = frozenset({"GetSecretValue", "BatchGetSecretValue"})
_PARAM_READS = frozenset({"GetParameter", "GetParameters", "GetParametersByPath"})
_S3_READS = frozenset({"GetObject", "GetObjectVersion"})
_S3_COPIES = frozenset({"CopyObject", "UploadPartCopy"})
_S3_DELETES = frozenset({"DeleteObject", "DeleteObjects", "DeleteObjectVersion", "DeleteBucket"})
_DENIED_RX = re.compile(r"accessdenied|unauthori[sz]ed|forbidden|notauthori[sz]ed|authorizationerror", re.IGNORECASE)
_INSTANCE_SESSION_RX = re.compile(r"^i-[0-9a-f]{8,17}$")
#: clients a person at a console or the bank's own SDK code does not present; AntiFox-style tools do
_SCRIPT_UA_RX = re.compile(r"^(?:python-requests|python-urllib|curl|wget|go-http-client|okhttp|java/|ruby|"
                           r"axios|node-fetch|httpx|aiohttp|libwww|pacu|scout|prowler|cloudfox|enumerate-iam)",
                           re.IGNORECASE)


def _env_int(name: str, default: int) -> int:
    try:
        v = int(os.environ.get(name, "") or default)
    except ValueError:
        return default
    return v if v > 0 else default


def _s(v: Any) -> str:
    return str(v)[:_STR_CAP] if v not in (None, "") else ""


def _g(obj: Any, *path: str) -> Any:
    for p in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(p)
    return obj


def _ts(v: Any) -> Optional[float]:
    """CloudTrail ``eventTime`` (ISO-8601), an epoch in s or ms, or None."""
    if isinstance(v, bool) or v in (None, ""):
        return None
    if isinstance(v, (int, float)):
        f = float(v)
        if f != f or f in (float("inf"), float("-inf")) or f <= 0:
            return None
        return f / 1000.0 if f > 1e11 else f
    try:
        t = datetime.fromisoformat(str(v)[:40].replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return t.timestamp()


@dataclass(frozen=True)
class View:
    """The few fields the behaviour checks read, from a CloudTrail record or an OCSF API-activity alert."""
    action: str = ""
    service: str = ""
    identity: str = ""
    identity_type: str = ""
    session: str = ""
    access_key: str = ""
    user_name: str = ""
    src_ip: str = ""
    user_agent: str = ""
    denied: bool = False
    event_id: str = ""
    ts: Optional[float] = None
    by_aws_service: bool = False
    read_only: Optional[bool] = None
    secret: str = ""
    bucket: str = ""
    copy_dest_foreign: bool = False
    n_objects: int = 1

    @property
    def instance_role(self) -> bool:
        return self.identity_type == "AssumedRole" and bool(_INSTANCE_SESSION_RX.match(self.session))

    @property
    def enumeration(self) -> bool:
        if self.action in _DATA_READS:
            return False
        if self.read_only is not None:
            return self.read_only
        return self.action.startswith(_READ_PREFIXES)


def view(event: Any, alert: Optional[dict] = None) -> View:
    """Read one event. ``event`` is the CloudTrail record (or the alert itself when the source flattened it);
    ``alert`` is the surrounding AEGIS alert, used for the fields an OCSF source maps (user_id, source_ip…)."""
    ev = event if isinstance(event, dict) else {}
    al = alert if isinstance(alert, dict) else {}
    ocsf = al.get("ocsf") if isinstance(al.get("ocsf"), dict) else (ev.get("ocsf") if isinstance(ev.get("ocsf"), dict) else {})
    ui = ev.get("userIdentity") if isinstance(ev.get("userIdentity"), dict) else {}
    params = ev.get("requestParameters") if isinstance(ev.get("requestParameters"), dict) else {}

    raw = ev.get("eventName") or ev.get("operationName") or al.get("operationName") or _g(ocsf, "api", "operation") or ""
    if isinstance(raw, dict):
        raw = raw.get("value") or ""
    action = _s(raw).strip()
    if ":" in action:                                   # "s3:GetObject" → GetObject, service from the prefix
        pfx, _, action = action.partition(":")
    else:
        pfx = ""
    src = _s(ev.get("eventSource") or al.get("eventSource") or _g(ocsf, "api", "service", "name") or pfx).lower()
    service = src.split(".", 1)[0] if src else ""

    arn = _s(ui.get("arn"))
    identity = arn or _s(ui.get("principalId")) or _s(ui.get("accessKeyId")) or _s(ui.get("userName")) \
        or _s(_g(ocsf, "actor", "user", "uid")) or _s(al.get("user_id")) or _s(ev.get("user_id")) \
        or _s(al.get("principal")) or _s(ev.get("principal"))
    id_type = _s(ui.get("type")) or _s(_g(ocsf, "actor", "user", "type"))
    session = ""
    if ":assumed-role/" in arn:
        session = arn.rsplit("/", 1)[-1]
        id_type = id_type or "AssumedRole"
    elif ":" in _s(ui.get("principalId")):
        session = _s(ui.get("principalId")).split(":", 1)[1]
    session = session or _s(_g(ocsf, "actor", "session", "uid"))

    ip = _s(ev.get("sourceIPAddress") or al.get("source_ip") or ev.get("source_ip") or _g(ocsf, "src_endpoint", "ip"))
    ua = _s(ev.get("userAgent") or al.get("user_agent") or ev.get("user_agent") or _g(ocsf, "http_request", "user_agent"))
    err = _s(ev.get("errorCode") or _g(ocsf, "api", "response", "error"))
    status = al.get("status_code", ev.get("status_code"))
    denied = bool(err and _DENIED_RX.search(err)) or str(status) == "403"
    by_service = bool(ui.get("invokedBy")) or id_type == "AWSService" or ip.endswith(".amazonaws.com") \
        or ua.lower().startswith("aws internal")

    ro = ev.get("readOnly")
    if isinstance(ro, str):
        ro = {"true": True, "false": False}.get(ro.strip().lower())
    read_only = ro if isinstance(ro, bool) else None

    secret = ""
    n = 1
    if action in _SECRET_READS:
        secret = _s(params.get("secretId"))
        ids = params.get("secretIdList")
        if isinstance(ids, list) and ids:
            n = min(len(ids), 100)
            secret = secret or ",".join(sorted(_s(x) for x in ids[:100]))
    elif action in _PARAM_READS:
        if params.get("withDecryption") in (True, "true", "True"):
            secret = "ssm:" + _s(params.get("name") or params.get("path") or params.get("names"))
    bucket = _s(params.get("bucketName") or params.get("Bucket")) if service == "s3" or action in (_S3_READS | _S3_COPIES | _S3_DELETES) else ""
    if action == "DeleteObjects":
        objs = _g(params, "delete", "objects") or _g(params, "Delete", "Objects")
        if isinstance(objs, list) and objs:
            n = min(len(objs), 1000)

    # a copy whose destination bucket belongs to another account: CloudTrail lists every resource with its owner
    foreign = False
    if action in _S3_COPIES:
        own = _s(ev.get("recipientAccountId") or ui.get("accountId"))
        for r in (ev.get("resources") or [])[:16] if isinstance(ev.get("resources"), list) else []:
            if isinstance(r, dict) and own and _s(r.get("accountId")) and _s(r.get("accountId")) != own:
                foreign = True
                break

    return View(action=action, service=service, identity=identity, identity_type=id_type, session=session,
                access_key=_s(ui.get("accessKeyId")), user_name=_s(ui.get("userName")) or _s(al.get("user_id")),
                src_ip=ip, user_agent=ua, denied=denied,
                event_id=_s(ev.get("eventID") or ev.get("eventId") or _g(ocsf, "metadata", "uid") or al.get("id")),
                ts=_ts(ev.get("eventTime") or al.get("timestamp") or ev.get("timestamp")), by_aws_service=by_service,
                read_only=read_only, secret=secret, bucket=bucket, copy_dest_foreign=foreign, n_objects=n)


@dataclass
class Snapshot:
    """What the tracked identity did inside the window, this event included."""
    tracked: bool = False
    duplicate: bool = False
    enum_calls: int = 0
    enum_actions: int = 0
    enum_services: int = 0
    sensitive_services: list[str] = field(default_factory=list)
    denied: int = 0
    secrets: int = 0
    secret_reads: int = 0
    s3_reads: int = 0
    s3_buckets: int = 0
    s3_copies: int = 0
    s3_foreign_copies: int = 0
    s3_deletes: int = 0
    src_ips: list[str] = field(default_factory=list)
    span_s: float = 0.0

    @property
    def broad(self) -> bool:
        return (self.enum_services >= _env_int("AEGIS_CLOUD_ENUM_SERVICES", 6)
                and self.enum_actions >= _env_int("AEGIS_CLOUD_ENUM_ACTIONS", 25))

    @property
    def recon(self) -> bool:
        """An identity that is plainly mapping the account: breadth plus refusals or privilege services."""
        return (self.broad and (self.denied >= 3 or len(self.sensitive_services) >= 3)) \
            or self.denied >= _env_int("AEGIS_CLOUD_ENUM_DENIED_HIGH", 15)


_Row = tuple  # (ts, kind, service, action, denied, resource, ip, n)


class CloudActivityTracker:
    def __init__(self, window_s: float = WINDOW_S, max_identities: int = _MAX_IDENTITIES,
                 max_events: int = _MAX_EVENTS_PER_IDENTITY):
        self.window_s = float(window_s)
        self._max_ids = max_identities
        self._max_events = max_events
        self._rows: "OrderedDict[str, deque]" = OrderedDict()
        self._seen: "OrderedDict[str, None]" = OrderedDict()
        self._lock = threading.Lock()
        self._fallback_clock = 0.0

    def observe(self, v: View) -> Snapshot:
        if not v.identity or not v.action or v.by_aws_service:
            return Snapshot()
        with self._lock:
            q = self._rows.get(v.identity)
            if q is None:
                q = deque(maxlen=self._max_events)
                self._rows[v.identity] = q
                while len(self._rows) > self._max_ids:
                    self._rows.popitem(last=False)
            else:
                self._rows.move_to_end(v.identity)
            dup = False
            if v.event_id:
                key = v.identity + "\x00" + v.event_id
                if key in self._seen:
                    dup = True
                else:
                    self._seen[key] = None
                    while len(self._seen) > _MAX_SEEN_IDS:
                        self._seen.popitem(last=False)
            latest = q[-1][0] if q else 0.0
            # no usable event time: stay at the identity's latest (events without a time are then in-window)
            ts = v.ts if v.ts is not None else latest
            if ts > time.time() + 86400.0:              # a clock far in the future would empty the window
                ts = latest or time.time()
            if not dup:
                kind = ("enum" if v.enumeration else "secret" if v.secret or v.action in _SECRET_READS
                        else "s3read" if v.action in _S3_READS else "s3copy" if v.action in _S3_COPIES
                        else "s3del" if v.action in _S3_DELETES else "other")
                res = v.secret if kind == "secret" else v.bucket
                q.append((ts, kind, v.service, v.action, v.denied, res, v.src_ip, v.n_objects, v.copy_dest_foreign))
                latest = max(latest, ts)
            lo = latest - self.window_s
            while q and q[0][0] < lo:
                q.popleft()
            rows = [r for r in q if r[0] >= lo]
        snap = Snapshot(tracked=True, duplicate=dup)
        acts: set = set()
        svcs: set = set()
        secrets: set = set()
        buckets: set = set()
        ips: set = set()
        for (t, kind, svc, act, denied, res, ip, n, foreign) in rows:
            if denied:
                snap.denied += 1
            if ip:
                ips.add(ip)
            if kind == "enum":
                snap.enum_calls += 1
                acts.add((svc, act))
                if svc:
                    svcs.add(svc)
            elif kind == "secret":
                snap.secret_reads += n
                if res:
                    secrets.update(res.split(",") if "," in res else (res,))
            elif kind == "s3read":
                snap.s3_reads += n
                if res:
                    buckets.add(res)
            elif kind == "s3copy":
                snap.s3_copies += n
                if foreign:
                    snap.s3_foreign_copies += n
            elif kind == "s3del":
                snap.s3_deletes += n
        snap.enum_actions = len(acts)
        snap.enum_services = len(svcs)
        snap.sensitive_services = sorted(svcs & _SENSITIVE_SERVICES)
        snap.secrets = len(secrets)
        snap.s3_buckets = len(buckets)
        snap.src_ips = sorted(ips)[:16]
        if rows:
            snap.span_s = round(max(r[0] for r in rows) - min(r[0] for r in rows), 1)
        return snap

    def reset(self) -> None:
        with self._lock:
            self._rows.clear()
            self._seen.clear()


_TRACKER: Optional[CloudActivityTracker] = None
_TRACKER_LOCK = threading.Lock()


def shared_tracker() -> CloudActivityTracker:
    global _TRACKER
    with _TRACKER_LOCK:
        if _TRACKER is None:
            _TRACKER = CloudActivityTracker(window_s=float(_env_int("AEGIS_CLOUD_ACTIVITY_WINDOW_S", int(WINDOW_S))))
        return _TRACKER


def reset_tracker() -> None:
    global _TRACKER
    with _TRACKER_LOCK:
        _TRACKER = None


# ---------------------------------------------------------------------------------------------------- scoring --

def _allowlisted(v: View) -> bool:
    """Identities the bank says enumerate by design (Terraform, AWS Config, a CSPM scanner). Substring match on
    the identity ARN / user name, comma-separated in ``AEGIS_CLOUD_ENUM_ALLOW``."""
    pats = [p.strip().lower() for p in os.environ.get("AEGIS_CLOUD_ENUM_ALLOW", "").split(",") if p.strip()]
    hay = (v.identity + " " + v.user_name).lower()
    return any(p in hay for p in pats)


def _trusted_nets() -> list:
    nets = []
    for part in os.environ.get("AEGIS_CLOUD_EGRESS_CIDRS", "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            continue
    return nets


def _ip(v: str):
    try:
        ip = ipaddress.ip_address(v.strip().strip("[]"))
    except ValueError:
        return None
    return ip.ipv4_mapped if getattr(ip, "ipv4_mapped", None) else ip


def enumeration_score(v: View, s: Snapshot) -> tuple[str, dict]:
    data = {"action": v.action, "identity": v.identity, "readonly_calls": s.enum_calls,
            "distinct_actions": s.enum_actions, "distinct_services": s.enum_services,
            "sensitive_services": s.sensitive_services, "denied": s.denied, "window_s": s.span_s,
            "burst_pattern": False}
    if not s.tracked:
        data["tracked"] = False
        return "low", data
    if _allowlisted(v):
        data["allowlisted"] = True
        return "low", data
    if s.recon:
        data["burst_pattern"] = True
        return "high", data
    if s.broad or s.denied >= _env_int("AEGIS_CLOUD_ENUM_DENIED", 5) \
            or s.enum_actions >= _env_int("AEGIS_CLOUD_ENUM_ACTIONS_MEDIUM", 12) and s.enum_services >= 4:
        data["burst_pattern"] = True
        return "medium", data
    return "low", data


def credential_source_score(v: View, s: Snapshot) -> tuple[str, dict]:
    """Where the credential is being used from. An instance role's session belongs to one instance: it leaves
    through the bank's NAT / egress addresses (``AEGIS_CLOUD_EGRESS_CIDRS``) or a VPC endpoint (private address).
    Seen from anywhere else, or from several public addresses, it was lifted off the host."""
    data: dict = {"identity": v.identity, "source_ip": v.src_ip, "instance_role": v.instance_role,
                  "distinct_source_ips": len(s.src_ips)}
    if not s.tracked or not v.src_ip:
        return "low", data
    ip = _ip(v.src_ip)
    if ip is None:
        return "low", data
    nets = _trusted_nets()
    public = not (ip.is_private or ip.is_loopback or ip.is_link_local)
    inside = any(ip in n for n in nets if n.version == ip.version)
    publics = [x for x in s.src_ips if (_ip(x) is not None and not (_ip(x).is_private or _ip(x).is_loopback))]
    script_ua = bool(v.user_agent and _SCRIPT_UA_RX.search(v.user_agent))
    data.update(outside_egress=bool(nets) and public and not inside, egress_configured=bool(nets),
                script_user_agent=script_ua, public_source_ips=publics[:8])
    if v.instance_role and public:
        if nets and not inside:
            data["reason"] = "instance-role session used from an address outside the bank's egress"
            return "high", data
        if len(publics) >= 2:
            data["reason"] = "one instance-role session seen from several public addresses"
            return "high", data
        if not nets:
            data["reason"] = "instance-role session from a public address; set AEGIS_CLOUD_EGRESS_CIDRS to tell NAT from theft"
            return "medium", data
    if nets and public and not inside and (script_ua or v.identity_type == "IAMUser" and len(publics) >= 2):
        data["reason"] = "long-lived key used from outside the bank's egress by a scripting client"
        return "medium", data
    if script_ua and public and v.identity_type in ("IAMUser", "AssumedRole", "Root"):
        data["reason"] = "scripting client presenting cloud credentials from a public address"
        return "medium" if s.broad or s.denied >= 3 else "low", data
    return "low", data


def secrets_score(v: View, s: Snapshot) -> tuple[str, dict]:
    is_read = v.action in _SECRET_READS or bool(v.secret)
    data = {"action": v.action, "identity": v.identity, "is_secret_read": is_read,
            "distinct_secrets": s.secrets, "secret_reads": s.secret_reads, "after_enumeration": False}
    if not s.tracked or not is_read or _allowlisted(v):
        return "low", data
    if s.recon or s.broad:
        data["after_enumeration"] = True
        return "high", data
    if s.secrets >= _env_int("AEGIS_CLOUD_SECRETS_HIGH", 5) or s.secret_reads >= 4 * _env_int("AEGIS_CLOUD_SECRETS_HIGH", 5):
        return "high", data
    if s.secrets >= _env_int("AEGIS_CLOUD_SECRETS_MEDIUM", 3):
        return "medium", data
    return "low", data


def s3_score(v: View, s: Snapshot, *, corroborated: bool = False) -> tuple[str, dict]:
    """Object-level S3 activity. Volume alone is what batch jobs do, so volume alone is at most medium; it is
    high when something else already says the identity is hostile (an enumeration burst, credentials used from
    the wrong place), when objects are copied to another account, or when the deletes are wholesale."""
    is_s3 = v.action in (_S3_READS | _S3_COPIES | _S3_DELETES)
    data = {"action": v.action, "identity": v.identity, "bucket": v.bucket, "object_reads": s.s3_reads,
            "buckets_read": s.s3_buckets, "copies": s.s3_copies, "copies_to_other_account": s.s3_foreign_copies,
            "deletes": s.s3_deletes, "corroborated": bool(corroborated or s.recon)}
    if not s.tracked or not is_s3 or _allowlisted(v):
        return "low", data
    hostile = corroborated or s.recon
    if s.s3_foreign_copies or v.copy_dest_foreign:
        data["reason"] = "objects copied to a bucket owned by another account"
        return "high", data
    if s.s3_deletes >= _env_int("AEGIS_CLOUD_S3_DELETES_HIGH", 100):
        data["reason"] = "wholesale object deletion"
        return "high", data
    if hostile:
        data["reason"] = "object access by an identity that just enumerated the account"
        return "high", data
    if s.s3_deletes >= _env_int("AEGIS_CLOUD_S3_DELETES", 20) \
            or (s.s3_reads + s.s3_copies) >= _env_int("AEGIS_CLOUD_S3_READS", 200) \
            or s.s3_buckets >= 3 and s.s3_reads >= 30:
        data["reason"] = "bulk object access"
        return "medium", data
    return "low", data


def canary_keys() -> set[str]:
    """Decoy AWS access-key ids / principals planted where an intruder looks (``web.config``, a backup, a
    developer's ``.aws/credentials``). ``AEGIS_CANARY_AWS_KEYS`` is comma-separated; the deception registry's
    ``api_key`` / ``credential`` decoys count too. No legitimate caller ever presents one."""
    out = {p.strip().lower() for p in os.environ.get("AEGIS_CANARY_AWS_KEYS", "").split(",") if p.strip()}
    try:
        from ..deception.honeytoken_monitor import registry_with_stacks
        for t in registry_with_stacks():
            if t.kind in ("api_key", "credential") and len(t.value) >= 8:
                out.add(t.value.lower())
    except Exception:  # noqa: BLE001 — the registry is optional here; the env list still works
        pass
    return out


def canary_score(v: View) -> tuple[str, dict]:
    keys = canary_keys()
    presented = [x for x in (v.access_key, v.user_name, v.identity.rsplit("/", 1)[-1], v.session) if x]
    hit = next((x for x in presented if x.lower() in keys), None)
    data = {"canary_hit": bool(hit), "identity": v.identity}
    if hit:
        data["matched"] = hit[:4] + "…" + hit[-4:] if len(hit) > 12 else "decoy"
        data["reason"] = "a decoy credential was used: nothing legitimate ever presents it"
        return "high", data
    return "low", data
