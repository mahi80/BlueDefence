"""AntiFox-style intrusion (Arctic Wolf, Nov 2026): IIS web shell → config harvesting → AWS enumeration with the
stolen keys → Secrets Manager and S3 theft. Every phase must raise a signal; before this change only phase 1 did.
"""
from __future__ import annotations

import time

import pytest

from aegis.agents.cloud_controlplane import activity as act
from aegis.agents.cloud_controlplane import tools as cc
from aegis.agents.deception.honeytoken_monitor import HoneytokenMonitor, registry_with_stacks
from aegis.agents.edr import tools as edr

T0 = 1_794_000_000.0   # event time: the window uses it, not the wall clock


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    for k in ("AEGIS_CLOUD_ENUM_ALLOW", "AEGIS_CLOUD_EGRESS_CIDRS", "AEGIS_CANARY_AWS_KEYS"):
        monkeypatch.delenv(k, raising=False)
    act.reset_tracker()
    yield
    act.reset_tracker()


def _w(results, name):
    return next(r for r in results if r.name == name)


def _iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _ct(name, source, n, *, arn="arn:aws:iam::111122223333:user/svc-web", typ="IAMUser", ip="47.74.1.9",
        err=None, params=None, ua="python-requests/2.31", key="AKIAREALKEY000000001", **extra):
    ev = {"eventName": name, "eventSource": source, "eventID": f"e-{name}-{n}", "eventTime": _iso(T0 + n),
          "sourceIPAddress": ip, "userAgent": ua, "recipientAccountId": "111122223333",
          "userIdentity": {"type": typ, "arn": arn, "accessKeyId": key, "accountId": "111122223333"}}
    if err:
        ev["errorCode"] = err
    if params:
        ev["requestParameters"] = params
    ev.update(extra)
    return ev


# what an automated mapper walks: IAM, EC2, S3, Lambda, KMS, RDS, EKS, Bedrock, Secrets Manager
_ENUM = [("iam", ["ListUsers", "ListRoles", "ListPolicies", "ListAttachedUserPolicies", "GetAccountSummary", "ListAccessKeys"]),
         ("sts", ["GetCallerIdentity"]),
         ("ec2", ["DescribeInstances", "DescribeSecurityGroups", "DescribeVpcs", "DescribeSnapshots", "DescribeVolumes"]),
         ("s3", ["ListBuckets", "GetBucketPolicy", "GetBucketAcl", "GetBucketLocation"]),
         ("lambda", ["ListFunctions20150331", "GetFunction20150331v2"]),
         ("kms", ["ListKeys", "ListAliases", "DescribeKey"]),
         ("rds", ["DescribeDBInstances", "DescribeDBSnapshots"]),
         ("eks", ["ListClusters", "DescribeCluster"]),
         ("bedrock", ["ListFoundationModels", "GetModelInvocationLoggingConfiguration"]),
         ("secretsmanager", ["ListSecrets"])]


def _run_enumeration(**kw):
    n, last = 0, None
    for svc, names in _ENUM:
        for i, name in enumerate(names):
            n += 1
            err = "AccessDenied" if i % 3 == 2 else None
            last = cc.run_all_tools({"event": _ct(name, f"{svc}.amazonaws.com", n, err=err, **kw)})
    return n, last


# ------------------------------------------------------------------------------------------- phase 1 + 2: host --

@pytest.mark.parametrize("child,cmd", [
    ("cmd.exe", "cmd.exe /c whoami"),
    ("icacls.exe", r"icacls C:\inetpub\wwwroot /T"),
    ("findstr.exe", "findstr /si password *.config *.bak"),
    ("tasklist.exe", "tasklist /v"),
    ("systeminfo.exe", "systeminfo"),
])
def test_iis_worker_discovery_and_shell_children_are_high(child, cmd):
    r = edr.run_all_tools({"parent_process": r"C:\Windows\System32\inetsrv\w3wp.exe", "child_process": child, "cmdline": cmd})
    assert _w(r, "parent_process_tree").weight == "high"


def test_aspnet_compiler_under_iis_is_not_flagged():
    # w3wp starts csc.exe every time an ASP.NET page is compiled
    r = edr.run_all_tools({"parent_process": "w3wp.exe", "child_process": "csc.exe",
                           "cmdline": r'csc.exe /noconfig /fullpaths @"C:\Windows\Microsoft.NET\Temp\x.cmdline"'})
    assert _w(r, "parent_process_tree").weight == "low"
    assert _w(r, "secret_file_access").weight == "low"


def test_common_host_lookup_under_iis_is_only_medium():
    r = edr.run_all_tools({"parent_process": "w3wp.exe", "child_process": "hostname.exe", "cmdline": "hostname"})
    assert _w(r, "parent_process_tree").weight == "medium"


@pytest.mark.parametrize("parent,child,cmd,want", [
    ("w3wp.exe", "cmd.exe", r"cmd /c type C:\inetpub\wwwroot\web.config", "high"),
    ("w3wp.exe", "powershell.exe", r"powershell -c Get-Content C:\inetpub\wwwroot\app\web.config.bak", "high"),
    ("cmd.exe", "findstr.exe", "findstr /si connectionString *.config", "high"),          # hunt by content
    ("cmd.exe", "powershell.exe", r"powershell -c Get-Content C:\inetpub\wwwroot\web.config", "medium"),   # 2nd hop
    ("cmd.exe", "aspnet_regiis.exe", r'aspnet_regiis -pdf "connectionStrings" C:\inetpub\wwwroot\app', "high"),
    ("bash", "cat", "cat /home/deploy/.aws/credentials", "medium"),
    ("php-fpm", "sh", "sh -c 'cat /var/www/html/wp-config.php'", "high"),
    ("cmd.exe", "powershell.exe", "powershell -c Select-String -Path C:\\apps\\*.json -Pattern aws_secret", "high"),
    ("bash", "grep", "grep -i token /var/log/app/app.log", "low"),                     # an ordinary log search
    ("cmd.exe", "findstr.exe", "findstr /i password notes.txt", "medium"),
])
def test_reading_credential_files_from_a_shell(parent, child, cmd, want):
    r = edr.run_all_tools({"parent_process": parent, "child_process": child, "cmdline": cmd})
    assert _w(r, "secret_file_access").weight == want


@pytest.mark.parametrize("cmd", [
    r"msdeploy.exe -verb:sync -source:package=app.zip -dest:auto",
    r"notepad.exe C:\Users\ops\notes.txt",
    r"powershell -c Get-Service W3SVC",
    r"robocopy C:\build\out C:\inetpub\wwwroot\app /MIR",
])
def test_ordinary_admin_commands_do_not_trip_secret_file_access(cmd):
    r = edr.run_all_tools({"parent_process": "explorer.exe", "child_process": cmd.split()[0], "cmdline": cmd})
    assert _w(r, "secret_file_access").weight == "low"


def test_secret_file_regexes_are_linear():
    for unit in (" ", "a.", "web.config ", "findstr ", "type ", "\\", "-"):
        s = unit * (200_000 // len(unit))
        t = time.perf_counter()
        edr.secret_file_access("w3wp.exe", "cmd.exe", s)
        assert time.perf_counter() - t < 0.5, unit


# --------------------------------------------------------------------------------------- phase 3: enumeration --

def test_single_list_call_is_routine():
    r = cc.run_all_tools({"event": _ct("ListBuckets", "s3.amazonaws.com", 1)})
    assert _w(r, "enumeration_burst").weight == "low"


def test_enumeration_burst_across_services_with_denials_is_high():
    n, last = _run_enumeration()
    e = _w(last, "enumeration_burst")
    assert e.weight == "high", e.data
    assert e.data["distinct_services"] >= 8 and e.data["denied"] >= 3 and e.data["burst_pattern"]
    assert "bedrock" in e.data["sensitive_services"]


def test_redelivered_events_are_counted_once():
    ev = _ct("ListUsers", "iam.amazonaws.com", 1, err="AccessDenied")
    for _ in range(40):                                  # an at-least-once source replays the same record
        r = cc.run_all_tools({"event": ev})
    e = _w(r, "enumeration_burst")
    assert e.data["readonly_calls"] == 1 and e.data["denied"] == 1 and e.weight == "low"


def test_events_outside_the_window_do_not_add_up():
    for i, (svc, names) in enumerate(_ENUM):
        for j, name in enumerate(names):                 # the same calls, one every two hours
            r = cc.run_all_tools({"event": _ct(name, f"{svc}.amazonaws.com", (i * 10 + j) * 7200)})
    assert _w(r, "enumeration_burst").weight == "low"


def test_allowlisted_scanner_identity_is_not_flagged(monkeypatch):
    monkeypatch.setenv("AEGIS_CLOUD_ENUM_ALLOW", "role/terraform-plan, aws-config")
    _, last = _run_enumeration(arn="arn:aws:sts::111122223333:assumed-role/terraform-plan/ci-481", typ="AssumedRole")
    e = _w(last, "enumeration_burst")
    assert e.weight == "low" and e.data.get("allowlisted")


def test_aws_service_callers_are_not_tracked():
    for i in range(60):
        ev = _ct(f"Describe{i}", "ec2.amazonaws.com", i, ip="config.amazonaws.com", typ="AssumedRole",
                 arn="arn:aws:sts::111122223333:assumed-role/AWSServiceRoleForConfig/ConfigSession")
        ev["userIdentity"]["invokedBy"] = "config.amazonaws.com"
        r = cc.run_all_tools({"event": ev})
    assert _w(r, "enumeration_burst").weight == "low"


def test_broad_but_clean_browsing_is_medium_not_high():
    # an engineer's read-only session over many ordinary services: no refusals, no privilege services
    n = 0
    for svc in ("ec2", "s3", "rds", "lambda", "elasticloadbalancing", "cloudwatch", "ecs"):
        for k in range(5):
            n += 1
            r = cc.run_all_tools({"event": _ct(f"Describe{svc}{k}", f"{svc}.amazonaws.com", n, ua="aws-cli/2.17")})
    assert _w(r, "enumeration_burst").weight == "medium"


def test_ocsf_api_activity_alert_feeds_the_same_tracker():
    # the shape ingest/ocsf.py produces for class 6003: no CloudTrail `event`, the fields are on the alert
    for i in range(20):
        r = cc.run_all_tools({"id": f"ocsf:{i}", "operationName": "ListUsers" if i % 2 else f"ListThing{i}",
                              "eventSource": "iam.amazonaws.com", "user_id": "svc-web", "source_ip": "47.74.1.9",
                              "status_code": 403, "timestamp": _iso(T0 + i)})
    e = _w(r, "enumeration_burst")
    assert e.data["denied"] == 20 and e.weight == "high"


# ------------------------------------------------------------------------------ phase 3: where the key is used --

_ROLE = "arn:aws:sts::111122223333:assumed-role/web-ec2-role/i-0abc123def4567890"


def test_instance_role_used_outside_the_banks_egress_is_high(monkeypatch):
    monkeypatch.setenv("AEGIS_CLOUD_EGRESS_CIDRS", "13.234.10.0/28, 10.0.0.0/8")
    inside = cc.run_all_tools({"event": _ct("DescribeInstances", "ec2.amazonaws.com", 1, arn=_ROLE, typ="AssumedRole", ip="13.234.10.5")})
    assert _w(inside, "credential_source").weight == "low"
    out = cc.run_all_tools({"event": _ct("ListBuckets", "s3.amazonaws.com", 2, arn=_ROLE, typ="AssumedRole", ip="47.74.1.9")})
    c = _w(out, "credential_source")
    assert c.weight == "high" and c.data["outside_egress"]


def test_instance_role_from_two_public_addresses_is_high_without_config():
    a = cc.run_all_tools({"event": _ct("ListBuckets", "s3.amazonaws.com", 1, arn=_ROLE, typ="AssumedRole", ip="3.6.9.12")})
    assert _w(a, "credential_source").weight == "medium"          # cannot tell NAT from theft yet: says so
    b = cc.run_all_tools({"event": _ct("ListUsers", "iam.amazonaws.com", 2, arn=_ROLE, typ="AssumedRole", ip="47.74.1.9")})
    assert _w(b, "credential_source").weight == "high"


def test_instance_role_through_a_vpc_endpoint_is_fine(monkeypatch):
    monkeypatch.setenv("AEGIS_CLOUD_EGRESS_CIDRS", "13.234.10.0/28")
    r = cc.run_all_tools({"event": _ct("GetObject", "s3.amazonaws.com", 1, arn=_ROLE, typ="AssumedRole", ip="10.2.3.4")})
    assert _w(r, "credential_source").weight == "low"


# --------------------------------------------------------------------------------- phase 4: secrets and S3 --

def test_one_secret_read_by_an_application_is_routine():
    r = cc.run_all_tools({"event": _ct("GetSecretValue", "secretsmanager.amazonaws.com", 1, ua="aws-sdk-java/2.25",
                                       params={"secretId": "prod/db/master"})})
    assert _w(r, "secrets_access").weight == "low"
    assert _w(r, "secrets_kms_change").weight == "medium"         # the per-event check is unchanged


def test_many_distinct_secrets_is_high():
    for i in range(6):
        r = cc.run_all_tools({"event": _ct("GetSecretValue", "secretsmanager.amazonaws.com", i, ua="aws-sdk-java/2.25",
                                           params={"secretId": f"prod/svc-{i}/key"})})
    s = _w(r, "secrets_access")
    assert s.weight == "high" and s.data["distinct_secrets"] == 6


def test_the_same_secret_polled_repeatedly_is_not_harvesting():
    for i in range(15):
        r = cc.run_all_tools({"event": _ct("GetSecretValue", "secretsmanager.amazonaws.com", i,
                                           params={"secretId": "prod/db/master"})})
    assert _w(r, "secrets_access").weight == "low"


def test_secret_read_right_after_enumeration_is_high():
    n, _ = _run_enumeration()
    r = cc.run_all_tools({"event": _ct("GetSecretValue", "secretsmanager.amazonaws.com", n + 1, params={"secretId": "prod/db/master"})})
    s = _w(r, "secrets_access")
    assert s.weight == "high" and s.data["after_enumeration"]


def test_s3_reads_and_deletes_after_enumeration_are_high():
    n, _ = _run_enumeration()
    for i, name in enumerate(("GetObject", "CopyObject", "DeleteObject")):
        r = cc.run_all_tools({"event": _ct(name, "s3.amazonaws.com", n + 1 + i, params={"bucketName": "prod-kyc", "key": f"k{i}"})})
        assert _w(r, "s3_data_access").weight == "high", name


def test_application_reading_objects_is_not_flagged():
    for i in range(120):
        r = cc.run_all_tools({"event": _ct("GetObject", "s3.amazonaws.com", i, ua="aws-sdk-java/2.25", ip="10.1.2.3",
                                           arn="arn:aws:sts::111122223333:assumed-role/statements-svc/pod-7", typ="AssumedRole",
                                           params={"bucketName": "statements", "key": f"2026/11/{i}.pdf"})})
    assert _w(r, "s3_data_access").weight == "low"


def test_bulk_reads_alone_are_medium_and_wholesale_deletes_high():
    for i in range(210):
        r = cc.run_all_tools({"event": _ct("GetObject", "s3.amazonaws.com", i, ua="aws-sdk-java/2.25",
                                           params={"bucketName": "statements", "key": f"{i}"})})
    assert _w(r, "s3_data_access").weight == "medium"
    act.reset_tracker()
    r = cc.run_all_tools({"event": _ct("DeleteObjects", "s3.amazonaws.com", 1, ua="aws-sdk-java/2.25",
                                       params={"bucketName": "statements", "delete": {"objects": [{"key": str(i)} for i in range(400)]}})})
    assert _w(r, "s3_data_access").weight == "high"


def test_copy_to_another_accounts_bucket_is_high():
    ev = _ct("CopyObject", "s3.amazonaws.com", 1, ua="aws-sdk-java/2.25", params={"bucketName": "drop-zone", "key": "dump.sql"},
             resources=[{"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::drop-zone/dump.sql"},
                        {"type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::drop-zone", "accountId": "999900001111"}])
    assert _w(cc.run_all_tools({"event": ev}), "s3_data_access").weight == "high"


def test_stolen_instance_role_makes_object_access_high(monkeypatch):
    monkeypatch.setenv("AEGIS_CLOUD_EGRESS_CIDRS", "13.234.10.0/28")
    r = cc.run_all_tools({"event": _ct("GetObject", "s3.amazonaws.com", 1, arn=_ROLE, typ="AssumedRole", ip="47.74.1.9",
                                       params={"bucketName": "prod-kyc", "key": "a"})})
    assert _w(r, "credential_source").weight == "high" and _w(r, "s3_data_access").weight == "high"


# ------------------------------------------------------------------------------------------------- canary key --

def test_canary_key_from_web_config_is_a_confirmed_intrusion(monkeypatch):
    monkeypatch.setenv("AEGIS_CANARY_AWS_KEYS", "AKIACANARY0WEBCONFIG")
    ev = _ct("GetCallerIdentity", "sts.amazonaws.com", 1, key="AKIACANARY0WEBCONFIG")
    c = _w(cc.run_all_tools({"event": ev}), "canary_credential")
    assert c.weight == "high" and c.data["canary_hit"]
    assert "AKIACANARY0WEBCONFIG" not in str(c.data)                 # the decoy is not echoed into evidence
    # and the deception fast path sees it on the same alert
    assert HoneytokenMonitor(registry_with_stacks()).alert_touches_decoy({"id": "x", "event": ev})
    clean = _w(cc.run_all_tools({"event": _ct("GetCallerIdentity", "sts.amazonaws.com", 2)}), "canary_credential")
    assert clean.weight == "low"


# ------------------------------------------------------------------------------------------- robustness --

@pytest.mark.parametrize("ev", [
    {}, {"eventName": None}, {"eventName": {"value": "ListUsers"}}, {"eventName": "ListUsers", "userIdentity": "x"},
    {"eventName": "GetObject", "requestParameters": "nope", "userIdentity": {"arn": 5}},
    {"eventName": "DeleteObjects", "userIdentity": {"arn": "a"}, "requestParameters": {"delete": {"objects": "x"}}},
    {"eventName": "ListUsers", "userIdentity": {"arn": "a"}, "eventTime": "not-a-time", "sourceIPAddress": "::ffff:1.2.3.4"},
    {"eventName": "ListUsers", "userIdentity": {"arn": "a"}, "eventTime": float("nan"), "resources": "x"},
])
def test_malformed_events_never_raise(ev):
    out = cc.activity_checks(ev, {"id": "a"})
    assert all(r.weight in ("low", "medium", "high") for r in out)


def test_tracker_is_bounded():
    t = act.CloudActivityTracker(max_identities=50, max_events=100)
    for i in range(500):
        for j in range(3):
            t.observe(act.view({"eventName": f"List{j}", "eventSource": "s3.amazonaws.com", "eventID": f"{i}-{j}",
                                "eventTime": T0 + j, "userIdentity": {"arn": f"arn:aws:iam::1:user/u{i}"}}))
    assert len(t._rows) <= 50
    for j in range(1000):
        s = t.observe(act.view({"eventName": f"List{j}", "eventSource": "s3.amazonaws.com", "eventID": f"x-{j}",
                                "eventTime": T0 + j * 0.1, "userIdentity": {"arn": "arn:aws:iam::1:user/busy"}}))
    assert s.enum_calls <= 100


def test_a_future_dated_event_does_not_blank_the_window():
    _, _ = _run_enumeration()
    far = _ct("ListUsers", "iam.amazonaws.com", 1)
    far["eventTime"] = "2099-01-01T00:00:00Z"; far["eventID"] = "future"
    r = cc.run_all_tools({"event": far})
    assert _w(r, "enumeration_burst").weight == "high"
