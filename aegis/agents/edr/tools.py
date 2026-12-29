"""Tools for the EDR/Host specialist."""
from __future__ import annotations

import ipaddress
import itertools
import math
import re
from dataclasses import dataclass

from ..shared.tool_guard import isolated
from .baselines import HOST_BASELINES, norm_autostart


@dataclass
class ToolResult:
    name: str
    data: dict
    weight: str


# ---- Suspicious process patterns --------------------------------------

_SUSPICIOUS_PROCESS_PARENTS = {
    # office binaries spawning script interpreters → classic macro abuse
    "winword.exe":     {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe"},
    "excel.exe":       {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe"},
    "outlook.exe":     {"powershell.exe", "cmd.exe", "rundll32.exe"},
    # web servers spawning shells → webshell / RCE
    "w3wp.exe":        {"cmd.exe", "powershell.exe", "bash"},
    "nginx":           {"sh", "bash", "python", "perl"},
    "apache2":         {"sh", "bash"},
    # lsass dumping through comsvcs.dll is a rundll32 COMMAND LINE, not a child process: it is a cmdline
    # pattern below (the parent→child rule here could never fire; review round 3 G7-8)
}


def _base(p: str) -> str:
    """``C:\\Program Files\\Microsoft Office\\WINWORD.EXE`` → ``winword.exe``: telemetry carries full paths."""
    return str(p or "").replace("\\", "/").rsplit("/", 1)[-1].strip().strip('"').lower()

_SUSPICIOUS_CMDLINE_PATTERNS = [
    # base64 PowerShell: PowerShell takes any prefix of -EncodedCommand (-e, -ec, -en, -enco …) and / for -
    r"(?:^|\s)[-/\u2013]e(?:c|n[a-z]{0,12})?\s+[A-Za-z0-9+/=]{40,}",
    r"DownloadString\(",                                 # PS download
    r"\b(?:iex|invoke-expression)\b",                     # PS in-memory exec: `| iex`, `iex $x`, IEX(…)
    r"\bnc\b.{0,200}?-e\s+/?bin/sh",                     # netcat reverse shell (bounded: no quadratic scan)
    r"bash\s+-i\s+>&\s+/dev/tcp/",                       # bash reverse shell
    r"mimikatz",
    r"procdump.{0,200}?lsass",
    r"comsvcs(?:\.dll)?[\s,]+#?(?:minidump|24)\b",        # rundll32 comsvcs.dll MiniDump <lsass pid>
    r"vssadmin\s+delete\s+shadows",                      # ransomware indicator
]
_CMDLINE_RX = re.compile("|".join(_SUSPICIOUS_CMDLINE_PATTERNS), re.IGNORECASE)


# Suspicious spawns by the parent's ROLE (review round 5): a server or document process that starts a shell or a
# living-off-the-land binary. The table above matched a few exact names by substring (`sh` in `ssh-agent`), and
# `w3wp.exe → /bin/sh`, `sqlservr.exe → cmd.exe`, `httpd → sh`, `postgres → sh` (COPY … FROM PROGRAM) and
# `java → bash` (Log4Shell) all scored low — and since the EDR pre-filter (round 4 S4-8) a low row never reaches
# the model, so a web shell was dropped outright.
_SERVER_PARENTS = frozenset({
    "w3wp", "httpd", "apache", "apache2", "nginx", "lighttpd", "php-fpm", "php-cgi", "php", "tomcat", "tomcat8",
    "tomcat9", "tomcat10", "jboss", "weblogic", "websphere", "iisexpress", "caddy", "haproxy", "envoy",
    "sqlservr", "mysqld", "mariadbd", "postgres", "postmaster", "oracle", "mongod", "redis-server", "exchange",
    "umworkerprocess", "msexchangeowaapppool", "ews"})
_DOCUMENT_PARENTS = frozenset({
    "winword", "excel", "powerpnt", "outlook", "onenote", "msaccess", "mspub", "visio", "acrord32", "acrobat",
    "foxitreader", "foxitpdfreader", "hwp", "wps", "et", "wpp"})
# runtimes that host web apps (Log4Shell, Spring4Shell, prototype-pollution RCE) but also run build tooling: medium
_RUNTIME_PARENTS = frozenset({"java", "javaw", "node", "dotnet"})
_SHELL_CHILDREN = frozenset({
    "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin",
    "msbuild", "installutil", "regasm", "regsvcs", "wmic", "schtasks", "net", "net1", "whoami", "nltest",
    "sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "nc", "ncat", "netcat", "socat", "curl", "wget",
    "python", "python2", "python3", "perl", "ruby", "lua", "telnet", "id", "uname"})


# What an operator types first on a freshly landed web shell: who am I, what can I write, where are the passwords
# (the AntiFox chain: `icacls`, directory listing, then `web.config` and backups). These are not shells, so the
# table above missed `w3wp.exe → icacls.exe` and `w3wp.exe → findstr.exe` — the whole credential-harvest step.
_DISCOVERY_CHILDREN = frozenset({
    "icacls", "cacls", "takeown", "findstr", "find", "where", "tasklist", "systeminfo", "netstat", "quser",
    "qwinsta", "query", "reg", "sc", "netsh", "arp", "route", "dsquery", "csvde", "ldifde", "aspnet_regiis",
    "appcmd", "cmdkey", "vaultcmd", "klist", "getent", "ss", "ps", "env", "printenv", "cat", "grep", "ls", "awk"})
# also run by ordinary applications (a health page that prints the host name): medium under a server process
_COMMON_DISCOVERY_CHILDREN = frozenset({"hostname", "ipconfig", "ifconfig", "ping", "nslookup", "tracert", "ver"})


def _stem(name: str) -> str:
    n = _base(name)
    for ext in (".exe", ".com", ".bat", ".cmd", ".bin"):
        if n.endswith(ext):
            n = n[: -len(ext)]
            break
    # python3.11 / perl5.36 / tomcat9w → python3 / perl / tomcat9
    return re.sub(r"(?<=[a-z])(\d+(?:\.\d+)+)$", "", n)


def suspicious_spawn(parent: str, child: str) -> str:
    """'high' (server / document process → shell or LOLBin), 'medium' (an app runtime → shell), or ''."""
    p, c = _stem(parent), _stem(child)
    if not p or not c:
        return ""
    if c not in _SHELL_CHILDREN:
        # host discovery from a web / database worker: hands on a web shell, not an application doing its job
        if p in _SERVER_PARENTS and c in _DISCOVERY_CHILDREN:
            return "high"
        if p in _SERVER_PARENTS and c in _COMMON_DISCOVERY_CHILDREN:
            return "medium"
        return ""
    if p in _SERVER_PARENTS or p in _DOCUMENT_PARENTS:
        return "high"
    if p in _RUNTIME_PARENTS:
        return "medium"
    return ""


def parent_process_tree(parent: str | None, child: str | None, cmdline: str | None) -> ToolResult:
    parent_l = _base(parent or "")
    child_l = _base(child or "")
    cmdline_v = cmdline or ""
    suspicious_parent_child = False
    if parent_l in _SUSPICIOUS_PROCESS_PARENTS:
        if any(c == child_l or c == _stem(child_l) for c in _SUSPICIOUS_PROCESS_PARENTS[parent_l]):
            suspicious_parent_child = True
    spawn = suspicious_spawn(parent_l, child_l)
    if spawn == "high":
        suspicious_parent_child = True
    cmdline_match = bool(_CMDLINE_RX.search(cmdline_v))
    weight = "high" if (suspicious_parent_child or cmdline_match) else "medium" if spawn == "medium" else "low"
    return ToolResult(
        name="parent_process_tree",
        data={
            "parent": parent,
            "child": child,
            "suspicious_pair": suspicious_parent_child,
            "spawn_role": spawn or None,
            "cmdline_indicators": cmdline_match,
            "cmdline": cmdline_v[:200],
        },
        weight=weight,
    )


# ---- Credential harvesting from configuration files ---------------------

# Files that hold connection strings, API keys and cloud identities on an application server.
_SECRET_FILE_RX = re.compile(
    r"(?:web|app|machine|applicationhost|connectionstrings|appsettings(?:\.[\w-]{1,32})?)\.(?:config|json)\b"
    r"|\.aws[\\/]credentials\b|[\\/]\.env\b|\bunattend\.xml\b|\bwp-config\.php\b|\bid_(?:rsa|ed25519|ecdsa)\b"
    r"|\.(?:config|json|xml|ya?ml|ini|properties)\.(?:bak|old|orig|save|backup|copy)\b"
    r"|\bntds\.dit\b|config[\\/](?:sam|system|security)\b",
    re.IGNORECASE)
# a hunt for secrets by content, whatever the file: `findstr /si password *.config`, `Select-String -Pattern AKIA`
_HUNT_TOOL = r"(?:findstr|select-string|\bsls\b|grep|\bfind\b)[^|&;]{0,200}?"
_SECRET_HUNT_RX = re.compile(_HUNT_TOOL + r"(?:passw|pwd=|connectionstring|aws_secret|aws_access|akia)", re.IGNORECASE)
# words that also turn up in ordinary log searches: they only count from a server process
_WEAK_HUNT_RX = re.compile(_HUNT_TOOL + r"(?:api[_-]?key|secret|credential|token)", re.IGNORECASE)
_CONFIG_GLOB_RX = re.compile(r"\*\.(?:config|xml|json|ini|ya?ml|bak|old|env|properties|txt|cs|php|py)\b", re.IGNORECASE)
# reading or copying it out, as opposed to a deployment tool writing it
_READER_RX = re.compile(
    r"(?:^|[\s\"'(;&|])(?:type|more|cat|gc|get-content|copy|copy-item|cp|xcopy|robocopy|findstr|select-string|sls|"
    r"grep|certutil|compress-archive|tar|7z|rar|zip|base64|\[io\.file\]::read\w*|\[system\.io\.file\]::read\w*)"
    r"(?=[\s\"'(]|$)", re.IGNORECASE)
_CONFIG_DECRYPT_RX = re.compile(r"aspnet_regiis(?:\.exe)?\b[^|&;]{0,120}?\s[-/]pd[fa]?\b", re.IGNORECASE)
_CMD_CAP = 4096


def secret_file_access(parent: str | None, child: str | None, cmdline: str | None) -> ToolResult:
    """Reading credential-bearing configuration from a command line (T1552.001): the step between a web shell
    and stolen cloud keys. High when the reader descends from a server / shell-under-server process, when the
    command hunts for secrets by content, or when protected config sections are decrypted; medium for any
    other shell that reads such a file (an administrator does that too)."""
    cmd = (cmdline or "")[:_CMD_CAP]
    if not cmd:
        return ToolResult(name="secret_file_access", data={"verdict": "no_data"}, weight="low")
    m = _SECRET_FILE_RX.search(cmd)
    hunt = bool(_SECRET_HUNT_RX.search(cmd))
    weak_hunt = bool(_WEAK_HUNT_RX.search(cmd))
    across_configs = bool(_CONFIG_GLOB_RX.search(cmd))
    decrypt = bool(_CONFIG_DECRYPT_RX.search(cmd))
    reader = bool(_READER_RX.search(cmd)) or _stem(child or "") in ("findstr", "more", "certutil", "robocopy", "xcopy")
    p = _stem(parent or "")
    from_server = p in _SERVER_PARENTS
    data = {"secret_file": m.group(0)[:80] if m else None, "reads_it": reader, "hunts_by_content": hunt or weak_hunt,
            "decrypts_config": decrypt, "from_server_process": from_server, "parent": parent, "child": child}

    def _r(weight: str) -> ToolResult:
        return ToolResult(name="secret_file_access", data=data, weight=weight)

    if decrypt:
        return _r("high")
    if from_server and (hunt or weak_hunt or (m and reader)):
        return _r("high")
    if hunt and (across_configs or m):
        return _r("high")
    if (m and reader) or hunt:
        return _r("medium")
    return _r("low")


# ---- Lateral movement check -------------------------------------------

# Known east-west "good" patterns: client -> app, app -> db, app -> redis, etc.
_KNOWN_GOOD_FLOWS = {
    ("app_tier", "db_tier"),
    ("app_tier", "cache_tier"),
    ("frontend_tier", "app_tier"),
    ("ci_runner", "artifact_store"),
}


def lateral_movement_check(src_zone: str | None, dst_zone: str | None, port: int | None,
                           uses_smb_or_winrm: bool = False) -> ToolResult:
    if not (src_zone and dst_zone):
        return ToolResult(name="lateral_movement", data={"verdict": "insufficient_data"}, weight="low")
    flow_known = (src_zone, dst_zone) in _KNOWN_GOOD_FLOWS
    smb_winrm = uses_smb_or_winrm or port in (445, 5985, 5986, 3389)
    cross_zone_admin = (not flow_known) and smb_winrm
    return ToolResult(
        name="lateral_movement",
        data={
            "src_zone": src_zone,
            "dst_zone": dst_zone,
            "port": port,
            "flow_known": flow_known,
            "admin_protocol": smb_winrm,
            "cross_zone_admin": cross_zone_admin,
        },
        weight="high" if cross_zone_admin else "medium" if not flow_known else "low",
    )


# ---- IOC match --------------------------------------------------------

# Stand-in IOC list. Production: pulled by Threat Intel agent.
_IOC_HASHES = {
    "44d88612fea8a8f36de82e1278abb02f": "EICAR test (training)",
    "9b8c1bdc1f3f3e6c9e4b8c1bdc1f3f3e": "Cobalt Strike beacon (sample)",
}
_IOC_SHA256: dict[str, str] = {}
_IOC_SHA1: dict[str, str] = {}
_IOC_DOMAINS = {"evil.example.com", "c2.attacker.test"}
#: domain IOCs that also name every host under them: the seeds (attacker-owned names) and feed indicators tagged
#: ``match-subdomains`` (``*.evil.example`` in a feed) — merge_into_edr keeps this in step. Any other domain IOC
#: matches exactly, like the NDR path (review round 8 D8-6).
_IOC_DOMAIN_SUBTREE = {"evil.example.com", "c2.attacker.test"}
_IOC_IPS = {"203.0.113.66", "198.51.100.99",
            # HF/ModelScope model-loader cryptominer campaign (AEGIS-TI-2026-HF-LOADER):
            # reverse shell, exfil, and wave-1 C2 — catches post-exploitation of a slipped model load.
            "212.32.253.3", "2.28.9.199", "8.137.187.63"}


def _canon_ip(v: str) -> str:
    """``::ffff:203.0.113.66`` / ``[2001:db8::1]`` / ``203.0.113.66:443`` → one spelling."""
    t = str(v or "").strip().strip("[]")
    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        host, _, port = t.rpartition(":")
        if port.isdigit() and host.count(":") == 0:
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                return t
        else:
            return t
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def _shared_base(domain: str) -> bool:
    from ..shared.public_suffix import is_public_suffix
    from ..threat_intel.validate import _shared
    return is_public_suffix(domain) or _shared(domain)


def _hash_hit(fh: str) -> tuple[str, str] | None:
    """md5 / sha1 / sha256 — every length the feeds distribute (only md5 used to reach the EDR, round 7 D-12)."""
    for table in (_IOC_HASHES, _IOC_SHA256, _IOC_SHA1):
        if fh in table:
            return fh, table[fh]
    return None


def ioc_match(file_hash: str | None, dest_domain: str | None, dest_ip: str | None,
              *, hashes: dict | None = None) -> ToolResult:
    matches: list[str] = []
    # case-insensitive: Sysmon writes hashes upper-case, DNS names arrive with any case and a trailing dot
    cands = [str(file_hash or "").strip().lower()]
    if isinstance(hashes, dict):                         # Sysmon Hashes / OCSF: every algorithm the event carries
        cands += [str(v).strip().lower() for v in hashes.values() if v]
    for fh in dict.fromkeys(c for c in cands if c):
        hit = _hash_hit(fh)
        if hit:
            matches.append(f"hash:{hit[0]}={hit[1]}")
    dom = str(dest_domain or "").strip().lower().rstrip(".")
    if dom:
        # exact, or on whole labels under an IOC tagged for its subtree: `x7f3a.c2.attacker.test` is the IOC
        # `c2.attacker.test` (D-12). An untagged IOC never names its subdomains, and a public suffix / shared-hosting
        # base (`gitlab.io`, `web.core.windows.net`) never does even when tagged — every tenant under it would
        # match (review round 8 D8-6).
        if dom in _IOC_DOMAINS:
            matches.append(f"domain:{dom}")
        else:
            labels = dom.split(".")
            for i in range(1, len(labels) - 1):
                parent = ".".join(labels[i:])
                if parent in _IOC_DOMAINS and parent in _IOC_DOMAIN_SUBTREE and not _shared_base(parent):
                    matches.append(f"domain:{dom} (under {parent})")
                    break
    ip = _canon_ip(dest_ip) if dest_ip else ""
    if ip and ip in {_canon_ip(x) for x in _IOC_IPS}:
        matches.append(f"ip:{ip}")
    return ToolResult(
        name="ioc_match",
        data={"matches": matches, "n": len(matches)},
        weight="high" if matches else "low",
    )


# ---- File integrity diff ----------------------------------------------

# Stand-in: known-good hashes for sensitive paths.
_BASELINE_HASHES = {
    "/etc/passwd": "baseline_hash_passwd",
    "/etc/shadow": "baseline_hash_shadow",
    "/etc/sudoers": "baseline_hash_sudoers",
    "C:\\Windows\\System32\\drivers\\etc\\hosts": "baseline_hash_hosts",
}


def file_integrity_diff(path: str | None, current_hash: str | None) -> ToolResult:
    if not path or path not in _BASELINE_HASHES:
        return ToolResult(name="file_integrity", data={"path": path, "tracked": False}, weight="low")
    expected = _BASELINE_HASHES[path]
    drifted = current_hash != expected
    return ToolResult(
        name="file_integrity",
        data={"path": path, "tracked": True, "drifted": drifted, "expected": expected, "actual": current_hash},
        weight="high" if drifted else "low",
    )


# ---- DNS exfiltration / tunneling check -----------------------------

# Heuristics: long-label DNS queries, high-entropy subdomain content,
# burst frequency to a single second-level domain. Real DNS exfil
# scenarios (Iodine, dnscat2, custom) exhibit at least two of these.
def _entropy(s: str) -> float:
    from math import log2
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum((c / n) * log2(c / n) for c in counts.values() if c > 0)


def _registrable(labels: list[str]) -> str:
    """Registrable name over a multi-label public-suffix list: ``acct.blob.core.windows.net`` is its own name, not
    ``windows.net`` (the old two/three-label loop never reached four-label suffixes — review round 8 D8-16)."""
    from ..shared.public_suffix import registrable
    return registrable(labels)


def dns_exfil_check(dns_queries: list[str] | None,
                    dns_query_count_5min: int | None = None) -> ToolResult:
    if not dns_queries:
        return ToolResult(name="dns_exfil", data={"verdict": "no_data"}, weight="low")
    long_label_count = 0
    high_entropy_count = 0
    domains_seen: dict[str, set[str]] = {}
    for q in dns_queries:
        labels = q.lower().rstrip(".").split(".")
        if labels and len(labels[0]) >= 40:
            long_label_count += 1
        if labels and _entropy(labels[0]) >= 4.0:
            high_entropy_count += 1
        # Count by registrable domain: "co.in" is a suffix, so 60 lookups across seven banks under it were one
        # "concentrated" domain (round 7 D-15). Repeats of one name are a cache miss, not a tunnel: concentration
        # counts the distinct names under the domain.
        reg = _registrable(labels)
        if reg:
            domains_seen.setdefault(reg, set()).add(".".join(labels))
    top_domain, top_names = (max(domains_seen.items(), key=lambda kv: len(kv[1]))
                             if domains_seen else (None, set()))
    top_count = len(top_names)
    burst = bool(dns_query_count_5min and dns_query_count_5min >= 200)
    high_concentration = top_count >= 50

    severity = sum([
        long_label_count >= 5,
        high_entropy_count >= 5,
        burst,
        high_concentration,
    ])
    if severity >= 3:
        weight = "high"
    elif severity >= 1:
        weight = "medium"
    else:
        weight = "low"

    return ToolResult(name="dns_exfil", data={
        "queries_count": len(dns_queries),
        "long_label_count": long_label_count,
        "high_entropy_count": high_entropy_count,
        "top_domain": top_domain, "top_count": top_count,
        "burst": burst, "high_concentration": high_concentration,
        "exfil_likely": severity >= 2,
    }, weight=weight)


# ---- Persistence: new autostart entry ---------------------------------

# Stand-in baseline of known-good autostart entries (name, path). Production:
# seeded per golden image by the Inventory agent, refreshed on change-control.
_AUTOSTART_BASELINE = {
    ("OneDrive", "C:\\Users\\mahi\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe"),
}
_HOT_AUTOSTART_DIRS = ("\\temp", "/tmp", "public", "programdata",
                       "appdata\\local\\temp", "/users/shared")


def autostart_persistence(entries: list[dict] | None,
                          baseline: set | None = None) -> ToolResult:
    """New autostart/persistence entry not in the host baseline — Run keys, services,
    launchd, cron, systemd, login items (T1547 / T1543 / T1053)."""
    if not entries:
        return ToolResult(name="autostart_persistence", data={"verdict": "no_data"}, weight="low")
    base_raw = baseline if baseline is not None else _AUTOSTART_BASELINE
    base = {norm_autostart(n, p) for (n, p) in base_raw}
    new_entries, hot = [], False
    for e in entries:
        raw_path = e.get("path", "") or ""
        if norm_autostart(e.get("name", ""), raw_path) in base:
            continue
        is_hot = any(d in raw_path.lower() for d in _HOT_AUTOSTART_DIRS)
        hot = hot or is_hot
        new_entries.append({"name": e.get("name"), "path": e.get("path"),
                            "source": e.get("source"), "hot_path": is_hot})
    if not new_entries:
        return ToolResult(name="autostart_persistence", data={"new_entries": [], "n": 0}, weight="low")
    return ToolResult(
        name="autostart_persistence",
        data={"new_entries": new_entries, "n": len(new_entries), "hot_path": hot},
        weight="high" if hot else "medium",
    )


# ---- Webshell drop in a web root --------------------------------------

_WEBROOTS = ("/var/www/", "/inetpub/wwwroot/", "\\inetpub\\wwwroot\\",
             "/usr/share/nginx/", "/srv/www/")
_WEBSHELL_EXT = (".php", ".phtml", ".jsp", ".jspx", ".aspx", ".asp", ".cfm")
_WEBSHELL_TOKENS = {"eval", "base64_decode", "system", "shell_exec", "passthru",
                    "assert", "proc_open", "popen", "runtime.getruntime",
                    "processbuilder", "request.getparameter", "cmd.exe", "/bin/sh"}


def webshell_drop(file_path: str | None,
                  content_tokens: list[str] | None = None) -> ToolResult:
    """New server-side script written into a web root — confirms a landed webshell
    after the perimeter catches the upload/RCE attempt (T1505.003)."""
    if not file_path:
        return ToolResult(name="webshell_drop", data={"verdict": "no_data"}, weight="low")
    low = file_path.lower()
    in_webroot = any(r in low for r in _WEBROOTS)
    is_script = low.endswith(_WEBSHELL_EXT)
    if not (in_webroot and is_script):
        return ToolResult(name="webshell_drop",
                          data={"path": file_path, "in_webroot": in_webroot, "is_script": is_script},
                          weight="low")
    hit = sorted({t.lower() for t in (content_tokens or [])} & _WEBSHELL_TOKENS)
    return ToolResult(
        name="webshell_drop",
        data={"path": file_path, "in_webroot": True, "is_script": True, "webshell_tokens": hit},
        weight="high" if hit else "medium",
    )


# ---- Egress beacon periodicity ----------------------------------------

def beacon_periodicity(connect_times: list[float] | None, dest: str | None = None,
                       min_hits: int = 6, max_jitter: float = 0.25) -> ToolResult:
    """Regular-interval outbound connections to one destination — C2 beaconing
    (T1071). Stateless: callers pass the connect timestamps for one (host, dest)."""
    times = sorted(t for t in (connect_times or []) if t is not None)
    if len(times) < min_hits:
        return ToolResult(name="beacon_periodicity",
                          data={"dest": dest, "hits": len(times), "verdict": "insufficient_data"},
                          weight="low")
    if _internal_dest(dest):
        # a 60 s poll to the bank's own server is a health check, not C2 (round 4 S4-8)
        return ToolResult(name="beacon_periodicity", data={"dest": dest, "hits": len(times), "verdict": "internal"},
                          weight="low")
    gaps = sorted(b - a for a, b in itertools.pairwise(times))
    mean = sum(gaps) / len(gaps)
    med = gaps[len(gaps) // 2]
    if mean <= 0 or med <= 0:
        return ToolResult(name="beacon_periodicity", data={"dest": dest, "verdict": "degenerate"}, weight="low")
    # median absolute deviation over the median gap: robust to one long sleep, and a 30% uniform jitter (Cobalt
    # Strike's default) stays near 0.15 — max-min / mean read it as irregular (round 4 S4-8)
    dev = sorted(abs(g - med) for g in gaps)
    jitter = dev[len(dev) // 2] / med
    regular = jitter <= max_jitter
    return ToolResult(
        name="beacon_periodicity",
        data={"dest": dest, "hits": len(times), "mean_interval_s": round(mean, 1), "median_interval_s": round(med, 1),
              "jitter": round(jitter, 3), "regular": regular},
        weight="high" if regular else "low",
    )


def _internal_dest(dest: str | None) -> bool:
    import ipaddress
    try:
        ip = ipaddress.ip_address(str(dest or "").strip())
    except ValueError:
        return False
    # RFC 1918 / CGNAT / ULA / loopback / link-local only (is_private also covers the documentation ranges)
    return ip.is_loopback or ip.is_link_local or any(ip in ipaddress.ip_network(n) for n in _INTERNAL_NETS
                                                     if ipaddress.ip_network(n).version == ip.version)


_INTERNAL_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")


# ---- macOS TCC sensitive grant ----------------------------------------

_TCC_SENSITIVE = {"kTCCServiceCamera", "kTCCServiceMicrophone", "kTCCServiceScreenCapture",
                  "kTCCServiceSystemPolicyAllFiles", "kTCCServiceAccessibility"}
# Production: allowlist of expected clients per service, seeded per golden image.
_TCC_ALLOWLIST = ("com.apple.", "/System/", "/Applications/zoom.us.app",
                  "/Applications/Microsoft Teams.app")


# code-signing authority that vouches for a bundle-id namespace (osquery's signature table / the TCC csreq)
_NAMESPACE_SIGNERS = {"com.apple.": ("apple", "software signing", "apple inc.", "apple code signing certification authority")}


def tcc_grant(service: str | None, client: str | None, allowed: object = None,
              allowlist=None, authority: str | None = None) -> ToolResult:
    """Sensitive macOS privacy grant (mic/camera/screen/full-disk/accessibility) to a
    non-allowlisted client — a surveillance/spyware tell (T1123 / T1113)."""
    if not service or service not in _TCC_SENSITIVE or not allowed:
        return ToolResult(name="tcc_grant", data={"service": service, "applicable": False}, weight="low")
    al = allowlist if allowlist is not None else _TCC_ALLOWLIST
    c = str(client or "").strip()
    trusted = False
    namespace_only = False
    unverified = False
    for entry in al:
        e = str(entry)
        if e.startswith("/"):
            # a path: the bundle itself or something inside it — `/Applications/zoom.us.app.evil/…` used to pass
            # a raw prefix check (review round 7 D-12)
            root = e.rstrip("/")
            if c == root or c.startswith(root + "/"):
                trusted = True
        elif e.endswith("."):
            # a bundle-id namespace (`com.apple.`): anyone can declare `com.apple.evil-updater`, so without a
            # code-signing authority it is only "unverified", never trusted
            if c.startswith(e):
                if authority and str(authority).strip().lower() in _NAMESPACE_SIGNERS.get(e, ()):
                    trusted = True
                elif authority:
                    namespace_only = True            # signed, but not by the namespace's owner: a spoof
                else:
                    # no signing data at all (the stock osquery pack does not join `signature`): a namespace
                    # match stays low, flagged unverified — escalating every genuine Apple grant to medium was
                    # noise, not detection (review round 8 D8-12)
                    trusted = True
                    unverified = True
        elif c == e:
            trusted = True                               # an exact bundle id
    weight = "low" if trusted else ("medium" if namespace_only else "high")
    return ToolResult(
        name="tcc_grant",
        data={"service": service, "client": client, "trusted": trusted,
              "unverified_namespace": (namespace_only and not trusted) or unverified,
              "signing_authority_mismatch": namespace_only and not trusted},
        weight=weight,
    )


# ---- New SSH authorized key -------------------------------------------

# Stand-in baseline of known key fingerprints. Production: per-host inventory.
_SSH_KEY_BASELINE: set = set()


def ssh_key_added(fingerprint: str | None, uid: str | None = None,
                  baseline: set | None = None) -> ToolResult:
    """SSH authorized_keys entry not in the host baseline — persistence / lateral
    access (T1098.004)."""
    if not fingerprint:
        return ToolResult(name="ssh_key_added", data={"verdict": "no_data"}, weight="low")
    base = baseline if baseline is not None else _SSH_KEY_BASELINE
    if fingerprint in base:
        return ToolResult(name="ssh_key_added", data={"fingerprint": fingerprint, "known": True}, weight="low")
    return ToolResult(
        name="ssh_key_added",
        data={"fingerprint": fingerprint, "uid": uid, "known": False},
        weight="high",
    )


# ---- Ransomware precursors ----------------------------------------------

# The endpoint corpus (`aegis/dataset/importers/endpoint.py::ransomware_rate`) teaches six precursor signals — a
# canary trip, shadow-copy deletion, the rename-rate/entropy bar, SMB spread, failing backups, an unsigned writer —
# but the EDR toolkit scored one of them, and only as a `vssadmin delete shadows` substring inside
# `parent_process_tree`. Every other way a precursor arrives (a `wbadmin` / `bcdedit` / `Win32_ShadowCopy` verb, a
# `file_activity_burst` row) came back all-low, and the round 4 S4-8 pre-filter dropped it before the specialist
# saw it. Same bars as the corpus, so the detector and the training data cannot drift apart.
# Evidence only: this returns a weight and the signals that produced it. It issues no action, calls no connector,
# writes no IOC, and never demotes another tool's finding.

#: mass-encryption bars, matched to the corpus rows (`>=800/min at entropy >=7.6` is its "strong", `>=50` its "weak")
_RW_STRONG_RENAMES, _RW_STRONG_ENTROPY = 800, 7.6
_RW_WEAK_RENAMES, _RW_WEAK_ENTROPY, _RW_EXT_RATIO = 50, 6.5, 0.6
_RW_SPREAD_HOSTS = 5
_RW_FIELDS = ("cmdline", "canary_file_modified", "canary_files_touched", "shadow_copies_deleted",
             "files_renamed_per_min", "avg_write_entropy", "extension_changed_ratio",
             "smb_hosts_written_10m", "backup_job_failures_1h", "process_signed", "context")

# (category, technique, label, pattern) — one bounded scan each, no nested quantifiers: a command line is
# attacker-controlled, so nothing here may backtrack quadratically over it.
_RECOVERY_VERBS = (
    ("recovery", "T1490", "vssadmin shadow copies deleted",
     r"vssadmin[^|&;]{0,80}?\bdelete\b[^|&;]{0,40}?\b(?:shadows?|shadowstorage)\b"),
    ("recovery", "T1490", "wmic shadowcopy delete",
     r"wmic[^|&;]{0,80}?\bshadowcopy\b[^|&;]{0,40}?\bdelete\b"),
    ("recovery", "T1490", "Win32_ShadowCopy deleted",
     r"win32_shadowcopy[^|&;]{0,120}?(?:\.delete\b|delete\(\)|\bremove\b)"),
    ("recovery", "T1490", "wbadmin backups deleted or disabled",
     r"wbadmin[^|&;]{0,80}?\b(?:delete|disable)\b[^|&;]{0,60}?\b(?:systemstatebackup\w*|backups?|catalog|target)\b"),
    ("recovery", "T1490", "boot recovery disabled (bcdedit)",
     r"bcdedit[^|&;]{0,120}?\b(?:recoveryenabled|recoverysuccessoptions|bootstatuspolicy)\b[^|&;]{0,40}?\b(?:no|ignoreallfailures)\b"),
    ("recovery", "T1490", "shadow copy device removed",
     r"(?:\bdel\b|\berase\b|\brd\b|\brmdir\b|remove-item|\brm\b)[^|&;]{0,80}?globalroot[\\/]+device[\\/]+harddiskvolumeshadowcopy"),
)
_ANTI_FORENSIC_VERBS = (
    ("anti_forensics", "T1070.001", "event logs cleared (wevtutil)",
     r"wevtutil[^|&;]{0,40}?\b(?:cl\b|clear-log|set-log)"),
    ("destruction", "T1485", "free space wiped (cipher /w)", r"\bcipher\b[^|&;]{0,40}?/w\b"),
    ("destruction", "T1485", "volume cleaned / zeroed",
     r"(?:diskpart[^|&;]{0,80}?\bclean\b|fsutil\s+file\s+setzero)"),
    ("destruction", "T1485", "file overwritten with random or zeros",
     r"\bdd\s+[^|&;]{0,80}?if=/dev/(?:zero|urandom|random)\b|\bsdelete\b|\bshred\b"),
)
_PRECURSOR_CMDS = tuple((cat, tech, lbl, re.compile(rx, re.IGNORECASE))
                        for cat, tech, lbl, rx in _RECOVERY_VERBS + _ANTI_FORENSIC_VERBS)
#: categories whose own strong signal is enough to call the row a precursor; a tripwire is never explained away
_RW_CONFIRMED = frozenset({"canary", "recovery", "rate"})


def _num(v: object) -> float | None:
    """Telemetry reaches us as ints, floats, numeric strings or None; a string that is not a number is no signal,
    and NaN/inf must not propagate into a comparison that would make every row look encrypted."""
    try:
        f = float(v)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


def _flag(v: object) -> bool:
    """A JSON feed sends ``"false"`` and ``"0"``; ``bool("false")`` is True, which would report a canary trip that
    never happened."""
    if isinstance(v, str):
        return v.strip().lower() not in ("", "0", "false", "no", "off", "none", "null")
    return bool(v)


def recovery_destruction_signals(cmdline: str | None) -> list[dict]:
    """Which recovery-destruction / anti-forensics verbs one command line carries (T1490 / T1485 / T1070.001).
    Returns ``[{signal, category, technique, tier, match}]``; the matched text is capped and the scan is bounded."""
    cmd = str(cmdline or "")[:_CMD_CAP]
    if not cmd.strip():
        return []
    out = []
    for cat, tech, label, rx in _PRECURSOR_CMDS:
        m = rx.search(cmd)
        if m:
            out.append({"signal": label, "category": cat, "technique": tech,
                        "tier": "strong" if cat == "recovery" else "moderate", "match": m.group(0)[:80]})
    return out


def _backup_explanations(alert: dict) -> set[str]:
    """What the host can account for (the corpus's ``neutral`` contexts): a backup job inside its window explains the
    write rate and the share spread, an approved archive job explains the rate. A canary trip, shadow deletion or log
    wiping is never explained — the same policy the corpus states for tripwires."""
    ctx = alert.get("context")
    if not isinstance(ctx, dict):
        return set()
    explained: set[str] = set()
    job = ctx.get("scheduled_backup_job")
    if _flag(job) and not (isinstance(job, dict) and _num(job.get("window_active")) == 0):
        explained |= {"rate", "spread"}
    if _flag(ctx.get("approved_archive_job")):
        explained.add("rate")
    return explained


def ransomware_precursor(alert: dict | None) -> ToolResult:
    """Ransomware impact precursors on one host (T1486 / T1490 / T1485 / T1021.002 / T1070.001).

    Reads the recovery-destruction verbs out of ``cmdline`` plus the file-activity telemetry the endpoint EDR ships
    (rename rate, write entropy, extension churn, canary trip, share spread, backup failures, signer state). Weight
    ladder: **high** when a tripwire, a recovery verb or the mass-encryption rate bar fires unexplained, when two
    anti-forensic/destruction verbs land together, or when the share spread comes with any second signal; **medium**
    for one anti-forensic verb (administrators do clear logs), a spread with nothing else, or two weaker precursors;
    **low** otherwise — and the signals still travel with the result so a human sees what was considered. A finding
    explained by a backup/archive job is dropped from the count, never from the evidence.
    """
    a = alert if isinstance(alert, dict) else {}
    signals = recovery_destruction_signals(a.get("cmdline"))

    canary = a.get("canary_files_touched")
    if _flag(a.get("canary_file_modified")) or (isinstance(canary, (list, tuple, set)) and canary):
        # backup agents read canaries; nothing legitimate ever writes one, so this stands on its own
        signals.append({"signal": "canary file modified", "category": "canary", "technique": "T1486", "tier": "strong"})
    if _flag(a.get("shadow_copies_deleted")):
        # the corpus sends a bool, a vendor feed sends a count: either way the shadow copies are gone
        signals.append({"signal": "shadow copies deleted", "category": "recovery", "technique": "T1490", "tier": "strong"})

    renames = _num(a.get("files_renamed_per_min"))
    entropy = _num(a.get("avg_write_entropy"))
    ext_ratio = _num(a.get("extension_changed_ratio"))
    if renames is not None and entropy is not None and renames >= _RW_STRONG_RENAMES and entropy >= _RW_STRONG_ENTROPY:
        signals.append({"signal": f"{int(renames)} renames/min at write entropy {entropy}", "category": "rate",
                        "technique": "T1486", "tier": "strong"})
    elif (renames is not None and renames >= _RW_WEAK_RENAMES
          and ((entropy is not None and entropy >= _RW_WEAK_ENTROPY)
               or (ext_ratio is not None and ext_ratio >= _RW_EXT_RATIO))):
        parts = [f"{int(renames)} renames/min"]
        if entropy is not None:
            parts.append(f"entropy {entropy}")
        if ext_ratio is not None:
            parts.append(f"extension change ratio {ext_ratio}")
        signals.append({"signal": ", ".join(parts), "category": "rate", "technique": "T1486", "tier": "weak"})

    smb = _num(a.get("smb_hosts_written_10m"))
    if smb is not None and smb >= _RW_SPREAD_HOSTS:
        signals.append({"signal": f"writes to {int(smb)} SMB hosts in 10 min", "category": "spread",
                        "technique": "T1021.002", "tier": "strong"})
    elif smb is not None and smb >= 1:
        signals.append({"signal": "writes to one network share", "category": "spread", "technique": "T1021.002",
                        "tier": "weak"})

    backup_fails = _num(a.get("backup_job_failures_1h"))
    if backup_fails is not None and backup_fails >= 1:
        signals.append({"signal": f"{int(backup_fails)} backup job failures in the hour", "category": "backup",
                        "technique": "T1490", "tier": "weak"})

    if "process_signed" in a and not _flag(a.get("process_signed")) and renames is not None and renames >= _RW_WEAK_RENAMES:
        signals.append({"signal": "writer process unsigned", "category": "signer", "technique": "T1486", "tier": "weak"})

    explained = _backup_explanations(a)
    live = [s for s in signals if s["category"] not in explained]
    tiers = [s["tier"] for s in live]
    cats = {s["category"] for s in live}
    strong = cats & {s["category"] for s in live if s["tier"] == "strong"}
    moderate, weak = tiers.count("moderate"), tiers.count("weak")

    if strong & _RW_CONFIRMED:
        weight = "high"
    elif moderate >= 2:
        weight = "high"
    elif "spread" in strong and len(cats) >= 2:
        weight = "high"
    elif moderate >= 1 or "spread" in strong or weak >= 2:
        weight = "medium"
    else:
        weight = "low"

    if not any(k in a for k in _RW_FIELDS) and not signals:
        return ToolResult(name="ransomware_precursor", data={"verdict": "no_data"}, weight="low")
    return ToolResult(
        name="ransomware_precursor",
        data={
            "signals": signals, "n": len(signals), "n_unexplained": len(live),
            "categories": sorted(cats), "explained_by": sorted(explained),
            "techniques": sorted({s["technique"] for s in live}),
            "confirmed_tripwire": bool(strong & {"canary", "recovery"}),
            "precursor": weight != "low",
        },
        weight=weight,
    )


def run_all_tools(alert: dict) -> list[ToolResult]:
    hc = alert.get("host_class")  # per-host-class baseline / allowlist; None -> safe default
    return [
        isolated(lambda: parent_process_tree(alert.get("parent_process"), alert.get("child_process"), alert.get("cmdline")), "parent_process_tree", ToolResult),
        isolated(lambda: secret_file_access(alert.get("parent_process"), alert.get("child_process"), alert.get("cmdline")),
                 "secret_file_access", ToolResult),
        isolated(lambda: lateral_movement_check(
            alert.get("src_zone"),
            alert.get("dst_zone"),
            alert.get("dst_port"),
            alert.get("uses_smb_or_winrm", False),
        ), "lateral_movement_check", ToolResult),
        isolated(lambda: ioc_match(alert.get("file_hash"), alert.get("dest_domain"), alert.get("dest_ip"),
                                   hashes=alert.get("file_hashes") if isinstance(alert.get("file_hashes"), dict) else None),
                 "ioc_match", ToolResult),
        isolated(lambda: file_integrity_diff(alert.get("file_path"), alert.get("file_hash_current")), "file_integrity_diff", ToolResult),
        isolated(lambda: dns_exfil_check(alert.get("dns_queries"), alert.get("dns_query_count_5min")), "dns_exfil_check", ToolResult),
        isolated(lambda: autostart_persistence(alert.get("autostart_entries"), HOST_BASELINES.autostart(hc)), "autostart_persistence", ToolResult),
        isolated(lambda: webshell_drop(alert.get("file_path"), alert.get("file_content_tokens")), "webshell_drop", ToolResult),
        isolated(lambda: beacon_periodicity(alert.get("egress_connect_times"), alert.get("dest_ip")), "beacon_periodicity", ToolResult),
        isolated(lambda: tcc_grant(alert.get("tcc_service"), alert.get("tcc_client"), alert.get("tcc_allowed"),
                  HOST_BASELINES.tcc_allowlist(hc), authority=alert.get("tcc_authority")), "tcc_grant", ToolResult),
        isolated(lambda: ssh_key_added(alert.get("ssh_key_fingerprint"), alert.get("ssh_key_uid"),
                      HOST_BASELINES.ssh_keys(hc)), "ssh_key_added", ToolResult),
        isolated(lambda: ransomware_precursor(alert), "ransomware_precursor", ToolResult),
    ]
