"""Technique coverage view (phase 2): which feeds each ATT&CK technique needs, and whether they are connected.

A detection can only fire if its telemetry arrives. This module answers, per technique in the chain
scorecard, which capability it needs and whether a connector for that capability is switched on
(``AEGIS_SOURCES``). It says what is *configured*, not what is *delivering*: the feed watchdog
(``aegis.ingest.watchdog``, ``AEGIS_FEED_WATCHDOG=1``) is the signal for that.

Status per technique:
  covered        every capability it needs has a connected connector
  partial        some capabilities connected
  not connected  capabilities have connectors, none switched on
  no connector   a needed capability has no connector in this release (a real gap, shown as such)

    python -m aegis.eval.coverage                      # reads AEGIS_SOURCES
    python -m aegis.eval.coverage --sources waf,sentinel
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Capability -> connector names (as AEGIS_SOURCES spells them). An empty list means no connector exists.
CAPABILITIES: dict[str, list[str]] = {
    "web_edge": ["waf", "apigw"],
    "network_sensor": ["ndr"],
    "network_ops": ["netops"],
    "edr": ["sentinel", "splunk", "kit:msdefender", "kit:sentinelone"],
    "identity": ["sentinel", "splunk", "kit:okta"],
    "ct_logs": [],          # certificate transparency: dataset importer only, no live connector
    "mobile_mdm": [],       # MDM / mobile telemetry: no connector
    "client_script": [],    # page-script (CSP) reports: no connector
    "payments": [],         # core-banking / payment stream: no live connector in this release
}

# ATT&CK technique -> capabilities it needs to be seen. Hand-assigned, to be reviewed with the scorecard mapping.
TECHNIQUE_CAPS: dict[str, list[str]] = {
    "T1595": ["web_edge"], "T1190": ["web_edge"], "T1090": ["web_edge"], "T1036": ["web_edge"],
    "T1110.004": ["web_edge", "identity"], "T1557": ["network_sensor", "web_edge"],
    "T1606": ["web_edge"], "T1550": ["identity"], "T1552.004": ["identity", "web_edge"],
    "T1056.003": ["client_script"], "T1071.001": ["network_sensor"], "T1573": ["network_sensor"],
    "T1041": ["network_sensor"], "T1567": ["network_sensor"], "T1105": ["network_sensor"],
    "T1059": ["edr"], "T1003": ["edr"], "T1486": ["edr"], "T1021.002": ["edr", "network_sensor"],
    "T1562.001": ["edr"], "T1539": ["edr"], "T1200": ["edr"], "T1176": ["edr"],
    "T1417": ["mobile_mdm"], "T1412": ["mobile_mdm"],
    "T1583.001": ["ct_logs"], "T1588.004": ["ct_logs"],
}


def configured(sources: str | None = None) -> set[str]:
    raw = sources if sources is not None else os.environ.get("AEGIS_SOURCES", "sample")
    return {s.strip().lower() for s in raw.split(",") if s.strip()}


def capability_status(cap: str, active: set[str]) -> str:
    connectors = CAPABILITIES[cap]
    if not connectors:
        return "no connector"
    return "connected" if any(c in active for c in connectors) else "not connected"


def assess(sources: str | None = None, mapping_path: Path | None = None) -> dict:
    active = configured(sources)
    names = json.loads((mapping_path or HERE / "attack_mapping.json").read_text(encoding="utf-8"))["technique_names"]
    caps = {c: capability_status(c, active) for c in CAPABILITIES}
    rows = []
    for tid in sorted(names):
        needs = TECHNIQUE_CAPS[tid]
        states = [caps[c] for c in needs]
        if all(s == "connected" for s in states):
            status = "covered"
        elif any(s == "no connector" for s in states) and not any(s == "connected" for s in states):
            status = "no connector"
        elif any(s == "connected" for s in states):
            status = "partial" if not all(s == "connected" for s in states) else "covered"
        else:
            status = "not connected"
        rows.append({"technique": tid, "name": names[tid], "needs": needs, "status": status})
    return {"active_sources": sorted(active), "capabilities": caps, "rows": rows}


def to_markdown(result: dict) -> str:
    lines = [
        "# Technique coverage (configured connectors)",
        "",
        f"Active sources: {', '.join(result['active_sources']) or 'none'}. Configured, not delivering: check the feed watchdog.",
        "",
        "| Technique | Name | Needs | Status |",
        "|---|---|---|---|",
    ]
    for r in result["rows"]:
        needs = ", ".join(f"{c} ({result['capabilities'][c]})" for c in r["needs"])
        lines.append(f"| {r['technique']} | {r['name']} | {needs} | {r['status']} |")
    counts: dict[str, int] = {}
    for r in result["rows"]:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    lines += ["", "Totals: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) + "."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Technique coverage view from configured connectors.")
    ap.add_argument("--sources", help="comma list; default reads AEGIS_SOURCES")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    result = assess(args.sources)
    print(json.dumps(result, indent=2) if args.json else to_markdown(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
