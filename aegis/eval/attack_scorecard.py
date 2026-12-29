"""Per-technique scorecard for the chain eval corpus (phase 2).

Reads ``aegis/eval/attack_mapping.json`` (case -> ATT&CK techniques) and turns per-case verdicts into one row
per technique:

- attack cases: expected ``malicious`` or ``suspicious``; *alerted* means the pipeline returned either.
- detection rate = alerted attack cases / attack cases; the strict rate counts only ``malicious`` verdicts.
- look-alike cases: expected ``benign`` but built to resemble the technique; a *false alert* is any non-benign verdict.

Not measured here, and printed as such rather than estimated: time to verdict (the corpus has no timestamps
to score against) and false positives per day (the corpus has no time window).

    python -m aegis.eval.attack_scorecard --verdicts verdicts.json            # score recorded verdicts
    python -m aegis.eval.attack_scorecard --live                              # run the pipeline (needs a live LLM or transcript)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAPPING = HERE / "attack_mapping.json"
ALERTED = {"malicious", "suspicious"}


def load_mapping(path: Path = MAPPING) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def score(mapping: dict, verdicts: dict[str, str]) -> dict:
    """Pure scoring: ``verdicts`` maps case id -> verdict. Missing verdicts count as not alerted."""
    rows: dict[str, dict] = {}
    for tid in sorted(mapping["technique_names"]):
        rows[tid] = {"technique": tid, "name": mapping["technique_names"][tid],
                     "attack_cases": 0, "alerted": 0, "malicious": 0, "missed": [],
                     "lookalikes": 0, "false_alerts": []}
    for case in mapping["cases"]:
        cid, expected = case["id"], case["expected_verdict"]
        got = verdicts.get(cid, "benign")
        for tid in case["techniques"]:
            r = rows[tid]
            if expected in ALERTED:
                r["attack_cases"] += 1
                if got in ALERTED:
                    r["alerted"] += 1
                else:
                    r["missed"].append(cid)
                if got == "malicious":
                    r["malicious"] += 1
            else:
                r["lookalikes"] += 1
                if got != "benign":
                    r["false_alerts"].append(cid)
    for r in rows.values():
        r["detection_rate"] = (r["alerted"] / r["attack_cases"]) if r["attack_cases"] else None
        r["strict_rate"] = (r["malicious"] / r["attack_cases"]) if r["attack_cases"] else None
    totals = {
        "cases": len(mapping["cases"]),
        "attack_cases": sum(1 for c in mapping["cases"] if c["expected_verdict"] in ALERTED),
        "alerted": sum(1 for c in mapping["cases"] if c["expected_verdict"] in ALERTED and verdicts.get(c["id"]) in ALERTED),
        "lookalikes": sum(1 for c in mapping["cases"] if c["expected_verdict"] == "benign"),
        "false_alerts": sum(1 for c in mapping["cases"] if c["expected_verdict"] == "benign" and verdicts.get(c["id"], "benign") != "benign"),
    }
    return {"status": mapping.get("status"), "corpus_sha256": mapping.get("corpus_sha256"),
            "not_measured": ["time_to_verdict (corpus has no timestamps)", "false_positives_per_day (corpus has no time window)"],
            "rows": list(rows.values()), "totals": totals}


def _pct(x):
    return "n/a" if x is None else f"{round(100 * x)}%"


def to_markdown(result: dict) -> str:
    t = result["totals"]
    lines = [
        "# ATT&CK detection scorecard (chain corpus)",
        "",
        f"Mapping status: **{result['status']}**. Corpus SHA-256: `{result['corpus_sha256']}`.",
        f"Attack cases alerted: {t['alerted']}/{t['attack_cases']}. Look-alike false alerts: {t['false_alerts']}/{t['lookalikes']}.",
        "",
        "| Technique | Name | Attack cases | Alerted | Detection | Strict (malicious) | Missed | Look-alikes | False alerts |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in result["rows"]:
        if not r["attack_cases"] and not r["lookalikes"]:
            continue
        lines.append(f"| {r['technique']} | {r['name']} | {r['attack_cases']} | {r['alerted']} | {_pct(r['detection_rate'])} | "
                     f"{_pct(r['strict_rate'])} | {', '.join(r['missed']) or '-'} | {r['lookalikes']} | {', '.join(r['false_alerts']) or '-'} |")
    lines += ["", "Not measured: " + "; ".join(result["not_measured"]) + ". Shown as not measured, not estimated."]
    return "\n".join(lines) + "\n"


def live_verdicts() -> dict[str, str]:
    """Run every chain case through the real pipeline. Needs a live LLM backend or a recorded transcript."""
    from aegis.eval.run import _build_orchestrator
    from aegis.eval.transcripts import open_eval_client  # noqa: F401  (import check: fails early without a backend)
    import tempfile
    cases = []
    for name in ("agentic_chains", "endpoint_chains", "network_chains", "tls_chains"):
        cases += json.loads((HERE / name / "cases.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as d:
        orch = _build_orchestrator(Path(d) / "audit.jsonl")
        return {c["alert"]["id"]: str(orch.handle(c["alert"]).verdict) for c in cases}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Per-technique scorecard for the chain eval corpus.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--verdicts", type=Path, help="JSON object: case id -> verdict")
    src.add_argument("--live", action="store_true", help="run the pipeline over the chain corpus")
    ap.add_argument("--json", action="store_true", help="print the raw result as JSON")
    ap.add_argument("--out", type=Path, help="also write the markdown scorecard here")
    args = ap.parse_args(argv)
    verdicts = json.loads(args.verdicts.read_text(encoding="utf-8")) if args.verdicts else live_verdicts()
    result = score(load_mapping(), verdicts)
    text = json.dumps(result, indent=2) if args.json else to_markdown(result)
    print(text)
    if args.out:
        args.out.write_text(to_markdown(result), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
