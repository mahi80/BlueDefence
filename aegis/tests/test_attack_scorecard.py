"""Scorecard arithmetic on synthetic verdicts. These check the maths, not the pipeline's detection."""
from aegis.eval.attack_scorecard import ALERTED, load_mapping, score, to_markdown

M = load_mapping()
CASES = {c["id"]: c for c in M["cases"]}


def _verdicts_all(v):
    return {cid: v(c) for cid, c in CASES.items()}


def test_perfect_verdicts_detect_every_attack_and_flag_no_lookalike():
    res = score(M, _verdicts_all(lambda c: c["expected_verdict"]))
    assert res["totals"]["alerted"] == res["totals"]["attack_cases"]
    assert res["totals"]["false_alerts"] == 0
    for r in res["rows"]:
        if r["attack_cases"]:
            assert r["detection_rate"] == 1.0


def test_all_benign_misses_every_attack_and_alerts_nothing():
    res = score(M, _verdicts_all(lambda c: "benign"))
    assert res["totals"]["alerted"] == 0
    assert res["totals"]["false_alerts"] == 0
    for r in res["rows"]:
        if r["attack_cases"]:
            assert r["detection_rate"] == 0.0
            expected_ids = sorted(c["id"] for c in M["cases"] if r["technique"] in c["techniques"] and c["expected_verdict"] in ALERTED)
            assert sorted(r["missed"]) == expected_ids


def test_suspicious_counts_as_alerted_but_not_strict():
    verdicts = {cid: c["expected_verdict"] for cid, c in CASES.items()}
    for cid, c in CASES.items():
        if c["expected_verdict"] == "suspicious":
            verdicts[cid] = "suspicious"  # the strict count must not include these
    res = score(M, verdicts)
    for r in res["rows"]:
        expected_malicious = sum(1 for c in M["cases"] if r["technique"] in c["techniques"] and c["expected_verdict"] == "malicious")
        assert r["malicious"] == expected_malicious, r["technique"]
    assert res["totals"]["alerted"] == res["totals"]["attack_cases"]


def test_lookalike_false_alert_is_counted_against_its_technique():
    benign = next(c for c in M["cases"] if c["expected_verdict"] == "benign")
    verdicts = {benign["id"]: "suspicious"}
    res = score(M, verdicts)
    assert res["totals"]["false_alerts"] == 1
    hit = [r for r in res["rows"] if benign["id"] in r["false_alerts"]]
    assert {r["technique"] for r in hit} == set(benign["techniques"])


def test_missing_verdict_counts_as_not_alerted():
    res = score(M, {})
    assert res["totals"]["alerted"] == 0


def test_markdown_states_what_is_not_measured():
    md = to_markdown(score(M, _verdicts_all(lambda c: c["expected_verdict"])))
    assert "time_to_verdict" in md and "false_positives_per_day" in md
    assert "Not measured" in md
