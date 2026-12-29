"""ATT&CK mapping for the chain eval corpus: every case mapped, corpus frozen, technique ids well-formed."""
import glob
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "eval"
MAP = json.loads((ROOT / "attack_mapping.json").read_text(encoding="utf-8"))
FILES = sorted(glob.glob(str(ROOT / "*_chains" / "cases.json")))


def _cases():
    out = []
    for f in FILES:
        out += json.loads(Path(f).read_text(encoding="utf-8"))
    return out


def test_every_corpus_case_is_mapped_and_nothing_extra():
    corpus_ids = {c["alert"]["id"] for c in _cases()}
    mapped_ids = {c["id"] for c in MAP["cases"]}
    assert corpus_ids == mapped_ids


def test_corpus_is_frozen_against_the_recorded_digest():
    digest = hashlib.sha256(b"".join(Path(f).read_bytes() for f in FILES)).hexdigest()
    assert digest == MAP["corpus_sha256"], "chain corpus changed: re-review attack_mapping.json and update the digest"


def test_every_case_has_a_technique_and_technique_ids_are_known():
    for c in MAP["cases"]:
        assert c["techniques"], c["id"]
        for t in c["techniques"]:
            assert re.fullmatch(r"T\d{4}(\.\d{3})?", t), t
            assert t in MAP["technique_names"], f"{c['id']} uses {t} with no name"


def test_verdicts_match_the_corpus():
    expected = {c["alert"]["id"]: c["expected_verdict"] for c in _cases()}
    for c in MAP["cases"]:
        assert c["expected_verdict"] == expected[c["id"]], c["id"]
