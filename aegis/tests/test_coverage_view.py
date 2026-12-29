"""Coverage view: every mapped technique has capability needs, and the status follows the configured connectors."""
from aegis.eval.coverage import CAPABILITIES, TECHNIQUE_CAPS, assess, to_markdown
from aegis.eval.attack_scorecard import load_mapping


def test_every_mapped_technique_has_capability_needs():
    mapped = set(load_mapping()["technique_names"])
    assert mapped == set(TECHNIQUE_CAPS), mapped ^ set(TECHNIQUE_CAPS)


def test_every_capability_used_is_defined():
    used = {c for caps in TECHNIQUE_CAPS.values() for c in caps}
    assert used <= set(CAPABILITIES)


def test_nothing_connected_means_no_technique_is_covered():
    res = assess("sample")
    assert all(r["status"] != "covered" for r in res["rows"])


def test_web_edge_alone_covers_only_web_techniques():
    res = assess("waf")
    by = {r["technique"]: r["status"] for r in res["rows"]}
    assert by["T1190"] == "covered"
    assert by["T1071.001"] == "not connected"


def test_techniques_needing_a_missing_connector_are_shown_as_gaps():
    res = assess("waf,sentinel,ndr,netops,apigw")
    by = {r["technique"]: r["status"] for r in res["rows"]}
    assert by["T1583.001"] == "no connector"      # certificate transparency: none in this release
    assert by["T1417"] == "no connector"          # mobile: none in this release
    assert by["T1056.003"] == "no connector"      # client-script telemetry: none


def test_markdown_lists_every_technique():
    res = assess("sample")
    md = to_markdown(res)
    for r in res["rows"]:
        assert r["technique"] in md
