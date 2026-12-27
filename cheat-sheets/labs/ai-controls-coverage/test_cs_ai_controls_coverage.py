"""Tests: map FAKE tool inventories to the 14 enterprise AI controls, find gaps and overlaps."""

import copy
import json
import os
import tempfile

import pytest

from aisec_lab import load_lab_module

cov = load_lab_module(__file__, "coverage")


@pytest.fixture
def startup():
    return cov.fixture("startup")


@pytest.fixture
def azure():
    return cov.fixture("azure_enterprise")


@pytest.fixture
def multi():
    return cov.fixture("multicloud")


def cell(company, cid, app_id):
    app = next(a for a in company["apps"] if a["id"] == app_id)
    return cov.evaluate_cell(company, cid, app)


# ---------------------------------------------------------------- the 14 controls


def test_there_are_14_controls_in_5_stages_and_every_candidate_maps_to_real_controls():
    assert len(cov.CONTROLS) == 14
    assert [s for s in cov.STAGES] == ["BUILD", "GATE", "GUARD", "ASSURE", "GOVERN"]
    counts = {s: sum(d["stage"] == s for d in cov.CONTROLS.values()) for s in cov.STAGES}
    assert counts == {"BUILD": 2, "GATE": 2, "GUARD": 5, "ASSURE": 4, "GOVERN": 1}
    for cand in cov.CANDIDATES:
        assert set(cand["caps"]) <= set(cov.CONTROLS), cand["name"]
        assert cand["kind"] in ("native", "oss", "vendor")


def test_every_control_has_at_least_one_oss_or_build_option():
    oss = {c for cand in cov.CANDIDATES if cand["kind"] == "oss" for c in cand["caps"]}
    # DSPM and AI usage / endpoint control have no realistic OSS option in this catalog
    assert set(cov.CONTROLS) - oss == {"C08", "C09"}


# ---------------------------------------------------------------- the matrix rules


def test_startup_with_only_an_ai_gateway_covers_only_c03(startup):
    summary = cov.control_summary(startup)
    assert summary["C03"] == "covered"
    assert [c for c, s in summary.items() if s == "covered"] == ["C03"]
    assert summary["C13"] == "n/a"  # no self-hosted model files
    assert cov.app_summary(startup)["sales-agent"] == (1, 13)


def test_monitor_only_counts_as_partial_at_tier_2_and_3(azure):
    for app_id in ("hr-helpdesk", "claims-agent"):
        c = cell(azure, "C09", app_id)
        assert c.status == "partial"
        assert "monitor-only" in c.reasons[0]
        assert c.fix == "enforce"


def test_monitor_only_is_enough_at_tier_1(azure):
    c = cell(azure, "C09", "staff-copilot")
    assert c.status == "covered"
    assert "acceptable at Tier 1" in c.reasons[0]


def test_monitor_mode_is_fine_for_detective_controls(azure):
    # DSPM and observability are detective by design: monitoring IS the job
    assert cell(azure, "C08", "claims-agent").status == "covered"
    assert cell(azure, "C10", "claims-agent").status == "covered"


def test_control_applied_to_only_some_apps_is_partial_for_the_others(azure, multi):
    assert cell(azure, "C06", "claims-agent").status == "covered"
    other = cell(azure, "C06", "fraud-model")
    assert other.status == "partial" and other.fix == "extend-scope"
    assert "not rolled out to this app" in other.reasons[0]
    assert cell(multi, "C04", "returns-agent").status == "covered"
    assert cell(multi, "C04", "shop-assistant").status == "partial"


def test_a_tool_pinned_to_another_cloud_cannot_be_extended(multi):
    # Vertex AI Search ACL filters protect the GCP apps' data, not the AWS app's
    assert cell(multi, "C01", "merch-forecast").status == "partial"     # same cloud: extend scope
    aws = cell(multi, "C01", "returns-agent")
    assert aws.status == "missing" and "only on another cloud" in aws.reasons[0]


def test_preview_is_partial_at_tier_3_but_covered_with_a_note_at_tier_2(azure):
    t2 = cell(azure, "C05", "hr-helpdesk")
    t3 = cell(azure, "C05", "claims-agent")
    assert t2.status == "covered" and "preview" in t2.reasons[0]
    assert t3.status == "partial" and t3.fix == "ga-or-fallback"


def test_manual_process_is_partial_above_tier_1(multi):
    c = cell(multi, "C14", "returns-agent")
    assert c.status == "partial" and c.fix == "automate"


def test_not_applicable_controls(startup, azure):
    assert cell(startup, "C04", "support-bot").status == "n/a"  # no tools
    assert cell(startup, "C05", "docs-qa").status == "n/a"
    assert cell(azure, "C13", "claims-agent").status == "n/a"   # hosted models only
    assert cell(azure, "C13", "fraud-model").status == "missing"


def test_controls_not_required_yet_are_not_gaps(startup):
    # C06 is required from Tier 2: missing on the Tier 1 app, but not a gap there
    c = cell(startup, "C06", "docs-qa")
    assert c.status == "missing" and c.required is False
    assert not [g for g in cov.gaps(startup) if g.app == "docs-qa" and g.control == "C06"]


# ---------------------------------------------------------------- gaps, overlaps, layers


def test_missing_red_teaming_is_critical_for_the_tier_3_app(startup):
    rt = [g for g in cov.gaps(startup) if g.control == "C12"]
    by_app = {g.app: g.severity for g in rt}
    assert by_app == {"sales-agent": "critical", "support-bot": "high"}


def test_gaps_are_ranked_by_risk_tier_first(startup, azure, multi):
    for company in (startup, azure, multi):
        weights = [g.weight for g in cov.gaps(company)]
        assert weights == sorted(weights, reverse=True)
    assert cov.gaps(azure)[0].control == "C13" and cov.gaps(azure)[0].severity == "critical"


def test_overlaps_detected_with_the_right_verdict(multi):
    ov = {(o["control"], tuple(o["tools"])): o for o in cov.overlaps(multi)}
    gw = ov[("C03", ("Kong AI Gateway", "LiteLLM proxy"))]
    assert gw["apps"] == ["shop-assistant", "returns-agent"] and gw["verdict"].startswith("consolidate")
    pii = ov[("C07", ("Bedrock Guardrails", "Model Armor", "Presidio"))]
    assert pii["apps"] == ["returns-agent"] and pii["verdict"].startswith("consolidate")
    pi = ov[("C06", ("Bedrock Guardrails", "Lakera Guard", "Model Armor"))]
    assert pi["verdict"].startswith("layering is normal")


def test_no_overlaps_for_the_startup(startup):
    assert cov.overlaps(startup) == []


def test_layer_view_shows_what_the_6_layer_stack_leaves_out(azure):
    lv = cov.layer_view(azure)
    assert lv[cov.NOT_IN_LAYERS]["controls"] == ["C02", "C12", "C13"]
    total = sum(v["required"] for v in lv.values())
    req = sum(r for _, r in cov.app_summary(azure).values())
    assert total == req  # same cells, two framings


# ---------------------------------------------------------------- recommendations


def test_configure_first_lists_enforce_and_extend_scope_fixes(azure):
    fixes = {(f["control"], f["fix"]) for f in cov.config_fixes(azure)}
    assert ("C09", "enforce") in fixes
    assert ("C06", "extend-scope") in fixes
    assert ("C04", "ga-or-fallback") in fixes


def test_startup_next_buy_is_one_service_that_closes_three_controls(startup):
    first = cov.next_buys(startup)[0]
    assert first["name"] == "Amazon Bedrock Guardrails"
    assert first["closes"] == ["C06", "C07", "C11"]


def test_multicloud_prefers_a_cloud_neutral_tool_when_it_closes_more(multi):
    buys = cov.next_buys(multi)
    dspm = next(b for b in buys if "C08" in b["closes"])
    assert dspm["kind"] == "vendor" and len(dspm["apps"]) == 3
    # a single-cloud native DSPM would only close the gaps on its own cloud
    macie = next(c for c in cov.CANDIDATES if c["name"] == "Amazon Macie")
    open_c08 = [g for g in cov.gaps(multi) if g.control == "C08"]
    assert sum(g.weight for g in open_c08 if g.app == "returns-agent") < dspm["score"]
    assert macie["name"] in dspm["alternatives"]


def test_vendors_are_skipped_when_the_company_does_not_buy_them(startup):
    assert all(b["kind"] != "vendor" for b in cov.next_buys(startup, max_picks=10))


# ---------------------------------------------------------------- mutation, validation, determinism


def test_removing_the_gateway_leaves_the_startup_with_nothing(startup):
    broken = copy.deepcopy(startup)
    broken["tools"] = []
    assert cov.control_summary(broken)["C03"] == "missing"


def test_switching_dlp_to_enforce_closes_the_c09_gaps(azure):
    fixed = copy.deepcopy(azure)
    for t in fixed["tools"]:
        if "C09" in t["capabilities"]:
            t["mode"] = "enforce"
    assert cov.control_summary(fixed)["C09"] == "covered"
    assert not [g for g in cov.gaps(fixed) if g.control == "C09"]


def test_validation_rejects_bad_inventories(startup):
    bad = copy.deepcopy(startup)
    bad["tools"][0]["capabilities"] = ["C99"]
    with pytest.raises(ValueError, match="unknown control"):
        cov.validate(bad)
    bad = copy.deepcopy(startup)
    bad["tools"][0]["scope"] = ["ghost-app"]
    with pytest.raises(ValueError, match="unknown app"):
        cov.validate(bad)
    bad = copy.deepcopy(startup)
    bad["tools"][0]["mode"] = "yolo"
    with pytest.raises(ValueError, match="bad mode"):
        cov.validate(bad)


def test_round_trip_through_a_temp_file_gives_the_same_report(azure):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "company.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(azure, fh)
        again = cov.load_company(path)
    assert cov.render(again) == cov.render(azure)


def test_render_is_deterministic_and_mentions_every_control(multi):
    out = cov.render(multi)
    assert out == cov.render(cov.fixture("multicloud"))
    for cid in cov.CONTROLS:
        assert cid in out
