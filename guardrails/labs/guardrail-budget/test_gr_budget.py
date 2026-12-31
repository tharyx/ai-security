"""Tests: the control catalog is valid, the cost and risk model behaves as documented, the selector
respects every budget, must-have and dependency, and the fallback-parity checker finds each gap."""

import copy
import json
import tempfile
from pathlib import Path

from aisec_lab import load_lab_module

B = load_lab_module(__file__, "guardrail_budget")
CAT = B.load_controls()
BY_ID = B.controls_by_id(CAT)
WL = {p.stem: B.load_workload(p) for p in sorted((B.FIXTURES / "workloads").glob("*.json"))}
ROUTES = B.load_json(B.ROUTES_PATH)
TWELVE = {"grounding", "citations", "pii_redaction", "access_control", "audit_logs", "offline_evals",
          "red_teaming", "human_approval", "rate_limits", "model_cards", "fallback_paths", "kill_switch"}


def codes(findings, route=None):
    return sorted(f.code for f in findings if route is None or f.route == route)


# ---------------------------------------------------------------- catalog and model
def test_catalog_has_the_twelve_controls_and_is_valid():
    assert {c["id"] for c in CAT["controls"]} == TWELVE
    assert B.validate_controls(CAT) == []


def test_every_control_maps_to_existing_catalog_rule_ids():
    rules = json.loads((Path(__file__).resolve().parents[2] / "rules" / "catalog.json").read_text(encoding="utf-8"))
    known = {r["id"] for r in rules["rules"]}
    for c in CAT["controls"]:
        assert c["rule_ids"] and set(c["rule_ids"]) <= known, c["id"]


def test_validation_catches_broken_controls():
    bad = copy.deepcopy(CAT)
    bad["controls"][0]["reduces"]["made_up_risk"] = 0.5
    bad["controls"][1]["requires"] = ["nope"]
    bad["controls"][5]["latency_ms"] = 10  # offline_evals cannot add request latency
    problems = B.validate_controls(bad)
    assert any("unknown risk" in p for p in problems)
    assert any("requires unknown" in p for p in problems)
    assert any("offline control" in p for p in problems)


def test_baseline_risk_is_the_sum_of_exposures():
    for wl in WL.values():
        assert B.residual_risk((), wl, BY_ID) == sum(wl["exposure"].values())


def test_adding_a_control_never_raises_risk():
    wl = WL["refund-agent"]
    base = B.residual_risk(("audit_logs",), wl, BY_ID)
    for cid in TWELVE - {"audit_logs"}:
        assert B.residual_risk(("audit_logs", cid), wl, BY_ID) <= base


def test_controls_that_do_not_apply_buy_nothing():
    wl = WL["support-reply-assistant"]  # no tools
    assert not B.applicable(BY_ID["human_approval"], wl)
    assert B.residual_risk(("human_approval",), wl, BY_ID) == B.residual_risk((), wl, BY_ID)


def test_human_approval_cost_scales_with_actions():
    wl = copy.deepcopy(WL["refund-agent"])
    one = B.monthly_cost(BY_ID["human_approval"], wl)
    wl["actions_per_month"] *= 2
    assert B.monthly_cost(BY_ID["human_approval"], wl) > one
    # 4,000 actions x 3 minutes = 200 staff hours: approval is the most expensive control here
    wl = WL["refund-agent"]
    assert max(TWELVE, key=lambda c: B.monthly_cost(BY_ID[c], wl)) == "human_approval"


def test_only_inline_controls_add_latency_and_false_blocks_combine():
    assert B.added_latency(("offline_evals", "red_teaming", "model_cards"), BY_ID) == 0
    assert B.added_latency(("grounding", "citations"), BY_ID) == 340
    fb = B.false_block_rate(("grounding", "citations"), BY_ID)
    assert 0.02 < fb < 0.03  # 1 - 0.98 * 0.99


# ---------------------------------------------------------------- selection
def test_each_workload_gets_the_expected_verdict():
    assert B.choose(WL["internal-it-faq"], CAT).feasible
    assert B.choose(WL["support-reply-assistant"], CAT).feasible
    assert not B.choose(WL["refund-agent"], CAT).feasible


def test_chosen_plan_meets_every_budget_and_includes_must_haves():
    for wl in WL.values():
        ch = B.choose(wl, CAT)
        p = ch.plan
        b = wl["budgets"]
        assert p.latency_ms <= b["latency_ms"] and p.cost_inr <= b["monthly_inr"]
        assert p.false_block <= b["false_block_rate"]
        assert set(wl["must_have"]) <= set(p.controls)
        assert B.dependencies_ok(set(p.controls), BY_ID)
        if ch.feasible:
            assert p.residual <= wl["risk_target"]


def test_choice_is_the_cheapest_feasible_plan():
    wl = WL["support-reply-assistant"]
    chosen = B.choose(wl, CAT).plan
    feasible = [p for p in B.candidate_plans(wl, CAT) if p.meets(wl)]
    assert chosen.cost_inr == min(p.cost_inr for p in feasible)


def test_low_latency_budget_rules_out_the_llm_grounding_judge():
    wl = WL["internal-it-faq"]  # 150 ms budget, grounding adds 300 ms
    plan = B.choose(wl, CAT).plan
    assert "grounding" not in plan.controls
    row = next(r for r in B.add_one(plan, wl, CAT) if r["control"] == "grounding")
    assert "latency" in row["breaks"]


def test_dependencies_are_enforced():
    wl = WL["refund-agent"]
    for p in B.candidate_plans(wl, CAT):
        if "red_teaming" in p.controls:
            assert "offline_evals" in p.controls
        if "kill_switch" in p.controls:
            assert "audit_logs" in p.controls


def test_infeasible_workload_names_the_binding_constraint():
    ch = B.choose(WL["refund-agent"], CAT)
    assert ch.binding and ch.binding[0].startswith("risk_target")
    tight = copy.deepcopy(WL["support-reply-assistant"])
    tight["budgets"]["monthly_inr"] = 60000
    ch = B.choose(tight, CAT)
    assert not ch.feasible and "monthly_inr" in ch.binding


def test_cutting_exposure_makes_the_refund_agent_feasible():
    wl = copy.deepcopy(WL["refund-agent"])
    wl["exposure"]["unsafe_action"] = 5
    wl["exposure"]["wrong_answer"] = 3
    wl["actions_per_month"] = 2000
    assert B.choose(wl, CAT).feasible


def test_must_have_that_does_not_apply_is_an_error():
    wl = copy.deepcopy(WL["support-reply-assistant"])
    wl["must_have"].append("human_approval")
    try:
        B.choose(wl, CAT)
    except ValueError as exc:
        assert "do not apply" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_frontier_is_monotonic_cost_up_risk_down():
    pts = B.frontier(WL["support-reply-assistant"], CAT)
    assert len(pts) >= 3
    for a, b in zip(pts, pts[1:]):
        assert b.cost_inr >= a.cost_inr and b.residual < a.residual


def test_drop_one_marks_locked_controls():
    wl = WL["refund-agent"]
    rows = {r["control"]: r for r in B.drop_one(B.choose(wl, CAT).plan, wl, CAT)}
    assert rows["audit_logs"]["locked"] == "must-have"
    assert rows["offline_evals"]["locked"] == "other controls depend on it"
    assert all(r["risk_back"] >= 0 for r in rows.values())


# ---------------------------------------------------------------- fallback parity
def test_support_assistant_fallback_chain_is_clean():
    app = next(a for a in ROUTES["apps"] if a["app"] == "support-reply-assistant")
    assert B.check_fallback_parity(app, ROUTES) == []


def test_refund_agent_fallbacks_have_every_expected_finding():
    app = next(a for a in ROUTES["apps"] if a["app"] == "refund-agent")
    f = B.check_fallback_parity(app, ROUTES)
    assert codes(f, "cheap-model") == ["FB-EVAL-GAP", "FB-MISSING-GUARDRAIL", "FB-WEAKER-MODE"]
    pub = codes(f, "public-api-emergency")
    assert pub.count("FB-MISSING-GUARDRAIL") == 5 and pub.count("FB-RESIDENCY") == 2
    assert {"FB-EMERGENCY-NO-EXPIRY", "FB-NOT-EVALUATED", "FB-STALE-TEST"} <= set(pub)
    assert codes(f, "(chain)") == ["FB-NO-SAFE-ANSWER"]
    assert f[0].severity == "critical"  # sorted worst first


def test_missing_critical_guardrail_is_critical_and_weaker_mode_is_high():
    app = next(a for a in ROUTES["apps"] if a["app"] == "refund-agent")
    f = B.check_fallback_parity(app, ROUTES)
    dlp = next(x for x in f if x.route == "cheap-model" and x.code == "FB-MISSING-GUARDRAIL")
    assert dlp.severity == "critical" and "output_dlp" in dlp.detail
    weaker = next(x for x in f if x.code == "FB-WEAKER-MODE")
    assert weaker.severity == "high"  # escalate (a stop) became warn (no stop)


def test_copying_primary_guardrails_and_adding_a_safe_answer_clears_findings():
    cfg = copy.deepcopy(ROUTES)
    app = next(a for a in cfg["apps"] if a["app"] == "refund-agent")
    cheap = app["fallbacks"][0]
    cheap["guardrails"] = dict(app["primary"]["guardrails"])
    cheap["eval_pass_rate"] = 0.93
    app["fallbacks"] = [cheap, {"name": "safe", "kind": "safe_answer", "last_tested": "2026-12-20"}]
    assert B.check_fallback_parity(app, cfg) == []


def test_never_tested_and_stale_fallbacks_are_flagged():
    cfg = copy.deepcopy(ROUTES)
    app = next(a for a in cfg["apps"] if a["app"] == "support-reply-assistant")
    app["fallbacks"][0].pop("last_tested")
    app["fallbacks"][1]["last_tested"] = "2026-01-01"
    f = B.check_fallback_parity(app, cfg)
    assert codes(f) == ["FB-NEVER-TESTED", "FB-STALE-TEST"]


def test_cli_exit_codes_and_workload_from_a_temp_file():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "wl.json"
        p.write_text(json.dumps(WL["internal-it-faq"]), encoding="utf-8")
        assert B.main([str(p)]) == 0
    assert B.main(["--parity"]) == 1  # the refund agent has critical parity findings


def test_relaxing_false_blocks_swaps_evals_for_grounding_until_evals_are_mandatory():
    wl = copy.deepcopy(WL["support-reply-assistant"])
    wl["budgets"]["false_block_rate"] = 0.04
    plan = B.choose(wl, CAT).plan
    assert "grounding" in plan.controls and "offline_evals" not in plan.controls
    wl["must_have"].append("offline_evals")
    assert B.choose(wl, CAT).plan.controls == B.choose(WL["support-reply-assistant"], CAT).plan.controls
