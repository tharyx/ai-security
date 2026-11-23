"""Tests: the catalog is valid, each fixture gets the expected tier and must-have rules with the
right mode, every selected rule has an owner, and the emitted policy matches the template shape."""

import copy
import json
import tempfile
from pathlib import Path

from aisec_lab import load_lab_module

S = load_lab_module(__file__, "selector")
CAT = S.load_catalog()
APPS = {p.stem: S.load_profile(p) for p in sorted((S.FIXTURES / "apps").glob("*.json"))}
TEMPLATE = Path(__file__).resolve().parents[2] / "templates" / "guardrail-policy.json"

EXPECTED_TIER = {
    "it-helpdesk-faq": 1, "hr-policy-chatbot": 2, "bank-code-assistant": 2, "rag-financial-reports": 3,
    "finetune-support-tickets": 3, "customer-support-refunds": 3, "email-triage-agent": 3,
}


def selected(app_id, profile=None):
    tr, uc, sel = S.select_rules(profile or APPS[app_id], CAT)
    return tr, uc, {s.rule["id"]: s for s in sel}


# ---------------------------------------------------------------- catalog validation
def test_catalog_is_valid():
    assert S.validate_catalog(CAT) == []


def test_catalog_has_6_to_10_rules_per_prefix_and_unique_ids():
    ids = [r["id"] for r in CAT["rules"]]
    assert len(ids) == len(set(ids))
    for prefix in S.PREFIXES:
        assert 6 <= sum(i.startswith(prefix + "-") for i in ids) <= 10, prefix


def test_catalog_roles_are_exactly_the_brief_roles():
    assert CAT["roles"] == [
        "AI Product Owner", "AI/ML Engineer", "Platform / DevOps Engineer", "Cloud Security Engineer",
        "Application Security / Security Champion", "Security Architect", "SOC Analyst", "Data Owner / DPO",
        "Legal & Compliance", "Risk Owner / CISO", "AI Governance Board"]


def test_validation_catches_broken_rules():
    bad = copy.deepcopy(CAT)
    r0, r1 = bad["rules"][0], bad["rules"][1]
    r1["id"] = r0["id"]                                  # duplicate
    bad["rules"][2]["owner_role"] = "Chief Vibes Officer"  # unknown role
    bad["rules"][3]["default_mode"]["tier2"] = "nuke"     # unknown mode
    bad["rules"][4]["approver_role"] = bad["rules"][4]["owner_role"]  # SoD
    bad["rules"][5]["default_mode"] = {"tier1": "block", "tier2": "warn", "tier3": "block"}  # weaker at T2
    bad["rules"][6]["mappings"]["owasp_agentic"] = ["ASI11"]
    bad["rules"].append(dict(r0, id="GR-XYZ-001"))
    errors = "\n".join(S.validate_catalog(bad))
    for needle in ("duplicate id", "not a defined role", "invalid mode", "separation of duties",
                   "weaker at a higher tier", "bad OWASP Agentic id", "GR-XYZ-001: id does not match"):
        assert needle in errors, needle


def test_every_rule_has_frameworks_and_hedged_products():
    for r in CAT["rules"]:
        assert r["example_products"], r["id"]
        assert r["mappings"]["nist_ai_rmf"] and r["mappings"]["iso_42001"], r["id"]


# ---------------------------------------------------------------- tiers
def test_each_fixture_gets_the_expected_tier():
    got = {a: S.score_profile(p).tier for a, p in APPS.items()}
    assert got == EXPECTED_TIER


def test_highest_criterion_wins_over_the_score():
    # 07 section 3: "the highest tier any criterion triggers wins"
    p = copy.deepcopy(APPS["hr-policy-chatbot"])
    p["regulation"].append("eu_ai_act_high_risk")
    assert S.score_profile(p).tier == 3
    p = copy.deepcopy(APPS["bank-code-assistant"])
    p["internet_egress"] = True  # untrusted content + confidential code + an exfiltration path
    tr = S.score_profile(p)
    assert tr.score == 9 and tr.tier == 3 and "lethal trifecta" in tr.floors[0] and "raised" in tr.floors[0]
    p = copy.deepcopy(APPS["it-helpdesk-faq"])
    p["tools"] = [{"name": "reset_mfa", "impact": "write"}]  # one write tool ships: Tier 2 the same day
    assert S.score_profile(p).tier == 2
    p["tools"].append({"name": "email_user", "impact": "external_comm"})
    assert S.score_profile(p).tier == 3
    ft = S.score_profile(APPS["finetune-support-tickets"])
    assert ft.score == 6 and ft.tier == 3 and "training on personal data" in " ".join(ft.floors)


def test_tier3_runtime_rules_fail_closed():
    for s in selected("customer-support-refunds")[2].values():
        if s.rule["id"].startswith(("GR-IN-", "GR-RAG-", "GR-OUT-", "GR-AGT-")):
            assert s.fail_mode == "closed", s.rule["id"]
    hr = selected("hr-policy-chatbot")[2]
    assert hr["GR-IN-001"].fail_mode == "open"  # Tier 2 keeps the catalog default for soft rules


def test_score_is_documented_sum():
    tr = S.score_profile(APPS["customer-support-refunds"])
    assert tr.score == sum(tr.breakdown.values()) == 12


# ---------------------------------------------------------------- must-have rules
def test_agent_write_tools_requires_hitl_in_block_or_escalate():
    for app_id, p in APPS.items():
        _, uc, sel = selected(app_id)
        if "agent_write_tools" in uc:
            hitl = sel["GR-AGT-002"]
            assert hitl.requirement == "required" and hitl.mode in ("block", "escalate"), app_id
            assert sel["GR-AGT-003"].mode == "block"


def test_rag_confidential_requires_acl_prefilter_block():
    for app_id in APPS:
        _, uc, sel = selected(app_id)
        if "rag_confidential" in uc:
            assert sel["GR-RAG-001"].mode == "block" and sel["GR-RAG-001"].rollout_stage == "enforce", app_id


def test_coding_assistant_gets_code_and_pipeline_rules():
    _, uc, sel = selected("bank-code-assistant")
    assert uc.keys() == {"coding_assistant"}
    code = {i for i in sel if i.startswith("GR-CODE-")}
    pipe = {i for i in sel if i.startswith("GR-PIPE-")}
    assert code == {f"GR-CODE-00{n}" for n in range(1, 9)}
    assert {"GR-PIPE-001", "GR-PIPE-002", "GR-PIPE-003", "GR-PIPE-004", "GR-PIPE-005"} <= pipe
    assert sel["GR-CODE-002"].mode == "block"  # hidden-Unicode scan (Rules File Backdoor)
    assert sel["GR-PIPE-003"].mode == "block"  # checkov:skip governance


def test_training_pipeline_gets_data_rules_and_no_runtime_layers():
    _, uc, sel = selected("finetune-support-tickets")
    assert {"GR-DATA-002", "GR-DATA-005", "GR-PIPE-006"} <= sel.keys()
    assert not [i for i in sel if i.startswith(("GR-IN-", "GR-RAG-", "GR-OUT-", "GR-AGT-"))]


def test_untrusted_content_agents_get_indirect_injection_and_taint_rules():
    _, uc, sel = selected("email-triage-agent")
    assert sel["GR-IN-007"].mode == "block"
    assert sel["GR-AGT-007"].mode == "block"
    assert "GR-RAG-001" not in sel  # no retrieval, no RAG rules


def test_same_rule_mode_rises_with_tier():
    modes = [selected(a)[2]["GR-IN-001"].mode for a in ("it-helpdesk-faq", "hr-policy-chatbot", "customer-support-refunds")]
    assert modes == ["log", "warn", "block"]


def test_recommended_rules_below_their_required_tier():
    _, _, sel = selected("it-helpdesk-faq")
    assert sel["GR-IN-003"].requirement == "recommended"  # required from Tier 2
    assert sel["GR-RAG-001"].requirement == "required"


def test_soft_rules_start_in_shadow_hard_rules_enforced():
    for s in selected("customer-support-refunds")[2].values():
        assert s.rollout_stage == ("shadow" if s.rule["hard_or_soft"] == "soft" else "enforce")


# ---------------------------------------------------------------- owners
def test_no_rule_selected_without_an_owner():
    for app_id, p in APPS.items():
        for s in selected(app_id)[2].values():
            assert s.rule["owner_role"] in CAT["roles"] and s.owner_name, (app_id, s.rule["id"])
            assert s.approver_name and s.approver_name != s.owner_name, (app_id, s.rule["id"])
        assert S.build_policy(p, CAT)["owner_gaps"] == []


def test_missing_team_role_is_reported_as_owner_gap():
    p = copy.deepcopy(APPS["hr-policy-chatbot"])
    del p["team"]["Data Owner / DPO"]
    gaps = S.build_policy(p, CAT)["owner_gaps"]
    assert gaps and all("Data Owner / DPO" in g for g in gaps)
    with tempfile.TemporaryDirectory() as tmp:
        prof = Path(tmp) / "p.json"
        prof.write_text(json.dumps(p), encoding="utf-8")
        assert S.main([str(prof), "--out", tmp]) == 1  # CLI fails until owners are named


# ---------------------------------------------------------------- outputs
def test_policy_matches_template_shape_and_is_deterministic():
    tpl = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    pol = S.build_policy(APPS["hr-policy-chatbot"], CAT)
    assert set(pol) == set(tpl) - {"_comment"}
    assert pol["rollout_criteria"] == tpl["rollout_criteria"]
    assert set(pol["rules"][0]) == set(tpl["rules"][0])
    assert pol == S.build_policy(APPS["hr-policy-chatbot"], CAT)
    ids = {r["id"] for r in CAT["rules"]}
    assert {r["id"] for r in tpl["rules"]} <= ids


def test_cli_writes_policy_and_rationale():
    with tempfile.TemporaryDirectory() as tmp:
        src = S.FIXTURES / "apps" / "customer-support-refunds.json"
        assert S.main([str(src), "--out", tmp]) == 0
        pol = json.loads((Path(tmp) / "customer-support-refunds.policy.json").read_text(encoding="utf-8"))
        md = (Path(tmp) / "customer-support-refunds.rationale.md").read_text(encoding="utf-8")
    assert pol["risk_tier"] == 3 and pol["exceptions"] == []
    assert "| GR-AGT-002 Human approval" in md and "issue_refund (financial)" in md
    assert "Platform baseline (inherited" in md


def test_readme_contains_the_real_demo_output():
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        load_lab_module(__file__, "demo").main()
    readme = (Path(__file__).resolve().parent / "README.md").read_text(encoding="utf-8")
    assert buf.getvalue().strip() in readme
