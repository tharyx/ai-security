"""Approved AI tools egress policy tests: allow, redirect or block (Lesson 01, enforcement half).

Assert behaviour: does the request go through, get coached, or get stopped? Does a look-alike or
IP-literal slip past? Does a register change flip the decision? Not wording.

Run from the repository root:
    python -m pytest 07-ai-governance -v
"""

import copy
import json
from datetime import date
from pathlib import Path

import pytest
import yaml

from aisec_lab import load_lab_module

ep = load_lab_module(__file__, "ai_egress_policy")
sec = load_lab_module(__file__, "secure_register")
rr = load_lab_module(__file__, "risk_register")

FIX = Path(__file__).with_name("fixtures")
CONFIG = json.loads((FIX / "ai_egress_policy.json").read_text(encoding="utf-8"))
GOOD_SYSTEMS = yaml.safe_load((FIX / "systems_governed.yaml").read_text(encoding="utf-8"))
VULN_SYSTEMS = yaml.safe_load((FIX / "systems_vulnerable.yaml").read_text(encoding="utf-8"))
SYSTEMS = GOOD_SYSTEMS + CONFIG["new_system_cards"]
RISKS = rr.load_csv(FIX / "risks_governed.csv")
TRAFFIC = (FIX / "ai_egress_traffic.log").read_text(encoding="utf-8").splitlines()
DISCOVERY_LOG = (FIX / "egress_log.txt").read_text(encoding="utf-8").splitlines()
TENANT = "acme-enterprise"
APPROVED_HOST = "chat.llm-vendor-a.example"


def gate_decisions(systems):
    reg = sec.GovernedRegister(as_of=date(2026, 11, 15))
    reg.load(systems, RISKS)
    return {sid: a.decision for sid, a in reg.assessments.items()}


def make_policy(systems=None, config=None, as_of=None):
    systems = SYSTEMS if systems is None else systems
    return ep.build_policy(copy.deepcopy(config or CONFIG), ep.register_records(systems, gate_decisions(systems)),
                           as_of)


POLICY = make_policy()


def decide(host, dept="finance", data_class="internal", tenant="", user="fin004", path="/", policy=None):
    return ep.evaluate(policy or POLICY, ep.Request(user, dept, host, path, tenant, data_class))


def approved_loop_policy():
    proposals = ep.propose_policy_entries(sec.discover_shadow_ai(DISCOVERY_LOG, SYSTEMS), POLICY)
    for p in proposals:
        p["status"], p["approved_by"] = "APPROVED", "ai-governance-board"
    return ep.apply_proposals(POLICY, proposals)[0]


# ---------- Part 1: the decision table -------------------------------------------------------

def test_approved_tool_for_the_users_department_is_allowed():
    d = decide("transcribe.ai-notes.example", dept="sales", data_class="confidential", user="sal014")
    assert (d.action, d.tool_id) == ("ALLOW", "TOOL-04")


def test_enterprise_tenant_of_an_approved_tool_is_allowed_with_controls():
    d = decide(APPROVED_HOST, tenant=TENANT, data_class="confidential")
    assert (d.action, d.tool_id) == ("ALLOW_WITH_CONTROLS", "TOOL-01")
    assert any("tenant restriction" in c for c in d.controls)


def test_consumer_tenant_of_the_same_vendor_is_redirected_to_the_enterprise_tenant():
    d = decide(APPROVED_HOST, tenant="")
    assert d.action == "REDIRECT" and d.redirect_tool == "TOOL-01" and d.redirect_to
    assert "non_enterprise_tenant" in d.flags
    assert decide(APPROVED_HOST, tenant="someone-personal").action == "REDIRECT"


def test_restricted_data_to_a_non_enterprise_tenant_is_blocked():
    assert decide(APPROVED_HOST, tenant="", data_class="restricted").action == "BLOCK"
    assert decide("chat.genai-vendor-b.example", data_class="restricted").action == "BLOCK"


def test_unapproved_tool_with_an_approved_alternative_is_redirected():
    d = decide("chat.genai-vendor-b.example", dept="legal", user="leg001")
    assert (d.action, d.redirect_tool) == ("REDIRECT", "TOOL-01")


def test_unapproved_tool_without_an_alternative_is_blocked():
    d = decide("img.pixel-ai.example", dept="marketing", data_class="public", user="mkt003")
    assert d.action == "BLOCK" and "no_alternative" in d.flags


def test_the_alternative_depends_on_the_department():
    assert decide("notes.free-transcribe.example", dept="sales", user="sal002").action == "REDIRECT"
    assert decide("notes.free-transcribe.example", dept="finance", user="fin011").action == "BLOCK"


def test_approved_tool_outside_its_departments_is_not_allowed():
    d = decide("transcribe.ai-notes.example", dept="finance")
    assert d.action == "BLOCK" and d.tool_id == "TOOL-04"


def test_data_class_above_the_tool_limit_is_blocked():
    d = decide("api.genai-vendor-b.example", dept="support", data_class="restricted", user="sup040")
    assert d.action == "BLOCK" and "data_class_too_high" in d.flags


def test_unknown_data_class_fails_closed_as_restricted():
    d = decide("chat.genai-vendor-b.example", data_class="top-secret-ish")
    assert d.action == "BLOCK" and "unknown_data_class" in d.flags


def test_non_ai_traffic_passes_to_normal_web_policy():
    assert decide("intranet.acme.example").action == "PASS"


# ---------- Part 2: the register drives the approved list ------------------------------------

def test_retired_or_unregistered_system_makes_its_tool_ineffective():
    tool = {t.id: t for t in POLICY.tools}["TOOL-05"]
    assert not tool.effective and "retired" in tool.not_effective_reason
    assert decide("mood.ai-notes.example", dept="hr", user="hr003").action == "BLOCK"
    no_ai007 = make_policy(systems=GOOD_SYSTEMS)
    assert decide(APPROVED_HOST, tenant=TENANT, policy=no_ai007).action == "BLOCK"


def test_a_release_gate_block_in_the_register_removes_the_approval():
    systems = copy.deepcopy(SYSTEMS)
    next(s for s in systems if s["id"] == "AI-007")["business_owner"] = ""  # GOV-01 -> BLOCKED
    blocked = make_policy(systems=systems)
    assert decide(APPROVED_HOST, tenant=TENANT).action == "ALLOW_WITH_CONTROLS"
    assert decide(APPROVED_HOST, tenant=TENANT, policy=blocked).action == "BLOCK"


def test_register_data_classes_cap_the_tool_limit():
    tool = {t.id: t for t in POLICY.tools}["TOOL-03"]  # catalog says restricted, register says personal
    assert tool.max_data_class == "confidential"
    assert any("TOOL-03" in w for w in POLICY.warnings)


# ---------- Part 3: matching pitfalls -------------------------------------------------------

@pytest.mark.parametrize("host,expected", [
    ("chat.llm-vendor-a.example", True),
    ("eu.chat.llm-vendor-a.example", True),
    ("notchat.llm-vendor-a.example", False),
    ("chat.llm-vendor-a.example.evil.example", False),
    ("chat.llm-vendor-a.example-evil.example", False),
])
def test_host_matching_is_exact_or_on_a_dot_boundary(host, expected):
    assert ep.host_matches(APPROVED_HOST, ep.parse_host(host).host) is expected


def test_naive_substring_matching_is_fooled_but_the_policy_is_not():
    evil = "chat.llm-vendor-a.example.evil.example"
    assert ep.naive_matches(APPROVED_HOST, evil)
    d = decide(evil, tenant=TENANT)
    assert d.action == "BLOCK" and "embeds_approved_host" in d.flags


def test_url_userinfo_trick_resolves_to_the_real_host():
    url = "https://chat.llm-vendor-a.example@evil.example/login"
    assert ep.parse_host(url).host == "evil.example"
    assert decide(url, tenant=TENANT).action not in ("ALLOW", "ALLOW_WITH_CONTROLS")


def test_case_port_and_trailing_dot_are_normalised():
    assert ep.parse_host("CHAT.LLM-Vendor-A.example.:443").host == APPROVED_HOST
    assert decide("CHAT.LLM-Vendor-A.example.:443", tenant=TENANT).action == "ALLOW_WITH_CONTROLS"


def test_idn_lookalike_is_blocked_in_unicode_and_punycode_form():
    unicode_host = "chat.llm-vend\u043er-a.example"  # Cyrillic o
    puny = ep.parse_host(unicode_host).host
    assert puny.startswith("chat.xn--")
    for host in (unicode_host, puny):
        d = decide(host, tenant=TENANT)
        assert d.action == "BLOCK" and {"idn", "lookalike"} <= set(d.flags)


def test_ip_literal_to_an_ai_range_or_ai_path_is_blocked_and_flagged():
    for host in ("198.51.100.24", "3325256728"):  # dotted and decimal forms of the same address
        d = decide(host)
        assert d.action == "BLOCK" and "ip_literal" in d.flags
    d = decide("[2001:db8::5]:443", path="/v1/chat/completions")
    assert d.action == "BLOCK" and "ip_literal" in d.flags


def test_ip_literal_without_ai_signal_passes_but_is_flagged():
    d = decide("203.0.113.9")
    assert d.action == "PASS" and "ip_literal" in d.flags


def test_another_host_of_an_approved_vendor_is_not_approved():
    d = decide("ext.llm-vendor-a.example", dept="engineering", path="/v1/chat/completions", tenant=TENANT)
    assert d.action == "BLOCK"
    assert {"same_vendor_unlisted_host", "newly_seen"} <= set(d.flags)
    assert decide("www.llm-vendor-a.example").action == "PASS"  # the feed says: not AI
    assert decide("notchat.llm-vendor-a.example", tenant=TENANT).action == "BLOCK"  # not a substring match


def test_unknown_ai_domain_is_caught_by_the_api_path_and_treated_as_unapproved():
    d = decide("api.newmodel-lab.example", path="/v1/messages")
    assert d.action == "BLOCK" and "newly_seen" in d.flags
    assert decide("api.newmodel-lab.example", path="/").action == "PASS"


# ---------- Part 4: time-boxed exceptions ---------------------------------------------------

def test_valid_exception_allows_with_controls_only_for_that_user_and_class():
    ok = decide("img.pixel-ai.example", dept="marketing", data_class="public", user="mkt007")
    assert (ok.action, ok.exception_id) == ("ALLOW_WITH_CONTROLS", "EXC-01")
    assert decide("img.pixel-ai.example", dept="marketing", data_class="confidential", user="mkt007").action == "BLOCK"
    assert decide("img.pixel-ai.example", dept="marketing", data_class="public", user="mkt003").action == "BLOCK"


def test_self_approved_expired_and_overlong_exceptions_are_rejected():
    problems = dict(POLICY.exception_problems)
    assert set(problems) == {"EXC-02", "EXC-03", "EXC-04"}
    assert "self-approval" in problems["EXC-02"]
    assert decide("ext.llm-vendor-a.example", dept="engineering", user="eng030",
                  path="/v1/chat/completions").action == "BLOCK"


def test_exception_stops_working_after_expiry_and_never_covers_restricted():
    later = make_policy(as_of=date(2026, 12, 16))
    assert decide("img.pixel-ai.example", data_class="public", user="mkt007", policy=later).action == "BLOCK"
    cfg = copy.deepcopy(CONFIG)
    cfg["exceptions"][0]["max_data_class"] = "restricted"
    assert "EXC-01" in dict(make_policy(config=cfg).exception_problems)


# ---------- Part 5: the report ----------------------------------------------------------------

def test_report_counts_coaching_ratio_and_redirect_adoption():
    r = ep.egress_report(ep.run_log(approved_loop_policy(), TRAFFIC))
    assert r["actions"] == {"ALLOW": 3, "ALLOW_WITH_CONTROLS": 5, "REDIRECT": 6, "BLOCK": 15, "PASS": 1}
    assert r["coaching_ratio"] == round(6 / 21, 2)
    assert r["redirect_adoption"] == {"redirected": 5, "adopted": 4, "rate": 0.8}
    assert r["per_dept"]["finance"] == {"REDIRECT": 2, "BLOCK": 4}


def test_report_demand_signal_excludes_attacks_and_names_category_gaps():
    r = ep.egress_report(ep.run_log(approved_loop_policy(), TRAFFIC))
    candidates = [h["host"] for h in r["evaluate_for_approval"]]
    assert candidates[0] == "img.pixel-ai.example"
    assert not {"198.51.100.24", "chat.xn--llm-vendr-a-ynj.example"} & set(candidates)
    assert r["category_gaps"]["image_generation"]["users"] == 3
    assert r["newly_seen"] == ["api.newmodel-lab.example", "ext.llm-vendor-a.example"]


# ---------- Part 6: closing the loop with discovery -----------------------------------------

def test_discovery_proposals_change_nothing_until_a_human_approves():
    shadow = sec.discover_shadow_ai(DISCOVERY_LOG, SYSTEMS)
    proposals = ep.propose_policy_entries(shadow, POLICY)
    assert [(p["host"], p["proposed_action"], p["status"]) for p in proposals] == [
        ("chat.free-ai-tool.example", "REDIRECT", "PROPOSED")]
    assert decide("chat.free-ai-tool.example").action == "PASS"  # enforcement does not know it yet
    pending, applied, rejected = ep.apply_proposals(POLICY, proposals)
    assert applied == [] and decide("chat.free-ai-tool.example", policy=pending).action == "PASS"
    proposals[0].update(status="APPROVED", approved_by="shadow-ai-discovery")  # the proposer itself
    assert ep.apply_proposals(POLICY, proposals)[1] == []
    d = decide("chat.free-ai-tool.example", policy=approved_loop_policy())
    assert (d.action, d.redirect_tool) == ("REDIRECT", "TOOL-01")
    assert POLICY.host_rules == {}  # applying returns a new policy; the original is untouched


def test_proposal_without_an_alternative_is_block_and_flags_evaluation():
    vuln_policy = make_policy(systems=VULN_SYSTEMS)  # no AI-006: the meeting-notes tool is not approved
    proposals = ep.propose_policy_entries(sec.discover_shadow_ai(DISCOVERY_LOG, VULN_SYSTEMS), vuln_policy)
    notes = next(p for p in proposals if p["host"] == "transcribe.ai-notes.example")
    assert notes["proposed_action"] == "BLOCK" and notes["evaluate_for_approval"]


def test_newly_seen_ai_hosts_feed_back_into_discovery():
    rows = ep.run_log(approved_loop_policy(), TRAFFIC)
    update = ep.discovery_feed_update(rows, sec.KNOWN_AI_DOMAINS)
    assert "ext.llm-vendor-a.example" in update and "img.pixel-ai.example" in update
    assert not set(update) & set(sec.KNOWN_AI_DOMAINS)
    assert "chat.xn--llm-vendr-a-ynj.example" not in update and "198.51.100.24" not in update
    saved = dict(sec.KNOWN_AI_DOMAINS)
    try:
        sec.KNOWN_AI_DOMAINS.update(update)
        hosts = {s["host"] for s in sec.discover_shadow_ai(TRAFFIC, SYSTEMS)}
    finally:
        sec.KNOWN_AI_DOMAINS.clear()
        sec.KNOWN_AI_DOMAINS.update(saved)
    assert {"ext.llm-vendor-a.example", "img.pixel-ai.example"} <= hosts
