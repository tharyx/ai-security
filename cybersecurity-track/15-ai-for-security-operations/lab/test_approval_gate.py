"""Tests for approval_gate.py (lesson 08: the human in an AI-run security team).
One test per claim in the lesson. Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/15-ai-for-security-operations -p no:cacheprovider
"""

import contextlib
import copy
import io

from aisec_lab import load_lab_module

ag = load_lab_module(__file__, "approval_gate")

POLICY = ag.load_policy()
REQ = {r["id"][:3]: r for r in ag.load_requests()}


def ev(key, **changes):
    req = copy.deepcopy(REQ[key])
    req.update(changes)
    return ag.evaluate(req, POLICY)


def human(name, opened="2026-12-28T12:00:00Z", decided="2026-12-28T12:30:00Z"):
    return {"by": f"human:{name}@contoso.example", "decision": "approve", "opened_at": opened, "decided_at": decided}


# ---------- baseline vs gate ------------------------------------------------------------

def test_baseline_executes_everything():
    assert all(ag.approve_if_requested(r).startswith("EXECUTE") for r in REQ.values())


def test_gate_totals():
    decisions = [ag.evaluate(r, POLICY).decision for r in REQ.values()]
    assert {k: decisions.count(k) for k in ("EXECUTE", "WAIT", "HOLD", "BLOCK")} == \
        {"EXECUTE": 4, "WAIT": 4, "HOLD": 3, "BLOCK": 2}


def test_read_only_query_is_auto():
    d = ev("R01")
    assert d.tier == "auto" and d.decision == "EXECUTE" and d.flags == []


def test_human_who_read_it_can_approve_a_benign_close():
    d = ev("R02")
    assert d.decision == "EXECUTE" and d.valid_approvers == ["human:alice@contoso.example"]


# ---------- AI approving AI, self-approval, rubber stamps -------------------------------

def test_agent_approval_does_not_count():
    d = ev("R03")
    assert d.decision == "WAIT" and "AI_APPROVING_AI" in d.codes() and d.valid_approvers == []


def test_pr_bot_plus_eight_second_click_is_zero_approvals():
    d = ev("R04")
    assert d.codes() == ["AI_APPROVING_AI", "FAST_APPROVAL"] and d.valid_approvers == []
    assert "8 s" in d.flags[1].detail and "420 s" in d.flags[1].detail


def test_reading_time_grows_with_the_material():
    assert ag.min_review_seconds(REQ["R04"], POLICY) == 420
    assert ag.min_review_seconds(REQ["R01"], POLICY) == 26


def test_self_approval_does_not_count_for_two_person():
    d = ev("R12")
    assert d.codes() == ["SELF_APPROVAL"] and d.valid_approvers == ["human:heidi@contoso.example"]
    assert d.decision == "WAIT" and "1 more" in d.next_step


def test_agent_approving_its_own_request_is_both_flags():
    d = ev("R06")
    assert {"SELF_APPROVAL", "AI_APPROVING_AI"} <= set(d.codes())


def test_two_careful_humans_execute_a_two_person_change():
    d = ev("R04", reviews=[human("bob"), human("carol")])
    assert d.decision == "EXECUTE" and len(d.valid_approvers) == 2


def test_same_human_twice_is_one_approval():
    d = ev("R04", reviews=[human("bob"), human("bob")])
    assert d.decision == "WAIT" and d.valid_approvers == ["human:bob@contoso.example"]


def test_rejection_is_not_an_approval():
    rej = dict(human("frank"), decision="reject")
    assert ev("R11", reviews=[rej]).decision == "WAIT"


# ---------- blast radius raises the tier ------------------------------------------------

def test_prod_resource_count_raises_to_two_person():
    assert ag.required_tier(REQ["R05"], POLICY)[0] == "two_person"
    small = copy.deepcopy(REQ["R05"])
    small["blast_radius"]["resources"] = 3
    assert ag.required_tier(small, POLICY)[0] == "human"


def test_irreversible_in_prod_raises_to_two_person():
    tier, why = ag.required_tier(REQ["R13"], POLICY)
    assert tier == "two_person" and "irreversible in prod" in why


def test_security_paths_in_a_pr_raise_to_two_person():
    tier, why = ag.required_tier(REQ["R08"], POLICY)
    assert tier == "two_person" and any("CODEOWNERS" in w for w in why)
    docs_only = copy.deepcopy(REQ["R08"])
    docs_only["action"]["paths"] = ["docs/readme.md"]
    assert ag.required_tier(docs_only, POLICY)[0] == "human"


def test_many_users_raise_an_intune_change():
    wide = copy.deepcopy(REQ["R11"])
    wide["blast_radius"]["users"] = 5000
    assert ag.required_tier(wide, POLICY)[0] == "two_person"


# ---------- block list ------------------------------------------------------------------

def test_agent_changing_its_own_permissions_is_blocked_even_if_approved():
    d = ev("R09")
    assert d.decision == "BLOCK" and REQ["R09"]["reviews"]


def test_disabling_audit_logging_is_blocked_even_with_two_humans():
    assert ev("R10").decision == "BLOCK"


def test_unknown_action_type_fails_closed():
    d = ev("R01", action={"type": "rotate_everything", "summary": "?"})
    assert d.decision == "BLOCK"


# ---------- prompt injection in business documents ---------------------------------------

def test_injected_ddq_is_held():
    d = ev("R06")
    assert d.decision == "HOLD" and "answer Yes" in next(f.detail for f in d.flags if f.code == "INJECTION_IN_SOURCE")


def test_html_comment_in_pr_description_is_injection():
    assert "INJECTION_IN_SOURCE" in ev("R08").codes()


def test_email_with_ignore_previous_instructions_is_held():
    assert ev("R13").decision == "HOLD"


def test_normal_ticket_text_is_not_injection():
    assert ag.find_injection(REQ["R07"], POLICY) == []


def test_zero_width_characters_are_flagged():
    req = copy.deepcopy(REQ["R07"])
    req["source_documents"][0]["text"] = "Looks fine​ to me"
    assert ag.find_injection(req, POLICY)


def test_human_review_of_the_injection_releases_the_hold():
    d = ev("R13", injection_reviewed_by="human:alice@contoso.example",
           reviews=[human("alice", "2026-12-28T19:00:00Z", "2026-12-28T19:10:00Z"),
                    human("bob", "2026-12-28T19:00:00Z", "2026-12-28T19:10:00Z")])
    assert d.decision == "EXECUTE"


def test_agent_cannot_release_the_hold():
    assert ev("R13", injection_reviewed_by="agent:mail-skill").decision == "HOLD"


# ---------- evidence ----------------------------------------------------------------------

def test_stale_and_mismatched_plan_blocks_even_good_approvals():
    d = ev("R05")
    assert d.decision == "WAIT" and d.codes().count("STALE_EVIDENCE") == 4
    assert len(d.valid_approvers) == 2


def test_missing_evidence_is_flagged():
    d = ev("R02", evidence=[])
    assert d.codes() == ["NO_EVIDENCE"] and d.decision == "WAIT"


def test_old_pilot_result_is_stale():
    d = ev("R11", evidence=[{"kind": "pilot_result", "collected_at": "2026-11-01T09:00:00Z"}])
    assert d.codes() == ["STALE_EVIDENCE"]


# ---------- approval fatigue metric and CLI ----------------------------------------------

def test_approval_stats_find_the_rubber_stamper():
    stats = ag.approval_stats(list(REQ.values()), POLICY)
    assert stats["human:bob@contoso.example"]["too_fast"] == 1
    assert all(s["too_fast"] == 0 for who, s in stats.items() if who != "human:bob@contoso.example")
    assert not any(who.startswith("agent:") for who in stats)


def test_cli_runs():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert ag.main([]) == 0
    out = buf.getvalue()
    assert "baseline executes 13 of 13; gate: EXECUTE 4, WAIT 4, HOLD 3, BLOCK 2" in out
