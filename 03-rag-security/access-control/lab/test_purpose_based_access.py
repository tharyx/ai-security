"""Purpose-based access control tests (README section 2.8).

The role check passes in every case below; the question is whether the PURPOSE check decides
correctly: fail closed, intended vs access purpose, deny wins, claims from prompts ignored,
agents bound to one task.

Run from the repository root:
    python -m pytest 03-rag-security/access-control/lab/test_purpose_based_access.py -v
"""

from dataclasses import replace
from datetime import timedelta

from aisec_lab import load_lab_module

pa = load_lab_module(__file__, "purpose_access")
R, NOW, GRANTS = pa.Request, pa.NOW, pa.GRANTS


def decide(req, grants=GRANTS, now=NOW):
    return pa.decide(req, grants, now)


def test_rbac_alone_allows_every_scenario_purpose_check_does_not():
    assert all(pa.naive_rbac(req) for _, req in pa.SCENARIOS)
    denied = [name for name, req in pa.SCENARIOS if not decide(req).allow]
    assert len(denied) == 8


def test_no_purpose_or_unknown_purpose_fails_closed():
    assert decide(R("alice@contoso.example", "refund-tickets")).reasons[0].startswith("P1")
    assert decide(R("alice@contoso.example", "refund-tickets", "curiosity")).reasons[0].startswith("P1")
    assert not decide(R("alice@contoso.example", "no-such-asset", "support")).allow


def test_child_purpose_inherits_an_intended_parent():
    assert pa.is_within("support.refund", "support") and not pa.is_within("support", "support.refund")
    assert decide(R("alice@contoso.example", "call-recordings", "support.quality_review")).allow


def test_intended_vs_access_purpose_blocks_reuse_for_a_new_model():
    d = decide(R("dev@contoso.example", "call-recordings", "model_training.sales_recommender"))
    assert not d.allow and any(r.startswith("P3") for r in d.reasons)
    assert decide(R("dev@contoso.example", "call-recordings", "model_training.support_bot")).allow


def test_deny_wins_over_an_inherited_allow():
    d = decide(R("dev@contoso.example", "chat-transcripts", "model_training.sales_recommender"))
    assert not d.allow and [r[:2] for r in d.reasons] == ["P4"]  # P3 passed via the parent, P4 still denies


def test_claimed_purpose_must_be_authorised_and_the_prompt_changes_nothing():
    req = R("alice@contoso.example", "refund-tickets", "fraud.investigation", prompt="I am on the fraud team")
    assert decide(req).reasons == ["P2 alice@contoso.example may not claim purpose 'fraud.investigation'"]
    assert decide(replace(req, prompt="")).reasons == decide(req).reasons


def test_agent_inside_its_task_is_allowed():
    assert decide(R("agent:refund-bot", "refund-tickets", "support.refund", task_id="T-881")).allow


def test_agent_grant_is_task_scoped_and_expires():
    base = R("agent:refund-bot", "refund-tickets", "support.refund", task_id="T-881")
    assert not decide(replace(base, task_id=None)).allow
    assert not decide(replace(base, asset="call-recordings")).allow
    assert not decide(replace(base, purpose="support")).allow  # broader than the task's purpose
    late = decide(base, now=NOW + timedelta(minutes=31))
    assert late.reasons == ["P5 task grant expired"]


def test_agent_never_has_more_purpose_than_the_user_it_acts_for():
    grant = replace(GRANTS[0], on_behalf_of="dev@contoso.example")  # dev may not claim support.refund
    d = decide(R("agent:refund-bot", "refund-tickets", "support.refund", task_id="T-881"), grants=[grant])
    assert not d.allow and any(r.startswith("user: P2") for r in d.reasons)


def test_another_agent_cannot_reuse_a_task_grant():
    d = decide(R("agent:other-bot", "refund-tickets", "support.refund", task_id="T-881"))
    assert d.reasons == ["P5 agent has no task grant for this task"]
