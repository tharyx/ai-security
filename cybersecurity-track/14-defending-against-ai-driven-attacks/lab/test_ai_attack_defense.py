"""Tests for module 14 (defending against AI-driven attacks). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider
"""

import json
import os
import tempfile

import pytest

from aisec_lab import load_lab_module

rs = load_lab_module(__file__, "revocation_sim")
ce = load_lab_module(__file__, "containment_engine")
ef = load_lab_module(__file__, "exposure_first")


# ---- (a) revocation coverage ---------------------------------------------------------

def works(report, cred_id):
    return next(r for r in report.results if r.cred_id == cred_id).works


def test_naive_response_leaves_sts_session_and_refresh_tokens_usable():
    rep = rs.run(rs.NAIVE_RESPONSE, at_minute=5)
    assert works(rep, "sts-DataExportRole")      # deleting the key does not kill STS sessions
    assert works(rep, "rt-mail-sync")            # password reset does not kill this refresh token
    assert works(rep, "oauth-rt-docsync")        # third-party OAuth grant survives
    assert works(rep, "sp-secret-added")         # attacker persistence untouched


def test_naive_response_does_kill_what_it_targets():
    rep = rs.run(rs.NAIVE_RESPONSE, at_minute=5)
    assert not works(rep, "key-ci-deployer")
    assert not works(rep, "at-mail")             # CAE-capable resource reacts to the reset


def test_checkbox_coverage_hides_the_gap():
    rep = rs.run(rs.NAIVE_RESPONSE, at_minute=5)
    assert rep.checkbox_coverage == 1.0
    assert rep.coverage <= 0.2


def test_naive_residual_window_never_closes():
    assert rs.residual_window(rs.NAIVE_RESPONSE) == -1


def test_complete_response_kills_every_revocable_credential():
    rep = rs.run(rs.COMPLETE_RESPONSE, at_minute=5)
    assert rep.still_working == ["at-reporting-api"]   # only the non-CAE access token


def test_complete_response_leaves_nothing_after_the_residual_window():
    window = rs.residual_window(rs.COMPLETE_RESPONSE)
    assert 0 < window <= 60
    assert rs.run(rs.COMPLETE_RESPONSE, at_minute=window).still_working == []


def test_each_trust_path_needs_its_own_off_switch():
    for cred in rs.ATTACKER_CREDENTIALS:
        if not rs.KILLED_BY[cred.kind]:
            continue
        others = tuple(a for a in rs.COMPLETE_RESPONSE if a not in rs.KILLED_BY[cred.kind])
        rep = rs.run(others, at_minute=5, creds=(cred,))
        assert rep.still_working == [cred.cred_id], cred.kind


def test_unknown_action_is_rejected():
    with pytest.raises(ValueError):
        rs.run(("reboot_everything",))


def test_aws_revoke_policy_shape():
    pol = rs.aws_revoke_sessions_policy("2026-11-30T10:00:00Z")
    st = pol["Statement"][0]
    assert st["Effect"] == "Deny" and st["Action"] == "*"
    assert "aws:TokenIssueTime" in st["Condition"]["DateLessThan"]


def test_estate_uses_fake_values_only():
    text = json.dumps([c.__dict__ for c in rs.ATTACKER_CREDENTIALS])
    assert "AKIA" not in text and "ghp_" not in text and "eyJ" not in text
    assert rs.ACCOUNT == "111122223333"


# ---- (b) containment decision engine ---------------------------------------------------

@pytest.fixture(scope="module")
def slow():
    return ce.simulate("approval_for_everything")


@pytest.fixture(scope="module")
def fast():
    return ce.simulate("pre_approved")


def test_pre_approved_actions_reduce_time_to_contain(slow, fast):
    assert fast.time_to_contain < slow.time_to_contain
    assert fast.time_to_contain <= 20
    assert slow.time_to_contain >= 60


def test_pre_approved_actions_reduce_blast_radius(slow, fast):
    assert fast.blast_radius < slow.blast_radius
    assert fast.outcomes == []
    assert "exfiltrate staged data" in slow.outcomes


def test_attacker_moves_every_few_minutes():
    gaps = {b.t - a.t for a, b in zip(ce.ATTACK_PLAN, ce.ATTACK_PLAN[1:])}
    assert gaps == {5}


def test_service_account_disable_escalates_even_in_pre_approved_mode(fast):
    assert any("disable_account svc-backup" in e for e in fast.escalations)
    esc = [e for e in fast.audit if e["event"] == "escalated"]
    assert esc and all(e["by"] != f"policy {ce.POLICY_VERSION}" for e in esc)


@pytest.mark.parametrize("proposal,why", [
    (ce.Proposal("isolate_host", "PAY-APP-01"), "excluded"),
    (ce.Proposal("take_service_offline", "file-share", downtime_min=120), "downtime"),
    (ce.Proposal("disable_account", "bg-admin"), "break_glass"),
    (ce.Proposal("wipe_host", "WS-101"), "no pre-approved class"),
])
def test_out_of_limit_action_escalates(proposal, why):
    d = ce.decide(proposal, {})
    assert not d.auto and why in d.reason


def test_in_limit_action_is_pre_approved():
    assert ce.decide(ce.Proposal("take_service_offline", "file-share", downtime_min=20), {}).auto
    assert ce.decide(ce.Proposal("isolate_host", "WS-103"), {}).auto


def test_aggregate_cap_stops_the_sixth_isolation():
    used = {"isolate_host": 5}
    d = ce.decide(ce.Proposal("isolate_host", "WS-106"), used)
    assert not d.auto and "cap" in d.reason


def test_ai_proposal_gets_no_extra_authority():
    for who in ("ai-triage", "human-analyst"):
        d = ce.decide(ce.Proposal("isolate_host", "PAY-APP-01", proposed_by=who), {})
        assert not d.auto


def test_policy_is_read_only_at_runtime():
    with pytest.raises(TypeError):
        ce.POLICY["wipe_host"] = ce.ActionClass("wipe_host", 99)
    with pytest.raises(Exception):
        ce.POLICY["isolate_host"].max_targets = 999


def test_every_executed_action_has_a_prior_decision(slow, fast):
    for out in (slow, fast):
        decided = {}
        for e in out.audit:
            key = (e["action"], e["target"])
            if e["event"] in ("pre-approved", "escalated", "approval-requested"):
                decided[key] = e["t"]
            if e["event"] == "executed":
                assert key in decided and decided[key] < e["t"]
                assert e["by"]


def test_audit_log_can_be_exported_and_reloaded(fast):
    fd, path = tempfile.mkstemp(suffix=".jsonl")
    os.close(fd)
    try:
        with open(path, "w", encoding="utf-8") as fh:
            for e in fast.audit:
                fh.write(json.dumps(e) + "\n")
        with open(path, encoding="utf-8") as fh:
            rows = [json.loads(line) for line in fh]
        assert rows == fast.audit
        assert all(r["policy"] == ce.POLICY_VERSION for r in rows)
    finally:
        os.remove(path)


def test_simulation_is_deterministic():
    a, b = ce.simulate("pre_approved"), ce.simulate("pre_approved")
    assert a.audit == b.audit and a.contained_at == b.contained_at


# ---- (c) exposure-first prioritiser ----------------------------------------------------

def order(ranked):
    return [f.fid for _, f in ranked]


def test_internet_kev_medium_outranks_isolated_critical():
    ids = order(ef.prioritise())
    assert ids.index("F1") < ids.index("F2")
    assert dict((f.fid, t) for t, f in ef.prioritise())["F2"] == "P3"


def test_exposed_credential_is_treated_as_active_access():
    tiers = {f.fid: t for t, f in ef.prioritise()}
    assert tiers["F3"] == "P1"
    assert ef.cvss_only()[-1].fid == "F3"     # CVSS-only puts it last


def test_kev_with_reachable_admin_beats_higher_cvss_unexploited():
    ids = order(ef.prioritise())
    assert ids.index("F5") < ids.index("F7")


def test_exposure_first_differs_from_cvss_only():
    assert order(ef.prioritise()) != [f.fid for f in ef.cvss_only()]
