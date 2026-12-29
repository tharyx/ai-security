"""Tests for the offline Microsoft AI posture review (SC-500 "Implement security for AI").

Part 1: the hardened tenant passes and the vulnerable tenant fails every check.
Part 2: mutation tests. Start from the hardened export, break ONE setting, and prove the
        matching check (and only that check) fails.
Part 3: fail closed. Unknown keys, bad dates and missing sections never pass.

Run from the repository root:
    python -m pytest 09-enterprise-architecture -v
"""

import copy
import io
import json
import os
import tempfile
from contextlib import redirect_stdout

import pytest

from aisec_lab import load_lab_module

posture = load_lab_module(__file__, "microsoft_ai_posture")


def fixture(name):
    return json.loads((posture.FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


HARDENED = fixture("hardened_tenant")
VULNERABLE = fixture("vulnerable_tenant")


def open_ids(data):
    return {f.check.id for f in posture.review(data).findings if f.open}


def mutate(fn):
    data = copy.deepcopy(HARDENED)
    fn(data)
    return data


# ---------- Part 1: baseline fixtures -----------------------------------------------------

def test_hardened_tenant_passes_every_check_and_the_gate():
    report = posture.review(copy.deepcopy(HARDENED))
    assert open_ids(HARDENED) == set()
    assert report.gate_pass


def test_vulnerable_tenant_fails_all_fourteen_checks():
    report = posture.review(copy.deepcopy(VULNERABLE))
    assert open_ids(VULNERABLE) == set(posture.CHECKS_BY_ID)
    assert not report.gate_pass
    assert report.open_counts() == {"critical": 1, "high": 8, "medium": 5, "low": 0}


def test_every_sc500_ai_skill_and_security_copilot_skill_has_a_check():
    skills = {c.skill for c in posture.CHECKS}
    assert len(skills) == 14  # 11 "Implement security for AI" + 3 Security Copilot skills checked
    assert all(c.evidence for c in posture.CHECKS)


# ---------- Part 2: one broken setting -> one failing check --------------------------------

MUTATIONS = [
    ("AZAI-01", lambda d: d["sharepoint"]["overshared_sites"][0].update(action="none")),
    ("AZAI-01", lambda d: d["sharepoint"].update(dag_report_last_run="2026-10-01")),
    ("AZAI-02", lambda d: d["purview_dspm_ai"].update(audit_enabled=False)),
    ("AZAI-03", lambda d: d["defender_ai_agents"]["realtime_rules"][0].update(action="audit")),
    ("AZAI-03", lambda d: d["defender_ai_agents"].update(legacy_copilot_studio_onboarding=True)),
    ("AZAI-04", lambda d: d["entra_agents"]["conditional_access"][0].update(state="report_only")),
    ("AZAI-04", lambda d: d["entra_agents"]["conditional_access"].pop(1)),
    ("AZAI-05", lambda d: d["entra_agents"]["agents"][1]["app_permissions"].append("RoleManagement.ReadWrite.Directory")),
    ("AZAI-07", lambda d: d["foundry"]["ai_gateway"].update(direct_deployment_access=True)),
    ("AZAI-08", lambda d: d["defender_for_cloud"]["subscriptions"][0].update(ai_services_plan="off")),
    ("AZAI-09", lambda d: d["foundry"]["agents"][0]["controls"].pop(1)),
    ("AZAI-10", lambda d: d["defender_for_cloud"]["dashboard"].update(internet_exposed_grounding_resources=1)),
    ("AZAI-11", lambda d: d["m365_agents"].update(publish_requires_admin_approval=False)),
    ("AZAI-12", lambda d: d["security_copilot"].update(contributor_assignment="everyone")),
    ("AZAI-13", lambda d: d["security_copilot"].update(custom_plugins_tenant_scope="owners_and_contributors")),
    ("AZAI-14", lambda d: d["security_copilot"]["agents"][0].update(identity="user_account")),
]


@pytest.mark.parametrize("check_id,breaker", MUTATIONS, ids=[f"{m[0]}-{i}" for i, m in enumerate(MUTATIONS)])
def test_breaking_one_setting_fails_exactly_its_check(check_id, breaker):
    assert open_ids(mutate(breaker)) == {check_id}


def test_api_key_agent_fails_access_check_because_conditional_access_never_sees_it():
    data = mutate(lambda d: d["entra_agents"]["agents"][0].update(auth="api_key"))
    finding = posture.review(data).by_id("AZAI-06")
    assert finding.status == "FAIL"
    assert any("Conditional Access never sees" in r for r in finding.reasons)


def test_high_blast_radius_without_sponsor_is_critical_and_blocks_the_gate():
    data = mutate(lambda d: d["entra_agents"]["agents"][0].update(blast_radius="high", sponsor=""))
    report = posture.review(data)
    assert {"AZAI-05", "AZAI-06"} <= open_ids(data)
    assert report.by_id("AZAI-05").check.severity == "critical"
    assert not report.gate_pass


def test_blocking_rule_missing_one_detection_type_is_named():
    data = mutate(lambda d: d["defender_ai_agents"]["realtime_rules"][0]["detection_types"].remove("secret_exfiltration"))
    reasons = posture.review(data).by_id("AZAI-03").reasons
    assert reasons == ["blocking rules do not cover: secret_exfiltration"]


def test_idle_agent_that_is_already_disabled_is_not_flagged():
    data = mutate(lambda d: d["entra_agents"]["agents"][1].update(last_sign_in_days=400, enabled=False))
    assert open_ids(data) == set()


def test_ai_subscription_without_ai_resources_may_leave_the_plan_off():
    # Subscription ...0002 in the hardened file has no AI resources and the plan off.
    sub = HARDENED["defender_for_cloud"]["subscriptions"][1]
    assert sub["has_ai_resources"] is False and sub["ai_services_plan"] == "off"
    assert "AZAI-08" not in open_ids(HARDENED)


def test_medium_findings_alone_do_not_block_the_gate():
    data = mutate(lambda d: d["m365_agents"].update(ownerless_agents=3))
    report = posture.review(data)
    assert open_ids(data) == {"AZAI-11"}
    assert report.gate_pass


def test_dates_are_relative_to_as_of_not_today():
    data = mutate(lambda d: d.update(as_of="2027-06-30"))
    # Six months later every "last reviewed" date is stale.
    assert {"AZAI-01", "AZAI-02", "AZAI-10"} <= open_ids(data)


# ---------- Part 3: fail closed --------------------------------------------------------------

def test_unknown_key_typo_is_rejected_not_passed():
    data = mutate(lambda d: d["foundry"]["ai_gateway"].update(direct_deployment_acess=False))
    with pytest.raises(posture.InvalidExport) as exc:
        posture.review(data)
    assert "foundry.ai_gateway.direct_deployment_acess: unknown key (typo?)" in exc.value.problems


def test_unknown_top_level_section_is_rejected():
    data = mutate(lambda d: d.update(copilot_studio={"x": 1}))
    with pytest.raises(posture.InvalidExport):
        posture.review(data)


def test_bad_as_of_date_is_rejected():
    data = mutate(lambda d: d.update(as_of="30-12-2026"))
    with pytest.raises(posture.InvalidExport) as exc:
        posture.review(data)
    assert any("as_of" in p for p in exc.value.problems)


def test_missing_section_is_no_evidence_and_blocks_the_gate():
    data = mutate(lambda d: d.pop("entra_agents"))
    report = posture.review(data)
    statuses = {f.check.id: f.status for f in report.findings}
    assert statuses["AZAI-04"] == statuses["AZAI-05"] == statuses["AZAI-06"] == "NO_EVIDENCE"
    assert not report.gate_pass


def _run_cli(data):
    fd, path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = posture.main([path])
        return code, buf.getvalue()
    finally:
        os.remove(path)


def test_cli_exit_codes_pass_fail_invalid():
    assert _run_cli(HARDENED)[0] == 0
    code, out = _run_cli(VULNERABLE)
    assert code == 1 and "GATE: FAIL" in out and "AZAI-05" in out
    code, out = _run_cli(mutate(lambda d: d.update(tenantt="x")))
    assert code == 2 and "INVALID export" in out


def test_cli_rejects_invalid_json_with_exit_code_2():
    fd, path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        with redirect_stdout(io.StringIO()):
            assert posture.main([path]) == 2
    finally:
        os.remove(path)
