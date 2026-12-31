"""Tests for the offline Microsoft Foundry component-by-component review.

Part 1: the hardened project passes and the vulnerable project fails every check.
Part 2: mutation tests. Break ONE setting in the hardened export and prove that exactly
        the matching check fails.
Part 3: traps from Microsoft Learn that are easy to get wrong, and fail-closed behaviour.

Run from the repository root:
    python -m pytest 09-enterprise-architecture/lab/ai_posture -v
"""

import copy
import io
import json
import os
import tempfile
from contextlib import redirect_stdout

import pytest

from aisec_lab import load_lab_module

fc = load_lab_module(__file__, "foundry_components")


def fixture(name):
    return json.loads((fc.FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


HARDENED = fixture("foundry_hardened")
VULNERABLE = fixture("foundry_vulnerable")


def open_ids(data):
    return {f.check.id for f in fc.review(data).findings if f.open}


def mutate(fn):
    data = copy.deepcopy(HARDENED)
    fn(data)
    return data


def agent(d, name):
    return next(a for a in d["agents"] if a["name"] == name)


# ---------- Part 1: baseline fixtures -----------------------------------------------------

def test_hardened_project_passes_every_check_and_the_gate():
    report = fc.review(copy.deepcopy(HARDENED))
    assert open_ids(HARDENED) == set()
    assert report.gate_pass


def test_vulnerable_project_fails_all_thirteen_checks():
    report = fc.review(copy.deepcopy(VULNERABLE))
    assert open_ids(VULNERABLE) == set(fc.CHECKS_BY_ID)
    assert report.open_counts() == {"critical": 1, "high": 7, "medium": 4, "low": 1}
    assert not report.gate_pass


# ---------- Part 2: one broken setting -> one failing check --------------------------------

MUTATIONS = [
    ("FDRY-01", lambda d: d["resource"].update(local_auth_disabled=False)),
    ("FDRY-02", lambda d: agent(d, "triage-hosted").update(kind="workflow")),
    ("FDRY-03", lambda d: agent(d, "triage-hosted").update(identity="shared_project_identity")),
    ("FDRY-04", lambda d: agent(d, "ops-assistant")["tools"][0].update(require_approval="never")),
    ("FDRY-05", lambda d: d["tool_governance"]["project_tool_controls"].update(default_action="allow")),
    ("FDRY-06", lambda d: d["connections"][0].update(auth="api_key")),
    ("FDRY-07", lambda d: agent(d, "ops-assistant")["controls"].pop(2)),
    ("FDRY-08", lambda d: d["tracing"].update(app_insights_connected=False)),
    ("FDRY-09", lambda d: agent(d, "ops-assistant")["memory"].update(scope="all-users")),
    ("FDRY-10", lambda d: agent(d, "ops-assistant").update(last_red_team="2026-06-01")),
    ("FDRY-11", lambda d: agent(d, "triage-hosted").update(env_secrets=["SEARCH_ADMIN_KEY"])),
    ("FDRY-12", lambda d: d["model_deployments"][1].update(model_subset=[])),
    ("FDRY-13", lambda d: d["cost_controls"].pop(0)),
]


@pytest.mark.parametrize("check_id,breaker", MUTATIONS, ids=[m[0] for m in MUTATIONS])
def test_breaking_one_setting_fails_exactly_its_check(check_id, breaker):
    assert open_ids(mutate(breaker)) == {check_id}


# ---------- Part 3: traps and fail-closed ---------------------------------------------------

def test_empty_allowed_tools_means_every_tool_not_zero_tools():
    data = mutate(lambda d: agent(d, "triage-hosted")["tools"][0].update(allowed_tools=[]))
    reasons = fc.review(data).by_id("FDRY-04").reasons
    assert any("exposes EVERY tool" in r for r in reasons)
    assert fc.review(data).by_id("FDRY-04").check.severity == "critical"


def test_toolbox_does_not_enforce_require_approval_so_the_runtime_must():
    data = mutate(lambda d: agent(d, "ops-assistant")["tools"][0].update(runtime_enforces_approval=False))
    reasons = fc.review(data).by_id("FDRY-04").reasons
    assert reasons == ["ops-assistant -> https://mcp.example.com/tickets: reached through a toolbox, which "
                       "does not enforce require_approval; the agent runtime must"]


def test_mcp_approved_by_type_defeats_the_endpoint_allow_list():
    data = mutate(lambda d: d["tool_governance"]["approved_tools_policy"]["approved_tool_types"].append("mcp"))
    assert open_ids(data) == {"FDRY-05"}


def test_audit_policy_is_acceptable_only_outside_production():
    breaker = lambda d: d["tool_governance"]["approved_tools_policy"].update(effect="audit")  # noqa: E731
    assert open_ids(mutate(breaker)) == {"FDRY-05"}
    nonprod = mutate(lambda d: (breaker(d), d.update(environment="nonprod")))
    assert "FDRY-05" not in open_ids(nonprod)


def test_workflow_agent_message_changes_after_the_retirement_date():
    before = mutate(lambda d: (agent(d, "triage-hosted").update(kind="workflow"), d.update(as_of="2026-11-15")))
    after = mutate(lambda d: agent(d, "triage-hosted").update(kind="workflow"))
    assert "preview, retiring" in fc.review(before).by_id("FDRY-02").reasons[0]
    assert "retired on 2026-12-01" in fc.review(after).by_id("FDRY-02").reasons[0]


def test_full_content_recording_is_fine_only_when_access_is_restricted():
    ok = mutate(lambda d: d["tracing"].update(content_recording="full"))
    assert "FDRY-08" not in open_ids(ok)
    bad = mutate(lambda d: d["tracing"].update(content_recording="full", sensitive_content_restricted=False))
    assert open_ids(bad) == {"FDRY-08"}


def test_key_connection_with_a_recorded_exception_is_accepted():
    # conn-legacy-cmdb in the hardened file uses a custom key with a risk-register exception.
    assert HARDENED["connections"][2]["auth"] == "custom_key"
    data = mutate(lambda d: d["connections"][2].update(exception=""))
    assert open_ids(data) == {"FDRY-06"}


def test_medium_and_low_findings_alone_do_not_block_the_gate():
    data = mutate(lambda d: (d["connections"][0].update(auth="api_key"), d["cost_controls"].pop(0)))
    report = fc.review(data)
    assert open_ids(data) == {"FDRY-06", "FDRY-13"}
    assert report.gate_pass


def test_missing_section_is_no_evidence_and_blocks_the_gate():
    data = mutate(lambda d: d.pop("tracing"))
    report = fc.review(data)
    assert report.by_id("FDRY-08").status == "NO_EVIDENCE"
    assert not report.gate_pass


def test_unknown_key_typo_is_rejected_not_passed():
    data = mutate(lambda d: agent(d, "ops-assistant")["tools"][0].update(require_aproval="always"))
    with pytest.raises(fc.InvalidExport) as exc:
        fc.review(data)
    assert "agents.0.tools.0.require_aproval: unknown key (typo?)" in exc.value.problems


def test_bad_environment_value_is_rejected():
    with pytest.raises(fc.InvalidExport):
        fc.review(mutate(lambda d: d.update(environment="production")))


def _run_cli(data):
    fd, path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = fc.main([path])
        return code, buf.getvalue()
    finally:
        os.remove(path)


def test_cli_exit_codes_pass_fail_invalid():
    assert _run_cli(HARDENED)[0] == 0
    code, out = _run_cli(VULNERABLE)
    assert code == 1 and "GATE: FAIL" in out and "FDRY-04" in out
    code, out = _run_cli(mutate(lambda d: d.update(projectt="x")))
    assert code == 2 and "INVALID export" in out
