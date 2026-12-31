"""Tests: declarative agent rules DA-01 to DA-08 (Microsoft 365 Copilot Agent Builder style).

Run from the repository root:
    python -m pytest 05-agent-security/low-code-agent-builders -v
"""

import json
from pathlib import Path

from aisec_lab import load_lab_module

fl = load_lab_module(__file__, "flow_linter")
FIX = Path(__file__).resolve().parent / "fixtures"


def bundle(name):
    return json.loads((FIX / f"{name}.json").read_text(encoding="utf-8"))


def hits(b, rule):
    return [x for x in fl.lint_declarative_agent(b) if x.rule == rule]


def test_vulnerable_agent_trips_all_eight_rules_and_is_blocked():
    found = fl.lint_declarative_agent(bundle("vulnerable_questionnaire_agent"))
    assert {x.rule for x in found} == {f"DA-{i:02d}" for i in range(1, 9)}
    assert not fl.gate(found)


def test_hardened_agent_has_no_findings_and_publishes():
    found = fl.lint_declarative_agent(bundle("hardened_questionnaire_agent"))
    assert found == []
    assert fl.gate(found)


def test_every_da_finding_maps_to_a_citizen_development_item():
    for x in fl.lint_declarative_agent(bundle("vulnerable_questionnaire_agent")):
        assert x.cd_sec.startswith("CD-SEC-")


def test_da01_single_owner_and_group_owner():
    b = bundle("hardened_questionnaire_agent")
    b["governance"]["owners"][1]["status"] = "left"
    assert [x.severity for x in hits(b, "DA-01")] == ["high"]
    b["governance"]["owners"].append({"id": "group:grc@corp.example", "kind": "group"})
    assert {x.severity for x in hits(b, "DA-01")} == {"high", "medium"}


def test_da02_org_wide_sharing_is_high_with_confidential_knowledge_and_medium_without():
    b = bundle("hardened_questionnaire_agent")
    b["governance"]["sharing"]["org_wide_chat"] = True
    assert [x.severity for x in hits(b, "DA-02")] == ["high"]
    for k in b["governance"]["knowledge"]:
        k["label"] = "General"
    assert [x.severity for x in hits(b, "DA-02")] == ["medium"]


def test_da03_draft_superseded_and_unversioned_knowledge():
    sev = {x.node: x.severity for x in hits(bundle("vulnerable_questionnaire_agent"), "DA-03")}
    assert sev["K-02"] == "high" and sev["K-03"] == "high"
    assert sev["K-04"] == "medium"          # approved but no version
    assert sev["K-05"] == "medium"          # "Copy of ..." marked approved
    assert "K-01" not in sev


def test_da03_unscoped_sharepoint_grounds_on_everything():
    b = bundle("hardened_questionnaire_agent")
    b["manifest"]["capabilities"][0].pop("items_by_url")
    assert [x.node for x in hits(b, "DA-03")] == ["OneDriveAndSharePoint"]


def test_da04_instruction_limit_and_near_limit_warning():
    b = bundle("hardened_questionnaire_agent")
    b["manifest"]["instructions"] = "x" * 8001
    assert [x.severity for x in hits(b, "DA-04")] == ["high"]
    b["manifest"]["instructions"] = "x" * 8000
    assert [x.severity for x in hits(b, "DA-04")] == ["low"]
    b["manifest"]["instructions"] = "x" * 5999
    assert hits(b, "DA-04") == []


def test_da04_too_many_skills():
    b = bundle("hardened_questionnaire_agent")
    b["manifest"]["agent_skills"] = [{"folder": f"./skills/s{i}"} for i in range(9)]
    assert any(x.node == "agent_skills" for x in hits(b, "DA-04"))


def test_da05_write_without_confirmation_and_lying_read_only_tool():
    b = bundle("hardened_questionnaire_agent")
    assert hits(b, "DA-05") == []           # POST with confirmation kept on is fine
    b["plugins"]["crm-plugin.json"]["operations"][1]["x-openai-isConsequential"] = False
    assert len(hits(b, "DA-05")) == 1
    b = bundle("hardened_questionnaire_agent")
    b["manifest"]["actions"].append({"id": "mcp", "file": "m.json"})
    b["plugins"]["m.json"] = {"kind": "mcp", "tools": [{"name": "delete_record", "annotations": {"readOnlyHint": True}},
                                                       {"name": "get_record", "annotations": {"readOnlyHint": True}}]}
    assert [x.message.split()[2] for x in hits(b, "DA-05")] == ["delete_record"]


def test_da05_email_actions_needs_a_recorded_approval():
    b = bundle("hardened_questionnaire_agent")
    b["manifest"]["capabilities"].append({"name": "EmailActions"})
    assert len(hits(b, "DA-05")) == 1
    b["governance"]["approved_write_capabilities"] = ["EmailActions"]
    assert hits(b, "DA-05") == []


def test_da06_red_team_needs_enough_prompts_and_injection_cases():
    b = bundle("hardened_questionnaire_agent")
    b["governance"]["red_team"]["includes_injection"] = False
    assert [x.severity for x in hits(b, "DA-06")] == ["high"]      # shared, so high
    b["governance"]["sharing"]["direct"] = []
    assert [x.severity for x in hits(b, "DA-06")] == ["medium"]    # private draft


def test_da07_card_needs_both_halves():
    b = bundle("hardened_questionnaire_agent")
    b["governance"]["card"]["does_not"] = []
    assert len(hits(b, "DA-07")) == 1


def test_da08_skill_escaping_the_package_and_unreviewed_scripts():
    b = bundle("hardened_questionnaire_agent")
    b["manifest"]["agent_skills"].append({"folder": "../shared/skills/helper"})
    assert [x.severity for x in hits(b, "DA-08")] == ["high"]
    b = bundle("hardened_questionnaire_agent")
    b["governance"]["skills"][1]["reviewed_by"] = None
    assert [x.severity for x in hits(b, "DA-08")] == ["high"]      # it has scripts
    b["governance"]["skills"][1]["has_scripts"] = False
    assert [x.severity for x in hits(b, "DA-08")] == ["medium"]
