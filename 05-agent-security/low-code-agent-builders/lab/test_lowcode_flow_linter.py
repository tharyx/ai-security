"""Tests: a linter for citizen-built low-code / no-code agent flows (LC-01 to LC-12).

Run from the repository root:
    python -m pytest 05-agent-security/low-code-agent-builders -v
"""

import copy
import json
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

fl = load_lab_module(__file__, "flow_linter")
FIX = Path(__file__).resolve().parent / "fixtures"
HOSTS = ("corp.example",)
PKGS = ("n8n-nodes-community-pdf",)


def flow(name):
    return json.loads((FIX / f"{name}.json").read_text(encoding="utf-8"))


def lint(f):
    return fl.lint(f, HOSTS, PKGS)


def rules(findings):
    return {x.rule for x in findings}


# ---------------- the four fixtures

def test_vulnerable_invoice_agent_trips_all_twelve_rules():
    found = rules(lint(flow("vulnerable_invoice_agent")))
    assert found == {f"LC-{i:02d}" for i in range(1, 13)}


def test_vulnerable_flows_are_blocked_and_hardened_flows_publish():
    assert not fl.gate(lint(flow("vulnerable_invoice_agent")))
    assert not fl.gate(lint(flow("vulnerable_sales_digest")))
    assert fl.gate(lint(flow("hardened_invoice_agent")))
    assert fl.gate(lint(flow("hardened_sales_digest")))


@pytest.mark.parametrize("name", ["hardened_invoice_agent", "hardened_sales_digest"])
def test_hardened_flows_have_no_findings_at_all(name):
    assert lint(flow(name)) == []


def test_findings_are_sorted_most_severe_first():
    sev = [fl.SEVERITY_ORDER[x.severity] for x in lint(flow("vulnerable_invoice_agent"))]
    assert sev == sorted(sev, reverse=True)


def test_every_finding_maps_to_a_citizen_development_top_10_item():
    for x in lint(flow("vulnerable_invoice_agent")) + lint(flow("vulnerable_sales_digest")):
        assert x.cd_sec.startswith("CD-SEC-")


# ---------------- LC-01 webhook without auth

def test_lc01_header_auth_fixes_the_webhook():
    f = flow("vulnerable_invoice_agent")
    f["trigger"]["auth"] = "header"
    assert "LC-01" not in rules(lint(f))


def test_lc01_schedule_trigger_needs_no_auth():
    assert "LC-01" not in rules(lint(flow("vulnerable_sales_digest")))


# ---------------- LC-02 code node = RCE

def test_lc02_command_node_is_critical():
    f = flow("hardened_sales_digest")
    f["nodes"].append({"id": "n-cmd", "type": "execute_command", "command": "echo hi"})
    hit = [x for x in lint(f) if x.rule == "LC-02"]
    assert hit and hit[0].severity == "critical"


def test_lc02_plain_code_on_untrusted_webhook_input_is_high():
    f = flow("hardened_invoice_agent")
    f["nodes"].append({"id": "n-js", "type": "code", "code": "return items.map(i => i.json.total)"})
    f["edges"].append(["n-validate", "n-js"])
    hit = [x for x in lint(f) if x.rule == "LC-02"]
    assert hit[0].severity == "high"


@pytest.mark.parametrize("snippet", ["import subprocess", "os.system('x')", "eval(payload)",
                                     "new Function(body)", "require('fs')"])
def test_lc02_dangerous_apis_are_critical_even_when_reviewed(snippet):
    f = flow("hardened_sales_digest")
    f["nodes"][1]["code"] = snippet
    hit = [x for x in lint(f) if x.rule == "LC-02"]
    assert hit and hit[0].severity == "critical"


# ---------------- LC-03 maker credentials, LC-04 broad scopes

def test_lc03_personal_connection_in_private_flow_is_not_flagged():
    f = flow("vulnerable_sales_digest")
    f["shared_with"] = []
    assert "LC-03" not in rules(lint(f))


def test_lc04_readwrite_all_is_high_and_admin_is_medium():
    sev = {x.node: x.severity for x in lint(flow("vulnerable_invoice_agent")) if x.rule == "LC-04"}
    assert sev == {"c-sharepoint": "high"}
    sev2 = {x.node: x.severity for x in lint(flow("vulnerable_sales_digest")) if x.rule == "LC-04"}
    assert sev2 == {"c-crm": "medium"}


# ---------------- LC-05 exfiltration through connectors

def test_lc05_business_to_non_business_connector_mix_is_flagged():
    nodes = {x.node for x in lint(flow("vulnerable_sales_digest")) if x.rule == "LC-05"}
    assert nodes == {"n-send", "n-webhook"}


def test_lc05_allowlisted_host_is_not_an_exfil_path():
    f = flow("vulnerable_sales_digest")
    f["nodes"] = [n for n in f["nodes"] if n["id"] != "n-send"]
    f["edges"] = [e for e in f["edges"] if "n-send" not in e]
    f["nodes"][-1]["url"] = "https://hooks.corp.example/sales"
    assert "LC-05" not in rules(lint(f))


def test_lc05_lookalike_host_is_not_allowlisted():
    f = flow("hardened_invoice_agent")
    f["nodes"][3]["url"] = "https://ocr.corp.example.attacker.example/api"
    assert "LC-05" in rules(lint(f))


def test_lc05_only_flows_downstream_of_business_data():
    f = flow("hardened_sales_digest")
    f["nodes"].append({"id": "n-ping", "type": "http_request", "url": "https://status.vendor.example/ping"})
    f["edges"].append(["trigger", "n-ping"])   # runs in parallel, never sees CRM data
    assert "LC-05" not in rules(lint(f))


# ---------------- LC-06 AI agent step

def test_lc06_approval_step_clears_the_agent_finding():
    f = flow("vulnerable_invoice_agent")
    f["nodes"][1]["approval_required"] = True
    assert "LC-06" not in rules(lint(f))


def test_lc06_read_only_tools_are_fine_even_on_untrusted_input():
    f = flow("vulnerable_invoice_agent")
    f["nodes"][1]["tools"] = ["lookup_vendor", "summarise"]
    assert "LC-06" not in rules(lint(f))


# ---------------- LC-07 secrets, LC-08 TLS

def test_lc07_literal_secret_built_at_runtime_is_flagged():
    f = flow("hardened_invoice_agent")
    f["nodes"][3]["params"]["api_key"] = "-".join(["demo", "key", "value", "0000"])
    assert "LC-07" in rules(lint(f))


@pytest.mark.parametrize("ref", ["{{ $credentials.ocrApi }}", "vault:kv/ocr", "keyvault:ocr-key"])
def test_lc07_credential_store_references_are_accepted(ref):
    f = flow("hardened_invoice_agent")
    f["nodes"][3]["params"]["api_key"] = ref
    assert "LC-07" not in rules(lint(f))


# ---------------- LC-09 change control, LC-10 logging, LC-11 owner, LC-12 packages

def test_lc09_self_approval_is_a_separate_finding():
    msgs = [x.message for x in lint(flow("vulnerable_sales_digest")) if x.rule == "LC-09"]
    assert any("approved their own change" in m for m in msgs)


def test_lc09_and_lc10_do_not_apply_to_a_dev_environment_except_logging_off():
    f = copy.deepcopy(flow("vulnerable_sales_digest"))
    f["environment"] = "dev"
    assert {"LC-09", "LC-10"}.isdisjoint(rules(lint(f)))
    f["logging"]["execution_history"] = "none"
    assert "LC-10" in rules(lint(f))


def test_lc11_orphaned_owner():
    f = flow("hardened_sales_digest")
    f["owner_status"] = "disabled"
    assert [x.severity for x in lint(f) if x.rule == "LC-11"] == ["high"]


def test_lc12_unapproved_package_is_medium():
    f = flow("hardened_invoice_agent")
    f["nodes"][-1]["package"] = "n8n-nodes-unknown-helper"
    assert [x.severity for x in lint(f) if x.rule == "LC-12"] == ["medium"]
