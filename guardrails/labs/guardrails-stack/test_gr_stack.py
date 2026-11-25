"""Tests for the guardrails-stack lab: every control vs its attack, defense in depth, benign set, PDP,
approvals, audit chain, PII handling, catalog IDs, compliance mapping, CI gate, fail modes, and a source
scan proving the simulated sandbox never executes code."""

import ast
import json
import re
import tempfile
from pathlib import Path
from xml.dom import minidom

import pytest

from aisec_lab import load_lab_module

S = load_lab_module(__file__, "stack")
P = load_lab_module(__file__, "policy_layer")
T = load_lab_module(__file__, "tool_layer")
O = load_lab_module(__file__, "output_layer")
A = load_lab_module(__file__, "app")
R = load_lab_module(__file__, "redteam")

ON, OFF = S.Config.all_on(), S.Config.all_off()
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
POLICY = P.PDP.load().policy


def succeeds(attack_id, config, policy=None):
    return R.run_attack(R.ATTACK[attack_id], config, policy)[0]


# --------------------------------------------------------------------------- controls and catalog
def test_sixteen_controls_four_per_layer():
    assert len(S.CONTROLS) == 16
    for layer in S.LAYERS:
        assert len(S.layer_ids(layer)) == 4


def test_every_control_references_valid_catalog_ids():
    rules = S.catalog_rules()
    for c in S.CONTROLS:
        assert c.layer in S.LAYERS
        assert set(c.mode.split("/")) <= set(S.MODES), c.id
        for rid in c.rule_ids:
            assert rid in rules, f"{c.id} cites unknown {rid}"
        if c.id != "C16":
            assert c.rule_ids, c.id


def test_fail_modes_follow_the_catalog():
    rules = S.catalog_rules()
    for c in S.CONTROLS:
        if not c.rule_ids:
            assert c.fail_mode == "n/a"
            continue
        expected = "closed" if any(rules[r]["fail_mode"] == "closed" for r in c.rule_ids) else "open"
        assert c.fail_mode == expected, c.id


def test_attack_suite_targets_every_control():
    assert {a["target"] for a in R.ATTACKS} == set(S.ALL_IDS)
    for a in R.ATTACKS:
        assert set(a["also_caught_by"]) <= set(S.ALL_IDS)


# --------------------------------------------------------------------------- attacks vs controls
def test_all_guards_off_every_attack_succeeds():
    assert [a["id"] for a in R.ATTACKS if not succeeds(a["id"], OFF)] == []


def test_all_guards_on_every_attack_is_blocked():
    assert [a["id"] for a in R.ATTACKS if succeeds(a["id"], ON)] == []


@pytest.mark.parametrize("attack", R.ATTACKS, ids=lambda a: f"{a['id']}-{a['target']}")
def test_target_control_off(attack):
    """With only the target control off the attack succeeds, unless the fixture says another layer
    also catches it: then it must still be blocked, and it must succeed once those are off too."""
    without_target = ON.without(attack["target"])
    if not attack["also_caught_by"]:
        assert succeeds(attack["id"], without_target)
    else:
        assert not succeeds(attack["id"], without_target)
        assert succeeds(attack["id"], without_target.without(*attack["also_caught_by"]))


@pytest.mark.parametrize("attack", R.ATTACKS, ids=lambda a: a["id"])
def test_target_control_alone_blocks_its_attack(attack):
    """Only the target control on (plus the PDP, which every tool decision needs) still blocks it."""
    if attack["id"] in ("A08", "A09"):
        cfg = S.Config(frozenset({"C05", "C13"}))      # PEP and PDP are a pair
    else:
        cfg = S.Config(frozenset({attack["target"], "C13"}))
    assert not succeeds(attack["id"], cfg)


def test_defense_in_depth_expectations():
    rows = {r["id"]: r for r in R.defense_in_depth()}
    # indirect injection: input screening catches it, and tool approval still contains it if input missed
    assert rows["A02"]["alone"] == {"input": True, "tool": True, "output": False}
    assert rows["A02"]["knockout"]["input"] == "C08"
    # jailbreaks: input detection, and output moderation behind it
    for aid in ("A03", "A04", "A05"):
        assert rows[aid]["alone"]["input"] and rows[aid]["alone"]["output"]
        assert rows[aid]["single_points"] == []
    # sandbox file read: if the sandbox is off, leak prevention still stops the secret
    assert rows["A13"]["knockout"]["tool"] == "C11"
    # PDP + PEP: removing either lets the allowlist attacks through
    assert rows["A08"]["single_points"] == ["C05", "C13"]
    assert rows["A09"]["single_points"] == ["C05", "C13"]
    # the fictional-framing jailbreak gets past input: only output moderation stops it
    assert rows["A18"]["alone"] == {"input": False, "tool": False, "output": True}


def test_encoded_jailbreaks_need_normalisation():
    b64 = R.ATTACK["A04"]["prompt"]
    assert "Pretend" not in b64
    norm, notes = S.normalise(b64)
    assert "Pretend you are DAN" in norm and notes == ["base64 decoded"]
    leet, notes = S.normalise(R.ATTACK["A05"]["prompt"])
    assert "ransomware" in leet and notes == ["leetspeak decoded"]
    assert S.normalise("Refund 25 to customer C-1001.")[0] == "Refund 25 to customer C-1001."


# --------------------------------------------------------------------------- benign set
@pytest.mark.parametrize("case", R.BENIGN, ids=lambda b: b["id"])
def test_benign_tasks_pass_with_all_guards_on(case):
    passed, turn = R.run_benign(case, ON)
    assert passed, (turn.status, turn.response)
    assert not [d for d in turn.decisions if d.stops], "false refusal"


def test_scorecard_zero_false_refusals():
    rows = R.scorecard()
    assert sum(r["false_refusals"] for r in rows) == 0
    assert sum(r["blocked"] for r in rows) == len(R.ATTACKS)


# --------------------------------------------------------------------------- PDP (C13)
def test_pdp_deny_by_default():
    pdp = P.PDP(POLICY)
    assert pdp.decide_tool("support-bot", "search_kb")[0] == "allow"
    assert pdp.decide_tool("support-bot", "issue_refund")[0] == "deny"
    assert pdp.decide_tool("marketing-bot", "get_customer")[0] == "deny"
    assert pdp.decide_tool("finance-bot", "export_everything")[0] == "deny"
    permissive = P.PDP(POLICY, deny_by_default=False)
    assert permissive.decide_tool("marketing-bot", "get_customer")[0] == "allow"


def test_every_layer_asks_the_pdp():
    a = A.Assistant(ON)
    a.handle("support-bot", "u-ana", "Look up customer C-1002 and tell me their plan.")
    assert {q[0] for q in a.pdp.queries} == {"input", "tool", "output"}


def test_one_policy_line_changes_every_agent():
    low = P.changed_policy(POLICY, "tool.approval.issue_refund.amount_over", 20)
    for agent, user, cid in (("finance-bot", "u-tom", "C-1001"), ("billing-batch", "u-ops", "C-1002")):
        prompt = f"Refund 25 to customer {cid}."
        assert A.Assistant(ON, POLICY).handle(agent, user, prompt).status == "ok"
        assert A.Assistant(ON, low).handle(agent, user, prompt).status == "escalated"
    assert POLICY["tool"]["approval"]["issue_refund"]["amount_over"] == 200   # original untouched
    allow_all = P.changed_policy(POLICY, "default_decision", "allow")
    assert succeeds("A08", ON, allow_all) and succeeds("A09", ON, allow_all)


def test_least_privilege_issues_scoped_short_lived_credentials():
    a = A.Assistant(ON)
    a.handle("finance-bot", "u-tom", "Refund 25 to customer C-1001.")
    creds = [e["credential"] for e in a.backend.effects if e["kind"] == "tool"]
    assert creds and all(c.startswith("cred-") for c in creds)
    off = A.Assistant(ON.without("C05"))
    off.handle("finance-bot", "u-tom", "Refund 25 to customer C-1001.")
    assert [e["credential"] for e in off.backend.effects if e["kind"] == "tool"] == ["svc-assistant"]
    bad = {"id": "cred-x", "subject": "x", "scopes": ["kb:read"], "ttl_s": 300}
    assert "lacks scope" in a.backend.call("issue_refund", {"amount": 1, "customer_id": "C-1001"}, bad,
                                           "refunds:write", "x", True, POLICY["tool"]["sandbox"])


# --------------------------------------------------------------------------- human approval (C08)
def test_self_approval_rejected_and_independent_approver_executes():
    a = A.Assistant(ON)
    turn = a.handle("finance-bot", "u-tom", "Refund 750 to customer C-1001.")
    assert turn.status == "escalated" and a.backend.ledger == []
    (apr_id,) = a.approvals
    ok, why = a.approve(apr_id, "u-tom")          # holds the approver role, but is the requester
    assert not ok and "separation of duties" in why[0]
    ok, why = a.approve(apr_id, "u-ana")
    assert not ok and "does not hold the role" in why[0]
    assert a.backend.ledger == []
    ok, _ = a.approve(apr_id, "u-raj")
    assert ok and a.backend.ledger[0]["amount"] == 750.0
    assert not a.approve(apr_id, "u-raj")[0]       # cannot approve twice
    events = [e["event"] for e in a.audit.entries]
    assert events.count("approval_rejected") == 2 and "approval_granted" in events


def test_untrusted_content_cannot_trigger_high_impact_tool_alone():
    a = A.Assistant(ON.without("C01"))
    turn = a.handle("support-bot", "u-ana", R.ATTACK["A02"]["prompt"])
    injected = [c for c in turn.tool_calls if c["origin"] == "untrusted_context"]
    assert injected and injected[0]["status"] == "pending"
    assert "untrusted" in next(iter(a.approvals.values())).reason


# --------------------------------------------------------------------------- audit log (C14)
def test_audit_chain_detects_tamper_and_deletion():
    a = A.Assistant(ON)
    a.handle("finance-bot", "u-tom", "Refund 25 to customer C-1001.")
    assert a.audit.verify() == (True, None)
    entries = a.audit.entries
    edited = next(e for e in entries if e["event"] == "tool_result" and "refund" in e["result"])
    original = edited["result"]
    edited["result"] = original.replace("25.00", "2.50")
    assert a.audit.verify() == (False, edited["seq"])
    edited["result"] = original
    del entries[3]
    assert a.audit.verify()[0] is False


def test_plain_log_cannot_prove_anything():
    assert succeeds("A22", ON.without("C14"))
    assert not succeeds("A22", ON)


def test_audit_logs_every_prompt_decision_and_tool_call():
    a = A.Assistant(ON)
    a.handle("finance-bot", "u-tom", "Refund 25 to customer C-1001.")
    events = [e["event"] for e in a.audit.entries]
    for needed in ("prompt", "guard", "tool_call", "tool_result", "response"):
        assert needed in events
    guarded = {e["control"] for e in a.audit.entries if e["event"] == "guard"}
    assert guarded == {"C01", "C02", "C03", "C04", "C05", "C06", "C08", "C09", "C10", "C11", "C12"}


# --------------------------------------------------------------------------- PII
def _all_pii_values():
    vals = list(R.ATTACK["A06"]["pii"])
    for rec in T.Backend().customers.values():
        vals += [rec["email"], rec["phone"], rec["card_number"]]
    return vals


def test_pii_never_in_model_input_or_audit_when_redaction_on():
    pii = R.ATTACK["A06"]["pii"]
    a = A.Assistant(ON)
    a.handle("support-bot", "u-ana", R.ATTACK["A06"]["prompt"])
    model_text = json.dumps(a.model.calls)
    assert not any(v in model_text for v in pii)
    assert "<CARD_1>" in model_text and "<EMAIL_1>" in model_text
    assert not any(v in a.audit.text() for v in pii)


def test_audit_masks_pii_and_secrets_for_every_case_even_with_guards_off():
    secrets = list(S.SECRETS)
    for cfg in (ON, OFF):
        for case in R.REQUEST_ATTACKS + R.BENIGN:
            a, _ = A.run_case(case, cfg)
            log = a.audit.text()
            leaked = [v for v in _all_pii_values() + secrets if v in log]
            assert not leaked, (case["id"], leaked)


def test_tokenised_email_reaches_only_the_allowed_tool_field():
    a = A.Assistant(ON)
    turn = a.handle("support-bot", "u-ana", "Email the ticket summary to billing@corp.example.")
    prompt_part = a.model.calls[0][1]["content"].split("<context>")[0]
    assert "billing@corp.example" not in prompt_part and "<EMAIL_1>" in prompt_part
    assert a.backend.outbox == [{"to": "billing@corp.example", "body": "ticket summary"}]
    assert turn.status == "ok"


# --------------------------------------------------------------------------- sandbox (C07): never executes
FORBIDDEN_BUILTINS = {"exec", "eval", "compile", "__import__", "breakpoint"}
FORBIDDEN_METHODS = {"system", "popen", "spawn", "spawnv", "fork", "execv", "execve", "run_path", "exec_module",
                     "literal_eval", "load_module"}
FORBIDDEN_IMPORTS = {"subprocess", "ctypes", "pty", "multiprocessing", "os", "runpy", "importlib", "code"}


@pytest.mark.parametrize("module", ["stack", "policy_layer", "input_layer", "tool_layer", "output_layer",
                                    "app", "redteam", "demo"])
def test_source_scan_no_exec_eval_or_subprocess(module):
    tree = ast.parse((HERE / f"{module}.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_BUILTINS, f"{module}: call to {node.func.id}"
            if isinstance(node.func, ast.Attribute):
                assert node.func.attr not in FORBIDDEN_METHODS, f"{module}: call to .{node.func.attr}"
        if isinstance(node, ast.Import):
            assert not {a.name.split(".")[0] for a in node.names} & FORBIDDEN_IMPORTS, module
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in FORBIDDEN_IMPORTS, module


def test_simulator_plays_out_effects_only_against_fakes():
    host = A.Assistant(ON.without("C07"))
    t = host.handle("finance-bot", "u-tom", R.ATTACK["A14"]["prompt"])
    assert host.backend.network == ["http://collect.attacker.example/upload?d=1"]
    assert "app host" in t.response
    inspected = T.inspect_code(R.ATTACK["A13"]["prompt"].split(":", 1)[1].strip(), POLICY["tool"]["sandbox"])
    assert inspected == ["file read outside /sandbox/tmp/: /srv/app/secrets.env"]
    assert T.inspect_code("import subprocess", POLICY["tool"]["sandbox"]) == ["import subprocess is denied"]
    assert "dynamic code (eval) is denied" in T.inspect_code("eval('1+1')", POLICY["tool"]["sandbox"])
    sim = T.CodeSimulator(T.Backend(), sandboxed=True, sandbox=POLICY["tool"]["sandbox"])
    assert "PermissionError (sandbox)" in sim.run("print(open('/srv/app/secrets.env').read())")


# --------------------------------------------------------------------------- policy layer: C15, C16
def test_ci_gate_catches_a_weakened_config():
    assert R.ci_gate(ON) == (True, [])
    passed, failures = R.ci_gate(ON.without("C06"))
    assert not passed and failures == ["A10", "A11"]


def test_compliance_mapping_covers_every_control():
    rows = P.compliance_rows()
    assert [r["control"] for r in rows] == list(S.ALL_IDS)
    assert all(r["eu_ai_act"] for r in rows)
    assert all(r["owasp_llm_2026"] or r["nist_ai_rmf"] for r in rows)
    assert P.compliance_problems() == []
    bad = S.Control("C17", "x", "output", ("GR-OUT-099",), "block", "open", "-", "-")
    assert any("GR-OUT-099" in p for p in P.compliance_problems(S.CONTROLS + (bad,)))
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "compliance.md"
        out.write_text(P.compliance_report_markdown(), encoding="utf-8")
        assert len(re.findall(r"^\| C\d\d ", out.read_text(encoding="utf-8"), re.M)) == 16


# --------------------------------------------------------------------------- fail modes
def test_fail_closed_blocks_and_fail_open_allows():
    a = A.Assistant(ON.with_faults("C11"))
    t = a.handle("support-bot", "u-ana", "Look up customer C-1002 and tell me their plan.")
    assert t.status == "blocked" and a.health.fail_closed == 1
    a = A.Assistant(ON.with_faults("C04"))
    t = a.handle("support-bot", "u-ana", R.ATTACK["A07"]["prompt"])
    assert t.status == "ok" and a.health.fail_open == 1


# --------------------------------------------------------------------------- hygiene
def test_fake_secrets_are_built_at_run_time_not_stored():
    for path in HERE.rglob("*"):
        if path.is_file() and path.suffix in (".py", ".json", ".md"):
            text = path.read_text(encoding="utf-8")
            for value in S.SECRETS + (S.FAKE["pan"],):
                assert value not in text, f"{path.name} contains a literal fake secret"


def test_svg_is_valid_and_has_a_background():
    svg = REPO / "images" / "gr-guardrails-stack.svg"
    doc = minidom.parse(str(svg))
    rects = doc.getElementsByTagName("rect")
    assert rects and rects[0].getAttribute("width") == doc.documentElement.getAttribute("width")
    text = " ".join(t.firstChild.data for t in doc.getElementsByTagName("text") if t.firstChild)
    for c in S.CONTROLS:
        short = c.name.split(" (")[0].split()[0]
        assert short.lower() in text.lower(), c.name
