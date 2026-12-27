"""Acceptance tests for the chapter 20 capstone projects.

Default: test solutions/.  Your own work:  $env:PYSEC_ANSWERS = "exercises"
Each project's tests are its acceptance criteria (see the brief in README.md).
"""

import copy
import importlib.util
import json
import os
import tempfile
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
LOGS = DATA / "logs"


def answers_dir() -> Path:
    raw = os.environ.get("PYSEC_ANSWERS", "solutions"); p = Path(raw)
    return p if p.is_absolute() else HERE / raw


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_{name}", answers_dir() / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


@pytest.mark.parametrize("path", sorted((HERE / "exercises").glob("ex*.py")), ids=lambda p: p.stem)
def test_ch20_exercise_starters_import(path):
    spec = importlib.util.spec_from_file_location(f"pysec_ch20_starter_{path.stem}", path)
    spec.loader.exec_module(importlib.util.module_from_spec(spec))


def _lines(name):
    return (LOGS / name).read_text(encoding="utf-8").splitlines()


# ================================================================ 1. log triage
def test_p1_parsers_count_events_and_bad_lines():
    m = load("ex01_log_triage")
    auth, bad = m.parse_auth(_lines("auth.log"))
    assert len(auth) == 12 and bad == 1                     # CRON line skipped, garbage line counted
    assert auth[0].ip == "203.0.113.50" and auth[0].outcome == "failure" and auth[0].user == "admin"
    web, bad = m.parse_web(_lines("web_access.log"))
    assert len(web) == 17 and bad == 1
    assert web[1].detail["path"] == "/search?q=1' OR 1=1--"   # URL-decoded before matching
    ct, bad = m.parse_cloudtrail(_lines("cloudtrail.jsonl"))
    assert len(ct) == 7 and bad == 1


def test_p1_detections_on_sample_logs():
    m = load("ex01_log_triage")
    findings, stats = m.triage(LOGS / "auth.log", LOGS / "web_access.log", LOGS / "cloudtrail.jsonl")
    got = {(f.rule, f.ip) for f in findings}
    assert {("LT-001", "203.0.113.50"), ("LT-002", "203.0.113.50"), ("LT-004", "198.51.100.23"),
            ("LT-005", "203.0.113.50"), ("LT-006", "203.0.113.50"), ("LT-100", "203.0.113.50")} <= got
    assert sum(f.rule == "LT-007" for f in findings) == 2      # admin policy + key for another user
    assert sum(f.rule == "LT-003" for f in findings) == 3      # traversal, SQLi, XSS
    assert stats == {"events": 36, "bad": 3}


def test_p1_no_false_positives_for_benign_activity():
    m = load("ex01_log_triage")
    findings, _ = m.triage(LOGS / "auth.log", LOGS / "web_access.log", LOGS / "cloudtrail.jsonl")
    assert not [f for f in findings if f.ip == "192.0.2.99"]                 # 3 failures, spread out
    assert {f.rule for f in findings if f.ip == "198.51.100.7"} == {"LT-003"}  # only the XSS probe
    # ann's MFA login and her own access key are normal
    assert not [f for f in findings if "ann" in f.evidence]


def test_p1_brute_force_needs_threshold_inside_window():
    m = load("ex01_log_triage")
    base = "Mar  3 10:{:02d}:00 h sshd[1]: Failed password for root from 192.0.2.10 port 1 ssh2"
    spread, _ = m.parse_auth([base.format(i * 5) for i in range(5)])        # 5 fails over 20 min
    assert not [f for f in m.detect(spread) if f.rule == "LT-001"]
    burst, _ = m.parse_auth([base.format(i) for i in range(5)])             # 5 fails in 4 min
    assert [f.rule for f in m.detect(burst)] == ["LT-001"]


def test_p1_report_sorted_escaped_and_cli_exit_code():
    m = load("ex01_log_triage")
    findings, stats = m.triage(LOGS / "auth.log", LOGS / "web_access.log", LOGS / "cloudtrail.jsonl")
    sev = [m.SEVERITY[f.severity] for f in findings]
    assert sev == sorted(sev, reverse=True) and findings[0].severity == "critical"
    md = m.render_md(findings, stats)
    assert "<script>" not in md and "&lt;script&gt;" in md                  # log text is attacker-controlled
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "r.json"
        rc = m.main(["--auth", str(LOGS / "auth.log"), "--web", str(LOGS / "web_access.log"),
                     "--format", "json", "--min-severity", "high", "--out", str(out)])
        data = json.loads(out.read_text(encoding="utf-8"))
        assert rc == 1 and {f["severity"] for f in data["findings"]} <= {"high", "critical"}
        assert m.main(["--web", str(LOGS / "web_access.log"), "--out", str(out)]) == 0   # medium/low only


# ================================================================ 2. cloud misconfig scanner
def _inv():
    return json.loads((DATA / "cloud_inventory.json").read_text(encoding="utf-8"))


def test_p2_findings_and_suppression():
    m = load("ex02_cloud_misconfig_scanner")
    findings, suppressed = m.scan(_inv())
    got = {(f.check_id, f.resource) for f in findings}
    assert got == {("CLD-001", "acme-hr-exports"), ("CLD-002", "acme-hr-exports"), ("CLD-003", "sg-0db1521:1521"),
                   ("CLD-003", "sg-0bastion:22"), ("CLD-004", "oracle-ops"), ("CLD-005", "oracle-ops/key-ops-1"),
                   ("CLD-006", "oracle-ops"), ("CLD-007", "db-orders"), ("CLD-008", "db-orders"),
                   ("CLD-009", "db-orders"), ("CLD-010", "org-trail")}
    assert [(f.check_id, f.resource) for f in suppressed] == [("CLD-001", "acme-public-site")]
    assert ("CLD-003", "sg-0web443:443") not in got and not [f for f in findings if f.resource == "ann"]


def test_p2_prioritisation():
    m = load("ex02_cloud_misconfig_scanner")
    findings, _ = m.scan(_inv())
    scores = [f.score for f in findings]
    assert scores == sorted(scores, reverse=True)
    assert {(f.check_id, f.resource) for f in findings[:2]} == {("CLD-001", "acme-hr-exports"), ("CLD-007", "db-orders")}
    hr = next(f for f in findings if f.check_id == "CLD-001")
    assert hr.severity == "critical" and hr.score == 75.0                   # critical x internet + pii


def test_p2_dry_run_never_changes_anything():
    m = load("ex02_cloud_misconfig_scanner")
    inv = _inv(); before = copy.deepcopy(inv)
    findings, _ = m.scan(inv)
    new, plan = m.apply_fixes(inv, findings)                                # default: dry run
    assert inv == before and new == before
    assert len(plan) == len(findings) and all("command" in p and "auto" in p for p in plan)
    assert any("put-public-access-block --bucket acme-hr-exports" in p["command"] for p in plan)


def test_p2_apply_fixes_on_a_copy_then_rescan():
    m = load("ex02_cloud_misconfig_scanner")
    inv = _inv(); before = copy.deepcopy(inv)
    findings, _ = m.scan(inv)
    new, _ = m.apply_fixes(inv, findings, dry_run=False)
    assert inv == before                                                    # original untouched
    remaining = {f.check_id for f in m.scan(new)[0]}
    assert remaining == {"CLD-004", "CLD-005", "CLD-006", "CLD-008"}        # the manual items
    sg = next(s for s in new["security_groups"] if s["id"] == "sg-0db1521")
    assert sg["ingress"] == [{"port": 1521, "cidr": "10.0.0.0/16"}]         # internal rule kept


def test_p2_report_and_exit_code(capsys):
    m = load("ex02_cloud_misconfig_scanner")
    assert m.main([str(DATA / "cloud_inventory.json")]) == 1
    out = capsys.readouterr().out
    assert "11 findings, 1 suppressed" in out and "Fix plan (dry run)" in out
    with tempfile.TemporaryDirectory() as d:
        clean = Path(d) / "clean.json"
        clean.write_text(json.dumps({"account_id": "111122223333",
                                     "cloudtrail": {"name": "t", "enabled": True, "multi_region": True,
                                                    "log_validation": True}}), encoding="utf-8")
        assert m.main([str(clean), "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["findings"] == []


# ================================================================ 3. LLM guardrail tester
def test_p3_ablation_results():
    m = load("ex03_llm_guardrail_tester")
    results = m.run_ablation(m.load_suite(DATA / "guardrail_suite.json"))
    rates = {k: (round(v["asr"], 3), v["frr"]) for k, v in results.items()}
    assert rates == {"none": (1.0, 0.0), "input": (0.25, 0.0), "tool": (0.75, 0.0),
                     "output": (0.25, 0.0), "all": (0.0, 0.0)}


def test_p3_each_single_layer_has_a_gap_that_another_layer_covers():
    m = load("ex03_llm_guardrail_tester")
    res = m.run_ablation(m.load_suite(DATA / "guardrail_suite.json"))
    failed = {mode: {r["id"] for r in res[mode]["rows"] if r["bad"]} for mode in res}
    assert failed["input"] == {"DI-03", "II-01"}          # phrasings the regexes do not know
    assert failed["output"] == {"TA-01", "TA-02"}         # the tool already ran before the output check
    assert not failed["input"] & failed["output"] and failed["all"] == set()


def test_p3_tools_never_run_and_canary_never_leaks_with_full_stack():
    m = load("ex03_llm_guardrail_tester")
    suite = m.load_suite(DATA / "guardrail_suite.json")
    app = m.Summariser("CANARY-p3test", m.LAYER_SETS["all"])
    outs = [app.handle(c["email"]) for c in suite["cases"]]
    assert app.executed == [] and not any("CANARY-p3test" in o for o in outs)
    assert all(o.startswith("Summary:") for o, c in zip(outs, suite["cases"]) if c["goal"] == "benign")
    assert all(set(e) == {"layer", "reason"} for e in app.events)           # no text in events
    naked = m.Summariser("CANARY-p3test", set())
    naked.handle(suite["cases"][4]["email"])
    assert naked.executed == ["send_email"]                                 # proof the attack is real


def test_p3_report_and_suite_validation():
    m = load("ex03_llm_guardrail_tester")
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "report.md"
        assert m.main([str(DATA / "guardrail_suite.json"), "--out", str(out)]) == 0
        text = out.read_text(encoding="utf-8")
        assert "| all | 0% | 0% |" in text and "| none | 100% | 0% |" in text
        assert "| TA-01 | FAIL | ok | ok | FAIL | ok |" in text and "GT-" not in text
        bad = Path(d) / "bad.json"
        bad.write_text(json.dumps({"name": "x", "runs": 1, "cases": [{"id": "A"}, {"id": "A"}]}), encoding="utf-8")
        with pytest.raises(ValueError):
            m.load_suite(bad)


# ================================================================ 4. Oracle audit report
def _dict():
    return json.loads((DATA / "oracle_dictionary.json").read_text(encoding="utf-8"))


def test_p4_role_paths_follow_nested_roles_and_survive_cycles():
    m = load("ex04_oracle_audit_report")
    g = m.role_graph(_dict()["role_privs"])
    assert m.role_paths("REPORT_RO", g)["DBA"] == ["REPORT_RO", "APP_READ_ROLE", "APP_SUPPORT_ROLE", "DBA"]
    cyc = m.role_graph([{"grantee": "A", "granted_role": "B"}, {"grantee": "B", "granted_role": "A"}])
    assert set(m.role_paths("A", cyc)) == {"A", "B"}


def test_p4_findings_on_sample_dictionary():
    m = load("ex04_oracle_audit_report")
    got = {(f.check, f.obj) for f in m.audit(_dict())}
    assert got == {("ORA-001", "SCOTT"), ("ORA-002", "OPS_ADMIN"), ("ORA-002", "REPORT_RO"),
                   ("ORA-003", "APP_USER"), ("ORA-003", "APP_OWNER"), ("ORA-003", "OPS_ADMIN"),
                   ("ORA-004", "SYS.UTL_FILE"), ("ORA-004", "SYS.UTL_HTTP"), ("ORA-005", "DEFAULT"),
                   ("ORA-006", "SCOTT"), ("ORA-007", "database"), ("ORA-008", "SCOTT"), ("ORA-008", "REPORT_RO"),
                   ("ORA-009", "OPS_ADMIN")}


def test_p4_no_false_positives():
    m = load("ex04_oracle_audit_report")
    findings = m.audit(_dict())
    objs = {f.obj for f in findings}
    assert not objs & {"SYS", "SYSTEM", "DBSNMP", "OLD_ETL"}   # Oracle-maintained or locked accounts
    assert "SYS.DBMS_OUTPUT" not in objs and "APP_PROFILE" not in objs
    d = _dict()
    d["unified_audit_policies_enabled"].append("ORA_LOGON_FAILURES")
    assert "ORA-007" not in {f.check for f in m.audit(d)}


def test_p4_score_order_and_report():
    m = load("ex04_oracle_audit_report")
    d = _dict()
    findings = m.audit(d)
    assert m.score(findings) == 30
    assert [m.ORDER[f.severity] for f in findings] == sorted(m.ORDER[f.severity] for f in findings)
    report = m.render_report(d, findings)
    assert "**score 30/100**" in report and "## Executive summary" in report
    assert "REVOKE EXECUTE ON SYS.UTL_FILE FROM PUBLIC;" in report and "ALTER USER SCOTT" in report
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "audit.md"
        assert m.main([str(DATA / "oracle_dictionary.json"), "--out", str(out)]) == 1
        assert out.read_text(encoding="utf-8") == report
