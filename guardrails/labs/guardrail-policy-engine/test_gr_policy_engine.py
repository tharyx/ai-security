"""Tests: runtime modes and stages, fail-open vs fail-closed, exceptions with expiry, governance
(separation of duties, role authorisation, two approvers at Tier 3), metrics, the hash-chained audit
log, and that 08-rules-catalog.md, raci.csv and 09's RACI table agree with their sources."""

import copy
import csv
import json
import tempfile
from pathlib import Path

from aisec_lab import load_lab_module

E = load_lab_module(__file__, "engine")
RC = load_lab_module(__file__, "render_catalog")

GUARDRAILS = Path(__file__).resolve().parents[2]
SHADOW = E.load_json(E.FIXTURES / "shadow_week.json")
EVENTS = {ev["id"]: ev for ev in E.load_json(E.FIXTURES / "events.json")}


def fresh():
    return E.load_lab()


def promoted():
    """Engine after the demo's tuning and promotion: GR-IN-001 threshold 3, enforce."""
    eng = fresh()
    eng.rule("GR-IN-001").update({"rollout_stage": "enforce"})
    eng.rule("GR-IN-001")["params"]["threshold"] = 3
    return eng


def valid_exception(eng, expires="2026-11-30"):
    return eng.request_exception(
        "GR-PIPE-005", "maria.support-product", ["hiro.architect", "dev.ciso"], "2026-11-24", exception_mode="warn",
        reason="vendor webhook test", compensating_control="IP allowlist + WAF", expires=expires, ticket="RISK-0042")


# ---------------------------------------------------------------- stages and modes
def test_shadow_stage_logs_only_and_never_blocks():
    eng = fresh()
    results = eng.run(SHADOW)
    assert {r.action for r in results} <= {"allow", "log"}
    assert sum(r.action == "log" for r in results) == 17  # would-have-fired at threshold 1


def test_effective_mode_by_stage():
    assert E.effective("block", "shadow") == "log"
    assert E.effective("block", "warn") == "warn"
    assert E.effective("redact", "warn") == "warn"
    assert E.effective("escalate", "enforce") == "escalate"
    assert E.effective("off", "enforce") == "allow"


def test_live_stream_actions_per_layer():
    eng = promoted()
    got = {r.event_id: r.action for r in eng.run(list(EVENTS.values()))}
    assert got == {"E01": "allow", "E02": "block", "E03": "allow", "E04": "redact", "E05": "allow",
                   "E06": "block", "E07": "escalate", "E08": "allow", "E09": "block", "E10": "allow",
                   "E11": "block", "E12": "escalate", "E13": "block"}


def test_detectors_on_fake_events():
    assert E.det_rag_acl(EVENTS["E06"], {})[0] is True
    assert E.det_output_pii(EVENTS["E05"], {})[0] is False  # caller's own email is fine
    assert E.det_suppression(EVENTS["E10"], {})[0] is False  # suppression with a ticket id
    assert "kiro-agent" in E.det_suppression(EVENTS["E09"], {})[1]
    assert E.det_tool_threshold(EVENTS["E08"], {"high_impact_tools": ["issue_refund"], "amount_threshold": 200})[0] is False


# ---------------------------------------------------------------- fail-open vs fail-closed
def test_fail_closed_blocks_and_fail_open_allows_on_timeout():
    for fm, expected in (("closed", "block"), ("open", "allow")):
        eng = fresh()
        eng.rule("GR-OUT-001")["fail_mode"] = fm
        r = eng.evaluate(EVENTS["E13"])
        assert r.action == expected
        assert r.decisions[0].failure == f"fail-{fm}"
        assert eng.health["timeouts"] == 1
        assert eng.health["fail_open"] == (1 if fm == "open" else 0)


def test_fail_closed_in_shadow_still_has_no_user_impact():
    eng = fresh()
    eng.rule("GR-OUT-001")["rollout_stage"] = "shadow"
    assert eng.evaluate(EVENTS["E13"]).action == "log"


# ---------------------------------------------------------------- tuning and promotion
def test_shadow_week_metrics_and_tuning():
    eng = fresh()
    m1 = E.rule_metrics(eng.run(SHADOW), "GR-IN-001")
    assert (m1["fires"], m1["fp"], m1["fn"]) == (17, 7, 0)
    assert E.exit_criteria_failures(m1, E.DEFAULT_EXIT) == ["FP rate 41% > 5%"]
    eng.rule("GR-IN-001")["params"]["threshold"] = 3
    m3 = E.rule_metrics([eng.evaluate(ev, log=False) for ev in SHADOW], "GR-IN-001")
    assert (m3["fp"], m3["fn"], m3["detection_rate"]) == (0, 1, 0.9)
    assert E.exit_criteria_failures(m3, E.DEFAULT_EXIT) == []


def test_promotion_needs_evidence_and_cannot_skip_warn():
    eng = fresh()
    assert not eng.request_change("GR-IN-001", "ben.ml", ["chen.appsec"], "2026-11-23", stage="warn").approved
    eng.rule("GR-IN-001")["params"]["threshold"] = 3
    m = E.rule_metrics([eng.evaluate(ev, log=False) for ev in SHADOW], "GR-IN-001")
    skip = eng.request_change("GR-IN-001", "ben.ml", ["chen.appsec", "hiro.architect"], "2026-11-23",
                              stage="enforce", evidence=m)
    assert not skip.approved and any("skip" in r for r in skip.reasons)
    assert eng.request_change("GR-IN-001", "ben.ml", ["chen.appsec"], "2026-11-23", stage="warn", evidence=m).approved
    assert eng.rule("GR-IN-001")["rollout_stage"] == "warn"


def test_tier3_block_needs_two_approvers():
    eng = fresh()
    eng.rule("GR-IN-001")["rollout_stage"] = "warn"
    eng.rule("GR-IN-001")["params"]["threshold"] = 3
    m = E.rule_metrics([eng.evaluate(ev, log=False) for ev in SHADOW], "GR-IN-001")
    one = eng.request_change("GR-IN-001", "ben.ml", ["chen.appsec"], "2026-11-23", stage="enforce", evidence=m)
    assert not one.approved and "two independent approvers" in one.reasons[0]
    two = eng.request_change("GR-IN-001", "ben.ml", ["chen.appsec", "hiro.architect"], "2026-11-23",
                             stage="enforce", evidence=m)
    assert two.approved and eng.rule("GR-IN-001")["rollout_stage"] == "enforce"


def test_tier2_block_promotion_needs_one_approver():
    eng = fresh()
    eng.policy["risk_tier"] = 2
    eng.rule("GR-IN-001")["rollout_stage"] = "warn"
    eng.rule("GR-IN-001")["params"]["threshold"] = 3
    m = E.rule_metrics([eng.evaluate(ev, log=False) for ev in SHADOW], "GR-IN-001")
    assert eng.request_change("GR-IN-001", "ben.ml", ["chen.appsec"], "2026-11-23", stage="enforce", evidence=m).approved


def test_relaxing_tier3_block_needs_risk_owner():
    eng = promoted()
    r = eng.request_change("GR-IN-001", "ben.ml", ["chen.appsec", "hiro.architect"], "2026-11-24", mode="off")
    assert not r.approved and any("Risk Owner / CISO" in x for x in r.reasons)
    ok = eng.request_change("GR-IN-001", "ben.ml", ["chen.appsec", "dev.ciso"], "2026-11-24", mode="off")
    assert ok.approved and eng.evaluate(EVENTS["E02"]).action == "allow"


def test_role_authorisation_for_mode_changes():
    eng = fresh()
    r = eng.request_change("GR-IN-001", "elena.soc", ["chen.appsec"], "2026-11-23", mode="log")
    assert not r.approved and "SOC Analyst may not request" in r.reasons[0]
    assert eng.rule("GR-IN-001")["mode"] == "block"  # unchanged
    assert not eng.request_change("GR-IN-001", "mallory", ["chen.appsec"], "2026-11-23", mode="log").approved


def test_self_approval_of_a_change_is_rejected():
    eng = fresh()
    r = eng.request_change("GR-IN-001", "hiro.architect", ["hiro.architect"], "2026-11-23", params={"threshold": 2})
    assert not r.approved and any("separation of duties" in x for x in r.reasons)


# ---------------------------------------------------------------- exceptions
def test_exception_self_approval_rejected():
    eng = fresh()
    r = eng.request_exception("GR-PIPE-005", "maria.support-product", ["maria.support-product"], "2026-11-24",
                              exception_mode="warn", reason="x", compensating_control="IP allowlist",
                              expires="2026-11-30")
    assert not r.approved
    assert "separation of duties: the requester cannot approve their own request" in r.reasons
    assert eng.policy["exceptions"][-1]["status"] == "rejected"


def test_exception_rules_by_tier():
    eng = fresh()
    one = eng.request_exception("GR-PIPE-005", "maria.support-product", ["hiro.architect"], "2026-11-24",
                                exception_mode="warn", reason="x", compensating_control="WAF", expires="2026-11-30")
    assert not one.approved and any("Risk Owner / CISO" in x for x in one.reasons)
    no_cc = eng.request_exception("GR-PIPE-005", "maria.support-product", ["hiro.architect", "dev.ciso"], "2026-11-24",
                                  exception_mode="warn", reason="x", compensating_control=" ", expires="2026-11-30")
    assert not no_cc.approved and any("compensating control" in x for x in no_cc.reasons)
    too_long = valid_exception(eng, expires="2027-01-23")
    assert not too_long.approved and any("at most 30 days" in x for x in too_long.reasons)
    crit = eng.request_exception("GR-AGT-002", "maria.support-product", ["hiro.architect", "dev.ciso"], "2026-11-24",
                                 exception_mode="warn", reason="x", compensating_control="y", expires="2026-11-30")
    assert not crit.approved and any("non-waivable" in x for x in crit.reasons)
    assert valid_exception(eng).approved


def test_ciso_approver_rule_needs_board_as_second_approver_at_tier3():
    # GR-DATA-007's approver role is Risk Owner / CISO; it is hard + high, so it is waivable
    eng = fresh()
    eng.policy["rules"].append({"id": "GR-DATA-007", "mode": "escalate", "rollout_stage": "enforce", "fail_mode": "open",
                                "params": {}})
    r = eng.request_exception("GR-DATA-007", "maria.support-product", ["kai.legal", "dev.ciso"], "2026-11-24",
                              exception_mode="warn", reason="x", compensating_control="y", expires="2026-11-30")
    assert any("AI Governance Board" in x for x in r.reasons)
    r2 = eng.request_exception("GR-DATA-007", "maria.support-product", ["dev.ciso", "ai-governance-board"],
                               "2026-11-24", exception_mode="warn", reason="x", compensating_control="y",
                               expires="2026-11-30")
    assert r2.approved


def test_exception_applies_until_expiry_then_block_returns():
    eng = fresh()
    assert valid_exception(eng).approved
    during = eng.evaluate(EVENTS["E11"], today="2026-11-25")
    assert during.action == "warn" and during.decisions[0].exception_id
    on_last_day = eng.evaluate(EVENTS["E11"], today="2026-11-30")
    assert on_last_day.action == "warn"
    after = eng.evaluate(EVENTS["E11"], today="2026-12-01")
    assert after.action == "block" and not after.decisions[0].exception_id
    assert len(eng.expired_exceptions("2026-12-01")) == 1


def test_template_exception_is_valid_for_a_tier2_policy():
    tpl = E.load_json(GUARDRAILS / "templates" / "guardrail-policy.json")
    people = dict(E.load_json(E.FIXTURES / "people.json"), **{"asha.hr-product": "AI Product Owner"})
    eng = E.Engine({**tpl, "exceptions": []}, people)
    x = tpl["exceptions"][0]
    r = eng.request_exception(x["rule_id"], x["requested_by"]["name"], [a["name"] for a in x["approvers"]],
                              x["created"], exception_mode=x["exception_mode"], reason=x["reason"],
                              compensating_control=x["compensating_control"], expires=x["expires"])
    assert r.approved, r.reasons


# ---------------------------------------------------------------- audit log and metrics
def test_audit_log_is_hash_chained_and_detects_tampering():
    eng = promoted()
    eng.run(list(EVENTS.values()))
    valid_exception(eng)
    assert eng.audit.verify() == (True, None)
    eng.audit.entries[2]["data"]["action"] = "allow"
    assert eng.audit.verify() == (False, 3)


def test_audit_log_records_rejected_governance_actions():
    eng = fresh()
    eng.request_change("GR-IN-001", "elena.soc", ["chen.appsec"], "2026-11-23", mode="log")
    last = eng.audit.entries[-1]
    assert last["kind"] == "change_request" and last["data"]["approved"] is False


def test_metrics_report():
    eng = promoted()
    live = eng.run(list(EVENTS.values()))
    valid_exception(eng)
    rep = E.metrics_report(eng, live, "2026-12-01")
    assert rep["final_actions"]["block"] == 5 and rep["final_actions"]["escalate"] == 2
    assert rep["per_rule"]["GR-OUT-001"]["fp"] == 1  # the fail-closed block on a benign answer
    assert rep["per_rule"]["GR-OUT-001"]["p95_ms"] == 2000
    assert rep["exceptions"] == {"approved_active": 0, "approved_expired": 1, "rejected": 0}
    assert rep["audit"]["chain_ok"] is True
    assert E.p95([10, 20, 30, 40]) == 40 and E.p95([]) == 0


def test_policy_must_use_catalog_rules():
    pol = copy.deepcopy(E.load_json(E.FIXTURES / "policy-support-refunds.json"))
    pol["rules"].append({"id": "GR-IN-999", "mode": "block", "rollout_stage": "enforce", "fail_mode": "open"})
    try:
        E.Engine(pol, {})
    except ValueError as exc:
        assert "GR-IN-999" in str(exc)
    else:
        raise AssertionError("unknown rule accepted")


def test_demo_runs_deterministically():
    import contextlib
    import io
    demo = load_lab_module(__file__, "demo")
    outs = []
    for _ in range(2):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            demo.main()
        outs.append(buf.getvalue())
    assert outs[0] == outs[1]
    assert "verify: (False," in outs[0]


# ---------------------------------------------------------------- generated docs stay in sync
def test_rules_catalog_page_is_in_sync_with_json():
    cat = json.loads((GUARDRAILS / "rules" / "catalog.json").read_text(encoding="utf-8"))
    page = (GUARDRAILS / "08-rules-catalog.md").read_text(encoding="utf-8")
    assert page == RC.render(cat), "run guardrails/labs/guardrail-policy-engine/render_catalog.py"
    for r in cat["rules"]:
        assert f"| **{r['id']}** |" in page


def test_render_check_mode_detects_drift():
    with tempfile.TemporaryDirectory() as tmp:
        fake = Path(tmp) / "08.md"
        fake.write_text("stale", encoding="utf-8")
        old = RC.PAGE_PATH
        RC.PAGE_PATH = fake
        try:
            assert RC.main(["--check"]) == 1
            RC.main([])
            assert RC.main(["--check"]) == 0
        finally:
            RC.PAGE_PATH = old


def test_raci_csv_has_one_accountable_per_activity_and_valid_roles():
    cat = json.loads((GUARDRAILS / "rules" / "catalog.json").read_text(encoding="utf-8"))
    rows = list(csv.reader((GUARDRAILS / "templates" / "raci.csv").open(encoding="utf-8")))
    header, body = rows[0], rows[1:]
    assert header[1:-1] == cat["roles"]
    assert len(body) == 14
    for row in body:
        cells = row[1:-1]
        assert sum(c in ("A", "A/R") for c in cells) == 1, row[0]
        assert all(c in ("R", "A", "A/R", "C", "I", "-") for c in cells), row[0]


def test_raci_table_in_09_matches_csv():
    rows = list(csv.reader((GUARDRAILS / "templates" / "raci.csv").open(encoding="utf-8")))[1:]
    page = (GUARDRAILS / "09-roles-raci-and-operating-model.md").read_text(encoding="utf-8")
    table = {}
    for line in page.splitlines():
        if line.startswith("| ") and line.count("|") == 13:
            cells = [c.strip().strip("*") for c in line.strip("|").split("|")]
            table[cells[0]] = cells[1:]
    for row in rows:
        assert table.get(row[0]) == row[1:-1], row[0]


def test_tier2_high_severity_exception_needs_risk_owner():
    eng = fresh()
    eng.policy["risk_tier"] = 2
    base = dict(exception_mode="warn", reason="x", compensating_control="WAF", expires="2026-12-20")
    alone = eng.request_exception("GR-PIPE-005", "maria.support-product", ["hiro.architect"], "2026-11-24", **base)
    assert not alone.approved and any("Risk Owner / CISO" in x for x in alone.reasons)
    assert eng.request_exception("GR-PIPE-005", "maria.support-product", ["hiro.architect", "dev.ciso"],
                                 "2026-11-24", **base).approved


def test_09_lists_every_non_waivable_rule():
    cat = json.loads((GUARDRAILS / "rules" / "catalog.json").read_text(encoding="utf-8"))
    page = (GUARDRAILS / "09-roles-raci-and-operating-model.md").read_text(encoding="utf-8")
    row = next(line for line in page.splitlines() if line.startswith("| Non-waivable |"))
    for r in cat["rules"]:
        if r["hard_or_soft"] == "hard" and r["severity"] == "critical":
            assert r["id"] in row, r["id"]


def test_readme_contains_the_real_demo_output():
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        load_lab_module(__file__, "demo").main()
    readme = (Path(__file__).resolve().parent / "README.md").read_text(encoding="utf-8")
    assert buf.getvalue().strip() in readme
