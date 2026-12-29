"""Tests: the 18-step enterprise AI build lifecycle, its gates, phase blocking and loop health."""

import copy
import datetime as dt
import io
import json
import os
import re
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

lc = load_lab_module(__file__, "lifecycle")

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
TODAY = dt.date(2026, 12, 29)


def day(days_ago):
    return (TODAY - dt.timedelta(days=days_ago)).isoformat()


def rec(step_id, days_ago=30, **fields):
    """A record that satisfies the step's must_have unless fields override it."""
    r = {"ref": f"FAKE {step_id} record", "date": day(days_ago)}
    r.update(lc.STEPS[step_id]["must_have"])
    r.update(fields)
    return r


def project(claimed="RUN", skip=(), live_failures=None, **overrides):
    """A FAKE project with one passing record for every step except those in `skip`."""
    ev = {sid: [rec(sid, 10 if lc.STEPS[sid]["fresh_days"] else 60)] for sid in lc.STEP_ORDER if sid not in skip}
    ev["LC-01"].append(rec("LC-01", 5))  # brief revised after the report: loop 18 -> 01 closed
    ev.update(overrides)
    lf = live_failures if live_failures is not None else [
        {"id": "LF-1", "seen": day(40), "test": {"ref": "case-1", "added": day(35)}}]
    return {"id": "fake-proj", "name": "FAKE project", "claimed_phase": claimed, "evidence": ev,
            "live_failures": lf}


# ---------------------------------------------------------------- the catalog


def test_catalog_has_4_phases_and_18_contiguous_steps():
    assert lc.PHASES == ["PLAN", "BUILD", "PROVE", "RUN"]
    assert [lc.STEPS[s]["n"] for s in lc.STEP_ORDER] == list(range(1, 19))
    assert lc.STEP_ORDER == [f"LC-{n:02d}" for n in range(1, 19)]
    assert {ph: [lc.STEPS[s]["n"] for s in lc.steps_in(ph)] for ph in lc.PHASES} == {
        "PLAN": [1, 2, 3, 4], "BUILD": [5, 6, 7, 8, 9], "PROVE": [10, 11, 12, 13], "RUN": [14, 15, 16, 17, 18]}


def test_every_step_has_every_field_filled():
    for sid, s in lc.STEPS.items():
        for key in ("does", "gate", "evidence", "if_skipped"):
            assert isinstance(s[key], str) and len(s[key]) > 40, (sid, key)
        assert 3 <= len(s["name"]) <= 34, sid
        assert s["tool_examples"] and s["repo_links"], sid
        for key in ("security_critical", "poc_often_skips", "model_box"):
            assert isinstance(s[key], bool), (sid, key)
        assert isinstance(s["must_have"], dict)
        assert s["fresh_days"] is None or s["fresh_days"] > 0


def _role_names():
    text = (REPO / "guardrails" / "09-roles-raci-and-operating-model.md").read_text(encoding="utf-8")
    section = text.split("## 1. Role cards", 1)[1].split("\n## ", 1)[0]
    return set(re.findall(r"^\| \*\*(.+?)\*\* \|", section, flags=re.M))


def test_owners_use_the_role_names_from_guardrails_09():
    roles = _role_names()
    assert len(roles) == 11
    assert {s["owner"] for s in lc.STEPS.values()} <= roles


def test_the_model_is_one_box_and_most_gates_are_security_critical():
    assert [s for s in lc.STEP_ORDER if lc.STEPS[s]["model_box"]] == ["LC-03"]
    critical = {s for s in lc.STEP_ORDER if lc.STEPS[s]["security_critical"]}
    assert len(critical) == 14
    assert {"LC-06", "LC-08", "LC-12", "LC-15", "LC-17"} <= critical
    assert {"LC-01", "LC-11", "LC-14", "LC-18"}.isdisjoint(critical)


def test_poc_skip_list_covers_the_fake_poc_and_the_classic_gaps():
    poc = {s for s in lc.STEP_ORDER if lc.STEPS[s]["poc_often_skips"]}
    assert {"LC-06", "LC-08", "LC-11", "LC-12", "LC-17"} <= poc
    assert "LC-03" not in poc  # every PoC picks a model: the one box nobody skips


def test_three_loops_with_the_right_ends():
    assert {(lp["from"], lp["to"]) for lp in lc.LOOPS.values()} == {
        ("LC-10", "LC-07"), ("LC-17", "LC-10"), ("LC-18", "LC-01")}
    for lp in lc.LOOPS.values():
        assert lp["from"] in lc.STEPS and lp["to"] in lc.STEPS and len(lp["proof"]) > 20


def _headings(md_text):
    fence = None
    for line in md_text.splitlines():
        m = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if m:
            run = m.group(1)
            if fence is None:
                fence = (run[0], len(run))
                continue
            if run[0] == fence[0] and len(run) >= fence[1] and not line.strip()[len(run):].strip():
                fence = None
                continue
        if fence is None:
            yield line


def _slugs(md_text):
    out, seen = set(), {}
    for line in _headings(md_text):
        m = re.match(r"^#{1,6}\s+(.*)", line)
        if not m:
            continue
        t = re.sub(r"<[^>]+>", "", m.group(1)).strip().lower()
        t = re.sub(r"[^\w\- ]", "", t).replace(" ", "-")
        n = seen.get(t, 0)
        seen[t] = n + 1
        out.add(t if n == 0 else f"{t}-{n}")
    return out




def test_every_repo_link_resolves_to_an_existing_file_and_anchor():
    problems = []
    for sid, s in lc.STEPS.items():
        for link in s["repo_links"]:
            path, _, anchor = link["path"].partition("#")
            target = REPO / path
            if not target.exists():
                problems.append(f"{sid}: missing {path}")
                continue
            if anchor and anchor not in _slugs(target.read_text(encoding="utf-8")):
                problems.append(f"{sid}: no anchor #{anchor} in {path}")
    assert problems == []


# ---------------------------------------------------------------- one gate


def test_no_records_means_missing():
    r = lc.check_step("LC-06", [], TODAY)
    assert (r["status"], r["reason"], r["latest"]) == ("missing", "no evidence", None)


def test_required_field_must_match_on_the_latest_record():
    bad = lc.check_step("LC-06", [rec("LC-06", result="fail")], TODAY)
    assert bad["status"] == "failing" and "result='fail'" in bad["reason"]
    absent = lc.check_step("LC-14", [{"ref": "FAKE deploy", "date": day(3)}], TODAY)
    assert absent["status"] == "failing" and "rollback_tested=None" in absent["reason"]


def test_latest_record_decides_not_the_best_one():
    fixed = lc.check_step("LC-12", [rec("LC-12", 20, result="fail"), rec("LC-12", 5)], TODAY)
    regressed = lc.check_step("LC-12", [rec("LC-12", 20), rec("LC-12", 5, result="fail")], TODAY)
    assert fixed["status"] == "pass" and regressed["status"] == "failing"


def test_future_dated_records_are_ignored_and_named():
    r = lc.check_step("LC-13", [rec("LC-13", -3)], TODAY)
    assert r["status"] == "missing" and "after today" in r["notes"][0]
    assert r["reason"] == "no evidence dated on or before today"


@pytest.mark.parametrize("step,days,status", [
    ("LC-16", 30, "pass"), ("LC-16", 31, "stale"), ("LC-18", 90, "pass"), ("LC-18", 91, "stale")])
def test_freshness_boundaries_for_monitoring_and_reporting(step, days, status):
    assert lc.check_step(step, [rec(step, days)], TODAY)["status"] == status


def test_steps_without_freshness_do_not_go_stale():
    assert lc.check_step("LC-03", [rec("LC-03", 400)], TODAY)["status"] == "pass"


# ---------------------------------------------------------------- phase blocking


def test_complete_project_is_ready():
    rep = lc.assess(project(), TODAY)
    assert rep["verdict"] == "READY" and rep["first_blocking"] is None
    assert rep["earned_phase"] == "RUN" and rep["loops_healthy"] and rep["warnings"] == []


def test_first_blocking_gate_is_the_lowest_step_number():
    rep = lc.assess(project(skip=("LC-12", "LC-08", "LC-16")), TODAY)
    assert rep["first_blocking"]["id"] == "LC-08"
    assert rep["earned_phase"] == "BUILD" and rep["verdict"] == "BLOCKED"


def test_cannot_be_in_run_with_prove_gaps():
    rep = lc.assess(project(skip=("LC-12",)), TODAY)
    assert rep["verdict"] == "BLOCKED" and rep["earned_phase"] == "PROVE"
    assert rep["phases"]["RUN"]["status"] == "complete"  # Run evidence exists, it just does not count yet
    assert rep["warnings"][0] == "claims RUN with 1 open gates in earlier phases (PROVE): LC-12"


def test_later_phases_are_not_due_for_a_project_that_claims_prove():
    p = project(claimed="PROVE", skip=("LC-12",) + tuple(lc.steps_in("RUN")), live_failures=[])
    p["evidence"]["LC-01"] = p["evidence"]["LC-01"][:1]
    rep = lc.assess(p, TODAY)
    assert rep["verdict"] == "GATES_OPEN" and rep["summary"] == "in PROVE; next gate LC-12 Guardrails block unsafe output"
    assert rep["phases"]["RUN"] == {"due": False, "status": "not due", "passed": [],
                                    "missing": lc.steps_in("RUN"), "failing": [], "stale": []}
    assert rep["warnings"] == ["security-critical gates open: LC-12"]


def test_claiming_an_earlier_phase_than_earned_is_not_blocked():
    rep = lc.assess(project(claimed="PLAN", skip=("LC-14",)), TODAY)
    assert rep["verdict"] == "GATES_OPEN" and rep["earned_phase"] == "RUN"


def test_stale_monitoring_blocks_a_run_project():
    p = project(**{"LC-16": [rec("LC-16", 45)]})
    rep = lc.assess(p, TODAY)
    assert rep["first_blocking"]["id"] == "LC-16" and rep["first_blocking"]["status"] == "stale"
    assert rep["verdict"] == "GATES_OPEN"  # it is in RUN, with a RUN gate open
    assert rep["phases"]["RUN"]["stale"] == ["LC-16"]


# ---------------------------------------------------------------- the FAKE fixtures


def test_poc_fixture_is_blocked_at_permission_aware_retrieval():
    rep = lc.assess(lc.load_project("kite-hr-poc"), TODAY)
    assert rep["verdict"] == "BLOCKED" and rep["claimed_phase"] == "RUN" and rep["earned_phase"] == "BUILD"
    assert rep["first_blocking"]["id"] == "LC-06" and rep["first_blocking"]["owner"] == "AI/ML Engineer"
    missing = [s for ph in lc.PHASES for s in rep["phases"][ph]["missing"]]
    assert missing == ["LC-06", "LC-08", "LC-11", "LC-12", "LC-17"]
    assert rep["phases"]["PROVE"]["failing"] == ["LC-10"]
    assert rep["phases"]["PLAN"]["status"] == "complete"


def test_poc_fixture_loops_are_broken_with_dates():
    rep = lc.assess(lc.load_project("kite-hr-poc"), TODAY)
    fr, lt, rb = (rep["loops"][k] for k in ("fix-and-retest", "live-failures-to-tests", "report-to-brief"))
    assert fr["failures"][0]["status"] == "pass after fail with no recorded fix"
    assert "threshold" in rep["gates"]["LC-10"]["reason"]
    assert lt["overdue"] == ["KITE-LF-1: seen 56 days ago, no test yet (limit 14)",
                             "KITE-LF-2: seen 27 days ago, no test yet (limit 14)"]
    assert rb["status"].startswith("open") and not rep["loops_healthy"]


def test_production_fixture_is_ready_with_healthy_loops():
    rep = lc.assess(lc.load_project("atlas-claims-assistant"), TODAY)
    assert rep["verdict"] == "READY" and rep["loops_healthy"] and rep["warnings"] == []
    lt = rep["loops"]["live-failures-to-tests"]
    assert (len(lt["converted"]), len(lt["pending"]), lt["total"]) == (2, 1, 3)
    assert rep["loops"]["fix-and-retest"]["failures"][0]["status"] == "fixed and retested"
    assert rep["loops"]["report-to-brief"]["status"] == "closed"


def test_production_fixture_judged_later_needs_fresh_monitoring_and_tests():
    rep = lc.assess(lc.load_project("atlas-claims-assistant"), "2027-02-15")
    assert rep["first_blocking"]["id"] == "LC-16" and rep["first_blocking"]["status"] == "stale"
    assert any("ATLAS-LF-3" in o for o in rep["loops"]["live-failures-to-tests"]["overdue"])


# ---------------------------------------------------------------- loop health


def test_fix_must_be_dated_between_the_failure_and_the_pass():
    ev = {"LC-10": [rec("LC-10", 20, result="fail"), rec("LC-10", 10)]}
    ok = lc.fix_and_retest(dict(ev, **{"LC-07": [rec("LC-07", 15)]}), TODAY)
    late = lc.fix_and_retest(dict(ev, **{"LC-07": [rec("LC-07", 5)]}), TODAY)
    assert ok["healthy"] and ok["failures"][0]["status"] == "fixed and retested"
    assert not late["healthy"] and late["unexplained"] == 1


def test_a_fix_on_the_day_of_the_failure_counts():
    ev = {"LC-10": [rec("LC-10", 20, result="fail"), rec("LC-10", 10)], "LC-06": [rec("LC-06", 20)]}
    assert lc.fix_and_retest(ev, TODAY)["healthy"]


def test_still_failing_eval_fails_the_gate_and_the_loop():
    p = project(**{"LC-10": [rec("LC-10", 20), rec("LC-10", 3, result="fail")]})
    rep = lc.assess(p, TODAY)
    assert rep["gates"]["LC-10"]["status"] == "failing"
    assert rep["loops"]["fix-and-retest"]["failures"][0]["status"] == "still failing"


def test_unexplained_pass_after_fail_turns_the_eval_gate_red():
    p = project(**{"LC-10": [rec("LC-10", 20, result="fail"), rec("LC-10", 10)],
                   "LC-07": [rec("LC-07", 60)], "LC-05": [rec("LC-05", 60)], "LC-06": [rec("LC-06", 60)],
                   "LC-08": [rec("LC-08", 60)], "LC-09": [rec("LC-09", 60)]})
    rep = lc.assess(p, TODAY)
    assert rep["first_blocking"]["id"] == "LC-10" and rep["verdict"] == "BLOCKED"


@pytest.mark.parametrize("days_ago,bucket", [(14, "pending"), (15, "overdue")])
def test_live_failure_sla_boundary(days_ago, bucket):
    out = lc.live_failures_to_tests({"live_failures": [{"id": "LF-9", "seen": day(days_ago)}]}, TODAY)
    assert len(out[bucket]) == 1 and out["healthy"] == (bucket == "pending")


def test_test_added_too_late_is_overdue_even_though_it_exists():
    lf = [{"id": "LF-2", "seen": day(60), "test": {"ref": "case-2", "added": day(30)}}]
    out = lc.live_failures_to_tests({"live_failures": lf}, TODAY)
    assert out["overdue"] == ["LF-2: test added 30 days after the failure (limit 14)"]


@pytest.mark.parametrize("seen,added,text", [
    (20, 25, "before the failure was seen"),
    (20, -2, "after today"),
    (-1, None, "after today"),
])
def test_backdated_and_future_dates_are_invalid(seen, added, text):
    lf = {"id": "LF-3", "seen": day(seen)}
    if added is not None:
        lf["test"] = {"ref": "case-3", "added": day(added)}
    out = lc.live_failures_to_tests({"live_failures": [lf]}, TODAY)
    assert text in out["invalid"][0] and not out["healthy"]


def test_overdue_live_failures_fail_step_17_even_with_a_changelog():
    p = project(live_failures=[{"id": "LF-4", "seen": day(40)}])
    rep = lc.assess(p, TODAY)
    assert rep["gates"]["LC-17"]["status"] == "failing" and rep["first_blocking"]["id"] == "LC-17"


def test_run_with_no_live_failures_is_suspicious():
    rep = lc.assess(project(live_failures=[]), TODAY)
    assert rep["verdict"] == "READY"
    assert rep["warnings"] == ["claims RUN but no live failures are recorded: check that monitoring (LC-16) is looking"]


def test_report_to_brief_loop_needs_a_brief_after_the_report():
    ev = {"LC-18": [rec("LC-18", 10)], "LC-01": [rec("LC-01", 100)]}
    assert not lc.report_to_brief(ev, TODAY)["healthy"]
    ev["LC-01"].append(rec("LC-01", 10))
    assert lc.report_to_brief(ev, TODAY)["status"] == "closed"
    assert lc.report_to_brief({}, TODAY)["status"] == "no report yet"


# ---------------------------------------------------------------- input checks and output


@pytest.mark.parametrize("mutate", [
    lambda p: p.update(claimed_phase="LIVE"),
    lambda p: p["evidence"].update({"LC-19": []}),
    lambda p: p["evidence"].update({"LC-03": [{"date": "2026-12-01"}]}),
    lambda p: p["evidence"].update({"LC-03": [{"ref": "x", "date": "01/12/2026"}]}),
    lambda p: p["evidence"].update({"LC-03": {"ref": "x", "date": "2026-12-01"}}),
    lambda p: p["live_failures"].append({"id": "LF-1", "seen": "2026-12-01"}),
    lambda p: p["live_failures"].append({"id": "LF-7", "seen": "2026-12-01", "test": {"ref": "c"}}),
    lambda p: p.pop("name"),
])
def test_malformed_projects_are_rejected(mutate):
    p = project()
    mutate(p)
    with pytest.raises(ValueError):
        lc.assess(p, TODAY)


def test_output_is_deterministic_and_writes_valid_json():
    p = lc.load_project("kite-hr-poc")
    a, b = lc.assess(p, TODAY), lc.assess(copy.deepcopy(p), TODAY.isoformat())
    assert lc.render(a) == lc.render(b) and lc.to_json(a) == lc.to_json(b)
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "report.json")
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(lc.to_json(a))
        with open(out, encoding="utf-8") as fh:
            back = json.load(fh)
    assert back["first_blocking"]["id"] == "LC-06" and back["today"] == "2026-12-29"


def test_cli_requires_today_and_prints_the_verdict():
    buf = io.StringIO()
    with redirect_stdout(buf):
        assert lc.main(["kite-hr-poc", "--today", "2026-12-29"]) == 0
    assert "verdict: BLOCKED: claims RUN but the evidence stops at LC-06" in buf.getvalue()
    with pytest.raises(SystemExit):
        lc.main(["kite-hr-poc"])


def test_demo_runs_and_reports_both_projects():
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    out = subprocess.run([sys.executable, str(HERE / "demo.py")], capture_output=True, text=True,
                         encoding="utf-8", env=env, cwd=str(REPO), check=True).stdout
    assert "18 steps, 1 of them the model (LC-03)" in out
    assert "verdict: READY: all 18 gates pass" in out
    assert "FAKE-Kite: claims RUN, has earned BUILD; first blocking gate LC-06" in out


# ---------------------------------------------------------------- the cheat sheet stays in sync


def test_cheat_sheet_lists_every_step_with_its_name_and_owner():
    sheet = (REPO / "cheat-sheets" / "08-enterprise-ai-build-lifecycle.md").read_text(encoding="utf-8")
    for sid, s in lc.STEPS.items():
        row = re.search(rf"^\| {sid} \| \*\*{re.escape(s['name'])}\*\* \|.*$", sheet, flags=re.M)
        assert row, sid
        assert s["owner"] in row.group(0), sid


def test_cheat_sheet_index_and_previous_sheet_point_to_sheet_08():
    index = (REPO / "cheat-sheets" / "README.md").read_text(encoding="utf-8")
    prev = (REPO / "cheat-sheets" / "07-ai-security-decision-tree-by-asset.md").read_text(encoding="utf-8")
    assert "(08-enterprise-ai-build-lifecycle.md)" in index and "(labs/ai-build-lifecycle/)" in index
    assert "Next: [08" in prev.rstrip().splitlines()[-1]
