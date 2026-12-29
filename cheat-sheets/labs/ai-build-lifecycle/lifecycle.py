"""Enterprise AI build lifecycle: which security gates has a project really passed?

The lifecycle has 4 phases and 18 steps (see lifecycle.json):

    PLAN   01 brief, 02 AI council, 03 model from the catalog, 04 data and owners
    BUILD  05 clean/chunk/embed, 06 permission-aware retrieval, 07 prompts/memory/steps,
           08 agent identity, 09 connect business systems
    PROVE  10 evals, 11 expert review, 12 guardrails, 13 CI/CD gate
    RUN    14 staged release, 15 AI gateway, 16 monitoring, 17 live failures -> tests,
           18 report to the business

Each step has a security gate. A project's evidence record lists, per step, dated records
(and, for some steps, a required field such as "result": "pass"). This module reports:

  * per phase: which gates pass, which have no evidence, which fail or are stale
  * the FIRST blocking gate, in step order. The phase it sits in is the phase the project
    has really earned. You cannot be "in Run" with gaps in Prove: a project that claims a
    later phase than it has earned is BLOCKED.
  * loop health, with dates:
      fix-and-retest (10 -> 07)       a failed eval needs a recorded Build fix before the pass
      live-failures-to-tests (17->10) every live failure seen by monitoring becomes a test
                                      within LIVE_FAILURE_SLA_DAYS, dated after it was seen
      report-to-brief (18 -> 01)      the brief is revised after the latest business report

`today` is always passed in, so the same evidence gives the same report on every run.
Stdlib only. All projects in fixtures/ are FAKE.
"""

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"

LIVE_FAILURE_SLA_DAYS = 14


def load_catalog(path=None):
    with open(path or HERE / "lifecycle.json", encoding="utf-8") as fh:
        return json.load(fh)


CATALOG = load_catalog()
PHASES = [p["id"] for p in CATALOG["phases"]]
PHASE_INFO = {p["id"]: p for p in CATALOG["phases"]}
STEPS = {s["id"]: s for s in CATALOG["steps"]}
STEP_ORDER = [s["id"] for s in sorted(CATALOG["steps"], key=lambda s: s["n"])]
LOOPS = {lp["id"]: lp for lp in CATALOG["loops"]}


def steps_in(phase):
    return [sid for sid in STEP_ORDER if STEPS[sid]["phase"] == phase]


# ---------------------------------------------------------------- input checks


def _date(value, where):
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(value)
    except (TypeError, ValueError):
        raise ValueError(f"{where}: date must be YYYY-MM-DD, got {value!r}") from None


def validate_project(project):
    """Raise ValueError on anything the assessment cannot interpret."""
    for key in ("id", "name", "claimed_phase"):
        if not isinstance(project.get(key), str) or not project[key]:
            raise ValueError(f"project needs a non-empty '{key}'")
    if project["claimed_phase"] not in PHASES:
        raise ValueError(f"claimed_phase must be one of {PHASES}, got {project['claimed_phase']!r}")
    evidence = project.get("evidence", {})
    if not isinstance(evidence, dict):
        raise ValueError("evidence must map step IDs to lists of records")
    for sid, records in evidence.items():
        if sid not in STEPS:
            raise ValueError(f"unknown step {sid!r}")
        if not isinstance(records, list):
            raise ValueError(f"{sid}: evidence must be a list of records")
        for i, rec in enumerate(records):
            if not isinstance(rec, dict) or not isinstance(rec.get("ref"), str) or not rec["ref"]:
                raise ValueError(f"{sid}[{i}]: every record needs a non-empty 'ref'")
            _date(rec.get("date"), f"{sid}[{i}]")
    seen_ids = set()
    for i, lf in enumerate(project.get("live_failures", [])):
        if not isinstance(lf, dict) or not isinstance(lf.get("id"), str) or not lf["id"]:
            raise ValueError(f"live_failures[{i}]: needs a non-empty 'id'")
        if lf["id"] in seen_ids:
            raise ValueError(f"live_failures[{i}]: duplicate id {lf['id']!r}")
        seen_ids.add(lf["id"])
        _date(lf.get("seen"), f"live failure {lf['id']} seen")
        test = lf.get("test")
        if test is not None:
            if not isinstance(test, dict) or not isinstance(test.get("ref"), str) or not test["ref"]:
                raise ValueError(f"live failure {lf['id']}: test needs a non-empty 'ref'")
            _date(test.get("added"), f"live failure {lf['id']} test added")


# ---------------------------------------------------------------- one gate


def _usable(records, today):
    """Records dated on or before today, oldest first (stable for equal dates), plus notes."""
    usable, notes = [], []
    for rec in records:
        d = _date(rec["date"], rec["ref"])
        if d > today:
            notes.append(f"ignored '{rec['ref']}': dated {d}, after today")
            continue
        usable.append((d, rec))
    usable.sort(key=lambda pair: pair[0])
    return usable, notes


def check_step(step_id, records, today):
    """Status of one gate: pass, missing, failing or stale. The LATEST usable record decides."""
    today = _date(today, "today")
    step = STEPS[step_id]
    usable, notes = _usable(records or [], today)
    out = {"id": step_id, "name": step["name"], "phase": step["phase"], "owner": step["owner"],
           "status": "pass", "reason": "", "latest": None, "notes": notes}
    if not usable:
        out["status"] = "missing"
        out["reason"] = "no evidence" if not notes else "no evidence dated on or before today"
        return out
    d, rec = usable[-1]
    out["latest"] = {"ref": rec["ref"], "date": d.isoformat()}
    for field, want in sorted(step["must_have"].items()):
        if rec.get(field) != want:
            out["status"] = "failing"
            out["reason"] = f"latest record '{rec['ref']}' has {field}={rec.get(field)!r}, gate needs {want!r}"
            return out
    if step["fresh_days"] is not None:
        age = (today - d).days
        if age > step["fresh_days"]:
            out["status"] = "stale"
            out["reason"] = f"latest record is {age} days old, gate needs {step['fresh_days']} or less"
    return out


# ---------------------------------------------------------------- the three loops


def fix_and_retest(evidence, today):
    """Loop 10 -> 07: every failed eval run that was followed by a pass needs a Build fix in between."""
    today = _date(today, "today")
    runs, _ = _usable(evidence.get("LC-10", []), today)
    fixes = [d for sid in steps_in("BUILD") for d, _ in _usable(evidence.get(sid, []), today)[0]]
    items = []
    for i, (d, rec) in enumerate(runs):
        if rec.get("result") == "pass":
            continue
        later_pass = next((ld for ld, lr in runs[i + 1:] if lr.get("result") == "pass"), None)
        if later_pass is None:
            items.append({"failed": d.isoformat(), "ref": rec["ref"], "status": "still failing"})
            continue
        fixed = any(d <= f <= later_pass for f in fixes)
        items.append({"failed": d.isoformat(), "ref": rec["ref"], "passed": later_pass.isoformat(),
                      "status": "fixed and retested" if fixed else "pass after fail with no recorded fix"})
    unexplained = [it for it in items if it["status"] == "pass after fail with no recorded fix"]
    return {"loop": "fix-and-retest", "failures": items, "unexplained": len(unexplained),
            "healthy": not any(it["status"] != "fixed and retested" for it in items)}


def live_failures_to_tests(project, today):
    """Loop 16 -> 17 -> 10: each live failure becomes a test, dated, within the SLA."""
    today = _date(today, "today")
    out = {"loop": "live-failures-to-tests", "total": 0, "converted": [], "pending": [],
           "overdue": [], "invalid": []}
    for lf in project.get("live_failures", []):
        out["total"] += 1
        seen = _date(lf["seen"], lf["id"])
        age = (today - seen).days
        test = lf.get("test")
        if seen > today:
            out["invalid"].append(f"{lf['id']}: seen {seen}, after today")
            continue
        if test is not None:
            added = _date(test["added"], lf["id"])
            if added < seen:
                out["invalid"].append(f"{lf['id']}: test {test['ref']} added {added}, before the failure was seen ({seen})")
                continue
            if added > today:
                out["invalid"].append(f"{lf['id']}: test {test['ref']} added {added}, after today")
                continue
            lag = (added - seen).days
            if lag > LIVE_FAILURE_SLA_DAYS:
                out["overdue"].append(f"{lf['id']}: test added {lag} days after the failure (limit {LIVE_FAILURE_SLA_DAYS})")
            else:
                out["converted"].append(f"{lf['id']}: test {test['ref']} added after {lag} days")
            continue
        if age > LIVE_FAILURE_SLA_DAYS:
            out["overdue"].append(f"{lf['id']}: seen {age} days ago, no test yet (limit {LIVE_FAILURE_SLA_DAYS})")
        else:
            out["pending"].append(f"{lf['id']}: seen {age} days ago, test due within {LIVE_FAILURE_SLA_DAYS - age} days")
    out["healthy"] = not out["overdue"] and not out["invalid"]
    return out


def report_to_brief(evidence, today):
    """Loop 18 -> 01: the brief has a revision dated on or after the latest business report."""
    today = _date(today, "today")
    reports, _ = _usable(evidence.get("LC-18", []), today)
    briefs, _ = _usable(evidence.get("LC-01", []), today)
    if not reports:
        return {"loop": "report-to-brief", "status": "no report yet", "healthy": False}
    last_report = reports[-1][0]
    last_brief = briefs[-1][0] if briefs else None
    closed = last_brief is not None and last_brief >= last_report
    return {"loop": "report-to-brief", "last_report": last_report.isoformat(),
            "last_brief": last_brief.isoformat() if last_brief else None,
            "status": "closed" if closed else "open: brief not revised since the last report",
            "healthy": closed}


# ---------------------------------------------------------------- the project


def assess(project, today):
    validate_project(project)
    today = _date(today, "today")
    evidence = project.get("evidence", {})
    gates = {sid: check_step(sid, evidence.get(sid, []), today) for sid in STEP_ORDER}

    loops = {
        "fix-and-retest": fix_and_retest(evidence, today),
        "live-failures-to-tests": live_failures_to_tests(project, today),
        "report-to-brief": report_to_brief(evidence, today),
    }
    # The two dated loops are part of their gates: a pass after an unexplained fail does not count,
    # and live failures that never became tests mean step 17 is not being done.
    fr = loops["fix-and-retest"]
    if gates["LC-10"]["status"] == "pass" and fr["unexplained"]:
        gates["LC-10"]["status"] = "failing"
        gates["LC-10"]["reason"] = (f"{fr['unexplained']} failed eval run(s) followed by a pass with no Build "
                                    f"fix recorded in between: was the eval or the threshold changed instead?")
    lt = loops["live-failures-to-tests"]
    if gates["LC-17"]["status"] == "pass" and (lt["overdue"] or lt["invalid"]):
        gates["LC-17"]["status"] = "failing"
        gates["LC-17"]["reason"] = (f"{len(lt['overdue'])} overdue and {len(lt['invalid'])} invalid "
                                    f"live-failure tests")

    claimed = project["claimed_phase"]
    phases = {}
    for ph in PHASES:
        due = PHASES.index(ph) <= PHASES.index(claimed)
        ids = steps_in(ph)
        by = {k: [s for s in ids if gates[s]["status"] == k] for k in ("pass", "missing", "failing", "stale")}
        open_ids = by["missing"] + by["failing"] + by["stale"]
        status = "complete" if not open_ids else ("open" if due else "not due")
        phases[ph] = {"due": due, "status": status, "passed": by["pass"], "missing": by["missing"],
                      "failing": by["failing"], "stale": by["stale"]}

    first = next((gates[s] for s in STEP_ORDER if gates[s]["status"] != "pass"), None)
    earned = first["phase"] if first else PHASES[-1]
    if first is None:
        verdict = "READY"
        summary = f"all {len(STEP_ORDER)} gates pass"
    elif PHASES.index(claimed) > PHASES.index(earned):
        verdict = "BLOCKED"
        summary = (f"claims {claimed} but the evidence stops at {first['id']} {first['name']} "
                   f"({first['phase']}): {first['status']}")
    else:
        verdict = "GATES_OPEN"
        summary = f"in {earned}; next gate {first['id']} {first['name']}"

    warnings = []
    earlier_open = [s for ph in PHASES[:PHASES.index(claimed)] for s in STEP_ORDER
                    if STEPS[s]["phase"] == ph and gates[s]["status"] != "pass"]
    if earlier_open:
        open_phases = sorted({STEPS[s]["phase"] for s in earlier_open}, key=PHASES.index)
        warnings.append(f"claims {claimed} with {len(earlier_open)} open gates in earlier phases "
                        f"({', '.join(open_phases)}): {', '.join(earlier_open)}")
    critical_open = [s for s in STEP_ORDER if STEPS[s]["security_critical"] and gates[s]["status"] != "pass"
                     and phases[STEPS[s]["phase"]]["due"]]
    if critical_open:
        warnings.append(f"security-critical gates open: {', '.join(critical_open)}")
    if claimed == "RUN" and lt["total"] == 0:
        warnings.append("claims RUN but no live failures are recorded: check that monitoring (LC-16) is looking")
    for sid in STEP_ORDER:
        for note in gates[sid]["notes"]:
            warnings.append(f"{sid}: {note}")

    return {
        "project": project["id"], "name": project["name"], "today": today.isoformat(),
        "claimed_phase": claimed, "earned_phase": earned, "verdict": verdict, "summary": summary,
        "first_blocking": None if first is None else {k: first[k] for k in ("id", "name", "phase", "owner", "status", "reason")},
        "phases": phases, "gates": gates, "loops": loops,
        "loops_healthy": all(lp["healthy"] for lp in loops.values()),
        "warnings": warnings,
    }


# ---------------------------------------------------------------- output


def render(report):
    lines = [f"== {report['name']} ({report['project']}) judged on {report['today']} ==",
             f"verdict: {report['verdict']}: {report['summary']}",
             f"claimed phase: {report['claimed_phase']} | earned phase: {report['earned_phase']}"]
    fb = report["first_blocking"]
    if fb:
        lines.append(f"first blocking gate: {fb['id']} {fb['name']} [{fb['status']}] owner: {fb['owner']}")
        lines.append(f"    {fb['reason']}")
    for ph in PHASES:
        p = report["phases"][ph]
        lines.append(f"  {ph:<6} {p['status']:<9} pass {len(p['passed'])}/{len(steps_in(ph))}"
                     + "".join(f" | {k} {', '.join(p[k])}" for k in ("missing", "failing", "stale") if p[k]))
    lines.append("loops:")
    fr = report["loops"]["fix-and-retest"]
    lines.append(f"  10->07 fix and retest: {'ok' if fr['healthy'] else 'PROBLEM'}"
                 f" ({len(fr['failures'])} failed eval run(s))")
    for it in fr["failures"]:
        lines.append(f"      {it['failed']} {it['ref']}: {it['status']}")
    lt = report["loops"]["live-failures-to-tests"]
    lines.append(f"  17->10 live failures to tests: {'ok' if lt['healthy'] else 'PROBLEM'}"
                 f" ({len(lt['converted'])} converted, {len(lt['pending'])} pending, "
                 f"{len(lt['overdue'])} overdue, {len(lt['invalid'])} invalid of {lt['total']})")
    for key in ("overdue", "invalid", "pending"):
        for item in lt[key]:
            lines.append(f"      {key}: {item}")
    rb = report["loops"]["report-to-brief"]
    lines.append(f"  18->01 report to brief: {rb['status']}")
    lines.append(f"warnings ({len(report['warnings'])}):")
    for w in report["warnings"] or ["none"]:
        lines.append(f"  - {w}")
    return "\n".join(lines)


def to_json(report):
    return json.dumps(report, indent=2, sort_keys=True)


def load_project(name_or_path):
    path = Path(name_or_path)
    if not path.suffix:
        path = FIXTURES / "projects" / f"{name_or_path}.json"
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def list_projects():
    return sorted(p.stem for p in (FIXTURES / "projects").glob("*.json"))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check a project's evidence against the 18 lifecycle gates.")
    ap.add_argument("project", help="fixture name or path to a project JSON file")
    ap.add_argument("--today", required=True, help="review date, YYYY-MM-DD")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    report = assess(load_project(args.project), args.today)
    print(to_json(report) if args.json else render(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
