"""Maturity scorecard for OUR design: which starter controls are really in place, with proof?

    python scorecard.py orbit-hr-self-assessed --today 2026-12-29 [--json]

Each control the tree says applies to the system is scored 0-3:

    0 none
    1 written down
    2 enforced                        (needs an enforcement artifact)
    3 enforced + monitored + tested   (needs level-2 proof AND a monitoring record AND a
                                       passing test record, each dated <= 90 days before today)

THE RULE: a level only counts with evidence that matches it.
  * Evidence kinds: "doc" (written), "config" / "policy_as_code" / "test_output" (enforcement),
    "monitoring" and "test_record" (dated, for level 3; a test_record also needs result "pass").
  * A claim with no matching evidence is capped at level 1 (written down, taken on trust)
    and listed as "claimed, not proven".
  * Evidence never raises a score above the claim (the team scores itself; we only lower it).
  * A record dated after `today` does not count. `today` is always passed in, never read
    from the clock, so the report is deterministic.
  * Only controls the decision tree says apply are scored. Claims for other controls are
    listed as "not applicable" and do not drag the score up or down.

Stdlib + aisec_lab only. All designs in fixtures/designs are FAKE.
"""

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

from aisec_lab import load_lab_module

tree = load_lab_module(__file__, "tree")

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"

LEVELS = {0: "none", 1: "written down", 2: "enforced", 3: "enforced + monitored + tested"}
WRITTEN = frozenset({"doc"})
ENFORCEMENT = frozenset({"config", "policy_as_code", "test_output"})
DATED = frozenset({"monitoring", "test_record"})
KINDS = WRITTEN | ENFORCEMENT | DATED
FRESH_DAYS = 90


def _date(value, what):
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(value)
    except (TypeError, ValueError):
        raise ValueError(f"{what}: expected an ISO date like 2026-12-29, got {value!r}") from None


def validate_claim(cid, claim):
    level = claim.get("claimed_level")
    if not isinstance(level, int) or isinstance(level, bool) or level not in LEVELS:
        raise ValueError(f"{cid}: claimed_level must be 0, 1, 2 or 3, got {level!r}")
    for ev in claim.get("evidence", []):
        if ev.get("kind") not in KINDS:
            raise ValueError(f"{cid}: unknown evidence kind {ev.get('kind')!r}; use {sorted(KINDS)}")
        if not ev.get("ref"):
            raise ValueError(f"{cid}: every evidence item needs a 'ref' (where to find it)")
        if ev["kind"] in DATED and "date" not in ev:
            raise ValueError(f"{cid}: {ev['kind']} evidence needs a date")


def _fresh(ev, today):
    """Return (counts, note) for a dated record."""
    when = _date(ev["date"], ev["ref"])
    age = (today - when).days
    if age < 0:
        return False, f"{ev['kind']} {ev['ref']} is dated {when} (after today): ignored"
    if age > FRESH_DAYS:
        return False, f"{ev['kind']} {ev['ref']} is stale: {age} days old (limit {FRESH_DAYS})"
    return True, ""


def score_control(cid, claim, today):
    """Score one control. claim may be None (nothing claimed)."""
    claim = claim or {"claimed_level": 0, "evidence": []}
    validate_claim(cid, claim)
    claimed = claim["claimed_level"]
    evidence = claim.get("evidence", [])
    kinds = {ev["kind"] for ev in evidence}
    notes, stale = [], []

    has_written = bool(kinds & WRITTEN)
    has_enforced = bool(kinds & ENFORCEMENT)
    latest = {}  # kind -> newest date that counts
    for ev in evidence:
        if ev["kind"] not in DATED:
            continue
        ok, note = _fresh(ev, today)
        if ok and ev["kind"] == "test_record" and ev.get("result") != "pass":
            ok, note = False, f"test_record {ev['ref']} result is {ev.get('result', 'missing')!r}, not 'pass'"
        if note:
            stale.append(note)
        if ok:
            when = _date(ev["date"], ev["ref"])
            latest[ev["kind"]] = max(when, latest.get(ev["kind"], when))
    mon_ok = "monitoring" in latest
    test_ok = "test_record" in latest

    evidence_level = 1
    if has_enforced:
        evidence_level = 2
        if mon_ok and test_ok:
            evidence_level = 3
    proven = min(claimed, evidence_level)

    if claimed >= 1 and not has_written and proven == 1:
        notes.append("level 1 taken on trust: no written document attached")
    if claimed >= 2 and not has_enforced:
        notes.append("level 2+ claimed but there is no enforcement artifact (config, policy_as_code or test_output)")
    if claimed == 3 and has_enforced:
        if not mon_ok:
            notes.append(f"level 3 claimed but no monitoring record from the last {FRESH_DAYS} days")
        if not test_ok:
            notes.append(f"level 3 claimed but no passing test record from the last {FRESH_DAYS} days")
    notes.extend(stale)

    ctl = tree.CONTROLS[cid]
    ex = ctl["evidence_examples"]
    if proven == 0:
        next_step = f"write it down: {ex['written']}"
    elif proven == 1:
        next_step = f"enforce it and keep the artifact: {ex['enforced']}"
    elif proven == 2 and stale:
        next_step = f"re-run the record that did not count, then keep it fresh: {ex['monitored_tested']}"
    elif proven == 2:
        next_step = f"monitor and test it, dated within {FRESH_DAYS} days: {ex['monitored_tested']}"
    else:
        due = min(latest.values()) + dt.timedelta(days=FRESH_DAYS)
        next_step = f"keep it at 3: re-test and review monitoring by {due}"

    return {
        "id": cid,
        "name": ctl["name"],
        "asset": ctl["asset"],
        "claimed": claimed,
        "proven": proven,
        "claimed_not_proven": claimed > proven,
        "notes": notes,
        "next_step": next_step,
    }


def _pct(points, controls):
    """Points as a percentage of the maximum (3 per control), rounded half up."""
    if controls == 0:
        return None
    return (200 * points + 3 * controls) // (6 * controls)


def score(design, today, system=None):
    """Score a design against the controls the tree says apply. today: date or ISO string."""
    today = _date(today, "today")
    if system is None:
        system = tree.load_system(design["system"])
    if system["id"] != design["system"]:
        raise ValueError(f"design is for {design['system']!r}, not {system['id']!r}")
    claims = design.get("claims", {})
    unknown = sorted(set(claims) - set(tree.CONTROLS))
    if unknown:
        raise ValueError(f"unknown control IDs {unknown}")

    picked = tree.pick(system)
    applicable = [c["id"] for c in picked["controls"]]
    results = [score_control(cid, claims.get(cid), today) for cid in applicable]
    not_applicable = sorted(cid for cid in claims if cid not in applicable)

    assets = {}
    for asset in tree.ASSETS:
        rows = [r for r in results if r["asset"] == asset]
        assets[asset] = {
            "controls": len(rows),
            "claimed_pct": _pct(sum(r["claimed"] for r in rows), len(rows)),
            "proven_pct": _pct(sum(r["proven"] for r in rows), len(rows)),
        }
    order = {a: i for i, a in enumerate(tree.ASSETS)}
    gaps = sorted((r for r in results if r["proven"] < 3),
                  key=lambda r: (r["proven"], order[r["asset"]], r["id"]))
    levels = {str(n): sum(r["proven"] == n for r in results) for n in LEVELS}

    return {
        "design": design["id"],
        "system": system["id"],
        "system_name": system["name"],
        "today": today.isoformat(),
        "branches": [f"{b['asset']}/{b['case']}" for b in picked["branches"]],
        "overall": {
            "controls": len(results),
            "claimed_pct": _pct(sum(r["claimed"] for r in results), len(results)),
            "proven_pct": _pct(sum(r["proven"] for r in results), len(results)),
            "proven_levels": levels,
        },
        "assets": assets,
        "controls": results,
        "claimed_not_proven": [r["id"] for r in results if r["claimed_not_proven"]],
        "gaps": [{"id": r["id"], "name": r["name"], "proven": r["proven"], "next_step": r["next_step"]}
                 for r in gaps],
        "not_applicable": not_applicable,
    }


def _fmt_pct(value):
    return " n/a" if value is None else f"{value:3d}%"


def render(report):
    ov = report["overall"]
    lines = [
        f"== Scorecard: {report['system_name']} | design {report['design']} | today {report['today']} ==",
        f"applicable controls: {ov['controls']} of {len(tree.CONTROLS)} "
        f"(branches: {', '.join(report['branches'])})",
        f"overall: claimed {_fmt_pct(ov['claimed_pct']).strip()} -> proven {_fmt_pct(ov['proven_pct']).strip()} "
        f"| proven levels 0/1/2/3: " + "/".join(str(ov["proven_levels"][str(n)]) for n in LEVELS),
        "per asset:            claimed  proven",
    ]
    for asset, row in report["assets"].items():
        lines.append(f"  {asset:<8}{row['controls']:>3} controls  {_fmt_pct(row['claimed_pct'])}   "
                     f"{_fmt_pct(row['proven_pct'])}")
    lines.append("controls:              claimed proven")
    for r in report["controls"]:
        flag = "  claimed, not proven" if r["claimed_not_proven"] else ""
        lines.append(f"  {r['id']:<12}{r['name'][:30]:<31}{r['claimed']:>2}  {r['proven']:>2}{flag}")
    cnp = [r for r in report["controls"] if r["claimed_not_proven"]]
    lines.append(f"claimed, not proven ({len(cnp)}):")
    for r in cnp or []:
        lines.append(f"  {r['id']} claimed {r['claimed']}, proven {r['proven']}: {'; '.join(r['notes'])}")
    if not cnp:
        lines.append("  none")
    lines.append(f"gaps, weakest first ({len(report['gaps'])}):")
    for i, g in enumerate(report["gaps"], 1):
        lines.append(f"  {i:>2}. L{g['proven']} {g['id']} {g['name']}")
        lines.append(f"        next: {g['next_step']}")
    if not report["gaps"]:
        lines.append("  none")
    na = ", ".join(report["not_applicable"]) or "none"
    lines.append(f"not applicable to this system (claims ignored): {na}")
    return "\n".join(lines)


def to_json(report):
    return json.dumps(report, indent=2, sort_keys=True)


def load_design(name_or_path):
    path = Path(name_or_path)
    if not path.suffix:
        path = FIXTURES / "designs" / f"{name_or_path}.json"
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("design", help="fixture name in fixtures/designs or a path to a design JSON")
    ap.add_argument("--today", required=True, help="the date to judge freshness against (ISO)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    report = score(load_design(args.design), args.today)
    print(to_json(report) if args.json else render(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
