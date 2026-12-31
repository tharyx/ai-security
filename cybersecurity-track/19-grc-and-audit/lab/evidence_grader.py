"""Grade an audit evidence pack: is the evidence for each control sufficient and appropriate?

For each control in fixtures/evidence/evidence_pack.json the grader looks at the evidence
items handed over and decides:

    SUFFICIENT    enough reliable, in-period evidence to support a conclusion about the control
    WEAK          something real is there, but the auditor must ask for more before concluding
    INSUFFICIENT  nothing here supports a conclusion (inquiry only, out of period, no independent review...)

It is an evidence-QUALITY check, done before anyone tests whether the control worked.
A SUFFICIENT pack can still show the control failed; that is the ITGC test's job (itgc_tests.py).

Rules it applies (each one is a lesson in 06-coso-sox-404-and-soc-2.md, section 2.9):
    - inquiry alone is never enough; an AI-written summary with no links is treated like inquiry
    - a screenshot without a timestamp or without its source is weak
    - a system report counts as strong only if its completeness and accuracy were checked (IPE)
    - evidence outside the audit period does not count; a report covering part of the period is a scope limitation
    - observation shows one moment, not the period
    - a review control needs a named reviewer who is not the performer (segregation of duties)
    - a sample must meet the size for the control's frequency and record its seed
    - one instance of an automated control is enough only if the ITGCs over that system are effective

Sample sizes use the same ILLUSTRATIVE rule-of-thumb table as itgc_tests.py. Real sizes
come from your audit methodology (firm, regulator, internal audit manual): verify there.

All controls, people and dates are FAKE.

    python cybersecurity-track/19-grc-and-audit/lab/evidence_grader.py
"""

import json
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Optional

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "evidence" / "evidence_pack.json"

# Illustrative only; kept identical to itgc_tests.py (a test checks this).
FREQUENCY_SAMPLE = {"annual": 1, "quarterly": 2, "monthly": 2, "weekly": 5, "daily": 20, "multiple_daily": 25}
AS_NEEDED_SAMPLE = [(4, None), (12, 2), (52, 5), (365, 20)]   # (max population, size); None = test all
AS_NEEDED_LARGE = 25

STRENGTH_ORDER = ["none", "weak", "medium", "strong"]
BLOCKING = "blocking"      # makes the control INSUFFICIENT
WEAKENING = "weakening"    # makes the control WEAK

# What to ask the control owner (or the AI that built the pack) for, per flag.
ASK = {
    "INQUIRY_ONLY": "the record the control produces (signed review, ticket, system export); a statement is not evidence",
    "AI_SUMMARY_UNSUPPORTED": "the source document the summary was made from, and check the summary against it yourself",
    "NO_OBJECTIVE_EVIDENCE": "at least one record produced by the control itself",
    "NO_TIMESTAMP": "a version that shows the date and time it was taken, or better, a system export",
    "NO_SOURCE": "the name of the system and the screen or query it came from, or better, a system export with the query",
    "IPE_NOT_TESTED": "proof the report is complete and accurate (reconcile the count to the source system, trace a few rows)",
    "OUTSIDE_PERIOD": "evidence dated inside the audit period",
    "NO_EVIDENCE_IN_PERIOD": "evidence that the control ran during the audit period",
    "PARTIAL_COVERAGE": "the rest of the period, or report the gap as a scope limitation",
    "POINT_IN_TIME": "records from across the period (observation shows one moment only)",
    "MISSING_REVIEWER": "the reviewer's name and dated sign-off",
    "SOD_SELF_REVIEW": "a review by someone other than the person who did the work",
    "SAMPLE_TOO_SMALL": "a larger sample drawn with a recorded seed",
    "SAMPLE_NOT_REPERFORMABLE": "the seed or selection method so the sample can be drawn again",
    "SAMPLE_POPULATION_MISMATCH": "the population the sample was drawn from, reconciled to the system count",
    "NO_ITGC_RELIANCE": "the ITGC results for the system, or the setting's change history across the whole period",
    "NO_COVERAGE": "evidence for every occurrence, or a sample sized for the control's frequency",
}


def _d(s: Optional[str]) -> Optional[date]:
    return date.fromisoformat(s) if s else None


def required_sample(frequency: str, population: int) -> int:
    """Rule-of-thumb sample size, never larger than the population. Automated: one instance."""
    if population <= 0:
        return 0
    if frequency == "automated":
        return 1
    if frequency == "as_needed":
        size = AS_NEEDED_LARGE
        for limit, n in AS_NEEDED_SAMPLE:
            if population <= limit:
                size = population if n is None else n
                break
    else:
        size = FREQUENCY_SAMPLE[frequency]
    return min(size, population)


def reliability(item: dict) -> int:
    """Rough reliability rank used to pick the 'best' item and to teach the ordering.

    External and independent > system-generated inside the company > typed by hand;
    the auditor's own work (reperformance) ranks with external; originals beat copies.
    """
    base = {"external": 3, "auditor": 3, "system": 2, "manual": 1}.get(item.get("source", "manual"), 1)
    return base * 2 + (1 if item.get("original", True) else 0)


@dataclass
class Flag:
    code: str
    severity: str
    item: str
    message: str

    @property
    def ask(self) -> str:
        return ASK.get(self.code, "")


@dataclass
class ControlGrade:
    control: dict
    grade: str = "INSUFFICIENT"
    best: str = "none"
    counted: list = field(default_factory=list)
    flags: list = field(default_factory=list)

    @property
    def codes(self) -> list:
        return [f.code for f in self.flags]


def load(path: Path = FIXTURE) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def in_period(item: dict, start: date, end: date) -> tuple:
    """Return (overlaps_period, covers_whole_period). Uses 'covers' if given, else 'date'."""
    if item.get("covers"):
        lo, hi = (_d(x) for x in item["covers"])
    else:
        lo = hi = _d(item.get("date"))
    if lo is None:
        return False, False
    overlaps = lo <= end and hi >= start
    return overlaps, lo <= start and hi >= end


def item_strength(item: dict, control: dict, start: date, end: date, flags: list) -> str:
    """Strength of one in-period item; appends item-level flags."""
    kind, iid = item["kind"], item["id"]
    if kind == "inquiry":
        return "none"
    if kind == "ai_summary":
        if not item.get("links"):
            flags.append(Flag("AI_SUMMARY_UNSUPPORTED", BLOCKING, iid,
                              "AI-written summary with no link to the source it summarises; treat it like inquiry"))
        return "none"
    if kind == "screenshot":
        weak = False
        if not item.get("has_timestamp"):
            flags.append(Flag("NO_TIMESTAMP", WEAKENING, iid, "screenshot shows no date or time"))
            weak = True
        if not item.get("has_source"):
            flags.append(Flag("NO_SOURCE", WEAKENING, iid, "screenshot does not show which system or query it came from"))
            weak = True
        return "weak" if weak else "medium"
    if kind == "observation":
        if control["frequency"] not in ("annual", "automated"):
            flags.append(Flag("POINT_IN_TIME", WEAKENING, iid,
                              f"one observation on {item['date']}; the control runs {control['frequency']}"))
        return "weak"
    if kind in ("system_report", "config_export"):
        if kind == "system_report":
            ipe = item.get("ipe") or {}
            if not (ipe.get("completeness") and ipe.get("accuracy")):
                missing = [k for k in ("completeness", "accuracy") if not ipe.get(k)]
                flags.append(Flag("IPE_NOT_TESTED", WEAKENING, iid,
                                  f"report {', '.join(missing)} not checked; a perfect test of an incomplete list proves nothing"))
                return "weak"
        elif not (item.get("has_timestamp") and item.get("has_source")):
            flags.append(Flag("NO_SOURCE" if item.get("has_timestamp") else "NO_TIMESTAMP", WEAKENING, iid,
                              "configuration export without its time or source"))
            return "weak"
        return "strong"
    if kind in ("reperformance", "recalculation", "confirmation"):
        return "strong"
    if kind == "analytical":
        return "weak"     # trends and ratios corroborate; on their own they do not show a control ran
    if kind == "inspection":
        return "medium"
    return "none"


def check_sample(item: dict, control: dict, flags: list) -> bool:
    """True if the item's sample meets the rule-of-thumb size; appends sample flags."""
    s = item["sample"]
    need = required_sample(control["frequency"], control["population"])
    ok = True
    if s.get("drawn_from") is not None and s["drawn_from"] != control["population"]:
        flags.append(Flag("SAMPLE_POPULATION_MISMATCH", WEAKENING, item["id"],
                          f"sample drawn from {s['drawn_from']} items, the control ran {control['population']} times"))
        ok = False
    if s.get("size", 0) < need:
        flags.append(Flag("SAMPLE_TOO_SMALL", WEAKENING, item["id"],
                          f"sample of {s.get('size', 0)} for a {control['frequency']} control "
                          f"(population {control['population']}) needs {need}"))
        ok = False
    if not s.get("seed"):
        flags.append(Flag("SAMPLE_NOT_REPERFORMABLE", WEAKENING, item["id"], "no seed or selection method recorded"))
        ok = False
    return ok


def grade_control(control: dict, items: list, start: date, end: date) -> ControlGrade:
    g = ControlGrade(control)
    flags = g.flags
    for it in items:
        overlaps, whole = in_period(it, start, end)
        if not overlaps:
            flags.append(Flag("OUTSIDE_PERIOD", WEAKENING, it["id"],
                              f"dated {it.get('date')}, audit period is {start} to {end}"))
            continue
        g.counted.append(it)
        if it.get("covers") and not whole:
            lo, hi = it["covers"]
            flags.append(Flag("PARTIAL_COVERAGE", WEAKENING, it["id"],
                              f"covers {lo} to {hi} only; the rest of the period is a scope limitation"))
    if not g.counted:
        flags.append(Flag("NO_EVIDENCE_IN_PERIOD", BLOCKING, "-", "no evidence item falls inside the audit period"))
        return _finish(g)

    strengths = {}
    for it in g.counted:
        strengths[it["id"]] = item_strength(it, control, start, end, flags)
    best_item = max(g.counted, key=lambda i: (STRENGTH_ORDER.index(strengths[i["id"]]), reliability(i)))
    g.best = strengths[best_item["id"]]

    if g.best == "none":
        if all(i["kind"] == "inquiry" for i in g.counted):
            flags.append(Flag("INQUIRY_ONLY", BLOCKING, "-", "only inquiry; it must be corroborated by inspection, observation or reperformance"))
        elif "AI_SUMMARY_UNSUPPORTED" not in [f.code for f in flags]:
            flags.append(Flag("NO_OBJECTIVE_EVIDENCE", BLOCKING, "-", "no item is a record produced by the control"))
        return _finish(g)

    # Review controls: a named, independent reviewer.
    if control.get("review_required"):
        reviewed = [i for i in g.counted if i.get("reviewer")]
        selfrev = [i for i in reviewed if i.get("reviewer") == i.get("performer")]
        for i in selfrev:
            flags.append(Flag("SOD_SELF_REVIEW", BLOCKING, i["id"],
                              f"reviewer {i['reviewer']} is also the performer"))
        if not reviewed:
            flags.append(Flag("MISSING_REVIEWER", BLOCKING, "-", "the control needs a review but no item names a reviewer"))

    # Coverage: does the evidence reach every occurrence, a big-enough sample, or one automated instance?
    covered = False
    partial = any(f.code == "PARTIAL_COVERAGE" for f in flags)
    for it in g.counted:
        if strengths[it["id"]] in ("none", "weak"):
            continue
        if control["frequency"] == "automated":
            # One instance is enough only if the ITGCs (change, access) over the system were effective;
            # otherwise the setting could have been different earlier in the period.
            covered = covered or bool(control.get("itgc_reliance"))
        elif it.get("sample"):
            covered = check_sample(it, control, flags) or covered
        elif it.get("population_tested", 0) >= control["population"]:
            covered = True
    if control["frequency"] == "automated" and not covered and g.best in ("medium", "strong"):
        flags.append(Flag("NO_ITGC_RELIANCE", WEAKENING, "-",
                          "one instance of an automated control is enough only when ITGCs over the system are effective"))
    elif g.best in ("medium", "strong") and not covered and not partial and not any(f.code in ("SAMPLE_TOO_SMALL", "SAMPLE_NOT_REPERFORMABLE",
                                                          "SAMPLE_POPULATION_MISMATCH") for f in flags):
        flags.append(Flag("NO_COVERAGE", WEAKENING, "-",
                          f"nothing shows all {control['population']} occurrence(s) or a sufficient sample"))
    return _finish(g)


def _finish(g: ControlGrade) -> ControlGrade:
    if any(f.severity == BLOCKING for f in g.flags):
        g.grade = "INSUFFICIENT"
    elif g.flags:
        g.grade = "WEAK"
    elif g.best in ("medium", "strong"):
        g.grade = "SUFFICIENT"
    else:
        g.grade = "WEAK"
    return g


def grade_pack(pack: dict) -> list:
    a = pack["audit"]
    start, end = _d(a["period_start"]), _d(a["period_end"])
    by_control = {}
    for it in pack["evidence"]:
        by_control.setdefault(it["control"], []).append(it)
    return [grade_control(c, by_control.get(c["id"], []), start, end) for c in pack["controls"]]


def summary(grades: list) -> dict:
    out = {"SUFFICIENT": 0, "WEAK": 0, "INSUFFICIENT": 0}
    for g in grades:
        out[g.grade] += 1
    return out


def main(argv: Optional[list] = None) -> int:
    pack = load(Path(argv[0]) if argv else FIXTURE)
    a = pack["audit"]
    grades = grade_pack(pack)
    print(f"{a['id']}  period {a['period_start']} to {a['period_end']}  as of {a['as_of']}")
    print(f"{'control':8} {'grade':13} {'frequency':10} {'pop':>4} {'items':>5}  best    flags")
    for g in grades:
        c = g.control
        items = sum(1 for i in pack["evidence"] if i["control"] == c["id"])
        codes = ", ".join(dict.fromkeys(g.codes)) or "-"
        print(f"{c['id']:8} {g.grade:13} {c['frequency']:10} {c['population']:>4} {len(g.counted)}/{items:<3}  {g.best:7} {codes}")
    print("\nwhat to ask for:")
    for g in grades:
        for f in g.flags:
            print(f"  {g.control['id']:7} {f.code:26} {f.item:5} {f.message}")
            print(f"  {'':7} {'':26} {'':5} -> ask for {f.ask}")
    print(f"\nsummary: {summary(grades)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
