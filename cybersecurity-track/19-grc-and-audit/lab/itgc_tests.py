"""IT general controls (ITGC) testing: design check, population, sample, deviations, findings.

Tests a small ITGC set for a fictional payments company:
    CHG-01  every production change has a ticket approved before deployment   (100% analytics)
    CHG-02  approver is not the implementer                                    (100% analytics)
    CHG-03  emergency changes reviewed within N days                           (100% analytics)
    CHG-04  approved changes have test evidence and a backout plan             (SAMPLE, manual attributes)
    BKP-01  backup success rate and follow-up of failures                      (100% of the log window)
    BKP-02  restore test within 90 days (critical) / 365 days (other)          (all systems)
    PAT-01  patches installed within SLA, unless an approved exception exists  (100% analytics)
    JOB-01  failed batch jobs investigated (design deficient: no procedure, no owner)

Sampling uses an ILLUSTRATIVE rule-of-thumb table. Real sample sizes come from your audit
methodology (firm, regulator or internal audit charter): verify there.

Findings are written as condition / criteria / cause / effect / recommendation. A finding
without an agreed root cause stays DRAFT and cannot be issued.

All systems, people and tickets in fixtures/itgc/ are FAKE.

    python cybersecurity-track/19-grc-and-audit/lab/itgc_tests.py
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "itgc"

# Illustrative only. Recurring controls: size by how often the control runs.
FREQUENCY_SAMPLE = {"annual": 1, "quarterly": 2, "monthly": 2, "weekly": 5, "daily": 20, "multiple_daily": 25}
# Event-driven ("as needed") controls: size by how many times it ran in the period.
AS_NEEDED_SAMPLE = [(4, None), (12, 2), (52, 5), (365, 20)]   # (max population, size); None = test all
AS_NEEDED_LARGE = 25


def sample_size(frequency: str, population: int) -> int:
    """Rule-of-thumb sample size, never larger than the population."""
    if population == 0:
        return 0
    if frequency == "as_needed":
        size = AS_NEEDED_LARGE
        for limit, n in AS_NEEDED_SAMPLE:
            if population <= limit:
                size = population if n is None else n
                break
    else:
        size = FREQUENCY_SAMPLE[frequency]
    return min(size, population)


def draw_sample(ids: list[str], n: int, seed: str) -> list[str]:
    """Deterministic, re-performable selection: rank by sha256(seed|id), take the first n.

    Anyone with the population and the recorded seed gets the same sample, and the team
    being audited cannot pick the good examples.
    """
    ranked = sorted(ids, key=lambda i: hashlib.sha256(f"{seed}|{i}".encode()).hexdigest())
    return ranked[:n]


@dataclass
class ControlResult:
    control: dict
    conclusion: str                     # EFFECTIVE, NOT_EFFECTIVE, DESIGN_DEFICIENT
    method: str = ""
    population: int = 0
    tested: int = 0
    sample: list[str] = field(default_factory=list)
    deviations: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class AuditFinding:
    id: str
    control: str
    title: str
    severity: str
    condition: str
    criteria: str
    cause: str | None
    effect: str
    recommendation: str
    evidence: list[str]

    @property
    def status(self) -> str:
        return "READY_TO_ISSUE" if self.is_issuable() else "DRAFT"

    def is_issuable(self) -> bool:
        return all([self.condition, self.criteria, self.cause, self.effect, self.recommendation])


def _d(s: str) -> date | None:
    return date.fromisoformat(s) if s else None


def _csv(name: str, folder: Path) -> list[dict]:
    with (folder / name).open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def load(folder: Path = FIXTURES) -> dict:
    j = lambda n: json.loads((folder / n).read_text(encoding="utf-8"))  # noqa: E731
    return {"cfg": j("controls.json"), "notes": j("walkthrough_notes.json"), "patch_exc": j("patch_exceptions.json"),
            "changes": _csv("changes.csv", folder), "tickets": {t["ticket_id"]: t for t in _csv("tickets.csv", folder)},
            "backups": _csv("backups.csv", folder), "restores": _csv("restore_tests.csv", folder),
            "patches": _csv("patches.csv", folder)}


def design_ok(control: dict) -> bool:
    """Test of design (simplified): a documented procedure and a named owner exist."""
    return bool(control["design"]["procedure"] and control["design"]["owner"])


def in_period(data: dict) -> list[dict]:
    a = data["cfg"]["audit"]
    lo, hi = _d(a["period_start"]), _d(a["period_end"])
    return [c for c in data["changes"] if lo <= _d(c["deployed_on"]) <= hi]


def check_chg_01(data: dict, r: ControlResult) -> None:
    pop = in_period(data)
    r.method, r.population, r.tested = "100% data analytics (deploy log vs ITSM)", len(pop), len(pop)
    for c in pop:
        t = data["tickets"].get(c["ticket_id"])
        if not c["ticket_id"]:
            r.deviations.append(f"{c['deploy_id']} ({c['deployed_on']}): deployed with no ticket")
        elif t is None:
            r.deviations.append(f"{c['deploy_id']}: ticket {c['ticket_id']} not found in ITSM")
        elif t["status"] != "approved":
            r.deviations.append(f"{c['deploy_id']}: ticket {t['ticket_id']} is '{t['status']}', never approved")
        elif _d(t["approved_on"]) > _d(c["deployed_on"]):
            gap = (_d(t["approved_on"]) - _d(c["deployed_on"])).days
            r.deviations.append(f"{c['deploy_id']}: {t['ticket_id']} approved {gap} day(s) AFTER deployment")


def check_chg_02(data: dict, r: ControlResult) -> None:
    pop = [c for c in in_period(data) if data["tickets"].get(c["ticket_id"], {}).get("approver")]
    r.method, r.population, r.tested = "100% data analytics (approver vs implementer)", len(pop), len(pop)
    for c in pop:
        t = data["tickets"][c["ticket_id"]]
        if t["approver"] == c["implementer"]:
            r.deviations.append(f"{c['deploy_id']}: {t['ticket_id']} approved and deployed by {c['implementer']}")


def check_chg_03(data: dict, r: ControlResult) -> None:
    limit = data["cfg"]["emergency_review_days"]
    pop = [c for c in in_period(data) if c["emergency"] == "Y"]
    r.method, r.population, r.tested = "100% of emergency changes", len(pop), len(pop)
    for c in pop:
        t = data["tickets"].get(c["ticket_id"], {})
        pir = _d(t.get("pir_on", ""))
        if pir is None:
            r.deviations.append(f"{c['deploy_id']}: emergency change never reviewed")
        elif (pir - _d(c["deployed_on"])).days > limit:
            r.deviations.append(f"{c['deploy_id']}: reviewed after {(pir - _d(c['deployed_on'])).days} days "
                                f"(limit {limit})")


def check_chg_04(data: dict, r: ControlResult) -> None:
    pop = [c["deploy_id"] for c in in_period(data)
           if data["tickets"].get(c["ticket_id"], {}).get("status") == "approved" and c["emergency"] == "N"]
    n = sample_size(r.control["frequency"], len(pop))
    r.sample = draw_sample(pop, n, data["cfg"]["audit"]["sample_seed"])
    r.method = f"sample of {n} from {len(pop)} approved normal changes (seed recorded)"
    r.population, r.tested = len(pop), n
    by_id = {c["deploy_id"]: c for c in data["changes"]}
    for dep in r.sample:
        t = data["tickets"][by_id[dep]["ticket_id"]]
        missing = [k for k in ("test_evidence", "backout_plan") if t[k] != "Y"]
        if missing:
            r.deviations.append(f"{dep}: {t['ticket_id']} missing {' and '.join(m.replace('_', ' ') for m in missing)}")


def check_bkp_01(data: dict, r: ControlResult) -> None:
    cfg = data["cfg"]
    rows = [b for b in data["backups"] if b["system"] in cfg["critical_systems"]]
    days = sorted({b["date"] for b in rows})
    a = cfg["audit"]
    period_days = (_d(a["period_end"]) - _d(a["period_start"])).days + 1
    r.method, r.population, r.tested = "100% of the backup job log", len(rows), len(rows)
    r.notes.append(f"scope limitation: the backup tool keeps {len(days)} days of history "
                   f"({days[0]} to {days[-1]}), the audit period has {period_days} days")
    for sysname in cfg["critical_systems"]:
        jobs = [b for b in rows if b["system"] == sysname]
        ok = sum(b["status"] == "success" for b in jobs)
        rate = ok / len(jobs)
        line = f"{sysname}: {ok}/{len(jobs)} succeeded ({rate:.1%})"
        if rate < cfg["backup_success_target"]:
            r.deviations.append(line + f", below target {cfg['backup_success_target']:.0%}")
        else:
            r.notes.append(line)
        for b in jobs:
            if b["status"] == "failed" and not b["ticket"]:
                r.deviations.append(f"{sysname}: failed backup on {b['date']} has no incident ticket")


def check_bkp_02(data: dict, r: ControlResult) -> None:
    cfg = data["cfg"]
    as_of = _d(cfg["audit"]["as_of"])
    systems = sorted({x["system"] for x in data["restores"]})
    r.method, r.population, r.tested = "latest restore test for every system", len(systems), len(systems)
    for s in systems:
        latest = max((x for x in data["restores"] if x["system"] == s), key=lambda x: x["tested_on"])
        kind = "critical" if s in cfg["critical_systems"] else "other"
        limit = cfg["restore_test_max_age_days"][kind]
        age = (as_of - _d(latest["tested_on"])).days
        within_rto = float(latest["restored_in_hours"]) <= float(latest["rto_hours"])
        if age > limit:
            r.deviations.append(f"{s}: last restore test {latest['tested_on']} is {age} days old (limit {limit})")
        elif latest["result"] != "pass" or not within_rto:
            r.deviations.append(f"{s}: last restore test failed or missed RTO ({latest['restored_in_hours']} h "
                                f"vs {latest['rto_hours']} h)")
        else:
            r.notes.append(f"{s}: restored in {latest['restored_in_hours']} h on {latest['tested_on']} (RTO "
                           f"{latest['rto_hours']} h, {age} days ago)")


def check_pat_01(data: dict, r: ControlResult) -> None:
    cfg = data["cfg"]
    as_of = _d(cfg["audit"]["as_of"])
    rows = data["patches"]
    r.method, r.population, r.tested = "100% of patch records (VM tool export)", len(rows), len(rows)
    for p in rows:
        sla = cfg["sla_days"][p["severity"]]
        end = _d(p["installed"]) or as_of
        age = (end - _d(p["released"])).days
        if age <= sla:
            continue
        exc = data["patch_exc"].get(p["exception_id"]) if p["exception_id"] else None
        if exc and _d(exc["expires"]) >= as_of:
            r.notes.append(f"{p['host']} {p['patch_id']}: open {age} days, covered by {p['exception_id']} until "
                           f"{exc['expires']} ({exc['compensating']})")
            continue
        state = f"installed after {age} days" if p["installed"] else f"STILL OPEN after {age} days"
        r.deviations.append(f"{p['host']} {p['patch_id']} ({p['severity']}): {state} (SLA {sla})")


TESTS = {"CHG-01": check_chg_01, "CHG-02": check_chg_02, "CHG-03": check_chg_03, "CHG-04": check_chg_04,
         "BKP-01": check_bkp_01, "BKP-02": check_bkp_02, "PAT-01": check_pat_01}


def run(data: dict) -> list[ControlResult]:
    results = []
    for c in data["cfg"]["controls"]:
        if not design_ok(c):
            results.append(ControlResult(c, "DESIGN_DEFICIENT", method="test of design only; operating test skipped"))
            continue
        r = ControlResult(c, "")
        TESTS[c["id"]](data, r)
        r.conclusion = "NOT_EFFECTIVE" if r.deviations else "EFFECTIVE"
        results.append(r)
    return results


EVIDENCE = {"CHG": ["changes.csv", "tickets.csv"], "BKP": ["backups.csv", "restore_tests.csv"],
            "PAT": ["patches.csv", "patch_exceptions.json"], "JOB": []}


def findings(data: dict, results: list[ControlResult]) -> list[AuditFinding]:
    out = []
    audit_id = data["cfg"]["audit"]["id"]
    for r in results:
        c = r.control
        if r.conclusion == "EFFECTIVE":
            continue
        if r.conclusion == "DESIGN_DEFICIENT":
            condition = "No documented procedure and no named owner exist, so the control cannot operate reliably."
            cause = data["notes"].get(c["id"])
        else:
            shown = "; ".join(r.deviations[:3]) + (f"; and {len(r.deviations) - 3} more" if len(r.deviations) > 3 else "")
            condition = f"{len(r.deviations)} exception(s) in {r.tested} item(s) tested ({r.method}): {shown}."
            cause = data["notes"].get(c["id"])
        out.append(AuditFinding(f"{audit_id}-{len(out) + 1:02d}", c["id"], c["title"], c["severity_if_failed"],
                                condition, c["criteria"], cause, c["effect"], c["recommendation"],
                                EVIDENCE[c["id"][:3]]))
    return out


def main() -> int:
    data = load()
    a = data["cfg"]["audit"]
    results = run(data)
    print(f"{a['id']}  period {a['period_start']} to {a['period_end']}  as of {a['as_of']}  seed '{a['sample_seed']}'")
    print(f"{'control':<7} {'conclusion':<17} {'pop':>4} {'tested':>6} {'exc':>4}  method")
    for r in results:
        print(f"{r.control['id']:<7} {r.conclusion:<17} {r.population:>4} {r.tested:>6} {len(r.deviations):>4}  {r.method}")
        if r.sample:
            print(f"{'':<8}sample: {', '.join(r.sample)}")
        for dv in r.deviations:
            print(f"{'':<8}x {dv}")
        for n in r.notes:
            print(f"{'':<8}- {n}")
    print()
    for f in findings(data, results):
        print(f"{f.id} [{f.severity}] {f.control} {f.title}  -> {f.status}")
        for label in ("condition", "criteria", "cause", "effect", "recommendation"):
            print(f"    {label:<15}{getattr(f, label) or 'MISSING: agree the root cause with the owner before issuing'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
