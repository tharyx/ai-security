"""CIS Controls v8.1 Implementation Group 1 (IG1) self-assessment scorer.

CIS Controls v8.1 (June 2024) has 18 Controls and 153 Safeguards. IG1, "essential cyber
hygiene", is 56 of them; IG2 adds 74 (130 in all); IG3 is all 153. The IG1 IDs, their
security function and asset type below were read from the CIS Controls v8.1 guide.
The labels are our own short words, not CIS text: read the guide for the real wording.

Scoring (a simple, transparent house rule, not an official CIS method):
    implemented                       1.0
    implemented but no evidence       0.5  (a claim is not a control)   -> IG-02
    partial                           0.5
    not_implemented / not assessed    0.0                                -> IG-01 for not assessed
    not_applicable with a reason      left out of the denominator
    not_applicable with no reason     0.0                                -> IG-03
    not_applicable on a "never N/A"   0.0  (every company has these)    -> IG-04

Other findings:
    IG-05  the row cites a safeguard that is not in IG1 (IG2/IG3 or unknown ID)
    IG-06  the row has no owner
    IG-07  the row was last reviewed more than REVIEW_DAYS ago

    python cybersecurity-track/04-risk-management-and-iso27001/lab/cis_ig1_scorer.py
"""

import json
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
SAMPLE = HERE / "samples" / "cis_ig1_selfassessment.json"
AS_OF = date(2026, 12, 31)          # fixed "today" so the lab is deterministic
REVIEW_DAYS = 365

CONTROLS = {
    1: "Enterprise asset inventory", 2: "Software asset inventory", 3: "Data protection",
    4: "Secure configuration", 5: "Account management", 6: "Access control management",
    7: "Continuous vulnerability management", 8: "Audit log management",
    9: "Email and browser protections", 10: "Malware defenses", 11: "Data recovery",
    12: "Network infrastructure management", 13: "Network monitoring and defense",
    14: "Security awareness and skills training", 15: "Service provider management",
    16: "Application software security", 17: "Incident response management",
    18: "Penetration testing",
}

# id: (our short label, CIS security function, CIS asset type)
IG1 = {
    "1.1": ("detailed asset inventory", "Identify", "Devices"),
    "1.2": ("deal with unauthorised assets", "Respond", "Devices"),
    "2.1": ("software inventory", "Identify", "Software"),
    "2.2": ("only supported software", "Identify", "Software"),
    "2.3": ("deal with unauthorised software", "Respond", "Software"),
    "3.1": ("data management process", "Govern", "Data"),
    "3.2": ("data inventory", "Identify", "Data"),
    "3.3": ("data access control lists", "Protect", "Data"),
    "3.4": ("data retention", "Protect", "Data"),
    "3.5": ("secure data disposal", "Protect", "Data"),
    "3.6": ("encrypt end-user devices", "Protect", "Data"),
    "4.1": ("secure configuration process", "Govern", "Documentation"),
    "4.2": ("secure configuration process for network gear", "Govern", "Documentation"),
    "4.3": ("automatic session locking", "Protect", "Devices"),
    "4.4": ("firewall on servers", "Protect", "Devices"),
    "4.5": ("firewall on end-user devices", "Protect", "Devices"),
    "4.6": ("secure management of assets and software", "Protect", "Devices"),
    "4.7": ("manage default accounts", "Protect", "Users"),
    "5.1": ("account inventory", "Identify", "Users"),
    "5.2": ("unique passwords", "Protect", "Users"),
    "5.3": ("disable dormant accounts", "Protect", "Users"),
    "5.4": ("admin rights only on dedicated admin accounts", "Protect", "Users"),
    "6.1": ("access granting process", "Govern", "Documentation"),
    "6.2": ("access revoking process", "Govern", "Documentation"),
    "6.3": ("MFA on externally exposed apps", "Protect", "Users"),
    "6.4": ("MFA on remote network access", "Protect", "Users"),
    "6.5": ("MFA on administrative access", "Protect", "Users"),
    "7.1": ("vulnerability management process", "Govern", "Documentation"),
    "7.2": ("remediation process", "Govern", "Documentation"),
    "7.3": ("automated OS patching", "Protect", "Software"),
    "7.4": ("automated application patching", "Protect", "Software"),
    "8.1": ("audit log management process", "Govern", "Documentation"),
    "8.2": ("collect audit logs", "Detect", "Data"),
    "8.3": ("enough audit log storage", "Protect", "Data"),
    "9.1": ("only supported browsers and mail clients", "Protect", "Software"),
    "9.2": ("DNS filtering", "Protect", "Devices"),
    "10.1": ("anti-malware deployed", "Detect", "Devices"),
    "10.2": ("automatic anti-malware updates", "Protect", "Devices"),
    "10.3": ("autorun/autoplay off for removable media", "Protect", "Devices"),
    "11.1": ("data recovery process", "Govern", "Documentation"),
    "11.2": ("automated backups", "Recover", "Data"),
    "11.3": ("protect recovery data", "Protect", "Data"),
    "11.4": ("isolated copy of recovery data", "Recover", "Data"),
    "12.1": ("network infrastructure up to date", "Protect", "Network"),
    "14.1": ("security awareness programme", "Govern", "Documentation"),
    "14.2": ("training: social engineering", "Protect", "Users"),
    "14.3": ("training: authentication", "Protect", "Users"),
    "14.4": ("training: data handling", "Protect", "Users"),
    "14.5": ("training: unintentional data exposure", "Protect", "Users"),
    "14.6": ("training: recognise and report incidents", "Protect", "Users"),
    "14.7": ("training: report missing security updates", "Protect", "Users"),
    "14.8": ("training: insecure networks", "Protect", "Users"),
    "15.1": ("service provider inventory", "Identify", "Users"),
    "17.1": ("people named to handle incidents", "Respond", "Users"),
    "17.2": ("contact details for reporting incidents", "Govern", "Documentation"),
    "17.3": ("enterprise process for reporting incidents", "Govern", "Documentation"),
}

# Every company has assets, accounts, data to back up and incidents to handle.
NEVER_NA = {"1.1", "2.1", "3.2", "5.1", "6.2", "8.2", "11.2", "11.4", "14.1", "17.1"}

POINTS = {"implemented": 1.0, "partial": 0.5, "not_implemented": 0.0}


@dataclass
class Finding:
    code: str
    safeguard: str
    message: str


@dataclass
class Result:
    score_pct: float
    scored: int
    excluded: int
    by_control: dict
    by_function: dict
    findings: list = field(default_factory=list)
    gaps: list = field(default_factory=list)       # (safeguard, label, points) sorted, worst first


def control_of(sid: str) -> int:
    return int(sid.split(".")[0])


def sort_key(sid: str) -> tuple:
    try:
        return tuple(int(x) for x in sid.split("."))
    except ValueError:
        return (999,)


def claimed_pct(assessment: dict) -> float:
    """What the self-assessment says about itself, if you take every row at face value."""
    rows = {str(r["id"]): r for r in assessment.get("safeguards", []) if str(r["id"]) in IG1}
    pts = [POINTS.get(str(r.get("status", "")).lower(), 0.0) for r in rows.values()
           if str(r.get("status", "")).lower() != "not_applicable"]
    return round(100 * sum(pts) / len(pts), 1) if pts else 0.0


def load(path: Path = SAMPLE) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def score(assessment: dict, as_of: date = AS_OF) -> Result:
    rows = {str(r["id"]): r for r in assessment.get("safeguards", [])}
    findings: list = []
    points: dict = {}
    excluded = 0

    for sid in rows:
        if sid not in IG1:
            findings.append(Finding("IG-05", sid, "not an IG1 safeguard in v8.1 (IG2/IG3 or unknown "
                                                  "ID): it does not count towards the IG1 score"))

    for sid, (label, _func, _asset) in IG1.items():
        row = rows.get(sid)
        if row is None:
            findings.append(Finding("IG-01", sid, f"not assessed ({label}); scored 0"))
            points[sid] = 0.0
            continue
        status = str(row.get("status", "")).strip().lower()
        if status == "not_applicable":
            reason = str(row.get("na_reason", "")).strip()
            if sid in NEVER_NA:
                findings.append(Finding("IG-04", sid, f"marked N/A, but every enterprise needs "
                                                      f"'{label}'; scored 0"))
                points[sid] = 0.0
            elif not reason:
                findings.append(Finding("IG-03", sid, "marked N/A with no reason; scored 0"))
                points[sid] = 0.0
            else:
                excluded += 1
                continue
        elif status == "implemented" and not row.get("evidence"):
            findings.append(Finding("IG-02", sid, "claimed implemented with no evidence; scored 0.5"))
            points[sid] = 0.5
        else:
            points[sid] = POINTS.get(status, 0.0)

        if not str(row.get("owner", "")).strip():
            findings.append(Finding("IG-06", sid, "no owner"))
        reviewed = str(row.get("last_reviewed", "")).strip()
        if reviewed:
            age = (as_of - date.fromisoformat(reviewed)).days
            if age > REVIEW_DAYS:
                findings.append(Finding("IG-07", sid, f"last reviewed {reviewed} ({age} days ago)"))
        else:
            findings.append(Finding("IG-07", sid, "never reviewed"))

    def pct(ids):
        ids = [i for i in ids if i in points]
        return round(100 * sum(points[i] for i in ids) / len(ids), 1) if ids else None

    by_control = {c: pct([s for s in IG1 if control_of(s) == c])
                  for c in sorted({control_of(s) for s in IG1})}
    functions = sorted({f for _, f, _ in IG1.values()})
    by_function = {f: pct([s for s, v in IG1.items() if v[1] == f]) for f in functions}
    gaps = sorted(((s, IG1[s][0], p) for s, p in points.items() if p < 1.0),
                  key=lambda g: (g[2], sort_key(g[0])))
    return Result(pct(list(points)) or 0.0, len(points), excluded, by_control, by_function,
                  sorted(findings, key=lambda f: (f.code, sort_key(f.safeguard))), gaps)


def report(result: Result, company: str = "", claimed: float = None) -> str:
    out = [f"CIS Controls v8.1 IG1 self-assessment{(' - ' + company) if company else ''}"]
    if claimed is not None:
        out.append(f"Claimed by the team (rows at face value, N/A dropped): {claimed}%")
    out += [f"Scored after checks {result.score_pct}%  ({result.scored} scored, {result.excluded} N/A with reason, "
           f"{len(IG1)} IG1 safeguards in all)", "", "By control:"]
    for c, p in result.by_control.items():
        out.append(f"  {c:>2} {CONTROLS[c]:<38} {'-' if p is None else str(p) + '%'}")
    out += ["", "By CIS security function:"]
    out += [f"  {f:<9} {'-' if p is None else str(p) + '%'}" for f, p in result.by_function.items()]
    out += ["", "Fix first (lowest points, then control order):"]
    out += [f"  {s:<5} {label} ({p})" for s, label, p in result.gaps[:8]]
    out += ["", f"Findings ({len(result.findings)}):"]
    out += [f"  {f.code}  {f.safeguard:<5} {f.message}" for f in result.findings]
    return "\n".join(out)


def main() -> int:
    data = load()
    print(report(score(data), data.get("company", ""), claimed_pct(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
