"""AI system impact assessment checker (policy 08, Lesson 01 section 2.6).

An impact assessment asks what an AI system does to people: who is affected, which benefits
and harms it brings, how bad, how many people and how reversible each harm is, which
safeguards exist, and what the organization decided. ISO/IEC 42001 asks for one (clause 6.1.4,
Annex A.5) and ISO/IEC 42005:2025 is the guidance on how to run it. The method here is our own
example, not the text of either standard.

A filled assessment is JSON (see fixtures/impact_assessment_ai002.json). This module checks it
against the AI system register and the risk register, so a document that only *looks*
complete is caught:

    IA-01  a required field is missing
    IA-02  only users were considered: no affected party who is not a user
    IA-03  an affected party has no impact recorded
    IA-04  no benefits recorded (an impact assessment weighs benefits against harms)
    IA-05  no reasonably foreseeable misuse considered
    IA-06  invalid rating (severity/reach outside 1-4, unknown reversibility or party)
    IA-07  residual rating lowered with no tested or implemented safeguard (no credit given)
    IA-08  decision does not fit the residual level
    IA-09  a condition has no owner or no due date
    IA-10  sign-off: missing assessor or approver, assessor approved it, or approver authority too low
    IA-11  review: no triggers, review overdue, or next review more than 12 months away
    IA-12  stale against the register: other model version, or register's affected people missing
    IA-13  residual high/critical harm with no risk-register entry, or a link to an unknown risk
    IA-14  related assessments: DPIA missing for personal data; EU AI Act Art 27 FRIA missing
           when it applies (EU deployer that is a public body, or credit / insurance use)

Scoring (an example method; write yours down and keep it stable):
    score = severity x reach (each 1-4), +2 hard_to_reverse, +4 irreversible, +2 vulnerable party
    level = low < 5 <= medium < 9 <= high < 13 <= critical

    python 07-ai-governance/lab/impact_assessment.py
    python 07-ai-governance/lab/impact_assessment.py fixtures/impact_assessment_ai002_tickbox.json
"""

import argparse
import csv
import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml

LAB = Path(__file__).resolve().parent
FIX = LAB / "fixtures"
AS_OF = date(2026, 11, 15)

REQUIRED = ["assessment_id", "system_id", "assessed_on", "model_version", "assessor", "scope",
            "affected_parties", "impacts", "decision", "sign_off", "review"]
REVERSIBILITY_BONUS = {"reversible": 0, "hard_to_reverse": 2, "irreversible": 4}
LEVELS = ["low", "medium", "high", "critical"]
OUTCOMES = ["proceed", "proceed_with_conditions", "redesign", "do_not_deploy"]
# Which outcomes are allowed for the highest residual level.
ALLOWED_OUTCOMES = {
    "low": set(OUTCOMES),
    "medium": set(OUTCOMES),
    "high": {"proceed_with_conditions", "redesign", "do_not_deploy"},
    "critical": {"redesign", "do_not_deploy"},
}
AUTHORITY = ["business_owner", "ai_governance_office", "ciso", "board"]
REQUIRED_AUTHORITY = {"low": "business_owner", "medium": "ai_governance_office",
                      "high": "ciso", "critical": "board"}
CREDIT_STATUSES = {"tested", "implemented"}
FRIA_DOMAINS = {"credit", "insurance"}  # approximates Annex III point 5(b) and (c)


@dataclass
class IAFinding:
    code: str
    severity: str
    message: str


@dataclass
class HarmRating:
    impact_id: str
    party: str
    inherent_score: int
    inherent_level: str
    residual_score: int
    residual_level: str
    credited: bool
    risk_id: str = ""


@dataclass
class IAResult:
    assessment_id: str
    system_id: str
    findings: list = field(default_factory=list)
    harms: list = field(default_factory=list)
    max_residual: str = "low"
    eu_roles: list = field(default_factory=list)
    proposed_risks: list = field(default_factory=list)

    def codes(self) -> list:
        return sorted({f.code for f in self.findings})

    @property
    def acceptable(self) -> bool:
        return not any(f.severity in ("critical", "high") for f in self.findings)


def level(score: int) -> str:
    if score >= 13:
        return "critical"
    if score >= 9:
        return "high"
    if score >= 5:
        return "medium"
    return "low"


def score(severity: int, reach: int, reversibility: str, vulnerable: bool) -> int:
    return severity * reach + REVERSIBILITY_BONUS.get(reversibility, 0) + (2 if vulnerable else 0)


def eu_roles(ai_roles: list) -> list:
    """ISO/IEC 22989 roles are not EU AI Act roles. A rough first mapping for an org's own system:
    producing it or offering it under your name -> provider; using it under your authority -> deployer."""
    out = []
    if {"ai_producer", "ai_provider"} & set(ai_roles):
        out.append("provider")
    if "ai_customer" in ai_roles:
        out.append("deployer")
    return out


def load_register(path: Path = FIX / "systems_governed.yaml") -> dict:
    return {s["id"]: s for s in yaml.safe_load(path.read_text(encoding="utf-8"))}


def load_risks(path: Path = FIX / "risks_governed.csv") -> dict:
    with path.open(encoding="utf-8", newline="") as fh:
        return {r["risk_id"]: r for r in csv.DictReader(fh)}


def checkbox_review(a: dict) -> bool:
    """What a tick-box reviewer does: every section is present and not empty, so it passes."""
    return all(a.get(k) not in (None, "", [], {}) for k in REQUIRED if k != "decision") \
        and bool(a.get("decision", {}).get("outcome"))


def check(a: dict, register: dict, risks: dict, as_of: date = AS_OF) -> IAResult:
    res = IAResult(a.get("assessment_id", "?"), a.get("system_id", "?"))
    add = lambda code, sev, msg: res.findings.append(IAFinding(code, sev, msg))  # noqa: E731

    missing = [k for k in REQUIRED if a.get(k) in (None, "", [], {})]
    if missing:
        add("IA-01", "critical", f"missing required field(s): {', '.join(missing)}")
    system = register.get(a.get("system_id"))
    if system is None:
        add("IA-12", "high", f"system {a.get('system_id')} is not in the AI system register")
        system = {}
    res.eu_roles = eu_roles(system.get("ai_roles", []))

    parties = {p["id"]: p for p in a.get("affected_parties", [])}
    impacts = a.get("impacts", [])
    if parties and all(p.get("is_user") for p in parties.values()):
        add("IA-02", "high", "only users were considered; who else is affected (applicants, customers, the public)?")
    for pid in sorted(set(parties) - {i.get("party") for i in impacts}):
        add("IA-03", "medium", f"affected party {pid} ({parties[pid]['group']}) has no impact recorded")
    if impacts and not any(i.get("type") == "benefit" for i in impacts):
        add("IA-04", "medium", "no benefits recorded; the decision cannot weigh benefits against harms")
    harms = [i for i in impacts if i.get("type") == "harm"]
    if harms and not any(h.get("source") == "foreseeable_misuse" for h in harms):
        add("IA-05", "high", "no reasonably foreseeable misuse considered (only the intended use)")

    for h in harms:
        p = parties.get(h.get("party"))
        sev, reach, rev = h.get("severity"), h.get("reach"), h.get("reversibility")
        bad = [n for n, v in (("severity", sev), ("reach", reach)) if v not in (1, 2, 3, 4)]
        if p is None:
            bad.append(f"party {h.get('party')!r}")
        if rev not in REVERSIBILITY_BONUS:
            bad.append(f"reversibility {rev!r}")
        if bad:
            add("IA-06", "high", f"{h['id']}: invalid {', '.join(bad)}")
            continue
        vul = bool(p.get("vulnerable"))
        inh = score(sev, reach, rev, vul)
        credited = any(s.get("status") in CREDIT_STATUSES for s in h.get("safeguards", []))
        r = h.get("residual") or {}
        res_score = score(r.get("severity", sev), r.get("reach", reach), rev, vul)
        if res_score < inh and not credited:
            add("IA-07", "high", f"{h['id']}: residual lowered from {level(inh)} to {level(res_score)} "
                                 "with no tested or implemented safeguard; inherent rating used")
            res_score = inh
        res.harms.append(HarmRating(h["id"], h["party"], inh, level(inh), res_score, level(res_score),
                                    credited, h.get("risk_id", "")))

    res.max_residual = max((x.residual_level for x in res.harms), key=LEVELS.index, default="low")
    decision = a.get("decision", {})
    outcome = decision.get("outcome")
    if outcome not in OUTCOMES:
        add("IA-08", "high", f"unknown decision outcome {outcome!r}")
    elif outcome not in ALLOWED_OUTCOMES[res.max_residual]:
        add("IA-08", "critical" if res.max_residual == "critical" else "high",
            f"decision '{outcome}' does not fit the highest residual level '{res.max_residual}'")
    if outcome == "proceed_with_conditions" and not decision.get("conditions"):
        add("IA-08", "high", "'proceed_with_conditions' with no conditions")
    for c in decision.get("conditions", []):
        if not c.get("owner") or not c.get("due"):
            add("IA-09", "medium", f"condition {c.get('id', '?')} has no owner or no due date")

    signers = {s.get("role"): s for s in a.get("sign_off", [])}
    assessor, approver = signers.get("assessor"), signers.get("approver")
    if not assessor or not approver:
        add("IA-10", "high", "sign-off needs both an assessor and an approver")
    else:
        if assessor.get("name") == approver.get("name"):
            add("IA-10", "high", f"assessor '{assessor['name']}' also approved it (no separation of duties)")
        need = REQUIRED_AUTHORITY[res.max_residual]
        have = approver.get("authority", "")
        if have not in AUTHORITY or AUTHORITY.index(have) < AUTHORITY.index(need):
            add("IA-10", "high", f"approver authority '{have}' is below '{need}' needed for a "
                                 f"{res.max_residual} residual impact")

    review = a.get("review", {})
    if not review.get("triggers"):
        add("IA-11", "medium", "no review triggers (model change, new group, new use...)")
    try:
        nxt = date.fromisoformat(review.get("next_review", ""))
        done = date.fromisoformat(a.get("assessed_on", ""))
        if nxt < as_of:
            add("IA-11", "medium", f"review overdue since {nxt}")
        elif (nxt - done).days > 366:
            add("IA-11", "medium", "next review is more than 12 months after the assessment")
    except ValueError:
        add("IA-11", "medium", "next_review or assessed_on is not a date")

    if system:
        if a.get("model_version") != system.get("model"):
            add("IA-12", "high", f"assessed model '{a.get('model_version')}' but the register runs "
                                 f"'{system.get('model')}': re-assess")
        groups = " ".join(p.get("group", "").lower() for p in parties.values())
        for person in system.get("affected_people", []):
            if person.lower() not in groups:
                add("IA-12", "high", f"register lists '{person}' as affected; the assessment does not")

    for x in res.harms:
        if x.risk_id and x.risk_id not in risks:
            add("IA-13", "high", f"{x.impact_id} links to unknown risk {x.risk_id}")
        elif x.risk_id and risks[x.risk_id].get("system_id") != a.get("system_id"):
            add("IA-13", "high", f"{x.impact_id} links to {x.risk_id}, which belongs to another system")
        elif not x.risk_id and x.residual_level in ("high", "critical"):
            add("IA-13", "high", f"{x.impact_id} residual {x.residual_level} has no risk-register entry")
    res.proposed_risks = risk_register_rows(a, res)

    related = a.get("related_assessments", {})
    personal = {"personal", "sensitive_personal"} & set(system.get("data_classes", []))
    if personal and not related.get("dpia"):
        add("IA-14", "medium", "system processes personal data but no DPIA is linked")
    scope = a.get("scope", {})
    fria_needed = ("EU" in scope.get("jurisdictions", []) and "deployer" in res.eu_roles
                   and (scope.get("public_body") or FRIA_DOMAINS & set(system.get("use_domains", []))))
    fria = str(related.get("fria", ""))
    if fria_needed and (not fria or fria.startswith("not_required")):
        add("IA-14", "high", "EU AI Act Art 27 fundamental rights impact assessment applies but is not recorded")
    return res


def risk_register_rows(a: dict, res: IAResult) -> list:
    """The feed into the risk register: every residual medium-or-worse harm that has no risk entry
    becomes a proposed row (risk_register.py columns). A person still scores and owns it."""
    texts = {i["id"]: i for i in a.get("impacts", [])}
    rows = []
    for x in res.harms:
        if x.risk_id or x.residual_level == "low":
            continue
        h = texts[x.impact_id]
        rows.append({
            "risk_id": f"PROPOSED-{a.get('assessment_id')}-{x.impact_id}",
            "system_id": a.get("system_id"),
            "domain": h.get("category", "").capitalize(),
            "threat": h.get("description", ""),
            "asset": "Affected people: " + next((p["group"] for p in a["affected_parties"]
                                                 if p["id"] == x.party), "?"),
            "source": f"{a.get('assessment_id')} {x.impact_id} residual {x.residual_level}",
        })
    return rows


def report(a: dict, res: IAResult) -> str:
    lines = [f"{res.assessment_id} for {res.system_id}: checkbox review "
             f"{'PASS' if checkbox_review(a) else 'FAIL'}; real check "
             f"{'ACCEPTABLE' if res.acceptable else 'NOT ACCEPTABLE'}",
             f"  EU AI Act roles from the register's ISO/IEC 22989 roles: {', '.join(res.eu_roles) or '-'}",
             f"  decision: {a.get('decision', {}).get('outcome')}; highest residual: {res.max_residual}"]
    for x in res.harms:
        lines.append(f"  {x.impact_id:3} party {x.party}  inherent {x.inherent_score:>2} {x.inherent_level:8} "
                     f"residual {x.residual_score:>2} {x.residual_level:8} "
                     f"{'credited' if x.credited else 'no credit'}  {x.risk_id or '-'}")
    for f in res.findings:
        lines.append(f"  {f.severity:8} {f.code} {f.message}")
    for r in res.proposed_risks:
        lines.append(f"  feed -> {r['risk_id']}: {r['domain']} | {r['threat'][:60]}")
    return "\n".join(lines)


def main() -> None:
    p = argparse.ArgumentParser(description="Check a filled AI system impact assessment.")
    p.add_argument("assessment", nargs="?", default=str(FIX / "impact_assessment_ai002.json"))
    p.add_argument("--as-of", default=AS_OF.isoformat())
    args = p.parse_args()
    path = Path(args.assessment)
    if not path.is_absolute() and not path.exists():
        path = LAB / path
    a = json.loads(path.read_text(encoding="utf-8"))
    print(report(a, check(a, load_register(), load_risks(), date.fromisoformat(args.as_of))))


if __name__ == "__main__":
    main()
