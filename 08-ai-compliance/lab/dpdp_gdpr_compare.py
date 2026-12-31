"""DPDP Act 2023 + DPDP Rules 2025 vs GDPR: which obligations apply to one processing activity,
and where the gaps are (Lesson 02, section 2.7). Educational, not legal advice.

Input: a fake processing-activity record (a row of your record of processing, as a dict or JSON).
Output: a list of findings, one per provision, each tagged with the law and the section/article:

    MET       the record shows the control the provision needs
    GAP       the provision applies and the record does not show the control
    NOT_YET   DPDP duty not yet in force on the assessment date (plan for it anyway)
    NOTE      the provision has no equivalent in the other law, or needs a human to check

Section and article numbers were checked against the DPDP Act 2023 as published in the
Gazette of India (11 August 2023), the DPDP Rules 2025 (G.S.R. 846(E)) and the GDPR text
(Regulation (EU) 2016/679). Commencement dates are as reported for the November 2025
notifications: verify them in the official Gazette before relying on them.

Run from the repository root:
    python 08-ai-compliance/lab/dpdp_gdpr_compare.py                    # all fixture records
    python 08-ai-compliance/lab/dpdp_gdpr_compare.py --id loan-precheck  # one record
    python 08-ai-compliance/lab/dpdp_gdpr_compare.py --table             # the comparison table
"""

import argparse
import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import List, Optional

FIXTURE = Path(__file__).with_name("fixtures") / "processing_activities.json"

# Act sections 3-17 and Rules 3, 5-16 commence 18 months after publication (reported as
# 13 May 2027); s.6(9) and Rule 4 (consent-manager registration) after one year
# (13 November 2026). Verify the exact dates in the Gazette.
DPDP_MAIN_DUTIES_FROM = date(2027, 5, 13)
DPDP_CONSENT_MANAGER_FROM = date(2026, 11, 13)

GDPR_BASES = {"consent", "contract", "legal_obligation", "vital_interests", "public_task",
              "legitimate_interests"}                                   # Art 6(1)(a)-(f)
DPDP_GROUNDS = {"consent"} | {f"7({c})" for c in "abcdefghi"}            # s.4(1), s.6, s.7
EEA = "EU"   # the fixture uses "EU" for any EU/EEA member state

MET, GAP, NOT_YET, NOTE, NA = "MET", "GAP", "NOT_YET", "NOTE", "N/A"

# Provision-by-provision comparison (our own words). Used by --table and by the lesson.
COMPARISON = [
    # (topic, GDPR, DPDP, the difference that matters)
    ("Consent managers", "none", "s.2(g), s.6(7)-(9); Rule 4 + First Schedule",
     "DPDP lets people give, review and withdraw consent through a Board-registered intermediary"),
    ("Extra duties for big players", "Art 35 DPIA, Art 37 DPO (by test)",
     "s.10 + Rule 13 (Significant Data Fiduciary)",
     "DPDP: government notifies SDFs; DPO in India, independent data auditor, DPIA and audit every 12 months"),
    ("Right to nominate", "none", "s.14; Rule 14(4)",
     "DPDP lets a person name someone to act for them after death or incapacity"),
    ("Guardians", "Art 8 (child consent, 16 or lower to 13)", "s.2(j), s.9; Rules 10-11",
     "DPDP: the Data Principal includes the parent of a child (<18) or lawful guardian of a person with disability"),
    ("Duties of the person", "none", "s.15; Schedule item 5 (up to INR 10,000)",
     "DPDP puts duties on Data Principals: no impersonation, no false or frivolous complaints"),
    ("Cross-border transfers", "Chapter V, Art 44-49 (adequacy, safeguards, derogations)",
     "s.16; Rule 15; Rule 13(4) for SDFs",
     "DPDP allows transfers unless the government restricts a destination; stricter Indian laws still apply"),
    ("Portability", "Art 20", "none", "no DPDP right to receive data in a machine-readable format"),
    ("Objection", "Art 21", "none (withdraw consent, s.6(4))", "DPDP has no right to object to non-consent processing"),
    ("Automated decisions", "Art 22", "none (accuracy duty s.8(3))",
     "DPDP has no right to human intervention; only completeness, accuracy and consistency for decisions"),
    ("Lawful grounds", "Art 6(1)(a)-(f), six bases", "s.4 consent or s.7 certain legitimate uses",
     "no legitimate interests and no contract basis in DPDP"),
    ("Minimisation", "Art 5(1)(c) data minimisation", "s.6(1) consent limited to necessary data; s.8(7) erasure",
     "DPDP ties minimisation to consent and the specified purpose, not to a stand-alone principle"),
    ("Special categories", "Art 9", "none", "DPDP has no sensitive-data list; children are the protected group"),
    ("Children", "Art 8: 16 (member states may go down to 13)", "s.9: under 18, verifiable parental consent",
     "DPDP also bans tracking, behavioural monitoring and targeted ads aimed at children (s.9(3))"),
    ("Breach notice", "Art 33 (72 h, if risk) and Art 34 (if high risk)", "s.8(6); Rule 7",
     "DPDP: every breach, to the Board and each affected person; detailed Board report within 72 h"),
    ("Remedies", "Art 79 courts, Art 82 compensation, Art 83 fines",
     "s.27-28 Board inquiry, s.33 + Schedule penalties, s.34 to Consolidated Fund of India, s.39 bar on civil courts",
     "DPDP has no compensation route for the person; penalties go to the government"),
    ("Research", "Art 89 safeguards", "s.17(2)(b); Rule 16 + Second Schedule",
     "DPDP: Act does not apply if no decision specific to the person and standards are followed"),
    ("Public data", "no general exclusion", "s.3(c)(ii)",
     "DPDP does not apply to data the person made public themselves (or that law requires to be public)"),
]


@dataclass
class Finding:
    law: str        # "GDPR" or "DPDP"
    ref: str        # article or section, e.g. "Art 22" or "s.9(3)"
    topic: str
    status: str
    detail: str


@dataclass
class Report:
    record_id: str
    gdpr_applies: bool
    dpdp_applies: bool
    dpdp_scope: str
    findings: List[Finding] = field(default_factory=list)

    def gaps(self, law: Optional[str] = None) -> List[Finding]:
        return [f for f in self.findings if f.status == GAP and (law is None or f.law == law)]

    def refs(self, law: str, status: Optional[str] = None) -> List[str]:
        return [f.ref for f in self.findings if f.law == law and (status is None or f.status == status)]


# ---------------------------------------------------------------------------------------------
# Applicability
# ---------------------------------------------------------------------------------------------

def gdpr_applicability(rec: dict) -> bool:
    """Art 3(1) establishment in the EU, or Art 3(2) offering to / monitoring people in the EU."""
    if EEA in rec.get("established_in", []):
        return True
    targets_eu = EEA in rec.get("offers_goods_or_services_to", []) or EEA in rec.get("monitors_behaviour_in", [])
    return targets_eu and EEA in rec.get("data_subjects_in", [])


def dpdp_applicability(rec: dict) -> tuple:
    """Returns (applies, scope). s.3(a)/(b) territory, s.3(c)(ii) public data, s.17(1)(d) foreign contract."""
    if not rec.get("digital", True):
        return False, "not digital personal data (s.3(a): collected digitally or digitised later)"
    if rec.get("source") == "made_public_by_person":
        return False, "s.3(c)(ii)(A): data made public by the person; check the claim record by record"
    in_india = "IN" in rec.get("processing_in", [])
    offers_india = "IN" in rec.get("offers_goods_or_services_to", [])
    if not (in_india or offers_india):
        return False, "no processing in India and no offering to people in India (s.3(a), s.3(b))"
    if (in_india and "IN" not in rec.get("data_subjects_in", [])
            and rec.get("foreign_contract_for_non_indian_principals")):
        return True, "s.17(1)(d): only s.8(1) and s.8(5) apply (foreign people's data under a foreign contract)"
    return True, "full (s.3(a) processing in India)" if in_india else "full (s.3(b) offering to people in India)"


# ---------------------------------------------------------------------------------------------
# GDPR checks
# ---------------------------------------------------------------------------------------------

def _ctl(rec: dict, name: str, default=False):
    return rec.get("controls", {}).get(name, default)


def _gdpr(rec: dict) -> List[Finding]:
    out: List[Finding] = []
    add = lambda ref, topic, ok, detail_gap, detail_ok="": out.append(  # noqa: E731
        Finding("GDPR", ref, topic, MET if ok else GAP, detail_ok if ok else detail_gap))

    for p in rec.get("purposes", []):
        basis = p.get("gdpr_basis")
        add("Art 6(1)", f"lawful basis: {p['name']}", basis in GDPR_BASES,
            f"'{basis}' is not one of the six Art 6(1) bases", f"basis = {basis}")
        if basis == "legitimate_interests":
            add("Art 6(1)(f)", f"balancing test: {p['name']}", _ctl(rec, "lia_documented"),
                "legitimate interests needs a documented balancing test (LIA)", "LIA on file")
            add("Art 21(1)", f"objection route: {p['name']}", _ctl(rec, "objection_route"),
                "processing on legitimate interests needs a working objection route", "objection route exists")
        if p.get("direct_marketing"):
            add("Art 21(2)-(3)", f"marketing opt-out: {p['name']}", _ctl(rec, "objection_route"),
                "the right to object to direct marketing is absolute", "opt-out exists")

    extra = sorted(set(rec.get("fields_collected", [])) - set(rec.get("fields_needed", [])))
    add("Art 5(1)(c)", "data minimisation", not extra, f"fields collected but not needed: {extra}")

    if rec.get("special_category"):
        add("Art 9(2)", "special-category condition", _ctl(rec, "art9_condition"),
            "special-category data needs an Art 9(2) condition on top of Art 6")

    if rec.get("children"):
        add("Art 8(1)", "child consent (information society services)", _ctl(rec, "parental_consent"),
            "under 16 (or the member-state age, not below 13) needs parental consent")

    if any(p.get("gdpr_basis") in ("consent", "contract") for p in rec.get("purposes", [])):
        add("Art 20", "data portability", _ctl(rec, "portability_export"),
            "consent/contract processing by automated means: provide a machine-readable export")

    ad = rec.get("automated_decisions", {})
    if ad.get("significant") and ad.get("solely_automated"):
        add("Art 22", "solely automated significant decision", _ctl(rec, "art22_safeguards"),
            "needs an Art 22(2) exception plus human intervention, a way to give a view and to contest")

    ai = rec.get("ai", {})
    high_risk = ad.get("significant") or rec.get("special_category") or ai.get("trains_on_personal_data")
    if high_risk:
        add("Art 35", "DPIA", _ctl(rec, "dpia"), "likely high risk (AI, profiling or special data): run a DPIA")

    add("Art 33-34", "breach notification plan", _ctl(rec, "breach_hours_gdpr", 999) <= 72,
        "plan must reach the supervisory authority within 72 h (when there is risk)")

    for t in rec.get("transfers", []):
        if t["to"] != EEA:
            mech = t.get("gdpr_mechanism")
            add("Art 44-49", f"transfer to {t['to']}", mech in ("adequacy", "scc", "bcr", "derogation"),
                f"no Chapter V mechanism recorded (got {mech!r})", f"mechanism = {mech}")

    if EEA not in rec.get("established_in", []):
        add("Art 27", "EU representative", _ctl(rec, "eu_representative"),
            "a controller outside the EU caught by Art 3(2) usually needs an EU representative")

    out.append(Finding("GDPR", "Art 82", "compensation exposure", NOTE,
                       "people can claim compensation for material or non-material damage"))
    return out


# ---------------------------------------------------------------------------------------------
# DPDP checks
# ---------------------------------------------------------------------------------------------

def _dpdp(rec: dict, on: date, scope: str) -> List[Finding]:
    out: List[Finding] = []
    in_force = on >= DPDP_MAIN_DUTIES_FROM

    def add(ref, topic, ok, detail_gap, detail_ok=""):
        if ok:
            out.append(Finding("DPDP", ref, topic, MET, detail_ok))
        elif not in_force:
            out.append(Finding("DPDP", ref, topic, NOT_YET,
                               f"{detail_gap} (in force from {DPDP_MAIN_DUTIES_FROM}; build it now)"))
        else:
            out.append(Finding("DPDP", ref, topic, GAP, detail_gap))

    # Only s.8(1) (fiduciary stays responsible) and s.8(5) (security) survive s.17(1)(d).
    add("s.8(5); Rule 6", "reasonable security safeguards incl. 1-year logs",
        _ctl(rec, "security_safeguards") and _ctl(rec, "log_retention_days", 0) >= 365,
        "safeguards must include access control, logging and monitoring, backups and logs kept for 1 year")
    if scope.startswith("s.17(1)(d)"):
        out.append(Finding("DPDP", "s.17(1)(d)", "foreign-contract exemption", NOTE,
                           "Chapters II-III and s.16 do not apply except s.8(1), s.8(5); GDPR still applies via the client"))
        return out

    for p in rec.get("purposes", []):
        ground = p.get("dpdp_ground")
        ok = ground in DPDP_GROUNDS
        hint = ""
        if not ok and p.get("gdpr_basis") == "legitimate_interests":
            hint = "; DPDP has no legitimate-interests ground: get consent or fit a listed s.7 use"
        elif not ok and ground == "contract":
            hint = "; DPDP has no contract basis: consent, or s.7(a) only if data was given voluntarily for that purpose"
        add("s.4(1); s.6; s.7", f"ground: {p['name']}", ok, f"'{ground}' is not consent or a s.7 use{hint}",
            f"ground = {ground}")

    if any(p.get("dpdp_ground") == "consent" for p in rec.get("purposes", [])):
        add("s.5; Rule 3", "itemised notice", _ctl(rec, "notice_itemised"),
            "notice must itemise the data and the purpose, stand alone, and link to withdrawal, rights and complaint")
        add("s.6(4)", "withdrawal as easy as consent", _ctl(rec, "withdrawal_as_easy"),
            "withdrawing consent must be as easy as giving it")
        extra = sorted(set(rec.get("fields_collected", [])) - set(rec.get("fields_needed", [])))
        add("s.6(1)", "consent limited to necessary data", not extra,
            f"consent covers fields not needed for the specified purpose: {extra}")

    cm = _ctl(rec, "consent_manager", None)
    if cm is not None:
        if on < DPDP_CONSENT_MANAGER_FROM:
            out.append(Finding("DPDP", "s.6(9); Rule 4", "consent manager registration", NOT_YET,
                               f"registration opens {DPDP_CONSENT_MANAGER_FROM}"))
        elif cm == "registered":
            out.append(Finding("DPDP", "s.6(9); Rule 4", "consent manager registration", MET,
                               "consent manager is registered with the Board"))
        else:
            out.append(Finding("DPDP", "s.6(9); Rule 4", "consent manager registration", GAP,
                               "consent managers must be registered with the Board (Indian company, net worth >= INR 2 crore)"))

    ad = rec.get("automated_decisions", {})
    if ad.get("significant"):
        add("s.8(3)", "accuracy for decisions about the person", _ctl(rec, "accuracy_checks"),
            "data used to make a decision about the person must be complete, accurate and consistent")
        out.append(Finding("DPDP", "(none)", "automated decisions", NOTE,
                           "no Art 22-style right in DPDP; human review is still good design and GDPR may need it"))

    add("s.8(6); Rule 7", "breach intimation",
        _ctl(rec, "breach_board_without_delay") and _ctl(rec, "notify_each_principal")
        and _ctl(rec, "breach_detailed_report_hours", 999) <= 72,
        "every breach: Board and each affected person without delay, detailed Board report within 72 h")

    ai = rec.get("ai", {})
    add("s.8(7); s.12(3)", "erasure reaches every copy",
        _ctl(rec, "erasure_propagates") or not (ai.get("rag_over_personal_data") or ai.get("trains_on_personal_data")),
        "erasure on withdrawal or end of purpose must reach index, cache, logs and training queues")
    add("s.8(9); Rule 9", "published contact person", _ctl(rec, "contact_published"),
        "publish the DPO or a contact person who can answer about processing")
    add("s.13; Rule 14(3)", "grievance redressal within 90 days", _ctl(rec, "grievance_days", 999) <= 90,
        "grievances must be answered within the published period, at most 90 days")
    add("s.14; Rule 14(4)", "nomination", _ctl(rec, "nomination_supported"),
        "let people nominate someone to act after death or incapacity")

    if rec.get("children"):
        add("s.9(1); Rule 10", "verifiable parental consent (under 18)", _ctl(rec, "parental_consent"),
            "verifiable consent of the parent before processing a child's data")
        add("s.9(3)", "no tracking, behavioural monitoring or targeted ads at children",
            not (rec.get("tracks_children") or rec.get("targeted_ads_to_children")),
            "tracking, behavioural monitoring or targeted advertising directed at children is barred")

    if rec.get("significant_data_fiduciary"):
        add("s.10(2)(a)", "DPO based in India", _ctl(rec, "dpo") and _ctl(rec, "dpo_in_india"),
            "SDF needs a DPO based in India, answerable to the board")
        add("s.10(2)(b)", "independent data auditor", _ctl(rec, "independent_data_auditor"),
            "SDF must appoint an independent data auditor")
        add("s.10(2)(c); Rule 13(1)-(2)", "DPIA and audit every 12 months", _ctl(rec, "annual_dpia_audit"),
            "SDF: DPIA and audit every 12 months, significant observations reported to the Board")
        if ai.get("trains_on_personal_data") or ai.get("rag_over_personal_data") or ad.get("significant"):
            add("Rule 13(3)", "due diligence on algorithmic software", _ctl(rec, "algorithmic_due_diligence"),
                "SDF must check that algorithmic software is not likely to risk people's rights")

    for t in rec.get("transfers", []):
        if t["to"] == "IN":
            continue
        if t.get("dpdp_restricted_destination"):
            add("s.16(1)", f"transfer to {t['to']}", False, "destination restricted by government notification")
        elif rec.get("significant_data_fiduciary") and t.get("specified_data"):
            add("Rule 13(4)", f"transfer to {t['to']}", False,
                "SDF: data specified by the government (and its traffic data) must stay in India")
        else:
            out.append(Finding("DPDP", "s.16; Rule 15", f"transfer to {t['to']}", NOTE,
                               "allowed unless restricted; check sector rules that are stricter (s.16(2))"))

    out.append(Finding("DPDP", "(none)", "portability and objection", NOTE,
                       "DPDP has no portability or objection right; GDPR users may still need both"))
    out.append(Finding("DPDP", "s.33-34; s.39", "remedies", NOTE,
                       "Board penalties only (to the Consolidated Fund of India); no compensation claim under the Act"))
    return out


def assess(rec: dict, on: date) -> Report:
    gdpr = gdpr_applicability(rec)
    dpdp, scope = dpdp_applicability(rec)
    rep = Report(rec["id"], gdpr, dpdp, scope)
    if gdpr:
        rep.findings += _gdpr(rec)
    elif rec.get("processor_for_eu_controller"):
        rep.findings.append(Finding("GDPR", "Art 28; Art 46", "processor for an EU controller", NOTE,
                                    "not caught by Art 3 directly, but bound by the Art 28 contract and the "
                                    "client's Chapter V safeguard (for example SCCs)"))
    if dpdp:
        rep.findings += _dpdp(rec, on, scope)
    return rep


def load_records(path: Path = FIXTURE) -> List[dict]:
    return json.loads(path.read_text(encoding="utf-8"))["records"]


def render(rep: Report) -> str:
    lines = [f"== {rep.record_id}: GDPR {'applies' if rep.gdpr_applies else 'does not apply'}; "
             f"DPDP {'applies' if rep.dpdp_applies else 'does not apply'} [{rep.dpdp_scope}]"]
    for f in rep.findings:
        if f.status in (GAP, NOT_YET, NOTE):
            lines.append(f"  {f.status:<8}{f.law:<5} {f.ref:<28} {f.topic}: {f.detail}")
    n_gdpr, n_dpdp = len(rep.gaps("GDPR")), len(rep.gaps("DPDP"))
    n_later = sum(f.status == NOT_YET for f in rep.findings)
    lines.append(f"  gaps: GDPR {n_gdpr}, DPDP {n_dpdp}; DPDP not yet in force: {n_later}; "
                 f"MET: {sum(f.status == MET for f in rep.findings)}")
    return "\n".join(lines)


def render_table() -> str:
    rows = ["| Topic | GDPR | DPDP Act / Rules | What differs |", "|---|---|---|---|"]
    rows += [f"| {t} | {g} | {d} | {w} |" for t, g, d, w in COMPARISON]
    return "\n".join(rows)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--id", help="assess one record from the fixture")
    ap.add_argument("--on", default="2026-12-31", help="assessment date (YYYY-MM-DD)")
    ap.add_argument("--table", action="store_true", help="print the provision-by-provision table")
    args = ap.parse_args(argv)
    if args.table:
        print(render_table())
        return 0
    on = date.fromisoformat(args.on)
    for rec in load_records():
        if args.id and rec["id"] != args.id:
            continue
        print(render(assess(rec, on)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
