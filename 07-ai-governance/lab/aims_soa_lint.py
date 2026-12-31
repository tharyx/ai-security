"""ISO/IEC 42001 control-level Statement of Applicability (SoA) linter, scope reconciliation
and readiness scorecard.

Lesson 04 (ISO/IEC 42001 AI management system). All data is FAKE.

Input: one YAML file (see fixtures/aims_soa.yaml) with five parts:
    scope                   the AIMS scope: statement, units, locations, roles, interfaces,
                            in-scope systems and exclusions (each with a reason)
    inventory               the AI systems the organisation knows about, each with its
                            ISO/IEC 22989 role(s) for that system, status and tier
    soa                     one row per Annex A control: applicable or not, justification,
                            status, evidence paths, and optional per-system exclusions
    documented_information  where each piece of mandatory documented information lives
    readiness               maturity 0-4 per clause 4-10 (stretch: readiness scorecard)

Annex A of ISO/IEC 42001:2023 has 38 controls in nine areas (A.2-A.10), counted from public
summaries of the standard. The IDs are listed below; the labels are this lab's own short
paraphrases, NOT the standard's titles or text. Check IDs against your licensed copy.

Findings (code, severity):
    SOA-01 high    Annex A control has no SoA row
    SOA-02 medium  row uses an ID that is not an Annex A control (an ISO/IEC 27001 ID, a typo)
    SOA-03 medium  the same control appears twice
    SOA-04 high    control (or one system) excluded with no justification
    SOA-05 high    status "implemented" but no evidence path
    SOA-06 medium  evidence path does not exist (only checked when a base folder is given)
    SOA-07 low     applicable but not implemented yet (partial / planned / not_started)
    SOA-08 medium  use-only system (or a use-only organisation) marks a development control
                   N/A with no reason
    SOA-09 high    exclusion contradicts the ISO/IEC 22989 role: a development control is
                   excluded although an in-scope system is one the organisation builds or
                   provides (producer / provider role)
    SOA-10 medium  control excluded although a main clause requires the same thing anyway
    SOA-11 high    row names a system that is not in the inventory
    SOA-12 low     row names a system that is outside the AIMS scope
    SOA-13 medium  status value not recognised
    SCOPE-01 high  system in the inventory is neither in scope nor excluded (silent exclusion)
    SCOPE-02 high  exclusion has no reason
    SCOPE-03 high  scope names a system that is not in the inventory
    SCOPE-04 medium scope statement is missing a boundary element (units, locations, roles,
                   interfaces) or the statement itself
    SCOPE-05 low   in-scope system has no ISO/IEC 22989 role recorded, so applicability
                   cannot be checked
    SCOPE-06 medium high-tier system in production or pilot is excluded from scope
    DOC-01  high   mandatory documented information missing (or its path does not exist)

naive_review() is the baseline an AI assistant or a hurried consultant produces: "38 rows,
every row has a status, looks complete". It passes the planted fixture.

    python 07-ai-governance/lab/aims_soa_lint.py
    python 07-ai-governance/lab/aims_soa_lint.py 07-ai-governance/lab/fixtures/aims_soa_clean.yaml
    python 07-ai-governance/lab/aims_soa_lint.py --naive
    python 07-ai-governance/lab/aims_soa_lint.py --readiness
"""

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
DEFAULT_FIXTURE = HERE / "fixtures" / "aims_soa.yaml"
DEFAULT_BASE = HERE.parent          # evidence paths are relative to 07-ai-governance/

# Annex A IDs (public structure) -> (area, this lab's own short label)
ANNEX_A = {
    "A.2.2": ("A.2", "documented AI policy"),
    "A.2.3": ("A.2", "AI policy fits the other policies"),
    "A.2.4": ("A.2", "AI policy reviewed on schedule"),
    "A.3.2": ("A.3", "AI roles assigned"),
    "A.3.3": ("A.3", "way to raise concerns"),
    "A.4.2": ("A.4", "resources recorded per system"),
    "A.4.3": ("A.4", "data resources recorded"),
    "A.4.4": ("A.4", "tools recorded"),
    "A.4.5": ("A.4", "compute and system resources recorded"),
    "A.4.6": ("A.4", "people and skills recorded"),
    "A.5.2": ("A.5", "impact assessment process"),
    "A.5.3": ("A.5", "impact assessments kept"),
    "A.5.4": ("A.5", "impact on individuals and groups"),
    "A.5.5": ("A.5", "impact on society"),
    "A.6.1.2": ("A.6", "goals for responsible development"),
    "A.6.1.3": ("A.6", "responsible design and build process"),
    "A.6.2.2": ("A.6", "requirements written down"),
    "A.6.2.3": ("A.6", "design and build recorded"),
    "A.6.2.4": ("A.6", "verification and validation"),
    "A.6.2.5": ("A.6", "deployment plan and approval"),
    "A.6.2.6": ("A.6", "operation and monitoring"),
    "A.6.2.7": ("A.6", "technical documentation"),
    "A.6.2.8": ("A.6", "event logging decided per phase"),
    "A.7.2": ("A.7", "data management for development"),
    "A.7.3": ("A.7", "how data is acquired"),
    "A.7.4": ("A.7", "data quality requirements"),
    "A.7.5": ("A.7", "data provenance"),
    "A.7.6": ("A.7", "data preparation methods"),
    "A.8.2": ("A.8", "documentation for users"),
    "A.8.3": ("A.8", "external reporting of adverse impacts"),
    "A.8.4": ("A.8", "incident communication plan"),
    "A.8.5": ("A.8", "information duties to interested parties"),
    "A.9.2": ("A.9", "process for responsible use"),
    "A.9.3": ("A.9", "goals for responsible use"),
    "A.9.4": ("A.9", "used as intended"),
    "A.10.2": ("A.10", "responsibilities split with partners"),
    "A.10.3": ("A.10", "supplier management"),
    "A.10.4": ("A.10", "customer needs considered"),
}
AREAS = ("A.2", "A.3", "A.4", "A.5", "A.6", "A.7", "A.8", "A.9", "A.10")

# Controls about BUILDING an AI system. A use-only organisation may well exclude these, but it
# must say why. This set is the lab's simplification; your certification body may disagree
# (for example, a deployer still validates what it buys, so A.6.2.4 is not in the set).
DEVELOPMENT_CONTROLS = {"A.6.1.2", "A.6.1.3", "A.6.2.2", "A.6.2.3", "A.6.2.7", "A.7.2", "A.7.6"}

# ISO/IEC 22989 stakeholder roles, written as identifiers.
ROLES = {"ai_provider", "ai_producer", "ai_customer", "ai_partner", "ai_subject",
         "relevant_authority"}
BUILD_ROLES = {"ai_producer", "ai_provider"}          # the lab treats these as "builds/provides"

# Excluding these controls makes little sense: a main clause already requires the same thing.
CLAUSE_BACKED = {"A.2.2": "5.2 (AI policy)", "A.3.2": "5.3 (roles)",
                 "A.5.2": "6.1.4 (AI system impact assessment)"}

STATUSES = {"implemented", "partial", "planned", "not_started"}
SCOPE_ELEMENTS = ("statement", "units", "locations", "roles", "interfaces")

# Mandatory documented information by clause, as commonly listed (verify in your copy).
MANDATORY_DOCS = {
    "4.3": "AIMS scope",
    "5.2": "AI policy",
    "6.1.2": "AI risk assessment process",
    "6.1.3": "AI risk treatment process and Statement of Applicability",
    "6.1.4": "AI system impact assessment process",
    "6.2": "AI objectives",
    "7.2": "evidence of competence",
    "8.1": "evidence that processes ran as planned",
    "8.2": "results of AI risk assessments",
    "8.3": "results of AI risk treatment",
    "8.4": "results of AI system impact assessments",
    "9.1": "monitoring and measurement results",
    "9.2": "internal audit programme and results",
    "9.3": "management review results",
    "10.2": "nonconformities and corrective actions",
}

CLAUSES = ("4", "5", "6", "7", "8", "9", "10")
MATURITY = {0: "absent", 1: "ad hoc", 2: "defined", 3: "operating", 4: "measured and improving"}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Finding:
    code: str
    ref: str
    severity: str
    detail: str


def load(path) -> dict:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def _id_key(cid: str):
    return tuple(int(p) if p.isdigit() else 0 for p in cid.replace("A.", "").split("."))


def _sorted(findings):
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.code, f.ref))


def _is_external(evidence: str) -> bool:
    return "://" in evidence or evidence.startswith(("ticket:", "record:"))


def _inventory(doc):
    return {str(s["id"]): s for s in doc.get("inventory") or []}


def _roles(system) -> set:
    return set(system.get("roles") or [])


def _in_scope(doc) -> list:
    return [str(s) for s in (doc.get("scope") or {}).get("in_scope_systems") or []]


def _is_use_only(system) -> bool:
    roles = _roles(system)
    return bool(roles) and not roles & BUILD_ROLES


# ------------------------------------------------------------------ SoA rows


def check_soa(doc, base=None) -> list:
    inventory = _inventory(doc)
    in_scope = set(_in_scope(doc))
    scoped_systems = [inventory[s] for s in in_scope if s in inventory]
    builders = sorted(str(s["id"]) for s in scoped_systems if _roles(s) & BUILD_ROLES)
    org_use_only = bool(scoped_systems) and all(_is_use_only(s) for s in scoped_systems)

    findings = []
    seen = set()
    for row in doc.get("soa") or []:
        cid = str(row.get("id", ""))
        if cid not in ANNEX_A:
            findings.append(Finding("SOA-02", cid, "medium",
                                    "not an ISO/IEC 42001 Annex A control ID (27001 ID or typo?)"))
            continue
        if cid in seen:
            findings.append(Finding("SOA-03", cid, "medium", "control listed more than once"))
            continue
        seen.add(cid)

        applicable = bool(row.get("applicable", True))
        reason = (row.get("justification") or "").strip()
        status = str(row.get("status", "not_started")).lower()
        evidence = [str(e) for e in row.get("evidence") or []]
        dev = cid in DEVELOPMENT_CONTROLS

        # systems named in the row
        named = [str(s) for s in row.get("applies_to") or []]
        per_system = row.get("not_applicable_to") or []
        named += [str(x.get("system")) for x in per_system]
        for sid in named:
            if sid not in inventory:
                findings.append(Finding("SOA-11", f"{cid}/{sid}", "high",
                                        f"names {sid}, which is not in the AI system inventory"))
            elif sid not in in_scope:
                findings.append(Finding("SOA-12", f"{cid}/{sid}", "low",
                                        f"names {sid}, which is outside the AIMS scope"))

        if not applicable:
            if not reason:
                if dev and org_use_only:
                    findings.append(Finding("SOA-08", cid, "medium",
                                            "use-only organisation excludes a development control "
                                            "without saying why"))
                else:
                    findings.append(Finding("SOA-04", cid, "high", "excluded without justification"))
            if dev and builders:
                findings.append(Finding("SOA-09", cid, "high",
                                        "development control excluded, but in-scope system(s) "
                                        f"{', '.join(builders)} have a producer/provider role"))
            if cid in CLAUSE_BACKED:
                findings.append(Finding("SOA-10", cid, "medium",
                                        f"excluded, but clause {CLAUSE_BACKED[cid]} requires it anyway"))
            continue

        for item in per_system:
            sid = str(item.get("system"))
            why = (item.get("reason") or "").strip()
            system = inventory.get(sid)
            if system is None:
                continue                      # already SOA-11
            if dev and _roles(system) & BUILD_ROLES:
                findings.append(Finding("SOA-09", f"{cid}/{sid}", "high",
                                        f"{sid} is marked N/A for a development control, but its "
                                        f"role is {', '.join(sorted(_roles(system)))}"))
            elif not why:
                if dev and _is_use_only(system):
                    findings.append(Finding("SOA-08", f"{cid}/{sid}", "medium",
                                            f"use-only system {sid} marks a development control "
                                            "N/A without a reason"))
                else:
                    findings.append(Finding("SOA-04", f"{cid}/{sid}", "high",
                                            f"{sid} excluded from this control without justification"))

        if status not in STATUSES:
            findings.append(Finding("SOA-13", cid, "medium", f"status '{status}' not recognised"))
        elif status == "implemented" and not evidence:
            findings.append(Finding("SOA-05", cid, "high",
                                    "implemented, but no evidence path: an auditor will ask for one"))
        elif status != "implemented":
            findings.append(Finding("SOA-07", cid, "low", f"applicable, status '{status}'"))

        if base is not None:
            for ev in evidence:
                if not _is_external(ev) and not (Path(base) / ev).exists():
                    findings.append(Finding("SOA-06", cid, "medium", f"evidence path not found: {ev}"))

    for cid in ANNEX_A:
        if cid not in seen:
            findings.append(Finding("SOA-01", cid, "high", "no SoA row for this Annex A control"))
    return findings


# ------------------------------------------------------------------ scope <-> inventory


def check_scope(doc) -> list:
    scope = doc.get("scope") or {}
    inventory = _inventory(doc)
    in_scope = _in_scope(doc)
    exclusions = {str(x.get("system")): (x.get("reason") or "").strip()
                  for x in scope.get("exclusions") or []}
    findings = []

    for element in SCOPE_ELEMENTS:
        value = scope.get(element)
        if not value or (isinstance(value, str) and len(value.strip()) < 20):
            findings.append(Finding("SCOPE-04", element, "medium",
                                    f"scope '{element}' is missing or too vague"))

    for sid in in_scope + list(exclusions):
        if sid not in inventory:
            findings.append(Finding("SCOPE-03", sid, "high",
                                    f"scope names {sid}, which is not in the AI system inventory"))

    for sid, system in inventory.items():
        if sid in in_scope:
            if not _roles(system):
                findings.append(Finding("SCOPE-05", sid, "low",
                                        "no ISO/IEC 22989 role recorded; applicability cannot be checked"))
            continue
        if sid not in exclusions:
            findings.append(Finding("SCOPE-01", sid, "high",
                                    "in the inventory but neither in scope nor excluded with a reason"))
            continue
        if not exclusions[sid]:
            findings.append(Finding("SCOPE-02", sid, "high", "excluded from scope with no reason"))
        if system.get("tier") in ("high", "critical") and system.get("status") in ("production", "pilot"):
            findings.append(Finding("SCOPE-06", sid, "medium",
                                    f"{system.get('tier')}-tier {system.get('status')} system excluded "
                                    "from scope: customers and auditors will ask why"))
    return findings


# ------------------------------------------------------------------ documented information


def check_documents(doc, base=None) -> list:
    docs = {str(k): v for k, v in (doc.get("documented_information") or {}).items()}
    findings = []
    for clause, what in MANDATORY_DOCS.items():
        path = docs.get(clause)
        if not path:
            findings.append(Finding("DOC-01", clause, "high", f"no documented information for {what}"))
        elif base is not None and not _is_external(str(path)) and not (Path(base) / str(path)).exists():
            findings.append(Finding("DOC-01", clause, "high", f"{what}: path not found: {path}"))
    return findings


def lint(doc, base=None) -> list:
    return _sorted(check_soa(doc, base) + check_scope(doc) + check_documents(doc, base))


def naive_review(doc) -> dict:
    """What a quick review (or an AI asked 'is this SoA complete?') often checks: row count
    and that every row has a status. It says nothing about IDs, reasons, evidence or scope."""
    rows = doc.get("soa") or []
    ok = len(rows) >= len(ANNEX_A) and all(r.get("status") or r.get("applicable") is False for r in rows)
    return {"rows": len(rows), "verdict": "looks complete" if ok else "incomplete"}


# ------------------------------------------------------------------ readiness (stretch)


def readiness_scorecard(doc) -> dict:
    """Maturity 0-4 per clause 4-10. Verdict rules are this lab's own rule of thumb:
    Stage 1 needs every clause at least 'defined' (2) and clause 9 'operating' (3): one internal
    audit and one management review have really happened. Stage 2 needs every clause at 3."""
    scores = {str(k): int(v) for k, v in (doc.get("readiness") or {}).items()}
    per_clause = {c: scores.get(c, 0) for c in CLAUSES}
    blockers_s1 = [c for c, s in per_clause.items() if s < 2]
    if per_clause["9"] < 3:
        blockers_s1.append("9")
    blockers_s2 = [c for c, s in per_clause.items() if s < 3]
    if not blockers_s1 and not blockers_s2:
        verdict = "ready for Stage 2"
    elif not blockers_s1:
        verdict = "ready for Stage 1"
    else:
        verdict = "not ready for Stage 1"
    weakest = min(per_clause, key=lambda c: (per_clause[c], int(c)))
    return {"scores": per_clause,
            "average": round(sum(per_clause.values()) / len(CLAUSES), 2),
            "weakest": weakest,
            "blockers_stage1": sorted(set(blockers_s1), key=int),
            "blockers_stage2": blockers_s2,
            "verdict": verdict}


# ------------------------------------------------------------------ output


def summary(findings) -> dict:
    by_code = {}
    for f in findings:
        by_code[f.code] = by_code.get(f.code, 0) + 1
    return {"findings": len(findings),
            "high": sum(f.severity == "high" for f in findings),
            "by_code": dict(sorted(by_code.items()))}


def area_table(doc, findings) -> list:
    """Per Annex A area: controls, applicable, implemented, findings."""
    rows = {str(r.get("id")): r for r in doc.get("soa") or [] if str(r.get("id")) in ANNEX_A}
    flagged = {f.ref.split("/")[0] for f in findings if f.code.startswith("SOA")}
    out = []
    for area in AREAS:
        ids = [c for c, (a, _) in ANNEX_A.items() if a == area]
        applicable = [c for c in ids if c in rows and rows[c].get("applicable", True)]
        implemented = [c for c in applicable if str(rows[c].get("status")) == "implemented"]
        out.append((area, len(ids), len(applicable), len(implemented),
                    len([c for c in ids if c in flagged])))
    return out


def format_report(doc, findings) -> str:
    lines = [f"{'Area':5} {'Controls':>8} {'Applic.':>8} {'Implem.':>8} {'Flagged':>8}"]
    for area, n, app, imp, flagged in area_table(doc, findings):
        lines.append(f"{area:5} {n:8} {app:8} {imp:8} {flagged:8}")
    lines.append("")
    lines.append(f"{'Code':9} {'Sev':7} {'Ref':16} Detail")
    lines += [f"{f.code:9} {f.severity:7} {f.ref:16} {f.detail}" for f in findings]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("fixture", nargs="?", default=str(DEFAULT_FIXTURE))
    ap.add_argument("--base", default=str(DEFAULT_BASE),
                    help="folder that evidence paths are relative to (default: 07-ai-governance)")
    ap.add_argument("--naive", action="store_true", help="run only the naive 'looks complete' review")
    ap.add_argument("--readiness", action="store_true", help="also print the readiness scorecard")
    args = ap.parse_args(argv)

    doc = load(args.fixture)
    print(f"{doc.get('organisation', '?')} - SoA as of {doc.get('as_of', '?')}. FAKE data.")
    print(f"Annex A controls expected: {len(ANNEX_A)} in {len(AREAS)} areas")
    if args.naive:
        print(f"naive review: {naive_review(doc)}")
        return 0
    findings = lint(doc, base=args.base)
    print(format_report(doc, findings))
    print()
    print(f"summary: {summary(findings)}")
    if args.readiness:
        card = readiness_scorecard(doc)
        print()
        print("Readiness (maturity 0-4 per clause):")
        for clause, score in card["scores"].items():
            print(f"  clause {clause:>2}: {score} {MATURITY[score]}")
        print(f"  average {card['average']}, weakest clause {card['weakest']}, "
              f"verdict: {card['verdict']}")
        if card["blockers_stage1"]:
            print(f"  Stage 1 blockers: clauses {', '.join(card['blockers_stage1'])}")
    return 1 if any(f.severity == "high" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
