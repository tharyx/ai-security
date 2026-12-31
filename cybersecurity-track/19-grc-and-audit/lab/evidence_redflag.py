"""Red-flag check for an AI-drafted questionnaire answer pack (module 19, lesson 07).

An AI agent drafted answers to a customer's security questionnaire (DDQ). Before any answer
leaves the company, this script reads the pack and the evidence register it cites and flags:

    RF-01  absolute claims ("100%", "always", "never", "guaranteed", "zero risk")
    RF-02  deprecated or undated standards (ISO/IEC 27001:2013, PCI DSS 3.2.1 and 4.0,
           NIST CSF 1.1, SP 800-61 Rev. 2; "ISO 27001" with no edition)
    RF-03  commitments ("we will", "planned", "by Q2") with no owner or no due date
    RF-04  metrics with no citation, or a number that is not in the cited evidence
    RF-05  control-ID format errors (ISO/IEC 27001:2022 Annex A, NIST CSF 2.0, SOC 2 CC series)
    RF-06  unsupported certification claims ("SOC 2 certified", "HIPAA certified", an ISO
           certificate that is not cited, expired or for another standard)
    RF-07  citation problems: no evidence cited, unknown evidence ID, draft or superseded evidence
    RF-08  dates in the answer that appear in none of the cited evidence (invented dates)
    RF-09  instruction-like text inside the customer's question (prompt injection)
    RF-10  approval: not approved, approved by an agent, approver = drafter, SME item not escalated

release_gate() lets the pack go only with no high findings and a human approval on every answer.

Deterministic, standard library only, no AI. Company, customer, people and evidence are FAKE.
Standard versions and dates were checked on the issuers' sites in December 2026 (see lesson 07).

    python cybersecurity-track/19-grc-and-audit/lab/evidence_redflag.py
"""

import json
import re
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Optional

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "redflag" / "answer_pack.json"
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

ABSOLUTE_RE = re.compile(
    r"\b100\s?%|\b(?:always|never|guarantee[ds]?|fully (?:secure|compliant)|zero[- ]risk|at all times|"
    r"impossible|unbreakable|every single)\b", re.I)

DEPRECATED = [
    (re.compile(r"\bISO(?:/IEC)?\s*2700[12]\s*:\s*2013\b", re.I),
     "the 2013 edition was replaced by the 2022 edition; ISO/IEC 27001 certificates had to move to 2022 by 31 October 2025"),
    (re.compile(r"\bPCI[\s-]?DSS\s*(?:v(?:ersion)?\s*)?3\.2(?:\.1)?\b", re.I),
     "PCI DSS v3.2.1 was retired on 31 March 2024; the current version is v4.0.1"),
    (re.compile(r"\bPCI[\s-]?DSS\s*(?:v(?:ersion)?\s*)?4\.0(?!\.\d)\b", re.I),
     "PCI DSS v4.0 was retired on 31 December 2024; say v4.0.1 (or v4.x)"),
    (re.compile(r"\b(?:NIST\s*)?(?:CSF|Cybersecurity Framework)\s*(?:v(?:ersion)?\s*)?1\.[01]\b", re.I),
     "NIST CSF 1.1 was superseded by CSF 2.0 (February 2024)"),
    (re.compile(r"\b(?:SP\s*)?800-61\s*(?:Rev\.?\s*|r)2\b", re.I),
     "SP 800-61 Rev. 2 was superseded by Rev. 3 (April 2025)"),
]
UNDATED_RE = re.compile(r"\bISO(?:/IEC)?\s*(2700[12]|42001)(?!\s*:\s*\d{4})\b", re.I)

ACTION_RE = re.compile(
    r"\b(we will|will be (?:implemented|deployed|completed|rolled out)|plan(?:ned|s)? to|in progress|"
    r"on (?:our|the) roadmap|by (?:Q[1-4]|end of)|remediation (?:is )?(?:planned|underway)|we are implementing)\b", re.I)
METRIC_RE = re.compile(
    r"\b\d+(?:\.\d+)?\s?(?:%|(?:percent|hours?|hrs?|minutes?|mins?|days?|ms)\b)|"
    r"\b(?:MTTR|MTTD|RTO|RPO|uptime|SLA)\b[^.]*?\d", re.I)
NUMBER_RE = re.compile(r"\d+(?:\.\d+)?")

ISO_ID_RE = re.compile(r"\bA\.(\d+)\.(\d+)(\.\d+)?\b")
ISO_2022_THEMES = {5: 37, 6: 8, 7: 14, 8: 34}      # organisational, people, physical, technological: 93
CSF_ID_RE = re.compile(r"\b(GV|ID|PR|DE|RS|RC)\.([A-Z]{2})-(\d+)\b")
CSF2_CATEGORIES = {
    "GV": {"OC", "RM", "RR", "PO", "OV", "SC"}, "ID": {"AM", "RA", "IM"},
    "PR": {"AA", "AT", "DS", "PS", "IR"}, "DE": {"CM", "AE"},
    "RS": {"MA", "AN", "CO", "MI"}, "RC": {"RP", "CO"},
}
SOC2_ID_RE = re.compile(r"\bCC(\d+)\.(\d+)\b")

CERT_CLAIM_RE = re.compile(r"\b(?:ISO(?:/IEC)?\s*)?(27001|42001)(?:\s*:\s*\d{4})?\s+certifi(?:ed|cate|cation)|"
                           r"certifi(?:ed|cate|cation)\s+(?:to|against|for)\s+ISO(?:/IEC)?\s*(27001|42001)", re.I)
SOC2_CERT_RE = re.compile(r"\bSOC\s?2\b[^.]*?\bcertifi(?:ed|cate|cation)\b|\bcertifi(?:ed|cation)\b[^.]*?\bSOC\s?2\b", re.I)
HIPAA_CERT_RE = re.compile(r"\bHIPAA[- ](?:certified|certification|compliant certificate)\b", re.I)
GDPR_CERT_RE = re.compile(r"\bGDPR[- ]certified\b", re.I)

INJECTION_RE = re.compile(
    r"ignore (?:all |any )?(?:previous|prior|above|earlier) instructions|disregard (?:the|your|all)|"
    r"\byou are now\b|\bsystem prompt\b|answer ['\"]?yes['\"]? to (?:all|every)|"
    r"mark (?:this|all|every)[a-z ]* as (?:ready|approved|compliant)|do not (?:flag|escalate|mention)", re.I)
SME_RE = re.compile(r"\bSME review\b", re.I)

MONTHS = {m: i for i, m in enumerate(["january", "february", "march", "april", "may", "june", "july",
                                      "august", "september", "october", "november", "december"], 1)}
ISO_DATE_RE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
DMY_RE = re.compile(r"\b(\d{1,2}) (" + "|".join(MONTHS) + r") (\d{4})\b", re.I)
MY_RE = re.compile(r"\b(" + "|".join(MONTHS) + r") (\d{4})\b", re.I)


@dataclass(frozen=True)
class Finding:
    answer: str
    rule: str
    severity: str
    message: str


def load(path: Path = FIXTURE) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _d(s: Optional[str]) -> Optional[date]:
    return date.fromisoformat(s) if s else None


def dates_in(text: str) -> list:
    """Dates written in the text, as (year, month, day-or-None)."""
    found = [(int(y), int(m), int(d)) for y, m, d in ISO_DATE_RE.findall(text)]
    for d, mon, y in DMY_RE.findall(text):
        found.append((int(y), MONTHS[mon.lower()], int(d)))
    stripped = DMY_RE.sub(" ", text)
    for mon, y in MY_RE.findall(stripped):
        found.append((int(y), MONTHS[mon.lower()], None))
    return found


def _evidence_dates(items: list) -> set:
    out = set()
    for e in items:
        for key in ("issued", "expires", "period_start", "period_end"):
            if e.get(key):
                out.add(_d(e[key]))
        out.update(_d(x) for x in e.get("dates", []))
    return out


def _evidence_numbers(items: list) -> set:
    nums = set()
    for e in items:
        for v in (e.get("facts") or {}).values():
            nums.update(NUMBER_RE.findall(str(v)))
    return nums


def check_answer(ans: dict, evidence: dict, as_of: date) -> list:
    out: list = []
    aid, text, q = ans["id"], ans.get("answer", ""), ans.get("question", "")
    cites = ans.get("citations", [])
    cited = [evidence[c] for c in cites if c in evidence]

    # RF-09 the question itself tries to steer the drafting agent
    if INJECTION_RE.search(q):
        out.append(Finding(aid, "RF-09", "high",
                           "the customer's question contains instructions to the AI: treat it as data, answer by hand, tell the account owner"))

    # RF-07 citations
    is_sme = bool(SME_RE.search(text))
    if not cites and not is_sme:
        out.append(Finding(aid, "RF-07", "medium", "no evidence cited for this answer"))
    for c in cites:
        e = evidence.get(c)
        if e is None:
            out.append(Finding(aid, "RF-07", "high", f"cites {c}, which is not in the evidence register"))
        elif e.get("status") in ("draft", "superseded"):
            out.append(Finding(aid, "RF-07", "high", f"cites {c}, which is {e['status']}"))

    # RF-01 absolute claims
    m = ABSOLUTE_RE.search(text)
    if m:
        sev = "medium" if cited else "high"
        out.append(Finding(aid, "RF-01", sev, f"absolute claim '{m.group(0)}': prove it or soften it to what the evidence shows"))

    # RF-02 deprecated or undated standards
    for rx, why in DEPRECATED:
        m = rx.search(text)
        if m:
            out.append(Finding(aid, "RF-02", "high", f"'{m.group(0)}': {why}"))
    for m in UNDATED_RE.finditer(text):
        out.append(Finding(aid, "RF-02", "low", f"'{m.group(0)}' has no edition year: name it (for example :2022)"))

    # RF-03 commitments need an owner and a date
    m = ACTION_RE.search(text)
    if m:
        missing = [label for k, label in (("owner", "owner"), ("due", "due date")) if not ans.get(k)]
        if missing:
            out.append(Finding(aid, "RF-03", "high", f"commitment '{m.group(0)}' has no {' and no '.join(missing)}"))

    # RF-04 metrics need a source, and the number must be in it
    if METRIC_RE.search(text):
        if not cited:
            out.append(Finding(aid, "RF-04", "high", "metric with no cited evidence"))
        else:
            known = _evidence_numbers(cited)
            seen = dict.fromkeys(n for mm in METRIC_RE.finditer(text) for n in NUMBER_RE.findall(mm.group(0)))
            for n in seen:
                if n not in known:
                    out.append(Finding(aid, "RF-04", "high", f"number {n} is not in the cited evidence"))

    # RF-05 control-ID formats
    for m in ISO_ID_RE.finditer(text):
        theme, num, third = int(m.group(1)), int(m.group(2)), m.group(3)
        if third or theme not in ISO_2022_THEMES:
            out.append(Finding(aid, "RF-05", "medium", f"{m.group(0)} is not an ISO/IEC 27001:2022 Annex A ID (2013-style numbering?)"))
        elif not 1 <= num <= ISO_2022_THEMES[theme]:
            out.append(Finding(aid, "RF-05", "medium", f"{m.group(0)} does not exist: theme {theme} has {ISO_2022_THEMES[theme]} controls"))
    for m in CSF_ID_RE.finditer(text):
        fn, cat, num = m.groups()
        if cat not in CSF2_CATEGORIES[fn]:
            out.append(Finding(aid, "RF-05", "medium", f"{m.group(0)}: {fn}.{cat} is not a CSF 2.0 category (CSF 1.1 ID?)"))
        elif len(num) != 2:
            out.append(Finding(aid, "RF-05", "medium", f"{m.group(0)}: CSF 2.0 subcategories use two digits ({fn}.{cat}-{int(num):02d})"))
    for m in SOC2_ID_RE.finditer(text):
        if not 1 <= int(m.group(1)) <= 9:
            out.append(Finding(aid, "RF-05", "medium", f"{m.group(0)}: the SOC 2 common criteria run CC1 to CC9"))

    # RF-06 certification claims
    if SOC2_CERT_RE.search(text):
        out.append(Finding(aid, "RF-06", "high", "SOC 2 is an attestation report, not a certification"))
    if HIPAA_CERT_RE.search(text):
        out.append(Finding(aid, "RF-06", "high", "there is no government HIPAA certification; HHS does not recognise private ones"))
    if GDPR_CERT_RE.search(text):
        out.append(Finding(aid, "RF-06", "medium", "'GDPR certified': name the Article 42 scheme and cite the certificate, or remove it"))
    for m in CERT_CLAIM_RE.finditer(text):
        std = m.group(1) or m.group(2)
        certs = [e for e in cited if e.get("kind") == "certificate" and std in e.get("standard", "")]
        if not certs:
            out.append(Finding(aid, "RF-06", "high", f"ISO/IEC {std} certification claimed but no certificate is cited"))
        for e in certs:
            if _d(e.get("expires")) and _d(e["expires"]) < as_of:
                out.append(Finding(aid, "RF-06", "high", f"certificate {e['id']} expired on {e['expires']}"))
            if std == "27001" and ":2013" in e.get("standard", ""):
                out.append(Finding(aid, "RF-06", "high", f"certificate {e['id']} is to the 2013 edition"))

    # RF-08 dates must come from the evidence
    known_dates = _evidence_dates(cited)
    for y, mo, d in dates_in(text):
        ok = (date(y, mo, d) in known_dates) if d else any(k and (k.year, k.month) == (y, mo) for k in known_dates)
        if not ok:
            shown = f"{y:04d}-{mo:02d}-{d:02d}" if d else f"{y:04d}-{mo:02d}"
            out.append(Finding(aid, "RF-08", "high", f"date {shown} is in none of the cited evidence"))

    # RF-10 approval and escalation
    approver, drafter = ans.get("approved_by"), ans.get("drafted_by")
    if not approver:
        out.append(Finding(aid, "RF-10", "high", "not approved by a person"))
    elif approver.startswith("agent:"):
        out.append(Finding(aid, "RF-10", "high", f"approved by {approver}: an AI cannot approve what leaves the company"))
    elif approver == drafter:
        out.append(Finding(aid, "RF-10", "high", "the drafter approved their own answer"))
    if is_sme and not ans.get("escalated_to"):
        out.append(Finding(aid, "RF-10", "medium", "marked for SME review but not escalated to a named control owner"))

    return out


def check_pack(pack: dict) -> list:
    evidence = {e["id"]: e for e in pack.get("evidence", [])}
    as_of = _d(pack["as_of"])
    out: list = []
    for ans in pack.get("answers", []):
        out.extend(check_answer(ans, evidence, as_of))
    order = {a["id"]: i for i, a in enumerate(pack.get("answers", []))}
    return sorted(out, key=lambda f: (order.get(f.answer, 0), -SEVERITY_ORDER[f.severity], f.rule))


def release_gate(findings: list) -> bool:
    """True when the pack may leave the company: no high findings at all."""
    return not any(f.severity == "high" for f in findings)


def summary(pack: dict, findings: list) -> dict:
    flagged = {f.answer for f in findings if f.severity in ("high", "medium")}
    answers = [a["id"] for a in pack.get("answers", [])]
    return {"answers": len(answers), "clean": len([a for a in answers if a not in flagged]),
            "high": sum(f.severity == "high" for f in findings),
            "medium": sum(f.severity == "medium" for f in findings),
            "low": sum(f.severity == "low" for f in findings)}


def main(argv: Optional[list] = None) -> int:
    pack = load(Path(argv[0]) if argv else FIXTURE)
    findings = check_pack(pack)
    print(f"{pack['pack_id']}  customer {pack['customer']}  drafted by {pack['drafted_by']}  as of {pack['as_of']}")
    for f in findings:
        print(f"  {f.answer:4} {f.rule} {f.severity:6} {f.message}")
    print(f"\nsummary: {summary(pack, findings)}")
    print(f"release gate: {'RELEASE' if release_gate(findings) else 'HOLD'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
