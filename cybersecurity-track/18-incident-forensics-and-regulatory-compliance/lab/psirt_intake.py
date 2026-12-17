"""PSIRT workflow: vulnerability report intake -> triage -> security advisory.

A PSIRT (product security incident response team) handles vulnerabilities in the
products a company SHIPS, reported by researchers, customers or coordinators. This is
different from a CSIRT, which handles incidents in the company's OWN systems.

Pipeline (ISO/IEC 30111 handling + ISO/IEC 29147 disclosure, simplified):
    intake   -> in scope? duplicate? enough detail?
    triage   -> CVSS v3.1 base score, severity band, fix target (shorter if exploited)
    timeline -> acknowledge by, fix by, coordinated disclosure date (90 days default)
    advisory -> affected and fixed versions, score, workaround, credit, timeline

The CVSS v3.1 calculator is REUSED from the AI vulnerability scoring lab, not copied:
02-llm-security/ai-vuln-scoring-and-disclosure/lab/aivss.py.

Fake product, fake reporters, fake CVE numbers (year 2099).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from aisec_lab import load_lab_module

REPO = Path(__file__).resolve().parents[3]
_aivss = load_lab_module(str(REPO / "02-llm-security" / "ai-vuln-scoring-and-disclosure" / "lab" / "aivss.py"),
                         "aivss")
cvss31_base = _aivss.cvss31_base

FIXTURES = Path(__file__).with_name("fixtures")


def severity(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def vkey(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


@dataclass
class Triage:
    report_id: str
    decision: str                 # ACCEPTED, DUPLICATE, OUT_OF_SCOPE, NEED_INFO
    reason: str
    score: float | None = None
    severity: str | None = None
    ack_by: date | None = None
    fix_by: date | None = None
    disclose_by: date | None = None
    linked: list[str] = field(default_factory=list)


def triage(report: dict, catalog: dict) -> Triage:
    pol = catalog["policy"]
    received = date.fromisoformat(report["received"])
    ack_by = received + timedelta(days=pol["ack_days"])
    if report.get("component") not in catalog["scope"]:
        return Triage(report["id"], "OUT_OF_SCOPE",
                      f"{report.get('component')!r} is not a product component; route to the CSIRT/web team",
                      ack_by=ack_by)
    if report.get("duplicate_of"):
        return Triage(report["id"], "DUPLICATE", f"same root cause as {report['duplicate_of']}",
                      ack_by=ack_by, linked=[report["duplicate_of"]])
    if not report.get("cvss") or not report.get("affected_from"):
        return Triage(report["id"], "NEED_INFO", "ask the reporter for version and reproduction steps",
                      ack_by=ack_by)
    score = cvss31_base(report["cvss"])
    sev = severity(score)
    days = pol["exploited_fix_days"] if report.get("exploited") else pol["fix_days"][sev]
    return Triage(report["id"], "ACCEPTED",
                  "exploited in the wild: emergency fix target" if report.get("exploited")
                  else f"{sev} severity: {days}-day fix target",
                  score, sev, ack_by, received + timedelta(days=days),
                  received + timedelta(days=pol["disclosure_days"]))


def affected_versions(report: dict, releases: list[str]) -> list[str]:
    lo, hi = vkey(report["affected_from"]), vkey(report["affected_to"])
    return [v for v in releases if lo <= vkey(v) <= hi]


def advisory(report: dict, catalog: dict, today: date, number: int, all_reports: list[dict]) -> dict:
    """Build the advisory record. ``publishable`` is True when the fix is out, or when the
    disclosure date has passed (then publish with the workaround)."""
    t = triage(report, catalog)
    if t.decision != "ACCEPTED":
        raise ValueError(f"{report['id']} is {t.decision}; no advisory")
    released = report["fixed_in"] in catalog["releases"]
    dupes = [r["id"] for r in all_reports if r.get("duplicate_of") == report["id"]]
    events = report.get("events", {})
    timeline = [("received", report["received"])] + [(k, v) for k, v in events.items()]
    if released:
        publishable, why = True, "fixed version released"
    elif today >= t.disclose_by:
        publishable, why = True, "disclosure date reached: publish with workaround"
    else:
        publishable, why = False, f"embargo until fix or {t.disclose_by}"
    return {
        "id": f"ACME-SA-{date.fromisoformat(report['received']).year}-{number:04d}",
        "title": f"{catalog['product']}: {report['summary']}",
        "cve": report.get("cve"),
        "severity": t.severity,
        "cvss_score": t.score,
        "cvss_vector": report["cvss"],
        "exploited": report.get("exploited", False),
        "affected_versions": affected_versions(report, catalog["releases"]),
        "fixed_versions": [report["fixed_in"]] if released else [],
        "planned_fix": None if released else report["fixed_in"],
        "workaround": report.get("workaround"),
        "credit": report["reporter"],
        "related_reports": dupes,
        "timeline": timeline,
        "fix_by": t.fix_by.isoformat(),
        "disclose_by": t.disclose_by.isoformat(),
        "publishable": publishable,
        "publish_reason": why,
    }


def load_catalog(path: Path | None = None) -> dict:
    return json.loads((path or FIXTURES / "vuln_reports.json").read_text(encoding="utf-8"))


def render(adv: dict) -> str:
    lines = [f"{adv['id']}  {adv['title']}",
             f"  {adv['cve']} | {adv['severity']} {adv['cvss_score']} | {adv['cvss_vector']}"
             + (" | KNOWN EXPLOITED" if adv["exploited"] else ""),
             f"  affected: {', '.join(adv['affected_versions'])}",
             f"  fixed in: {', '.join(adv['fixed_versions']) or 'not yet (planned ' + adv['planned_fix'] + ')'}",
             f"  workaround: {adv['workaround']}",
             f"  credit: {adv['credit']}" + (f" (also reported: {', '.join(adv['related_reports'])})"
                                            if adv["related_reports"] else ""),
             "  timeline: " + "; ".join(f"{k} {v}" for k, v in adv["timeline"]),
             f"  publish now? {'YES' if adv['publishable'] else 'NO'} - {adv['publish_reason']}"]
    return "\n".join(lines)
