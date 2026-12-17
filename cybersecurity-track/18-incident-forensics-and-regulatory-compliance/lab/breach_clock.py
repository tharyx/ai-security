"""Breach notification clocks across jurisdictions: one incident, many deadlines.

    EDUCATIONAL, NOT LEGAL ADVICE. Each rule below is simplified: real laws have
    definitions, thresholds, exceptions, delays for law enforcement and content rules
    that this code does not model. Every rule carries a ``basis`` string; check it
    against the official text and record the date you checked. All times are UTC.

Given an incident (detection time, data types, where the affected people live, sector
flags, materiality, ransom payment), ``obligations()`` returns every notification the
lab knows about, with recipient, deadline and status (MET, LATE, MISSED, OPEN, ASAP,
NOT_YET_IN_FORCE...). ``checklist()`` turns that into a sorted to-do list.

Regimes modelled (simplified; see lesson 03 for the details and hedges):
    CERT-In Directions (India, 28 Apr 2022)   6 hours from noticing
    DPDP Act 2023 + DPDP Rules 2025 (India)   Board + each Data Principal without delay;
                                              detailed report to the Board within 72 hours.
                                              Breach duties commence on the phased date
                                              (about 13 May 2027 - verify).
    GDPR Art 33/34 (EU)                       72 hours to the lead supervisory authority if
                                              there is risk; people without undue delay if
                                              high risk; always record internally
    UK GDPR (ICO)                             same shape as GDPR
    NIS2 (EU, essential/important entities)   24 h early warning, 72 h notification,
                                              final report one month later
    NYDFS 23 NYCRR 500.17 (as amended 2023)   72 hours; extortion payment notice within
                                              24 hours and written reasons within 30 days
    SEC Form 8-K Item 1.05 (US listed)        4 business days after materiality is determined
    HIPAA Breach Notification Rule            individuals within 60 days of discovery; HHS
                                              within 60 days if 500+, else within 60 days of
                                              year end; media if >500 residents of a state
    GLBA Safeguards Rule (FTC, from May 2024) FTC within 30 days if 500+ consumers and
                                              unencrypted
    US state breach laws (four examples)      see STATE_RULES; many more exist
    PIPEDA (Canada)                           OPC and people "as soon as feasible" if real
                                              risk of significant harm; keep a record of every
                                              breach for 24 months
"""

from __future__ import annotations

import calendar
import json
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

FIXTURES = Path(__file__).with_name("fixtures")

# DPDP Rules: breach duties commence about 18 months after notification (Nov 2025).
# Same constant as 08-ai-compliance/lab/incident_clock.py. Verify the official date.
DPDP_BREACH_DUTIES_FROM = date(2027, 5, 13)

# US federal holidays (observed) used for SEC business-day counting. Extend as needed.
US_FEDERAL_HOLIDAYS = {
    date(2026, 1, 1), date(2026, 1, 19), date(2026, 2, 16), date(2026, 5, 25),
    date(2026, 6, 19), date(2026, 7, 3), date(2026, 9, 7), date(2026, 10, 12),
    date(2026, 11, 11), date(2026, 11, 26), date(2026, 12, 25),
    date(2027, 1, 1), date(2027, 1, 18), date(2027, 2, 15), date(2027, 5, 31),
    date(2027, 6, 18), date(2027, 7, 5), date(2027, 9, 6), date(2027, 10, 11),
    date(2027, 11, 11), date(2027, 11, 25), date(2027, 12, 24),
}

# Data elements that trigger most US state breach laws (usually with a name).
US_STATE_TRIGGER = {"ssn", "government_id", "financial_account", "payment_card",
                    "health", "credentials", "biometric"}

# Four example states. ag_min = smallest resident count that also requires notice to the
# state Attorney General (or other regulators). Verify every line before relying on it.
STATE_RULES = {
    "US-CA": {"residents_days": 30, "ag_min": 501, "ag_after_residents_days": 15,
              "regulator": "California Attorney General (sample notice)",
              "basis": "Cal. Civ. Code 1798.82 as amended by SB 446: 30 calendar days from "
                       "1 Jan 2026; AG copy within 15 days of resident notice if >500 (verify)"},
    "US-FL": {"residents_days": 30, "ag_min": 500, "ag_days": 30,
              "regulator": "Florida Department of Legal Affairs",
              "basis": "Fla. Stat. 501.171: 30 days; regulator if 500+ (verify)"},
    "US-NY": {"residents_days": 30, "ag_min": 1, "ag_days": 30,
              "regulator": "NY Attorney General, Department of State, State Police",
              "basis": "NY GBL 899-aa as amended Dec 2024: 30 days; regulators notified too (verify)"},
    "US-TX": {"residents_days": 60, "ag_min": 250, "ag_days": 30,
              "regulator": "Texas Attorney General",
              "basis": "Tex. Bus. & Com. Code 521.053: 60 days; AG within 30 days if 250+ (verify)"},
}


@dataclass
class Obligation:
    key: str                 # stable id, also used in the incident's "sent" map
    regime: str
    recipient: str
    deadline: datetime | None   # None = "without (undue) delay" / "as soon as feasible"
    basis: str
    in_force: bool = True
    status: str = ""
    sent_at: datetime | None = None

    def hours_left(self, now: datetime) -> float | None:
        if self.deadline is None:
            return None
        return round((self.deadline - now).total_seconds() / 3600, 1)


# ---------- time helpers ----------------------------------------------------------------

def parse(ts: str | None) -> datetime | None:
    return None if ts is None else datetime.fromisoformat(ts)


def add_business_days(start: date, n: int, holidays: set[date] = US_FEDERAL_HOLIDAYS) -> date:
    """The n-th business day AFTER ``start`` (weekends and listed holidays skipped)."""
    d = start
    counted = 0
    while counted < n:
        d += timedelta(days=1)
        if d.weekday() < 5 and d not in holidays:
            counted += 1
    return d


def add_months(ts: datetime, months: int) -> datetime:
    """Same day-of-month ``months`` later, clipped to the month's last day."""
    m = ts.month - 1 + months
    year, month = ts.year + m // 12, m % 12 + 1
    day = min(ts.day, calendar.monthrange(year, month)[1])
    return ts.replace(year=year, month=month, day=day)


def end_of_day(d: date) -> datetime:
    return datetime(d.year, d.month, d.day, 23, 59)


# ---------- the rules -------------------------------------------------------------------

def _us_counts(affected: dict[str, int]) -> dict[str, int]:
    return {k: v for k, v in affected.items() if k.startswith("US-") and v > 0}


def obligations(incident: dict) -> list[Obligation]:
    """Every notification obligation the lab knows about, with deadlines and status."""
    aware = parse(incident["detected_at"])
    now = parse(incident.get("now")) or aware
    flags = incident.get("flags", {})
    affected = incident.get("affected", {})
    data = set(incident.get("data_types", []))
    encrypted = bool(incident.get("encrypted"))
    risk = incident.get("risk_to_individuals", "risk")
    us = _us_counts(affected)
    us_total = sum(us.values())
    out: list[Obligation] = []
    add = out.append

    # India
    if flags.get("certin_reportable"):
        add(Obligation("CERT-In:initial", "CERT-In", "CERT-In (incident@cert-in.org.in / portal)",
                       aware + timedelta(hours=6), "CERT-In Directions 28 Apr 2022: 6 hours"))
    if affected.get("IN", 0) > 0:
        live = aware.date() >= DPDP_BREACH_DUTIES_FROM
        note = "" if live else f" [breach duties commence ~{DPDP_BREACH_DUTIES_FROM}; verify]"
        add(Obligation("DPDP:board-intimation", "DPDP", "Data Protection Board of India", None,
                       "DPDP Act s.8(6) + Rule 7: intimate without delay" + note, live))
        add(Obligation("DPDP:principals", "DPDP", "each affected Data Principal", None,
                       "DPDP Rule 7: without delay, plain language" + note, live))
        add(Obligation("DPDP:board-report-72h", "DPDP", "Data Protection Board of India",
                       aware + timedelta(hours=72),
                       "DPDP Rule 7: detailed report within 72 hours (Board may allow longer)" + note,
                       live))

    # EU / UK
    for code, regime, authority in (("EU", "GDPR", "lead supervisory authority"),
                                    ("UK", "UK GDPR", "ICO")):
        if affected.get(code, 0) <= 0:
            continue
        if risk == "none":
            add(Obligation(f"{regime}:record", regime, "internal breach register", None,
                           "Art 33(5): document every breach, even when not notifiable"))
            continue
        add(Obligation(f"{regime}:authority", regime, authority, aware + timedelta(hours=72),
                       "Art 33: 72 hours after becoming aware (reasons if late)"))
        if risk == "high":
            add(Obligation(f"{regime}:individuals", regime, "affected individuals", None,
                           "Art 34: without undue delay when risk is high"))
    if flags.get("nis2_entity"):
        notif = aware + timedelta(hours=72)
        add(Obligation("NIS2:early-warning", "NIS2", "national CSIRT / competent authority",
                       aware + timedelta(hours=24), "NIS2 Art 23: early warning within 24 hours"))
        add(Obligation("NIS2:notification", "NIS2", "national CSIRT / competent authority",
                       notif, "NIS2 Art 23: incident notification within 72 hours"))
        add(Obligation("NIS2:final", "NIS2", "national CSIRT / competent authority",
                       add_months(notif, 1), "NIS2 Art 23: final report one month after notification"))

    # US
    if flags.get("nydfs_covered"):
        add(Obligation("NYDFS:incident", "NYDFS", "NY DFS Superintendent (portal)",
                       aware + timedelta(hours=72),
                       "23 NYCRR 500.17(a): 72 hours from determining an incident occurred"))
        paid = parse(incident.get("ransom_paid_at"))
        if paid:
            add(Obligation("NYDFS:ransom-24h", "NYDFS", "NY DFS Superintendent", paid + timedelta(hours=24),
                           "500.17(c): extortion payment notice within 24 hours of payment"))
            add(Obligation("NYDFS:ransom-30d", "NYDFS", "NY DFS Superintendent", paid + timedelta(days=30),
                           "500.17(c): written reasons, alternatives and sanctions checks within 30 days"))
    if flags.get("sec_registrant") and flags.get("material"):
        determined = parse(incident.get("materiality_determined_at"))
        if determined is None:
            add(Obligation("SEC:materiality", "SEC", "disclosure committee", None,
                           "Determine materiality without unreasonable delay after discovery"))
        else:
            due = add_business_days(determined.date(), 4)
            add(Obligation("SEC:8-K", "SEC", "SEC EDGAR, Form 8-K Item 1.05", end_of_day(due),
                           "Item 1.05: 4 business days after materiality determination"))
    if flags.get("hipaa_covered_entity") and "health" in data and us_total > 0 and not encrypted:
        add(Obligation("HIPAA:individuals", "HIPAA", "affected individuals",
                       aware + timedelta(days=60),
                       "45 CFR 164.404: without unreasonable delay, max 60 days from discovery"))
        if us_total >= 500:
            add(Obligation("HIPAA:HHS", "HIPAA", "HHS OCR breach portal", aware + timedelta(days=60),
                           "164.408: 500+ people, at the same time as individuals (max 60 days)"))
        else:
            add(Obligation("HIPAA:HHS-annual", "HIPAA", "HHS OCR breach portal (annual log)",
                           end_of_day(date(aware.year, 12, 31)) + timedelta(days=60),
                           "164.408(c): <500 people, within 60 days after the end of the calendar year"))
        for state, n in sorted(us.items()):
            if n > 500:
                add(Obligation(f"HIPAA:media:{state}", "HIPAA", f"prominent media outlets in {state}",
                               aware + timedelta(days=60), "164.406: >500 residents of a state"))
    if flags.get("glba_ftc") and us_total >= 500 and not encrypted:
        add(Obligation("GLBA:FTC", "GLBA Safeguards", "FTC (online notification form)",
                       aware + timedelta(days=30),
                       "16 CFR 314.4(j): 500+ consumers, unencrypted, within 30 days of discovery"))
    if not encrypted and data & US_STATE_TRIGGER:
        for state, n in sorted(us.items()):
            rule = STATE_RULES.get(state)
            if rule is None:
                add(Obligation(f"STATE:{state}:check", "US state law", f"residents of {state}", None,
                               "No rule in this lab: check that state's statute"))
                continue
            res_due = aware + timedelta(days=rule["residents_days"])
            add(Obligation(f"STATE:{state}:residents", f"{state} law", f"{n} residents of {state}",
                           res_due, rule["basis"]))
            if n >= rule["ag_min"]:
                if "ag_after_residents_days" in rule:
                    ag_due = res_due + timedelta(days=rule["ag_after_residents_days"])
                else:
                    ag_due = aware + timedelta(days=rule["ag_days"])
                add(Obligation(f"STATE:{state}:regulator", f"{state} law", rule["regulator"],
                               ag_due, rule["basis"]))

    # Canada
    if affected.get("CA", 0) > 0:
        add(Obligation("PIPEDA:record", "PIPEDA", "internal breach record (keep 24 months)", None,
                       "PIPEDA s.10.3: record every breach of security safeguards"))
        if risk != "none":
            add(Obligation("PIPEDA:OPC", "PIPEDA", "Office of the Privacy Commissioner", None,
                           "s.10.1: as soon as feasible if real risk of significant harm"))
            add(Obligation("PIPEDA:individuals", "PIPEDA", "affected individuals", None,
                           "s.10.1(3): as soon as feasible"))

    sent = {k: parse(v) for k, v in incident.get("sent", {}).items()}
    for ob in out:
        ob.sent_at = sent.get(ob.key)
        ob.status = _status(ob, now)
    return out


def _status(ob: Obligation, now: datetime) -> str:
    if not ob.in_force:
        return "NOT_YET_IN_FORCE"
    if ob.deadline is None:
        if ob.key.endswith(":record"):
            return "SENT" if ob.sent_at else "RECORD"
        return "SENT" if ob.sent_at else "ASAP"
    if ob.sent_at is not None:
        return "MET" if ob.sent_at <= ob.deadline else "LATE"
    return "MISSED" if now > ob.deadline else "OPEN"


def checklist(incident: dict) -> list[str]:
    """Sorted to-do list: 'without delay' items first, then by deadline."""
    now = parse(incident.get("now")) or parse(incident["detected_at"])
    aware = parse(incident["detected_at"])
    obs = sorted(obligations(incident), key=lambda o: (o.deadline or aware, o.key))
    lines = []
    for o in obs:
        due = "without delay   " if o.deadline is None else o.deadline.strftime("%Y-%m-%d %H:%M")
        left = o.hours_left(now)
        extra = f" ({left:+.0f} h)" if left is not None and o.status == "OPEN" else ""
        lines.append(f"[{o.status:<16}] {due}  {o.key:<26} -> {o.recipient}{extra}")
    return lines


def missed(incident: dict) -> list[str]:
    return [o.key for o in obligations(incident) if o.status in {"MISSED", "LATE"}]


def first_deadline(incident: dict) -> Obligation | None:
    timed = [o for o in obligations(incident) if o.deadline is not None and o.in_force]
    return min(timed, key=lambda o: o.deadline) if timed else None


def load_incidents(path: Path | None = None) -> dict[str, dict]:
    raw = json.loads((path or FIXTURES / "incidents.json").read_text(encoding="utf-8"))
    return {i["id"]: i for i in raw["incidents"]}


if __name__ == "__main__":
    for inc in load_incidents().values():
        print(f"\n{inc['id']}  {inc['title']}")
        for line in checklist(inc):
            print("  " + line)
