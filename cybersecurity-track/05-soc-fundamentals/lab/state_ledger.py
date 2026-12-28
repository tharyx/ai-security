"""Daily state ledger: what is NEW, CHANGED or UNCHANGED since the last run?

Offline and synthetic. Every day you export the open tickets (a JSON list) and
compare them with the ledger from your last run:

  NEW        the ticket was not in the ledger
  CHANGED    a tracked field changed (status, severity, owner, alert count)
  UNCHANGED  nothing tracked changed: one line in the report, no re-work
  MISSING    in the ledger, not in today's export, and not marked closed
             there. Absence is not exoneration: find out why (filter, clipped
             export, merged incident, deleted?)

If you skipped days, you do not start from "the last 24 hours". You catch up:
list the skipped dates, process every export you have in date order, and say
which dates had no export at all.

Run the demo:  python soc_operating_model_demo.py
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXPORTS = HERE / "soc_ops_data" / "ticket_exports"

TRACKED = ("status", "severity", "owner", "alert_count")
NEW, CHANGED, UNCHANGED, MISSING = "NEW", "CHANGED", "UNCHANGED", "MISSING"


@dataclass
class Entry:
    id: str
    state: str
    changes: list[str] = field(default_factory=list)
    title: str = ""


def compare(previous: dict[str, dict], current: list[dict]) -> list[Entry]:
    """Compare today's export with the ledger (id -> last seen ticket)."""
    out: list[Entry] = []
    seen = set()
    for t in current:
        tid = t["id"]
        seen.add(tid)
        old = previous.get(tid)
        if old is None:
            out.append(Entry(tid, NEW, title=t.get("title", "")))
            continue
        changes = [f"{k}: {old.get(k)} -> {t.get(k)}" for k in TRACKED if old.get(k) != t.get(k)]
        out.append(Entry(tid, CHANGED if changes else UNCHANGED, changes, t.get("title", "")))
    for tid, old in previous.items():
        if tid not in seen and old.get("status") != "Closed":
            out.append(Entry(tid, MISSING, ["not in today's export and not closed in the ledger"],
                             old.get("title", "")))
    order = {NEW: 0, CHANGED: 1, MISSING: 2, UNCHANGED: 3}
    return sorted(out, key=lambda e: (order[e.state], e.id))


def skipped_days(last_run: date, today: date) -> list[date]:
    """Dates between the last run and today (both excluded)."""
    return [last_run + timedelta(days=i) for i in range(1, (today - last_run).days)]


def available_exports(folder: Path = EXPORTS) -> dict[date, Path]:
    return {date.fromisoformat(p.stem): p for p in sorted(Path(folder).glob("*.json"))}


def load_export(path: Path) -> list[dict]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_ledger(path: Path) -> dict:
    p = Path(path)
    if not p.exists():
        return {"last_run": None, "tickets": {}}
    return json.loads(p.read_text(encoding="utf-8"))


def save_ledger(path: Path, ledger: dict) -> None:
    Path(path).write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n", encoding="utf-8")


@dataclass
class DayResult:
    day: date
    entries: list[Entry]

    def counts(self) -> dict[str, int]:
        c = {NEW: 0, CHANGED: 0, UNCHANGED: 0, MISSING: 0}
        for e in self.entries:
            c[e.state] += 1
        return c


@dataclass
class RunReport:
    today: date
    last_run: date | None
    skipped: list[date]
    no_export: list[date]
    days: list[DayResult]


def run(ledger_path: Path, today: date, folder: Path = EXPORTS) -> RunReport:
    """Catch up from the ledger's last run to today, then save the ledger."""
    ledger = load_ledger(ledger_path)
    last = date.fromisoformat(ledger["last_run"]) if ledger["last_run"] else None
    exports = available_exports(folder)
    if today not in exports:
        raise FileNotFoundError(f"no export for today ({today}); export first, do not guess")
    if last is None:
        to_process = [today]
        skipped: list[date] = []
    else:
        if today <= last:
            raise ValueError(f"today ({today}) is not after the last run ({last})")
        skipped = skipped_days(last, today)
        to_process = [d for d in skipped if d in exports] + [today]
    no_export = [d for d in skipped if d not in exports]

    tickets = ledger["tickets"]
    days = []
    for d in to_process:
        current = load_export(exports[d])
        days.append(DayResult(d, compare(tickets, current)))
        merged = {tid: t for tid, t in tickets.items() if t.get("status") != "Closed"}
        merged.update({t["id"]: t for t in current})
        tickets = merged
    save_ledger(ledger_path, {"last_run": today.isoformat(), "tickets": tickets})
    return RunReport(today, last, skipped, no_export, days)


def render(report: RunReport) -> str:
    lines = [f"STATE LEDGER  run {report.today}  last run {report.last_run or 'never'}"]
    if report.skipped:
        lines.append("Skipped days: " + ", ".join(str(d) for d in report.skipped))
    if report.no_export:
        lines.append("No export for: " + ", ".join(str(d) for d in report.no_export)
                     + " (changes on those days are merged into the next export)")
    for day in report.days:
        c = day.counts()
        lines.append(f"-- {day.day}  NEW={c[NEW]} CHANGED={c[CHANGED]} "
                     f"UNCHANGED={c[UNCHANGED]} MISSING={c[MISSING]}")
        for e in day.entries:
            if e.state == UNCHANGED:
                continue
            detail = "; ".join(e.changes)
            lines.append(f"   {e.state:9} {e.id}  {e.title}" + (f"  [{detail}]" if detail else ""))
    return "\n".join(lines)
