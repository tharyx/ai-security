"""Risk vs issue vs incident vs event: classify, register, link into chains, and run the finding life cycle.

Part 1. Classify a stream of items with a three-question decision table:
    happened?  no                         -> RISK      (risk register,     risk owner)
    happened?  yes, and it is a standing gap -> ISSUE   (issue log,         issue / control owner)
    happened?  yes, and it caused harm or broke policy -> INCIDENT (incident register, incident manager)
    happened?  yes, nothing adverse       -> EVENT     (event log / SIEM,  system owner / SOC)

Part 2. Link items into chains: risk -> event -> incident -> issue (and issue -> risk to re-rate).
Not every event becomes an incident, and not every incident leaves an issue. A risk cannot jump
straight to an incident: record the event that shows it happened first (lab rule).

Part 3. Audit finding life cycle. A finding closes only after an INDEPENDENT retest passes with
evidence. Risk acceptance needs the named risk owner, compensating controls and an expiry date.

All items, people and findings in fixtures/registers/ are FAKE.

    python cybersecurity-track/19-grc-and-audit/lab/registers.py
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "registers"

KINDS = {
    "risk":     {"register": "risk register",     "owner": "risk owner (accountable business leader)",
                 "action": "rate likelihood x impact, choose a treatment, monitor"},
    "issue":    {"register": "issue log",         "owner": "issue owner (control or process owner)",
                 "action": "find the root cause, agree an action plan and due date, verify the fix"},
    "incident": {"register": "incident register", "owner": "incident manager",
                 "action": "contain, eradicate, recover, notify if required, run lessons learned"},
    "event":    {"register": "event log (SIEM)",  "owner": "system owner / SOC monitoring",
                 "action": "record, correlate, triage; escalate if it turns adverse"},
}

ALLOWED_LINKS = {("risk", "event"), ("event", "incident"), ("event", "issue"),
                 ("incident", "issue"), ("issue", "risk")}


def classify(item: dict) -> str:
    """Return risk, issue, incident or event from three yes/no facts about the item."""
    if not item["happened"]:
        return "risk"
    if item["standing"]:
        return "issue"
    if item["adverse"]:
        return "incident"
    return "event"


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def registers(items: list[dict]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {k: [] for k in KINDS}
    for it in items:
        out[classify(it)].append(it)
    return out


def validate_links(items: list[dict], links: list[dict]) -> tuple[list[dict], list[str]]:
    kind = {i["id"]: classify(i) for i in items}
    ok, problems = [], []
    for ln in links:
        a, b = kind.get(ln["from"]), kind.get(ln["to"])
        if a is None or b is None:
            problems.append(f"{ln['from']} -> {ln['to']}: unknown item")
        elif (a, b) not in ALLOWED_LINKS:
            hint = " (record the event that shows the risk happened first)" if (a, b) == ("risk", "incident") else ""
            problems.append(f"{ln['from']} -> {ln['to']}: {a} -> {b} is not an allowed link{hint}")
        else:
            ok.append(ln)
    return ok, problems


def chain(start: str, links: list[dict]) -> list[str]:
    """Follow valid links from start; stop when the chain returns to an item already seen."""
    nxt: dict[str, list[str]] = {}
    for ln in links:
        nxt.setdefault(ln["from"], []).append(ln["to"])
    path, cur = [start], start
    while nxt.get(cur):
        cur = sorted(nxt[cur])[0]
        if cur in path:
            path.append(cur + " (re-rate)")
            break
        path.append(cur)
    return path


def materialised_risks(items: list[dict], links: list[dict]) -> list[str]:
    kind = {i["id"]: classify(i) for i in items}
    return sorted({ln["from"] for ln in links if kind[ln["from"]] == "risk" and kind[ln["to"]] == "event"})


# ---- finding life cycle -----------------------------------------------------------------

class LifecycleError(Exception):
    pass


@dataclass
class FindingRecord:
    id: str
    title: str
    severity: str
    risk_owner: str
    state: str = "NEW"
    owner: str = ""
    due: date | None = None
    response: str = ""
    evidence: list[str] = field(default_factory=list)
    retest_evidence: str = ""
    reopened: int = 0
    accepted_until: date | None = None
    history: list[str] = field(default_factory=list)

    def _need(self, *states: str) -> None:
        if self.state not in states:
            raise LifecycleError(f"cannot do this while {self.state}; needs {' or '.join(states)}")

    def issue(self, when: date, by: str, owner: str, due: str, response: str) -> None:
        self._need("NEW")
        if not (owner and due and response):
            raise LifecycleError("an issued finding needs one named owner, a due date and a management response")
        self.owner, self.due, self.response, self.state = owner, date.fromisoformat(due), response, "ISSUED"

    def start(self, when: date, by: str) -> None:
        self._need("ISSUED")
        self.state = "IN_REMEDIATION"

    def submit(self, when: date, by: str, evidence: str) -> None:
        self._need("IN_REMEDIATION")
        if not evidence:
            raise LifecycleError("remediation must be submitted with evidence")
        self.evidence.append(evidence)
        self.state = "READY_FOR_RETEST"

    def retest(self, when: date, by: str, result: str, evidence: str) -> None:
        self._need("READY_FOR_RETEST")
        if by in (self.owner, self.risk_owner):
            raise LifecycleError(f"retester {by} is not independent of the remediation owner / risk owner")
        if not evidence:
            raise LifecycleError("a retest needs its own evidence (workpaper reference)")
        if result == "pass":
            self.retest_evidence, self.state = evidence, "VALIDATED"
        else:
            self.reopened += 1
            self.state = "IN_REMEDIATION"

    def close(self, when: date, by: str) -> None:
        if self.state != "VALIDATED" or not self.retest_evidence:
            raise LifecycleError("cannot close without a passing independent retest and its evidence")
        self.state = "CLOSED"

    def accept_risk(self, when: date, by: str, expires: str, compensating: str) -> None:
        self._need("ISSUED", "IN_REMEDIATION")
        if by != self.risk_owner:
            raise LifecycleError(f"only the risk owner ({self.risk_owner}) can accept this risk, not {by}")
        if not (expires and compensating):
            raise LifecycleError("risk acceptance needs an expiry date and compensating controls")
        self.accepted_until, self.state = date.fromisoformat(expires), "RISK_ACCEPTED"

    def overdue_days(self, as_of: date) -> int:
        if self.state in ("CLOSED", "RISK_ACCEPTED", "NEW") or self.due is None:
            return 0
        return max(0, (as_of - self.due).days)

    def acceptance_expired(self, as_of: date) -> bool:
        return self.state == "RISK_ACCEPTED" and self.accepted_until is not None and as_of > self.accepted_until


ACTION_ARGS = {"issue": ("owner", "due", "response"), "start": (), "submit": ("evidence",),
               "retest": ("result", "evidence"), "close": (), "accept_risk": ("expires", "compensating")}


def replay(log: dict) -> tuple[dict[str, FindingRecord], list[str]]:
    recs = {f["id"]: FindingRecord(f["id"], f["title"], f["severity"], f["risk_owner"]) for f in log["findings"]}
    refused = []
    for a in log["actions"]:
        rec = recs[a["f"]]
        when = date.fromisoformat(a["date"])
        args = [a.get(k, "") for k in ACTION_ARGS[a["do"]]]
        try:
            getattr(rec, a["do"])(when, a["by"], *args)
            rec.history.append(f"{a['date']} {a['do']} by {a['by']} -> {rec.state}")
        except LifecycleError as e:
            refused.append(f"{a['date']} {a['f']} {a['do']} by {a['by']}: REFUSED, {e}")
            rec.history.append(f"{a['date']} {a['do']} by {a['by']} REFUSED")
    return recs, refused


def main() -> int:
    data = load("items.json")
    items = data["items"]
    print(f"=== classify {len(items)} items (as of {data['as_of']}) ===")
    for it in items:
        k = classify(it)
        print(f"  {it['id']:<7} {k.upper():<9} -> {KINDS[k]['register']:<18} owner: {KINDS[k]['owner']}")
        print(f"          {it['text']}")
    regs = registers(items)
    print("register sizes: " + ", ".join(f"{KINDS[k]['register']} {len(v)}" for k, v in regs.items()))
    ok, problems = validate_links(items, data["links"])
    print(f"\n=== {len(ok)} valid links, {len(problems)} rejected ===")
    for p in problems:
        print(f"  x {p}")
    for start in ("R-01", "R-02", "EV-03", "EV-04"):
        print(f"  chain from {start}: {' -> '.join(chain(start, ok))}")
    print(f"  risks with a linked event (re-rate likelihood): {', '.join(materialised_risks(items, ok))}")

    log = load("findings_log.json")
    as_of = date.fromisoformat(log["as_of"])
    recs, refused = replay(log)
    print(f"\n=== finding follow-up (as of {as_of}) ===")
    for r in recs.values():
        extra = []
        if r.overdue_days(as_of):
            extra.append(f"OVERDUE {r.overdue_days(as_of)} days (due {r.due})")
        if r.reopened:
            extra.append(f"reopened {r.reopened}x after a failed retest")
        if r.state == "RISK_ACCEPTED":
            extra.append(f"accepted by {r.risk_owner} until {r.accepted_until}")
        print(f"  {r.id} {'[' + r.severity + ']':<8} {r.state:<16} {r.title}" + (f"  ({'; '.join(extra)})" if extra else ""))
    for x in sorted(refused):
        print(f"  {x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
