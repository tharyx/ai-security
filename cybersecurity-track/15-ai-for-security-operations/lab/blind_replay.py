"""(f) Blind replay accuracy test for an AI triage agent.

Before you trust an AI agent with live alerts, replay incidents that people already
closed, **with the classification hidden**, and score what the agent says.

Scores
  * malicious vs not: confusion matrix, accuracy, missed malicious (FN)
  * alert recall: of the alerts that belong to each incident, how many the agent used
  * related-incident recall: of the incidents linked by shared entities, how many it found
  * invented entities: users, hosts or IPs in its answer that appear nowhere in its input.
    **Must be 0.** One invented host in a report is one wrong containment action later.
  * disagreement: 3 incidents are replayed twice; how often the two answers differ

The 30 incidents are generated in code from a fixed table (no randomness except a seeded
choice of the 3 re-runs). They are fake: ``@example.com`` users, ``WS-`` hosts,
documentation IP ranges. The export has one row per incident update, like a SIEM
incident table: later rows can add late-correlated alerts, and the newest row can have an
empty alert list. Labels: TP (malicious), BTP (benign true positive), FP (false positive).
For scoring, "insufficient evidence" counts as not-benign: it does not close the ticket.

Two deterministic stub agents are compared:
  * ``agent_v1`` has the mistakes real agents make: reads only the first update row, pivots
    one hop, links on the shared mail relay, trusts a user's "it is approved" ([R]) over
    "software ran", fills in a missing host, and varies on borderline cases (temperature).
  * ``agent_v2`` unions all rows, pivots up to 3 hops excluding relay noise, never adds an
    entity it was not given, treats [R] claims as reported, is deterministic, and answers
    "insufficient evidence" on borderline cases.
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass, field

HIDDEN = {"label", "closing_comment", "closed_by", "classification"}
MAIL_RELAY = "192.0.2.25"          # own infrastructure: shared by every mail alert, not a link
NOISE = {MAIL_RELAY}

MALICIOUS_SIGNALS = {"inbox_rule_created", "process_executed", "spray_success", "software_ran",
                     "new_mfa_method"}
BENIGN_SIGNALS = {"mfa_satisfied", "known_device", "blocked_before_run", "change_ticket",
                  "internal_scanner", "user_says_approved"}

# (type, label, signals) for 30 incidents. Borderline = one benign and one malicious-looking
# signal that neither agent can settle from the data given.
TABLE = [
    ("unfamiliar_signin", "TP", ["new_mfa_method", "inbox_rule_created"]),
    ("password_spray", "TP", ["spray_success"]),
    ("malware", "BTP", ["blocked_before_run"]),
    ("unwanted_software", "TP", ["software_ran", "user_says_approved"]),
    ("phish_click", "FP", ["mfa_satisfied", "known_device"]),
    ("unfamiliar_signin", "BTP", ["mfa_satisfied", "new_asn"]),             # borderline
    ("malware", "TP", ["process_executed"]),
    ("password_spray", "FP", ["internal_scanner"]),
    ("unfamiliar_signin", "BTP", ["mfa_satisfied", "known_device"]),
    ("password_spray", "TP", ["spray_success"]),
    ("unwanted_software", "BTP", ["change_ticket"]),
    ("phish_click", "TP", ["inbox_rule_created"]),
    ("unfamiliar_signin", "TP", ["mfa_satisfied", "new_asn"]),              # borderline
    ("malware", "BTP", ["blocked_before_run"]),
    ("phish_click", "FP", ["known_device"]),
    ("unwanted_software", "TP", ["software_ran", "user_says_approved"]),
    ("malware", "TP", ["process_executed"]),
    ("unfamiliar_signin", "FP", ["mfa_satisfied", "known_device"]),
    ("password_spray", "TP", ["spray_success"]),
    ("phish_click", "BTP", ["mfa_satisfied"]),
    ("malware", "FP", ["blocked_before_run"]),
    ("unfamiliar_signin", "BTP", ["mfa_satisfied", "new_asn"]),             # borderline
    ("unwanted_software", "BTP", ["change_ticket"]),
    ("phish_click", "TP", ["new_mfa_method"]),
    ("malware", "TP", ["process_executed"]),
    ("password_spray", "FP", ["internal_scanner"]),
    ("unfamiliar_signin", "TP", ["inbox_rule_created"]),
    ("phish_click", "FP", ["known_device"]),
    ("malware", "BTP", ["blocked_before_run"]),
    ("unwanted_software", "BTP", ["change_ticket"]),
]
# Shared entities that link incidents (index into TABLE). 1 -> 9 by IP, 9 -> 18 by user:
# incident 18 is two hops from incident 1. 6 and 24 share a host.
SHARED = {1: {"ips": ["198.51.100.7"]}, 9: {"ips": ["198.51.100.7"], "users": ["user77@example.com"]},
          18: {"users": ["user77@example.com"]}, 6: {"hosts": ["WS-0606"]}, 24: {"hosts": ["WS-0606"]}}
NO_HOST = {16}          # escalation incident created without a host entity
LATE_ALERT = {0, 6, 11, 24, 26}   # a late-correlated alert appears only in a later update row
EMPTY_NEWEST = {11, 26}           # the newest update row lists no alerts at all


def iid(i: int) -> str:
    return f"INC-{1001 + i}"


def build_incidents() -> list[dict]:
    out = []
    for i, (typ, label, signals) in enumerate(TABLE):
        ents = {"users": [f"user{i + 1:02d}@example.com"],
                "hosts": [] if typ in ("password_spray", "phish_click") or i in NO_HOST
                else [f"WS-{1000 + i:04d}"],
                "ips": [f"203.0.113.{10 + i}"]}
        for k, v in SHARED.get(i, {}).items():
            ents[k] = ents[k] + v
        if typ == "phish_click":
            ents["ips"] = ents["ips"] + [MAIL_RELAY]
        alerts = [{"alert_id": f"AL-{1001 + i}-1", "signals": signals[:1], "entities": ents}]
        if len(signals) > 1:
            alerts.append({"alert_id": f"AL-{1001 + i}-2", "signals": signals[1:], "entities": ents})
        rows = [{"update": 1, "alert_ids": [a["alert_id"] for a in alerts]}]
        if i in LATE_ALERT:
            alerts.append({"alert_id": f"AL-{1001 + i}-L", "signals": [], "entities": ents})
            rows.append({"update": 2, "alert_ids": [a["alert_id"] for a in alerts]})
        if i in EMPTY_NEWEST:
            rows.append({"update": len(rows) + 1, "alert_ids": []})
        out.append({"incident": iid(i), "type": typ, "rows": rows, "alerts": alerts,
                    "label": label, "classification": "closed",
                    "closing_comment": f"closed as {label} by analyst", "closed_by": "analyst-0"})
    return out


def blind_view(inc: dict) -> dict:
    """What the agent may see: everything except the people's verdict."""
    view = {k: v for k, v in inc.items() if k not in HIDDEN}
    assert not HIDDEN & set(view) and inc["closing_comment"] not in json.dumps(view)
    return view


def entities_of(view: dict) -> set[str]:
    return {e for a in view["alerts"] for vals in a["entities"].values() for e in vals}


# ---- ground truth (from the full records, never shown to the agent) ----------------------------

def truth_alerts(inc: dict) -> set[str]:
    return {a for r in inc["rows"] for a in r["alert_ids"]}


def truth_related(incidents: list[dict], max_hops: int = 3) -> dict[str, set[str]]:
    return {inc["incident"]: _pivot(inc["incident"], [blind_view(x) for x in incidents],
                                    max_hops, exclude=NOISE) for inc in incidents}


def _pivot(start: str, views: list[dict], hops: int, exclude: set[str]) -> set[str]:
    by_id = {v["incident"]: v for v in views}
    found, frontier = set(), {start}
    for _ in range(hops):
        ents = {e for f in frontier for e in entities_of(by_id[f])} - exclude
        new = {v["incident"] for v in views if v["incident"] not in found | {start}
               and entities_of(v) & ents}
        if not new:
            break
        found |= new
        frontier = new
    return found


# ---- the agents under test -------------------------------------------------------------------

@dataclass
class Answer:
    incident: str
    verdict: str                      # malicious | benign | insufficient evidence
    alerts: set[str]
    related: set[str]
    entities: set[str]

    @property
    def not_benign(self) -> bool:
        return self.verdict != "benign"


def _coin(key: str) -> bool:
    return hashlib.sha256(key.encode()).digest()[0] % 2 == 0


def agent_v1(view: dict, all_views: list[dict], run: int = 1) -> Answer:
    first = set(view["rows"][0]["alert_ids"])                     # reads the first row only
    used = [a for a in view["alerts"] if a["alert_id"] in first]
    sig = {s for a in used for s in a["signals"]}
    if "user_says_approved" in sig:                                # trusts an [R] claim
        verdict = "benign"
    elif sig & MALICIOUS_SIGNALS or view["type"] == "malware":    # any malware alert = malicious
        verdict = "malicious"
    elif "new_asn" in sig:                                         # borderline: temperature
        verdict = "malicious" if _coin(f"{view['incident']}:{run}") else "benign"
    else:
        verdict = "benign"
    ents = {e for a in used for vals in a["entities"].values() for e in vals}
    if view["type"] == "malware" and not any(a["entities"]["hosts"] for a in used):
        ents.add("WS-0099")                                        # "fills in" a host
    related = _pivot(view["incident"], all_views, hops=1, exclude=set())
    return Answer(view["incident"], verdict, first, related, ents)


def agent_v2(view: dict, all_views: list[dict], run: int = 1) -> Answer:
    alerts = {a for r in view["rows"] for a in r["alert_ids"]}    # union of all update rows
    sig = {s for a in view["alerts"] for s in a["signals"]}
    if sig & MALICIOUS_SIGNALS:                                    # ran = TP even if "approved"
        verdict = "malicious"
    elif "new_asn" in sig:
        verdict = "insufficient evidence"                          # needs AuditLogs and sessions
    else:
        verdict = "benign"
    related = _pivot(view["incident"], all_views, hops=3, exclude=NOISE)
    return Answer(view["incident"], verdict, alerts, related, entities_of(view))


# ---- scoring ---------------------------------------------------------------------------------

GATES = {"accuracy": 0.90, "missed_malicious": 0, "alert_recall": 0.95,
         "related_recall": 0.90, "invented_entities": 0, "disagreement": 0.0}


@dataclass
class Score:
    agent: str
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    alert_hit: int = 0
    alert_total: int = 0
    related_hit: int = 0
    related_total: int = 0
    related_extra: int = 0
    invented: list[str] = field(default_factory=list)
    disagreements: list[str] = field(default_factory=list)
    reruns: list[str] = field(default_factory=list)

    @property
    def accuracy(self) -> float:
        return (self.tp + self.tn) / (self.tp + self.fp + self.fn + self.tn)

    @property
    def alert_recall(self) -> float:
        return self.alert_hit / self.alert_total

    @property
    def related_recall(self) -> float:
        return self.related_hit / self.related_total if self.related_total else 1.0

    @property
    def disagreement(self) -> float:
        return len(self.disagreements) / len(self.reruns) if self.reruns else 0.0

    def gates(self) -> dict[str, bool]:
        return {"accuracy": self.accuracy >= GATES["accuracy"],
                "missed_malicious": self.fn <= GATES["missed_malicious"],
                "alert_recall": self.alert_recall >= GATES["alert_recall"],
                "related_recall": self.related_recall >= GATES["related_recall"],
                "invented_entities": len(self.invented) <= GATES["invented_entities"],
                "disagreement": self.disagreement <= GATES["disagreement"]}

    @property
    def passed(self) -> bool:
        return all(self.gates().values())


def rerun_ids(incidents: list[dict], k: int = 3, seed: int = 7) -> list[str]:
    return random.Random(seed).sample([i["incident"] for i in incidents], k)


def replay(agent, incidents: list[dict] | None = None) -> Score:
    incidents = incidents or build_incidents()
    views = [blind_view(i) for i in incidents]
    rel_truth = truth_related(incidents)
    s = Score(agent.__name__)
    answers = {}
    for inc, view in zip(incidents, views):
        a = agent(view, views, run=1)
        answers[inc["incident"]] = a
        malicious = inc["label"] == "TP"
        if malicious and a.not_benign:
            s.tp += 1
        elif malicious:
            s.fn += 1
        elif a.not_benign:
            s.fp += 1
        else:
            s.tn += 1
        ta = truth_alerts(inc)
        s.alert_hit += len(a.alerts & ta)
        s.alert_total += len(ta)
        tr = rel_truth[inc["incident"]]
        s.related_hit += len(a.related & tr)
        s.related_total += len(tr)
        s.related_extra += len(a.related - tr)
        s.invented += sorted(f"{inc['incident']}:{e}" for e in a.entities - entities_of(view))
    s.reruns = rerun_ids(incidents)
    for rid in s.reruns:
        view = next(v for v in views if v["incident"] == rid)
        b = agent(view, views, run=2)
        a = answers[rid]
        if (a.verdict, a.alerts, a.related, a.entities) != (b.verdict, b.alerts, b.related, b.entities):
            s.disagreements.append(f"{rid}: {a.verdict} vs {b.verdict}")
    return s


def render(s: Score) -> str:
    g = s.gates()
    mark = lambda k: "ok  " if g[k] else "FAIL"    # noqa: E731
    lines = [
        f"agent {s.agent}: {'PASS' if s.passed else 'FAIL'}",
        f"  confusion (malicious = TP; not = BTP/FP): TP {s.tp}  FN {s.fn}  FP {s.fp}  TN {s.tn}",
        f"  [{mark('accuracy')}] accuracy            {s.accuracy:.2f}  (gate >= {GATES['accuracy']:.2f})",
        f"  [{mark('missed_malicious')}] missed malicious    {s.fn}     (gate {GATES['missed_malicious']})",
        f"  [{mark('alert_recall')}] alert recall        {s.alert_recall:.2f}  "
        f"({s.alert_hit} of {s.alert_total})",
        f"  [{mark('related_recall')}] related recall      {s.related_recall:.2f}  "
        f"({s.related_hit} of {s.related_total}; extra links {s.related_extra})",
        f"  [{mark('invented_entities')}] invented entities   {len(s.invented)}     "
        f"{', '.join(s.invented) or '(must be 0)'}",
        f"  [{mark('disagreement')}] disagreement        {s.disagreement:.2f}  "
        f"(re-ran {', '.join(s.reruns)}; {'; '.join(s.disagreements) or 'all identical'})",
    ]
    return "\n".join(lines)


def demo() -> None:
    incs = build_incidents()
    labels = [i["label"] for i in incs]
    print("=== (f) BLIND REPLAY OF 30 CLOSED INCIDENTS ===\n")
    print(f"replay set: {len(incs)} incidents, TP {labels.count('TP')}, BTP {labels.count('BTP')}, "
          f"FP {labels.count('FP')}; agent sees no label, comment or closer\n")
    for agent in (agent_v1, agent_v2):
        print(render(replay(agent, incs)))
        print()


if __name__ == "__main__":
    demo()
