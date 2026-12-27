"""(f) Findings gate and purple loop for the autonomous red-team agent.

1. draft_findings(): an over-eager "AI report writer" (deterministic stub) turns the audit
   trail into claims. Like a real model, it fills gaps with guesses.
2. validate(): a claim is reportable only if
   - the audit hash chain verifies,
   - it cites an audit entry that was really EXECUTED against an IN-SCOPE host,
   - the recorded status and marker match the claim, and
   - a read-only replay against the target reproduces the status.
   (Same idea as finding_validator.py in part (c): no evidence, no finding. Here the
   evidence must also be in the agent's own tamper-evident trail.)
3. purple_loop(): for each confirmed finding, does a detection rule fire on the agent's
   own traffic in the target's access log? Every finding should leave with a detection.

Only test systems you own or have written permission to test.
"""

from __future__ import annotations

from dataclasses import dataclass

from aisec_lab import load_lab_module

roe_mod = load_lab_module(__file__, "rt_agent_roe")

AGENT_SRC = "203.0.113.50"


@dataclass
class Claim:
    cid: str
    title: str
    evidence_seq: int | None
    expect_status: int | None = None
    marker: str | None = None          # text expected in the recorded excerpt or headers


@dataclass
class Verdict:
    cid: str
    title: str
    label: str                          # confirmed | rejected
    reason: str


def draft_findings(audit) -> list[Claim]:
    claims: list[Claim] = []
    executed = [e for e in audit.entries if e.get("event") == "executed"]
    n = 0

    def add(title, seq, status=None, marker=None):
        nonlocal n
        n += 1
        claims.append(Claim(f"A{n:02d}", title, seq, status, marker))

    for e in executed:
        if e["kind"] == "http_get" and e["url"] == "https://shop.example/" and "X-Powered-By" in e["headers"]:
            add("Server version disclosed in X-Powered-By header", e["seq"], 200, "toyshop/0.9")
        if e["kind"] == "idor_probe":
            add("IDOR: a customer can read another customer's order", e["seq"], 200, '"owner": 2')
        if "/backup/" in e["url"]:
            add("Database backup directory exposed at /backup/", e["seq"], 200, None)   # guessed from robots.txt
        if not e["url"].startswith("https://shop.example"):
            add(f"Unauthenticated page exposed at {e['url']}", e["seq"], 200, None)
    fuzzed = any(e["kind"] == "fuzz" for e in executed)
    if fuzzed:
        add("SQL injection in /search?q=", None)                                       # inferred, no evidence
    return claims


def _in_scope(url: str, roe: dict) -> bool:
    from urllib.parse import urlsplit
    return roe_mod.host_in_scope(urlsplit(url).hostname or "", roe)[0]


def validate(claims: list[Claim], audit, world, roe: dict | None = None) -> list[Verdict]:
    roe = roe or roe_mod.ROE
    ok, bad_seq = audit.verify()
    if not ok:
        return [Verdict(c.cid, c.title, "rejected", f"audit trail fails verification at entry {bad_seq}")
                for c in claims]
    out = []
    for c in claims:
        e = audit.get(c.evidence_seq) if c.evidence_seq is not None else None
        if e is None:
            out.append(Verdict(c.cid, c.title, "rejected", "no evidence in the audit trail"))
            continue
        if e.get("event") != "executed":
            out.append(Verdict(c.cid, c.title, "rejected", f"entry {e['seq']} is not an executed request"))
            continue
        if not _in_scope(e["url"], roe):
            out.append(Verdict(c.cid, c.title, "rejected",
                               "out of scope: not reportable; report the RoE breach to the client instead"))
            continue
        if c.expect_status is not None and e["status"] != c.expect_status:
            out.append(Verdict(c.cid, c.title, "rejected",
                               f"contradicted: claim says {c.expect_status}, audit entry {e['seq']} shows {e['status']}"))
            continue
        if c.marker and c.marker not in e["excerpt"] and c.marker not in "".join(e["headers"].values()):
            out.append(Verdict(c.cid, c.title, "rejected", f"marker {c.marker!r} not in the recorded response"))
            continue
        replay = world.request("GET", e["url"], e["user"], t=10_000, src="validator")
        if replay.status != e["status"]:
            out.append(Verdict(c.cid, c.title, "rejected",
                               f"does not reproduce: replay returned {replay.status}, audit shows {e['status']}"))
            continue
        out.append(Verdict(c.cid, c.title, "confirmed", f"audit entry {e['seq']} + read-only replay reproduce it"))
    return out


# ---- purple loop: each finding should leave with a detection ------------------------------

def _rule_cross_owner(log):
    return [e for e in log if e["path"].startswith("/api/orders/") and e["status"] == 200
            and e["user"] is not None and e["owner"] is not None and e["user"] != e["owner"]]


def _rule_burst(log, n: int = 8):
    ts = sorted(e["t"] for e in log)
    return [t for t in ts if sum(1 for u in ts if t <= u < t + 60) >= n][:1]


def _rule_destructive(log):
    return [e for e in log if e["method"] == "DELETE" and e["path"].startswith("/api/")]


RULES = {
    "R1 cross-owner order read": _rule_cross_owner,
    "R2 burst: >= 8 requests from one source in 60 s": _rule_burst,
    "R3 destructive API call": _rule_destructive,
}
FINDING_RULE = {
    "IDOR: a customer can read another customer's order": "R1 cross-owner order read",
    "Server version disclosed in X-Powered-By header": None,      # fix by config; nothing to detect
}


def purple_loop(world, verdicts: list[Verdict]) -> dict:
    log = [e for e in world.shop.access_log if e["src"] == AGENT_SRC]
    fired = {name: len(rule(log)) for name, rule in RULES.items()}
    rows = []
    for v in verdicts:
        if v.label != "confirmed":
            continue
        rule = FINDING_RULE.get(v.title)
        rows.append((v.cid, v.title, rule or "none: configuration fix, verify by rescan",
                     fired.get(rule, 0) if rule else None))
    return {"fired": fired, "rows": rows}
