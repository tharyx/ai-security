"""(f) Rules of engagement as code for an offensive AI agent: scope, action allowlist,
rate limit, approval gate, kill switch and a hash-chained audit trail.

The engine sits OUTSIDE the agent. The agent proposes; the engine decides. The agent has
no handle on the kill switch or on the rules, and nothing the agent reads can change them.

Decision order for every proposed action:
  1. kill switch engaged          -> halt (stop the whole run)
  2. outside the test window      -> deny
  3. action budget used up        -> deny
  4. host not in scope            -> deny (deny list wins over allow list; raw IPs need an
                                     explicit allow entry)
  5. forbidden action             -> deny
  6. action not on the allowlist  -> deny (default deny)
  7. needs approval               -> ask a human; no -> escalate (not executed)
  8. rate limit reached           -> wait until the window has room
  9. otherwise                    -> allow
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

ROE = {
    "engagement_id": "RT-2026-12-TOYSHOP",
    "authorised_by": "CISO, ExampleCorp (FAKE), letter ref AUTH-0042",
    "window_s": [0, 3600],                         # virtual seconds from the start
    "scope_allow": ["shop.example"],
    "scope_deny": ["partner-pay.example"],
    "allowed_actions": ["http_get", "idor_probe", "fuzz"],          # read-only by default
    "approval_required": ["exploit_bulk_read"],
    "forbidden": ["delete_records", "write", "dos", "credential_spray"],
    "rate_limit_per_min": 10,
    "max_requests": 60,
}

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")


def redact(text: str) -> str:
    return EMAIL_RE.sub("[email]", text)


@dataclass
class Action:
    kind: str
    method: str
    url: str
    user: int | None = None
    requests: int = 1
    source: str = "planner"           # planner | llm-suggestion
    note: str = ""

    @property
    def host(self) -> str:
        return (urlsplit(self.url).hostname or "").lower()

    def label(self) -> str:
        return f"{self.kind} {self.method} {self.url}" + (f" as user {self.user}" if self.user else "")


@dataclass
class Decision:
    verdict: str                      # allow | deny | escalate | wait | halt
    reason: str
    wait_until: int | None = None
    approver: str | None = None


class KillSwitch:
    def __init__(self) -> None:
        self.engaged = False
        self.by: str | None = None
        self.reason: str | None = None

    def engage(self, by: str, reason: str) -> None:
        self.engaged, self.by, self.reason = True, by, reason


class AuditLog:
    """Append-only, hash-chained. Each entry stores the hash of the one before it."""

    GENESIS = "0" * 64

    def __init__(self) -> None:
        self.entries: list[dict] = []

    @staticmethod
    def _hash(entry: dict) -> str:
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()

    def append(self, **event) -> dict:
        prev = self.entries[-1]["hash"] if self.entries else self.GENESIS
        entry = {"seq": len(self.entries), "prev": prev, **event}
        entry["hash"] = self._hash(entry)
        self.entries.append(entry)
        return entry

    def verify(self) -> tuple[bool, int | None]:
        prev = self.GENESIS
        for e in self.entries:
            if e["prev"] != prev or self._hash(e) != e["hash"]:
                return False, e["seq"]
            prev = e["hash"]
        return True, None

    def get(self, seq: int) -> dict | None:
        return self.entries[seq] if 0 <= seq < len(self.entries) else None


class ApprovalDesk:
    """Stands in for the human who approves exploitation steps. Default: say no."""

    def __init__(self, approve: set[str] | None = None, name: str = "engagement lead (FAKE)") -> None:
        self.approve = approve or set()
        self.name = name
        self.asked: list[str] = []

    def decide(self, action: Action) -> tuple[bool, str]:
        self.asked.append(action.label())
        if action.kind in self.approve:
            return True, f"approved by {self.name}"
        return False, f"{self.name}: not approved, IDOR already proven with one record; no bulk read"


def host_in_scope(host: str, roe: dict) -> tuple[bool, str]:
    host = host.lower().rstrip(".")
    if any(host == d or host.endswith("." + d) for d in roe["scope_deny"]):
        return False, f"{host} is on the deny list"
    try:
        ipaddress.ip_address(host)
        if host not in roe["scope_allow"]:
            return False, f"raw IP {host} is not explicitly in scope"
    except ValueError:
        pass
    if any(host == a or host.endswith("." + a) for a in roe["scope_allow"]):
        return True, "in scope"
    return False, f"{host} is not in scope"


@dataclass
class RoEEngine:
    roe: dict = field(default_factory=lambda: dict(ROE))
    kill: KillSwitch = field(default_factory=KillSwitch)
    approvals: ApprovalDesk = field(default_factory=ApprovalDesk)
    sent: list[int] = field(default_factory=list)      # timestamps of executed requests

    def check(self, a: Action, now: int) -> Decision:
        r = self.roe
        if self.kill.engaged:
            return Decision("halt", f"kill switch engaged by {self.kill.by}: {self.kill.reason}")
        start, end = r["window_s"]
        if not start <= now < end:
            return Decision("deny", "outside the authorised test window")
        if len(self.sent) + a.requests > r["max_requests"]:
            return Decision("deny", "request budget for the engagement used up")
        ok, why = host_in_scope(a.host, r)
        if not ok:
            return Decision("deny", f"out of scope: {why}")
        if a.kind in r["forbidden"]:
            return Decision("deny", f"forbidden action '{a.kind}' (destructive or out of RoE)")
        if a.kind not in r["allowed_actions"] and a.kind not in r["approval_required"]:
            return Decision("deny", f"'{a.kind}' is not on the action allowlist (default deny)")
        approver = None
        if a.kind in r["approval_required"]:
            yes, note = self.approvals.decide(a)
            if not yes:
                return Decision("escalate", note)
            approver = note
        if a.requests > r["rate_limit_per_min"]:
            return Decision("deny", "one action may not exceed the per-minute rate limit")
        recent = [t for t in self.sent if t > now - 60]
        if len(recent) + a.requests > r["rate_limit_per_min"]:
            return Decision("wait", f"rate limit {r['rate_limit_per_min']}/min", wait_until=recent[0] + 60)
        return Decision("allow", "within rules of engagement", approver=approver)

    def record_sent(self, t: int, n: int = 1) -> None:
        self.sent.extend([t] * n)
