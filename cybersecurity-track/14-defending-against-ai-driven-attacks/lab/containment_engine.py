"""Containment decision engine: pre-approved action classes vs approval-for-everything.

An AI-assisted attacker takes a new step every 5 minutes. The SOC sees alerts a
few minutes after each step, and a triage assistant proposes containment actions.
Who may execute them, and how fast?

* mode "approval_for_everything": every action waits for a manager / emergency CAB.
* mode "pre_approved": actions inside a pre-approved class AND inside its limits run
  at once; anything outside the limits escalates to a named decision-maker.

Both modes write an audit log. The policy is read-only at runtime: neither the
responder nor the AI assistant can widen it during an incident.
All hosts, accounts and IPs are fake (TEST-NET 198.51.100.0/24).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType

POLICY_VERSION = "CPOL-2026-11 v3"
EXEC_LATENCY = 1        # minutes for a tool to carry out an approved action
APPROVAL_DELAY = 45     # minutes to reach a manager and an emergency CAB
ESCALATION_DELAY = 15   # minutes to reach the named decision-maker for out-of-limit actions


@dataclass(frozen=True)
class ActionClass:
    name: str
    max_targets: int                                  # aggregate cap per incident
    max_downtime_min: int = 0                         # 0 = not a downtime action
    excluded_services: frozenset = frozenset()
    excluded_target_types: frozenset = frozenset()
    escalate_to: str = "incident-commander"


POLICY = MappingProxyType({
    "isolate_host": ActionClass("isolate_host", max_targets=5,
                                excluded_services=frozenset({"payments-core", "domain-identity"}),
                                escalate_to="incident-commander + service owner"),
    "disable_account": ActionClass("disable_account", max_targets=5,
                                   excluded_target_types=frozenset({"service_account", "break_glass"}),
                                   escalate_to="identity owner + incident-commander"),
    "revoke_sessions": ActionClass("revoke_sessions", max_targets=50,
                                   excluded_target_types=frozenset({"break_glass"})),
    "block_egress": ActionClass("block_egress", max_targets=10, escalate_to="network owner"),
    "take_service_offline": ActionClass("take_service_offline", max_targets=1, max_downtime_min=30,
                                        excluded_services=frozenset({"payments-core"}),
                                        escalate_to="business service owner"),
})

HOSTS = MappingProxyType({
    "WS-101": "workstations", "WS-102": "workstations", "WS-103": "workstations",
    "WS-104": "workstations", "WS-105": "workstations", "WS-106": "workstations",
    "SRV-FILE-01": "file-share", "DB-ORA-02": "erp", "PAY-APP-01": "payments-core",
})
ACCOUNTS = MappingProxyType({"alice": "user", "bob": "user", "svc-backup": "service_account",
                             "bg-admin": "break_glass"})
SERVICES = ("workstations", "file-share", "erp", "payments-core")
C2 = "198.51.100.23"


@dataclass(frozen=True)
class Step:
    t: int
    name: str
    requires: tuple[str, ...]
    gains: tuple[str, ...]
    detect_delay: int | None      # None = this step is not detected
    reveals: tuple[str, ...] = ()  # extra footholds the alert shows (e.g. dumped creds)


ATTACK_PLAN: tuple[Step, ...] = (
    Step(0, "initial access (AI-written phishing lure)", (), ("host:WS-101", "acct:alice"), None),
    Step(5, "credential dump on WS-101", ("host:WS-101",), ("acct:svc-backup",), 2,
         ("host:WS-101", "acct:alice")),
    Step(10, "lateral to WS-102 as alice", ("acct:alice",), ("host:WS-102",), 3),
    Step(15, "lateral to SRV-FILE-01 as svc-backup", ("acct:svc-backup",), ("host:SRV-FILE-01",), 3),
    Step(20, "stage data on SRV-FILE-01", ("host:SRV-FILE-01",), ("data:staged",), 3,
         (f"egress:{C2}",)),
    Step(25, "lateral to DB-ORA-02 as svc-backup", ("acct:svc-backup",), ("host:DB-ORA-02",), 3),
    Step(30, "exfiltrate staged data", ("host:SRV-FILE-01", "data:staged", f"egress:{C2}"),
         ("outcome:exfiltration",), 3),
    Step(35, "destructive action on DB-ORA-02", ("acct:svc-backup", "host:DB-ORA-02"),
         ("outcome:impact",), 1),
)


@dataclass(frozen=True)
class Proposal:
    action: str
    target: str
    proposed_by: str = "ai-triage"
    downtime_min: int = 0


@dataclass(frozen=True)
class Decision:
    auto: bool
    reason: str
    decided_by: str


def target_service(target: str) -> str | None:
    return HOSTS.get(target) if target in HOSTS else (target if target in SERVICES else None)


def decide(p: Proposal, used: dict[str, int], policy=POLICY) -> Decision:
    """Pre-approved if the action class exists and the proposal is inside every limit.

    `used` counts actions of each class already approved in this incident (aggregate cap).
    Note: `proposed_by` is recorded but never changes the outcome. An AI proposal gets
    exactly the same limits as a human one, and cannot approve itself.
    """
    cls = policy.get(p.action)
    if cls is None:
        return Decision(False, f"no pre-approved class for {p.action}", "incident-commander")
    svc = target_service(p.target)
    if svc in cls.excluded_services:
        return Decision(False, f"service {svc} is excluded from {cls.name}", cls.escalate_to)
    ttype = ACCOUNTS.get(p.target)
    if ttype in cls.excluded_target_types:
        return Decision(False, f"{ttype} accounts are excluded from {cls.name}", cls.escalate_to)
    if used.get(p.action, 0) + 1 > cls.max_targets:
        return Decision(False, f"{cls.name} cap of {cls.max_targets} targets reached", cls.escalate_to)
    if cls.max_downtime_min and p.downtime_min > cls.max_downtime_min:
        return Decision(False, f"downtime {p.downtime_min} min > limit {cls.max_downtime_min} min",
                        cls.escalate_to)
    return Decision(True, f"inside {cls.name} limits", f"policy {POLICY_VERSION}")


def proposals_for(key: str) -> list[Proposal]:
    """What the triage assistant proposes for one revealed foothold."""
    kind, _, name = key.partition(":")
    if kind == "host":
        return [Proposal("isolate_host", name)]
    if kind == "acct":
        return [Proposal("revoke_sessions", name), Proposal("disable_account", name)]
    if kind == "egress":
        return [Proposal("block_egress", name)]
    return []


# Which action actually stops the attacker from using a foothold.
# revoke_sessions alone does NOT stop someone who holds the password hash.
CONTAINS = {"isolate_host": "host", "disable_account": "acct", "block_egress": "egress"}


@dataclass
class Outcome:
    mode: str
    succeeded: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)
    compromised: list[str] = field(default_factory=list)
    first_alert: int | None = None
    contained_at: int | None = None
    escalations: list[str] = field(default_factory=list)
    audit: list[dict] = field(default_factory=list)

    @property
    def time_to_contain(self) -> int | None:
        if self.contained_at is None or self.first_alert is None:
            return None
        return self.contained_at - self.first_alert

    @property
    def blast_radius(self) -> int:
        return len(self.compromised)

    @property
    def outcomes(self) -> list[str]:
        return [s for s in self.succeeded if s in ("exfiltrate staged data", "destructive action on DB-ORA-02")]


def simulate(mode: str, plan: tuple[Step, ...] = ATTACK_PLAN, horizon: int = 180) -> Outcome:
    if mode not in ("approval_for_everything", "pre_approved"):
        raise ValueError(mode)
    out = Outcome(mode)
    held: set[str] = {f"egress:{C2}"}     # the internet is reachable until someone blocks it
    contained: set[str] = set()
    proposed: set[tuple[str, str]] = set()
    used: dict[str, int] = {}
    pending: list[tuple[int, Proposal, str]] = []   # (exec_minute, proposal, authority)
    alerts: list[tuple[int, Step]] = []
    by_time = {s.t: s for s in plan}

    def log(t, p, event, by, reason=""):
        out.audit.append({"t": t, "action": p.action, "target": p.target, "proposed_by": p.proposed_by,
                          "event": event, "by": by, "reason": reason, "policy": POLICY_VERSION})

    for t in range(horizon + 1):
        # 1) containment that is due now runs first
        for item in sorted([x for x in pending if x[0] == t], key=lambda x: (x[1].action, x[1].target)):
            pending.remove(item)
            _, p, authority = item
            kind = CONTAINS.get(p.action)
            if kind:
                contained.add(f"{kind}:{p.target}")
            log(t, p, "executed", authority)
        # 2) the attacker's scheduled step
        step = by_time.get(t)
        if step:
            ok = all((r in held) and (r not in contained) for r in step.requires)
            if ok:
                held.update(step.gains)
                out.succeeded.append(step.name)
                out.compromised += [g for g in step.gains if g.split(":")[0] in ("host", "acct")]
                if step.detect_delay is not None:
                    alerts.append((t + step.detect_delay, step))
            else:
                out.blocked.append(step.name)
        # 3) alerts that fire now -> proposals -> decisions
        for at, s in [a for a in alerts if a[0] == t]:
            out.first_alert = t if out.first_alert is None else out.first_alert
            for key in dict.fromkeys(s.reveals + s.gains):
                for p in proposals_for(key):
                    if (p.action, p.target) in proposed:
                        continue
                    proposed.add((p.action, p.target))
                    if mode == "approval_for_everything":
                        log(t, p, "approval-requested", "on-call manager + emergency CAB")
                        pending.append((t + APPROVAL_DELAY + EXEC_LATENCY, p, "approved: manager + CAB"))
                        continue
                    d = decide(p, used)
                    if d.auto:
                        used[p.action] = used.get(p.action, 0) + 1
                        log(t, p, "pre-approved", d.decided_by, d.reason)
                        pending.append((t + EXEC_LATENCY, p, d.decided_by))
                    else:
                        out.escalations.append(f"{p.action} {p.target}: {d.reason}")
                        log(t, p, "escalated", d.decided_by, d.reason)
                        pending.append((t + ESCALATION_DELAY + EXEC_LATENCY, p, f"approved: {d.decided_by}"))

    footholds = [k for k in held if k.split(":")[0] in ("host", "acct")]
    if all(k in contained for k in footholds):
        last_contain = max(e["t"] for e in out.audit if e["event"] == "executed"
                           and f"{CONTAINS.get(e['action'], '?')}:{e['target']}" in footholds)
        last_success = max(s.t for s in plan if s.name in out.succeeded)
        out.contained_at = max(last_contain, last_success)
    return out
