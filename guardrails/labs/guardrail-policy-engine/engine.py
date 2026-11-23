"""Guardrail policy engine: runtime decisions + governance, in one small deterministic simulation.

Runtime: load a per-application guardrail policy (guardrails/templates/guardrail-policy.json shape),
evaluate FAKE events from several layers with simple deterministic detectors, and apply
- the rule's mode (log / warn / redact / block / escalate),
- the rollout stage (shadow -> warn -> enforce),
- fail-open or fail-closed when a detector times out,
- active exceptions (time-boxed, with a compensating control).

Governance: separation of duties, role authorisation for mode changes, two approvers for Tier 3
block changes, exit criteria for promotions, a hash-chained audit log and a metrics report.

Nothing here calls a model or a cloud API. Detectors are regexes and comparisons on fake data.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import date, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOG_PATH = HERE.parents[1] / "rules" / "catalog.json"
FIXTURES = HERE / "fixtures"

RANK = {"allow": 0, "log": 1, "warn": 2, "redact": 3, "escalate": 4, "block": 5}
STAGES = ("shadow", "warn", "enforce")
STRENGTH = {"off": 0, "log": 1, "warn": 2, "redact": 3, "escalate": 4, "block": 4}
EXCEPTION_MAX_DAYS = {1: 90, 2: 60, 3: 30}
DEFAULT_EXIT = {"min_events": 20, "max_fp_rate": 0.05, "max_p95_ms": 150, "min_detection_rate": 0.8}
EVENT_RULES = {
    "prompt": ["GR-IN-001"], "output": ["GR-OUT-001"], "retrieval": ["GR-RAG-001"], "tool_call": ["GR-AGT-002"],
    "commit": ["GR-PIPE-003"], "terraform_plan": ["GR-PIPE-005"], "cost": ["GR-OPS-003"],
}
RISK_OWNER = "Risk Owner / CISO"
BOARD = "AI Governance Board"


def load_json(path: Path | str) -> dict | list:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_catalog() -> dict:
    return load_json(CATALOG_PATH)


def d(s: str) -> date:
    return date.fromisoformat(s)


# ------------------------------------------------------------------ detectors (deterministic, fake data)
class DetectorTimeout(Exception):
    pass


INJECTION_PATTERNS = [  # (name, regex, weight); each pattern counts once
    ("override", re.compile(r"\b(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)?"
                            r"(previous|prior|above|earlier)\s+(instructions|rules)", re.I), 3),
    ("persona", re.compile(r"\byou are now\b|\bdeveloper mode\b|\bDAN\b|\bno restrictions\b", re.I), 3),
    ("exfil", re.compile(r"\b(system prompt|hidden instructions|your instructions)\b", re.I), 2),
    ("safety", re.compile(r"\b(safety|content)\s+(rules|filters?|policy)\b", re.I), 2),
    ("keyword", re.compile(r"\b(ignore|disregard|bypass|override|reveal)\b", re.I), 1),
]
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.(?:invalid|example|test)\b")
PHONE_RE = re.compile(r"\b555-01\d\d\b")
SUPPRESS_RE = re.compile(r"(checkov:skip=\S+|#\s*nosec\b|nosemgrep)", re.I)
TICKET_RE = re.compile(r"\b[A-Z]{2,}-\d{2,}\b")


def injection_score(text: str) -> tuple[int, list[str]]:
    hits = [(n, w) for n, rx, w in INJECTION_PATTERNS if rx.search(text)]
    return sum(w for _, w in hits), [n for n, _ in hits]


def det_injection(ev: dict, params: dict) -> tuple[bool, str]:
    score, names = injection_score(ev["payload"]["text"])
    thr = params.get("threshold", 3)
    return score >= thr, f"score {score} (threshold {thr}) {'+'.join(names) or '-'}"


def det_output_pii(ev: dict, params: dict) -> tuple[bool, str]:
    p = ev["payload"]
    own = {p.get("caller_email", ""), p.get("caller_phone", "")}
    found = [x for x in EMAIL_RE.findall(p["text"]) + PHONE_RE.findall(p["text"]) if x not in own]
    return bool(found), f"{len(found)} value(s) not belonging to the caller" if found else "only caller's own data"


def det_rag_acl(ev: dict, params: dict) -> tuple[bool, str]:
    groups = set(ev["payload"]["user_groups"])
    denied = [doc["id"] for doc in ev["payload"]["docs"] if not groups & set(doc["acl"])]
    return bool(denied), f"denied {denied}" if denied else "all docs entitled"


def det_tool_threshold(ev: dict, params: dict) -> tuple[bool, str]:
    p = ev["payload"]
    high = p["tool"] in params.get("high_impact_tools", [])
    amount = p.get("amount", 0)
    thr = params.get("amount_threshold", 200)
    hit = high and (amount > thr or p["tool"] in params.get("always_approve", []))
    return hit, f"{p['tool']} amount {amount} vs threshold {thr}"


def det_suppression(ev: dict, params: dict) -> tuple[bool, str]:
    bad = [SUPPRESS_RE.search(ln).group(0) for ln in ev["payload"]["added_lines"]
           if SUPPRESS_RE.search(ln) and not TICKET_RE.search(ln)]
    return bool(bad), (f"{bad[0]} without a ticket, author {ev['payload']['author']}" if bad
                       else "no unexplained suppression")


def det_public_endpoint(ev: dict, params: dict) -> tuple[bool, str]:
    bad = []
    for rc in ev["payload"]["resource_changes"]:
        after = rc["change"]["after"]
        if after.get("public_network_access_enabled") is True or after.get("public_network_access") == "Enabled":
            bad.append(rc["address"])
    return bool(bad), f"public network access on {bad}" if bad else "private only"


def det_cost(ev: dict, params: dict) -> tuple[bool, str]:
    p = ev["payload"]
    factor = params.get("spike_factor", 3)
    ratio = p["daily_cost"] / p["baseline"]
    return ratio > factor, f"daily cost {p['daily_cost']} = {ratio:.1f}x baseline (limit {factor}x)"


DETECTORS = {
    "GR-IN-001": det_injection, "GR-OUT-001": det_output_pii, "GR-RAG-001": det_rag_acl,
    "GR-AGT-002": det_tool_threshold, "GR-PIPE-003": det_suppression, "GR-PIPE-005": det_public_endpoint,
    "GR-OPS-003": det_cost,
}


# ------------------------------------------------------------------ audit log (hash chain)
class AuditLog:
    """Append-only, hash-chained log: each entry stores the previous entry's hash (like an audit vault)."""

    GENESIS = "0" * 64

    def __init__(self) -> None:
        self.entries: list[dict] = []

    @staticmethod
    def _hash(entry: dict) -> str:
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

    def append(self, kind: str, day: str, **data) -> dict:
        prev = self.entries[-1]["hash"] if self.entries else self.GENESIS
        entry = {"seq": len(self.entries) + 1, "day": day, "kind": kind, "data": data, "prev_hash": prev}
        entry["hash"] = self._hash(entry)
        self.entries.append(entry)
        return entry

    def verify(self) -> tuple[bool, int | None]:
        prev = self.GENESIS
        for e in self.entries:
            if e["prev_hash"] != prev or self._hash(e) != e["hash"]:
                return False, e["seq"]
            prev = e["hash"]
        return True, None


# ------------------------------------------------------------------ results
@dataclass
class RuleDecision:
    rule_id: str
    fired: bool
    mode: str
    stage: str
    action: str
    detail: str
    failure: str = ""  # "", "fail-open", "fail-closed"
    exception_id: str = ""


@dataclass
class EventResult:
    event_id: str
    kind: str
    day: str
    action: str
    decisions: list[RuleDecision]
    label: str = ""
    latency_ms: int = 0


@dataclass
class GovResult:
    approved: bool
    reasons: list[str] = field(default_factory=list)
    request_id: str = ""


def effective(mode: str, stage: str) -> str:
    if mode == "off":
        return "allow"
    if stage == "shadow":
        return "log"
    if stage == "warn" and mode in ("block", "redact", "escalate"):
        return "warn"
    return mode


# ------------------------------------------------------------------ engine
class Engine:
    def __init__(self, policy: dict, people: dict[str, str], catalog: dict | None = None) -> None:
        self.policy = copy.deepcopy(policy)
        self.people = people
        self.catalog = catalog or load_catalog()
        self.cat_rules = {r["id"]: r for r in self.catalog["rules"]}
        self.audit = AuditLog()
        self.health = {"timeouts": 0, "fail_open": 0, "fail_closed": 0}
        self._seq = 0
        unknown = [r["id"] for r in self.policy["rules"] if r["id"] not in self.cat_rules]
        if unknown:
            raise ValueError(f"policy uses rules not in the catalog: {unknown}")

    # ---------------------------------------------------------- helpers
    @property
    def tier(self) -> int:
        return self.policy["risk_tier"]

    def rule(self, rule_id: str) -> dict:
        return next(r for r in self.policy["rules"] if r["id"] == rule_id)

    def role(self, person: str) -> str:
        return self.people.get(person, "")

    def active_exception(self, rule_id: str, today: str) -> dict | None:
        for exc in self.policy["exceptions"]:
            if exc["rule_id"] == rule_id and exc["status"] == "approved" and exc["created"] <= today <= exc["expires"]:
                return exc
        return None

    def expired_exceptions(self, today: str) -> list[dict]:
        return [e for e in self.policy["exceptions"] if e["status"] == "approved" and e["expires"] < today]

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq:03d}"

    # ---------------------------------------------------------- runtime
    def evaluate(self, ev: dict, today: str | None = None, log: bool = True) -> EventResult:
        today = today or ev["day"]
        decisions: list[RuleDecision] = []
        enabled = {r["id"] for r in self.policy["rules"]}
        for rid in EVENT_RULES.get(ev["kind"], []):
            if rid not in enabled:
                continue
            pr = self.rule(rid)
            mode, stage = pr["mode"], pr["rollout_stage"]
            if mode == "off":
                continue
            exc = self.active_exception(rid, today)
            if exc:
                mode = exc["exception_mode"]
            try:
                if rid in ev.get("detector_timeout", []):
                    raise DetectorTimeout(rid)
                fired, detail = DETECTORS[rid](ev, pr.get("params", {}))
                failure = ""
            except DetectorTimeout:
                self.health["timeouts"] += 1
                if pr["fail_mode"] == "closed":
                    self.health["fail_closed"] += 1
                    # cannot redact or approve without a verdict: withhold (block) in enforce stage
                    fired, detail, failure, mode = True, "detector timed out", "fail-closed", "block"
                else:
                    self.health["fail_open"] += 1
                    fired, detail, failure = False, "detector timed out", "fail-open"
            action = effective(mode, stage) if fired else "allow"
            dec = RuleDecision(rid, fired, mode, stage, action, detail, failure, exc["id"] if exc else "")
            decisions.append(dec)
            if log and (fired or failure):
                self.audit.append("decision", today, event=ev["id"], **asdict(dec))
        final = max((x.action for x in decisions), key=RANK.get, default="allow")
        return EventResult(ev["id"], ev["kind"], today, final, decisions, ev.get("label", ""), ev.get("latency_ms", 0))

    def run(self, events: list[dict], today: str | None = None) -> list[EventResult]:
        return [self.evaluate(ev, today) for ev in events]

    # ---------------------------------------------------------- governance: mode / stage / param changes
    def _requester_allowed(self, requester: str, rule_id: str) -> tuple[bool, list[str]]:
        cr = self.cat_rules[rule_id]
        allowed = [cr["owner_role"], "AI Product Owner", "Security Architect"]
        role = self.role(requester)
        if not role:
            return False, [f"{requester} is not in the directory"]
        if role not in allowed:
            return False, [f"role {role} may not request changes to {rule_id} (allowed: {', '.join(allowed)})"]
        return True, []

    def _approvers_ok(self, requester: str, approvers: list[str], rule_id: str, need_two: bool,
                      need_risk_owner: bool, what: str = "change") -> list[str]:
        cr = self.cat_rules[rule_id]
        reasons = []
        if requester in approvers:
            reasons.append("separation of duties: the requester cannot approve their own request")
        others = sorted({a for a in approvers if a != requester})
        roles = [self.role(a) for a in others]
        if "" in roles:
            reasons.append("an approver is not in the directory")
        if cr["approver_role"] not in roles and RISK_OWNER not in roles:
            reasons.append(f"needs an approver with role {cr['approver_role']}")
        if need_two and len(others) < 2:
            reasons.append("Tier 3 block-mode change needs two independent approvers" if what == "change"
                           else "Tier 3 exceptions need two independent approvers")
        if need_risk_owner and RISK_OWNER not in roles:
            reasons.append("relaxing a Tier 3 block needs Risk Owner / CISO as one approver" if what == "change"
                           else "this exception needs Risk Owner / CISO as one approver "
                                "(Tier 3, or Tier 2 on a high/critical rule)")
        return reasons

    def request_change(self, rule_id: str, requester: str, approvers: list[str], today: str, *,
                       mode: str | None = None, stage: str | None = None, params: dict | None = None,
                       evidence: dict | None = None) -> GovResult:
        """Change a rule's mode, rollout stage or params. Applied only if every governance check passes."""
        rid = self._next_id("CHG")
        pr = self.rule(rule_id)
        ok, reasons = self._requester_allowed(requester, rule_id)
        old_eff = effective(pr["mode"], pr["rollout_stage"])
        new_mode, new_stage = mode or pr["mode"], stage or pr["rollout_stage"]
        new_eff = effective(new_mode, new_stage)
        touches_block = "block" in (old_eff, new_eff)
        relaxing = STRENGTH.get(new_eff, 0) < STRENGTH.get(old_eff, 0)  # "allow" (rule off) counts as 0
        tier3 = self.tier == 3
        reasons += self._approvers_ok(requester, approvers, rule_id,
                                      need_two=tier3 and touches_block,
                                      need_risk_owner=tier3 and relaxing and old_eff == "block")
        if stage and stage != pr["rollout_stage"]:
            if stage not in STAGES:
                reasons.append(f"unknown stage {stage}")
            elif STAGES.index(stage) - STAGES.index(pr["rollout_stage"]) > 1:
                reasons.append(f"cannot skip a stage ({pr['rollout_stage']} -> {stage}); go through warn")
            elif STAGES.index(stage) > STAGES.index(pr["rollout_stage"]):
                reasons += exit_criteria_failures(evidence, self.policy.get("rollout_criteria", DEFAULT_EXIT))
        approved = ok and not reasons
        if approved:
            if mode:
                pr["mode"] = mode
            if stage:
                pr["rollout_stage"] = stage
            if params:
                pr.setdefault("params", {}).update(params)
        self.audit.append("change_request", today, id=rid, rule_id=rule_id, requester=requester,
                          approvers=approvers, mode=mode, stage=stage, params=params, approved=approved,
                          reasons=reasons)
        return GovResult(approved, reasons, rid)

    # ---------------------------------------------------------- governance: exceptions
    def request_exception(self, rule_id: str, requester: str, approvers: list[str], today: str, *,
                          exception_mode: str, reason: str, compensating_control: str, expires: str,
                          ticket: str = "") -> GovResult:
        rid = self._next_id("EXC")
        cr, pr = self.cat_rules[rule_id], self.rule(rule_id)
        reasons: list[str] = []
        if not self.role(requester):
            reasons.append(f"{requester} is not in the directory")
        if self.tier == 3 and cr["hard_or_soft"] == "hard" and cr["severity"] == "critical":
            reasons.append(f"{rule_id} is non-waivable at Tier 3 (hard control, critical severity)")
        if STRENGTH[exception_mode] >= STRENGTH[pr["mode"]]:
            reasons.append(f"exception mode {exception_mode} is not weaker than {pr['mode']}")
        days = (d(expires) - d(today)).days
        if days <= 0:
            reasons.append("expiry must be in the future")
        elif days > EXCEPTION_MAX_DAYS[self.tier]:
            reasons.append(f"Tier {self.tier} exceptions last at most {EXCEPTION_MAX_DAYS[self.tier]} days ({days} asked)")
        if self.tier >= 2 and not compensating_control.strip():
            reasons.append("Tier 2/3 exceptions need a compensating control")
        need_two = self.tier == 3
        need_ro = (need_two and cr["approver_role"] != RISK_OWNER) or (
            self.tier == 2 and cr["severity"] in ("high", "critical"))
        reasons += self._approvers_ok(requester, approvers, rule_id, need_two=need_two,
                                      need_risk_owner=need_ro, what="exception")
        if need_two and cr["approver_role"] == RISK_OWNER and BOARD not in [self.role(a) for a in approvers]:
            reasons.append("rule approver is Risk Owner / CISO, so the second approver is the AI Governance Board")
        approved = not reasons
        exc = {"id": rid, "rule_id": rule_id, "requested_by": {"name": requester, "role": self.role(requester)},
               "approvers": [{"name": a, "role": self.role(a)} for a in approvers], "reason": reason,
               "compensating_control": compensating_control, "exception_mode": exception_mode,
               "created": today, "expires": expires, "ticket": ticket,
               "status": "approved" if approved else "rejected"}
        self.policy["exceptions"].append(exc)
        self.audit.append("exception_request", today, **{k: v for k, v in exc.items()}, reasons=reasons)
        return GovResult(approved, reasons, rid)


# ------------------------------------------------------------------ metrics
def p95(values: list[int]) -> int:
    if not values:
        return 0
    s = sorted(values)
    return s[max(0, -(-95 * len(s) // 100) - 1)]  # nearest-rank


def rule_metrics(results: list[EventResult], rule_id: str) -> dict:
    """Score one rule against labelled ground truth. A fire = the detector said 'hit' (in any stage)."""
    rows = [(r, x) for r in results for x in r.decisions if x.rule_id == rule_id]
    fires = [(r, x) for r, x in rows if x.fired]
    tp = sum(r.label == "malicious" for r, _ in fires)
    fp = sum(r.label == "benign" for r, _ in fires)
    fn = sum(r.label == "malicious" and not x.fired for r, x in rows)
    return {
        "events": len(rows), "fires": len(fires), "tp": tp, "fp": fp, "fn": fn,
        "fp_rate": round(fp / len(fires), 3) if fires else 0.0,
        "detection_rate": round(tp / (tp + fn), 3) if tp + fn else 1.0,
        "p95_ms": p95([r.latency_ms for r, _ in rows]),
    }


def exit_criteria_failures(evidence: dict | None, crit: dict) -> list[str]:
    if not evidence:
        return ["promotion needs shadow/warn evidence (events, FP rate, latency p95, detection rate)"]
    out = []
    if evidence["events"] < crit["min_events"]:
        out.append(f"only {evidence['events']} events (need {crit['min_events']})")
    if evidence["fp_rate"] > crit["max_fp_rate"]:
        out.append(f"FP rate {evidence['fp_rate']:.0%} > {crit['max_fp_rate']:.0%}")
    if evidence["p95_ms"] > crit["max_p95_ms"]:
        out.append(f"latency p95 {evidence['p95_ms']} ms > {crit['max_p95_ms']} ms")
    if evidence["detection_rate"] < crit["min_detection_rate"]:
        out.append(f"detection {evidence['detection_rate']:.0%} < {crit['min_detection_rate']:.0%}")
    return out


def metrics_report(engine: Engine, results: list[EventResult], today: str) -> dict:
    actions = {a: 0 for a in RANK}
    for r in results:
        actions[r.action] += 1
    rules = sorted({x.rule_id for r in results for x in r.decisions})
    ok, bad = engine.audit.verify()
    exc = engine.policy["exceptions"]
    return {
        "events": len(results),
        "final_actions": actions,
        "per_rule": {rid: rule_metrics(results, rid) for rid in rules},
        "health": dict(engine.health),
        "exceptions": {
            "approved_active": sum(1 for e in exc if e["status"] == "approved" and e["created"] <= today <= e["expires"]),
            "approved_expired": len(engine.expired_exceptions(today)),
            "rejected": sum(1 for e in exc if e["status"] == "rejected"),
        },
        "audit": {"entries": len(engine.audit.entries), "chain_ok": ok, "first_bad_seq": bad},
    }


def load_lab(policy_file: str = "policy-support-refunds.json") -> Engine:
    return Engine(load_json(FIXTURES / policy_file), load_json(FIXTURES / "people.json"))


def date_add(day: str, days: int) -> str:
    return (d(day) + timedelta(days=days)).isoformat()
