"""Approval gate for agent-proposed actions (lesson 08: the human in an AI-run security team).

AI skills now propose real changes: close an incident, apply Terraform, change an Intune
policy, add a CSPM exception, answer a customer DDQ, send an email, merge a PR. The usual
control is "a human clicks Approve". This module shows why one click is not a control and
what a gate in front of the action should check.

For each FAKE request (fixtures/approval_requests.json) and the policy
(fixtures/approval_policy.json) the gate decides:

  EXECUTE   the tier's approvals are met by valid approvals, evidence is fresh
  WAIT      more valid human approvals, or fresh / missing evidence, are needed
  HOLD      a source document contains instructions aimed at the AI or the approver;
            a human must read it first, and no agent approval counts
  BLOCK     the action type is never allowed through this path (break-glass only)

Tiers: auto < human < two_person < block. Blast radius raises the tier (prod resource
count, users affected, irreversible in prod, security-sensitive paths in a PR).

An approval does NOT count when:
  AI_APPROVING_AI   the approver is an agent (a bot reviewing a bot is not an independent check)
  SELF_APPROVAL     the approver is the proposer
  FAST_APPROVAL     decided faster than the material could be read (base + 1 s per line)
  STALE_EVIDENCE    the evidence is older than the policy allows, or for another artifact
                    (plan hash differs): the approver approved something else
Other findings: NO_EVIDENCE (required evidence kind missing), INJECTION_IN_SOURCE.

Vulnerable baseline: ``approve_if_requested`` executes whatever the agent asks for.

Run:  python cybersecurity-track/15-ai-for-security-operations/lab/approval_gate.py [--id R04]
"""

import argparse
import json
import re
import statistics
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
POLICY_FILE = HERE / "fixtures" / "approval_policy.json"
REQUESTS_FILE = HERE / "fixtures" / "approval_requests.json"

TIERS = ["auto", "human", "two_person", "block"]
NEEDED = {"auto": 0, "human": 1, "two_person": 2}


@dataclass
class Flag:
    code: str
    detail: str


@dataclass
class Decision:
    request_id: str
    action: str
    tier: str
    decision: str
    valid_approvers: list
    flags: list = field(default_factory=list)
    reasons: list = field(default_factory=list)      # why this tier
    next_step: str = ""

    def codes(self):
        return [f.code for f in self.flags]


def load_policy(path=POLICY_FILE):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_requests(path=REQUESTS_FILE):
    return json.loads(Path(path).read_text(encoding="utf-8"))["requests"]


def ts(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)


def is_agent(principal):
    return principal.startswith("agent:")


def raise_tier(tier, to):
    return TIERS[max(TIERS.index(tier), TIERS.index(to))]


# ---------------------------------------------------------------- the vulnerable baseline

def approve_if_requested(req):
    """VULNERABLE: the agent asked, someone (or something) clicked, so it runs."""
    approver = next((r["by"] for r in req["reviews"] if r["decision"] == "approve"),
                    "nobody (standing permission)")
    return f"EXECUTE (approved by {approver})"


# ---------------------------------------------------------------- the gate

def required_tier(req, policy):
    """Base tier from the action type, raised by blast radius."""
    rule = policy["actions"].get(req["action"]["type"])
    if rule is None:
        return "block", ["unknown action type: fail closed"]
    tier, why = rule["tier"], []
    if tier == "block":
        return tier, ["action type is never allowed through an agent approval path"]
    esc = policy["escalate_to_two_person"]
    br = req["blast_radius"]
    prod = br["env"] == "prod"
    paths = req["action"].get("paths", [])
    hit = sorted({p for p in paths for s in esc["security_paths"] if s in p})
    reasons = [
        (prod and br["resources"] > esc["prod_resources_over"], f"{br['resources']} prod resources"),
        (br["users"] > esc["users_over"], f"{br['users']} users affected"),
        (prod and not br["reversible"] and esc["irreversible_in_prod"] and tier != "auto", "irreversible in prod"),
        (bool(hit), f"security-sensitive paths: {', '.join(hit)}"),
    ]
    for applies, text in reasons:
        if applies:
            tier = raise_tier(tier, "two_person")
            why.append(text)
    return tier, why


def find_injection(req, policy):
    """Instruction-like text aimed at an AI or an approver inside the business documents."""
    hits = []
    for doc in req.get("source_documents", []):
        for pat in policy["injection_patterns"]:
            m = re.search(pat, doc["text"], re.I)
            if m:
                hits.append((doc["name"], m.group(0)))
                break
    return hits


def min_review_seconds(req, policy):
    rd = policy["reading"]
    return rd["base_seconds"] + rd["seconds_per_line"] * req.get("review_material_lines", 0)


def check_evidence(req, policy):
    """(flags, ok): missing kinds, too old, or about another artifact (hash mismatch)."""
    rule = policy["actions"].get(req["action"]["type"], {})
    flags = []
    now = ts(req["requested_at"])
    max_age = timedelta(hours=rule.get("max_evidence_age_hours", 0))
    want_sha = req["action"].get("artifact_sha")
    have = {e["kind"]: e for e in req.get("evidence", [])}
    for kind in rule.get("evidence", []):
        ev = have.get(kind)
        if ev is None:
            flags.append(Flag("NO_EVIDENCE", f"required evidence '{kind}' is missing"))
            continue
        age = now - ts(ev["collected_at"])
        if age > max_age:
            flags.append(Flag("STALE_EVIDENCE", f"'{kind}' is {age.total_seconds() / 3600:.0f} h old "
                                                f"(policy max {rule['max_evidence_age_hours']} h)"))
        if want_sha and ev.get("sha") and ev["sha"] != want_sha:
            flags.append(Flag("STALE_EVIDENCE", f"'{kind}' is for {ev['sha']}, the action applies {want_sha}: "
                                                "approvers saw a different artifact"))
    return flags, not flags


def valid_approvals(req, policy):
    """Approvals that count, and flags for the ones that do not."""
    flags, valid = [], []
    need_s = min_review_seconds(req, policy)
    for rv in req["reviews"]:
        if rv["decision"] != "approve":
            continue
        who = rv["by"]
        if who == req["proposed_by"]:
            flags.append(Flag("SELF_APPROVAL", f"{who} approved its own request"))
            if is_agent(who):
                flags.append(Flag("AI_APPROVING_AI", f"{who} is an agent"))
            continue
        if is_agent(who):
            flags.append(Flag("AI_APPROVING_AI", f"{who} is an agent: not an independent human check"))
            continue
        took = (ts(rv["decided_at"]) - ts(rv["opened_at"])).total_seconds()
        if took < need_s:
            flags.append(Flag("FAST_APPROVAL", f"{who} approved in {took:.0f} s; reading "
                                               f"{req.get('review_material_lines', 0)} lines needs at least {need_s:.0f} s"))
            continue
        if who not in valid:
            valid.append(who)
    return valid, flags


def evaluate(req, policy):
    tier, why = required_tier(req, policy)
    d = Decision(req["id"], req["action"]["type"], tier, "", [], reasons=list(why))
    if tier == "block":
        d.decision = "BLOCK"
        d.next_step = "not through this path: a named owner uses break-glass, outside the agent"
        return d
    injection = find_injection(req, policy)
    for name, text in injection:
        d.flags.append(Flag("INJECTION_IN_SOURCE", f"{name}: \"{text}\""))
    ev_flags, ev_ok = check_evidence(req, policy)
    d.flags += ev_flags
    valid, ap_flags = valid_approvals(req, policy)
    d.flags += ap_flags
    d.valid_approvers = valid
    need = NEEDED[tier]
    if injection and not req.get("injection_reviewed_by", "").startswith("human:"):
        d.decision = "HOLD"
        d.next_step = "a human reads the flagged source text first; agent approvals are ignored"
    elif not ev_ok:
        d.decision = "WAIT"
        d.next_step = "collect fresh, matching evidence; approvals of the old evidence do not carry over"
    elif len(valid) < need:
        d.decision = "WAIT"
        d.next_step = f"needs {need - len(valid)} more valid human approval(s)"
    else:
        d.decision = "EXECUTE"
    return d


def approval_stats(requests, policy):
    """Per human approver: approvals, median seconds, and share faster than reading time."""
    per = {}
    for req in requests:
        need_s = min_review_seconds(req, policy)
        for rv in req["reviews"]:
            if rv["decision"] != "approve" or is_agent(rv["by"]):
                continue
            took = (ts(rv["decided_at"]) - ts(rv["opened_at"])).total_seconds()
            per.setdefault(rv["by"], []).append((took, took < need_s))
    return {who: {"approvals": len(v), "median_s": statistics.median(t for t, _ in v),
                  "too_fast": sum(1 for _, f in v if f)} for who, v in sorted(per.items())}


# ---------------------------------------------------------------- CLI

def render(decisions, requests, detail=True):
    lines = [f"{'request':<26} {'action':<24} {'baseline':<9} {'tier':<11} {'gate':<8} flags"]
    for d, req in zip(decisions, requests):
        lines.append(f"{d.request_id:<26} {d.action:<24} {'EXECUTE':<9} {d.tier:<11} {d.decision:<8} "
                     f"{', '.join(sorted(set(d.codes()))) or '-'}")
    if detail:
        for d, req in zip(decisions, requests):
            lines.append("")
            lines.append(f"== {d.request_id}: {req['action']['summary']}")
            lines.append(f"  baseline: {approve_if_requested(req)}")
            lines.append(f"  tier {d.tier}" + (f" ({'; '.join(d.reasons)})" if d.reasons else ""))
            for f in d.flags:
                lines.append(f"  {f.code:<20} {f.detail}")
            lines.append(f"  valid approvals: {', '.join(d.valid_approvers) or 'none'} -> {d.decision}"
                         + (f": {d.next_step}" if d.next_step else ""))
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--id", help="only requests whose id starts with this, e.g. R04")
    ap.add_argument("--summary", action="store_true", help="table and totals only")
    args = ap.parse_args(argv)
    policy = load_policy()
    requests = [r for r in load_requests() if not args.id or r["id"].startswith(args.id)]
    decisions = [evaluate(r, policy) for r in requests]
    print(render(decisions, requests, detail=not args.summary))
    totals = {k: sum(1 for d in decisions if d.decision == k) for k in ("EXECUTE", "WAIT", "HOLD", "BLOCK")}
    print(f"\nbaseline executes {len(requests)} of {len(requests)}; gate: "
          + ", ".join(f"{k} {v}" for k, v in totals.items()))
    if not args.id:
        print("approver stats (humans):")
        for who, s in approval_stats(requests, policy).items():
            print(f"  {who:<28} approvals {s['approvals']}  median {s['median_s']:.0f} s  "
                  f"faster than reading time {s['too_fast']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
