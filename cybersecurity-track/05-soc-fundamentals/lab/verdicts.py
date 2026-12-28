"""Verdict rules that real SOC queues get wrong.

Offline and synthetic. Each scenario is a small dict that describes what the
analyst found. ``classify`` returns a Verdict with the label, the reasons, what
is still needed, who must confirm, and whether the ticket may be closed.

Rules in plain words:
  1. Unsanctioned software that actually RAN is a true positive (policy
     violation). If a control BLOCKED it before it ran, it is a benign true
     positive: the rule worked and the control worked.
  2. "Insufficient evidence: needs X" is a real verdict. It must name X.
  3. Absence is not exoneration. "Zero rows" only counts as "no activity" if a
     control query (a value known to exist) returned rows from the same table
     and workspace, the schema was checked for the columns you filtered on, and
     the window was not clipped.
  4. Never-miss posture checks run on every investigation: is MFA enforced for
     the user, is EDR present and active on the device? Unknown = needs X.
  5. No close without user or owner confirmation. Every verdict names who
     confirms and drafts the question.
  6. A ticket closed by a provider (MSSP or automation) is re-checked. A
     disagreement is a finding.

Run the demo:  python soc_operating_model_demo.py
"""

from __future__ import annotations

from dataclasses import dataclass, field

TP = "true_positive"
BTP = "benign_true_positive"
FP = "false_positive"
INSUFFICIENT = "insufficient_evidence"

LABELS = (TP, BTP, FP, INSUFFICIENT)
BENIGN = (BTP, FP)


@dataclass
class Verdict:
    label: str
    reasons: list[str] = field(default_factory=list)
    needs: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    policy_violation: bool = False
    confirm_with: str = ""
    confirm_question: str = ""
    can_close: bool = False

    def __post_init__(self) -> None:
        if self.label not in LABELS:
            raise ValueError(f"unknown verdict {self.label!r}")
        if self.label == INSUFFICIENT and not self.needs:
            raise ValueError("'insufficient evidence' must say what is needed (needs X)")

    def text(self) -> str:
        if self.label == INSUFFICIENT:
            return "Insufficient evidence: needs " + "; ".join(self.needs)
        extra = " (policy violation)" if self.policy_violation else ""
        return self.label + extra


# ---------------------------------------------------------------- absence checks

def absence_problems(queries: list[dict]) -> list[str]:
    """Return what is missing before zero rows may be read as 'no activity'.

    Each query dict: qid, table, workspace, rows, window_requested_h,
    window_returned_h, columns (filtered on), schema_checked (bool),
    control: {"value", "rows", "workspace"} or None.
    """
    needs: list[str] = []
    for q in queries:
        if q.get("rows", 0) > 0:
            continue  # rows found: this query is evidence of activity, not absence
        qid, table = q["qid"], q["table"]
        ctl = q.get("control")
        if not ctl:
            needs.append(f"{qid}: control query on {table} with a value known to exist")
        elif ctl.get("rows", 0) == 0:
            needs.append(f"{qid}: control query on {table} also returned 0 rows "
                         f"(table not ingested, wrong workspace or wrong entity format?)")
        elif ctl.get("workspace") != q.get("workspace"):
            needs.append(f"{qid}: control query ran in a different workspace than the real query")
        if q.get("columns") and not q.get("schema_checked"):
            needs.append(f"{qid}: getschema on {table} for columns {', '.join(q['columns'])}")
        req, got = q.get("window_requested_h"), q.get("window_returned_h")
        if req is not None and got is not None and got < req:
            needs.append(f"{qid}: window clipped to {got} h (asked {req} h); re-run with an explicit time range")
    return needs


def posture_needs_and_gaps(posture: dict) -> tuple[list[str], list[str]]:
    """Never-miss posture checks. Unknown = a need. False = a gap (a finding)."""
    needs: list[str] = []
    gaps: list[str] = []
    checks = (("mfa_enforced", "MFA enforcement status for the user",
               "MFA is not enforced for the user"),
              ("edr_active", "EDR presence and health for the device",
               "EDR is missing or inactive on the device"))
    for key, need, gap in checks:
        value = posture.get(key)
        if value is None:
            needs.append(need)
        elif value is False:
            gaps.append(gap)
    return needs, gaps


def draft_confirmation_question(s: dict) -> tuple[str, str]:
    """Return (who confirms, drafted question) for a scenario."""
    who = s.get("owner") or s.get("user") or "the asset owner"
    activity = s.get("activity", "this activity")
    when = s.get("when", "the time in the alert")
    where = s.get("where", "the device in the alert")
    question = (f"Hello, the SOC saw {activity} on {where} at {when} (UTC). "
                f"Was this you, and was it expected? Please reply yes or no; "
                f"do not click any links in messages about this.")
    return who, question


# ---------------------------------------------------------------- classification

def _software_verdict(sw: dict) -> tuple[str, list[str], list[str], bool]:
    execution = sw.get("execution")
    name = sw.get("name", "software")
    if sw.get("sanctioned", False):
        return BTP, [f"{name} is on the sanctioned list"], [], False
    if execution == "ran":
        return TP, [f"unsanctioned {name} actually ran (process evidence {sw.get('evidence', '?')})"], [], True
    if execution == "blocked":
        if not sw.get("evidence"):
            return INSUFFICIENT, [], [f"the block event for {name} (a control that stopped it)"], False
        return BTP, [f"a control blocked {name} before it ran ({sw['evidence']})"], [], False
    return INSUFFICIENT, [], [f"process execution evidence: did {name} run or was it blocked?"], False


def classify(s: dict) -> Verdict:
    """Classify one scenario dict. See the module docstring for the rules."""
    reasons: list[str] = []
    needs: list[str] = []
    policy = False

    if "software" in s:
        label, r, n, policy = _software_verdict(s["software"])
        reasons += r
        needs += n
    elif s.get("rule_logic_wrong"):
        label = FP
        reasons.append(s.get("fp_reason", "the event did not mean what the rule assumed"))
    elif s.get("activity_observed") is False:
        missing = absence_problems(s.get("queries", []))
        if missing:
            label = INSUFFICIENT
            needs += missing
        else:
            label = FP
            reasons.append("no activity, proven by control queries and schema checks")
    elif s.get("activity_observed") is True:
        auth = s.get("authorized")
        if auth is True and s.get("authorization_ref"):
            label = BTP
            reasons.append(f"activity happened and is authorized ({s['authorization_ref']})")
        elif auth is False:
            label = TP
            reasons.append("activity happened and is not authorized")
        else:
            label = INSUFFICIENT
            needs.append("evidence that the activity was authorized (change, ticket or owner reply)")
    else:
        label = INSUFFICIENT
        needs.append("the raw events behind the alert (nothing was queried yet)")

    p_needs, gaps = posture_needs_and_gaps(s.get("posture", {}))
    if p_needs and label in BENIGN:
        # a benign close is not allowed while a never-miss check is unknown
        label = INSUFFICIENT
    needs += p_needs

    who, question = draft_confirmation_question(s)
    confirmed = s.get("confirmation") in ("yes", "confirmed")
    can_close = label in BENIGN and confirmed and not needs
    if label in BENIGN and not confirmed:
        reasons.append(f"cannot close yet: waiting for confirmation from {who}")
    return Verdict(label=label, reasons=reasons, needs=needs, gaps=gaps,
                   policy_violation=policy, confirm_with=who,
                   confirm_question=question, can_close=can_close)


# ---------------------------------------------------------------- provider-closed tickets

def recheck_provider_closed(tickets: list[dict]) -> list[dict]:
    """Re-check tickets closed by an MSSP or automation.

    Each ticket: id, closed_by ("analyst" | "mssp" | "automation"),
    provider_verdict, scenario (dict for classify). Returns one finding per
    disagreement. Analyst-closed tickets are skipped here.
    """
    findings = []
    for t in tickets:
        if t.get("closed_by") not in ("mssp", "automation"):
            continue
        ours = classify(t["scenario"])
        if ours.label != t.get("provider_verdict"):
            findings.append({"id": t["id"], "closed_by": t["closed_by"],
                             "provider_verdict": t.get("provider_verdict"),
                             "our_verdict": ours.text(),
                             "finding": "provider verdict disagrees with re-check: reopen and record"})
    return findings


# ---------------------------------------------------------------- fake scenarios

def sample_scenarios() -> dict[str, dict]:
    """Fake scenarios (example.com users, documentation IPs only)."""
    good_posture = {"mfa_enforced": True, "edr_active": True}
    return {
        "S1-unsanctioned-ran": {
            "user": "ana@example.com", "owner": "ana@example.com",
            "activity": "a remote-access tool starting", "where": "WKS-EX017", "when": "2026-12-08 09:12",
            "software": {"name": "remote-access tool", "sanctioned": False, "execution": "ran",
                         "evidence": "Q2 process events, 3 rows"},
            "posture": good_posture},
        "S2-unsanctioned-blocked": {
            "user": "ben@example.com",
            "activity": "a blocked torrent client", "where": "WKS-EX021", "when": "2026-12-08 10:40",
            "software": {"name": "torrent client", "sanctioned": False, "execution": "blocked",
                         "evidence": "Q3 application-control block event"},
            "posture": good_posture, "confirmation": "yes"},
        "S3-no-rows-no-control": {
            "user": "cara@example.com",
            "activity": "a sign-in from 203.0.113.44", "where": "the cloud tenant", "when": "2026-12-09 02:05",
            "activity_observed": False,
            "queries": [{"qid": "Q1", "table": "SigninLogs", "workspace": "ws-main", "rows": 0,
                         "columns": ["IPAddress", "UserPrincipalName"], "schema_checked": False,
                         "window_requested_h": 72, "window_returned_h": 24, "control": None}],
            "posture": good_posture},
        "S4-no-rows-proven": {
            "user": "cara@example.com",
            "activity": "a sign-in from 203.0.113.44", "where": "the cloud tenant", "when": "2026-12-09 02:05",
            "activity_observed": False,
            "queries": [{"qid": "Q1", "table": "SigninLogs", "workspace": "ws-main", "rows": 0,
                         "columns": ["IPAddress", "UserPrincipalName"], "schema_checked": True,
                         "window_requested_h": 72, "window_returned_h": 72,
                         "control": {"value": "cara@example.com", "rows": 41, "workspace": "ws-main"}}],
            "posture": good_posture, "confirmation": "yes"},
        "S5-authorized-unknown-posture": {
            "user": "dev@example.com", "owner": "it-ops-lead@example.com",
            "activity": "a new admin role assignment", "where": "the cloud tenant", "when": "2026-12-09 14:30",
            "activity_observed": True, "authorized": True, "authorization_ref": "CHG-0001",
            "posture": {"mfa_enforced": True, "edr_active": None}},
    }


def sample_provider_closed() -> list[dict]:
    sc = sample_scenarios()
    return [
        {"id": "INC-9001", "closed_by": "mssp", "provider_verdict": BTP, "scenario": sc["S1-unsanctioned-ran"]},
        {"id": "INC-9002", "closed_by": "automation", "provider_verdict": BTP, "scenario": sc["S2-unsanctioned-blocked"]},
        {"id": "INC-9003", "closed_by": "automation", "provider_verdict": FP, "scenario": sc["S3-no-rows-no-control"]},
        {"id": "INC-9004", "closed_by": "analyst", "provider_verdict": FP, "scenario": sc["S4-no-rows-proven"]},
    ]
