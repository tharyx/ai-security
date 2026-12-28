"""Four-block report and speakable story, rendered from one case dict.

Offline and synthetic. The written report has four blocks, always in this order:

  1. Exposure          what is at risk: who, what, which data, still open?
  2. Findings          what the evidence shows, each with its source
  3. Gaps              what is missing or weak (controls, logs, posture)
  4. Proposed ticket   title, priority, ONE owner, and sub-tasks that each
                       start with a verb, have one owner and a priority

The chat version is a speakable story, five sentences you could say aloud:
  why it alerted -> what happened -> verdict -> what to flag -> what to do

``problems(case)`` lists every rule the case breaks; ``render_report`` refuses
to render a case with problems.

Run the demo:  python soc_operating_model_demo.py
"""

from __future__ import annotations

import re

PRIORITIES = ("P1", "P2", "P3", "P4")
VERBS = {
    "add", "ask", "block", "check", "collect", "confirm", "disable", "document", "enable",
    "enforce", "hunt", "isolate", "notify", "onboard", "reimage", "remove", "reset",
    "restore", "review", "revoke", "rotate", "tune", "update", "verify",
}
MULTI_OWNER = re.compile(r",|/|&|;|\band\b|\bor\b", re.IGNORECASE)
STORY_PARTS = ("why it alerted", "what happened", "verdict", "what to flag", "what to do")


def _owner_problem(owner: str, where: str) -> str | None:
    if not owner or not owner.strip():
        return f"{where}: no owner"
    if MULTI_OWNER.search(owner):
        return f"{where}: more than one owner ({owner!r}); name exactly one"
    return None


def problems(case: dict) -> list[str]:
    out: list[str] = []
    for block in ("exposure", "findings", "gaps"):
        if not case.get(block):
            out.append(f"block '{block}' is empty (write 'none known' if that is the truth)")
    ticket = case.get("ticket") or {}
    if not ticket.get("title"):
        out.append("ticket: no title")
    if ticket.get("priority") not in PRIORITIES:
        out.append(f"ticket: priority must be one of {', '.join(PRIORITIES)}")
    p = _owner_problem(ticket.get("owner", ""), "ticket")
    if p:
        out.append(p)
    subtasks = ticket.get("subtasks") or []
    if not subtasks:
        out.append("ticket: no sub-tasks")
    for n, st in enumerate(subtasks, 1):
        task = st.get("task", "").strip()
        first = task.split()[0].lower() if task else ""
        if first not in VERBS:
            out.append(f"sub-task {n}: must start with a verb (got {task.split()[0] if task else 'nothing'!r})")
        p = _owner_problem(st.get("owner", ""), f"sub-task {n}")
        if p:
            out.append(p)
        if st.get("priority") not in PRIORITIES:
            out.append(f"sub-task {n}: priority missing or invalid")
    for key in ("why_alerted", "what_happened", "verdict", "flag", "do_now"):
        if not case.get(key):
            out.append(f"story: {key} is empty")
    return out


def render_report(case: dict) -> str:
    bad = problems(case)
    if bad:
        raise ValueError("case is not ready:\n  - " + "\n  - ".join(bad))
    t = case["ticket"]
    lines = [f"# {case['id']} · {case['title']}", "", "## 1. Exposure", ""]
    lines += [f"- {x}" for x in case["exposure"]]
    lines += ["", "## 2. Findings", ""]
    lines += [f"- {x}" for x in case["findings"]]
    lines += ["", "## 3. Gaps", ""]
    lines += [f"- {x}" for x in case["gaps"]]
    lines += ["", "## 4. Proposed ticket", "",
              f"**{t['title']}** · priority {t['priority']} · owner {t['owner']}", "",
              "| # | Sub-task | Owner | Priority |", "|---|---|---|---|"]
    lines += [f"| {n} | {st['task']} | {st['owner']} | {st['priority']} |"
              for n, st in enumerate(t["subtasks"], 1)]
    return "\n".join(lines)


def _sentence(s: str) -> str:
    s = s.strip()
    return s if s.endswith((".", "!", "?")) else s + "."


def speakable_story(case: dict) -> list[str]:
    """Five plain sentences in the fixed order. No tables, no markdown."""
    flag = case["flag"] if isinstance(case["flag"], str) else "; ".join(case["flag"])
    parts = [
        f"It alerted because {case['why_alerted']}",
        f"What happened: {case['what_happened']}",
        f"Verdict: {case['verdict']}",
        f"Flag: {flag}",
        f"Next: {case['do_now']}",
    ]
    return [_sentence(re.sub(r"[`*#|]", "", p)) for p in parts]


# ---------------------------------------------------------------- fake case

def sample_case() -> dict:
    return {
        "id": "INC-1004",
        "title": "Inbox forwarding rule to an external domain",
        "why_alerted": "a new inbox rule on ana@example.com forwards all mail to an address at example.net",
        "what_happened": ("a sign-in from 203.0.113.44 passed with a single factor at 07:02 UTC, "
                          "and the rule was created four minutes later from the same session"),
        "verdict": "true positive, account takeover; MFA was not enforced for this user",
        "flag": ["possible personal-data exposure for the DPO to assess (flag only, not a decision)",
                 "MFA gap for the identity team"],
        "do_now": "the identity team revokes sessions and removes the rule today; we verify both in the logs",
        "exposure": [
            "Mailbox ana@example.com (finance); 212 messages forwarded between 07:06 and 09:40 UTC",
            "Forwarding target outside the organisation (example.net); still active at 09:45 UTC",
        ],
        "findings": [
            "[V] Q1 sign-in log: success from 203.0.113.44, single factor, 07:02 UTC",
            "[V] Q2 audit log: inbox rule created 07:06 UTC, same session id as Q1",
            "[V] Q3 mail trace: 212 messages forwarded, first 07:06, last 09:40 UTC",
        ],
        "gaps": [
            "MFA not enforced for this user (conditional-access exclusion group)",
            "No alert on external auto-forwarding at the tenant level",
        ],
        "ticket": {
            "title": "Contain account takeover of ana@example.com",
            "priority": "P1",
            "owner": "identity-team",
            "subtasks": [
                {"task": "Revoke all sessions and refresh tokens for ana@example.com", "owner": "identity-team", "priority": "P1"},
                {"task": "Remove the forwarding inbox rule and verify it is absent", "owner": "messaging-team", "priority": "P1"},
                {"task": "Remove the user from the MFA exclusion group", "owner": "identity-team", "priority": "P1"},
                {"task": "Review MFA methods, devices and app consents added since 07:00 UTC", "owner": "soc-l2", "priority": "P2"},
                {"task": "Block external auto-forwarding by default", "owner": "messaging-team", "priority": "P3"},
            ],
        },
    }
