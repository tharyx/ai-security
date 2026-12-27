"""Runbook, blameless postmortem and STAR-story generators.

  * runbook(issue_id, diagnosis=None): a one-page runbook from the catalog. If you pass
    the Diagnosis of a real (FAKE) scenario, the matched cause is ticked and the evidence
    and security flags are shown at the top.
  * postmortem(incident): a blameless postmortem from an incident JSON (timeline, impact,
    TTD/TTM/TTR, root cause, contributing factors, actions with owners and dates), plus
    review warnings: blame words, actions without an owner or a date, no "detect" action.
  * star(incident): the same incident as a two-minute interview answer.

Stdlib only. All incidents, people and numbers are FAKE.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from aisec_lab import load_lab_module

dx = load_lab_module(__file__, "diagnose")

VERIFY = "Commands are the usual first checks; flags and output change between versions: verify for your version."


# ------------------------------------------------------------------ runbook


def runbook(issue_id: str, diagnosis=None) -> str:
    issue = dx.CATALOG.get(issue_id, dx.UNKNOWN)
    matched = diagnosis.likely_cause if diagnosis is not None and diagnosis.issue == issue_id else None
    out = [f"# Runbook: {issue.title} ({issue.area})", "", f"> {VERIFY} FAKE environment.", ""]
    if issue.control_working:
        out += ["> **Control working.** Something was blocked on purpose. The goal is to ship a compliant artifact, "
                "not to remove the control.", ""]
    out += [f"**Symptom:** {issue.symptom}", ""]
    if diagnosis is not None and diagnosis.issue == issue_id:
        out += [f"**Seen this time ({diagnosis.confidence} confidence):** {diagnosis.likely_cause_text}"]
        out += [f"- evidence: {e}" for e in diagnosis.evidence]
        out += [f"- **security flag:** {f}" for f in diagnosis.security_flags]
        out += [""]
    out += ["## 1. Triage: first checks", ""]
    out += [f"{i}. `{c}`" if _looks_like_command(c) else f"{i}. {c}" for i, c in enumerate(issue.first_checks, 1)]
    out += ["", "## 2. Likely causes (most common first)", ""]
    for key, text in issue.causes.items():
        out.append(f"- [{'x' if key == matched else ' '}] {text}")
    fix = diagnosis.fix if diagnosis is not None and diagnosis.issue == issue_id else issue.fix
    out += ["", "## 3. Mitigate, then fix", "", fix, "", "## 4. Prevent", "", issue.prevent,
            "", "## 5. Security angle", "", issue.security]
    if issue.do_not:
        out += ["", "## 6. Do not", ""] + [f"- {d}" for d in issue.do_not]
    out += ["", "## 7. Escalate when", "",
            "- users are affected for more than 15 minutes, or you have no mitigation after 30 minutes",
            "- data may be lost or exposed, or a security flag above is raised: page the security on-call",
            "- the fix needs a change outside your team's permissions"]
    return "\n".join(out) + "\n"


def _looks_like_command(text: str) -> bool:
    return bool(re.match(r"^(kubectl|df|du|lsof|docker|journalctl|openssl|terraform|az|aws|gcloud|select|show|lsnrctl|tnsping|cosign|psql|env|git|systemctl)\b", text))


# ------------------------------------------------------------------ postmortem

BLAME_WORDS = r"human error|careless|negligen|fault of|\bblamed?\b|should have known|incompetent|lazy|forgot to|failed to notice"
PHASES = ("start", "detect", "acknowledge", "mitigate", "resolve")


def load_incident(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def incident_fixture(name: str = "incident-db-connections") -> dict:
    return load_incident(dx.FIXTURES / f"{name}.json")


def _t(value: str) -> datetime:
    return datetime.fromisoformat(value)


def metrics(incident: dict) -> dict:
    """Minutes from impact start to detect, acknowledge, mitigate and resolve."""
    first = {}
    for event in incident["timeline"]:
        first.setdefault(event["phase"], _t(event["at"]))
    start = first["start"]
    out = {}
    for name, phase in (("time_to_detect", "detect"), ("time_to_acknowledge", "acknowledge"),
                        ("time_to_mitigate", "mitigate"), ("time_to_resolve", "resolve")):
        if phase in first:
            out[name] = int((first[phase] - start).total_seconds() // 60)
    return out


def review(incident: dict) -> list[str]:
    """Warnings a postmortem reviewer would raise."""
    warnings = []
    for field in ("root_cause", "summary"):
        if re.search(BLAME_WORDS, incident.get(field, ""), re.I):
            warnings.append(f"{field} uses blame language: describe the process or system gap, not the person")
    for f in incident.get("contributing_factors", []):
        if re.search(BLAME_WORDS, f, re.I):
            warnings.append(f"contributing factor uses blame language: '{f[:60]}'")
    for i, a in enumerate(incident.get("actions", []), 1):
        if not a.get("owner"):
            warnings.append(f"action {i} has no owner: '{a.get('action', '')[:50]}'")
        if not a.get("due"):
            warnings.append(f"action {i} has no due date: '{a.get('action', '')[:50]}'")
    kinds = {a.get("type") for a in incident.get("actions", [])}
    for kind in ("prevent", "detect"):
        if kind not in kinds:
            warnings.append(f"no '{kind}' action: every postmortem needs at least one")
    phases = {e["phase"] for e in incident["timeline"]}
    for phase in ("start", "detect", "mitigate", "resolve"):
        if phase not in phases:
            warnings.append(f"timeline has no '{phase}' event")
    return warnings


def postmortem(incident: dict) -> str:
    m = metrics(incident)
    imp = incident["impact"]
    out = [f"# Postmortem: {incident['title']}", "",
           f"**Incident:** {incident['id']} · **Severity:** {incident['severity']} · **Service:** {incident['service']} · "
           f"**Status:** {incident.get('status', 'draft')} · **Blameless:** we look for gaps in systems and process, not people.", "",
           "## Summary", "", incident["summary"], "",
           "## Impact", ""]
    out += [f"- {k.replace('_', ' ')}: {v}" for k, v in imp.items()]
    out += [f"- {k.replace('_', ' ')}: {v} min" for k, v in m.items()]
    out += ["", "## Timeline (IST)", "", "| Time | Phase | What happened |", "|---|---|---|"]
    for e in incident["timeline"]:
        out.append(f"| {_t(e['at']):%d %b %H:%M} | {e['phase']} | {e['what']} |")
    out += ["", "## Root cause", "", incident["root_cause"], "", "## Contributing factors", ""]
    out += [f"- {f}" for f in incident.get("contributing_factors", [])]
    out += ["", "## What went well", ""] + [f"- {w}" for w in incident.get("went_well", [])]
    out += ["", "## Security review", "", incident.get("security_review", "Not done yet: was any part of this caused or used by an attacker?")]
    out += ["", "## Actions", "", "| # | Type | Action | Owner | Due |", "|---|---|---|---|---|"]
    for i, a in enumerate(incident.get("actions", []), 1):
        out.append(f"| {i} | {a.get('type', '?')} | {a.get('action', '')} | {a.get('owner') or '**MISSING**'} | {a.get('due') or '**MISSING**'} |")
    warnings = review(incident)
    out += ["", "## Review warnings", ""] + ([f"- {w}" for w in warnings] or ["- none"])
    return "\n".join(out) + "\n"


def star(incident: dict) -> str:
    """A two-minute interview answer built from the same incident."""
    m = metrics(incident)
    s = incident["star"]
    return "\n".join([
        f"S: {s['situation']}",
        f"T: {s['task']}",
        f"A: {s['action']}",
        f"R: {s['result']} (Detected {m.get('time_to_detect', '?')} min after impact began; mitigated at "
        f"{m.get('time_to_mitigate', '?')} min.)",
        f"Learned: {s['learned']}",
    ]) + "\n"
