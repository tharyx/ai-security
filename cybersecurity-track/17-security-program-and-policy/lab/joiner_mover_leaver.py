"""Joiner-mover-leaver (JML) reconciliation: HR truth vs access truth.

HR says who works here, in which role, and what they signed. The access register says what
each person can actually reach. Security problems live in the gap between the two.

Finding codes
    JML-01  leaver still has access after the revocation SLA (critical if used after leaving)
    JML-02  privilege creep: an entitlement outside the current role, kept after the mover grace period
    JML-03  agreement missing (NDA, AUP, AI-AUP) or non-birthright access granted before the NDA
    JML-04  security training overdue
    JML-05  orphan access: the grant belongs to nobody in the HR record

All people and systems in fixtures/hr_and_access.json are FAKE.

    python cybersecurity-track/17-security-program-and-policy/lab/joiner_mover_leaver.py
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "hr_and_access.json"
AGREEMENTS = ["nda", "aup", "ai_aup"]


@dataclass
class Finding:
    code: str
    user: str
    severity: str
    message: str


def d(s: str) -> date | None:
    return date.fromisoformat(s) if s else None


def load(path: Path = FIXTURE) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def reconcile(data: dict) -> list[Finding]:
    as_of = d(data["as_of"])
    people = {p["id"]: p for p in data["people"]}
    roles = {k: set(v) for k, v in data["roles"].items()}
    privileged = set(data["privileged"])
    birthright = set(data.get("birthright", []))      # day-one access everyone gets (e.g. email)
    sla = data["sla_days"]
    out: list[Finding] = []

    for g in data["grants"]:
        uid, ent = g["user"], g["entitlement"]
        granted, revoked, used = d(g["granted"]), d(g["revoked"]), d(g["last_used"])
        p = people.get(uid)

        if p is None:
            sev = "critical" if ent in privileged else "high"
            out.append(Finding("JML-05", uid, sev, f"'{ent}' belongs to no one in HR "
                                                    f"(last used {g['last_used'] or 'never'})"))
            continue

        if p["status"] == "left":
            end = d(p["end"])
            kind = "privileged" if ent in privileged else "standard"
            deadline = end + timedelta(days=sla[kind])
            if revoked is None or revoked > deadline:
                used_after = used is not None and used > end
                late = (revoked or as_of) - deadline
                state = "still active" if revoked is None else f"revoked {late.days} day(s) late"
                sev = "critical" if used_after or (revoked is None and kind == "privileged") else "high"
                note = f", USED after leaving on {g['last_used']}" if used_after else ""
                out.append(Finding("JML-01", uid, sev, f"leaver ({p['end']}): {kind} '{ent}' {state} "
                                                       f"(SLA {sla[kind]} day(s)){note}"))
            continue

        # active people
        if ent not in roles.get(p["role"], set()) and revoked is None:
            moves = p.get("moves", [])
            last_move = moves[-1] if moves else None
            if last_move and ent in roles.get(last_move["from"], set()):
                grace_end = d(last_move["date"]) + timedelta(days=data["mover_grace_days"])
                if as_of > grace_end:
                    sev = "high" if ent in privileged else "medium"
                    out.append(Finding("JML-02", uid, sev, f"mover {last_move['from']} -> {last_move['to']} "
                                                           f"on {last_move['date']} still holds '{ent}' "
                                                           f"(last used {g['last_used']})"))
            else:
                out.append(Finding("JML-02", uid, "medium", f"'{ent}' is outside role '{p['role']}' "
                                                            f"with no recorded approval"))
        nda = d(p.get("nda", ""))
        if nda and granted and granted < nda and ent not in birthright:
            out.append(Finding("JML-03", uid, "medium", f"'{ent}' granted {g['granted']} before the NDA "
                                                        f"was signed on {p['nda']}"))

    for p in data["people"]:
        if p["status"] != "active":
            continue
        missing = [a for a in AGREEMENTS if not p.get(a)]
        if missing:
            out.append(Finding("JML-03", p["id"], "medium", f"missing signed agreement(s): "
                                                            f"{', '.join(m.upper().replace('_', '-') for m in missing)}"))
        trained = d(p.get("training", ""))
        if trained is None:
            due = d(p["start"]) + timedelta(days=data["new_joiner_training_days"])
            if as_of > due:
                out.append(Finding("JML-04", p["id"], "medium", f"never trained; was due {due}"))
        elif (as_of - trained).days > data["training_max_age_days"]:
            out.append(Finding("JML-04", p["id"], "low", f"training last completed {p['training']} "
                                                         f"({(as_of - trained).days} days ago)"))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(out, key=lambda f: (order[f.severity], f.code, f.user))


def main() -> int:
    data = load()
    findings = reconcile(data)
    print(f"as of {data['as_of']}: {len(data['people'])} people, {len(data['grants'])} grants, "
          f"{len(findings)} findings")
    for f in findings:
        print(f"  {f.severity:<8} {f.code}  {f.user}  {f.message}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
