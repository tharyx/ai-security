"""AI literacy skills gap: required level minus assessed level, ranked by authority (Lesson 10).

A role-based AI literacy programme says, per role, which competencies people need and at which
level (0 none, 1 aware, 2 practitioner, 3 proficient, 4 expert). A skills snapshot says what each
person showed in a quiz, practical task, observation or drill. The gap is

    gap = required level - assessed level   (never below 0; a competency never assessed counts as 0)

and the fix list is ranked with the people who hold the most authority first: an executive who
approves AI spend or a reviewer who signs off AI output does more damage with a gap than an
intern does.

Findings:
    LIT-01  person's role is not in the programme (nobody defined what they need)
    LIT-02  a required competency was never assessed for this person
    LIT-03  training never done, or more than 12 months ago
    LIT-04  an AI approver (approves_ai) has an automation-bias gap (AIL-3): restrict sign-off rights
    LIT-05  a role that needs deepfake verification (AIL-8 >= 2) has no passed call-back drill
            in the last 12 months
    LIT-06  the programme has no role for contractors ("other persons" acting for the organization)
    LIT-07  measurement stops at completion, reaction or learning: nothing at Kirkpatrick level 3 or 4

    python 07-ai-governance/lab/skills_gap.py
    python 07-ai-governance/lab/skills_gap.py --top 5
"""

import argparse
import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

LAB = Path(__file__).resolve().parent
FIXTURE = LAB / "fixtures" / "ai_literacy_programme.json"
KIRKPATRICK = {0: "completion (not a Kirkpatrick level)", 1: "reaction", 2: "learning",
               3: "behaviour", 4: "results"}


@dataclass
class Gap:
    person: str
    role: str
    competency: str
    required: int
    assessed: int
    gap: int
    authority: int
    not_assessed: bool = False


@dataclass
class LitFinding:
    code: str
    severity: str
    subject: str
    message: str


@dataclass
class Report:
    gaps: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    roles: dict = field(default_factory=dict)
    kirkpatrick: dict = field(default_factory=dict)

    def codes(self) -> list:
        return sorted({f.code for f in self.findings})

    def by_code(self, code: str) -> list:
        return [f for f in self.findings if f.code == code]


def load(path: Path = FIXTURE) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def person_gaps(person: dict, role: dict) -> list:
    out = []
    assessed = person.get("assessed") or {}
    for comp, need in sorted(role["required"].items()):
        have = assessed.get(comp)
        out.append(Gap(person["id"], person["role"], comp, need, have or 0, max(0, need - (have or 0)),
                       role.get("authority", 0), have is None))
    return out


def rank(gaps: list) -> list:
    """Open gaps only, highest authority first, then biggest gap, then stable by id."""
    return sorted((g for g in gaps if g.gap > 0),
                  key=lambda g: (-g.authority, -g.gap, g.person, g.competency))


def _months_since(d: str | None, as_of: date) -> float | None:
    if not d:
        return None
    return (as_of - date.fromisoformat(d)).days / 30.4


def analyse(prog: dict, as_of: date | None = None) -> Report:
    as_of = as_of or date.fromisoformat(prog["as_of"])
    roles = prog["roles"]
    rep = Report()
    add = lambda code, sev, subj, msg: rep.findings.append(LitFinding(code, sev, subj, msg))  # noqa: E731

    for p in prog["people"]:
        role = roles.get(p["role"])
        if role is None:
            add("LIT-01", "medium", p["id"], f"role '{p['role']}' is not in the programme; required levels unknown")
            continue
        gaps = person_gaps(p, role)
        rep.gaps.extend(gaps)
        for g in gaps:
            if g.not_assessed:
                add("LIT-02", "medium", p["id"], f"{g.competency} never assessed (counted as level 0)")
        age = _months_since(p.get("last_trained"), as_of)
        if age is None:
            add("LIT-03", "high" if role.get("authority", 0) >= 2 else "medium", p["id"], "never trained")
        elif age > 12:
            add("LIT-03", "medium", p["id"], f"last trained {p['last_trained']} (over 12 months)")
        if role.get("approves_ai"):
            g3 = next((g for g in gaps if g.competency == "AIL-3"), None)
            if g3 and g3.gap > 0:
                add("LIT-04", "high", p["id"], f"approves AI output or spend with an automation-bias gap "
                                               f"({g3.assessed}/{g3.required}): restrict sign-off until closed")
        if role["required"].get("AIL-8", 0) >= 2:
            recent = [d for d in p.get("drills", []) if d.get("type") == "deepfake_callback"
                      and _months_since(d.get("date"), as_of) is not None
                      and _months_since(d["date"], as_of) <= 12]
            if not any(d.get("passed") for d in recent):
                why = "failed the last call-back drill" if recent else "no call-back drill in 12 months"
                add("LIT-05", "high", p["id"], f"{why} ({p['role']})")

    if "contractor" not in roles:
        add("LIT-06", "medium", "programme", "no role for contractors and others acting on the organization's behalf")

    levels = {m.get("kirkpatrick", 0) for m in prog.get("measures", [])}
    rep.kirkpatrick = {lvl: [m["name"] for m in prog.get("measures", []) if m.get("kirkpatrick", 0) == lvl]
                       for lvl in sorted(levels)}
    if not levels & {3, 4}:
        add("LIT-07", "medium", "programme", "no behaviour (level 3) or results (level 4) measure; "
                                             "completion and quiz scores do not show that training worked")

    for name in roles:
        people = sorted({g.person for g in rep.gaps if g.role == name})
        ok = [pid for pid in people if all(g.gap == 0 for g in rep.gaps if g.person == pid)]
        rep.roles[name] = {"people": len(people), "meet_all": len(ok),
                           "open_gaps": sum(1 for g in rep.gaps if g.role == name and g.gap > 0)}
    return rep


def render(rep: Report, top: int = 10) -> str:
    lines = ["=== Ranked gaps (highest authority first) ===",
             "person  role              competency required assessed gap"]
    for g in rank(rep.gaps)[:top]:
        lines.append(f"{g.person:7} {g.role:17} {g.competency:10} {g.required:>8} {g.assessed:>8} {g.gap:>3}"
                     f"{'  (not assessed)' if g.not_assessed else ''}")
    lines.append(f"... {len(rank(rep.gaps))} open gaps in total")
    lines.append("=== Roles ===")
    for name, s in rep.roles.items():
        lines.append(f"{name:17} people={s['people']} meet_all={s['meet_all']} open_gaps={s['open_gaps']}")
    lines.append("=== Measures by Kirkpatrick level ===")
    for lvl, names in rep.kirkpatrick.items():
        lines.append(f"{lvl} {KIRKPATRICK[lvl]:38} {'; '.join(names)}")
    lines.append("=== Findings ===")
    for f in rep.findings:
        lines.append(f"{f.severity:6} {f.code} {f.subject:9} {f.message}")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="Rank AI literacy skills gaps by authority.")
    ap.add_argument("fixture", nargs="?", default=str(FIXTURE))
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--as-of", default=None)
    args = ap.parse_args()
    prog = load(Path(args.fixture))
    print(render(analyse(prog, date.fromisoformat(args.as_of) if args.as_of else None), args.top))


if __name__ == "__main__":
    main()
