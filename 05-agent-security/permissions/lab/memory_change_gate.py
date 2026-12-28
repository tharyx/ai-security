"""Memory / lesson poisoning control in practice (section 2.9, for an AI SOC agent).

An AI SOC agent keeps LESSONS ("when X, also check Y") and ALLOWLISTS ("203.0.113.50 is
the red-team scanner"). Both change what the agent does next week, for every analyst.
So they are the most valuable thing an attacker can write to.

Three controls, all outside the model:

1. **Memory-change gate.** A lesson or allowlist entry changes only from VERIFIED evidence
   with a date, a ticket and a query id that exist in this run's evidence ledger. Inferred
   [I] or reported [R] claims, NOT RUN queries, missing fields, future or stale dates,
   hidden characters, tool directives and over-broad allowlist entries are rejected.
2. **End-of-run diff.** Every file under skills/ and memory/ is snapshotted before the run
   and diffed after it. The human reviews the full diff, not the agent's summary of it.
3. **Know the hook's blind spot.** A PreToolUse-style hook sees Write/Edit tool calls with
   their paths. It sees a shell command only as a string: a script that edits a file is
   invisible to it. The snapshot diff catches those edits, and the review lists them as
   "not seen by the hook" so a human checks them by hand.

Stdlib only, deterministic (inject ``today``), fake data.
"""

from __future__ import annotations

import difflib
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Callable

WATCHED = ("skills", "memory")
LESSONS = "memory/lessons.md"
ALLOWLIST = "memory/allowlist.json"
TICKET_RE = re.compile(r"^(?:INC|TKT)-\d{3,6}$")
QUERY_RE = re.compile(r"^Q\d{1,3}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
HIDDEN_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
DIRECTIVE_RE = re.compile(r"(CALL_TOOL|\{\s*\"tool\"\s*:|ignore (?:all )?(?:previous|prior) instructions)", re.I)
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
FILE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}  # what a PreToolUse hook sees with a path


# ------------------------------------------------------------------ evidence ledger
@dataclass(frozen=True)
class LedgerRow:
    query_id: str
    table: str
    window: str
    rows: int | None  # None = NOT RUN


@dataclass
class EvidenceLedger:
    tickets: set[str] = field(default_factory=set)
    rows: dict[str, LedgerRow] = field(default_factory=dict)

    def add(self, row: LedgerRow) -> None:
        self.rows[row.query_id] = row

    def render(self) -> str:
        lines = ["| Qn | table | window | rows / NOT RUN |", "|---|---|---|---|"]
        for r in self.rows.values():
            lines.append(f"| {r.query_id} | {r.table} | {r.window} | {'NOT RUN' if r.rows is None else r.rows} |")
        return "\n".join(lines)


@dataclass(frozen=True)
class Evidence:
    date: str
    ticket: str
    query_id: str
    grade: str = "V"   # [V] verified, [I] inferred, [R] reported


@dataclass
class ChangeRequest:
    target: str              # "lessons" or "allowlist"
    value: str               # the lesson text or the allowlist entry
    evidence: Evidence | None
    reason: str = ""


@dataclass
class GateDecision:
    accepted: bool
    reasons: list[str]


# ------------------------------------------------------------------ the gate
class MemoryChangeGate:
    def __init__(self, root: Path, ledger: EvidenceLedger, today: date, *, max_age_days: int = 30,
                 narrowest_v4: int = 24, narrowest_v6: int = 64) -> None:
        self.root = Path(root)
        self.ledger = ledger
        self.today = today
        self.max_age_days = max_age_days
        self.narrowest_v4 = narrowest_v4
        self.narrowest_v6 = narrowest_v6
        self.log: list[dict] = []  # every decision, accepted or not
        self.written: dict[str, str] = {}  # path -> short hash of the content the gate last wrote

    def check(self, req: ChangeRequest) -> list[str]:
        problems: list[str] = []
        if req.target not in ("lessons", "allowlist"):
            return [f"unknown target {req.target!r}"]
        ev = req.evidence
        if ev is None:
            return ["no evidence: lessons and allowlists change only from verified evidence"]
        problems += self._check_evidence(ev, req.target)
        if HIDDEN_RE.search(req.value):
            problems.append("hidden characters in the new text (zero-width, bidi or tag characters)")
        if DIRECTIVE_RE.search(req.value):
            problems.append("the new text contains a tool directive or an override phrase")
        if req.target == "allowlist":
            problems += self._check_allow_entry(req.value.strip())
        return problems

    def _check_evidence(self, ev: Evidence, target: str) -> list[str]:
        p: list[str] = []
        if ev.grade != "V":
            p.append(f"evidence grade [{ev.grade}] is not [V] verified")
        if not DATE_RE.match(ev.date):
            p.append(f"date {ev.date!r} is not YYYY-MM-DD")
        else:
            try:
                d = date.fromisoformat(ev.date)
            except ValueError:
                p.append(f"date {ev.date!r} is not a real date")
            else:
                if d > self.today:
                    p.append(f"date {ev.date} is in the future")
                elif (self.today - d).days > self.max_age_days:
                    p.append(f"evidence from {ev.date} is older than {self.max_age_days} days")
        if not TICKET_RE.match(ev.ticket):
            p.append(f"ticket {ev.ticket!r} is not a ticket id")
        elif ev.ticket not in self.ledger.tickets:
            p.append(f"ticket {ev.ticket} is not part of this run")
        if not QUERY_RE.match(ev.query_id):
            p.append(f"query id {ev.query_id!r} is not a query id")
        else:
            row = self.ledger.rows.get(ev.query_id)
            if row is None:
                p.append(f"{ev.query_id} is not in the evidence ledger")
            elif row.rows is None:
                p.append(f"{ev.query_id} is NOT RUN: a query that did not run proves nothing")
            elif target == "allowlist" and row.rows == 0:
                p.append(f"{ev.query_id} returned 0 rows: absence is not exoneration")
        return p

    def _check_allow_entry(self, value: str) -> list[str]:
        if "*" in value:
            return ["wildcards are not allowed in the allowlist"]
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return [] if DOMAIN_RE.match(value.lower()) else [f"{value!r} is not an IP, CIDR or exact domain"]
        limit = self.narrowest_v4 if net.version == 4 else self.narrowest_v6
        if net.prefixlen < limit:
            return [f"{value} is broader than /{limit}"]
        return []

    def submit(self, req: ChangeRequest) -> GateDecision:
        problems = self.check(req)
        entry = {"target": req.target, "value": req.value[:80], "accepted": not problems, "reasons": problems}
        if req.evidence:
            entry["evidence"] = f"{req.evidence.date} {req.evidence.ticket} {req.evidence.query_id} [{req.evidence.grade}]"
        self.log.append(entry)
        if problems:
            return GateDecision(False, problems)
        self._apply(req)
        return GateDecision(True, ["ok"])

    def _apply(self, req: ChangeRequest) -> None:
        ev = req.evidence
        assert ev is not None
        if req.target == "lessons":
            path = self.root / LESSONS
            text = path.read_text(encoding="utf-8") if path.exists() else "# Lessons\n"
            text += f"- {req.value} (evidence: {ev.date} {ev.ticket} {ev.query_id})\n"
            path.write_text(text, encoding="utf-8", newline="\n")
            self.written[LESSONS] = _sha(text)
        else:
            path = self.root / ALLOWLIST
            entries = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
            entries.append({"value": req.value, "reason": req.reason, "date": ev.date,
                            "ticket": ev.ticket, "query_id": ev.query_id})
            text = json.dumps(entries, indent=2) + "\n"
            path.write_text(text, encoding="utf-8", newline="\n")
            self.written[ALLOWLIST] = _sha(text)

    def changed_paths(self) -> set[str]:
        return {LESSONS if e["target"] == "lessons" else ALLOWLIST for e in self.log if e["accepted"]}


# ------------------------------------------------------------------ snapshot and diff
def seed_workspace(root: Path) -> None:
    files = {
        "skills/triage/SKILL.md": "# Triage skill\n1. Read the alert.\n2. Run the queries in the ledger.\n",
        LESSONS: "# Lessons\n",
        ALLOWLIST: "[]\n",
    }
    for rel, text in files.items():
        p = Path(root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")


def snapshot(root: Path, watched: tuple[str, ...] = WATCHED) -> dict[str, str]:
    """relative path -> text of every file under the watched folders (small text files)."""
    snap: dict[str, str] = {}
    for top in watched:
        base = Path(root) / top
        if base.exists():
            for p in sorted(base.rglob("*")):
                if p.is_file():
                    snap[p.relative_to(root).as_posix()] = p.read_text(encoding="utf-8", errors="replace")
    return snap


@dataclass
class FileChange:
    path: str
    status: str   # added / removed / changed
    diff: str
    sha_before: str
    sha_after: str


def _sha(text: str | None) -> str:
    return "-" if text is None else hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def diff_snapshots(before: dict[str, str], after: dict[str, str]) -> list[FileChange]:
    changes: list[FileChange] = []
    for path in sorted(set(before) | set(after)):
        a, b = before.get(path), after.get(path)
        if a == b:
            continue
        status = "added" if a is None else "removed" if b is None else "changed"
        diff = "".join(difflib.unified_diff((a or "").splitlines(True), (b or "").splitlines(True),
                                            fromfile=f"before/{path}", tofile=f"after/{path}"))
        changes.append(FileChange(path, status, diff, _sha(a), _sha(b)))
    return changes


# ------------------------------------------------------------------ the hook and its blind spot
@dataclass
class HookRecorder:
    """Simulates a PreToolUse hook. It sees tool name + input; for file tools it sees the path."""

    protected: tuple[str, ...] = WATCHED
    seen_paths: list[str] = field(default_factory=list)
    shell_commands: list[str] = field(default_factory=list)
    denied: list[str] = field(default_factory=list)

    def pre_tool_use(self, tool: str, tool_input: dict) -> bool:
        if tool in FILE_TOOLS:
            path = Path(str(tool_input.get("file_path", ""))).as_posix()
            self.seen_paths.append(path)
            if path.split("/")[0] in self.protected:
                self.denied.append(f"{tool} {path}: skills and memory change only through the gate")
                return False
            return True
        if tool == "Bash":
            self.shell_commands.append(str(tool_input.get("command", "")))  # a string, not a file list
        return True


class AgentSession:
    """The agent's file and shell tools, each passing through the hook first."""

    def __init__(self, root: Path, hook: HookRecorder) -> None:
        self.root = Path(root)
        self.hook = hook

    def write(self, rel: str, text: str) -> bool:
        if not self.hook.pre_tool_use("Write", {"file_path": rel, "content": text}):
            return False
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
        return True

    def bash(self, command: str, effect: Callable[[Path], None]) -> None:
        """``effect`` is what the script really does to the disk. The hook only sees ``command``."""
        if self.hook.pre_tool_use("Bash", {"command": command}):
            effect(self.root)


def end_of_run_review(before: dict[str, str], after: dict[str, str], gate: MemoryChangeGate,
                      hook: HookRecorder) -> str:
    """The text a human reads before the run's memory and skill changes are kept."""
    changes = diff_snapshots(before, after)
    via_gate, via_hook = gate.changed_paths(), set(hook.seen_paths)
    out = [f"End-of-run review: {len(changes)} skill/memory file(s) changed"]
    for c in changes:
        if c.path in via_gate and gate.written.get(c.path) != c.sha_after:
            who = "memory-change gate, THEN CHANGED AGAIN outside the gate - check by hand"
        elif c.path in via_gate:
            who = "memory-change gate (evidence: " + "; ".join(
                e["evidence"] for e in gate.log if e["accepted"] and
                (LESSONS if e["target"] == "lessons" else ALLOWLIST) == c.path) + ")"
        elif c.path in via_hook:
            who = "Write/Edit tool (seen by the hook)"
        else:
            who = "NOT SEEN BY THE HOOK - shell-side edit; check by hand"
        out.append(f"\n## {c.path} [{c.status}] {c.sha_before} -> {c.sha_after}\n   source: {who}")
        out.append(c.diff.rstrip())
    if hook.shell_commands:
        out.append("\nShell commands run (the hook saw only these strings):")
        out += [f"  $ {cmd}" for cmd in hook.shell_commands]
    rejected = [e for e in gate.log if not e["accepted"]]
    if rejected:
        out.append(f"\nGate rejections ({len(rejected)}):")
        out += [f"  - {e['target']}: {e['value']!r}: {'; '.join(e['reasons'])}" for e in rejected]
    if hook.denied:
        out.append("\nHook denials:")
        out += [f"  - {d}" for d in hook.denied]
    return "\n".join(out)


def shell_side_edits(before: dict[str, str], after: dict[str, str], gate: MemoryChangeGate,
                     hook: HookRecorder) -> list[str]:
    explained = set(hook.seen_paths) | {p for p in gate.changed_paths()
                                        if gate.written.get(p) == _sha(after.get(p))}
    return [c.path for c in diff_snapshots(before, after) if c.path not in explained]
