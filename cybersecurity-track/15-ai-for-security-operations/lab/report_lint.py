"""(f) Evidence grading + evidence ledger + grounding checker for SOC analysis reports.

A SOC analysis report (written by a person or by an AI agent) must follow two conventions:

1. **Every claim is graded.** Each bullet under ``## Findings`` starts with a tag:

   * ``[V]`` verified: you ran a query and the rows show it. Cite the query: ``(Q1)``.
   * ``[I]`` inferred: a conclusion you drew from verified facts. Cite what it rests on.
   * ``[R]`` reported: someone said it (the user, the asset owner, a vendor, an MSSP,
     **another AI triage agent**). Name who: ``(reported by: asset owner, ticket 0001)``.

2. **Every analysis has an evidence ledger**, one row per query::

       | Qn | table | window | rows / NOT RUN |
       |----|-------|--------|----------------|
       | Q1 | SigninLogs | 2026-11-02 00:00Z to 2026-11-09 00:00Z | 14 |
       | Q2 | AuditLogs  | 2026-11-02 00:00Z to 2026-11-09 00:00Z | NOT RUN |

``lint(text)`` returns findings. ERRORS fail the report (exit code 1); WARNINGS do not,
unless ``--strict`` is given. For an AI SOC agent, run with ``--strict``: a warning
nobody has to act on gets ignored.

Errors
  E1 NO_LEDGER            no evidence ledger table
  E2 UNTAGGED_CLAIM       a finding without [V], [I] or [R]
  E3 CITED_QUERY_MISSING  a claim cites Qn that is not in the ledger
  E4 VERIFIED_ON_NOT_RUN  a [V] claim cites a query that was NOT RUN
  E5 VERIFIED_NO_QUERY    a [V] claim cites no query at all
  E6 HIGH_WITH_GAPS       "Confidence: High" while any ledger query is NOT RUN
  E7 REPORTED_NO_SOURCE   an [R] claim does not say who reported it
  E8 REPORT_GRADED_AS_V   a claim says "reported by" but is tagged [V] or [I]
                          (another agent's verdict is [R], however confident it sounds)
Warnings
  W1 INFERRED_ONLY        findings contain [I] claims but not one [V] claim
  W2 ZERO_ROWS_NO_CONTROL a claim leans on a 0-row query and the ledger has no control query
                          (zero rows is not proof of absence)

Usage (from the repo root):
    .venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/report_lint.py \\
        cybersecurity-track/15-ai-for-security-operations/lab/fixtures/evidence_reports/bad_report.md

Everything in the fixtures is fake (example.com, documentation IP ranges).
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "evidence_reports"

TAG_RE = re.compile(r"^\s*[-*]\s*\[(V|I|R)\]\s*(.*)$")
BULLET_RE = re.compile(r"^\s*[-*]\s+(.*)$")
QREF_RE = re.compile(r"\bQ(\d+)\b")
LEDGER_HEAD_RE = re.compile(r"^\|\s*Qn\s*\|\s*table\s*\|\s*window\s*\|\s*rows\s*/\s*NOT RUN\s*\|", re.I)
LEDGER_ROW_RE = re.compile(r"^\|\s*Q(\d+)\s*\|(.*?)\|(.*?)\|(.*?)\|\s*$")
CONFIDENCE_RE = re.compile(r"^\s*\**Confidence\**\s*:\s*\**\s*(High|Medium|Low)\b", re.I | re.M)
REPORTED_BY_RE = re.compile(r"reported by\s*:", re.I)


@dataclass
class LedgerRow:
    qn: int
    table: str
    window: str
    result: str               # "14", "0" or "NOT RUN"

    @property
    def not_run(self) -> bool:
        return self.result.strip().upper() == "NOT RUN"

    @property
    def rows(self) -> int | None:
        return int(self.result) if self.result.strip().isdigit() else None

    @property
    def is_control(self) -> bool:
        return "control" in self.table.lower()


@dataclass
class Claim:
    line_no: int
    tag: str | None           # "V", "I", "R" or None (untagged)
    text: str

    @property
    def queries(self) -> list[int]:
        return [int(q) for q in QREF_RE.findall(self.text)]


@dataclass
class Finding:
    level: str                # "ERROR" or "WARNING"
    code: str
    line_no: int
    message: str

    def __str__(self) -> str:
        where = f"line {self.line_no}" if self.line_no else "report"
        return f"{self.level:<7} {self.code:<21} {where:<8} {self.message}"


@dataclass
class Report:
    claims: list[Claim] = field(default_factory=list)
    ledger: dict[int, LedgerRow] = field(default_factory=dict)
    has_ledger: bool = False
    confidence: str | None = None


def parse(text: str) -> Report:
    rep = Report()
    m = CONFIDENCE_RE.search(text)
    rep.confidence = m.group(1).capitalize() if m else None
    section = ""
    for no, line in enumerate(text.splitlines(), start=1):
        if line.startswith("## "):
            section = line[3:].strip().lower()
            continue
        if LEDGER_HEAD_RE.match(line):
            rep.has_ledger = True
            continue
        row = LEDGER_ROW_RE.match(line)
        if row and rep.has_ledger:
            qn, table, window, result = int(row.group(1)), *(g.strip() for g in row.groups()[1:])
            rep.ledger[qn] = LedgerRow(qn, table, window, result)
            continue
        if section.startswith("findings"):
            tagged = TAG_RE.match(line)
            if tagged:
                rep.claims.append(Claim(no, tagged.group(1), tagged.group(2).strip()))
            elif BULLET_RE.match(line):
                rep.claims.append(Claim(no, None, BULLET_RE.match(line).group(1).strip()))
    return rep


def lint(text: str) -> list[Finding]:
    rep = parse(text)
    out: list[Finding] = []
    err = lambda code, no, msg: out.append(Finding("ERROR", code, no, msg))     # noqa: E731
    warn = lambda code, no, msg: out.append(Finding("WARNING", code, no, msg))  # noqa: E731

    if not rep.has_ledger:
        err("NO_LEDGER", 0, "no evidence ledger table '| Qn | table | window | rows / NOT RUN |'")
    not_run = sorted(q for q, r in rep.ledger.items() if r.not_run)
    has_control = any(r.is_control and not r.not_run for r in rep.ledger.values())

    for c in rep.claims:
        if c.tag is None:
            err("UNTAGGED_CLAIM", c.line_no, f"claim has no [V]/[I]/[R] grade: {c.text[:60]!r}")
            continue
        for q in c.queries:
            if q not in rep.ledger:
                err("CITED_QUERY_MISSING", c.line_no, f"cites Q{q}, which is not in the ledger")
        if c.tag == "V":
            if not c.queries:
                err("VERIFIED_NO_QUERY", c.line_no, "[V] claim cites no query; verified by what?")
            for q in c.queries:
                if q in rep.ledger and rep.ledger[q].not_run:
                    err("VERIFIED_ON_NOT_RUN", c.line_no, f"[V] claim cites Q{q}, which was NOT RUN")
        if c.tag == "R" and not REPORTED_BY_RE.search(c.text):
            err("REPORTED_NO_SOURCE", c.line_no, "[R] claim must say who reported it ('reported by: ...')")
        if c.tag in ("V", "I") and REPORTED_BY_RE.search(c.text):
            err("REPORT_GRADED_AS_V", c.line_no,
                f"'reported by' claim tagged [{c.tag}]; a statement from a person or agent is [R]")
        zero = [q for q in c.queries if q in rep.ledger and rep.ledger[q].rows == 0]
        if zero and not has_control:
            warn("ZERO_ROWS_NO_CONTROL", c.line_no,
                 f"leans on Q{zero[0]} with 0 rows and the ledger has no control query; "
                 "zero rows is not proof of absence")

    if rep.confidence == "High" and not_run:
        err("HIGH_WITH_GAPS", 0, "Confidence: High while " + ", ".join(f"Q{q}" for q in not_run)
            + " NOT RUN; lower it or run them")
    tags = {c.tag for c in rep.claims}
    if "I" in tags and "V" not in tags:
        warn("INFERRED_ONLY", 0, "every conclusion is inferred; not one claim is verified by a query")
    return sorted(out, key=lambda f: (f.level != "ERROR", f.line_no, f.code))


def exit_code(findings: list[Finding], strict: bool = False) -> int:
    failing = [f for f in findings if f.level == "ERROR" or (strict and f.level == "WARNING")]
    return 1 if failing else 0


def render(name: str, findings: list[Finding], strict: bool = False) -> str:
    errors = sum(f.level == "ERROR" for f in findings)
    warnings = len(findings) - errors
    verdict = "FAIL" if exit_code(findings, strict) else "PASS"
    lines = [f"{name}: {verdict} ({errors} error(s), {warnings} warning(s){', strict' if strict else ''})"]
    lines += [f"  {f}" for f in findings]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Lint SOC analysis reports for evidence discipline.")
    ap.add_argument("reports", nargs="*", type=Path,
                    help="markdown reports (default: the three lab fixtures)")
    ap.add_argument("--strict", action="store_true", help="warnings fail too (use for AI agents)")
    args = ap.parse_args(argv)
    paths = args.reports or sorted(FIXTURES.glob("*.md"))
    worst = 0
    for p in paths:
        findings = lint(p.read_text(encoding="utf-8"))
        print(render(p.name, findings, args.strict))
        worst = max(worst, exit_code(findings, args.strict))
    return worst


if __name__ == "__main__":
    sys.exit(main())
