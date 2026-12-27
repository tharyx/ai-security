"""Capstone 4 (starter): an Oracle-style database security audit report.

Input: a FAKE export of data-dictionary views (DBA_USERS, DBA_USERS_WITH_DEFPWD, DBA_ROLE_PRIVS,
DBA_SYS_PRIVS, DBA_TAB_PRIVS, DBA_PROFILES, V$PARAMETER, AUDIT_UNIFIED_ENABLED_POLICIES) as JSON.
Output: a DBSAT/CIS-style Markdown report with a score, findings, evidence and remediation SQL.

    python exercises/ex04_oracle_audit_report.py data/oracle_dictionary.json --out audit.md

The remediation SQL is TEXT for a human to review. This tool never connects to a database.
Self-contained: standard library only.
"""

# No "from __future__ import annotations": dataclasses in a module loaded by file path.

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from pathlib import Path

PENALTY = {"critical": 15, "high": 5, "medium": 2, "low": 1}
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
RISKY_PUBLIC_PACKAGES = {"UTL_FILE", "UTL_HTTP", "UTL_TCP", "UTL_SMTP", "UTL_INADDR", "DBMS_JAVA", "DBMS_SCHEDULER"}
WEAK_PROFILE = {"FAILED_LOGIN_ATTEMPTS": {"UNLIMITED", "DEFAULT"}, "PASSWORD_VERIFY_FUNCTION": {"NULL", "DEFAULT"}}
DORMANT_DAYS = 90


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    obj: str
    evidence: str
    fix_sql: str


def role_graph(role_privs):
    # TODO: defaultdict(set): grantee -> {granted roles}
    raise NotImplementedError("TODO ex04: role_graph")


def role_paths(grantee: str, graph) -> dict:
    """Every role the grantee holds directly or through other roles -> the path to it (BFS)."""
    # TODO: breadth-first search from grantee; for each role reached, remember the path (list of names)
    # TODO: skip roles already seen (this also stops cycles)
    raise NotImplementedError("TODO ex04: role_paths")


def audit(d: dict) -> list:
    # TODO: ORA-001 default password on OPEN account; ORA-002 DBA reachable through role_paths (evidence = the path)
    # TODO: ORA-003 " ANY " system privileges held by the user or one of its roles; ORA-009 own privilege WITH ADMIN OPTION
    # TODO: ORA-006 10G in password_versions; ORA-008 last login older than DORMANT_DAYS (or never)
    # TODO: ORA-004 PUBLIC EXECUTE on RISKY_PUBLIC_PACKAGES; ORA-005 WEAK_PROFILE values in profiles used by open custom accounts
    # TODO: ORA-007 no ORA_LOGON_FAILURES policy and audit_trail NONE
    # TODO: only OPEN accounts with oracle_maintained == "N" for the user checks; sort by (ORDER[severity], check, obj, evidence)
    raise NotImplementedError("TODO ex04: audit")


def score(findings) -> int:
    # TODO: max(0, 100 - sum(PENALTY[f.severity] for f in findings))
    raise NotImplementedError("TODO ex04: score")


def render_report(d: dict, findings) -> str:
    # TODO: title; a line with collected date, **score N/100** and counts; ## Executive summary (top 3)
    # TODO: ## Findings table; ## Remediation with a ```sql block of every fix_sql
    raise NotImplementedError("TODO ex04: render_report")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Audit an exported Oracle data dictionary (JSON)")
    p.add_argument("dictionary")
    p.add_argument("--out")
    a = p.parse_args(argv)
    d = json.loads(Path(a.dictionary).read_text(encoding="utf-8"))
    findings = audit(d)
    report = render_report(d, findings)
    if a.out:
        Path(a.out).write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
    return 1 if any(f.severity in ("critical", "high") for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
