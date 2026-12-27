"""Capstone 4 (solution): an Oracle-style database security audit report.

Input: a FAKE export of data-dictionary views (DBA_USERS, DBA_USERS_WITH_DEFPWD, DBA_ROLE_PRIVS,
DBA_SYS_PRIVS, DBA_TAB_PRIVS, DBA_PROFILES, V$PARAMETER, AUDIT_UNIFIED_ENABLED_POLICIES) as JSON.
Output: a DBSAT/CIS-style Markdown report with a score, findings, evidence and remediation SQL.

    python solutions/ex04_oracle_audit_report.py data/oracle_dictionary.json --out audit.md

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
    g = defaultdict(set)
    for r in role_privs:
        g[r["grantee"]].add(r["granted_role"])
    return g


def role_paths(grantee: str, graph) -> dict:
    """Every role the grantee holds directly or through other roles -> the path to it (BFS)."""
    paths, queue = {}, [(grantee, [grantee])]
    while queue:
        node, path = queue.pop(0)
        for role in sorted(graph.get(node, ())):
            if role not in paths:            # also stops cycles
                paths[role] = path + [role]
                queue.append((role, path + [role]))
    return paths


def audit(d: dict) -> list:
    today = date.fromisoformat(d["collected_at"])
    users = {u["username"]: u for u in d["dba_users"]}
    custom_open = [u for u in d["dba_users"] if u["oracle_maintained"] == "N" and u["account_status"] == "OPEN"]
    graph = role_graph(d["role_privs"])
    out = []

    for name in d.get("users_with_defpwd", []):
        if users.get(name, {}).get("account_status") == "OPEN":
            out.append(Finding("ORA-001", "critical", "Open account with a default password", name,
                               "listed in DBA_USERS_WITH_DEFPWD and OPEN",
                               f"ALTER USER {name} PASSWORD EXPIRE ACCOUNT LOCK;"))
    for u in custom_open:
        paths = role_paths(u["username"], graph)
        if "DBA" in paths:
            out.append(Finding("ORA-002", "high", "DBA role held by a non-Oracle account", u["username"],
                               " -> ".join(paths["DBA"]),
                               f"REVOKE {paths['DBA'][1]} FROM {u['username']};  -- then grant only what is needed"))
        holders = {u["username"], *paths}
        for p in d["sys_privs"]:
            if p["grantee"] in holders and " ANY " in f" {p['privilege']} ":
                via = "" if p["grantee"] == u["username"] else f" (via {p['grantee']})"
                out.append(Finding("ORA-003", "high", "ANY system privilege", u["username"],
                                   p["privilege"] + via, f"REVOKE {p['privilege']} FROM {p['grantee']};"))
            if p["grantee"] == u["username"] and p["admin_option"] == "YES":
                out.append(Finding("ORA-009", "medium", "System privilege WITH ADMIN OPTION", u["username"],
                                   p["privilege"], f"REVOKE {p['privilege']} FROM {u['username']};  "
                                                   "-- re-grant WITHOUT ADMIN OPTION only if still needed"))
        if "10G" in u["password_versions"].split():
            out.append(Finding("ORA-006", "high", "Weak 10G password verifier present", u["username"],
                               f"PASSWORD_VERSIONS={u['password_versions']}",
                               f"-- set SQLNET.ALLOWED_LOGON_VERSION_SERVER=12, then reset {u['username']}'s password"))
        last = u.get("last_login")
        idle = (today - date.fromisoformat(last)).days if last else None
        if idle is None or idle > DORMANT_DAYS:
            out.append(Finding("ORA-008", "medium", "Dormant open account", u["username"],
                               f"last login {last or 'never'} ({idle if idle is not None else '?'} days)",
                               f"ALTER USER {u['username']} ACCOUNT LOCK;"))
    for t in d["tab_privs"]:
        if t["grantee"] == "PUBLIC" and t["privilege"] == "EXECUTE" and t["table_name"] in RISKY_PUBLIC_PACKAGES:
            out.append(Finding("ORA-004", "high", "PUBLIC can execute a risky package", f"{t['owner']}.{t['table_name']}",
                               "EXECUTE granted to PUBLIC",
                               f"REVOKE EXECUTE ON {t['owner']}.{t['table_name']} FROM PUBLIC;  -- test apps first"))
    used = {u["profile"] for u in custom_open}
    for p in d["profiles"]:
        if p["profile"] in used and p["limit"].upper() in WEAK_PROFILE.get(p["resource_name"], set()):
            fix_value = "5" if p["resource_name"] == "FAILED_LOGIN_ATTEMPTS" else "ORA12C_STRONG_VERIFY_FUNCTION"
            out.append(Finding("ORA-005", "medium", "Weak password profile setting", p["profile"],
                               f"{p['resource_name']}={p['limit']}",
                               f"ALTER PROFILE {p['profile']} LIMIT {p['resource_name']} {fix_value};"))
    enabled = set(d.get("unified_audit_policies_enabled", []))
    if "ORA_LOGON_FAILURES" not in enabled and d["parameters"].get("audit_trail", "NONE").upper() == "NONE":
        out.append(Finding("ORA-007", "high", "Failed logons are not audited", "database",
                           f"audit_trail=NONE, unified policies={sorted(enabled)}",
                           "AUDIT POLICY ORA_LOGON_FAILURES WHENEVER NOT SUCCESSFUL;"))
    return sorted(out, key=lambda f: (ORDER[f.severity], f.check, f.obj, f.evidence))


def score(findings) -> int:
    return max(0, 100 - sum(PENALTY[f.severity] for f in findings))


def render_report(d: dict, findings) -> str:
    counts = {s: sum(f.severity == s for f in findings) for s in ORDER}
    s = score(findings)
    lines = [f"# Database security audit: {d['database']}", "",
             f"Collected {d['collected_at']} · **score {s}/100** · "
             f"critical {counts['critical']}, high {counts['high']}, medium {counts['medium']}, low {counts['low']}", "",
             "## Executive summary", ""]
    for f in findings[:3]:
        lines.append(f"- **{f.severity.upper()}** {f.title}: `{f.obj}` ({f.evidence})")
    lines += ["", "## Findings", "", "| # | Severity | Check | Object | Finding | Evidence |", "|---|---|---|---|---|---|"]
    for i, f in enumerate(findings, 1):
        lines.append(f"| {i} | {f.severity.upper()} | {f.check} | {f.obj} | {f.title} | {f.evidence} |")
    lines += ["", "## Remediation (review and test in non-production first)", "", "```sql"]
    lines += [f"-- {f.check} {f.obj}\n{f.fix_sql}" for f in findings]
    lines += ["```", ""]
    return "\n".join(lines)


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
