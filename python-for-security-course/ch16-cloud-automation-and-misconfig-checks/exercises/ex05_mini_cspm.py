"""Chapter 16 mini-project : a mini CSPM scanner over a FAKE multi-account estate.

It reuses your exercises 1-4 (loaded from the SAME folder as this file):
    ex01  all_items / list_all_users   pagination
    ex02  analyse_policy               IAM wildcards
    ex03  exposed_rules                security groups
    ex04  gather_bucket_facts / bucket_findings

Input: {account_id: session}, where session.client("s3") etc. returns boto3-like clients
(fake_cloud.FakeSession in the tests; with care, boto3 sessions from assumed roles).
The scan is READ-ONLY: it only calls get/list/describe operations.

Output: prioritised findings, a remediation plan that is a DRY RUN by default, and a report.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch16-cloud-automation-and-misconfig-checks -k ex05
"""

import importlib.util
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _sibling(name: str):
    spec = importlib.util.spec_from_file_location(f"{__name__}_{name}", HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


ex01 = _sibling("ex01_pagination_and_retries")
ex02 = _sibling("ex02_iam_wildcards")
ex03 = _sibling("ex03_security_groups")
ex04 = _sibling("ex04_bucket_exposure")

SEVERITY_SCORE = {"critical": 40, "high": 30, "medium": 20, "low": 10}
ENV_WEIGHT = {"prod": 3, "staging": 2, "dev": 2, "sandbox": 1}
INTERNET_BONUS = 10
EXCEPTION_TAG = "cspm-exception"

REMEDIATION = {
    "S3_PUBLIC_ACL": "Set the bucket ACL to private and enable Block Public Access.",
    "S3_PUBLIC_POLICY": "Remove the public statement or add a Condition; serve public content through a CDN with origin access control.",
    "S3_NO_PUBLIC_ACCESS_BLOCK": "Enable all four Block Public Access flags (account level too).",
    "S3_NOT_ENCRYPTED": "Set default encryption (SSE-KMS for confidential data).",
    "S3_NO_ACCESS_LOGGING": "Enable server access logging or CloudTrail data events.",
    "S3_CHECK_FAILED": "Grant the scanner role read access to this configuration, then rescan.",
    "SG_OPEN_PORT": "Remove the rule; use SSM Session Manager / a bastion with an allowlisted source / a VPN.",
    "IAM_ROOT_ACCESS_KEYS": "Delete the root access keys; use roles. Then enable MFA on root and lock it away.",
    "IAM_ROOT_NO_MFA": "Enable hardware or phishing-resistant MFA on the root user.",
    "IAM_USER_NO_MFA": "Enforce MFA for console users (or move them to SSO).",
    "IAM_OLD_ACCESS_KEY": "Rotate the key, then deactivate and delete the old one; prefer roles over long-lived keys.",
    "IAM_POLICY_ADMIN_EQUIVALENT": "Replace with least-privilege policies generated from real usage (access analyzer).",
    "IAM_POLICY_WILDCARD_ACTION": "List the specific actions the workload uses.",
    "IAM_POLICY_WILDCARD_RESOURCE": "Scope Resource to specific ARNs.",
    "IAM_POLICY_NOT_ACTION_ALLOW": "Rewrite as an explicit Allow list.",
    "IAM_POLICY_PUBLIC_PRINCIPAL": "Restrict Principal to known accounts or add a Condition.",
    "CLOUDTRAIL_MISSING": "Create a multi-region trail (ideally an organisation trail) to a locked-down log bucket.",
    "CLOUDTRAIL_NOT_LOGGING": "Start logging, then find out who stopped it (StopLogging is a classic attacker step).",
}
# Safe, reversible, low-blast-radius fixes. Outside prod they may run automatically.
AUTO_FIX = {
    "S3_NO_PUBLIC_ACCESS_BLOCK": "s3:PutPublicAccessBlock (all four flags true)",
    "S3_NOT_ENCRYPTED": "s3:PutBucketEncryption (SSE-KMS)",
    "S3_NO_ACCESS_LOGGING": "s3:PutBucketLogging",
    "CLOUDTRAIL_NOT_LOGGING": "cloudtrail:StartLogging",
}
# Fixes that can break a working system: always need a named approval.
APPROVAL_FIX = {
    "S3_PUBLIC_ACL": "s3:PutBucketAcl (private)",
    "S3_PUBLIC_POLICY": "s3:PutBucketPolicy (public statement removed)",
    "SG_OPEN_PORT": "ec2:RevokeSecurityGroupIngress",
    "IAM_OLD_ACCESS_KEY": "iam:UpdateAccessKey Status=Inactive",
}


@dataclass
class CspmFinding:
    id: str
    account_id: str
    account_name: str
    environment: str
    service: str
    resource: str
    check: str
    severity: str
    detail: str
    internet_facing: bool = False
    tags: dict = field(default_factory=dict)
    priority: int = 0
    remediation: str = ""


def priority_of(severity: str, environment: str, internet_facing: bool) -> int:
    """severity score x environment weight, + INTERNET_BONUS if reachable from the internet."""
    raise NotImplementedError("TODO ex05: priority_of")


def _finding(session, service, resource, check, severity, detail, internet=False, tags=None, extra_id="") -> CspmFinding:
    """GIVEN: build a finding with a stable id, its priority and its remediation text."""
    fid = f"{session.account_id}:{check}:{resource}" + (f":{extra_id}" if extra_id else "")
    return CspmFinding(fid, session.account_id, session.account_name, session.environment, service, resource, check,
                       severity, detail, internet, dict(tags or {}),
                       priority_of(severity, session.environment, internet), REMEDIATION.get(check, "Review manually."))


def scan_s3(session) -> list[CspmFinding]:
    """GIVEN, as a worked example: list buckets, gather facts (ex04), turn each BucketFinding into a CspmFinding."""
    s3 = session.client("s3")
    out = []
    for b in s3.list_buckets()["Buckets"]:
        facts = ex04.gather_bucket_facts(s3, b["Name"])
        for bf in ex04.bucket_findings(facts):
            out.append(_finding(session, "s3", bf.bucket, "S3_" + bf.code, bf.severity, bf.detail,
                                bf.code in ("PUBLIC_ACL", "PUBLIC_POLICY"), facts["tags"]))
    return out


def scan_security_groups(session) -> list[CspmFinding]:
    """Check SG_OPEN_PORT. Get EVERY group with ex01.all_items(ec2.describe_security_groups, "SecurityGroups",
    "NextToken", "NextToken"); for each ex03.exposed_rules(group) finding add one CspmFinding:
    resource = group id, detail f"{group_name}: port {port} ({service}) open to {source}",
    internet = exposure == "internet", tags = the group's Tags as a dict, extra_id f"{port}:{source}"."""
    raise NotImplementedError("TODO ex05: scan_security_groups")


def scan_iam(session, today: datetime, max_key_age_days: int = 90) -> list[CspmFinding]:
    """Checks (resource in brackets):
    IAM_ROOT_ACCESS_KEYS critical [root]   get_account_summary()["SummaryMap"]["AccountAccessKeysPresent"] is truthy
    IAM_ROOT_NO_MFA      critical [root]   SummaryMap["AccountMFAEnabled"] is falsy
    IAM_OLD_ACCESS_KEY   medium   [user]   an Active key older than max_key_age_days (today - CreateDate).
                                           Show only "****" + the last 4 characters of the key ID; extra_id = that mask
    IAM_USER_NO_MFA      high     [user]   get_login_profile succeeds (NoSuchEntity = no console) and list_mfa_devices is empty
    IAM_POLICY_<code>    from ex02   [policy name]  for every local policy (list_policies Scope="Local", paginated),
                                           get_policy_version(PolicyArn, VersionId=DefaultVersionId) Document; extra_id = sid
    Use ex01.list_all_users(iam) for the users."""
    raise NotImplementedError("TODO ex05: scan_iam")


def scan_cloudtrail(session) -> list[CspmFinding]:
    """CLOUDTRAIL_MISSING high [account] if describe_trails()["trailList"] is empty;
    otherwise CLOUDTRAIL_NOT_LOGGING high [trail name] for each trail whose get_trail_status(Name=...)["IsLogging"] is False."""
    raise NotImplementedError("TODO ex05: scan_cloudtrail")


def scan_estate(sessions: dict, today: datetime) -> list[CspmFinding]:
    """Scan every account; sort by priority (highest first), then id."""
    raise NotImplementedError("TODO ex05: scan_estate")


def remediation_plan(findings: list[CspmFinding], approved: set[str] = frozenset(), dry_run: bool = True,
                     today: str = "") -> list[dict]:
    """One plan item per finding:
        mode "exception"  resource tagged cspm-exception: never touched
        mode "auto"       AUTO_FIX check outside prod
        mode "approval"   APPROVAL_FIX check, or an AUTO_FIX check in prod
        mode "manual"     everything else (IAM policy rewrites, root keys...)
    execute is True only when dry_run is False AND (mode auto, or mode approval with the id approved).
    Each item carries the tags the fixer would add, so every change is traceable.
    """
    raise NotImplementedError("TODO ex05: remediation_plan")


def render_report(findings: list[CspmFinding], plan: list[dict], title: str = "Mini CSPM report") -> str:
    """GIVEN: a Markdown report (summary per account, findings by priority, the plan)."""
    by_acct: dict[str, dict[str, int]] = {}
    for f in findings:
        row = by_acct.setdefault(f"{f.account_name} ({f.account_id})", {s: 0 for s in SEVERITY_SCORE})
        row[f.severity] += 1
    lines = [f"# {title}", "", f"Findings: {len(findings)}", "", "| Account | critical | high | medium | low |", "|---|---|---|---|---|"]
    lines += [f"| {a} | {c['critical']} | {c['high']} | {c['medium']} | {c['low']} |" for a, c in sorted(by_acct.items())]
    lines += ["", "## Findings by priority", "", "| Priority | Severity | Account | Resource | Check | Detail | Fix |", "|---|---|---|---|---|---|---|"]
    lines += [f"| {f.priority} | {f.severity} | {f.account_name} | {f.resource} | {f.check} | {f.detail.replace('|', '/')} | {f.remediation} |"
              for f in findings]
    modes = {m: sum(1 for p in plan if p["mode"] == m) for m in ("auto", "approval", "manual", "exception")}
    lines += ["", "## Remediation plan", "",
              f"Dry run: {not any(p['execute'] for p in plan)}. Modes: " + ", ".join(f"{k} {v}" for k, v in modes.items()), "",
              "| Finding | Mode | Action | Execute |", "|---|---|---|---|"]
    lines += [f"| {p['finding_id']} | {p['mode']} | {p['action']} | {p['execute']} |" for p in plan]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    from datetime import timezone
    spec = importlib.util.spec_from_file_location("fake_cloud", HERE.parent / "fake_cloud.py")
    fc = importlib.util.module_from_spec(spec); spec.loader.exec_module(fc)
    sessions = fc.sessions_from_inventory(fc.load_inventory())
    today = datetime(2026, 12, 1, tzinfo=timezone.utc)
    result = scan_estate(sessions, today)
    print(render_report(result, remediation_plan(result, today="2026-12-01")))
