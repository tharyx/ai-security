"""Capstone 2 (solution): cloud misconfiguration scanner with prioritised findings and dry-run fixes.

Reads a FAKE inventory (the shape of what boto3 describe/list calls return, simplified),
runs CSPM-style checks, scores and sorts the findings, and plans fixes. Fixes are DRY-RUN by
default: they return a plan and a patched COPY of the inventory; nothing is ever changed in place.

    python solutions/ex02_cloud_misconfig_scanner.py data/cloud_inventory.json
    python solutions/ex02_cloud_misconfig_scanner.py data/cloud_inventory.json --apply   # patched copy + re-scan

Self-contained: standard library only. No cloud API is called.
"""

# No "from __future__ import annotations": dataclasses in a module loaded by file path.

import argparse
import copy
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

WEIGHT = {"critical": 40, "high": 25, "medium": 10, "low": 3}
RISKY_PORTS = {22: "SSH", 3389: "RDP", 1521: "Oracle", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server"}
WORLD = {"0.0.0.0/0", "::/0"}
KEY_MAX_AGE = 90


@dataclass
class Finding:
    check_id: str
    severity: str
    resource: str
    title: str
    internet_facing: bool = False
    data: str = "internal"
    score: float = 0.0
    auto_fix: bool = True


def _tags_accept(tags: dict, check_id: str) -> bool:
    return check_id in (tags or {}).get("security:accepted-risk", "")


def scan(inv: dict):
    """Return (findings, suppressed). Suppressed = accepted-risk tag names the check ID."""
    found, suppressed = [], []

    def add(f: Finding, tags=None):
        f.score = round(WEIGHT[f.severity] * (1.5 if f.internet_facing else 1.0) + (15 if f.data == "pii" else 0), 1)
        (suppressed if _tags_accept(tags, f.check_id) else found).append(f)

    for b in inv.get("s3_buckets", []):
        data, tags = b.get("tags", {}).get("data", "internal"), b.get("tags", {})
        if b.get("public") and not b.get("block_public_access"):
            add(Finding("CLD-001", "critical" if data == "pii" else "high", b["name"], "S3 bucket is public",
                        True, data), tags)
        if not b.get("encryption"):
            add(Finding("CLD-002", "medium", b["name"], "S3 bucket has no default encryption",
                        bool(b.get("public")), data), tags)
    for sg in inv.get("security_groups", []):
        for rule in sg.get("ingress", []):
            if rule["cidr"] in WORLD and rule["port"] in RISKY_PORTS:
                add(Finding("CLD-003", "high", f"{sg['id']}:{rule['port']}",
                            f"{RISKY_PORTS[rule['port']]} port open to the internet", True))
    for u in inv.get("iam_users", []):
        admin = "AdministratorAccess" in u.get("policies", [])
        if u.get("console_access") and not u.get("mfa"):
            add(Finding("CLD-004", "critical" if admin else "high", u["name"], "Console user without MFA", True,
                        auto_fix=False))
        for k in u.get("access_keys", []):
            if k["age_days"] > KEY_MAX_AGE:
                add(Finding("CLD-005", "medium", f"{u['name']}/{k['id']}",
                            f"Access key older than {KEY_MAX_AGE} days", auto_fix=False))
        if admin:
            add(Finding("CLD-006", "high", u["name"], "AdministratorAccess attached directly to a user",
                        auto_fix=False))
    for db in inv.get("db_instances", []):
        data, tags = db.get("tags", {}).get("data", "internal"), db.get("tags", {})
        if db.get("public"):
            add(Finding("CLD-007", "critical", db["id"], "Database is publicly accessible", True, data), tags)
        if not db.get("encrypted"):
            add(Finding("CLD-008", "high", db["id"], "Database storage not encrypted", bool(db.get("public")),
                        data, auto_fix=False), tags)
        if db.get("backup_retention_days", 0) < 1:
            add(Finding("CLD-009", "medium", db["id"], "Database backups disabled", data=data), tags)
    ct = inv.get("cloudtrail") or {}
    if not ct.get("enabled") or not ct.get("multi_region") or not ct.get("log_validation"):
        add(Finding("CLD-010", "medium" if ct.get("enabled") else "critical", ct.get("name", "cloudtrail"),
                    "CloudTrail not enabled in all regions with log file validation"))
    return prioritise(found), suppressed


def prioritise(findings):
    return sorted(findings, key=lambda f: (-f.score, f.check_id, f.resource))


FIX_TEXT = {
    "CLD-001": "aws s3api put-public-access-block --bucket {r} --public-access-block-configuration "
               "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
    "CLD-002": "aws s3api put-bucket-encryption --bucket {r} --server-side-encryption-configuration '<SSE-KMS>'",
    "CLD-003": "aws ec2 revoke-security-group-ingress --group-id {sg} --protocol tcp --port {port} --cidr 0.0.0.0/0",
    "CLD-004": "Require MFA for {r}: enrol a device, then deny actions without MFA (manual step for the user)",
    "CLD-005": "Rotate {r}: create a new key, update the consumer, deactivate and delete the old key (manual)",
    "CLD-006": "Move {r} to a role/group with least-privilege policies; detach AdministratorAccess (manual review)",
    "CLD-007": "aws rds modify-db-instance --db-instance-identifier {r} --no-publicly-accessible --apply-immediately",
    "CLD-008": "Encrypt {r}: snapshot, copy the snapshot with KMS, restore, cut over (manual, needs downtime)",
    "CLD-009": "aws rds modify-db-instance --db-instance-identifier {r} --backup-retention-period 7",
    "CLD-010": "aws cloudtrail update-trail --name {r} --is-multi-region-trail --enable-log-file-validation",
}


def plan_fix(f: Finding) -> dict:
    sg, _, port = f.resource.partition(":")
    return {"check_id": f.check_id, "resource": f.resource, "auto": f.auto_fix,
            "command": FIX_TEXT[f.check_id].format(r=f.resource, sg=sg, port=port)}


def _patch(inv: dict, f: Finding) -> None:
    by = lambda items, key, val: next(x for x in items if x[key] == val)  # noqa: E731
    if f.check_id == "CLD-001":
        b = by(inv["s3_buckets"], "name", f.resource); b["block_public_access"] = True; b["public"] = False
    elif f.check_id == "CLD-002":
        by(inv["s3_buckets"], "name", f.resource)["encryption"] = "aws:kms"
    elif f.check_id == "CLD-003":
        sg_id, _, port = f.resource.partition(":")
        sg = by(inv["security_groups"], "id", sg_id)
        sg["ingress"] = [r for r in sg["ingress"] if not (r["cidr"] in WORLD and r["port"] == int(port))]
    elif f.check_id == "CLD-007":
        by(inv["db_instances"], "id", f.resource)["public"] = False
    elif f.check_id == "CLD-009":
        by(inv["db_instances"], "id", f.resource)["backup_retention_days"] = 7
    elif f.check_id == "CLD-010":
        inv["cloudtrail"].update(enabled=True, multi_region=True, log_validation=True)


def apply_fixes(inv: dict, findings, dry_run: bool = True):
    """Return (inventory, plan). dry_run=True: inventory is an untouched copy. Never mutates `inv`."""
    plan = [plan_fix(f) for f in findings]
    new = copy.deepcopy(inv)
    if not dry_run:
        for f in findings:
            if f.auto_fix:
                _patch(new, f)
    return new, plan


def render_md(account: str, findings, suppressed) -> str:
    lines = [f"# Cloud misconfiguration report: account {account}", "",
             f"{len(findings)} findings, {len(suppressed)} suppressed (accepted risk)", "",
             "| # | Score | Severity | Check | Resource | Title | Auto-fix |", "|---|---|---|---|---|---|---|"]
    for i, f in enumerate(findings, 1):
        lines.append(f"| {i} | {f.score} | {f.severity.upper()} | {f.check_id} | {f.resource} | {f.title} | "
                     f"{'yes' if f.auto_fix else 'manual'} |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Scan a cloud inventory JSON for misconfigurations")
    p.add_argument("inventory")
    p.add_argument("--apply", action="store_true", help="apply auto-fixes to a COPY and re-scan")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    inv = json.loads(Path(a.inventory).read_text(encoding="utf-8"))
    findings, suppressed = scan(inv)
    new, plan = apply_fixes(inv, findings, dry_run=not a.apply)
    if a.json:
        out = {"findings": [asdict(f) for f in findings], "suppressed": [asdict(f) for f in suppressed],
               "plan": plan}
        if a.apply:
            out["after"] = [asdict(f) for f in scan(new)[0]]
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
    else:
        sys.stdout.write(render_md(inv.get("account_id", "?"), findings, suppressed))
        sys.stdout.write("\n## Fix plan (dry run)\n\n" if not a.apply else "\n## Fixes applied to a copy\n\n")
        sys.stdout.writelines(f"- `{s['check_id']}` {s['command']}\n" for s in plan)
        if a.apply:
            sys.stdout.write(f"\nRe-scan after fixes: {len(scan(new)[0])} findings remain (manual items).\n")
    return 1 if any(f.severity in ("critical", "high") for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
