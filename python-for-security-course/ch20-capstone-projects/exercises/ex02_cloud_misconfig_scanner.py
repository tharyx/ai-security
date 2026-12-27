"""Capstone 2 (starter): cloud misconfiguration scanner with prioritised findings and dry-run fixes.

Reads a FAKE inventory (the shape of what boto3 describe/list calls return, simplified),
runs CSPM-style checks, scores and sorts the findings, and plans fixes. Fixes are DRY-RUN by
default: they return a plan and a patched COPY of the inventory; nothing is ever changed in place.

    python exercises/ex02_cloud_misconfig_scanner.py data/cloud_inventory.json
    python exercises/ex02_cloud_misconfig_scanner.py data/cloud_inventory.json --apply   # patched copy + re-scan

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
    # TODO: True if check_id appears in tags["security:accepted-risk"]
    raise NotImplementedError("TODO ex02: _tags_accept")


def scan(inv: dict):
    """Return (findings, suppressed). Suppressed = accepted-risk tag names the check ID."""
    # TODO: write add(f, tags): score = WEIGHT[sev] * (1.5 if internet_facing else 1) + (15 if data == "pii" else 0), rounded to 1 place
    # TODO: then put it in suppressed if _tags_accept(tags, check_id), else in found
    # TODO: checks CLD-001..CLD-010: see the table in the README brief (severity, which flags, auto_fix False for 004/005/006/008)
    # TODO: return prioritise(found), suppressed
    raise NotImplementedError("TODO ex02: scan")


def prioritise(findings):
    # TODO: sorted by (-score, check_id, resource)
    raise NotImplementedError("TODO ex02: prioritise")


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
    # TODO: sg, _, port = f.resource.partition(":")
    # TODO: return {"check_id", "resource", "auto": f.auto_fix, "command": FIX_TEXT[check].format(r=..., sg=..., port=...)}
    raise NotImplementedError("TODO ex02: plan_fix")


def _patch(inv: dict, f: Finding) -> None:
    # TODO: change ONE resource in the (already copied) inventory: CLD-001 block public access, 002 encryption, 003 drop only the world rule for that port
    # TODO: 007 public False, 009 backups 7 days, 010 trail enabled + multi-region + validation
    raise NotImplementedError("TODO ex02: _patch")


def apply_fixes(inv: dict, findings, dry_run: bool = True):
    """Return (inventory, plan). dry_run=True: inventory is an untouched copy. Never mutates `inv`."""
    # TODO: plan = [plan_fix(f) ...]; new = copy.deepcopy(inv)
    # TODO: if not dry_run: _patch(new, f) for each auto_fix finding
    # TODO: return new, plan   (never touch inv itself)
    raise NotImplementedError("TODO ex02: apply_fixes")


def render_md(account: str, findings, suppressed) -> str:
    # TODO: title with the account, a count line "N findings, M suppressed (accepted risk)", then a table 
    # TODO:  # 
    # TODO:  Score 
    # TODO:  Severity 
    # TODO:  Check 
    # TODO:  Resource 
    # TODO:  Title 
    # TODO:  Auto-fix 
    raise NotImplementedError("TODO ex02: render_md")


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
