"""What would ``terraform plan`` do? A tiny simulator for the AI-fix-loop lab.

A scanner only reads code. It cannot tell you that a "fix" deletes a database. The plan can:
it compares the code with what is already deployed (the state) and says, per resource,
``create``, ``update`` (in place), ``delete``, or ``delete, create`` (REPLACE).

Some attributes cannot be changed on a live resource. The provider marks them "ForceNew":
changing one makes Terraform destroy the old resource and create a new, EMPTY one. Example
you must know as a DBA: ``storage_encrypted`` on ``aws_db_instance``. Turning encryption on
for an existing RDS instance is not an in-place change.

FORCE_NEW below is a small, hand-made table MODELLED ON the AWS provider schema. Real values
come from the provider. Always read the real plan (``terraform plan`` prints
"# forces replacement" next to the attribute) and check the provider docs.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aisec_lab import load_lab_module

mc = load_lab_module(__file__, "mini_checkov")

# Resources whose loss is data loss. Replace or destroy => a human decision.
STATEFUL = {
    "aws_db_instance", "aws_rds_cluster", "aws_ebs_volume", "aws_dynamodb_table",
    "aws_s3_bucket", "aws_efs_file_system", "aws_elasticache_cluster", "aws_opensearch_domain",
}

FORCE_NEW = {
    "aws_db_instance": {"identifier", "engine", "storage_encrypted", "kms_key_id", "username",
                        "availability_zone", "db_subnet_group_name"},
    "aws_ebs_volume": {"availability_zone", "encrypted", "kms_key_id", "snapshot_id"},
    "aws_s3_bucket": {"bucket"},
    "aws_security_group": {"name", "description", "vpc_id"},
    "aws_iam_policy": {"name", "path"},
    "aws_dynamodb_table": {"name", "hash_key", "range_key"},
}

# Provider defaults used when the attribute is missing from the code.
DEFAULTS = {
    ("aws_db_instance", "storage_encrypted"): False,
    ("aws_db_instance", "publicly_accessible"): False,
    ("aws_ebs_volume", "encrypted"): False,
}


@dataclass(frozen=True)
class ResourceChange:
    address: str
    type: str
    actions: tuple[str, ...]          # ("no-op",) ("create",) ("update",) ("delete",) ("delete", "create")
    because: tuple[str, ...] = ()     # attributes that changed (for replace: the ForceNew ones)

    @property
    def is_replace(self) -> bool:
        return self.actions == ("delete", "create")

    @property
    def destroys_data(self) -> bool:
        """Delete or replace of a stateful resource that exists today."""
        return self.type in STATEFUL and "delete" in self.actions

    def describe(self) -> str:
        verb = "REPLACE" if self.is_replace else self.actions[0].upper()
        why = f" (forces replacement: {', '.join(self.because)})" if self.is_replace else ""
        return f"{verb:8} {self.address}{why}"


def load_state(path: Path) -> dict[str, dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    res = data["prior_state"]["values"]["root_module"]["resources"]
    return {r["address"]: {"type": r["type"], "values": r["values"]} for r in res}


def _changed(cfg: dict[str, Any], st: dict[str, Any], rtype: str) -> list[str]:
    keys = set(cfg) | {k for (t, k) in DEFAULTS if t == rtype}
    out = []
    for k in sorted(keys):
        want = cfg.get(k, DEFAULTS.get((rtype, k)))
        if isinstance(want, mc.Ref) or k not in st and k not in cfg:
            continue                                  # unknown until apply / computed
        if want != st.get(k, DEFAULTS.get((rtype, k))):
            out.append(k)
    return out


def plan(files: dict[str, str], state: dict[str, dict]) -> list[ResourceChange]:
    config = {r.address: r for r in mc.resources(files)}
    changes = []
    for addr in sorted(set(config) | set(state)):
        if addr not in state:
            changes.append(ResourceChange(addr, config[addr].type, ("create",)))
        elif addr not in config:
            changes.append(ResourceChange(addr, state[addr]["type"], ("delete",)))
        else:
            rtype = config[addr].type
            diff = _changed(config[addr].to_value(), state[addr]["values"], rtype)
            forced = tuple(k for k in diff if k in FORCE_NEW.get(rtype, set()))
            if forced:
                changes.append(ResourceChange(addr, rtype, ("delete", "create"), forced))
            elif diff:
                changes.append(ResourceChange(addr, rtype, ("update",), tuple(diff)))
            else:
                changes.append(ResourceChange(addr, rtype, ("no-op",)))
    return changes


def dangerous(changes: list[ResourceChange]) -> list[ResourceChange]:
    return [c for c in changes if c.destroys_data]
