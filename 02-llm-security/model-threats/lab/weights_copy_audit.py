"""Part L: audit every copy of a model's weights (protecting model weights at rest).

The question an auditor, a CISO or a RAND-style security review asks is not "is the
production bucket locked?" but "where are ALL the copies, and is every one of them
controlled?". Weights leak from the copy nobody remembers: a training checkpoint, an
evaluation cluster's scratch disk, a quantised file on a laptop, an adapter shared in
a "temporary" public bucket, a backup with weaker settings.

Input: a FAKE storage inventory (what a storage scan or a cloud inventory export would
give you) plus the model registry (what the organisation *thinks* exists).

    {
      "as_of": "2026-12-01",
      "registry": [{"artifact_id", "sha256", "kind", "tier", "approved_stores": [...]}],
      "stores":   {name: {"kind", "public", "encryption", "key_location",
                          "data_access_logging", "egress_monitoring",
                          "export_approvals_required", "readers": [{"principal", "type", "role"}]}},
      "objects":  [{"path", "store", "sha256", "kind", "derived_from", "last_accessed", "purpose"}]
    }

Rules (one finding per problem, so the report reads like an audit worksheet):

    WCA001 critical  store holding weights is public
    WCA002 high      store or device holding weights is not encrypted at rest
    WCA003 high/med  key not in a KMS/HSM (high) / provider-managed key for an SL3+ artefact (medium)
    WCA004 high      no data-plane access logging: nobody can prove who read the files
    WCA005 high/med  unmanaged copy: registered hash outside its approved stores (high), or an
                     unregistered derivative (checkpoint, quantised file, adapter) (high), or a
                     model file with no lineage at all (medium)
    WCA006 high      one person can export/copy/delete SL3+ weights (no two-person control)
    WCA007 medium    too many humans with direct read on stored weights
    WCA008 medium    a person who only needs answers has the files: give the serving interface
    WCA009 medium    no egress monitoring where weights sit
    WCA010 low       stale working copy (eval/scratch/training) past its retention: delete, record it

Standard library only, offline, deterministic. Every name, hash and principal is FAKE;
hashes are built at runtime from labels so nothing looks like a real digest.
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import date

MODEL_KINDS = {"weights", "checkpoint", "quantised", "adapter", "backup"}
GOOD_KEY_LOCATIONS = {"hsm", "kms"}
WORKING_PURPOSES = {"eval", "scratch", "training"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SERVING_ONLY_ROLES = {"analyst", "app-developer", "evaluator", "support"}


def fake_digest(label: str) -> str:
    """A FAKE, obviously-derived SHA-256 so fixtures never carry real-looking digests."""
    return hashlib.sha256(("lab-weights:" + label).encode()).hexdigest()


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    where: str
    detail: str

    def line(self) -> str:
        return f"{self.rule} {self.severity:<8} {self.where:<46} {self.detail}"


def _tier_rank(tier: str) -> int:
    return int(tier[2:]) if tier.upper().startswith("SL") and tier[2:].isdigit() else 0


def _registry(inv: dict) -> dict[str, dict]:
    return {r["sha256"]: r for r in inv["registry"]}


def _by_id(inv: dict) -> dict[str, dict]:
    return {r["artifact_id"]: r for r in inv["registry"]}


def _days(a: str, b: str) -> int:
    return (date.fromisoformat(b) - date.fromisoformat(a)).days


def copy_map(inv: dict) -> dict[str, list[dict]]:
    """Every copy we can attribute to a registered artefact: by hash, or by declared lineage.

    This is the "inventory every copy" evidence: one row per place the model lives.
    """
    reg, ids = _registry(inv), _by_id(inv)
    out: dict[str, list[dict]] = {r["artifact_id"]: [] for r in inv["registry"]}
    for o in inv["objects"]:
        if o["sha256"] in reg:
            aid, how = reg[o["sha256"]]["artifact_id"], "same hash"
        elif o.get("derived_from") in ids:
            aid, how = o["derived_from"], f"derived ({o['kind']})"
        else:
            continue
        out[aid].append({"path": o["path"], "store": o["store"], "how": how})
    return out


def _store_tier(inv: dict, store: str) -> int:
    """Highest security level of any registered artefact (or derivative) kept in this store."""
    reg, ids = _registry(inv), _by_id(inv)
    best = 0
    for o in inv["objects"]:
        if o["store"] != store:
            continue
        art = reg.get(o["sha256"]) or ids.get(o.get("derived_from", ""))
        if art:
            best = max(best, _tier_rank(art["tier"]))
    return best


def audit(inv: dict, max_humans: int = 3, stale_days: int = 90) -> list[Finding]:
    reg, ids = _registry(inv), _by_id(inv)
    stores = inv["stores"]
    findings: list[Finding] = []
    holding = sorted({o["store"] for o in inv["objects"] if o["kind"] in MODEL_KINDS})

    for name in holding:
        s = stores[name]
        tier = _store_tier(inv, name)
        if s.get("public"):
            findings.append(Finding("WCA001", "critical", name,
                                    "public access on a store holding weights (public reads may not even be logged)"))
        if s.get("encryption", "none") == "none":
            findings.append(Finding("WCA002", "high", name, "no encryption at rest"))
        elif s.get("key_location") not in GOOD_KEY_LOCATIONS:
            findings.append(Finding("WCA003", "high", name,
                                    f"encryption key kept in '{s.get('key_location')}', not a KMS/HSM"))
        elif tier >= 3 and s.get("encryption") == "provider-managed":
            findings.append(Finding("WCA003", "medium", name,
                                    "SL3+ weights under a provider-managed key: use a customer-managed key in KMS/HSM"))
        if not s.get("data_access_logging"):
            findings.append(Finding("WCA004", "high", name, "no data-plane access logging (reads are invisible)"))
        if tier >= 3 and s.get("export_approvals_required", 0) < 2:
            findings.append(Finding("WCA006", "high", name,
                                    f"export/copy/delete needs {s.get('export_approvals_required', 0)} approval(s); "
                                    "SL3+ needs two-person control"))
        humans = [r for r in s.get("readers", []) if r["type"] == "human"]
        if len(humans) > max_humans:
            findings.append(Finding("WCA007", "medium", name,
                                    f"{len(humans)} people have direct read (limit {max_humans})"))
        for r in humans:
            if r.get("role") in SERVING_ONLY_ROLES:
                findings.append(Finding("WCA008", "medium", name,
                                        f"{r['principal']} ({r['role']}) reads the files; give the serving endpoint instead"))
        if not s.get("egress_monitoring"):
            findings.append(Finding("WCA009", "medium", name, "no egress monitoring where weights are stored"))

    for o in inv["objects"]:
        if o["kind"] not in MODEL_KINDS:
            continue
        where = f"{o['store']}:{o['path']}"
        art = reg.get(o["sha256"])
        if art:
            if o["store"] not in art["approved_stores"]:
                findings.append(Finding("WCA005", "high", where,
                                        f"copy of {art['artifact_id']} outside its approved stores"))
        elif o.get("derived_from") in ids:
            findings.append(Finding("WCA005", "high", where,
                                    f"unregistered {o['kind']} derived from {o['derived_from']}: register it or delete it"))
        else:
            findings.append(Finding("WCA005", "medium", where, "model file with no registry entry and no lineage"))
        if o.get("purpose") in WORKING_PURPOSES and _days(o["last_accessed"], inv["as_of"]) > stale_days:
            findings.append(Finding("WCA010", "low", where,
                                    f"{o['purpose']} copy untouched for {_days(o['last_accessed'], inv['as_of'])} days: "
                                    "delete and record the deletion"))

    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.rule, f.where))


def summary(findings: list[Finding]) -> dict[str, int]:
    out = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        out[f.severity] += 1
    return out


def unrecorded_deletions(before: dict, after: dict) -> list[str]:
    """Checking a colleague's clean-up: every copy that vanished needs a deletion record.

    A copy that is simply missing from the next scan may have been deleted, moved or copied
    somewhere the scan does not reach. Only a record (what, how, who approved) closes it.
    """
    now = {f"{o['store']}:{o['path']}" for o in after["objects"]}
    recorded = {d["path"] for d in after.get("deletion_records", []) if d.get("approved_by", 0) >= 2}
    gone = [f"{o['store']}:{o['path']}" for o in before["objects"] if o["kind"] in MODEL_KINDS]
    return sorted(p for p in gone if p not in now and p not in recorded)


def load_inventory(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


# --------------------------------------------------------------------------- FAKE fixtures
def _store(kind, public=False, encryption="cmk", key_location="hsm", logging=True, egress=True,
           approvals=2, readers=None) -> dict:
    return {"kind": kind, "public": public, "encryption": encryption, "key_location": key_location,
            "data_access_logging": logging, "egress_monitoring": egress,
            "export_approvals_required": approvals, "readers": readers or []}


def _reader(principal: str, rtype: str, role: str) -> dict:
    return {"principal": principal, "type": rtype, "role": role}


def as_found_inventory() -> dict:
    """What the storage scan found at ACME for `mailguard-7b`. Several things are wrong."""
    v3 = fake_digest("mailguard-7b-v3")
    team = [_reader(f"mle{i}@acme.example", "human", "ml-engineer") for i in range(1, 7)]
    return {
        "as_of": "2026-12-01",
        "registry": [
            {"artifact_id": "mailguard-7b-v3", "sha256": v3, "kind": "weights", "tier": "SL3",
             "approved_stores": ["models-prod", "models-backup"]},
        ],
        "stores": {
            "models-prod": _store("object-storage", readers=[
                _reader("svc-serving", "service", "serving"),
                _reader("alice@acme.example", "human", "ml-lead"),
                _reader("bob@acme.example", "human", "analyst"),
            ]),
            "models-backup": _store("backup-vault", encryption="provider-managed", key_location="kms",
                                    logging=False, readers=[_reader("svc-backup", "service", "backup")]),
            "train-checkpoints": _store("object-storage", approvals=1, readers=team),
            "eval-scratch": _store("cluster-disk", egress=False, readers=[_reader("svc-eval", "service", "eval")]),
            "laptop-dev-042": _store("endpoint", encryption="none", key_location="none", logging=False,
                                     egress=False, approvals=0,
                                     readers=[_reader("dev042@acme.example", "human", "ml-engineer")]),
            "share-demo": _store("object-storage", public=True, encryption="provider-managed",
                                 key_location="kms", logging=False, approvals=0),
        },
        "objects": [
            {"path": "mailguard-7b/v3/model.safetensors", "store": "models-prod", "sha256": v3,
             "kind": "weights", "purpose": "serving", "last_accessed": "2026-11-30"},
            {"path": "mailguard-7b/v3/model.safetensors", "store": "models-backup", "sha256": v3,
             "kind": "backup", "purpose": "backup", "last_accessed": "2026-11-01"},
            {"path": "runs/r-118/step-90000.ckpt", "store": "train-checkpoints",
             "sha256": fake_digest("ckpt-90000"), "kind": "checkpoint", "derived_from": "mailguard-7b-v3",
             "purpose": "training", "last_accessed": "2026-11-20"},
            {"path": "tmp/mg7b.safetensors", "store": "eval-scratch", "sha256": v3,
             "kind": "weights", "purpose": "eval", "last_accessed": "2026-05-10"},
            {"path": "Downloads/mailguard-7b-q4.gguf", "store": "laptop-dev-042",
             "sha256": fake_digest("q4-gguf"), "kind": "quantised", "derived_from": "mailguard-7b-v3",
             "purpose": "scratch", "last_accessed": "2026-11-28"},
            {"path": "demo/mailguard-lora.safetensors", "store": "share-demo",
             "sha256": fake_digest("lora-demo"), "kind": "adapter", "derived_from": "mailguard-7b-v3",
             "purpose": "demo", "last_accessed": "2026-10-02"},
            {"path": "misc/old-model.bin", "store": "eval-scratch", "sha256": fake_digest("mystery"),
             "kind": "weights", "purpose": "eval", "last_accessed": "2026-11-25"},
        ],
    }


def hardened_inventory() -> dict:
    """The same estate after remediation: copies deleted (with a record) or registered and controlled."""
    inv = as_found_inventory()
    v3 = fake_digest("mailguard-7b-v3")
    inv["registry"] += [
        {"artifact_id": "mailguard-7b-v3-ckpt-90000", "sha256": fake_digest("ckpt-90000"), "kind": "checkpoint",
         "tier": "SL3", "approved_stores": ["train-checkpoints"]},
        {"artifact_id": "mailguard-7b-v3-q4", "sha256": fake_digest("q4-gguf"), "kind": "quantised",
         "tier": "SL3", "approved_stores": ["models-prod"]},
    ]
    s = inv["stores"]
    s["models-prod"]["readers"] = [_reader("svc-serving", "service", "serving"),
                                   _reader("alice@acme.example", "human", "ml-lead")]
    s["models-backup"].update(encryption="cmk", key_location="hsm", data_access_logging=True)
    s["train-checkpoints"].update(export_approvals_required=2,
                                  readers=[_reader("svc-train", "service", "training"),
                                           _reader("alice@acme.example", "human", "ml-lead")])
    for gone in ("eval-scratch", "laptop-dev-042", "share-demo"):
        del s[gone]
    inv["objects"] = [
        {"path": "mailguard-7b/v3/model.safetensors", "store": "models-prod", "sha256": v3,
         "kind": "weights", "purpose": "serving", "last_accessed": "2026-11-30"},
        {"path": "mailguard-7b/v3/model.safetensors", "store": "models-backup", "sha256": v3,
         "kind": "backup", "purpose": "backup", "last_accessed": "2026-11-01"},
        {"path": "mailguard-7b/v3/model-q4.gguf", "store": "models-prod", "sha256": fake_digest("q4-gguf"),
         "kind": "quantised", "purpose": "serving", "last_accessed": "2026-11-30"},
        {"path": "runs/r-118/step-90000.ckpt", "store": "train-checkpoints",
         "sha256": fake_digest("ckpt-90000"), "kind": "checkpoint", "purpose": "training",
         "last_accessed": "2026-11-20"},
    ]
    inv["deletion_records"] = [
        {"path": "eval-scratch:tmp/mg7b.safetensors", "method": "crypto-erase + volume destroy", "approved_by": 2},
        {"path": "laptop-dev-042:Downloads/mailguard-7b-q4.gguf", "method": "wipe + device re-image", "approved_by": 2},
        {"path": "share-demo:demo/mailguard-lora.safetensors", "method": "object delete + bucket removed", "approved_by": 2},
        {"path": "eval-scratch:misc/old-model.bin", "method": "identified, archived to quarantine, then deleted",
         "approved_by": 2},
    ]
    return inv


def main() -> None:
    print("L. Model weights at rest: every copy of mailguard-7b (FAKE storage inventory)")
    inv = as_found_inventory()
    print("   copies attributed to registered artefacts:")
    for aid, rows in copy_map(inv).items():
        for r in rows:
            print(f"     {aid:<16} {r['store']:<18} {r['path']:<36} {r['how']}")
    found = audit(inv)
    print(f"   as found: {len(found)} findings {summary(found)}")
    for f in found:
        print("     " + f.line())
    hard = audit(hardened_inventory())
    print(f"   after remediation: {len(hard)} findings {summary(hard)}")


if __name__ == "__main__":
    main()
