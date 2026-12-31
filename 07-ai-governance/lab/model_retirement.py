"""Model retirement: take an AI model out of service and prove that every copy and every way
in is really gone.

Two parts:

1. ``retire_model()`` works on the approval registry from ``model_approval.py``. It marks every
   approval of one model for one system as RETIRED, so ``can_deploy`` refuses it from then on,
   and returns the decommissioning checklist for the people doing the work.

2. ``audit_retirement()`` checks a retirement plan (JSON) the way an auditor or a security
   reviewer would: is every copy found by the hash scan in the plan, is each copy disposed of
   with a method strong enough for its data class, are keys, identities, endpoints and DNS
   records really gone, is there a verification record by someone other than the person who did
   the work, and did the right people sign off.

Finding codes
    RET-01  a copy found by the storage hash scan is missing from the plan (unmanaged copy)
    RET-02  plan item with no valid disposition
    RET-03  disposal method too weak for the data class, or impossible for the storage type
    RET-04  crypto-erase claimed but it cannot work (key shared, key not scheduled for
            deletion, or the data was not encrypted with that key from the start)
    RET-05  an access path is still live (API key, non-human identity, endpoint, DNS record,
            firewall rule, KMS grant)
    RET-06  no verification record, or the verifier is the person who did the work
    RET-07  archived or retained copy with no retention end date / legal-hold reference
    RET-08  vendor-side copy with no written deletion confirmation
    RET-09  a required sign-off role is missing
    RET-10  the model is still approved in the registry (it could be deployed again)

Methods follow NIST SP 800-88 Rev. 2 vocabulary: clear, purge, destroy, and cryptographic erase
(a purge technique). ``logical_delete`` is an ordinary delete call: fine for public data,
not enough for confidential or restricted data.

Educational lab with FAKE data. Run from the repository root:

    python 07-ai-governance/lab/model_retirement.py 07-ai-governance/lab/fixtures/retirement_plan_vulnerable.json
    python 07-ai-governance/lab/model_retirement.py 07-ai-governance/lab/fixtures/retirement_plan_governed.json
"""

import argparse
import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

DATA_COPY_KINDS = {
    "weights", "adapter", "quantised", "checkpoint", "distilled", "merged", "container_image",
    "vector_index", "vector_snapshot", "cache", "prompt_log", "eval_set", "training_data",
    "agent_memory", "backup", "laptop_copy", "notebook_output", "registry_entry", "vendor_copy",
}
ACCESS_KINDS = {"api_key", "non_human_identity", "endpoint", "dns_record", "firewall_rule", "kms_grant"}
DISPOSITIONS = {"delete", "archive", "retain_legal_hold", "transfer"}
ACCESS_DONE = {"revoked", "removed", "disabled"}
METHOD_STRENGTH = {"logical_delete": 0, "clear": 1, "purge": 2, "crypto_erase": 2, "destroy": 3}
MIN_METHOD = {"public": 0, "internal": 1, "confidential": 2, "restricted": 2}
KEY_GONE = {"pending_deletion", "destroyed"}
BASE_SIGNOFF = {"system_owner", "security"}

CHECKLIST = [
    "Tell users and owners the retirement date and what replaces the model",
    "Freeze changes; preserve evidence and records you must keep (decision logs, approvals)",
    "Run a hash scan of every store and list EVERY copy: weights, adapters, quantised variants, "
    "checkpoints, derived models, images, vector indexes and snapshots, caches, prompt logs, "
    "eval and training sets, agent memory, backups, laptops, vendor-side copies",
    "Choose a disposition per copy: delete, archive (with an end date), legal hold, transfer",
    "Revoke the ways in first: API keys, non-human identities, KMS grants, endpoints, DNS, firewall rules",
    "Dispose of each copy with a method that fits its data class (NIST SP 800-88 Rev. 2: "
    "clear, purge, destroy; crypto-erase for cloud storage)",
    "Verify (the step completed) and validate (good enough for this data), by a second person",
    "Get written deletion confirmation for vendor-side copies",
    "Sign off: system owner, security, and privacy when personal data was involved",
    "Update the AI inventory to 'retired', close or transfer risk entries, set alerts on any later use",
]


@dataclass
class RetirementResult:
    retired_request_ids: list
    checklist: list = field(default_factory=lambda: list(CHECKLIST))


def retire_model(registry: list, system_id: str, model: str, on: date) -> RetirementResult:
    """Remove the approvals of ``model`` for ``system_id``; ``can_deploy`` will then refuse it.

    The approval records are kept (history is evidence); only their decision and expiry change.
    """
    retired = []
    for rec in registry:
        if rec.system_id == system_id and rec.model == model and rec.decision == "APPROVED":
            rec.decision = "RETIRED"
            rec.valid_until = on
            retired.append(rec.request_id)
    return RetirementResult(retired)


def still_approved(registry: list, system_id: str, model: str) -> bool:
    return any(r.system_id == system_id and r.model == model and r.decision == "APPROVED" for r in registry)


def _parse_date(value):
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        return None


def audit_retirement(plan: dict, registry: list | None = None) -> list:
    """Return findings as (code, item_id, message). No findings means the retirement can close."""
    findings = []
    add = lambda code, item, msg: findings.append((code, item, msg))  # noqa: E731
    data_class = plan.get("data_class", "restricted")  # unknown class: treat as the strictest
    items = plan.get("items", [])
    planned_hashes = {i.get("sha256") for i in items if i.get("sha256")}
    planned_locations = {i.get("location") for i in items}

    for found in plan.get("hash_scan", []):
        if found.get("sha256") not in planned_hashes or found.get("location") not in planned_locations:
            add("RET-01", "hash-scan", f"unmanaged copy, not in the plan: {found.get('location', '?')}")

    for it in items:
        iid, kind = it.get("id", "?"), it.get("kind")
        if kind in ACCESS_KINDS:
            if it.get("status") not in ACCESS_DONE:
                add("RET-05", iid, f"{kind} '{it.get('location')}' is still {it.get('status', 'live')}")
            if kind == "dns_record" and it.get("status") == "disabled":
                add("RET-05", iid, "DNS record disabled at the target but the name still points there (dangling DNS)")
        elif kind in DATA_COPY_KINDS:
            disp = it.get("disposition")
            if disp not in DISPOSITIONS:
                add("RET-02", iid, f"no valid disposition for {kind} at {it.get('location')}")
            elif disp == "delete":
                method = it.get("method", "logical_delete")
                if METHOD_STRENGTH.get(method, -1) < MIN_METHOD.get(data_class, 2):
                    add("RET-03", iid, f"'{method}' is too weak for {data_class} data (purge, crypto-erase or destroy)")
                if method == "destroy" and it.get("storage") == "cloud":
                    add("RET-03", iid, "destroy is not possible for logical (cloud) storage; use crypto-erase")
                if method == "crypto_erase":
                    key = plan.get("keys", {}).get(it.get("key_id"), {})
                    if not key:
                        add("RET-04", iid, "crypto-erase names no known key")
                    else:
                        if key.get("state") not in KEY_GONE:
                            add("RET-04", iid, f"key {it.get('key_id')} is '{key.get('state')}', not scheduled for deletion")
                        if len(key.get("protects", [])) > 1:
                            add("RET-04", iid, f"key {it.get('key_id')} also protects other data sets: deleting it is not possible")
                        if not key.get("encrypted_from_start", False):
                            add("RET-04", iid, "data was not encrypted with this key from the start; plaintext copies may exist")
            elif disp == "archive" and not _parse_date(it.get("retain_until")):
                add("RET-07", iid, "archived copy has no retention end date")
            elif disp == "retain_legal_hold" and not it.get("legal_hold_ref"):
                add("RET-07", iid, "copy kept for legal hold with no hold reference")
            if kind == "vendor_copy" and disp == "delete" and not it.get("vendor_confirmation"):
                add("RET-08", iid, "vendor-side copy has no written deletion confirmation")
        else:
            add("RET-02", iid, f"unknown item kind '{kind}'")

        if kind in ACCESS_KINDS or it.get("disposition") in {"delete", "transfer"}:
            done_by, checked_by = it.get("done_by"), it.get("verified_by")
            if not checked_by or not _parse_date(it.get("verified_on")) or not it.get("evidence"):
                add("RET-06", iid, "no verification record (who checked, when, what evidence)")
            elif done_by and checked_by == done_by:
                add("RET-06", iid, f"'{checked_by}' verified their own work")

    required = set(BASE_SIGNOFF) | ({"privacy"} if plan.get("personal_data") else set())
    signed = {s.get("role") for s in plan.get("signoff", []) if s.get("name") and _parse_date(s.get("date"))}
    missing = required - signed
    if missing:
        add("RET-09", "signoff", f"missing sign-off from: {', '.join(sorted(missing))}")

    if registry is not None and still_approved(registry, plan.get("system_id"), plan.get("model")):
        add("RET-10", "registry", f"{plan.get('model')} is still approved for {plan.get('system_id')}")
    return findings


def naive_retirement_done(plan: dict) -> bool:
    """The common shortcut: 'we turned the endpoint off, so the model is retired'."""
    return any(i.get("kind") == "endpoint" and i.get("status") in ACCESS_DONE for i in plan.get("items", []))


def load_plan(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main() -> None:
    p = argparse.ArgumentParser(description="Audit an AI model retirement plan.")
    p.add_argument("plan", help="retirement plan JSON")
    args = p.parse_args()
    plan = load_plan(args.plan)
    findings = audit_retirement(plan)
    print(f"Retirement of {plan.get('model')} {plan.get('version')} for {plan.get('system_id')} "
          f"({plan.get('data_class')} data, personal data: {plan.get('personal_data')})")
    print(f"naive view (endpoint off = retired): {'DONE' if naive_retirement_done(plan) else 'NOT DONE'}")
    print(f"audit: {'CLOSED' if not findings else 'OPEN'} - {len(findings)} finding(s)")
    for code, item, msg in findings:
        print(f"  {code}  {item:<10} {msg}")


if __name__ == "__main__":
    main()
