"""Part C demo: naive purge vs a purge you can prove, on the same fake AI help-desk app.

Run from the repository root:
    python 02-llm-security/data-leakage/lab/demo_retention.py
"""

import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aisec_lab import make_canary  # noqa: E402

import retention_policy as rp  # noqa: E402


def show_findings(title, findings):
    print(f"\n{title}: {len(findings)} findings")
    for f in findings:
        print(f"  {f.code:<24} {f.where:<26} {f.detail}")


def main():
    canary = make_canary("ACCT")
    policy = rp.default_policy()
    now = rp.PURGE_DAY
    print(f"purge run at {now.isoformat()} (policy: prompts, files, outputs, embeddings 30d; "
          "traces 90d hash-only; evals 365d)")

    before = rp.build_demo_estate(canary)
    show_findings("checker BEFORE any purge", rp.check_policy(before, policy, now))

    print("\n--- naive purge (main table only)")
    naive = rp.build_demo_estate(canary)
    deleted = rp.naive_purge(naive, policy, now)
    print(f"deleted from app_db: {', '.join(deleted)}")
    print(f"canary still in live stores: {naive.locations_of(canary)}")
    print(f"held item p-003 still there: {naive.is_live('p-003')}")
    show_findings("checker after naive purge", rp.check_policy(naive, policy, now))
    restored = rp.naive_restore(naive, "bk-001")
    print(f"\nnaive restore of bk-001 brought back: {', '.join(restored)}")
    print(f"canary in live stores after restore: {naive.locations_of(canary)}")

    print("\n--- secure purge (every governed store + lineage + holds + backups + receipt)")
    sec = rp.build_demo_estate(canary)
    receipt = rp.purge_expired(sec, policy, now)
    print(f"receipt counts: {receipt.counts()}")
    for e in receipt.entries:
        print(f"  {e['seq']:>2} {e['action']:<15} {e['store']:<14} ref={e['item_ref'][:12]} "
              f"{e['detail']}")
    print(f"canary still in live stores: {sec.locations_of(canary)}")
    print(f"canary still in backups: {sec.backups_holding(canary)} (expires with the cycle)")
    print(f"held item p-003 still there: {sec.is_live('p-003')}")
    show_findings("checker after secure purge", rp.check_policy(sec, policy, now))

    result = rp.restore_from_backup(sec, policy, "bk-001", now)
    print(f"\nsecure restore of bk-001: restored={result.restored} refused:")
    for item_id, why in result.refused:
        print(f"  {item_id}: {why}")

    ok, why = rp.verify_receipt(receipt, expected_head=receipt.head)
    print(f"\nverify_receipt: {ok} ({why}); head={receipt.head[:16]}")
    print(f"receipt contains the canary: {canary in receipt.to_json()}; "
          f"contains raw id 'p-001': {'p-001' in receipt.to_json()}; "
          f"mentions p-001 by hash: {receipt.mentions('p-001')}")
    edited = copy.deepcopy(receipt)
    edited.entries[0]["detail"] = "expired"        # someone hides the legal hold
    print(f"after editing entry 0: {rp.verify_receipt(edited)}")
    cut = copy.deepcopy(receipt)
    del cut.entries[6]                             # someone removes the gateway-log line
    print(f"after deleting entry 6: {rp.verify_receipt(cut)}")


if __name__ == "__main__":
    main()
