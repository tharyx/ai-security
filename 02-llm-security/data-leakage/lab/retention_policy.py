"""Retention limits you can prove: a purge job for an AI app that follows every copy.

An AI feature keeps more copies of a prompt than the team thinks:

    app DB (prompt, uploaded file, model output)
      -> response cache (cached output)        -> vector index (embedding + chunk text)
      -> AI gateway log (trace with the prompt) -> eval dataset (prompts copied for evals)
      -> vendor side (provider retention window) -> backups (cannot be edited)

A retention policy that only says "30 days" proves nothing. This module ENFORCES it and
PROVES it:

* ``RetentionPolicy``: one rule per data class (max age, and whether the gateway log may
  keep full text or a hash only). ``governed_stores`` lists the stores the policy covers.
* ``purge_expired()``: deletes expired items in EVERY live store, then follows lineage ids
  (``Item.sources``) so derived copies die with their source: the embedding of an expired
  file, the cached output, the trace that contains the prompt. Active legal holds override
  the purge; expired holds stop protecting.
* Backups cannot be edited: the receipt records "expires with backup cycle on date X" and
  ``restore_from_backup()`` refuses to bring purged or expired items back (tombstones).
* Vendor copies cannot be deleted by us: the vendor setting is a config record and the
  receipt records the date the vendor window ends, as configured (verify it yourself).
* ``PurgeReceipt``: tamper-evident hash chain. It stores hashed item ids, never content.
  ``verify_receipt()`` detects edits, deletions and reordering.
* ``check_policy()``: flags stores with no policy, vendor retention longer than ours,
  full prompt text in logs where the policy says hash only, orphan derived copies whose
  source was purged, and expired items nobody purged.

``naive_purge()`` / ``naive_restore()`` are the VULNERABLE version for contrast: they purge
only the main table, ignore holds and lineage, and restore everything from backup.

DBA analogy: the policy is ``CONFIGURE RETENTION POLICY``; ``purge_expired`` is the archive
log purge job that also drops dependent objects (like ``DROP ... CASCADE``); the tombstone
ledger stops a restore from resurrecting what was purged; the receipt is an audit trail you
can verify, not a "trust me, the job ran".

Stdlib only, offline, deterministic (the clock is injected). All data is fake.
Vendor setting names and windows differ per provider and change: verify in your contract
and console. Educational, not legal advice.
"""

import copy
import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from types import MappingProxyType

LIVE_STORES = ("app_db", "response_cache", "gateway_log", "vector_index")
VENDOR_STORE = "vendor"
BACKUP_STORE = "backups"
LOG_MODES = ("hash_only", "full")
GENESIS = "0" * 64


def _aware(ts: datetime, what: str = "now") -> datetime:
    if not isinstance(ts, datetime) or ts.tzinfo is None:
        raise ValueError(f"{what} must be a timezone-aware datetime (use UTC)")
    return ts


def ref_of(item_id: str) -> str:
    """The only form an item id takes in a receipt or tombstone ledger: a SHA-256 hash."""
    return hashlib.sha256(f"item-ref:{item_id}".encode()).hexdigest()


def content_hash(text: str) -> str:
    """What a hash-only log keeps instead of the prompt text."""
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


# ------------------------------------------------------------------------------ policy

@dataclass(frozen=True)
class RetentionRule:
    data_class: str
    max_age_days: int
    log_mode: str = "hash_only"  # what the AI gateway log may keep for this class

    def __post_init__(self):
        if self.max_age_days < 0:
            raise ValueError("max_age_days must be >= 0")
        if self.log_mode not in LOG_MODES:
            raise ValueError(f"log_mode must be one of {LOG_MODES}")


@dataclass
class RetentionPolicy:
    rules: dict
    governed_stores: tuple = LIVE_STORES + (VENDOR_STORE, BACKUP_STORE)

    def rule_for(self, data_class: str):
        return self.rules.get(data_class)

    def expires_at(self, item):
        rule = self.rule_for(item.data_class)
        if rule is None:
            return None
        return item.created_at + timedelta(days=rule.max_age_days)

    def is_expired(self, item, now: datetime) -> bool:
        """Expired from the exact moment created_at + max_age is reached (inclusive)."""
        exp = self.expires_at(item)
        return exp is not None and _aware(now) >= exp


def default_policy() -> RetentionPolicy:
    rules = [
        RetentionRule("prompt", 30),
        RetentionRule("uploaded_file", 30),
        RetentionRule("model_output", 30),
        RetentionRule("embedding", 30),
        RetentionRule("trace", 90, log_mode="full"),  # traces may live longer: hash-only content
        RetentionRule("eval_dataset", 365),
    ]
    return RetentionPolicy({r.data_class: r for r in rules})


# ------------------------------------------------------------------------------ data

@dataclass
class Item:
    item_id: str
    data_class: str
    store: str
    created_at: datetime
    content: str
    sources: tuple = ()               # lineage: ids of the items this was derived from
    carries_source_content: bool = True  # fail safe: assume a copy carries the content
    vendor: str = ""                  # vendor config name if this item was sent to a provider

    def __post_init__(self):
        _aware(self.created_at, "created_at")


@dataclass(frozen=True)
class VendorRetention:
    """Config record of the provider-side setting. Not enforced by us: verify it."""
    name: str
    setting: str                 # e.g. "abuse-monitoring window"; names differ per provider
    retention_days: int
    zero_retention: bool = False
    training_opt_out: bool = True
    data_classes: tuple = ("prompt", "uploaded_file", "model_output")


@dataclass(frozen=True)
class LegalHold:
    hold_id: str
    reason: str
    owner: str
    expires_at: datetime         # every hold has a review/expiry date
    item_ids: frozenset

    def __post_init__(self):
        for name in ("hold_id", "reason", "owner"):
            if not getattr(self, name).strip():
                raise ValueError(f"legal hold needs a {name}")
        _aware(self.expires_at, "expires_at")
        object.__setattr__(self, "item_ids", frozenset(self.item_ids))

    def active(self, now: datetime) -> bool:
        return _aware(now) < self.expires_at

    def protects(self, item_id: str, now: datetime) -> bool:
        return self.active(now) and item_id in self.item_ids


class Backup:
    """A point-in-time copy. Read-only: there is no method to delete one item from it."""

    def __init__(self, backup_id: str, taken_at: datetime, cycle_days: int, items: dict):
        self.backup_id = backup_id
        self.taken_at = _aware(taken_at, "taken_at")
        self.expires_at = taken_at + timedelta(days=cycle_days)
        self.items = MappingProxyType({k: copy.deepcopy(v) for k, v in items.items()})


class DataEstate:
    """Every place the app keeps data: live stores, vendor configs, backups, holds."""

    def __init__(self):
        self.stores = {s: {} for s in LIVE_STORES}
        self.vendors = {}
        self.backups = {}
        self.holds = []
        self.tombstones = set()   # hashed ids of purged items (never the ids or content)

    def add(self, item: Item) -> Item:
        self.stores.setdefault(item.store, {})[item.item_id] = item
        return item

    def live_items(self, only_stores=None):
        for store in sorted(self.stores):
            if only_stores is not None and store not in only_stores:
                continue
            for item_id in sorted(self.stores[store]):
                yield self.stores[store][item_id]

    def find(self, item_id: str):
        for store in self.stores.values():
            if item_id in store:
                return store[item_id]
        return None

    def is_live(self, item_id: str) -> bool:
        return self.find(item_id) is not None

    def take_backup(self, backup_id: str, taken_at: datetime, cycle_days: int) -> Backup:
        snapshot = {i.item_id: i for i in self.live_items() if i.created_at <= taken_at}
        self.backups[backup_id] = Backup(backup_id, taken_at, cycle_days, snapshot)
        return self.backups[backup_id]

    def locations_of(self, text: str) -> list:
        """Live stores holding ``text`` (e.g. a canary). Backups are reported separately."""
        return sorted({i.store for i in self.live_items() if text in i.content})

    def backups_holding(self, text: str) -> list:
        return sorted(b.backup_id for b in self.backups.values()
                      if any(text in i.content for i in b.items.values()))

    def held_ids(self, now: datetime) -> set:
        return {iid for h in self.holds if h.active(now) for iid in h.item_ids}


# ------------------------------------------------------------------------------ receipt

def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


@dataclass
class PurgeReceipt:
    run_at: str
    prev_head: str = GENESIS
    entries: list = field(default_factory=list)

    def append(self, action: str, store: str, data_class: str, ref: str, detail: str):
        prev = self.entries[-1]["hash"] if self.entries else self.prev_head
        entry = {"seq": len(self.entries), "run_at": self.run_at, "action": action,
                 "store": store, "data_class": data_class, "item_ref": ref,
                 "detail": detail, "prev": prev}
        entry["hash"] = _entry_hash(entry)
        self.entries.append(entry)

    @property
    def head(self) -> str:
        return self.entries[-1]["hash"] if self.entries else self.prev_head

    def counts(self) -> dict:
        return dict(sorted(Counter(e["action"] for e in self.entries).items()))

    def mentions(self, item_id: str) -> bool:
        """An auditor who knows an item id can check it is in the receipt."""
        ref = ref_of(item_id)
        return any(e["item_ref"] == ref for e in self.entries)

    def to_json(self) -> str:
        return json.dumps({"run_at": self.run_at, "prev_head": self.prev_head,
                           "head": self.head, "entries": self.entries}, sort_keys=True)


def verify_receipt(receipt: PurgeReceipt, expected_head=None):
    """Return (ok, reason). Detects edited, deleted, inserted and reordered entries.

    Truncation of the LAST entries is only caught if you compare with a head hash stored
    somewhere else (``expected_head``): write the head to WORM storage or a ticket.
    """
    prev = receipt.prev_head
    for i, entry in enumerate(receipt.entries):
        if entry.get("seq") != i:
            return False, f"entry {i}: sequence number is {entry.get('seq')}"
        if entry.get("prev") != prev:
            return False, f"entry {i}: chain broken (prev hash does not match)"
        if _entry_hash(entry) != entry.get("hash"):
            return False, f"entry {i}: content changed (hash does not match)"
        prev = entry["hash"]
    if expected_head is not None and prev != expected_head:
        return False, "head does not match the published head (entries missing at the end?)"
    return True, "ok"


# ------------------------------------------------------------------------------ purge

def _children(estate: DataEstate, stores) -> dict:
    kids = {}
    for item in estate.live_items(stores):
        for src in item.sources:
            kids.setdefault(src, []).append(item)
    return kids


def purge_expired(estate: DataEstate, policy: RetentionPolicy, now: datetime,
                  prev_head: str = GENESIS) -> PurgeReceipt:
    """SECURE purge: every governed store, lineage, holds, backups, vendor, receipt.

    The job reaches only the stores the policy governs. A store nobody registered is
    invisible to it: that is why ``check_policy`` flags stores with no policy.
    """
    _aware(now)
    receipt = PurgeReceipt(run_at=now.isoformat(), prev_head=prev_head)
    held = estate.held_ids(now)
    stores = policy.governed_stores
    reasons = {}

    # 1. Items past their own max age, in every governed live store.
    for item in estate.live_items(stores):
        if policy.is_expired(item, now) and item.item_id not in held:
            reasons[item.item_id] = "expired"

    # 2. Lineage: a copy that carries the content may not outlive its source.
    kids = _children(estate, stores)
    queue = sorted(reasons)
    while queue:
        src = queue.pop(0)
        for child in kids.get(src, []):
            if (child.carries_source_content and child.item_id not in reasons
                    and child.item_id not in held):
                reasons[child.item_id] = "source_purged"
                queue.append(child.item_id)

    # 3. Record holds that blocked a purge (expired items under an active hold).
    for item in estate.live_items(stores):
        if item.item_id in held and policy.is_expired(item, now):
            hold_ids = sorted(h.hold_id for h in estate.holds if h.protects(item.item_id, now))
            receipt.append("held", item.store, item.data_class, ref_of(item.item_id),
                           "legal hold " + ",".join(hold_ids))

    # 4. Delete, tombstone, and record what we cannot delete ourselves.
    purged = [i for i in estate.live_items(stores) if i.item_id in reasons]
    for item in purged:
        del estate.stores[item.store][item.item_id]
        estate.tombstones.add(ref_of(item.item_id))
        receipt.append("purged", item.store, item.data_class, ref_of(item.item_id),
                       reasons[item.item_id])
    for item in purged:
        for bk in sorted(estate.backups.values(), key=lambda b: b.backup_id):
            if item.item_id in bk.items and bk.expires_at > now:
                receipt.append("pending_backup", BACKUP_STORE, item.data_class,
                               ref_of(item.item_id),
                               f"{bk.backup_id} expires with backup cycle on "
                               f"{bk.expires_at.date().isoformat()}; restore refuses it")
        vendor = estate.vendors.get(item.vendor) if item.vendor else None
        if vendor is not None:
            if vendor.zero_retention:
                detail = f"{vendor.name}: zero retention configured (verify in contract/console)"
            else:
                ends = (item.created_at + timedelta(days=vendor.retention_days)).date()
                detail = (f"{vendor.name}: {vendor.setting} ends {ends.isoformat()} "
                          "per config record (verify in contract/console)")
            receipt.append("pending_vendor", VENDOR_STORE, item.data_class,
                           ref_of(item.item_id), detail)

    # 5. Backups past their cycle are deleted whole.
    for bk_id in sorted(estate.backups):
        if estate.backups[bk_id].expires_at <= now:
            del estate.backups[bk_id]
            receipt.append("backup_expired", BACKUP_STORE, "backup", ref_of(bk_id),
                           "backup cycle ended")
    return receipt


@dataclass
class RestoreResult:
    restored: list = field(default_factory=list)
    refused: list = field(default_factory=list)   # (item_id, reason)


def restore_from_backup(estate: DataEstate, policy: RetentionPolicy, backup_id: str,
                        now: datetime) -> RestoreResult:
    """Restore a backup into live stores, refusing anything purged or expired."""
    _aware(now)
    if backup_id not in estate.backups:
        raise LookupError(f"no such backup: {backup_id}")
    bk = estate.backups[backup_id]
    result = RestoreResult()
    if bk.expires_at <= now:
        result.refused = [(i, "backup past its cycle") for i in sorted(bk.items)]
        return result
    held = estate.held_ids(now)
    tomb = estate.tombstones
    for item_id in sorted(bk.items):
        item = bk.items[item_id]
        if estate.is_live(item_id):
            continue
        if ref_of(item_id) in tomb:
            result.refused.append((item_id, "purged earlier (tombstone)"))
        elif policy.is_expired(item, now) and item_id not in held:
            result.refused.append((item_id, "expired under policy"))
        elif item.carries_source_content and any(ref_of(s) in tomb for s in item.sources):
            result.refused.append((item_id, "source purged"))
        else:
            estate.add(copy.deepcopy(item))
            result.restored.append(item_id)
    return result


# ------------------------------------------------------------------------------ naive

def naive_purge(estate: DataEstate, policy: RetentionPolicy, now: datetime) -> list:
    """VULNERABLE: what many teams ship. Returns the ids it deleted."""
    deleted = []
    # VULN 1: only the main table; cache, gateway log and vector index are never touched.
    table = estate.stores["app_db"]
    for item_id in sorted(table):
        # VULN 2: no legal-hold check: evidence under hold is destroyed (spoliation).
        if policy.is_expired(table[item_id], now):
            del table[item_id]
            deleted.append(item_id)
    # VULN 3: no lineage: embeddings, cached outputs and traces of deleted items survive.
    # VULN 4: no tombstones and no receipt: nothing to prove, nothing to stop a restore.
    return deleted


def naive_restore(estate: DataEstate, backup_id: str) -> list:
    """VULNERABLE: puts everything back, including what the purge removed."""
    restored = []
    for item_id, item in sorted(estate.backups[backup_id].items.items()):
        if not estate.is_live(item_id):
            estate.add(copy.deepcopy(item))
            restored.append(item_id)
    return restored


# ------------------------------------------------------------------------------ checker

@dataclass(frozen=True, order=True)
class Finding:
    code: str
    where: str
    detail: str


def check_policy(estate: DataEstate, policy: RetentionPolicy, now: datetime) -> list:
    """Flag policy violations. Returns sorted findings (empty list = clean)."""
    _aware(now)
    found = set()
    held = estate.held_ids(now)

    for store in sorted(estate.stores):
        if store not in policy.governed_stores:
            found.add(Finding("NO_POLICY_FOR_STORE", store,
                              f"{len(estate.stores[store])} item(s); the purge job never runs here"))
    for item in estate.live_items():
        if policy.rule_for(item.data_class) is None:
            found.add(Finding("NO_POLICY_FOR_CLASS", f"{item.store}/{item.item_id}",
                              f"data class '{item.data_class}' has no rule"))
        elif policy.is_expired(item, now) and item.item_id not in held:
            found.add(Finding("EXPIRED_NOT_PURGED", f"{item.store}/{item.item_id}",
                              f"expired {policy.expires_at(item).date().isoformat()}"))

    for name in sorted(estate.vendors):
        v = estate.vendors[name]
        if not v.training_opt_out:
            found.add(Finding("VENDOR_TRAINING_ON", name, "training opt-out not set"))
        if v.zero_retention:
            continue
        for cls in v.data_classes:
            rule = policy.rule_for(cls)
            if rule is not None and v.retention_days > rule.max_age_days:
                found.add(Finding("VENDOR_RETENTION_LONGER", f"{name}/{cls}",
                                  f"{v.setting} {v.retention_days}d > policy "
                                  f"{rule.max_age_days}d"))

    logs = list(estate.stores.get("gateway_log", {}).values())
    for log in logs:
        for src_id in log.sources:
            if not log.carries_source_content:
                continue
            src = estate.find(src_id)
            if src is None:   # source gone: class unknown, so fail safe and treat as hash-only
                found.add(Finding("FULL_TEXT_IN_LOG", f"gateway_log/{log.item_id}",
                                  f"source {src_id} is gone; its text is still in the log"))
                continue
            rule = policy.rule_for(src.data_class)
            if rule and rule.log_mode == "hash_only":
                found.add(Finding("FULL_TEXT_IN_LOG", f"gateway_log/{log.item_id}",
                                  f"{src.data_class} {src_id} must be hash-only in logs"))
    for item in estate.live_items():   # catch unlabelled copies too: verbatim text in a log
        rule = policy.rule_for(item.data_class)
        if item.store == "gateway_log" or not rule or rule.log_mode != "hash_only":
            continue
        for log in logs:
            if item.content and item.content in log.content:
                found.add(Finding("FULL_TEXT_IN_LOG", f"gateway_log/{log.item_id}",
                                  f"{item.data_class} {item.item_id} must be hash-only in logs"))

    for item in estate.live_items():
        if not item.carries_source_content:
            continue
        for src_id in item.sources:
            if not estate.is_live(src_id):
                found.add(Finding("ORPHAN_DERIVED_COPY", f"{item.store}/{item.item_id}",
                                  f"source {src_id} is gone but this copy keeps its content"))
    return sorted(found)


# ------------------------------------------------------------------------------ fixture

T0 = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)


def day(n: float) -> datetime:
    return T0 + timedelta(days=n)


def build_demo_estate(canary: str) -> DataEstate:
    """A fake AI help-desk app. ``canary`` sits in one prompt and one uploaded file."""
    e = DataEstate()
    e.vendors["vendor-a"] = VendorRetention(
        name="vendor-a", setting="abuse-monitoring window", retention_days=45)
    prompt_1 = f"Customer {canary} asks why invoice INV-0001 was charged twice."
    file_1 = f"Statement for account {canary}: two charges on 2026-01-01."
    e.add(Item("p-001", "prompt", "app_db", day(0), prompt_1, vendor="vendor-a"))
    e.add(Item("f-001", "uploaded_file", "app_db", day(0), file_1, vendor="vendor-a"))
    output_1 = f"The duplicate charge on account {canary} will be refunded."
    e.add(Item("o-001", "model_output", "app_db", day(0), output_1,
               sources=("p-001", "f-001"), vendor="vendor-a"))
    e.add(Item("c-001", "model_output", "response_cache", day(20), output_1,
               sources=("o-001",)))
    e.add(Item("e-001", "embedding", "vector_index", day(3),
               "vec[0.12,0.80,0.33] chunk=" + file_1, sources=("f-001",)))
    # Legacy trace that logged the full prompt (the gateway was misconfigured last month).
    e.add(Item("t-001", "trace", "gateway_log", day(0),
               "POST /v1/chat user=u-17 prompt=" + prompt_1, sources=("p-001",)))
    e.add(Item("x-001", "eval_dataset", "app_db", day(2),
               "eval case: " + prompt_1, sources=("p-001",)))
    e.add(Item("x-002", "eval_dataset", "app_db", day(2),
               "eval case: synthetic invoice question", carries_source_content=False))
    prompt_2 = "How do I reset my password?"
    e.add(Item("p-002", "prompt", "app_db", day(25), prompt_2, vendor="vendor-a"))
    e.add(Item("t-002", "trace", "gateway_log", day(25),
               "POST /v1/chat user=u-18 prompt_hash=" + content_hash(prompt_2),
               sources=("p-002",), carries_source_content=False))
    e.add(Item("p-003", "prompt", "app_db", day(0), "Dispute about refund for order 7731."))
    e.add(Item("p-004", "prompt", "app_db", day(0), "Complaint about a late delivery."))
    e.add(Item("a-001", "prompt", "analytics_export", day(0), "weekly export of prompts"))
    e.holds.append(LegalHold("HOLD-0001", "refund dispute, case 7731", "legal@acme.example",
                             day(60), frozenset({"p-003"})))
    e.holds.append(LegalHold("HOLD-0000", "closed complaint review", "legal@acme.example",
                             day(20), frozenset({"p-004"})))
    e.take_backup("bk-001", day(1), cycle_days=35)
    return e


PURGE_DAY = day(31)   # 2026-02-01: the 30-day items have just expired
