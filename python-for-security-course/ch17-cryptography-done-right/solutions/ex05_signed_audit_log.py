"""Chapter 17 mini-project (SOLUTION): a signed, hash-chained audit log with tamper detection.

Each entry:
    {"seq": 0, "ts": "...", "actor": "...", "action": "...", "detail": "...",
     "prev": <hash of the previous entry, or GENESIS>,
     "hash": sha256(canonical JSON of the fields above),
     "mac":  HMAC-SHA256(key, hash)}

What each layer catches:
    hash   an edited entry (if the attacker did not recompute it)
    prev   a deleted, inserted or reordered entry: the chain breaks
    mac    an attacker who edits AND recomputes the hash, but has no key
    seq    gaps and reordering, with a clear message
    anchor (the last seq + hash stored somewhere else: SIEM, WORM bucket, ticket)
           truncation of the tail, and even a full rewrite by someone who stole the key

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch17-cryptography-done-right -k ex05
"""

import hashlib
import hmac
import json
from pathlib import Path

GENESIS = "0" * 64
BODY_FIELDS = ("seq", "ts", "actor", "action", "detail", "prev")


def canonical(obj: dict) -> bytes:
    """One exact byte form for a dict: sorted keys, no spaces, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_hash(body: dict) -> str:
    """sha256 hex of canonical() of ONLY the BODY_FIELDS (so "hash" and "mac" are not hashed)."""
    return hashlib.sha256(canonical({k: body[k] for k in BODY_FIELDS})).hexdigest()


def entry_mac(key: bytes, digest: str) -> str:
    """HMAC-SHA256(key, digest as ASCII bytes), hex."""
    return hmac.new(key, digest.encode("ascii"), hashlib.sha256).hexdigest()


class SignedAuditLog:
    def __init__(self, key: bytes, entries: list[dict] | None = None):
        if len(key) < 32:
            raise ValueError("use a key of at least 32 random bytes")
        self._key = key
        self.entries: list[dict] = list(entries or [])

    def append(self, actor: str, action: str, detail: str, ts: str) -> dict:
        """Add an entry: seq = current length, prev = last hash (GENESIS if empty), then hash and mac."""
        prev = self.entries[-1]["hash"] if self.entries else GENESIS
        body = {"seq": len(self.entries), "ts": ts, "actor": actor, "action": action, "detail": detail, "prev": prev}
        digest = entry_hash(body)
        entry = {**body, "hash": digest, "mac": entry_mac(self._key, digest)}
        self.entries.append(entry)
        return entry

    def head(self) -> dict:
        """The anchor to store OUTSIDE this log: {"seq": last seq or -1, "hash": last hash or GENESIS}."""
        if not self.entries:
            return {"seq": -1, "hash": GENESIS}
        return {"seq": self.entries[-1]["seq"], "hash": self.entries[-1]["hash"]}

    def save_jsonl(self, path: str | Path) -> None:
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            for e in self.entries:
                fh.write(json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n")

    @classmethod
    def load_jsonl(cls, path: str | Path, key: bytes) -> "SignedAuditLog":
        lines = Path(path).read_text(encoding="utf-8").splitlines()
        return cls(key, [json.loads(line) for line in lines if line.strip()])


def verify_log(entries: list[dict], key: bytes, anchor: dict | None = None) -> list[str]:
    """Return a list of problems (empty = intact). Messages start with "entry <i>: " or "anchor: ".

    Per entry i (in this order, all that apply):
        "entry i: malformed"                         a field is missing (skip the other checks)
        "entry i: sequence gap or reorder"           seq != i
        "entry i: chain broken"                      prev != the previous entry's stored hash (GENESIS for i=0)
        "entry i: content changed"                   recomputed hash != stored hash
        "entry i: bad mac"                           HMAC of the stored hash does not match
    Then, if an anchor is given:
        "anchor: log truncated or rewritten"         last seq/hash differ from the anchor
    """
    problems = []
    prev = GENESIS
    for i, e in enumerate(entries):
        if not all(k in e for k in BODY_FIELDS + ("hash", "mac")):
            problems.append(f"entry {i}: malformed")
            prev = e.get("hash", prev)
            continue
        if e["seq"] != i:
            problems.append(f"entry {i}: sequence gap or reorder")
        if e["prev"] != prev:
            problems.append(f"entry {i}: chain broken")
        if entry_hash(e) != e["hash"]:
            problems.append(f"entry {i}: content changed")
        if not hmac.compare_digest(entry_mac(key, e["hash"]), str(e["mac"])):
            problems.append(f"entry {i}: bad mac")
        prev = e["hash"]
    if anchor is not None:
        last = {"seq": entries[-1].get("seq"), "hash": entries[-1].get("hash")} if entries else {"seq": -1, "hash": GENESIS}
        if last != {"seq": anchor["seq"], "hash": anchor["hash"]}:
            problems.append("anchor: log truncated or rewritten")
    return problems


if __name__ == "__main__":
    import copy
    import os
    key = os.urandom(32)                                   # real life: held in KMS / Key Vault, not on the log host
    log = SignedAuditLog(key)
    log.append("fake-dba-jdoe", "GRANT", "GRANT SELECT ON APP_OWNER.ORDERS TO REPORTING", "2026-12-01T09:00:00Z")
    log.append("fake-dba-jdoe", "ALTER USER", "ALTER USER SCOTT ACCOUNT LOCK", "2026-12-01T09:05:00Z")
    log.append("fake-attacker", "GRANT", "GRANT DBA TO RPT_USER", "2026-12-01T23:59:00Z")
    anchor = log.head()
    print("intact:", verify_log(log.entries, key, anchor))
    edited = copy.deepcopy(log.entries)
    edited[2]["detail"] = "GRANT SELECT ON APP_OWNER.ORDERS_V TO REPORTING"
    print("edited:", verify_log(edited, key, anchor))
    print("tail cut:", verify_log(log.entries[:2], key, anchor))
