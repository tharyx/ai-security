"""Evidence intake, a hash-chained chain-of-custody log, and an order-of-volatility planner.

Teaching code. Real forensic work uses write blockers, validated imaging tools, signed
case-management systems and trained examiners. The ideas are the same:

1. Hash every item at intake (SHA-256) and again every time it is used.
2. Record every hand-off: who, when, what, why, from whom, to whom.
3. Make the log tamper-evident: each entry stores the hash of the previous entry, so
   editing or deleting any entry breaks the chain (like redo log sequence numbers: a
   missing sequence is a gap you cannot hide).
4. Collect the most volatile evidence first (RFC 3227).

Everything here is fake: file contents, people and case numbers.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

GENESIS = "0" * 64
ACTIONS = {"ACQUIRED", "TRANSFERRED", "VERIFIED", "ANALYSED", "RELEASED", "MISMATCH"}


def sha256_file(path: Path | str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class CustodyError(Exception):
    """Raised when an action would break custody rules (for example the wrong custodian)."""


@dataclass
class CustodyLog:
    case_id: str
    entries: list[dict] = field(default_factory=list)

    # ---- writing (append-only) ---------------------------------------------------------
    def _append(self, **fields) -> dict:
        if fields["action"] not in ACTIONS:
            raise CustodyError(f"unknown action {fields['action']}")
        prev = self.entries[-1]["entry_hash"] if self.entries else GENESIS
        entry = {"case_id": self.case_id, "seq": len(self.entries) + 1, **fields, "prev_hash": prev}
        entry["entry_hash"] = _entry_hash(entry)
        self.entries.append(entry)
        return entry

    def custodian(self, evidence_id: str) -> str | None:
        holder = None
        for e in self.entries:
            if e["evidence_id"] != evidence_id:
                continue
            if e["action"] == "ACQUIRED":
                holder = e["actor"]
            elif e["action"] == "TRANSFERRED":
                holder = e["to"]
            elif e["action"] == "RELEASED":
                holder = None
        return holder

    def intake(self, path: Path | str, evidence_id: str, actor: str, ts: str,
               reason: str, source: str) -> dict:
        if any(e["evidence_id"] == evidence_id for e in self.entries):
            raise CustodyError(f"{evidence_id} already exists in the log")
        return self._append(ts=ts, action="ACQUIRED", evidence_id=evidence_id, actor=actor,
                            sha256=sha256_file(path), source=source, reason=reason,
                            **{"from": None, "to": actor})

    def transfer(self, evidence_id: str, from_actor: str, to_actor: str, ts: str, reason: str) -> dict:
        holder = self.custodian(evidence_id)
        if holder != from_actor:
            raise CustodyError(f"{from_actor} cannot hand over {evidence_id}: custodian is {holder}")
        return self._append(ts=ts, action="TRANSFERRED", evidence_id=evidence_id, actor=from_actor,
                            sha256=self.intake_hash(evidence_id), source=None, reason=reason,
                            **{"from": from_actor, "to": to_actor})

    def verify_item(self, evidence_id: str, path: Path | str, actor: str, ts: str) -> bool:
        """Re-hash the item and log VERIFIED or MISMATCH. Only the custodian may do this."""
        if self.custodian(evidence_id) != actor:
            raise CustodyError(f"{actor} is not the custodian of {evidence_id}")
        now = sha256_file(path)
        ok = now == self.intake_hash(evidence_id)
        self._append(ts=ts, action="VERIFIED" if ok else "MISMATCH", evidence_id=evidence_id,
                     actor=actor, sha256=now, source=None,
                     reason="re-hash before analysis", **{"from": None, "to": actor})
        return ok

    def intake_hash(self, evidence_id: str) -> str:
        for e in self.entries:
            if e["evidence_id"] == evidence_id and e["action"] == "ACQUIRED":
                return e["sha256"]
        raise CustodyError(f"{evidence_id} was never acquired")

    # ---- storage -----------------------------------------------------------------------
    def save(self, path: Path | str) -> None:
        Path(path).write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in self.entries),
                              encoding="utf-8")

    @classmethod
    def load(cls, path: Path | str) -> "CustodyLog":
        lines = [json.loads(x) for x in Path(path).read_text(encoding="utf-8").splitlines() if x]
        return cls(lines[0]["case_id"] if lines else "", lines)


def verify_chain(entries: list[dict]) -> list[str]:
    """Return every problem found. An empty list means the log is intact.

    Detects: edited entries (entry_hash mismatch), deleted or reordered entries (prev_hash
    link broken, sequence gap), time going backwards, hand-offs by someone who was not the
    custodian, and hash mismatches recorded at verification.
    """
    problems: list[str] = []
    prev = GENESIS
    expected_seq = 1
    last_ts = ""
    holders: dict[str, str | None] = {}
    for e in entries:
        tag = f"seq {e.get('seq')}"
        if e.get("seq") != expected_seq:
            problems.append(f"{tag}: sequence gap (expected {expected_seq}) - entry missing or reordered")
        if e.get("prev_hash") != prev:
            problems.append(f"{tag}: broken link - prev_hash does not match the previous entry")
        if _entry_hash(e) != e.get("entry_hash"):
            problems.append(f"{tag}: entry edited after it was written (entry_hash mismatch)")
        if e.get("ts", "") < last_ts:
            problems.append(f"{tag}: timestamp goes backwards ({e.get('ts')} < {last_ts})")
        ev = e.get("evidence_id")
        if e.get("action") == "ACQUIRED":
            holders[ev] = e.get("actor")
        elif e.get("action") == "TRANSFERRED":
            if holders.get(ev) != e.get("from"):
                problems.append(f"{tag}: {e.get('from')} handed over {ev} but custodian was {holders.get(ev)}")
            holders[ev] = e.get("to")
        elif e.get("action") == "MISMATCH":
            problems.append(f"{tag}: {ev} hash changed since intake - integrity lost")
        prev = e.get("entry_hash")
        expected_seq = (e.get("seq") or expected_seq) + 1
        last_ts = max(last_ts, e.get("ts", ""))
    return problems


# ---------- order of volatility (RFC 3227, extended for cloud) ------------------------------

# Lower rank = collect earlier. Ranks follow RFC 3227 section 2.1; cloud items are placed by
# how fast they disappear. Retention (hours left) breaks ties: shorter retention goes first.
VOLATILITY = {
    "cpu_registers_cache": 1,
    "memory": 2,
    "network_connections": 2,
    "running_processes": 2,
    "arp_routing_tables": 2,
    "ephemeral_container_fs": 3,
    "temp_files": 3,
    "cloud_instance_metadata": 3,
    "disk_image": 4,
    "cloud_volume_snapshot": 4,
    "database_redo_archive_logs": 4,
    "database_audit_trail": 5,
    "remote_logs": 5,
    "cloud_control_plane_logs": 5,
    "physical_config_topology": 6,
    "backups_archival_media": 7,
}

DESTRUCTIVE = {"power_off", "reboot", "reimage", "terminate_instance"}


@dataclass
class Step:
    name: str
    kind: str                    # a VOLATILITY key, or a DESTRUCTIVE action
    retention_hours: float | None = None   # time before the source ages out, if known


SHORT_RETENTION_HOURS = 24


def effective_rank(step: Step) -> float:
    """RFC 3227 rank, except that a source which ages out within a day (a log with short
    retention, archived redo logs about to be deleted by a backup job) jumps ahead of disk
    imaging: it is now more volatile than the disk."""
    rank = VOLATILITY.get(step.kind, 99)
    if step.retention_hours is not None and step.retention_hours <= SHORT_RETENTION_HOURS:
        return min(rank, 3.5)
    return rank


def plan(steps: list[Step]) -> tuple[list[Step], list[str]]:
    """Order acquisition steps by volatility; destructive actions always go last.

    Returns (ordered steps, warnings). Warnings explain what the requested order got wrong.
    """
    warnings: list[str] = []
    collect = [s for s in steps if s.kind not in DESTRUCTIVE]
    destroy = [s for s in steps if s.kind in DESTRUCTIVE]
    unknown = [s for s in collect if s.kind not in VOLATILITY]
    for s in unknown:
        warnings.append(f"unknown artefact type {s.kind!r} for {s.name!r}: placed last, classify it")
    ordered = sorted(collect, key=lambda s: (effective_rank(s),
                                             s.retention_hours if s.retention_hours is not None else 1e9))
    for i, s in enumerate(steps):
        if s.kind in DESTRUCTIVE:
            later = [x.name for x in steps[i + 1:] if VOLATILITY.get(x.kind, 99) <= 3]
            if later:
                warnings.append(f"{s.name!r} before {later}: volatile evidence would be lost")
    for s in collect:
        if s.retention_hours is not None and s.retention_hours <= 24:
            warnings.append(f"{s.name!r} ages out in {s.retention_hours:g} h: moved ahead of disk imaging")
    return ordered + destroy, warnings
