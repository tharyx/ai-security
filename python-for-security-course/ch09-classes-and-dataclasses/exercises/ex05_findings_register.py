"""Chapter 09, mini-project: a tiny findings register.

The register is what a vulnerability-management or audit team keeps: every finding,
deduplicated, prioritised, exportable, with an append-only audit trail of what
changed. It puts the whole chapter together:

- Severity (IntEnum) sorts correctly.
- Finding (frozen dataclass) cannot be edited in place; changes create a NEW object
  with dataclasses.replace(), and the register records the change.
- AuditEntry (frozen) records are only ever appended; .audit_log returns a tuple
  so callers cannot delete history.

The data classes are given. Your job is the FindingsRegister methods.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch09-classes-and-dataclasses -k ex05
"""

import json
from dataclasses import asdict, dataclass, replace
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Finding:
    rule_id: str
    asset: str
    severity: Severity
    title: str = ""
    occurrences: int = 1
    status: str = "open"           # open | accepted | fixed

    @property
    def key(self) -> tuple[str, str]:
        return (self.rule_id, self.asset.lower())


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    action: str                    # added | merged | escalated | status
    key: tuple[str, str]
    detail: str = ""


STATUSES = ("open", "accepted", "fixed")


class FindingsRegister:
    """A plain class (not a dataclass): its state is private and changes only via methods."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], Finding] = {}
        self._audit: list[AuditEntry] = []

    def _log(self, action: str, key: tuple[str, str], detail: str = "") -> None:
        """Given: append one AuditEntry with the next sequence number (1, 2, 3 ...)."""
        self._audit.append(AuditEntry(len(self._audit) + 1, action, key, detail))

    def add(self, finding: Finding) -> bool:
        """TODO: add a finding. Return True if new, False if it merged into an existing one.

        - New key: store it, log ("added", key, severity name), return True.
        - Same key: new object = replace(old, occurrences=old + new occurrences).
          If the new finding is MORE severe, also raise severity and log
          ("escalated", key, "MEDIUM->HIGH"); otherwise log ("merged", key, "occurrences=N").
          Never downgrade. Store the new object, return False.
        """
        raise NotImplementedError

    def set_status(self, key: tuple[str, str], status: str, *, reason: str) -> Finding:
        """TODO: change status with a REQUIRED reason.
        - ValueError if status not in STATUSES or reason is blank.
        - Normalise key as (rule_id, asset.lower()); unknown key -> let KeyError rise.
        - Store replace(old, status=status); log ("status", key, "open->accepted: <reason>").
        - Return the new Finding.
        """
        raise NotImplementedError

    def __len__(self) -> int:
        """TODO: number of distinct findings."""
        raise NotImplementedError

    def get(self, rule_id: str, asset: str) -> Finding | None:
        """TODO: look up by (rule_id, asset.lower())."""
        raise NotImplementedError

    def prioritised(self, *, include_closed: bool = False) -> list[Finding]:
        """TODO: only status "open" unless include_closed. Sort by severity desc,
        occurrences desc, then rule_id, asset."""
        raise NotImplementedError

    def summary(self) -> dict[str, int]:
        """TODO: open findings per severity NAME, every level present, most severe first:
        {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 2, "LOW": 0, "INFO": 0}."""
        raise NotImplementedError

    @property
    def audit_log(self) -> tuple[AuditEntry, ...]:
        """TODO: return a tuple copy of the audit list (callers cannot change history)."""
        raise NotImplementedError

    def to_json(self) -> str:
        """TODO: json.dumps({"findings": [...], "summary": self.summary()}, indent=2, sort_keys=True)
        findings = prioritised(include_closed=True), each asdict(f) with "severity" as the NAME."""
        raise NotImplementedError

    @classmethod
    def from_json(cls, text: str) -> "FindingsRegister":
        """TODO: rebuild a register from to_json() output (Severity[name] turns "HIGH" back)."""
        raise NotImplementedError


if __name__ == "__main__":
    reg = FindingsRegister()
    reg.add(Finding("TLS_DISABLED", "web-01.example.com", Severity.MEDIUM, "TLS off"))
    reg.add(Finding("TLS_DISABLED", "WEB-01.example.com", Severity.HIGH, "TLS off"))
    reg.add(Finding("DEFAULT_PASSWORD", "db-01.example.com", Severity.CRITICAL))
    reg.add(Finding("DEBUG_ON", "dev-01.example.com", Severity.LOW))
    reg.set_status(("DEBUG_ON", "dev-01.example.com"), "accepted", reason="dev only, ticket SEC-1")
    for f in reg.prioritised():
        print(f.severity.name.ljust(8), f.rule_id.ljust(16), f.asset, "x", f.occurrences)
    print(reg.summary())
    for e in reg.audit_log:
        print(e.seq, e.action, e.key, e.detail)
