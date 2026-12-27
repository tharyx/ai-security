"""Chapter 09, mini-project: a tiny findings register.

The register is what a vulnerability-management or audit team keeps: every finding,
deduplicated, prioritised, exportable, with an append-only audit trail of what
changed. It puts the whole chapter together:

- Severity (IntEnum) sorts correctly.
- Finding (frozen dataclass) cannot be edited in place; changes create a NEW object
  with dataclasses.replace(), and the register records the change.
- AuditEntry (frozen) records are only ever appended; .audit_log returns a tuple
  so callers cannot delete history.

The file is self-contained (it does not import ex01) so it runs on its own.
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

    # ---- writing -------------------------------------------------------
    def _log(self, action: str, key: tuple[str, str], detail: str = "") -> None:
        self._audit.append(AuditEntry(len(self._audit) + 1, action, key, detail))

    def add(self, finding: Finding) -> bool:
        """Add a finding. Return True if it is new, False if it merged into an existing one.

        A duplicate (same key) adds its occurrences. If it is MORE severe, the stored
        finding is escalated to the higher severity. It is never downgraded.
        """
        old = self._items.get(finding.key)
        if old is None:
            self._items[finding.key] = finding
            self._log("added", finding.key, finding.severity.name)
            return True
        merged = replace(old, occurrences=old.occurrences + finding.occurrences)
        if finding.severity > old.severity:
            merged = replace(merged, severity=finding.severity)
            self._log("escalated", finding.key, f"{old.severity.name}->{finding.severity.name}")
        else:
            self._log("merged", finding.key, f"occurrences={merged.occurrences}")
        self._items[finding.key] = merged
        return False

    def set_status(self, key: tuple[str, str], status: str, *, reason: str) -> Finding:
        """Accepting a risk or closing a finding needs a reason (auditors ask)."""
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        if not reason.strip():
            raise ValueError("a reason is required")
        key = (key[0], key[1].lower())
        old = self._items[key]                       # KeyError if unknown: let it rise
        new = replace(old, status=status)
        self._items[key] = new
        self._log("status", key, f"{old.status}->{status}: {reason.strip()}")
        return new

    # ---- reading -------------------------------------------------------
    def __len__(self) -> int:
        return len(self._items)

    def get(self, rule_id: str, asset: str) -> Finding | None:
        return self._items.get((rule_id, asset.lower()))

    def prioritised(self, *, include_closed: bool = False) -> list[Finding]:
        """Open work first: severity desc, then occurrences desc, then rule, asset."""
        items = [f for f in self._items.values() if include_closed or f.status == "open"]
        return sorted(items, key=lambda f: (-f.severity, -f.occurrences, f.rule_id, f.asset))

    def summary(self) -> dict[str, int]:
        """Open findings per severity name, every level present (zeros included)."""
        counts = {s.name: 0 for s in sorted(Severity, reverse=True)}
        for f in self._items.values():
            if f.status == "open":
                counts[f.severity.name] += 1
        return counts

    @property
    def audit_log(self) -> tuple[AuditEntry, ...]:
        return tuple(self._audit)                    # a copy callers cannot change

    # ---- export / import -----------------------------------------------
    def to_json(self) -> str:
        rows = []
        for f in self.prioritised(include_closed=True):
            row = asdict(f)
            row["severity"] = f.severity.name
            rows.append(row)
        return json.dumps({"findings": rows, "summary": self.summary()}, indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "FindingsRegister":
        data = json.loads(text)
        reg = cls()
        for row in data.get("findings", []):
            reg.add(Finding(
                rule_id=str(row["rule_id"]),
                asset=str(row["asset"]),
                severity=Severity[str(row["severity"]).upper()],
                title=str(row.get("title", "")),
                occurrences=int(row.get("occurrences", 1)),
                status=str(row.get("status", "open")),
            ))
        return reg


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
