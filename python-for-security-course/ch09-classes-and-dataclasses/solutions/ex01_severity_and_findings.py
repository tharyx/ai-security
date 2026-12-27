"""Chapter 09, exercise 01: a Severity enum and a frozen Finding dataclass.

A finding is one row in a security report: "rule X fired on asset Y, this bad".
Two findings with the same (rule_id, asset) are the same problem, even if the title
text differs. Severity must sort as a number, not as text ("high" < "low" as text!).
"""

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Ordered severities. IntEnum members compare like the numbers behind them."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, text: str) -> "Severity":
        """'High', ' high ', 'HIGH' -> Severity.HIGH. Unknown text -> ValueError."""
        if not isinstance(text, str):
            raise ValueError(f"severity must be text, got {type(text).__name__}")
        name = text.strip().upper()
        try:
            return cls[name]
        except KeyError:
            raise ValueError(f"unknown severity: {text!r}") from None


@dataclass(frozen=True)
class Finding:
    """One finding. frozen=True: once created it cannot be changed (audit friendly)."""

    rule_id: str
    asset: str
    severity: Severity
    title: str = ""
    tags: tuple[str, ...] = field(default=())   # a tuple, not a list: frozen means frozen

    def __post_init__(self) -> None:
        # Validation runs once, right after __init__. A frozen class cannot do
        # self.x = ..., so we use object.__setattr__ to normalise values.
        if not self.rule_id or not self.asset:
            raise ValueError("rule_id and asset are required")
        if not isinstance(self.severity, Severity):
            object.__setattr__(self, "severity", Severity.parse(str(self.severity)))
        object.__setattr__(self, "asset", self.asset.strip().lower())

    @property
    def key(self) -> tuple[str, str]:
        """The identity of the problem: same rule on the same asset."""
        return (self.rule_id, self.asset)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "asset": self.asset,
            "severity": self.severity.name,
            "title": self.title,
            "tags": list(self.tags),
        }


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Most severe first; ties broken by rule_id, then asset (stable, predictable)."""
    return sorted(findings, key=lambda f: (-f.severity, f.rule_id, f.asset))


def at_least(findings: list[Finding], minimum: Severity) -> list[Finding]:
    """Findings whose severity is >= minimum, in sorted order."""
    return [f for f in sort_findings(findings) if f.severity >= minimum]


if __name__ == "__main__":
    demo = [
        Finding("TLS_DISABLED", "web-01.example.com", Severity.HIGH, "TLS is off"),
        Finding("DEBUG_ON", "web-01.example.com", Severity.parse("medium")),
        Finding("DEFAULT_PASSWORD", "DB-01.example.com", Severity.CRITICAL),
    ]
    for f in sort_findings(demo):
        print(f.severity.name.ljust(8), f.rule_id, f.asset)
