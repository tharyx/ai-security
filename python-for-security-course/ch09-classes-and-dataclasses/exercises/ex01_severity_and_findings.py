"""Chapter 09, exercise 01: a Severity enum and a frozen Finding dataclass.

A finding is one row in a security report: "rule X fired on asset Y, this bad".
Two findings with the same (rule_id, asset) are the same problem, even if the title
text differs. Severity must sort as a number, not as text ("high" < "low" as text!).

Check your work (PowerShell, repository root):
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch09-classes-and-dataclasses -k ex01
    Remove-Item Env:PYSEC_ANSWERS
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
        """'High', ' high ', 'HIGH' -> Severity.HIGH. Unknown text or non-text -> ValueError.

        TODO: strip + upper the text, then look it up with cls[name].
              cls[name] raises KeyError for unknown names: turn that into ValueError.
        """
        raise NotImplementedError


@dataclass   # TODO: make this frozen, so a finding cannot be edited after it is created
class Finding:
    rule_id: str
    asset: str
    severity: Severity
    title: str = ""
    tags: tuple[str, ...] = field(default=())

    def __post_init__(self) -> None:
        """TODO:
        - raise ValueError if rule_id or asset is empty;
        - if severity is not a Severity (for example the text "high"), convert it with
          Severity.parse(str(...));
        - store asset stripped and lower-cased.
        Hint: on a frozen dataclass use object.__setattr__(self, "asset", new_value).
        """
        raise NotImplementedError

    @property
    def key(self) -> tuple[str, str]:
        """TODO: return (rule_id, asset)."""
        raise NotImplementedError

    def to_dict(self) -> dict:
        """TODO: {"rule_id", "asset", "severity" (the NAME, e.g. "HIGH"), "title", "tags" (a list)}."""
        raise NotImplementedError


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """TODO: most severe first; ties broken by rule_id, then asset.
    Hint: sorted(findings, key=lambda f: (-f.severity, ...))."""
    raise NotImplementedError


def at_least(findings: list[Finding], minimum: Severity) -> list[Finding]:
    """TODO: findings with severity >= minimum, in sort_findings order."""
    raise NotImplementedError


if __name__ == "__main__":
    demo = [
        Finding("TLS_DISABLED", "web-01.example.com", Severity.HIGH, "TLS is off"),
        Finding("DEBUG_ON", "web-01.example.com", Severity.parse("medium")),
        Finding("DEFAULT_PASSWORD", "DB-01.example.com", Severity.CRITICAL),
    ]
    for f in sort_findings(demo):
        print(f.severity.name.ljust(8), f.rule_id, f.asset)
