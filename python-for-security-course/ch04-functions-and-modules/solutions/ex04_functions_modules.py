"""Chapter 04 solution: functions and modules - a small configuration checker.

Run it:  python python-for-security-course/ch04-functions-and-modules/solutions/ex04_functions_modules.py
"""

from __future__ import annotations

import json
from pathlib import Path

# Module-level constants: like package-level constants in a PL/SQL package spec.
DEFAULT_PASSWORDS = {"admin", "password", "changeme", "manager", "tiger", "oracle", "welcome1"}
SEVERITY = {
    "DEFAULT_PASSWORD": "critical",
    "TLS_DISABLED": "high",
    "WILDCARD_CORS": "high",
    "DEBUG_ENABLED": "medium",
}


def check_config(config: dict, *, allow_debug: bool = False) -> list[str]:
    """Return sorted finding codes for an application config dict.

    Missing keys are treated as the SAFE default only where that is true:
    a missing ``tls`` section means TLS is NOT enabled.
    """
    findings = []
    if config.get("debug", False) and not allow_debug:
        findings.append("DEBUG_ENABLED")
    if not config.get("tls", {}).get("enabled", False):
        findings.append("TLS_DISABLED")
    if str(config.get("admin_password", "")).lower() in DEFAULT_PASSWORDS:
        findings.append("DEFAULT_PASSWORD")
    if "*" in config.get("cors_origins", []):
        findings.append("WILDCARD_CORS")
    return sorted(findings)


def severity_of(code: str) -> str:
    """Severity for a finding code; unknown codes are 'medium' so they are not ignored."""
    return SEVERITY.get(code, "medium")


def report(config: dict, **options) -> list[str]:
    """One line per finding, most severe first: 'CRITICAL DEFAULT_PASSWORD'."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    codes = check_config(config, **options)
    codes.sort(key=lambda c: (order[severity_of(c)], c))
    return [f"{severity_of(c).upper()} {c}" for c in codes]


if __name__ == "__main__":
    cfg = json.loads((Path(__file__).resolve().parent.parent / "data" / "app_config.json").read_text(encoding="utf-8"))
    for line in report(cfg):
        print(line)
