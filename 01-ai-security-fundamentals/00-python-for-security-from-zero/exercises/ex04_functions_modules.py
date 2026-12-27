"""Lesson 04 exercise: functions and modules - a small configuration checker.

Check:  $env:PYZERO_DIR = "exercises"; python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero -k ex04
"""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_PASSWORDS = {"admin", "password", "changeme", "manager", "tiger", "oracle", "welcome1"}
SEVERITY = {
    "DEFAULT_PASSWORD": "critical",
    "TLS_DISABLED": "high",
    "WILDCARD_CORS": "high",
    "DEBUG_ENABLED": "medium",
}


def check_config(config: dict, *, allow_debug: bool = False) -> list[str]:
    """Return SORTED finding codes:

    DEBUG_ENABLED     config["debug"] is true and allow_debug is False
    TLS_DISABLED      config["tls"]["enabled"] is not true (a missing "tls" section counts as disabled)
    DEFAULT_PASSWORD  config["admin_password"], lower-cased, is in DEFAULT_PASSWORDS
    WILDCARD_CORS     "*" is in config["cors_origins"]
    """
    # TODO: use config.get("key", default) so a missing key never crashes the checker
    raise NotImplementedError("TODO ex04: check_config")


def severity_of(code: str) -> str:
    """SEVERITY[code], or "medium" for an unknown code."""
    # TODO: one dict method
    raise NotImplementedError("TODO ex04: severity_of")


def report(config: dict, **options) -> list[str]:
    """Lines like 'CRITICAL DEFAULT_PASSWORD', most severe first (ties sorted by code)."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    # TODO: codes = check_config(config, **options); sort with key=lambda c: (order[severity_of(c)], c)
    raise NotImplementedError("TODO ex04: report")


if __name__ == "__main__":
    cfg = json.loads((Path(__file__).resolve().parent.parent / "data" / "app_config.json").read_text(encoding="utf-8"))
    for line in report(cfg):
        print(line)
