"""Chapter 04 mini-project solution: a pluggable rule engine with a CI exit code.

Each rule is a function: config dict in, list of findings out. The engine runs a list
of rules (functions are values), sorts the findings and decides the CI exit code.
Run it:  python python-for-security-course/ch04-functions-and-modules/solutions/ex04_project_rule_engine.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
DEFAULT_ADMIN_NAMES = {"admin", "administrator", "root", "sa", "system"}


def finding(code: str, severity: str) -> dict:
    """GIVEN: one finding as a small dict."""
    return {"code": code, "severity": severity}


def version_tuple(text: str) -> tuple[int, ...]:
    """'1.2' -> (1, 2). Compare versions as tuples of ints, never as strings ('1.10' > '1.9')."""
    return tuple(int(part) for part in text.split("."))


def rule_tls_version(config: dict, *, minimum: str = "1.2") -> list[dict]:
    """TLS_TOO_OLD (high) if tls.min_version is missing or below ``minimum``."""
    found = config.get("tls", {}).get("min_version")
    if found is None or version_tuple(str(found)) < version_tuple(minimum):
        return [finding("TLS_TOO_OLD", "high")]
    return []


def rule_admin_user(config: dict) -> list[dict]:
    """DEFAULT_ADMIN_NAME (medium) if admin_user is a well-known default name, in any case."""
    if str(config.get("admin_user", "")).lower() in DEFAULT_ADMIN_NAMES:
        return [finding("DEFAULT_ADMIN_NAME", "medium")]
    return []


def rule_token_budget(config: dict, *, limit: int = 8000) -> list[dict]:
    """An LLM app needs a token budget: TOKEN_BUDGET_MISSING (low) or TOKEN_BUDGET_TOO_HIGH (medium)."""
    if "max_tokens" not in config:
        return [finding("TOKEN_BUDGET_MISSING", "low")]
    if config["max_tokens"] > limit:
        return [finding("TOKEN_BUDGET_TOO_HIGH", "medium")]
    return []


DEFAULT_RULES = [rule_tls_version, rule_admin_user, rule_token_budget]


def run_rules(config: dict, rules: list | None = None) -> list[dict]:
    """Run every rule on the config; findings sorted by severity (most severe first), then code."""
    findings = []
    for rule in rules if rules is not None else DEFAULT_RULES:
        findings.extend(rule(config))
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f["severity"]], f["code"]))


def exit_code(findings: list[dict], *, fail_on: str = "high") -> int:
    """1 (fail the build) if any finding is at ``fail_on`` severity or worse, else 0."""
    limit = SEVERITY_ORDER[fail_on]
    return 1 if any(SEVERITY_ORDER[f["severity"]] <= limit for f in findings) else 0


if __name__ == "__main__":
    cfg = json.loads((Path(__file__).resolve().parent.parent / "data" / "app_config.json").read_text(encoding="utf-8"))
    results = run_rules(cfg)
    for f in results:
        print(f["severity"].upper(), f["code"])
    sys.exit(exit_code(results))
