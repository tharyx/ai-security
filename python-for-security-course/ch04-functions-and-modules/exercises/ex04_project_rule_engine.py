"""Chapter 04 mini-project: a pluggable rule engine with a CI exit code.

Each rule is a function: config dict in, list of findings out. The engine runs a list
of rules (functions are values), sorts the findings and decides the CI exit code.
Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch04-functions-and-modules -k project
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
    # TODO: tuple(int(part) for part in text.split("."))
    raise NotImplementedError("TODO ex04 project: version_tuple")


def rule_tls_version(config: dict, *, minimum: str = "1.2") -> list[dict]:
    """[finding("TLS_TOO_OLD", "high")] if config["tls"]["min_version"] is missing or below `minimum`, else []."""
    # TODO: config.get("tls", {}).get("min_version"); compare with version_tuple
    raise NotImplementedError("TODO ex04 project: rule_tls_version")


def rule_admin_user(config: dict) -> list[dict]:
    """[finding("DEFAULT_ADMIN_NAME", "medium")] if admin_user, lower-cased, is in DEFAULT_ADMIN_NAMES, else []."""
    raise NotImplementedError("TODO ex04 project: rule_admin_user")


def rule_token_budget(config: dict, *, limit: int = 8000) -> list[dict]:
    """An LLM app needs a token budget (cost and denial-of-wallet control):

    no "max_tokens" key      -> [finding("TOKEN_BUDGET_MISSING", "low")]
    max_tokens above `limit` -> [finding("TOKEN_BUDGET_TOO_HIGH", "medium")]
    otherwise                -> []
    """
    raise NotImplementedError("TODO ex04 project: rule_token_budget")


DEFAULT_RULES = [rule_tls_version, rule_admin_user, rule_token_budget]


def run_rules(config: dict, rules: list | None = None) -> list[dict]:
    """Run every rule (DEFAULT_RULES when `rules` is None) and return all findings,
    sorted by SEVERITY_ORDER (most severe first), then by code."""
    # TODO: findings.extend(rule(config)) in a loop; sorted(..., key=lambda f: (SEVERITY_ORDER[f["severity"]], f["code"]))
    raise NotImplementedError("TODO ex04 project: run_rules")


def exit_code(findings: list[dict], *, fail_on: str = "high") -> int:
    """1 (fail the build) if any finding is at `fail_on` severity or worse, else 0."""
    raise NotImplementedError("TODO ex04 project: exit_code")


if __name__ == "__main__":
    cfg = json.loads((Path(__file__).resolve().parent.parent / "data" / "app_config.json").read_text(encoding="utf-8"))
    results = run_rules(cfg)
    for f in results:
        print(f["severity"].upper(), f["code"])
    sys.exit(exit_code(results))
