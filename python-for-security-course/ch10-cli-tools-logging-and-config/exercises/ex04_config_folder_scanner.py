"""Chapter 10, mini-project: scan a folder of config files for insecure settings.

    python ex04_config_folder_scanner.py ../data/configs --fail-on high --json report.json

It reads .json, .ini/.cfg and .env files, flattens them into "section.key" = value
pairs, runs a list of small rule functions over each pair, and prints a table. Exit
codes follow the same contract as exercise 01:

    0 clean   1 tool error (folder missing)   2 findings at/above --fail-on   64 usage error

Safety rules the scanner follows itself:
- It never prints a secret's value: evidence for secret rules is "[hidden]".
- One unreadable file is a PARSE_ERROR finding, not a crash: a scanner that stops at
  the first bad file silently skips everything after it.
- It only reads files. It does not follow URLs it finds or "test" passwords.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch10-cli-tools-logging-and-config -k ex04

Given: read_pairs, the rule helpers, rule_debug (an example rule), format_table, build_parser.
Yours: flatten, the other five rules, scan_file, scan_folder, summarise, build_report, main.
"""

import argparse
import configparser
import json
import sys
from pathlib import Path

EXIT_OK, EXIT_ERROR, EXIT_FINDINGS, EXIT_USAGE = 0, 1, 2, 64
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SUFFIXES = {".json", ".ini", ".cfg", ".env"}

SECRET_WORDS = ("password", "passwd", "secret", "token", "api_key", "apikey")
SECRET_REFERENCE_PREFIXES = ("${", "vault:", "env:", "arn:aws:secretsmanager:", "secretref:")
DEFAULT_PASSWORDS = {"tiger", "manager", "admin", "password", "changeme", "welcome1"}
TLS_VERIFY_KEYS = {"verify_tls", "tls_verify", "ssl_verify", "sslverify", "verify_ssl", "verify"}
BIND_KEYS = {"bind", "listen", "bind_address", "host"}
TRUE_TEXT = {"1", "true", "yes", "on"}
FALSE_TEXT = {"0", "false", "no", "off"}


# ---- reading --------------------------------------------------------------

def flatten(data, prefix: str = "") -> dict:
    """TODO: {"a": {"b": 1}} -> {"a.b": 1}. Lower-case every key. Recurse into dicts;
    keep lists and other values as they are. Non-dict input -> {}.
    """
    raise NotImplementedError


def read_pairs(path: Path) -> dict:
    """Return flattened key -> value for one file. Raises ValueError if it cannot be parsed."""
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            return flatten(json.loads(text))
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON: {exc.msg} (line {exc.lineno})") from None
    if suffix in (".ini", ".cfg"):
        parser = configparser.ConfigParser(interpolation=None)   # no %(x)s surprises
        try:
            parser.read_string(text)
        except configparser.Error as exc:
            raise ValueError(f"invalid INI: {exc}") from None
        return {f"{s}.{k}".lower(): v for s in parser.sections() for k, v in parser[s].items()}
    if suffix == ".env":
        pairs = {}
        for n, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise ValueError(f"invalid .env line {n}")
            key, _, value = line.partition("=")
            pairs[key.strip().removeprefix("export ").strip().lower()] = value.strip().strip("'\"")
        return pairs
    raise ValueError(f"unsupported file type: {suffix}")


# ---- rules: each takes (key, value) and returns (rule, severity, evidence) or None -------

def _truthy(value) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        if text in TRUE_TEXT:
            return True
        if text in FALSE_TEXT:
            return False
    return None


def _last(key: str) -> str:
    return key.rsplit(".", 1)[-1]


def rule_debug(key, value):
    if _last(key) == "debug" and _truthy(value) is True:
        return ("DEBUG_ENABLED", "medium", str(value))


def rule_tls_verify(key, value):
    """TODO: if the LAST key part is in TLS_VERIFY_KEYS and _truthy(value) is False:
    return ("TLS_VERIFY_DISABLED", "high", str(value)).
    """
    raise NotImplementedError


def rule_secret(key, value):
    """TODO: for a last key part containing any SECRET_WORDS and a non-empty str value:
    - value starts with SECRET_REFERENCE_PREFIXES -> None (a secret-store reference is GOOD);
    - value (stripped, lower) in DEFAULT_PASSWORDS -> ("DEFAULT_CREDENTIAL", "critical", "[hidden]");
    - else -> ("PLAINTEXT_SECRET", "high", "[hidden]").
    Never put the value itself in the evidence.
    """
    raise NotImplementedError


def rule_bind_all(key, value):
    """TODO: last key part in BIND_KEYS and the value (as str, stripped) is "0.0.0.0", "::" or "[::]"
    -> ("BIND_ALL_INTERFACES", "medium", str(value)).
    """
    raise NotImplementedError


def rule_cors(key, value):
    """TODO: "cors" anywhere in the key and value == "*" or a list containing "*"
    -> ("WILDCARD_CORS", "medium", "*").
    """
    raise NotImplementedError


def rule_plain_http(key, value):
    """TODO: a str value starting with "http://" (any case) whose host is not localhost,
    127.0.0.1 or [::1] -> ("INSECURE_HTTP_URL", "low", value).
    """
    raise NotImplementedError


RULES = [rule_debug, rule_tls_verify, rule_secret, rule_bind_all, rule_cors, rule_plain_http]


# ---- scanning -----------------------------------------------------------

def scan_file(path: Path, display_name: str) -> list[dict]:
    """TODO: read_pairs(path); on ValueError, UnicodeDecodeError or OSError return ONE finding
    {"file": display_name, "key": "-", "rule": "PARSE_ERROR", "severity": "medium", "evidence": str(exc)[:120]}.
    Otherwise run every rule in RULES on every (key, value) and return a finding dict
    {"file", "key", "rule", "severity", "evidence"} for each hit.
    """
    raise NotImplementedError


def scan_folder(folder: str | Path) -> tuple[list[dict], int]:
    """TODO: return (findings, number_of_files_scanned).
    Files: root.rglob("*"), regular files whose lower-case suffix is in SUFFIXES, sorted.
    display_name = path.relative_to(root).as_posix().
    Sort findings by severity rank desc, then file, key, rule.
    """
    raise NotImplementedError


def summarise(findings: list[dict]) -> dict:
    """TODO: {"critical": n, "high": n, "medium": n, "low": n} in that order, zeros included."""
    raise NotImplementedError


def format_table(findings: list[dict]) -> str:
    headers = ("SEVERITY", "FILE", "KEY", "RULE", "EVIDENCE")
    rows = [(f["severity"].upper(), f["file"], f["key"], f["rule"], f["evidence"]) for f in findings]
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)]
    lines = ["  ".join(str(v).ljust(w) for v, w in zip(row, widths)).rstrip() for row in [headers, *rows]]
    lines.insert(1, "  ".join("-" * w for w in widths))
    return "\n".join(lines)


def build_report(findings: list[dict], scanned: int) -> dict:
    """TODO: {"scanned_files": scanned, "summary": summarise(findings), "findings": findings}."""
    raise NotImplementedError


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="config-scan", description="Scan config files for insecure settings")
    p.add_argument("folder", type=Path)
    p.add_argument("--fail-on", choices=list(SEVERITY_RANK), default="high")
    p.add_argument("--format", choices=["table", "json"], default="table")
    p.add_argument("--json", dest="json_out", type=Path, help="also write the JSON report here")
    return p


def main(argv: list[str] | None = None, *, out=None, err=None) -> int:
    """TODO: same exit-code contract as exercise 01.
    - parse args (SystemExit -> EXIT_OK for 0/None, else EXIT_USAGE);
    - folder not a directory -> message on err, EXIT_ERROR;
    - scan, build the report; if --json PATH write it (indent=2);
    - --format json prints the report; table prints format_table (or "no findings") and a
      summary line "N file(s) scanned, M finding(s): critical=.., high=.., ...";
    - EXIT_FINDINGS if any finding is at or above --fail-on, else EXIT_OK.
    """
    raise NotImplementedError


if __name__ == "__main__":
    sys.exit(main())
