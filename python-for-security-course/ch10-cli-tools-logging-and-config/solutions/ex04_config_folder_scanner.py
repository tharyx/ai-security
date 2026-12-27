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
    """{"a": {"b": 1}} -> {"a.b": 1}. Keys are lower-cased. Lists are kept as values."""
    out = {}
    if isinstance(data, dict):
        for key, value in data.items():
            name = f"{prefix}.{key}".lower() if prefix else str(key).lower()
            if isinstance(value, dict):
                out.update(flatten(value, name))
            else:
                out[name] = value
    return out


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
    if _last(key) in TLS_VERIFY_KEYS and _truthy(value) is False:
        return ("TLS_VERIFY_DISABLED", "high", str(value))


def rule_secret(key, value):
    name = _last(key)
    if not any(word in name for word in SECRET_WORDS) or not isinstance(value, str) or not value:
        return None
    if value.startswith(SECRET_REFERENCE_PREFIXES):
        return None                        # a reference to a secret store is the GOOD pattern
    if value.strip().lower() in DEFAULT_PASSWORDS:
        return ("DEFAULT_CREDENTIAL", "critical", "[hidden]")
    return ("PLAINTEXT_SECRET", "high", "[hidden]")


def rule_bind_all(key, value):
    if _last(key) in BIND_KEYS and str(value).strip() in ("0.0.0.0", "::", "[::]"):
        return ("BIND_ALL_INTERFACES", "medium", str(value))


def rule_cors(key, value):
    if "cors" in key and (value == "*" or (isinstance(value, list) and "*" in value)):
        return ("WILDCARD_CORS", "medium", "*")


def rule_plain_http(key, value):
    if isinstance(value, str) and value.lower().startswith("http://"):
        host = value[7:].split("/", 1)[0].split(":", 1)[0].lower()
        if host not in ("localhost", "127.0.0.1", "[::1]"):
            return ("INSECURE_HTTP_URL", "low", value)


RULES = [rule_debug, rule_tls_verify, rule_secret, rule_bind_all, rule_cors, rule_plain_http]


# ---- scanning -----------------------------------------------------------

def scan_file(path: Path, display_name: str) -> list[dict]:
    try:
        pairs = read_pairs(path)
    except (ValueError, UnicodeDecodeError, OSError) as exc:
        return [{"file": display_name, "key": "-", "rule": "PARSE_ERROR", "severity": "medium",
                 "evidence": str(exc)[:120]}]
    findings = []
    for key, value in pairs.items():
        for rule in RULES:
            hit = rule(key, value)
            if hit:
                rule_id, severity, evidence = hit
                findings.append({"file": display_name, "key": key, "rule": rule_id,
                                 "severity": severity, "evidence": evidence})
    return findings


def scan_folder(folder: str | Path) -> tuple[list[dict], int]:
    """Return (findings sorted most severe first, number of files scanned)."""
    root = Path(folder)
    files = sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in SUFFIXES)
    findings = []
    for path in files:
        findings.extend(scan_file(path, path.relative_to(root).as_posix()))
    findings.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], f["file"], f["key"], f["rule"]))
    return findings, len(files)


def summarise(findings: list[dict]) -> dict:
    counts = {level: 0 for level in sorted(SEVERITY_RANK, key=SEVERITY_RANK.get, reverse=True)}
    for f in findings:
        counts[f["severity"]] += 1
    return counts


def format_table(findings: list[dict]) -> str:
    headers = ("SEVERITY", "FILE", "KEY", "RULE", "EVIDENCE")
    rows = [(f["severity"].upper(), f["file"], f["key"], f["rule"], f["evidence"]) for f in findings]
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)]
    lines = ["  ".join(str(v).ljust(w) for v, w in zip(row, widths)).rstrip() for row in [headers, *rows]]
    lines.insert(1, "  ".join("-" * w for w in widths))
    return "\n".join(lines)


def build_report(findings: list[dict], scanned: int) -> dict:
    return {"scanned_files": scanned, "summary": summarise(findings), "findings": findings}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="config-scan", description="Scan config files for insecure settings")
    p.add_argument("folder", type=Path)
    p.add_argument("--fail-on", choices=list(SEVERITY_RANK), default="high")
    p.add_argument("--format", choices=["table", "json"], default="table")
    p.add_argument("--json", dest="json_out", type=Path, help="also write the JSON report here")
    return p


def main(argv: list[str] | None = None, *, out=None, err=None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code in (0, None) else EXIT_USAGE
    if not args.folder.is_dir():
        print(f"config-scan: error: not a folder: {args.folder}", file=err)
        return EXIT_ERROR

    findings, scanned = scan_folder(args.folder)
    report = build_report(findings, scanned)
    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.format == "json":
        print(json.dumps(report, indent=2), file=out)
    else:
        print(format_table(findings) if findings else "no findings", file=out)
        summary = ", ".join(f"{k}={v}" for k, v in report["summary"].items())
        print(f"\n{scanned} file(s) scanned, {len(findings)} finding(s): {summary}", file=out)

    threshold = SEVERITY_RANK[args.fail_on]
    blocking = any(SEVERITY_RANK[f["severity"]] >= threshold for f in findings)
    return EXIT_FINDINGS if blocking else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
