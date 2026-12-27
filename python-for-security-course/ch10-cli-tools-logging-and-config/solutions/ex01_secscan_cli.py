"""Chapter 10, exercise 01: `secscan`, a small CLI with subcommands and CI exit codes.

    python ex01_secscan_cli.py check-config app.json --fail-on medium --format json
    python ex01_secscan_cli.py hash app.json --algorithm sha256

Exit codes are the CLI's contract with CI (a pipeline step fails when the code is not 0):

    0   clean (no findings at or above --fail-on)
    1   the tool itself failed (file missing, bad JSON)
    2   findings at or above --fail-on
    64  usage error (bad arguments). argparse would use 2, which we reserve for findings.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

EXIT_OK, EXIT_ERROR, EXIT_FINDINGS, EXIT_USAGE = 0, 1, 2, 64
LEVELS = {"low": 1, "medium": 2, "high": 3}
ALGORITHMS = ("sha256", "sha512", "blake2b")     # no md5/sha1: weak for integrity


def check_config(config: dict) -> list[dict]:
    """Return findings as dicts {"rule", "severity", "detail"}, sorted most severe first."""
    findings = []
    if config.get("debug") is True:
        findings.append({"rule": "DEBUG_ENABLED", "severity": "medium",
                         "detail": "debug mode exposes stack traces"})
    tls = config.get("tls")
    if not isinstance(tls, dict) or tls.get("enabled") is not True:
        findings.append({"rule": "TLS_DISABLED", "severity": "high",
                         "detail": "tls.enabled is not true (missing counts as off)"})
    if "*" in config.get("cors_origins", []):
        findings.append({"rule": "WILDCARD_CORS", "severity": "medium",
                         "detail": "any website can call this API from a browser"})
    if config.get("admin_bind") == "0.0.0.0":
        findings.append({"rule": "ADMIN_ON_ALL_INTERFACES", "severity": "high",
                         "detail": "admin port listens on every interface"})
    return sorted(findings, key=lambda f: (-LEVELS[f["severity"]], f["rule"]))


def file_digest(path: Path, algorithm: str = "sha256") -> str:
    """Hash a file in chunks (works for a 10 GB log without loading it into memory)."""
    h = hashlib.new(algorithm)
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secscan", description="Tiny security scanner")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check-config", help="check a JSON config for insecure settings")
    p_check.add_argument("path", type=Path)
    p_check.add_argument("--fail-on", choices=list(LEVELS), default="high",
                         help="lowest severity that makes the exit code 2 (default: high)")
    p_check.add_argument("--format", choices=["text", "json"], default="text")

    p_hash = sub.add_parser("hash", help="print a file's digest")
    p_hash.add_argument("path", type=Path)
    p_hash.add_argument("--algorithm", choices=ALGORITHMS, default="sha256")
    return parser


def main(argv: list[str] | None = None, *, out=None, err=None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:          # argparse exits on --help (0) and on bad args (2)
        return EXIT_OK if exc.code in (0, None) else EXIT_USAGE

    if not args.path.is_file():
        print(f"secscan: error: file not found: {args.path}", file=err)
        return EXIT_ERROR

    if args.command == "hash":
        print(f"{file_digest(args.path, args.algorithm)}  {args.path.name}", file=out)
        return EXIT_OK

    try:
        config = json.loads(args.path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        print(f"secscan: error: {args.path.name} is not valid JSON: {exc}", file=err)
        return EXIT_ERROR
    if not isinstance(config, dict):
        print("secscan: error: config must be a JSON object", file=err)
        return EXIT_ERROR

    findings = check_config(config)
    if args.format == "json":
        print(json.dumps({"file": args.path.name, "findings": findings}, indent=2), file=out)
    else:
        for f in findings:
            print(f"{f['severity'].upper():<7} {f['rule']:<24} {f['detail']}", file=out)
        print(f"{len(findings)} finding(s) in {args.path.name}", file=out)

    threshold = LEVELS[args.fail_on]
    blocking = [f for f in findings if LEVELS[f["severity"]] >= threshold]
    return EXIT_FINDINGS if blocking else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
