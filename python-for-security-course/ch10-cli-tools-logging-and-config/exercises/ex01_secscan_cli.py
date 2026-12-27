"""Chapter 10, exercise 01: `secscan`, a small CLI with subcommands and CI exit codes.

    python ex01_secscan_cli.py check-config app.json --fail-on medium --format json
    python ex01_secscan_cli.py hash app.json --algorithm sha256

Exit codes are the CLI's contract with CI (a pipeline step fails when the code is not 0):

    0   clean (no findings at or above --fail-on)
    1   the tool itself failed (file missing, bad JSON)
    2   findings at or above --fail-on
    64  usage error (bad arguments). argparse would use 2, which we reserve for findings.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch10-cli-tools-logging-and-config -k ex01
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
    """TODO: return findings as dicts {"rule", "severity", "detail"}, most severe first
    (then by rule name). Rules:

    - DEBUG_ENABLED (medium):            config["debug"] is True
    - TLS_DISABLED (high):               config["tls"]["enabled"] is not True
                                          (a MISSING tls section counts as off)
    - WILDCARD_CORS (medium):            "*" in config["cors_origins"] (may be missing)
    - ADMIN_ON_ALL_INTERFACES (high):    config["admin_bind"] == "0.0.0.0"

    The first one is done for you.
    """
    findings = []
    if config.get("debug") is True:
        findings.append({"rule": "DEBUG_ENABLED", "severity": "medium",
                         "detail": "debug mode exposes stack traces"})
    # TODO: the other three rules
    raise NotImplementedError


def file_digest(path: Path, algorithm: str = "sha256") -> str:
    """TODO: hashlib.new(algorithm), read the file in 64 KiB chunks ("rb"), return hexdigest()."""
    raise NotImplementedError


def build_parser() -> argparse.ArgumentParser:
    """TODO: prog="secscan", subparsers with dest="command", required=True.

    check-config  path (type=Path)  --fail-on {low,medium,high} default high
                                    --format {text,json} default text
    hash          path (type=Path)  --algorithm {sha256,sha512,blake2b} default sha256
    """
    raise NotImplementedError


def main(argv: list[str] | None = None, *, out=None, err=None) -> int:
    """TODO:
    1. out/err default to sys.stdout/sys.stderr (tests pass io.StringIO).
    2. parse_args(argv) inside try/except SystemExit: return EXIT_OK for code 0/None
       (that is --help), else EXIT_USAGE.
    3. Missing file -> message on err, return EXIT_ERROR.
    4. hash: print "<hexdigest>  <file name>" to out, return EXIT_OK.
    5. check-config: json.loads the file (bad JSON or not a dict -> err, EXIT_ERROR);
       print text lines ("HIGH    TLS_DISABLED ...") plus "N finding(s) in <name>",
       or for --format json: {"file": name, "findings": [...]}.
    6. Return EXIT_FINDINGS if any finding is at or above --fail-on, else EXIT_OK.
    """
    raise NotImplementedError


if __name__ == "__main__":
    sys.exit(main())
