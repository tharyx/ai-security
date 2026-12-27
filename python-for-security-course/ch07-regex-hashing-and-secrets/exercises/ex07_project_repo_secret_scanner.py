"""Chapter 07 mini-project: a folder secret scanner with a hashed baseline.

Scan every text file under a folder, report file, line and rule with the match MASKED,
and give each finding a stable SHA-256 id so known false positives can be suppressed
with a baseline (like the .secrets.baseline of real scanners).
Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch07-regex-hashing-and-secrets -k project
"""

from __future__ import annotations

import hashlib
import re
import tempfile
from pathlib import Path

PATTERNS = {
    "AWS_ACCESS_KEY": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "PRIVATE_KEY": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "PASSWORD_ASSIGNMENT": re.compile(r"\b(?:password|passwd|pwd)\s*[=:]\s*\S+", re.IGNORECASE),
    "GENERIC_API_KEY": re.compile(r"\b(?:api[_-]?key|token)\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{16,}", re.IGNORECASE),
}
SKIP_SUFFIXES = {".png", ".jpg", ".zip", ".pdf"}


def mask(value: str, keep: int = 4) -> str:
    """GIVEN (your ex01 mask_secret)."""
    if len(value) <= keep:
        return "*" * len(value)
    return "*" * (len(value) - keep) + value[-keep:]


def finding_id(source: str, rule: str, raw_match: str) -> str:
    """The first 16 hex characters of SHA-256 over f"{source}:{rule}:{raw_match}" (UTF-8).

    The line number is NOT part of it, so moving a line does not change the id.
    """
    # TODO: hashlib.sha256(...encode("utf-8")).hexdigest()[:16]
    raise NotImplementedError("TODO ex07 project: finding_id")


def scan_text(text: str, source: str = "<text>") -> list[dict]:
    """One dict per match: {"file": source, "line": n (from 1), "rule": name,
    "match": mask(raw match), "id": finding_id(source, rule, raw match)}, sorted by (line, rule).
    """
    # TODO: for number, line in enumerate(text.splitlines(), start=1): for rule, pattern in PATTERNS.items():
    #       for m in pattern.finditer(line): ...
    raise NotImplementedError("TODO ex07 project: scan_text")


def scan_folder(folder: Path, baseline: frozenset[str] | set[str] = frozenset()) -> list[dict]:
    """Scan every file under `folder` (folder.rglob("*")), skipping SKIP_SUFFIXES (any case).

    Read with encoding="utf-8", errors="replace". "file" is the path relative to the folder with
    forward slashes (path.relative_to(folder).as_posix()). Drop findings whose id is in `baseline`.
    Sorted by (file, line, rule).
    """
    raise NotImplementedError("TODO ex07 project: scan_folder")


def exit_code(findings: list[dict]) -> int:
    """1 if anything is left after the baseline, else 0 (a CI gate)."""
    raise NotImplementedError("TODO ex07 project: exit_code")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        (root / "src" / "settings.txt").write_text(
            "debug = true\npassword = FAKE-pass-123\naws = " + "AKIA" + "IOSFODNN7EXAMPLE" + "\n", encoding="utf-8")
        (root / "README.txt").write_text("the password policy is long\n", encoding="utf-8")
        for f in scan_folder(root):
            print(f["file"], f["line"], f["rule"], f["match"], f["id"])
