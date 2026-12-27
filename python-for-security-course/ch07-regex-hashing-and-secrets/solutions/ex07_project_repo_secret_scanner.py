"""Chapter 07 mini-project solution: a folder secret scanner with a hashed baseline.

It scans every text file under a folder, reports the file, line and rule with the match
MASKED, and gives each finding a stable SHA-256 id so known false positives can be
suppressed with a baseline (like the .secrets.baseline of real scanners).
Run it:  python python-for-security-course/ch07-regex-hashing-and-secrets/solutions/ex07_project_repo_secret_scanner.py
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
    """A stable id: the first 16 hex characters of SHA-256 over 'source:rule:raw_match'.

    The line number is NOT part of it, so moving a line does not change the id.
    """
    return hashlib.sha256(f"{source}:{rule}:{raw_match}".encode("utf-8")).hexdigest()[:16]


def scan_text(text: str, source: str = "<text>") -> list[dict]:
    """One dict per match: {"file", "line" (from 1), "rule", "match" (masked), "id"}, sorted by (line, rule)."""
    findings = []
    for number, line in enumerate(text.splitlines(), start=1):
        for rule, pattern in PATTERNS.items():
            for m in pattern.finditer(line):
                findings.append({
                    "file": source, "line": number, "rule": rule,
                    "match": mask(m.group()), "id": finding_id(source, rule, m.group()),
                })
    return sorted(findings, key=lambda f: (f["line"], f["rule"]))


def scan_folder(folder: Path, baseline: frozenset[str] | set[str] = frozenset()) -> list[dict]:
    """Scan every file under ``folder`` (skip SKIP_SUFFIXES); drop findings whose id is in ``baseline``.

    ``file`` is the path relative to the folder, with forward slashes. Sorted by (file, line, rule).
    """
    folder = Path(folder)
    findings = []
    for path in sorted(folder.rglob("*")):
        if not path.is_file() or path.suffix.lower() in SKIP_SUFFIXES:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        findings.extend(scan_text(text, path.relative_to(folder).as_posix()))
    kept = [f for f in findings if f["id"] not in baseline]
    return sorted(kept, key=lambda f: (f["file"], f["line"], f["rule"]))


def exit_code(findings: list[dict]) -> int:
    """1 if anything is left after the baseline, else 0 (a CI gate)."""
    return 1 if findings else 0


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        (root / "src" / "settings.txt").write_text(
            "debug = true\npassword = FAKE-pass-123\naws = " + "AKIA" + "IOSFODNN7EXAMPLE" + "\n", encoding="utf-8")
        (root / "README.txt").write_text("the password policy is long\n", encoding="utf-8")
        for f in scan_folder(root):
            print(f["file"], f["line"], f["rule"], f["match"], f["id"])
