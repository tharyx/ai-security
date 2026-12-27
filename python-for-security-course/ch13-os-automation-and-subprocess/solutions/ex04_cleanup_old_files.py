"""Chapter 13, exercise 4 (SOLUTION): delete old files safely, dry-run first.

A cleanup job is one of the most dangerous scripts a DBA or DevOps engineer writes:
a wrong variable and it deletes /u01 or C:\\. Guard rails:
  * the root must be inside an explicit allowed base, and never a filesystem root;
  * dry_run=True is the DEFAULT, so you see the list before anything goes;
  * only regular files, never directories, never through symlinks;
  * an age threshold and a file-name pattern.

Check:  python -m pytest python-for-security-course/ch13-os-automation-and-subprocess -k ex04
"""

from __future__ import annotations

import fnmatch
import os
import time
from pathlib import Path

DAY = 86400


class UnsafeCleanup(ValueError):
    """The cleanup root or settings were refused."""


def check_cleanup_root(root: str | Path, allowed_base: str | Path) -> Path:
    """Return the resolved root if it is a directory inside allowed_base, else raise UnsafeCleanup.

    Refused: a base that is a filesystem root (/, C:\\), the home directory itself,
    a root outside the base, and a root that does not exist.
    """
    base = Path(allowed_base).resolve()
    target = Path(root).resolve()
    if base == Path(base.anchor) or base == Path.home().resolve():
        raise UnsafeCleanup(f"allowed base {base} is too broad")
    if not target.is_dir():
        raise UnsafeCleanup(f"{target} is not an existing directory")
    if target != base and not target.is_relative_to(base):
        raise UnsafeCleanup(f"{target} is outside the allowed base {base}")
    return target


def find_old_files(root: str | Path, max_age_days: float, now: float | None = None, pattern: str = "*") -> list[Path]:
    """Regular files under root, last modified more than max_age_days ago, whose NAME matches pattern."""
    if max_age_days < 0:
        raise UnsafeCleanup("max_age_days must be >= 0")
    now = time.time() if now is None else now
    cutoff = now - max_age_days * DAY
    old: list[Path] = []
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for name in filenames:
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file():
                continue
            if fnmatch.fnmatch(name, pattern) and p.stat().st_mtime < cutoff:
                old.append(p)
    return sorted(old)


def cleanup(root, max_age_days: float, allowed_base, now: float | None = None,
            pattern: str = "*", dry_run: bool = True) -> dict:
    """Find old files and (only if dry_run is False) delete them.

    Returns {"dry_run": bool, "files": [relative posix paths], "bytes": total size, "errors": [...]}.
    """
    target = check_cleanup_root(root, allowed_base)
    files = find_old_files(target, max_age_days, now, pattern)
    report = {"dry_run": dry_run, "files": [], "bytes": 0, "errors": []}
    for p in files:
        rel = p.relative_to(target).as_posix()
        size = p.stat().st_size
        if not dry_run:
            try:
                p.unlink()
            except OSError as err:
                report["errors"].append(f"{rel}: {err}")
                continue
        report["files"].append(rel)
        report["bytes"] += size
    return report


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        logs = base / "logs"
        logs.mkdir()
        now = time.time()
        for name, age in (("alert_old.log", 40), ("alert_new.log", 1), ("keep.trc", 90)):
            f = logs / name
            f.write_bytes(b"FAKE log line\n")
            os.utime(f, (now - age * DAY, now - age * DAY))
        print(cleanup(logs, 30, base, now=now, pattern="*.log"))                 # dry run
        print(cleanup(logs, 30, base, now=now, pattern="*.log", dry_run=False))  # real
        print(sorted(p.name for p in logs.iterdir()))
