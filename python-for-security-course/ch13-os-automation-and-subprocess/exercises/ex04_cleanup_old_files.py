"""Chapter 13, exercise 4: delete old files safely, dry-run first.

A cleanup job is one of the most dangerous scripts a DBA or DevOps engineer writes:
a wrong variable and it deletes /u01 or C:\\. Guard rails:
  * the root must be inside an explicit allowed base, and never a filesystem root;
  * dry_run=True is the DEFAULT, so you see the list before anything goes;
  * only regular files, never directories, never through symlinks;
  * an age threshold and a file-name pattern.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch13-os-automation-and-subprocess -k ex04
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
    # TODO: base = Path(allowed_base).resolve(); target = Path(root).resolve()
    #       refuse base == Path(base.anchor) or base == Path.home().resolve()
    #       refuse a target that is not an existing dir, or not base and not target.is_relative_to(base)
    #       return target
    raise NotImplementedError("TODO ch13 ex04: check_cleanup_root")


def find_old_files(root: str | Path, max_age_days: float, now: float | None = None, pattern: str = "*") -> list[Path]:
    """Regular files under root, last modified more than max_age_days ago, whose NAME matches pattern."""
    # TODO: refuse negative max_age_days; cutoff = now - max_age_days * DAY (now defaults to time.time())
    #       os.walk(root, followlinks=False); skip symlinks and non-files
    #       keep files where fnmatch.fnmatch(name, pattern) and p.stat().st_mtime < cutoff; return sorted
    raise NotImplementedError("TODO ch13 ex04: find_old_files")


def cleanup(root, max_age_days: float, allowed_base, now: float | None = None,
            pattern: str = "*", dry_run: bool = True) -> dict:
    """Find old files and (only if dry_run is False) delete them.

    Returns {"dry_run": bool, "files": [relative posix paths], "bytes": total size, "errors": [...]}.
    """
    # TODO: target = check_cleanup_root(...); files = find_old_files(target, ...)
    #       for each file: rel path, size; ONLY when dry_run is False: p.unlink() (OSError -> errors list)
    #       return {'dry_run': dry_run, 'files': [rel...], 'bytes': total, 'errors': [...]}
    raise NotImplementedError("TODO ch13 ex04: cleanup")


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
