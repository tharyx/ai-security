"""Chapter 13, exercise 3 (SOLUTION): file integrity monitoring (FIM) in 60 lines.

1. build_baseline(root)  -> {relative/path: sha256}   (on a known-good day)
2. save it somewhere the monitored host cannot change, and seal it with an HMAC
3. later: build_baseline(root) again and diff_baseline(old, new)

Check:  python -m pytest python-for-security-course/ch13-os-automation-and-subprocess -k ex03
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path

DEFAULT_IGNORE = frozenset({".git", "__pycache__", ".pytest_cache"})
CHUNK = 64 * 1024


def hash_file(path: str | Path) -> str:
    """SHA-256 of a file, read in chunks so a 10 GB file does not fill memory."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def build_baseline(root: str | Path, ignore=DEFAULT_IGNORE) -> dict[str, str]:
    """{posix relative path: sha256} for every regular file under root.

    Directories named in `ignore` are not entered. Symlinks are not followed and not hashed.
    """
    root = Path(root)
    result: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in ignore)     # prune in place
        for name in sorted(filenames):
            full = Path(dirpath) / name
            if full.is_symlink() or not full.is_file():
                continue
            result[full.relative_to(root).as_posix()] = hash_file(full)
    return result


def diff_baseline(old: dict[str, str], new: dict[str, str]) -> dict[str, list[str]]:
    """{"added": [...], "removed": [...], "changed": [...]}, each list sorted."""
    return {
        "added": sorted(new.keys() - old.keys()),
        "removed": sorted(old.keys() - new.keys()),
        "changed": sorted(p for p in old.keys() & new.keys() if old[p] != new[p]),
    }


def save_baseline(baseline: dict[str, str], path: str | Path) -> None:
    """Write JSON with sorted keys, so the same baseline always gives the same bytes."""
    Path(path).write_text(json.dumps(baseline, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_baseline(path: str | Path) -> dict[str, str]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def seal(baseline: dict[str, str], key: bytes) -> str:
    """HMAC-SHA256 over the canonical JSON. An attacker who edits the baseline cannot fix the seal."""
    canonical = json.dumps(baseline, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def verify_seal(baseline: dict[str, str], key: bytes, tag: str) -> bool:
    return hmac.compare_digest(seal(baseline, key), tag)


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "app.conf").write_bytes(b"debug=false\n")
        (root / "run.sh").write_bytes(b"echo start\n")
        before = build_baseline(root)
        (root / "app.conf").write_bytes(b"debug=true\n")
        (root / "run.sh").unlink()
        (root / "helper.sh").write_bytes(b"echo added\n")
        print(diff_baseline(before, build_baseline(root)))
