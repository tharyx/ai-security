"""Chapter 13, exercise 3: file integrity monitoring (FIM) in 60 lines.

1. build_baseline(root)  -> {relative/path: sha256}   (on a known-good day)
2. save it somewhere the monitored host cannot change, and seal it with an HMAC
3. later: build_baseline(root) again and diff_baseline(old, new)

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch13-os-automation-and-subprocess -k ex03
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
    # TODO: h = hashlib.sha256(); open in 'rb'; for block in iter(lambda: fh.read(CHUNK), b''): h.update(block)
    raise NotImplementedError("TODO ch13 ex03: hash_file")


def build_baseline(root: str | Path, ignore=DEFAULT_IGNORE) -> dict[str, str]:
    """{posix relative path: sha256} for every regular file under root.

    Directories named in `ignore` are not entered. Symlinks are not followed and not hashed.
    """
    # TODO: os.walk(root, followlinks=False); prune ignored dirs IN PLACE: dirnames[:] = [...]
    #       skip symlinks and non-files; key = path relative to root, as_posix(); value = hash_file(path)
    raise NotImplementedError("TODO ch13 ex03: build_baseline")


def diff_baseline(old: dict[str, str], new: dict[str, str]) -> dict[str, list[str]]:
    """{"added": [...], "removed": [...], "changed": [...]}, each list sorted."""
    # TODO: set maths on the keys: new - old = added, old - new = removed,
    #       common keys with different hashes = changed; sort every list
    raise NotImplementedError("TODO ch13 ex03: diff_baseline")


def save_baseline(baseline: dict[str, str], path: str | Path) -> None:
    """Write JSON with sorted keys, so the same baseline always gives the same bytes."""
    # TODO: json.dumps(baseline, indent=2, sort_keys=True) + newline, write as utf-8
    raise NotImplementedError("TODO ch13 ex03: save_baseline")


def load_baseline(path: str | Path) -> dict[str, str]:
    # TODO: json.loads of the file text
    raise NotImplementedError("TODO ch13 ex03: load_baseline")


def seal(baseline: dict[str, str], key: bytes) -> str:
    """HMAC-SHA256 over the canonical JSON. An attacker who edits the baseline cannot fix the seal."""
    # TODO: canonical = json.dumps(baseline, sort_keys=True, separators=(',', ':')).encode()
    #       return hmac.new(key, canonical, hashlib.sha256).hexdigest()
    raise NotImplementedError("TODO ch13 ex03: seal")


def verify_seal(baseline: dict[str, str], key: bytes, tag: str) -> bool:
    # TODO: hmac.compare_digest(seal(baseline, key), tag)  (never ==)
    raise NotImplementedError("TODO ch13 ex03: verify_seal")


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
