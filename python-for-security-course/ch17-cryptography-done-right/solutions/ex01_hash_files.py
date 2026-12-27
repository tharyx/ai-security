"""Chapter 17, exercise 1 (SOLUTION): hash files in chunks and detect changes (a tiny FIM).

SHA-256 gives a fixed-size fingerprint of any data. Same bytes -> same hash; one bit
changed -> a completely different hash. That is integrity, NOT secrecy and NOT
authenticity: anyone can recompute a plain hash (for authenticity you need HMAC or a signature).

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch17-cryptography-done-right -k ex01
"""

import hashlib
import hmac
from pathlib import Path

WEAK_FOR_SECURITY = {"md4", "md5", "sha1", "md5sha1"}


def sha256_bytes(data: bytes) -> str:
    """Hex SHA-256 of some bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path, chunk_size: int = 65536) -> str:
    """Hash a file of any size without loading it all into memory."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    h = hashlib.sha256()
    with open(path, "rb") as fh:                      # binary: never hash decoded text
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_file(path: str | Path, expected_hex: str) -> bool:
    """True if the file's SHA-256 equals expected_hex (case and spaces ignored).

    ValueError if expected_hex is not 64 hex characters (a typo must not look like "tampered").
    """
    expected = expected_hex.strip().lower()
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise ValueError("expected a 64-character SHA-256 hex digest")
    return hmac.compare_digest(sha256_file(path), expected)


def build_manifest(folder: str | Path) -> dict[str, str]:
    """{relative posix path: sha256} for every file under folder, sorted by path."""
    folder = Path(folder)
    return {p.relative_to(folder).as_posix(): sha256_file(p)
            for p in sorted(folder.rglob("*")) if p.is_file()}


def diff_manifest(old: dict[str, str], new: dict[str, str]) -> dict[str, list[str]]:
    """{"added": [...], "removed": [...], "changed": [...]}, each sorted."""
    return {
        "added": sorted(set(new) - set(old)),
        "removed": sorted(set(old) - set(new)),
        "changed": sorted(p for p in set(old) & set(new) if old[p] != new[p]),
    }


def is_weak_for_security(algorithm: str) -> bool:
    """MD5 and SHA-1 are broken for collision resistance: never use them for security decisions."""
    name = algorithm.strip().lower().replace("-", "").replace("_", "")   # "SHA-1", "sha_1", "sha1" are the same
    return name in WEAK_FOR_SECURITY


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "app.py").write_bytes(b"print('hello')\n")
        (root / "config.ini").write_bytes(b"[app]\ndebug = false\n")
        before = build_manifest(root)
        (root / "config.ini").write_bytes(b"[app]\ndebug = true\n")
        (root / "backdoor.py").write_bytes(b"# FAKE planted file\n")
        print(diff_manifest(before, build_manifest(root)))
