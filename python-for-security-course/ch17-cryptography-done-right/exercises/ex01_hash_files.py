"""Chapter 17, exercise 1 : hash files in chunks and detect changes (a tiny FIM).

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
    raise NotImplementedError("TODO ex01: sha256_bytes")


def sha256_file(path: str | Path, chunk_size: int = 65536) -> str:
    """Hash a file of any size without loading it all into memory."""
    # TODO: h = hashlib.sha256(); open the file in 'rb' mode
    # TODO: for chunk in iter(lambda: fh.read(chunk_size), b''): h.update(chunk)
    # TODO: ValueError if chunk_size <= 0
    raise NotImplementedError("TODO ex01: sha256_file")


def verify_file(path: str | Path, expected_hex: str) -> bool:
    """True if the file's SHA-256 equals expected_hex (case and spaces ignored).

    ValueError if expected_hex is not 64 hex characters (a typo must not look like "tampered").
    """
    # TODO: normalise expected_hex (strip, lower); check it is 64 hex characters
    # TODO: compare with hmac.compare_digest, not ==
    raise NotImplementedError("TODO ex01: verify_file")


def build_manifest(folder: str | Path) -> dict[str, str]:
    """{relative posix path: sha256} for every file under folder, sorted by path."""
    # TODO: sorted(folder.rglob('*')), keep only files, key = p.relative_to(folder).as_posix()
    raise NotImplementedError("TODO ex01: build_manifest")


def diff_manifest(old: dict[str, str], new: dict[str, str]) -> dict[str, list[str]]:
    """{"added": [...], "removed": [...], "changed": [...]}, each sorted."""
    raise NotImplementedError("TODO ex01: diff_manifest")


def is_weak_for_security(algorithm: str) -> bool:
    """MD5 and SHA-1 are broken for collision resistance: never use them for security decisions."""
    # TODO: lower-case, remove '-' and '_' so 'SHA-1' and 'sha1' match WEAK_FOR_SECURITY
    raise NotImplementedError("TODO ex01: is_weak_for_security")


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
