"""Chapter 07 solution: regex, hashing, HMAC and secure tokens.

Run it:  python python-for-security-course/ch07-regex-hashing-and-secrets/solutions/ex07_regex_hashing.py
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

SECRET_PATTERNS = {
    "AWS_ACCESS_KEY": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "PRIVATE_KEY": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "PASSWORD_ASSIGNMENT": re.compile(r"\b(?:password|passwd|pwd)\s*[=:]\s*\S+", re.IGNORECASE),
}
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")


def find_secrets(text: str) -> list[str]:
    """Labels of the secret types found in ``text``, sorted."""
    return sorted(label for label, pattern in SECRET_PATTERNS.items() if pattern.search(text))


def redact_emails(text: str) -> str:
    """Replace every email address with [EMAIL]."""
    return EMAIL_RE.sub("[EMAIL]", text)


def sha256_hex(data: bytes) -> str:
    """SHA-256 fingerprint: proves the bytes did not change. It is NOT a secret and NOT a signature."""
    return hashlib.sha256(data).hexdigest()


def sign(message: bytes, key: bytes) -> str:
    """HMAC-SHA256: only someone with ``key`` can produce this tag."""
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def verify(message: bytes, key: bytes, signature: str) -> bool:
    """Constant-time comparison, so timing does not leak how many characters matched."""
    return hmac.compare_digest(sign(message, key), signature)


def new_token(nbytes: int = 32) -> str:
    """A session or API token from the OS random source. Never use the random module for this."""
    return secrets.token_urlsafe(nbytes)


if __name__ == "__main__":
    sample = "deploy with password=FAKE-pass-123 and key " + "AKIA" + "IOSFODNN7EXAMPLE" + ", mail ops@example.com"
    print(find_secrets(sample))
    print(redact_emails(sample))
    print(sha256_hex(b"approved model v1"))
    key = b"FAKE-lab-key"
    tag = sign(b"model=v1", key)
    print(verify(b"model=v1", key, tag), verify(b"model=v2", key, tag))
    print(len(new_token()), "characters")
