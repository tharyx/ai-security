"""Chapter 07 exercise: regex, hashing, HMAC and secure tokens.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch07-regex-hashing-and-secrets -k ex07
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

SECRET_PATTERNS = {
    "AWS_ACCESS_KEY": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "PRIVATE_KEY": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    # TODO: add "PASSWORD_ASSIGNMENT": password, passwd or pwd, then = or :, then a value.
    #       Case-insensitive. Hint: r"\b(?:password|passwd|pwd)\s*[=:]\s*\S+" with re.IGNORECASE
}
# TODO: replace this pattern with one that matches email addresses like ops@example.com
EMAIL_RE = re.compile(r"TODO-NEVER-MATCHES")


def find_secrets(text: str) -> list[str]:
    """Sorted labels from SECRET_PATTERNS whose pattern is found in text."""
    # TODO: pattern.search(text) for each label, pattern in SECRET_PATTERNS.items()
    raise NotImplementedError("TODO ex07: find_secrets")


def redact_emails(text: str) -> str:
    """Replace every email address with [EMAIL]."""
    # TODO: EMAIL_RE.sub(...)
    raise NotImplementedError("TODO ex07: redact_emails")


def sha256_hex(data: bytes) -> str:
    """Hex SHA-256 of the bytes."""
    # TODO: hashlib.sha256(data).hexdigest()
    raise NotImplementedError("TODO ex07: sha256_hex")


def sign(message: bytes, key: bytes) -> str:
    """Hex HMAC-SHA256 of message with key."""
    # TODO: hmac.new(key, message, hashlib.sha256).hexdigest()
    raise NotImplementedError("TODO ex07: sign")


def verify(message: bytes, key: bytes, signature: str) -> bool:
    """True if signature is right. Use hmac.compare_digest, not ==."""
    raise NotImplementedError("TODO ex07: verify")


def new_token(nbytes: int = 32) -> str:
    """A URL-safe random token. Use the secrets module, NEVER the random module."""
    raise NotImplementedError("TODO ex07: new_token")


if __name__ == "__main__":
    sample = "deploy with password=FAKE-pass-123 and key " + "AKIA" + "IOSFODNN7EXAMPLE" + ", mail ops@example.com"
    print(find_secrets(sample))
    print(redact_emails(sample))
    print(sha256_hex(b"approved model v1"))
