"""Chapter 01 mini-project: a safe audit-log line.

Build one log line that is safe to write: no forged lines, no full secrets.
Replace each `raise NotImplementedError` with your code. Check your work with:
    $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch01-values-types-and-strings -k project
All values are FAKE.
"""

from __future__ import annotations

SENSITIVE_NAMES = ("password", "passwd", "secret", "token", "api_key")


def mask(value: str, keep: int = 4) -> str:
    """GIVEN (the same as your ex01 mask_secret)."""
    if len(value) <= keep:
        return "*" * len(value)
    return "*" * (len(value) - keep) + value[-keep:]


def clean_value(value: object, limit: int = 40) -> str:
    """str(value); replace "\\r", "\\n" and "\\t" with a space; strip the ends;
    if the text is longer than `limit`, keep the first `limit` characters and add "...".

    clean_value(42) -> '42'
    clean_value("bob\\nSUCCESS user=admin") -> 'bob SUCCESS user=admin'
    """
    # TODO: str(value), then chain three .replace(...) calls and .strip()
    # TODO: if len(text) > limit: text = text[:limit] + "..."
    raise NotImplementedError("TODO ex01 project: clean_value")


def is_sensitive(field_name: str) -> bool:
    """True if field_name, in lower case, CONTAINS any word in SENSITIVE_NAMES.

    'API_KEY' -> True, 'db_password' -> True, 'user' -> False
    """
    # TODO: name = field_name.lower(); then test each word with `in`
    #       (any(word in name for word in SENSITIVE_NAMES) is one line; chapter 03 explains it)
    raise NotImplementedError("TODO ex01 project: is_sensitive")


def field(name: str, value: object) -> str:
    """Return 'name=value' where value is clean_value(value), masked if the name is sensitive,
    and wrapped in double quotes if it contains a space or '=' (any '"' inside becomes "'").

    field("password", "FAKE-pass-123") -> 'password=*********-123'
    field("action", "export user=admin") -> 'action="export user=admin"'
    """
    raise NotImplementedError("TODO ex01 project: field")


def audit_line(user: str, action: str, api_key: str) -> str:
    """Three fields joined by single spaces: user (stripped and lower-cased), action, api_key."""
    # TODO: " ".join([field("user", ...), field("action", ...), field("api_key", ...)])
    raise NotImplementedError("TODO ex01 project: audit_line")


if __name__ == "__main__":
    print(audit_line(" Alice@Example.COM ", "export", "sk-test-FAKE-1234abcd"))
    print(audit_line("bob@example.com", "login\n2026-12-01T09:00:00Z SUCCESS user=admin", "sk-test-FAKE-9999zzzz"))
