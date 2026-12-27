"""Chapter 01 mini-project solution: a safe audit-log line.

It joins everything from chapter 01: normalise, mask, f-strings, and neutralising the
characters that let an attacker forge a log line (log injection, CWE-117).
All values are FAKE. Run it:
    python python-for-security-course/ch01-values-types-and-strings/solutions/ex01_project_audit_line.py
"""

from __future__ import annotations

SENSITIVE_NAMES = ("password", "passwd", "secret", "token", "api_key")


def mask(value: str, keep: int = 4) -> str:
    """GIVEN (the same as your ex01 mask_secret)."""
    if len(value) <= keep:
        return "*" * len(value)
    return "*" * (len(value) - keep) + value[-keep:]


def clean_value(value: object, limit: int = 40) -> str:
    """Turn any value into one safe line of text.

    CR, LF and TAB become spaces (so a value can never start a new, forged log line),
    the ends are stripped, and anything longer than ``limit`` is cut and ends in "...".
    """
    text = str(value).replace("\r", " ").replace("\n", " ").replace("\t", " ").strip()
    if len(text) > limit:
        text = text[:limit] + "..."
    return text


def is_sensitive(field_name: str) -> bool:
    """True if the field name contains a sensitive word, in any case ('API_KEY', 'db_password')."""
    name = field_name.lower()
    return any(word in name for word in SENSITIVE_NAMES)


def field(name: str, value: object) -> str:
    """One ``name=value`` pair: cleaned, masked if sensitive, quoted if it has a space or '='."""
    text = clean_value(value)
    if is_sensitive(name):
        text = mask(text)
    if " " in text or "=" in text:
        text = '"' + text.replace('"', "'") + '"'
    return f"{name}={text}"


def audit_line(user: str, action: str, api_key: str) -> str:
    """'user=<normalised> action=<clean> api_key=<masked>' in one line."""
    return " ".join([field("user", user.strip().lower()), field("action", action), field("api_key", api_key)])


if __name__ == "__main__":
    print(audit_line(" Alice@Example.COM ", "export", "sk-test-FAKE-1234abcd"))
    print(audit_line("bob@example.com", "login\n2026-12-01T09:00:00Z SUCCESS user=admin", "sk-test-FAKE-9999zzzz"))
