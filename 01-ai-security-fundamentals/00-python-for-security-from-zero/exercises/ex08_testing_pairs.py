"""Lesson 08 exercise: write the secure half of a vulnerable / secure pair.

The tests prove each attack WORKS on vulnerable_can_delete and must FAIL on
secure_can_delete, while the honest admin still gets in.
Check:  $env:PYZERO_DIR = "exercises"; python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero -k ex08
"""

from __future__ import annotations

# Server-side truth: session tokens issued at login, and each user's role.
SESSIONS = {"sess-alice-FAKE01": "alice", "sess-bob-FAKE02": "bob"}
ROLES = {"alice": "admin", "bob": "viewer"}

ATTACKS = {
    "forged_role_field": {"session": "sess-bob-FAKE02", "role": "admin"},
    "no_session_at_all": {"role": "admin"},
    "made_up_session": {"session": "sess-mallory-FAKE99", "role": "admin"},
}
HONEST_ADMIN = {"session": "sess-alice-FAKE01"}


def vulnerable_can_delete(request: dict) -> bool:
    """GIVEN and VULNERABLE: trusts the role the client sent."""
    return request.get("role") == "admin"


def secure_can_delete(request: dict) -> bool:
    """Find the user from SESSIONS using request["session"], then the role from ROLES.

    Ignore request["role"] completely. No session or an unknown session -> False.
    """
    # TODO: user = SESSIONS.get(request.get("session", "")) ...
    raise NotImplementedError("TODO ex08: secure_can_delete")
