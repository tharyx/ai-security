"""Chapter 08 solution: a vulnerable / secure pair, the shape every repo lab uses.

The test file proves each attack WORKS on the vulnerable function and FAILS on the
secure one, and that the honest user still gets in.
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
    """VULNERABLE: trusts the role the client sent."""
    return request.get("role") == "admin"


def secure_can_delete(request: dict) -> bool:
    """Look the user up from the server-side session; ignore any client-supplied role."""
    user = SESSIONS.get(request.get("session", ""))
    if user is None:
        return False
    return ROLES.get(user) == "admin"
