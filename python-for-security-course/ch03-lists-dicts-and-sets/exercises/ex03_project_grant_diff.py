"""Chapter 03 mini-project: compare two privilege snapshots like a DBA.

A snapshot is a dict: user -> set of roles (think DBA_ROLE_PRIVS on two days). All names are FAKE.
Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch03-lists-dicts-and-sets -k project
"""

from __future__ import annotations

# Separation of duties: nobody should hold both roles of a pair.
SOD_PAIRS = [("create_payment", "approve_payment"), ("create_user", "grant_role")]
PRIVILEGED = frozenset({"dba", "grant_role"})

BEFORE = {
    "alice": {"dba", "read"},
    "bob": {"read"},
    "carol": {"create_payment"},
    "dave": {"read"},
}
AFTER = {
    "alice": {"dba", "read"},
    "bob": {"read", "dba"},
    "carol": {"create_payment", "approve_payment"},
    "svc_etl": {"read", "create_user", "grant_role"},
}


def diff_grants(before: dict[str, set[str]], after: dict[str, set[str]]) -> dict:
    """Return {"added": {user: sorted new roles}, "removed": {user: sorted lost roles},
    "new_users": sorted list, "gone_users": sorted list}. Users with no change are left out.

    Hint: loop over sorted(set(before) | set(after)); before.get(user, set()) for a missing user;
    new - old are the added roles, old - new the removed ones.
    """
    raise NotImplementedError("TODO ex03 project: diff_grants")


def sod_violations(grants: dict[str, set[str]], pairs: list[tuple[str, str]] = SOD_PAIRS) -> list[tuple[str, str, str]]:
    """Sorted (user, role_a, role_b) for every user who holds BOTH roles of a pair.

    Hint: {a, b} <= roles means "a and b are both in roles" (subset).
    """
    raise NotImplementedError("TODO ex03 project: sod_violations")


def privileged_users(grants: dict[str, set[str]], privileged: frozenset[str] = PRIVILEGED) -> list[str]:
    """Sorted users who hold at least one privileged role. Hint: roles & privileged."""
    raise NotImplementedError("TODO ex03 project: privileged_users")


def top_roles(grants: dict[str, set[str]], n: int = 2) -> list[tuple[str, int]]:
    """The `n` most granted roles as (role, count), most first; ties sorted by role name.

    Hint: count with a dict, then sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:n]
    """
    raise NotImplementedError("TODO ex03 project: top_roles")


if __name__ == "__main__":
    print(diff_grants(BEFORE, AFTER))
    print(sod_violations(AFTER))
    print(privileged_users(AFTER))
    print(top_roles(AFTER))
