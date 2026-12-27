"""Chapter 03 mini-project solution: compare two privilege snapshots like a DBA.

A snapshot is a dict: user -> set of roles (think DBA_ROLE_PRIVS on two days). All names are FAKE.
Run it:  python python-for-security-course/ch03-lists-dicts-and-sets/solutions/ex03_project_grant_diff.py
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
    """What changed between two snapshots.

    {"added": {user: sorted new roles}, "removed": {user: sorted lost roles},
     "new_users": sorted, "gone_users": sorted}. Users with no change are left out.
    """
    added, removed = {}, {}
    for user in sorted(set(before) | set(after)):  # sorted: same output order every run
        old = before.get(user, set())
        new = after.get(user, set())
        if new - old:
            added[user] = sorted(new - old)
        if old - new:
            removed[user] = sorted(old - new)
    return {
        "added": added,
        "removed": removed,
        "new_users": sorted(set(after) - set(before)),
        "gone_users": sorted(set(before) - set(after)),
    }


def sod_violations(grants: dict[str, set[str]], pairs: list[tuple[str, str]] = SOD_PAIRS) -> list[tuple[str, str, str]]:
    """Sorted (user, role_a, role_b) for every user who holds BOTH roles of a pair."""
    found = []
    for user, roles in grants.items():
        for a, b in pairs:
            if {a, b} <= roles:
                found.append((user, a, b))
    return sorted(found)


def privileged_users(grants: dict[str, set[str]], privileged: frozenset[str] = PRIVILEGED) -> list[str]:
    """Sorted users who hold at least one privileged role (a set intersection)."""
    return sorted(user for user, roles in grants.items() if roles & privileged)


def top_roles(grants: dict[str, set[str]], n: int = 2) -> list[tuple[str, int]]:
    """The ``n`` most granted roles as (role, count), most first; ties by role name."""
    counts: dict[str, int] = {}
    for roles in grants.values():
        for role in roles:
            counts[role] = counts.get(role, 0) + 1
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:n]


if __name__ == "__main__":
    print(diff_grants(BEFORE, AFTER))
    print(sod_violations(AFTER))
    print(privileged_users(AFTER))
    print(top_roles(AFTER))
