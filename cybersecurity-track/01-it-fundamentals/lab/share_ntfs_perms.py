"""Effective NTFS + share permissions, for A+ Core 2 (220-1202) objective 2.2.

The rules this calculator follows (see the lesson for the Microsoft sources):

  * A user's rights come from every entry that names the user, one of the
    user's groups, or Everyone.
  * NTFS: entries are checked in the canonical order - explicit entries first,
    then inherited entries from the parent, then the grandparent, and so on.
    Inside each level, deny comes before allow. For each right, the FIRST entry
    in that order that mentions it decides. So an explicit allow beats an
    inherited deny, and an explicit deny beats everything.
  * Share permissions have no inheritance: any deny wins over any allow.
  * Over the network (\\\\server\\share) you get what BOTH layers allow
    (the more restrictive wins). Locally (console, RDP session on the server)
    share permissions do not apply at all; only NTFS counts.

Rights are modelled as a small set of atomic rights. Standard Windows
permission names map to sets of them.

Standard library only.
"""

from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, List, Sequence

READ, EXECUTE, WRITE, DELETE, CHANGE_PERMS, TAKE_OWNERSHIP = (
    "read", "execute", "write", "delete", "change_perms", "take_ownership")
ALL_RIGHTS: FrozenSet[str] = frozenset({READ, EXECUTE, WRITE, DELETE, CHANGE_PERMS, TAKE_OWNERSHIP})

NTFS_LEVELS: Dict[str, FrozenSet[str]] = {
    "full_control": ALL_RIGHTS,
    "modify": frozenset({READ, EXECUTE, WRITE, DELETE}),
    "read_execute": frozenset({READ, EXECUTE}),
    "list_folder_contents": frozenset({READ, EXECUTE}),
    "read": frozenset({READ}),
    "write": frozenset({WRITE}),
}
SHARE_LEVELS: Dict[str, FrozenSet[str]] = {
    "full_control": ALL_RIGHTS,
    "change": frozenset({READ, EXECUTE, WRITE, DELETE}),
    "read": frozenset({READ, EXECUTE}),
}
BROAD_GROUPS = frozenset({"everyone", "authenticated users", "domain users", "users"})


@dataclass(frozen=True)
class Ace:
    principal: str
    level: str
    allow: bool = True
    depth: int = 0     # 0 = explicit on this folder, 1 = inherited from parent, 2 = grandparent...


def _rights(level: str, table: Dict[str, FrozenSet[str]]) -> FrozenSet[str]:
    try:
        return table[level]
    except KeyError:
        raise ValueError(f"unknown permission level {level!r}; use one of {sorted(table)}") from None


def _principals(user: str, groups: Iterable[str]) -> FrozenSet[str]:
    return frozenset({user.lower(), "everyone", *(g.lower() for g in groups)})


def ntfs_effective(user: str, groups: Iterable[str], aces: Sequence[Ace]) -> FrozenSet[str]:
    who = _principals(user, groups)
    mine = [a for a in aces if a.principal.lower() in who]
    # canonical order: by depth, deny before allow inside a depth
    mine.sort(key=lambda a: (a.depth, a.allow))
    granted = set()
    decided = set()
    for ace in mine:
        for right in _rights(ace.level, NTFS_LEVELS):
            if right in decided:
                continue
            decided.add(right)
            if ace.allow:
                granted.add(right)
    return frozenset(granted)


def share_effective(user: str, groups: Iterable[str], aces: Sequence[Ace]) -> FrozenSet[str]:
    who = _principals(user, groups)
    allow, deny = set(), set()
    for ace in aces:
        if ace.principal.lower() not in who:
            continue
        (allow if ace.allow else deny).update(_rights(ace.level, SHARE_LEVELS))
    return frozenset(allow - deny)


def effective_access(user: str, groups: Iterable[str], ntfs: Sequence[Ace],
                     share: Sequence[Ace], via: str = "network") -> FrozenSet[str]:
    """Rights the user really has. via='network' or 'local'."""
    groups = list(groups)
    n = ntfs_effective(user, groups, ntfs)
    if via == "local":
        return n
    if via != "network":
        raise ValueError("via must be 'network' or 'local'")
    return n & share_effective(user, groups, share)


def describe(rights: FrozenSet[str]) -> str:
    """Closest standard NTFS name for a set of rights (for reports)."""
    if not rights:
        return "no access"
    for name in ("full_control", "modify", "read_execute", "read", "write"):
        if rights == NTFS_LEVELS[name]:
            return name
    return "+".join(sorted(rights))


def audit(ntfs: Sequence[Ace], share: Sequence[Ace], admins: Iterable[str] = ("administrators",)) -> List[str]:
    """Findings a security reviewer would raise on one shared folder."""
    admin_set = {a.lower() for a in admins}
    out: List[str] = []
    broad_share_write = any(a.allow and a.principal.lower() in BROAD_GROUPS
                            and WRITE in _rights(a.level, SHARE_LEVELS) for a in share)
    broad_ntfs_write = [a for a in ntfs if a.allow and a.principal.lower() in BROAD_GROUPS
                        and WRITE in _rights(a.level, NTFS_LEVELS)]
    if broad_share_write and broad_ntfs_write:
        names = ", ".join(sorted({a.principal for a in broad_ntfs_write}))
        out.append(f"HIGH broad write: {names} can change files over the network "
                   "(one phished account can encrypt this whole share)")
    for a in ntfs:
        if (a.allow and a.level == "full_control" and a.principal.lower() not in admin_set
                and a.principal.lower() not in {"system", "creator owner"}):
            out.append(f"MEDIUM {a.principal} has NTFS full_control: can change permissions and take ownership")
    for a in list(ntfs) + list(share):
        if not a.allow and a.principal.lower() == "everyone":
            out.append("LOW deny for Everyone: this also blocks administrators and service accounts")
            break
    return out
