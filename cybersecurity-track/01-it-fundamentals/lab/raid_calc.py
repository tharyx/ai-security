"""RAID calculator for A+ Core 1 (220-1201) objectives 3.4 and 5.2.

Answers the questions an exam (and a storage ticket) asks:
  * how much usable space do I get from these drives?
  * how many drives can fail before data is lost (worst case and best case)?
  * does the array survive THIS set of failed drives?
  * what is the write penalty (back-end I/Os per front-end write)?

Mixed drive sizes are allowed: every member is used only up to the size of
the smallest drive, and the rest is reported as wasted.

RAID 10 here is a stripe across mirror pairs: drives (0,1), (2,3), (4,5)...
It survives as long as no pair loses both members.

Standard library only. RAID is not a backup: it protects against a failed
disk, not against deletion, ransomware or a bad UPDATE statement.
"""

from dataclasses import dataclass
from typing import Iterable, List, Set

MIN_DRIVES = {"0": 2, "1": 2, "5": 3, "6": 4, "10": 4}
WRITE_PENALTY = {"0": 1, "1": 2, "5": 4, "6": 6, "10": 2}


@dataclass(frozen=True)
class RaidPlan:
    level: str
    drives: int
    raw_gb: float
    usable_gb: float
    wasted_gb: float
    efficiency: float          # usable / raw, 0..1
    guaranteed_failures: int   # any N drives may fail and data survives
    best_case_failures: int    # the most failures it can survive if they land well
    write_penalty: int


def _norm(level) -> str:
    key = str(level).upper().replace("RAID", "").replace(" ", "").replace("+", "")
    if key == "1O":
        key = "10"
    if key not in MIN_DRIVES:
        raise ValueError(f"unsupported RAID level {level!r}; use one of 0, 1, 5, 6, 10")
    return key


def plan(level, drive_sizes_gb: Iterable[float]) -> RaidPlan:
    """Return capacity and fault tolerance for an array built from these drives."""
    key = _norm(level)
    sizes = [float(s) for s in drive_sizes_gb]
    n = len(sizes)
    if any(s <= 0 for s in sizes):
        raise ValueError("drive sizes must be positive")
    if n < MIN_DRIVES[key]:
        raise ValueError(f"RAID {key} needs at least {MIN_DRIVES[key]} drives, got {n}")
    if key == "10" and n % 2:
        raise ValueError("RAID 10 needs an even number of drives (mirror pairs)")

    smallest = min(sizes)
    raw = sum(sizes)
    if key == "0":
        usable, guaranteed, best = n * smallest, 0, 0
    elif key == "1":
        usable, guaranteed, best = smallest, n - 1, n - 1
    elif key == "5":
        usable, guaranteed, best = (n - 1) * smallest, 1, 1
    elif key == "6":
        usable, guaranteed, best = (n - 2) * smallest, 2, 2
    else:  # "10"
        usable, guaranteed, best = (n // 2) * smallest, 1, n // 2
    wasted = raw - n * smallest
    return RaidPlan(key, n, raw, usable, wasted, round(usable / raw, 4),
                    guaranteed, best, WRITE_PENALTY[key])


def survives(level, drives: int, failed: Iterable[int]) -> bool:
    """True if an array of `drives` members still has all data after `failed` die."""
    key = _norm(level)
    if drives < MIN_DRIVES[key]:
        raise ValueError(f"RAID {key} needs at least {MIN_DRIVES[key]} drives")
    dead: Set[int] = set(failed)
    if any(i < 0 or i >= drives for i in dead):
        raise ValueError("failed drive index out of range")
    if key == "0":
        return not dead
    if key == "1":
        return len(dead) < drives
    if key == "5":
        return len(dead) <= 1
    if key == "6":
        return len(dead) <= 2
    if drives % 2:
        raise ValueError("RAID 10 needs an even number of drives")
    pairs = [(i, i + 1) for i in range(0, drives, 2)]
    return all(not (a in dead and b in dead) for a, b in pairs)


def compare(drive_sizes_gb: Iterable[float]) -> List[RaidPlan]:
    """Every level that these drives can build, best usable space first."""
    sizes = list(drive_sizes_gb)
    out = []
    for key in MIN_DRIVES:
        try:
            out.append(plan(key, sizes))
        except ValueError:
            continue
    return sorted(out, key=lambda p: (-p.usable_gb, -p.guaranteed_failures))
