"""Demo for the A+ Core 1 / Core 2 labs: RAID, malware-removal order, NTFS + share permissions.

    .venv/Scripts/python cybersecurity-track/01-it-fundamentals/lab/aplus_demo.py

All data is fake.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import malware_removal as mr      # noqa: E402
import raid_calc as rc            # noqa: E402
import share_ntfs_perms as sp     # noqa: E402
from share_ntfs_perms import Ace  # noqa: E402

AI_TICKET = """\
User reports pop-ups and a fake antivirus warning; verified symptoms in Task Manager and browser extensions.
Ran a full scan and removed 3 trojans.
Updated Defender definitions.
Disconnected the laptop from Wi-Fi.
Told the user it is fixed and explained phishing links to the user.
Closed ticket.
""".splitlines()

FIXED_TICKET = """\
User reports pop-ups and a fake antivirus warning; verified symptoms in Task Manager and browser extensions.
Disconnected the laptop from Wi-Fi and the dock (isolated).
Disabled System Restore and deleted old restore points.
Updated Defender definitions.
Booted to safe mode, full scan, removed 3 trojans and a malicious extension.
Scheduled a weekly scan and ran Windows updates.
Re-enabled System Restore and created a restore point.
Explained to the user how the fake update page tricked them.
""".splitlines()


def part_raid() -> None:
    print("=== (a) RAID: six 4 TB drives (4000 GB) ===")
    print(f"{'level':<7}{'usable GB':>10}{'efficiency':>12}{'survives (any)':>16}{'best case':>11}{'write x':>9}")
    for p in rc.compare([4000] * 6):
        print(f"RAID {p.level:<2}{p.usable_gb:>10.0f}{p.efficiency:>12.0%}{p.guaranteed_failures:>16}"
              f"{p.best_case_failures:>11}{p.write_penalty:>9}")
    mixed = rc.plan(5, [2000, 2000, 1000])
    print(f"RAID 5 on 2000+2000+1000 GB: usable {mixed.usable_gb:.0f} GB, wasted {mixed.wasted_gb:.0f} GB")
    print("RAID 10 (6 drives) loses drives 0 and 2:", "survives" if rc.survives(10, 6, {0, 2}) else "DATA LOST")
    print("RAID 10 (6 drives) loses drives 0 and 1:", "survives" if rc.survives(10, 6, {0, 1}) else "DATA LOST")
    print()


def _show(title: str, lines) -> None:
    steps, unmatched = mr.classify_ticket(lines)
    rep = mr.check_procedure(steps, edition="home")
    print(title)
    print("  steps found:", " -> ".join(steps))
    if unmatched:
        print("  lines with no step:", unmatched)
    print("  verdict:", "OK" if rep.ok else f"{len(rep.problems)} problem(s)")
    for p in rep.problems:
        print("   -", p)


def part_malware() -> None:
    print("=== (b) Malware removal: AI-written ticket vs fixed ticket (Windows Home) ===")
    _show("AI agent's ticket:", AI_TICKET)
    _show("Fixed ticket:", FIXED_TICKET)
    print()


def part_perms() -> None:
    print("=== (c) Effective permissions on \\\\fs01.contoso.example\\finance ===")
    ntfs = [
        Ace("finance", "modify", depth=1),           # inherited from D:\Shares
        Ace("interns", "write", allow=False, depth=1),
        Ace("alice", "write", allow=True, depth=0),   # explicit allow on this folder
        Ace("administrators", "full_control", depth=1),
        Ace("domain users", "modify", depth=1),       # the mistake
    ]
    share = [Ace("everyone", "full_control")]
    for user, groups in (("alice", ["interns", "domain users"]),
                         ("bob", ["interns", "domain users"]),
                         ("carol", ["finance", "domain users"])):
        net = sp.effective_access(user, groups, ntfs, share, via="network")
        print(f"  {user:<6} groups={','.join(groups):<22} network: {sp.describe(net)}")
    tighter = [Ace("finance", "change"), Ace("administrators", "full_control")]
    for user, groups in (("bob", ["interns", "domain users"]), ("carol", ["finance", "domain users"])):
        net = sp.effective_access(user, groups, ntfs, tighter, via="network")
        loc = sp.effective_access(user, groups, ntfs, tighter, via="local")
        print(f"  share=finance:change  {user:<6} network: {sp.describe(net):<14} local (RDP on fs01): {sp.describe(loc)}")
    print("  audit:")
    for f in sp.audit(ntfs, share):
        print("   -", f)


def main() -> None:
    part_raid()
    part_malware()
    part_perms()


if __name__ == "__main__":
    main()
