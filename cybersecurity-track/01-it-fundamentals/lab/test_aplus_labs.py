"""Tests for the A+ labs (RAID, malware-removal order, NTFS + share permissions).

Run: python -m pytest cybersecurity-track/01-it-fundamentals
"""

import pytest

from aisec_lab import load_lab_module

rc = load_lab_module(__file__, "raid_calc")
mr = load_lab_module(__file__, "malware_removal")
sp = load_lab_module(__file__, "share_ntfs_perms")
demo = load_lab_module(__file__, "aplus_demo")
Ace = sp.Ace


# ---------------------------------------------------------------- RAID

@pytest.mark.parametrize("level,usable,tolerates", [
    (0, 4000, 0), (5, 3000, 1), (6, 2000, 2), (10, 2000, 1), (1, 1000, 3),
])
def test_raid_capacity_four_1tb_drives(level, usable, tolerates):
    p = rc.plan(level, [1000] * 4)
    assert (p.usable_gb, p.guaranteed_failures) == (usable, tolerates)


def test_raid_mixed_sizes_use_smallest_drive():
    p = rc.plan("RAID 5", [2000, 2000, 1000])
    assert p.usable_gb == 2000 and p.wasted_gb == 2000 and p.raw_gb == 5000


@pytest.mark.parametrize("level,n", [(0, 1), (1, 1), (5, 2), (6, 3), (10, 3), (10, 5)])
def test_raid_rejects_too_few_or_odd_drives(level, n):
    with pytest.raises(ValueError):
        rc.plan(level, [1000] * n)


def test_raid_unknown_level_rejected():
    with pytest.raises(ValueError):
        rc.plan(4, [1000] * 4)


def test_raid10_survival_depends_on_which_drives_fail():
    assert rc.survives(10, 6, {0, 2, 4}) is True       # one from each pair
    assert rc.survives(10, 6, {2, 3}) is False         # a whole mirror pair
    assert rc.plan(10, [1000] * 6).best_case_failures == 3


def test_raid5_and_raid6_failure_limits():
    assert rc.survives(5, 5, {1}) and not rc.survives(5, 5, {1, 3})
    assert rc.survives(6, 5, {1, 3}) and not rc.survives(6, 5, {0, 1, 2})
    assert not rc.survives(0, 4, {2})


def test_raid_write_penalty_and_compare_order():
    plans = rc.compare([1000] * 4)
    assert [p.level for p in plans] == ["0", "5", "6", "10", "1"]
    assert {p.level: p.write_penalty for p in plans} == {"0": 1, "5": 4, "6": 6, "10": 2, "1": 2}


def test_raid_survives_rejects_bad_index():
    with pytest.raises(ValueError):
        rc.survives(5, 3, {3})


# ---------------------------------------------------------------- malware removal

FULL_HOME = ["investigate", "quarantine", "disable_restore", "update_antimalware",
             "scan_remove", "schedule_updates", "enable_restore", "educate"]


def test_full_home_procedure_ok():
    assert mr.check_procedure(FULL_HOME, edition="home").ok


def test_restore_steps_not_required_outside_home():
    steps = [s for s in FULL_HOME if s not in mr.HOME_ONLY]
    assert mr.check_procedure(steps, edition="pro").ok
    assert not mr.check_procedure(steps, edition="home").ok


def test_restore_steps_on_pro_give_a_note_not_a_problem():
    rep = mr.check_procedure(FULL_HOME, edition="enterprise")
    assert rep.ok and len(rep.notes) == 2


def test_scan_before_quarantine_explained():
    steps = ["investigate", "update_antimalware", "scan_remove", "quarantine",
             "disable_restore", "schedule_updates", "enable_restore", "educate"]
    rep = mr.check_procedure(steps)
    assert ("scan_remove", "quarantine") in rep.out_of_order
    assert any("spread" in p for p in rep.problems)


def test_restore_point_before_cleaning_flagged():
    steps = ["investigate", "quarantine", "disable_restore", "update_antimalware",
             "enable_restore", "scan_remove", "schedule_updates", "educate"]
    rep = mr.check_procedure(steps)
    assert ("enable_restore", "scan_remove") in rep.out_of_order
    assert any("saves the malware" in p for p in rep.problems)


def test_reimage_replaces_scan():
    steps = ["investigate", "quarantine", "disable_restore", "reimage",
             "schedule_updates", "enable_restore", "educate"]
    rep = mr.check_procedure(steps)
    assert rep.ok, rep.problems


def test_no_remediation_and_unknown_step():
    rep = mr.check_procedure(["investigate", "quarantine", "pray", "educate"], edition="pro")
    assert not rep.ok
    assert any("no remediation" in p for p in rep.problems)
    assert any("unknown step 'pray'" in p for p in rep.problems)


def test_repeated_scan_is_fine():
    steps = FULL_HOME[:5] + ["scan_remove"] + FULL_HOME[5:]
    assert mr.check_procedure(steps).ok


@pytest.mark.parametrize("line,key", [
    ("Disabled System Restore on the laptop", "disable_restore"),
    ("Re-enabled System Restore and made a restore point", "enable_restore"),
    ("Updated Defender definitions", "update_antimalware"),
    ("Booted into Safe Mode and ran an offline scan", "scan_remove"),
    ("Pulled the network cable to isolate the PC", "quarantine"),
    ("Reimaged from the gold image", "reimage"),
    ("Scheduled a daily scan", "schedule_updates"),
    ("Explained the phishing trick to the user", "educate"),
    ("Closed ticket", None),
])
def test_classify_line(line, key):
    assert mr.classify_line(line) == key


def test_demo_ai_ticket_fails_and_fixed_ticket_passes():
    ai_steps, _ = mr.classify_ticket(demo.AI_TICKET)
    fixed_steps, unmatched = mr.classify_ticket(demo.FIXED_TICKET)
    assert not mr.check_procedure(ai_steps).ok
    assert mr.check_procedure(fixed_steps).ok and unmatched == []


# ---------------------------------------------------------------- NTFS + share

def test_groups_add_up():
    ntfs = [Ace("hr", "read"), Ace("payroll", "write")]
    assert sp.ntfs_effective("dan", ["hr", "payroll"], ntfs) == {"read", "write"}


def test_explicit_allow_beats_inherited_deny():
    ntfs = [Ace("interns", "write", allow=False, depth=1), Ace("alice", "write", depth=0),
            Ace("staff", "read", depth=1)]
    assert "write" in sp.ntfs_effective("alice", ["interns", "staff"], ntfs)


def test_deny_beats_allow_at_same_level():
    ntfs = [Ace("staff", "modify", depth=1), Ace("interns", "write", allow=False, depth=1)]
    got = sp.ntfs_effective("bob", ["staff", "interns"], ntfs)
    assert "write" not in got and {"read", "delete"} <= got


def test_closer_inheritance_wins():
    ntfs = [Ace("staff", "read", allow=False, depth=2), Ace("staff", "read", depth=1)]
    assert sp.ntfs_effective("eve", ["staff"], ntfs) == {"read"}


def test_everyone_is_always_included():
    assert sp.ntfs_effective("guest1", [], [Ace("Everyone", "read")]) == {"read"}


def test_network_is_most_restrictive_local_ignores_share():
    ntfs = [Ace("finance", "full_control")]
    share = [Ace("everyone", "read")]
    assert sp.describe(sp.effective_access("carol", ["finance"], ntfs, share)) == "read_execute"
    assert sp.describe(sp.effective_access("carol", ["finance"], ntfs, share, via="local")) == "full_control"


def test_share_deny_wins():
    share = [Ace("everyone", "full_control"), Ace("contractors", "change", allow=False)]
    got = sp.share_effective("zed", ["contractors"], share)
    assert got == {"change_perms", "take_ownership"}


def test_unknown_level_and_via_rejected():
    with pytest.raises(ValueError):
        sp.ntfs_effective("a", [], [Ace("a", "superuser")])
    with pytest.raises(ValueError):
        sp.effective_access("a", [], [], [], via="vpn")


def test_audit_flags_broad_write_and_full_control_and_everyone_deny():
    ntfs = [Ace("domain users", "modify"), Ace("helpdesk", "full_control"),
            Ace("everyone", "write", allow=False)]
    share = [Ace("everyone", "full_control")]
    found = " | ".join(sp.audit(ntfs, share))
    assert "HIGH broad write" in found and "helpdesk has NTFS full_control" in found
    assert "deny for Everyone" in found


def test_audit_clean_folder():
    ntfs = [Ace("finance", "modify"), Ace("administrators", "full_control"), Ace("system", "full_control")]
    share = [Ace("finance", "change"), Ace("administrators", "full_control")]
    assert sp.audit(ntfs, share) == []


def test_demo_runs(capsys):
    demo.main()
    out = capsys.readouterr().out
    assert "RAID 10 (6 drives) loses drives 0 and 1: DATA LOST" in out
    assert "verdict: OK" in out and "HIGH broad write" in out
