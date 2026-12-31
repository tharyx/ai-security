"""AI literacy skills-gap tests (Lesson 10).

Assert impact: are high-authority people fixed first? Does a competency nobody assessed count
as a gap instead of disappearing? Does an approver with an automation-bias gap get flagged?
Does a programme that only measures completion get caught?

Run from the repository root:
    python -m pytest 07-ai-governance -v
"""

import copy
from datetime import date

from aisec_lab import load_lab_module

sg = load_lab_module(__file__, "skills_gap")

PROG = sg.load()
REP = sg.analyse(PROG)


def prog():
    return copy.deepcopy(PROG)


def person(p, pid):
    return next(x for x in p["people"] if x["id"] == pid)


def test_gap_is_required_minus_assessed_and_never_negative():
    gaps = {(g.person, g.competency): g for g in REP.gaps}
    assert gaps[("EX-01", "AIL-8")].gap == 2           # 3 - 1
    assert gaps[("RV-02", "AIL-2")].gap == 0           # assessed 3 > required 2: not -1
    assert gaps[("EX-02", "AIL-9")].gap == 0


def test_never_assessed_counts_as_zero_and_is_reported():
    g = next(g for g in REP.gaps if (g.person, g.competency) == ("PR-01", "AIL-9"))
    assert g.assessed == 0 and g.gap == 2 and g.not_assessed
    assert {f.subject for f in REP.by_code("LIT-02")} == {"PR-01", "ST-02", "CT-01"}


def test_ranking_puts_high_authority_roles_first():
    ranked = sg.rank(REP.gaps)
    assert ranked[0].person == "EX-01" and ranked[0].competency == "AIL-8"
    authorities = [g.authority for g in ranked]
    assert authorities == sorted(authorities, reverse=True)
    # within the same authority, bigger gaps first
    exec_gaps = [g.gap for g in ranked if g.role == "executive"]
    assert exec_gaps == sorted(exec_gaps, reverse=True)
    assert len(ranked) == 15


def test_closed_gaps_are_not_in_the_fix_list():
    assert all(g.gap > 0 for g in sg.rank(REP.gaps))
    assert "EX-02" not in {g.person for g in sg.rank(REP.gaps)}


def test_approver_with_automation_bias_gap_is_flagged():
    assert {f.subject for f in REP.by_code("LIT-04")} == {"EX-01", "RV-01"}
    p = prog()
    person(p, "RV-01")["assessed"]["AIL-3"] = 3
    assert {f.subject for f in sg.analyse(p).by_code("LIT-04")} == {"EX-01"}


def test_deepfake_drill_failed_or_missing_for_roles_that_need_it():
    subjects = {f.subject: f.message for f in REP.by_code("LIT-05")}
    assert set(subjects) == {"EX-01", "FN-02"}
    assert "failed" in subjects["EX-01"] and "no call-back drill" in subjects["FN-02"]


def test_an_old_passed_drill_does_not_count():
    p = prog()
    person(p, "EX-02")["drills"] = [{"type": "deepfake_callback", "date": "2025-06-01", "passed": True}]
    assert "EX-02" in {f.subject for f in sg.analyse(p).by_code("LIT-05")}


def test_stale_or_missing_training_is_flagged():
    subjects = {f.subject for f in REP.by_code("LIT-03")}
    assert subjects == {"PR-01", "ST-02", "CT-01"}
    later = sg.analyse(PROG, as_of=date(2027, 6, 1))
    assert "EX-01" in {f.subject for f in later.by_code("LIT-03")}


def test_unknown_role_is_a_finding_not_a_silent_skip():
    assert [f.subject for f in REP.by_code("LIT-01")] == ["IN-01"]
    assert "IN-01" not in {g.person for g in REP.gaps}


def test_programme_without_contractor_role_is_flagged():
    assert REP.by_code("LIT-06") == []
    p = prog()
    del p["roles"]["contractor"]
    p["people"] = [x for x in p["people"] if x["role"] != "contractor"]
    assert len(sg.analyse(p).by_code("LIT-06")) == 1


def test_completion_only_measurement_is_flagged():
    assert REP.by_code("LIT-07") == []
    p = prog()
    p["measures"] = [m for m in p["measures"] if m["kirkpatrick"] < 3]
    rep = sg.analyse(p)
    assert len(rep.by_code("LIT-07")) == 1 and sorted(rep.kirkpatrick) == [0, 1, 2]


def test_role_summary_counts_people_meeting_all_requirements():
    assert REP.roles["executive"] == {"people": 2, "meet_all": 1, "open_gaps": 3}
    assert REP.roles["contractor"]["meet_all"] == 0


def test_render_lists_ranked_gaps_and_findings():
    text = sg.render(REP, top=3)
    assert text.splitlines()[2].startswith("EX-01")
    assert "15 open gaps in total" in text and "LIT-04" in text
