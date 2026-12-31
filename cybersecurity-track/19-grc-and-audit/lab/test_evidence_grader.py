"""Tests for the evidence grader (module 19, lesson 06). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/19-grc-and-audit -p no:cacheprovider
"""

import copy
import json
import tempfile
from datetime import date
from pathlib import Path

from aisec_lab import load_lab_module

ev = load_lab_module(__file__, "evidence_grader")
itgc = load_lab_module(__file__, "itgc_tests")

START, END = date(2026, 7, 1), date(2026, 12, 15)


def grades(mutate=None):
    pack = ev.load()
    if mutate:
        mutate(pack)
    return {g.control["id"]: g for g in ev.grade_pack(pack)}, pack


def ctl(**kw):
    base = {"id": "T-01", "title": "test", "frequency": "quarterly", "population": 2, "review_required": False}
    base.update(kw)
    return base


def item(**kw):
    base = {"id": "X-01", "control": "T-01", "source": "system", "date": "2026-10-01"}
    base.update(kw)
    return base


# ---- the fixture pack: one lesson per control ------------------------------------------------

def test_fixture_summary_matches_the_lesson():
    g, _ = grades()
    assert ev.summary(list(g.values())) == {"SUFFICIENT": 2, "WEAK": 5, "INSUFFICIENT": 5}


def test_inquiry_alone_is_insufficient():
    g, _ = grades()
    assert g["AC-01"].grade == "INSUFFICIENT" and g["AC-01"].codes == ["INQUIRY_ONLY"]


def test_inquiry_does_not_rescue_a_weak_screenshot():
    g, _ = grades()
    assert g["AC-02"].grade == "WEAK"
    assert set(g["AC-02"].codes) == {"NO_TIMESTAMP", "NO_SOURCE"}


def test_system_report_with_ipe_sample_and_signoff_is_sufficient():
    g, _ = grades()
    assert g["CHG-01"].grade == "SUFFICIENT" and g["CHG-01"].best == "strong" and not g["CHG-01"].flags


def test_evidence_outside_the_period_does_not_count():
    g, _ = grades()
    assert g["BKP-02"].grade == "INSUFFICIENT"
    assert g["BKP-02"].codes == ["OUTSIDE_PERIOD", "NO_EVIDENCE_IN_PERIOD"] and g["BKP-02"].counted == []


def test_sample_too_small_for_a_daily_control():
    g, _ = grades()
    assert g["LOG-01"].grade == "WEAK"
    [f] = g["LOG-01"].flags
    assert f.code == "SAMPLE_TOO_SMALL" and "needs 20" in f.message


def test_reviewer_who_is_the_performer_breaks_sod():
    g, _ = grades()
    assert g["CHG-03"].grade == "INSUFFICIENT" and g["CHG-03"].codes == ["SOD_SELF_REVIEW"]


def test_automated_control_needs_one_instance_with_itgc_reliance():
    g, _ = grades()
    assert g["AC-03"].grade == "SUFFICIENT"
    g2, _ = grades(lambda p: [c.update(itgc_reliance=False) for c in p["controls"] if c["id"] == "AC-03"])
    assert g2["AC-03"].grade == "WEAK" and g2["AC-03"].codes == ["NO_ITGC_RELIANCE"]


def test_ai_summary_without_links_is_treated_like_inquiry():
    g, _ = grades()
    assert g["VND-01"].grade == "INSUFFICIENT" and g["VND-01"].codes == ["AI_SUMMARY_UNSUPPORTED"]


def test_ai_summary_does_not_become_evidence_just_by_adding_links():
    def add_links(p):
        for i in p["evidence"]:
            if i["id"] == "E-10":
                i["links"] = ["vendor-soc2-2026.pdf"]
    g, _ = grades(add_links)
    # The flag goes, but a summary is still not a record: the grader asks for the report itself.
    assert g["VND-01"].grade == "INSUFFICIENT" and g["VND-01"].codes == ["NO_OBJECTIVE_EVIDENCE"]


def test_report_without_completeness_check_is_weak():
    g, _ = grades()
    assert g["PAT-01"].grade == "WEAK" and g["PAT-01"].codes == ["IPE_NOT_TESTED"]
    assert "completeness" in g["PAT-01"].flags[0].message


def test_missing_reviewer_on_a_review_control():
    g, _ = grades()
    assert g["AC-04"].grade == "INSUFFICIENT" and g["AC-04"].codes == ["MISSING_REVIEWER"]


def test_one_observation_does_not_cover_a_weekly_control():
    g, _ = grades()
    assert g["CHG-05"].grade == "WEAK" and g["CHG-05"].codes == ["POINT_IN_TIME"]


def test_report_covering_part_of_the_period_is_a_scope_limitation():
    g, _ = grades()
    assert g["BKP-01"].grade == "WEAK" and g["BKP-01"].codes == ["PARTIAL_COVERAGE"]


def test_every_flag_tells_you_what_to_ask_for():
    g, _ = grades()
    flags = [f for x in g.values() for f in x.flags]
    assert flags and all(f.ask for f in flags)
    assert set(ev.ASK) >= {f.code for f in flags}


# ---- rules in isolation -------------------------------------------------------------------------

def test_sample_table_matches_the_itgc_lab():
    assert ev.FREQUENCY_SAMPLE == itgc.FREQUENCY_SAMPLE
    assert ev.AS_NEEDED_SAMPLE == itgc.AS_NEEDED_SAMPLE and ev.AS_NEEDED_LARGE == itgc.AS_NEEDED_LARGE
    for pop in (1, 3, 4, 5, 12, 13, 52, 53, 365, 366, 1000):
        assert ev.required_sample("as_needed", pop) == itgc.sample_size("as_needed", pop)
    assert ev.required_sample("automated", 50) == 1 and ev.required_sample("daily", 0) == 0


def test_reliability_ordering_external_over_system_over_manual_and_original_over_copy():
    ext, sysg, man = item(source="external"), item(source="system"), item(source="manual")
    assert ev.reliability(ext) > ev.reliability(sysg) > ev.reliability(man)
    assert ev.reliability(item(original=True)) > ev.reliability(item(original=False))


def test_reperformance_by_the_auditor_over_the_population_is_sufficient():
    g = ev.grade_control(ctl(population=4, frequency="as_needed"),
                         [item(kind="reperformance", source="auditor", population_tested=4)], START, END)
    assert g.grade == "SUFFICIENT" and g.best == "strong"


def test_sample_without_seed_and_from_the_wrong_population_is_flagged():
    it = item(kind="inspection", sample={"size": 2, "seed": "", "drawn_from": 3})
    g = ev.grade_control(ctl(), [it], START, END)
    assert g.grade == "WEAK"
    assert set(g.codes) == {"SAMPLE_NOT_REPERFORMABLE", "SAMPLE_POPULATION_MISMATCH"}


def test_screenshot_with_timestamp_and_source_is_medium_and_enough_for_one_annual_run():
    it = item(kind="screenshot", has_timestamp=True, has_source=True, population_tested=1)
    g = ev.grade_control(ctl(frequency="annual", population=1), [it], START, END)
    assert g.best == "medium" and g.grade == "SUFFICIENT"


def test_cli_runs_on_a_copy_of_the_pack(capsys):
    pack = copy.deepcopy(ev.load())
    pack["evidence"] = [i for i in pack["evidence"] if i["control"] == "CHG-01"]
    pack["controls"] = [c for c in pack["controls"] if c["id"] == "CHG-01"]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "pack.json"
        path.write_text(json.dumps(pack), encoding="utf-8")
        assert ev.main([str(path)]) == 0
    out = capsys.readouterr().out
    assert "CHG-01   SUFFICIENT" in out and "'SUFFICIENT': 1" in out
