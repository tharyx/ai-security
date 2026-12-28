"""Tests for the SOC operating model lab: ledger, metrics, verdicts, containment, reports.

Run from the repository root:
    python -m pytest cybersecurity-track/05-soc-fundamentals -v
"""

import copy
import json
import tempfile
from datetime import date
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

ledger = load_lab_module(__file__, "state_ledger")
metrics = load_lab_module(__file__, "ops_metrics")
verdicts = load_lab_module(__file__, "verdicts")
containment = load_lab_module(__file__, "containment")
four_block = load_lab_module(__file__, "four_block")


# ---------- 1. daily state ledger ---------------------------------------------------

def _ticket(tid, status="Active", sev="High", owner="ana", alerts=1):
    return {"id": tid, "title": tid, "status": status, "severity": sev, "owner": owner, "alert_count": alerts}


def test_compare_marks_new_changed_unchanged_and_missing():
    prev = {"T1": _ticket("T1"), "T2": _ticket("T2"), "T3": _ticket("T3")}
    cur = [_ticket("T1"), _ticket("T2", owner="ben"), _ticket("T4")]
    states = {e.id: e.state for e in ledger.compare(prev, cur)}
    assert states == {"T1": "UNCHANGED", "T2": "CHANGED", "T3": "MISSING", "T4": "NEW"}


def test_changed_entry_names_the_field_and_both_values():
    e = next(e for e in ledger.compare({"T1": _ticket("T1", sev="High")}, [_ticket("T1", sev="Critical")]))
    assert e.changes == ["severity: High -> Critical"]


def test_closed_ticket_that_leaves_the_export_is_not_missing():
    prev = {"T1": _ticket("T1", status="Closed")}
    assert ledger.compare(prev, []) == []


def test_skipped_days_excludes_both_ends():
    assert ledger.skipped_days(date(2026, 12, 8), date(2026, 12, 11)) == [date(2026, 12, 9), date(2026, 12, 10)]
    assert ledger.skipped_days(date(2026, 12, 8), date(2026, 12, 9)) == []


def test_catch_up_processes_every_available_skipped_day_and_reports_gaps():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "ledger.json"
        ledger.run(path, date(2026, 12, 7))
        ledger.run(path, date(2026, 12, 8))
        rep = ledger.run(path, date(2026, 12, 11))
        assert rep.skipped == [date(2026, 12, 9), date(2026, 12, 10)]
        assert rep.no_export == [date(2026, 12, 9)]
        assert [d.day for d in rep.days] == [date(2026, 12, 10), date(2026, 12, 11)]
        assert json.loads(path.read_text(encoding="utf-8"))["last_run"] == "2026-12-11"


def test_catch_up_sees_the_change_on_the_skipped_day():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "ledger.json"
        ledger.run(path, date(2026, 12, 7))
        ledger.run(path, date(2026, 12, 8))
        rep = ledger.run(path, date(2026, 12, 11))
        day10 = {e.id: e for e in rep.days[0].entries}
        assert day10["INC-1002"].state == "CHANGED" and "status: Active -> Closed" in day10["INC-1002"].changes
        day11 = {e.id: e.state for e in rep.days[1].entries}
        assert day11["INC-1003"] == "MISSING"   # vanished from the export, never closed
        assert "INC-1002" not in day11          # closed tickets drop out after one day


def test_first_run_marks_everything_new():
    with tempfile.TemporaryDirectory() as d:
        rep = ledger.run(Path(d) / "ledger.json", date(2026, 12, 7))
        assert {e.state for e in rep.days[0].entries} == {"NEW"}


def test_run_refuses_without_todays_export_and_refuses_going_backwards():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "ledger.json"
        with pytest.raises(FileNotFoundError):
            ledger.run(path, date(2026, 12, 9))
        ledger.run(path, date(2026, 12, 8))
        with pytest.raises(ValueError):
            ledger.run(path, date(2026, 12, 7))


# ---------- 2. ops metrics ----------------------------------------------------------

INCS = metrics.sample_incidents()


def test_one_ancient_first_activity_wrecks_the_mean_not_the_median():
    high = metrics.per_severity(INCS)["High"]["MTTD"]
    assert high.median == 30
    assert high.mean > 1000 * high.median
    assert metrics.outliers(INCS) == ["INC-2003"]


def test_without_the_outlier_mean_and_median_agree():
    clean = [i for i in INCS if i["id"] != "INC-2003"]
    high = metrics.per_severity(clean)["High"]["MTTD"]
    assert abs(high.mean - high.median) < 10


def test_metrics_are_per_severity_and_missing_ack_is_skipped_not_zero():
    stats = metrics.per_severity(INCS)
    assert set(stats) == {"High", "Medium", "Low"}
    assert stats["Medium"]["MTTA"].n == 1   # four were never acknowledged by a person


def test_closed_at_creation_share_and_seeded_sample():
    assert metrics.closed_at_creation_share(INCS) == pytest.approx(4 / 12)
    s1 = metrics.sample_closed_at_creation(INCS, 2)
    assert s1 == metrics.sample_closed_at_creation(INCS, 2)
    assert set(s1) <= {"INC-2006", "INC-2007", "INC-2008", "INC-2010"}
    assert not metrics.closed_at_creation(next(i for i in INCS if i["id"] == "INC-2009"))


def test_tuning_backlog_ranks_noise_and_picks_the_right_fix():
    backlog = {r["rule"]: r for r in metrics.tuning_backlog(INCS)}
    assert backlog["impossible_travel"]["action"].startswith("fix rule logic")
    assert backlog["agentless_scan_finding"]["action"].startswith("add narrow reviewed exception")
    assert backlog["vm_run_command"]["action"].startswith("watch")
    assert "inbox_forward_external" not in backlog     # no noise, nothing to tune
    top_two = [r["rule"] for r in metrics.tuning_backlog(INCS)[:2]]
    assert set(top_two) == {"impossible_travel", "agentless_scan_finding"}


# ---------- 3. verdicts -------------------------------------------------------------

SC = verdicts.sample_scenarios()


def test_unsanctioned_software_that_ran_is_a_true_positive_policy_violation():
    v = verdicts.classify(SC["S1-unsanctioned-ran"])
    assert v.label == verdicts.TP and v.policy_violation


def test_unsanctioned_software_blocked_is_benign_true_positive():
    v = verdicts.classify(SC["S2-unsanctioned-blocked"])
    assert v.label == verdicts.BTP and not v.policy_violation and v.can_close


def test_blocked_claim_without_a_block_event_is_insufficient():
    s = copy.deepcopy(SC["S2-unsanctioned-blocked"])
    s["software"]["evidence"] = ""
    v = verdicts.classify(s)
    assert v.label == verdicts.INSUFFICIENT and "block event" in v.needs[0]


def test_unknown_execution_is_insufficient_not_btp():
    s = copy.deepcopy(SC["S1-unsanctioned-ran"])
    s["software"]["execution"] = None
    assert verdicts.classify(s).label == verdicts.INSUFFICIENT


def test_insufficient_evidence_must_name_what_is_needed():
    with pytest.raises(ValueError):
        verdicts.Verdict(label=verdicts.INSUFFICIENT)
    v = verdicts.classify(SC["S3-no-rows-no-control"])
    assert v.text().startswith("Insufficient evidence: needs ")


def test_zero_rows_without_control_query_schema_or_full_window_is_not_no_activity():
    needs = " ".join(verdicts.classify(SC["S3-no-rows-no-control"]).needs)
    assert "control query" in needs and "getschema" in needs and "window clipped" in needs


def test_control_query_with_zero_rows_points_at_ingestion_or_entity_format():
    s = copy.deepcopy(SC["S4-no-rows-proven"])
    s["queries"][0]["control"]["rows"] = 0
    v = verdicts.classify(s)
    assert v.label == verdicts.INSUFFICIENT and "also returned 0 rows" in v.needs[0]


def test_control_query_in_another_workspace_does_not_count():
    s = copy.deepcopy(SC["S4-no-rows-proven"])
    s["queries"][0]["control"]["workspace"] = "ws-diagnostics"
    assert verdicts.classify(s).label == verdicts.INSUFFICIENT


def test_proven_absence_allows_a_benign_close():
    v = verdicts.classify(SC["S4-no-rows-proven"])
    assert v.label == verdicts.FP and v.can_close


def test_unknown_posture_blocks_a_benign_close():
    v = verdicts.classify(SC["S5-authorized-unknown-posture"])
    assert v.label == verdicts.INSUFFICIENT
    assert v.needs == ["EDR presence and health for the device"]


def test_posture_false_is_a_gap_not_a_need():
    s = copy.deepcopy(SC["S1-unsanctioned-ran"])
    s["posture"] = {"mfa_enforced": False, "edr_active": True}
    v = verdicts.classify(s)
    assert v.gaps == ["MFA is not enforced for the user"] and v.needs == []


def test_no_close_without_confirmation_and_the_question_is_drafted():
    s = copy.deepcopy(SC["S2-unsanctioned-blocked"])
    del s["confirmation"]
    v = verdicts.classify(s)
    assert v.label == verdicts.BTP and not v.can_close
    assert v.confirm_with == "ben@example.com"
    assert "WKS-EX021" in v.confirm_question and "Was this you" in v.confirm_question


def test_provider_closed_disagreements_are_findings():
    findings = {f["id"] for f in verdicts.recheck_provider_closed(verdicts.sample_provider_closed())}
    assert findings == {"INC-9001", "INC-9003"}   # INC-9002 agrees; INC-9004 was analyst-closed


# ---------- 4. containment ----------------------------------------------------------

def _proof(at="2026-12-08T11:05Z", shows="no_signin_after_revoke", source="SigninLogs"):
    return {"source": source, "record_id": "Q7", "observed_at": at, "shows": shows}


def _accepted_book():
    book = containment.ContainmentBook()
    a = book.request("revoke_sessions", "ana@example.com", "2026-12-08T09:50Z")
    book.accept(a.id, "2026-12-08T09:51Z", "job 1")
    return book, a


def test_accepted_is_not_contained():
    book, a = _accepted_book()
    assert a.state == "ACCEPTED" and not book.contained()


def test_verified_needs_log_proof_after_acceptance():
    book, a = _accepted_book()
    with pytest.raises(containment.Refused):
        book.verify(a.id, _proof(source="tool_response"))
    with pytest.raises(containment.Refused):
        book.verify(a.id, _proof(at="2026-12-08T09:00Z"))
    with pytest.raises(containment.Refused):
        book.verify(a.id, {"source": "SigninLogs", "observed_at": "2026-12-08T11:05Z"})
    book.verify(a.id, _proof())
    assert a.state == "VERIFIED" and book.contained()


def test_unknown_result_refuses_a_repeat_until_state_is_checked():
    book, a = _accepted_book()
    book.result_unknown(a.id, "2026-12-08T09:56Z", "timeout")
    with pytest.raises(containment.Refused, match="never repeat"):
        book.request("revoke_sessions", "ana@example.com", "2026-12-08T09:57Z")
    book.check_state(a.id, _proof())
    assert a.state == "VERIFIED"


def test_proof_of_the_wrong_effect_fails_and_only_then_allows_a_new_request():
    book, a = _accepted_book()
    book.verify(a.id, _proof(shows="signin_after_revoke"))
    assert a.state == "FAILED" and not book.contained()
    b = book.request("revoke_sessions", "ana@example.com", "2026-12-08T11:10Z")
    book.accept(b.id, "2026-12-08T11:11Z", "job 2")
    book.verify(b.id, _proof(at="2026-12-08T12:30Z"))
    assert book.contained()


def test_in_progress_and_verified_actions_are_not_re_issued():
    book, a = _accepted_book()
    with pytest.raises(containment.Refused, match="in progress"):
        book.request("revoke_sessions", "ana@example.com", "2026-12-08T09:52Z")
    book.verify(a.id, _proof())
    with pytest.raises(containment.Refused, match="already VERIFIED"):
        book.request("revoke_sessions", "ana@example.com", "2026-12-08T12:00Z")


# ---------- 5. four-block report ----------------------------------------------------

CASE = four_block.sample_case()


def test_report_has_four_blocks_in_order():
    text = four_block.render_report(CASE)
    heads = [line for line in text.splitlines() if line.startswith("## ")]
    assert heads == ["## 1. Exposure", "## 2. Findings", "## 3. Gaps", "## 4. Proposed ticket"]


def test_every_subtask_is_verb_first_one_owner_with_priority():
    assert four_block.problems(CASE) == []
    for st in CASE["ticket"]["subtasks"]:
        assert st["task"].split()[0].lower() in four_block.VERBS
        assert st["priority"] in four_block.PRIORITIES


@pytest.mark.parametrize("field,value,expected", [
    ("task", "Investigation of the mailbox", "must start with a verb"),
    ("owner", "identity-team / messaging-team", "more than one owner"),
    ("owner", "soc and it", "more than one owner"),
    ("owner", "", "no owner"),
    ("priority", "urgent", "priority missing or invalid"),
])
def test_bad_subtasks_are_refused(field, value, expected):
    case = copy.deepcopy(CASE)
    case["ticket"]["subtasks"][0][field] = value
    assert any(expected in p for p in four_block.problems(case))
    with pytest.raises(ValueError):
        four_block.render_report(case)


def test_empty_block_is_refused():
    case = copy.deepcopy(CASE)
    case["gaps"] = []
    assert any("gaps" in p for p in four_block.problems(case))


def test_speakable_story_is_five_plain_sentences_in_order():
    story = four_block.speakable_story(CASE)
    assert len(story) == 5
    assert story[0].startswith("It alerted because") and story[2].startswith("Verdict:")
    assert story[4].startswith("Next:")
    assert all(s.endswith(".") and not any(c in s for c in "|#*`") for s in story)
