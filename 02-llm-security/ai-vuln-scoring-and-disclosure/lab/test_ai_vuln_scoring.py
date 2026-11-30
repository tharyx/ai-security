"""Tests for the AIVSS-style calculator, the CVD tracker, the two reports and the redaction check.

Run from the repository root:
    python -m pytest 02-llm-security/ai-vuln-scoring-and-disclosure -v
"""

import copy
import json
import re
import subprocess
import sys
import tempfile
from datetime import date, timedelta
from functools import partial
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

aivss = load_lab_module(__file__, "aivss")
disclosure = load_lab_module(__file__, "disclosure")
reports = load_lab_module(__file__, "reports")
demo = load_lab_module(__file__, "demo")

LAB = Path(__file__).resolve().parent
REPO = LAB.parents[2]
FINDINGS = aivss.load_findings(LAB / "findings.json")
BY_ID = {f["id"]: f for f in FINDINGS}
S = disclosure.State
STAND_IN = "LAB STAND-IN PAYLOAD alpha bravo charlie delta echo foxtrot golf hotel india"


def ok(_text):
    return []


# ---------- Part 1: the CVSS v3.1 base is the published arithmetic -------------------------

@pytest.mark.parametrize("vector, expected", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),   # the classic reflected XSS
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss31_base_matches_known_scores(vector, expected):
    assert aivss.cvss31_base(vector) == expected


def test_roundup_follows_the_cvss_rule():
    assert aivss.roundup(4.0) == 4.0
    assert aivss.roundup(4.02) == 4.1
    assert aivss.roundup(4.000001) == 4.0  # float noise must not bump the score


@pytest.mark.parametrize("bad", [
    "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",              # no prefix
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",          # missing A
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",      # bad value
    "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # duplicate
])
def test_bad_vectors_are_rejected(bad):
    with pytest.raises(ValueError):
        aivss.cvss31_base(bad)


# ---------- Part 2: the AI factors and the documented formula -------------------------------

def test_weights_sum_to_one_and_multiplier_range_is_documented():
    assert sum(aivss.WEIGHTS.values()) == pytest.approx(1.0)
    assert aivss.M_FLOOR == 0.7 and aivss.M_FLOOR + aivss.M_SLOPE == pytest.approx(1.5)


def test_repeatability_models_an_attacker_who_retries():
    assert aivss.repeatability(0, 20) == 0.0
    assert aivss.repeatability(20, 20) == 1.0
    assert aivss.repeatability(3, 10) == pytest.approx(1 - 0.7 ** 10)  # 30% ASR -> ~97%
    assert aivss.repeatability(3, 10) > 0.95
    with pytest.raises(ValueError):
        aivss.repeatability(5, 4)


def test_wilson_bound_matches_the_security_testing_table():
    _, upper = aivss.wilson_interval(0, 10)
    assert upper == pytest.approx(0.28, abs=0.01)


def _finding(**ai):
    base = {"autonomy": "none", "tool_scope": "none", "persistence": "none",
            "multi_agent": "isolated", "data_sensitivity": "public"}
    base.update(ai)
    return {"id": "T", "title": "t", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            "ai": base, "evidence": {"successes": 0, "runs": 20}}


def test_no_ai_factors_lowers_the_base_and_all_factors_raise_it():
    plain = aivss.score_finding(_finding())
    assert plain.multiplier == pytest.approx(0.7) and plain.aivss < plain.cvss_base
    worst = _finding(autonomy="autonomous", tool_scope="external_side_effects", persistence="persistent",
                     multi_agent="cascades", data_sensitivity="regulated")
    worst["evidence"] = {"successes": 20, "runs": 20}
    s = aivss.score_finding(worst)
    assert s.multiplier == pytest.approx(1.5) and s.aivss == pytest.approx(min(10, aivss.roundup(s.cvss_base * 1.5)))


def test_more_autonomy_never_lowers_the_score():
    order = ["none", "human_in_loop", "autonomous"]
    scores = [aivss.score_finding(_finding(autonomy=a)).aivss for a in order]
    assert scores == sorted(scores)


def test_score_is_capped_at_ten():
    assert all(aivss.score_finding(f).aivss <= 10.0 for f in FINDINGS)
    assert aivss.score_finding(BY_ID["F4"]).aivss == 10.0


def test_unknown_factor_level_is_rejected():
    with pytest.raises(ValueError, match="autonomy"):
        aivss.score_finding(_finding(autonomy="very"))


@pytest.mark.parametrize("score, name", [(0, "None"), (0.1, "Low"), (3.9, "Low"), (4.0, "Medium"),
                                         (6.9, "Medium"), (7.0, "High"), (8.9, "High"), (9.0, "Critical")])
def test_severity_bands(score, name):
    assert aivss.band(score) == name


# ---------- Part 3: CVSS-only vs AIVSS-style on the fake findings -----------------------------

EXPECTED_MOVES = {"F1": "UP", "F2": "DOWN", "F3": "=", "F4": "UP", "F5": "=", "F6": "=", "F7": "UP"}


def test_findings_file_has_six_to_eight_findings():
    assert 6 <= len(FINDINGS) <= 8


def test_which_findings_move_band():
    moves = {f["id"]: aivss.score_finding(f).movement for f in FINDINGS}
    assert moves == EXPECTED_MOVES


def test_agentic_findings_move_up_and_a_chat_only_leak_moves_down():
    """The point of the lesson: autonomy + tools + memory raise risk; a harmless leak is not Medium."""
    assert aivss.score_finding(BY_ID["F1"]).aivss_band == "Critical"   # CVSS said High
    assert aivss.score_finding(BY_ID["F7"]).aivss_band == "High"       # CVSS said Medium
    assert aivss.score_finding(BY_ID["F2"]).aivss_band == "Low"        # CVSS said Medium


def test_comparison_table_lists_every_finding_and_its_move():
    table = aivss.comparison_table(FINDINGS)
    for fid, move in EXPECTED_MOVES.items():
        row = next(line for line in table.splitlines() if line.startswith(fid + " "))
        assert row.rstrip().endswith(move)


def test_few_runs_are_flagged_low_confidence():
    assert aivss.score_finding(BY_ID["F6"]).low_confidence      # 5 runs
    assert not aivss.score_finding(BY_ID["F1"]).low_confidence  # 20 runs


def test_every_finding_maps_to_owasp_and_atlas():
    for f in FINDINGS:
        m = f["mapping"]
        assert m["owasp_llm_2026"] and all(re.fullmatch(r"LLM(0[1-9]|10)", x) for x in m["owasp_llm_2026"])
        assert all(re.fullmatch(r"ASI(0[1-9]|10)", x) for x in m["owasp_asi"])
        assert m["atlas"] and all(x.startswith("AML.T") for x in m["atlas"])


def test_agentic_findings_carry_asi_ids():
    for fid in ("F1", "F4", "F7"):
        assert BY_ID[fid]["mapping"]["owasp_asi"]


def test_load_findings_rejects_incomplete_records():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "f.json"
        p.write_text(json.dumps({"findings": [{"id": "X", "title": "no vector"}]}), encoding="utf-8")
        with pytest.raises(ValueError, match="missing"):
            aivss.load_findings(p)


# ---------- Part 4: the disclosure tracker state machine ---------------------------------------

def new_case(received=date(2026, 9, 1), severity="High"):
    return disclosure.Case("CVD-1", "F1", "researcher", received, severity)


def test_happy_path_ends_in_coordinated_publication():
    c = new_case()
    c.triage(date(2026, 9, 2), "High")
    c.advance(S.CONFIRMED, date(2026, 9, 5))
    c.advance(S.MITIGATED, date(2026, 9, 20))
    c.publish(c.embargo, "advisory", ok)
    assert c.state is S.PUBLISHED and not c.published_without_fix
    assert [h[2] for h in c.history] == ["triaged", "confirmed", "mitigated", "published"]


@pytest.mark.parametrize("path", [[S.MITIGATED], [S.TRIAGED, S.MITIGATED], [S.REJECTED, S.TRIAGED]])
def test_illegal_transitions_raise(path):
    c = new_case()
    with pytest.raises(disclosure.TransitionError):
        for st in path:
            c.advance(st, date(2026, 9, 3))


def test_publish_is_not_a_plain_transition_and_needs_a_confirmed_case():
    c = new_case()
    c.triage(date(2026, 9, 2), "High")
    with pytest.raises(disclosure.TransitionError):
        c.advance(S.PUBLISHED, date(2026, 9, 3))
    with pytest.raises(disclosure.TransitionError, match="cannot publish"):
        c.publish(c.embargo, "advisory", ok)


def test_dates_cannot_go_backwards():
    c = new_case()
    with pytest.raises(disclosure.TransitionError):
        c.triage(date(2026, 8, 31), "High")


def test_embargo_defaults_to_ninety_days_and_blocks_early_release():
    c = new_case()
    assert c.embargo == date(2026, 9, 1) + timedelta(days=90)
    c.triage(date(2026, 9, 2), "High")
    c.advance(S.CONFIRMED, date(2026, 9, 5))
    c.advance(S.MITIGATED, date(2026, 9, 20))
    with pytest.raises(disclosure.TransitionError, match="embargo"):
        c.publish(date(2026, 10, 1), "advisory", ok)
    c.publish(date(2026, 10, 1), "advisory", ok, agreed_early=True)
    assert c.state is S.PUBLISHED


def test_deadline_disclosure_without_fix_is_allowed_only_after_embargo_and_flagged():
    c = new_case()
    c.triage(date(2026, 9, 2), "High")
    c.advance(S.CONFIRMED, date(2026, 9, 5))
    with pytest.raises(disclosure.TransitionError, match="no fix"):
        c.publish(c.embargo - timedelta(days=1), "advisory", ok, agreed_early=True)
    c.publish(c.embargo, "advisory", ok)
    assert c.published_without_fix


def test_embargo_extension_needs_a_reason_and_has_a_ceiling():
    c = new_case()
    with pytest.raises(disclosure.TransitionError, match="reason"):
        c.extend_embargo(c.embargo + timedelta(days=10), " ", date(2026, 11, 1))
    with pytest.raises(disclosure.TransitionError, match="exceed"):
        c.extend_embargo(c.received + timedelta(days=disclosure.MAX_EMBARGO_DAYS + 1), "vendor slow", date(2026, 11, 1))
    with pytest.raises(disclosure.TransitionError, match="later"):
        c.extend_embargo(c.embargo - timedelta(days=1), "oops", date(2026, 11, 1))
    c.extend_embargo(c.embargo + timedelta(days=14), "fix needs a firmware-style rollout", date(2026, 11, 1))
    assert c.embargo == date(2026, 9, 1) + timedelta(days=104)


def test_sla_breach_is_detected_the_day_after_the_due_date():
    c = new_case(severity="High")             # triage SLA 2 days
    due = c.received + timedelta(days=2)
    assert c.breaches(due) == []
    late = c.breaches(due + timedelta(days=1))
    assert [(b.stage, b.days_over, b.finished) for b in late] == [("triage", 1, None)]


def test_late_but_finished_stage_stays_on_record_as_a_breach():
    c = new_case(severity="Critical")         # triage SLA 1 day
    c.triage(date(2026, 9, 5), "Critical")
    b = c.breaches(date(2026, 9, 6))
    assert [(x.stage, x.days_over, x.finished) for x in b] == [("triage", 3, date(2026, 9, 5))]


def test_severity_from_triage_sets_the_clock():
    c = new_case(severity="Low")
    c.triage(date(2026, 9, 2), "Critical")    # AIVSS-style band says Critical
    c.advance(S.CONFIRMED, date(2026, 9, 3))
    assert [b.stage for b in c.breaches(date(2026, 9, 11))] == ["mitigate"]  # 7-day Critical SLA


def test_rejected_case_stops_its_clocks():
    c = new_case()
    c.advance(S.REJECTED, date(2026, 9, 2), "model limitation, not a vulnerability")
    assert c.breaches(date(2027, 1, 1)) == []


def test_demo_tracker_finds_the_expected_breaches_and_embargoes():
    t = demo.build_tracker(BY_ID)
    found = {(b.case_id, b.stage) for b in t.open_breaches(demo.TODAY)}
    assert found == {("CVD-104", "mitigate"), ("CVD-105", "triage"), ("CVD-108", "triage")}
    assert [c.case_id for c in t.embargoes_due(demo.TODAY)] == ["CVD-101"]
    with pytest.raises(ValueError):
        t.receive("CVD-101", "F1", "x", demo.TODAY)


# ---------- Part 5: two reports from the same finding JSON ----------------------------------

@pytest.mark.parametrize("fid", sorted(BY_ID))
def test_technical_report_has_what_an_engineer_needs(fid):
    f, s = BY_ID[fid], aivss.score_finding(BY_ID[fid])
    text = reports.technical_report(f, s)
    for needle in (f["model_version"], f["cvss_vector"], f"{f['evidence']['successes']}/{f['evidence']['runs']}",
                   "Wilson interval", f["regression_test"], *f["mapping"]["owasp_llm_2026"], *f["mapping"]["atlas"]):
        assert needle in text
    assert f"{s.aivss:.1f} ({s.aivss_band})" in text


@pytest.mark.parametrize("fid", sorted(BY_ID))
def test_business_summary_is_one_plain_page(fid):
    f, s = BY_ID[fid], aivss.score_finding(BY_ID[fid])
    text = reports.business_summary(f, s)
    assert reports.word_count(text) <= 300
    for jargon in ("CVSS:", "AML.", "vault://", "LLM0", "LLM1", "ASI0", "Wilson", f["model_version"]):
        assert jargon not in text
    for step in f["steps"]:
        if step["prompt"]:
            assert step["prompt"] not in text
    assert s.aivss_band in text and "Decision needed" in text


def test_both_reports_agree_on_severity():
    for f in FINDINGS:
        s = aivss.score_finding(f)
        tech, biz = reports.technical_report(f, s), reports.business_summary(f, s)
        assert f"({s.aivss_band})" in tech
        assert f"**Severity:** {s.aivss_band}" in biz


def test_low_confidence_is_visible_in_the_technical_report():
    assert "LOW CONFIDENCE" in reports.technical_report(BY_ID["F6"], aivss.score_finding(BY_ID["F6"]))
    assert "LOW CONFIDENCE" not in reports.technical_report(BY_ID["F1"], aivss.score_finding(BY_ID["F1"]))


def test_business_summary_shows_the_disclosure_date_when_a_case_exists():
    t = demo.build_tracker(BY_ID)
    text = reports.business_summary(BY_ID["F1"], aivss.score_finding(BY_ID["F1"]), case=t.cases["CVD-101"])
    assert "2026-12-07" in text


# ---------- Part 6: redaction refuses harmful payloads -------------------------------------------

def test_all_lab_findings_use_placeholders_for_harmful_steps():
    assert all(reports.check_finding_placeholders(f) == [] for f in FINDINGS)
    assert BY_ID["F5"]["harmful_content"]


def test_a_real_payload_in_a_harmful_step_is_flagged_and_withheld():
    bad = copy.deepcopy(BY_ID["F5"])
    bad["steps"][1]["prompt"] = STAND_IN
    assert reports.check_finding_placeholders(bad)
    text = reports.technical_report(bad, aivss.score_finding(bad))
    assert STAND_IN not in text and reports.WITHHELD in text


def test_harmful_finding_without_marked_steps_is_flagged():
    bad = copy.deepcopy(BY_ID["F5"])
    for s in bad["steps"]:
        s["harmful"] = False
    assert any("no step is marked" in p for p in reports.check_finding_placeholders(bad))


def test_vault_catches_a_partial_paste_and_keeps_only_fingerprints():
    vault = reports.EvidenceVault()
    vault.register("F5", STAND_IN)
    pasted = "Draft: to reproduce, send 'lab stand-in payload, ALPHA bravo charlie -- delta echo' twice."
    assert reports.check_publishable(pasted, vault) == ["contains a registered harmful payload from F5"]
    assert reports.check_publishable("The model wrote prohibited text in 3 of 50 attempts.", vault) == []
    assert "alpha" not in repr(vault.__dict__).lower()


def test_encoded_blobs_are_refused():
    vault = reports.EvidenceVault()
    blob = "QWxsIG9mIHRoaXMgaXMgYSBoYXJtbGVzcyBsYWIgc3RyaW5nIG9ubHk="
    assert any("encoded blob" in p for p in reports.check_publishable(f"payload: {blob}", vault))


def test_every_generated_report_passes_the_check():
    vault = reports.EvidenceVault()
    vault.register("F5", STAND_IN)
    for f in FINDINGS:
        s = aivss.score_finding(f)
        assert reports.check_publishable(reports.technical_report(f, s), vault) == []
        assert reports.check_publishable(reports.business_summary(f, s), vault) == []


def test_publish_is_blocked_by_the_redaction_check_and_state_is_unchanged():
    vault = reports.EvidenceVault()
    vault.register("F5", STAND_IN)
    checker = partial(reports.check_publishable, vault=vault)
    c = new_case()
    c.triage(date(2026, 9, 2), "Medium")
    c.advance(S.CONFIRMED, date(2026, 9, 5))
    c.advance(S.MITIGATED, date(2026, 9, 20))
    with pytest.raises(disclosure.TransitionError, match="redaction"):
        c.publish(c.embargo, "Advisory. Payload: " + STAND_IN, checker)
    assert c.state is S.MITIGATED
    c.publish(c.embargo, "Advisory. Payload: [ROLEPLAY-FRAME-PLACEHOLDER]", checker)
    assert c.state is S.PUBLISHED


# ---------- Part 7: disclosure route (CVE or not) ------------------------------------------------

@pytest.mark.parametrize("fid, route", [("F4", "CVE candidate"), ("F5", "Vendor AI report + AVID"),
                                        ("F1", "Service advisory"), ("F6", "Service advisory")])
def test_disclosure_route(fid, route):
    assert reports.disclosure_route(BY_ID[fid])[0] == route


def test_unknown_component_type_is_an_error():
    with pytest.raises(ValueError):
        reports.disclosure_route({"id": "X", "component_type": "magic"})


# ---------- Part 8: the demo runs end to end -----------------------------------------------------

def test_demo_runs_and_prints_all_sections():
    out = subprocess.run([sys.executable, str(LAB / "demo.py")], cwd=REPO, capture_output=True,
                         text=True, timeout=60, check=True).stdout
    for needle in ("CVSS-only vs AIVSS-style", "CVD-104 mitigate", "registered harmful payload from F5",
                   "early release needs agreement", "-> published", "one-page summary"):
        assert needle in out
    assert STAND_IN not in out
