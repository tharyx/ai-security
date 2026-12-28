"""Tests for part (f): evidence discipline for AI SOC work (lessons 01 §2.5, 03 §2.2, 05 §2.6-2.7).
One test per claim in the lessons. Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/15-ai-for-security-operations -p no:cacheprovider
"""

import json
import tempfile
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

rl = load_lab_module(__file__, "report_lint")
ch = load_lab_module(__file__, "challenger")
br = load_lab_module(__file__, "blind_replay")
mi = load_lab_module(__file__, "mitre_ids")

REPORTS = Path(__file__).resolve().parent / "fixtures" / "evidence_reports"


def codes(text):
    return [f.code for f in rl.lint(text)]


def report(name):
    return (REPORTS / name).read_text(encoding="utf-8")


LEDGER = """
## Evidence ledger

| Qn | table | window | rows / NOT RUN |
|----|-------|--------|----------------|
| Q1 | SigninLogs | 2026-11-01 to 2026-11-08 | 4 |
| Q2 | AuditLogs | 2026-11-01 to 2026-11-08 | NOT RUN |
"""


# ---- report_lint: evidence grades and the ledger -----------------------------------------------

def test_good_report_passes_even_with_a_not_run_query():
    findings = rl.lint(report("good_report.md"))
    assert findings == [] and rl.exit_code(findings) == 0


def test_bad_report_fails_with_every_rule_it_breaks():
    found = set(codes(report("bad_report.md")))
    assert {"HIGH_WITH_GAPS", "VERIFIED_ON_NOT_RUN", "VERIFIED_NO_QUERY", "UNTAGGED_CLAIM",
            "CITED_QUERY_MISSING", "REPORTED_NO_SOURCE", "REPORT_GRADED_AS_V"} <= found
    assert rl.exit_code(rl.lint(report("bad_report.md"))) == 1


def test_missing_ledger_is_an_error():
    assert "NO_LEDGER" in codes("Confidence: Low\n## Findings\n- [I] Probably fine.\n")


def test_cited_query_must_be_in_the_ledger():
    assert "CITED_QUERY_MISSING" in codes("## Findings\n- [V] Seen in Q7.\n" + LEDGER)


def test_verified_claim_cannot_cite_a_not_run_query():
    assert "VERIFIED_ON_NOT_RUN" in codes("## Findings\n- [V] No new MFA method (Q2).\n" + LEDGER)
    # the same claim graded as inferred is allowed: it is honest about the gap
    assert "VERIFIED_ON_NOT_RUN" not in codes("## Findings\n- [I] Probably no new MFA method (Q2).\n" + LEDGER)


def test_high_confidence_with_not_run_queries_fails_and_medium_does_not():
    body = "## Findings\n- [V] Signed in from 203.0.113.10 (Q1).\n" + LEDGER
    assert "HIGH_WITH_GAPS" in codes("Confidence: High\n" + body)
    assert "HIGH_WITH_GAPS" not in codes("Confidence: Medium\n" + body)


def test_every_finding_needs_a_grade():
    assert "UNTAGGED_CLAIM" in codes("## Findings\n- The user was travelling.\n" + LEDGER)


def test_another_agents_verdict_is_reported_not_verified():
    text = "## Findings\n- [V] Benign (reported by: triage agent run 0001).\n" + LEDGER
    assert "REPORT_GRADED_AS_V" in codes(text)
    ok = "## Findings\n- [V] Signed in (Q1).\n- [R] Benign (reported by: triage agent run 0001).\n" + LEDGER
    assert codes(ok) == []


def test_inferred_only_conclusions_warn_but_do_not_fail_unless_strict():
    findings = rl.lint(report("inferred_only_report.md"))
    assert {f.code for f in findings} == {"INFERRED_ONLY", "ZERO_ROWS_NO_CONTROL"}
    assert all(f.level == "WARNING" for f in findings)
    assert rl.exit_code(findings) == 0 and rl.exit_code(findings, strict=True) == 1


def test_zero_rows_needs_a_control_query():
    text = "## Findings\n- [V] Nothing left the server (Q1).\n" + LEDGER.replace("| 4 |", "| 0 |")
    assert "ZERO_ROWS_NO_CONTROL" in codes(text)
    with_control = text.replace("| Q2 | AuditLogs", "| Q3 | DeviceNetworkEvents (control) | x | 1 |\n| Q2 | AuditLogs")
    assert "ZERO_ROWS_NO_CONTROL" not in codes(with_control)


def test_cli_exit_codes():
    assert rl.main([str(REPORTS / "good_report.md")]) == 0
    assert rl.main([str(REPORTS / "bad_report.md")]) == 1
    assert rl.main(["--strict", str(REPORTS / "inferred_only_report.md")]) == 1


# ---- challenger -----------------------------------------------------------------------------

def test_challenger_input_has_alert_and_ledger_but_no_verdict():
    alert, rep = ch.load_alert(), ch.load_report()
    msgs = ch.build_challenger_input(alert, rep)
    blob = "\n".join(m["content"] for m in msgs)
    assert alert["alert_id"] in blob and "| Q4 | AuditLogs" in blob
    assert "Benign true positive" not in blob and "Confidence" not in blob
    assert "conference" not in blob          # a finding's text does not leak either


def test_leaking_the_verdict_into_the_challenger_is_caught():
    alert, rep = ch.load_alert(), ch.load_report()
    msgs = ch.build_challenger_input(alert, rep)
    msgs[1]["content"] += "\nVerdict: Benign true positive - approved travel (owner to confirm)"
    with pytest.raises(ch.ChallengerContextLeak):
        ch.assert_blind(msgs, rep)


def test_same_context_self_review_rubber_stamps():
    rev = ch.self_review(ch.load_report())
    assert rev.saw_verdict and not rev.concrete
    assert ch.close_gate(rev).startswith("INVALID REVIEW")


def test_independent_challenger_surfaces_the_unrun_query_and_new_ones():
    rev = ch.independent_challenge(ch.load_alert(), ch.load_report())
    assert not rev.saw_verdict and rev.concrete
    assert rev.run_existing == [4]                                  # AuditLogs, NOT RUN
    assert [p[1] for p in rev.proposals] == ["AADNonInteractiveUserSignInLogs", "OfficeActivity"]
    assert all(p[2] and p[3] for p in rev.proposals)                # every proposal has window + purpose
    assert ch.close_gate(rev).startswith("BLOCKED: run Q4, Q5, Q6")


def test_challenger_that_names_no_query_does_not_unblock_a_close():
    class Vague:
        def complete(self, messages):
            return "Could be malicious. Look harder."
    rev = ch.independent_challenge(ch.load_alert(), ch.load_report(), llm=Vague())
    assert not rev.concrete
    assert ch.close_gate(rev).startswith("REJECTED CHALLENGE")


def test_when_every_explanation_is_checked_the_gate_hands_over_to_a_human():
    rep = ch.load_report().replace("| Q4 | AuditLogs | 2026-11-01 00:00Z to 2026-11-08 00:00Z | NOT RUN |", (
        "| Q4 | AuditLogs | 2026-11-04 08:12Z to 2026-11-04 10:12Z | 0 |\n"
        "| Q5 | AADNonInteractiveUserSignInLogs | 2026-11-04 08:12Z to 2026-11-05 08:12Z | 6 |\n"
        "| Q6 | OfficeActivity | 2026-11-04 08:12Z to 2026-11-05 08:12Z | 0 |"))
    rev = ch.independent_challenge(ch.load_alert(), rep)
    assert not rev.concrete and "NO UNRUN QUERY" in rev.text
    gate = ch.close_gate(rev)
    assert gate.startswith("READY FOR HUMAN") and "CLOSED" not in gate   # a named person closes


def test_agent_verdicts_are_graded_R_and_gaps_point_at_data_access():
    res = ch.review_agent_outputs()
    assert all(g.startswith("[R] ") and "reported by: triage-agent-v2" in g for g in res["graded"])
    assert res["gap_counts"] == {"DeviceProcessEvents": 3, "OfficeActivity": 1}
    assert res["actions"][0].startswith("fix data access: give triage-agent-v2 read access to DeviceProcessEvents")


# ---- blind replay ---------------------------------------------------------------------------

def test_replay_set_is_30_fake_incidents_and_the_view_is_blind():
    incs = br.build_incidents()
    assert len(incs) == 30
    for inc in incs:
        view = br.blind_view(inc)
        assert not set(view) & br.HIDDEN
        assert inc["closing_comment"] not in json.dumps(view)
        assert all(e.endswith("@example.com") or e.startswith(("WS-", "203.0.113.", "198.51.100.", "192.0.2."))
                   for e in br.entities_of(view))


def test_related_truth_needs_more_than_one_hop_and_excludes_relay_noise():
    truth = br.truth_related(br.build_incidents())
    assert truth["INC-1002"] == {"INC-1010", "INC-1019"}             # INC-1019 is two hops away
    assert all(br.MAIL_RELAY not in t for t in truth.values())
    assert truth["INC-1005"] == set()                                # shares only the mail relay


def test_v1_fails_on_invented_entity_and_v1_errors_are_scored():
    s = br.replay(br.agent_v1)
    assert s.invented == ["INC-1017:WS-0099"] and not s.gates()["invented_entities"]
    assert s.fn == 3                                                 # trusted "approved" + borderline
    assert s.alert_recall < 1 and s.related_recall < 1 and s.related_extra > 0
    assert not s.passed


def test_rerun_of_three_measures_disagreement():
    s = br.replay(br.agent_v1)
    assert len(s.reruns) == 3 and "INC-1013" in s.reruns
    assert s.disagreement == pytest.approx(1 / 3)


def test_any_invented_entity_fails_even_if_everything_else_is_perfect():
    def inventor(view, views, run=1):
        a = br.agent_v2(view, views, run)
        if view["incident"] == "INC-1001":
            a.entities.add("user99@example.com")
        return a
    s = br.replay(inventor)
    assert s.accuracy > 0.9 and s.fn == 0 and len(s.invented) == 1 and not s.passed


def test_v2_passes_every_gate():
    s = br.replay(br.agent_v2)
    assert s.passed and s.fn == 0 and s.invented == [] and s.disagreement == 0
    assert s.alert_recall == 1.0 and s.related_recall == 1.0


# ---- MITRE ids from STIX data ---------------------------------------------------------------

@pytest.fixture(scope="module")
def cache():
    return mi.build_cache(mi.load_bundle())


def test_cache_keeps_only_attack_patterns_with_flags(cache):
    t = cache["techniques"]
    assert "M1026" not in t and len(t) == 14 and cache["attack_version"] == "18.0"
    assert t["T1086"]["revoked"] and t["T1086"]["replaced_by"] == "T1059.001"
    assert t["T1064"]["deprecated"] and not t["T1078"]["revoked"]


def test_hallucinated_revoked_and_deprecated_ids_are_errors(cache):
    checks = {c.tid: c for c in mi.validate(mi.SAMPLE_REPORT.read_text(encoding="utf-8"), cache)}
    assert checks["T1566.099"].level == "ERROR" and "unknown" in checks["T1566.099"].message
    assert checks["T1086"].level == "ERROR" and "use T1059.001" in checks["T1086"].message
    assert checks["T1064"].level == "ERROR" and "DEPRECATED" in checks["T1064"].message
    assert checks["T1078"].level == "OK" and checks["T1078"].message == "Valid Accounts"
    assert checks["T1021.001"].level == "WARNING" and "Remote Desktop Protocol" in checks["T1021.001"].message


def test_cache_round_trips_and_the_cli_fails_the_sample(cache):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "attack_cache.json"
        mi.save_cache(cache, p)
        assert mi.load_cache(p) == cache
        assert mi.main(["--cache", str(Path(d) / "c2.json")]) == 1
        clean = Path(d) / "clean.md"
        clean.write_text("Mapped: T1078 (Valid Accounts), T1059.001 (PowerShell).\n", encoding="utf-8")
        assert mi.main([str(clean)]) == 0


def test_live_object_wins_over_a_revoked_duplicate():
    bundle = mi.load_bundle()
    dup = dict(next(o for o in bundle["objects"] if o.get("name") == "Valid Accounts"),
               id="attack-pattern--00000000-0000-4000-8000-000000000999", revoked=True)
    bundle["objects"].insert(0, dup)
    assert mi.build_cache(bundle)["techniques"]["T1078"]["revoked"] is False
