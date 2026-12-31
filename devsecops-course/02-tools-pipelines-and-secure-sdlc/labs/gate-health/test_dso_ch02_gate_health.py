"""Tests for the gate-health lab: silent scanners, break-glass, rule quality, suppressions."""
import copy
from datetime import date
from pathlib import Path

from aisec_lab import load_lab_module

g = load_lab_module(__file__, "gate_health")
STATE = g.load_state(Path(__file__).resolve().parent / "fixtures" / "pipeline_state.json")
NOW = g.parse_ts(STATE["now"])


def codes(findings, code):
    return {f.subject for f in findings if f.code == code}


def all_findings(state=STATE, now=NOW):
    return g.evaluate(state, now)


def test_business_deadline_skips_the_weekend():
    assert g.business_deadline(date(2026, 12, 11)) == date(2026, 12, 14)   # Friday -> Monday
    assert g.business_deadline(date(2026, 12, 12)) == date(2026, 12, 14)   # Saturday -> Monday
    assert g.business_deadline(date(2026, 12, 8)) == date(2026, 12, 9)     # Tuesday -> Wednesday


def test_last_successful_scan_per_service_and_scanner():
    rows = {(r["service"], r["scanner"]): r for r in g.scanner_health(STATE, NOW)}
    assert rows[("checkout", "sast")]["status"] == "OK"
    assert rows[("login", "sast")]["status"] == "STALE" and rows[("login", "sast")]["age_days"] == 40.0
    assert rows[("billing", "image")]["status"] == "NEVER"
    assert rows[("login", "sca")]["status"] == "NO_GOOD_RUN"        # its only run scanned 0 files


def test_a_silent_scanner_is_not_a_pass_and_severity_follows_criticality():
    f = {x.subject: x for x in all_findings() if x.code == "SILENT_SCANNER"}
    assert f["login/sast"].severity == "high" and f["docs-site/secrets"].severity == "low"
    assert "billing/sast" not in f                                    # 5.2 days old, high allows 7


def test_scanner_error_treated_as_pass_is_fail_open():
    assert codes(all_findings(), "FAILED_OPEN") == {"billing/sast run r-303", "login/sast run r-203"}


def test_success_with_zero_files_is_an_empty_scan():
    assert codes(all_findings(), "EMPTY_SCAN") == {"login/sca run r-204"}


def test_never_override_a_verified_live_secret():
    f = [x for x in all_findings() if x.code == "BREAKGLASS_LIVE_SECRET"]
    assert len(f) == 1 and f[0].severity == "critical" and f[0].subject.startswith("BG-5")


def test_rotated_secret_override_is_not_the_live_secret_finding():
    s = copy.deepcopy(STATE)
    next(o for o in s["overrides"] if o["id"] == "BG-5")["rotated"] = True
    assert not codes(all_findings(s), "BREAKGLASS_LIVE_SECRET")


def test_breakglass_only_by_the_named_group():
    assert codes(all_findings(), "BREAKGLASS_UNAUTHORISED") == {"BG-2 sast-weak-hash on billing"}


def test_breakglass_is_one_run_not_a_standing_exception():
    assert codes(all_findings(), "BREAKGLASS_TOO_BROAD") == {"BG-4 sast-weak-hash on login"}


def test_breakglass_must_log_who_when_which_check_which_commit():
    f = [x for x in all_findings() if x.code == "BREAKGLASS_NOT_LOGGED"]
    assert len(f) == 1 and f[0].detail == "missing commit"


def test_review_by_next_business_day_and_not_by_yourself():
    fs = all_findings()
    assert codes(fs, "BREAKGLASS_REVIEW_LATE") == {"BG-3 sast-weak-hash on checkout"}
    assert codes(fs, "BREAKGLASS_SELF_REVIEW") == {"BG-5 verified-secret on billing"}
    assert "BG-1 sast-weak-hash on billing" not in {x.subject for x in fs}      # Friday evening, reviewed Monday: fine


def test_unreviewed_override_is_due_today_then_overdue_tomorrow():
    assert codes(all_findings(), "BREAKGLASS_REVIEW_DUE") == {"BG-4 sast-weak-hash on login"}
    later = g.parse_ts("2026-12-16T09:00:00Z")
    assert codes(all_findings(now=later), "BREAKGLASS_NOT_REVIEWED") == {"BG-4 sast-weak-hash on login"}


def test_rule_metrics_fp_rate_and_override_rate():
    m = {r["rule"]: r for r in g.rule_metrics(STATE)}
    assert m["sast-weak-hash"]["fp_rate"] == 0.75 and m["sast-weak-hash"]["override_rate"] == 0.33
    assert m["sast-missing-timeout"]["fp_rate"] is None and m["iac-public-bucket"]["override_rate"] is None


def test_noisy_and_overridden_blocking_rule_is_flagged_warn_mode_is_not():
    fs = all_findings()
    assert codes(fs, "NOISY_BLOCKING_RULE") == {"sast-weak-hash"}
    assert codes(fs, "HIGH_OVERRIDE_RATE") == {"sast-weak-hash"}
    assert "iac-public-bucket" not in codes(fs, "NOISY_BLOCKING_RULE")          # 0.33 FP but only warns


def test_blocking_without_triage_evidence():
    assert codes(all_findings(), "BLOCK_WITHOUT_EVIDENCE") == {"sca-critical-fix-available"}


def test_suppression_hygiene():
    fs = all_findings()
    assert {s.split()[0] for s in codes(fs, "SUPPRESSION_NO_REASON")} == {"S-2"}
    assert {s.split()[0] for s in codes(fs, "SUPPRESSION_EXPIRED")} == {"S-3"}
    assert {s.split()[0] for s in codes(fs, "SUPPRESSION_NO_EXPIRY")} == {"S-4"}
    assert {s.split()[0] for s in codes(fs, "SUPPRESSED_NEVER_OVERRIDE")} == {"S-5"}


def test_findings_sorted_most_severe_first_and_counted():
    fs = all_findings()
    order = [g.SEVERITY_ORDER[f.severity] for f in fs]
    assert order == sorted(order) and fs[0].severity == "critical"
    assert g.counts(fs) == {"critical": 2, "high": 10, "medium": 7, "low": 2, "info": 1}


def test_a_clean_state_has_no_findings():
    s = copy.deepcopy(STATE)
    s["runs"] = [r for r in s["runs"] if r["status"] == "success" and r["files_scanned"] > 0]
    for r in s["runs"]:
        r["finished"] = "2026-12-15T09:00:00Z"
    s["services"] = [x for x in s["services"] if x["name"] != "billing" and x["name"] != "login"]
    s["overrides"], s["suppressions"] = [], []
    s["rules"] = [r for r in s["rules"] if r["id"] in ("verified-secret", "sast-sqli-string-built")]
    assert all_findings(s) == []
