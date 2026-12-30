"""Tests for kql_review.py (lesson 08): one test per check, plus the fixed versions.

Run from the repository root:
    python -m pytest cybersecurity-track/06-siem-sentinel-splunk -p no:cacheprovider
"""

import contextlib
import io

import pytest

from aisec_lab import load_lab_module

kr = load_lab_module(__file__, "kql_review")

CATALOG = kr.load_catalog()
CASES = {c["id"][:3]: c for c in kr.load_cases()}
WIN = ("2026-12-28T09:00:00Z", "2026-12-28T11:00:00Z", "2026-12-28T14:00:00Z")


def rv(key):
    return kr.review(CASES[key], CATALOG)


def adhoc(query, kind="absent", subject="user_signin", window=WIN):
    return kr.review_query(query, kind, subject, *window, catalog=CATALOG)


# ---------- the vulnerable baseline ---------------------------------------------------

def test_accept_as_is_accepts_every_report():
    for case in CASES.values():
        assert kr.accept_as_is(case).startswith("ACCEPTED: ")


def test_checked_review_rejects_ten_of_twelve():
    results = {k: bool(rv(k).errors()) for k in CASES}
    assert sorted(k for k, bad in results.items() if not bad) == ["C01", "C12"]
    assert sum(results.values()) == 10


# ---------- one test per check --------------------------------------------------------

def test_good_union_with_case_insensitive_filter_is_accepted():
    r = rv("C01")
    assert r.findings == [] and r.verdict.startswith("ACCEPT")


def test_signinlogs_alone_is_interactive_only():
    assert "INTERACTIVE_ONLY" in rv("C02").codes()


def test_exact_case_upn_filter_is_flagged():
    f = [x for x in rv("C02").findings if x.code == "CASE_SENSITIVE_FILTER"]
    assert f and "Alice@Contoso.example" in f[0].message and f[0].severity == "ERROR"


def test_in_operator_on_identity_is_also_exact_case():
    r = adhoc('union SigninLogs, AADNonInteractiveUserSignInLogs | where TimeGenerated > ago(1d) '
              '| where UserPrincipalName in ("alice@contoso.example", "Bob@contoso.example")')
    assert r.codes() == ["CASE_SENSITIVE_FILTER"]


def test_short_ago_window_misses_older_incident():
    f = rv("C03").findings
    assert [x.code for x in f] == ["WINDOW_MISSES_INCIDENT"]
    assert "2026-12-25 10:00" in f[0].message


def test_invented_column_gets_a_suggestion():
    f = [x for x in rv("C04").findings if x.code == "UNKNOWN_COLUMN"]
    assert len(f) == 1 and "CommandLineArgs" in f[0].message and "ProcessCommandLine" in f[0].message


def test_wrong_case_table_name_is_unknown_with_hint():
    f = [x for x in rv("C04").findings if x.code == "UNKNOWN_TABLE"]
    assert f and "SignInLogs" in f[0].message and "SigninLogs" in f[0].message and f[0].query == 2


def test_present_claim_with_broken_query_is_rerun_not_rejected():
    assert rv("C04").verdict.startswith("RE-RUN")


def test_take_before_a_count_is_flagged():
    assert rv("C05").codes() == ["TAKE_BEFORE_CONCLUSION"]


def test_take_is_fine_when_you_only_show_examples_of_found_rows():
    r = adhoc("SigninLogs | where TimeGenerated > ago(1d) | where ResultType == \"0\" | take 10",
              kind="present")
    assert "TAKE_BEFORE_CONCLUSION" not in r.codes()


def test_retired_ti_table_is_not_ingested_and_points_to_the_new_one():
    r = rv("C06")
    f = [x for x in r.findings if x.code == "NOT_INGESTED"]
    assert f and "ThreatIntelIndicators" in f[0].message
    assert "MISSING_SOURCE" in r.codes()


def test_join_subquery_tables_are_read():
    pipes, *_ = kr.parse_query(CASES["C06"]["queries"][0])
    names = [s for p in kr.all_pipelines(pipes) for s in p.sources]
    assert names == ["ThreatIntelligenceIndicator", "CommonSecurityLog"]


def test_missing_time_filter_is_flagged():
    assert rv("C07").codes() == ["NO_TIME_FILTER"]


def test_incident_older_than_interactive_retention():
    f = rv("C08").findings
    assert [x.code for x in f] == ["OUTSIDE_RETENTION"] and "90 days" in f[0].message


def test_absent_claim_on_table_that_is_not_ingested():
    assert rv("C09").codes() == ["NOT_INGESTED"]


def test_query_run_before_late_data_arrives():
    f = rv("C10").findings
    assert [x.code for x in f] == ["INGESTION_DELAY"] and "20 min" in f[0].message


def test_service_principal_claim_needs_its_own_tables():
    msgs = " ".join(x.message for x in rv("C11").findings)
    assert rv("C11").codes() == ["MISSING_SOURCE", "MISSING_SOURCE"]
    assert "AADServicePrincipalSignInLogs" in msgs and "AADManagedIdentitySignInLogs" in msgs


def test_asim_parser_with_starttime_counts_as_time_filter():
    assert rv("C12").findings == []


def test_asim_for_an_absent_claim_warns_about_coverage():
    r = adhoc("_Im_Authentication(starttime=ago(1d)) | where TargetUsername =~ \"alice@contoso.example\"")
    assert r.codes() == ["ASIM_COVERAGE"] and not r.errors()


def test_needed_table_not_collected_means_unknown_not_none():
    r = adhoc("SecurityEvent | where TimeGenerated > ago(1d) | where EventID == 4625",
              subject="linux_auth")
    f = [x for x in r.findings if x.code == "NOT_INGESTED"]
    assert f and "'unknown', not 'none'" in f[0].message


# ---------- the KQL reader --------------------------------------------------------------

def test_strings_and_comments_are_removed_before_reading_names():
    code, lits = kr.strip_strings_and_comments('T | where A == "x | y" // Fake | Table\n| take 1')
    assert lits == ["x | y"] and "Fake" not in code and code.count("|") == 2


def test_let_timespan_is_used_for_the_window():
    r = adhoc("let Lookback = 1h;\nunion SigninLogs, AADNonInteractiveUserSignInLogs "
              "| where TimeGenerated > ago(Lookback)")
    assert r.codes() == ["WINDOW_MISSES_INCIDENT"]


def test_columns_defined_by_extend_and_summarize_are_known():
    r = adhoc("union SigninLogs, AADNonInteractiveUserSignInLogs | where TimeGenerated > ago(1d) "
              "| extend Hour = bin(TimeGenerated, 1h) | summarize Failures = count() by Hour, IPAddress "
              "| where Failures > 5 | sort by Failures desc", kind="present")
    assert r.findings == []


def test_column_dropped_by_project_is_unknown_later():
    r = adhoc("SigninLogs | where TimeGenerated > ago(1d) | project TimeGenerated, IPAddress "
              "| where UserPrincipalName =~ \"alice@contoso.example\"", kind="present")
    assert r.codes() == ["UNKNOWN_COLUMN"]


def test_wrong_case_column_is_explained():
    r = adhoc("IdentityInfo | where TimeGenerated > ago(14d) | where AccountUpn =~ \"alice@contoso.example\"",
              kind="present", subject="directory_change")
    assert r.codes() == ["UNKNOWN_COLUMN"] and "AccountUPN" in r.findings[0].message


# ---------- fixing the AI's query makes the findings go away --------------------------

@pytest.mark.parametrize("key, fixed", [
    ("C02", "union SigninLogs, AADNonInteractiveUserSignInLogs | where TimeGenerated > ago(1d) "
            "| where UserPrincipalName =~ \"alice@contoso.example\" | where IPAddress == \"203.0.113.50\""),
    ("C03", "DeviceProcessEvents | where Timestamp between (datetime(2026-12-25T09:00:00Z) .. "
            "datetime(2026-12-25T12:00:00Z)) | where DeviceName =~ \"ws-0042.corp.example\""),
    ("C05", "SecurityEvent | where TimeGenerated between (datetime(2026-12-27T01:00:00Z) .. "
            "datetime(2026-12-27T03:00:00Z)) | where EventID == 4625 | summarize Failures = count() by TargetUserName"),
    ("C07", "DeviceNetworkEvents | where Timestamp > ago(1d) | where RemoteIP == \"198.51.100.7\" "
            "| summarize Devices = dcount(DeviceName)"),
])
def test_fixed_query_is_accepted(key, fixed):
    case = dict(CASES[key], queries=[fixed])
    assert kr.review(case, CATALOG).findings == []


def test_cli_prints_table_and_strict_exit_code():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        assert kr.main(["--summary"]) == 0
        assert kr.main(["--case", "C02", "--strict", "--summary"]) == 1
        assert kr.main(["--case", "C01", "--strict", "--summary"]) == 0
    out = buf.getvalue()
    assert "C02-interactive-only" in out and "NOT SUPPORTED" in out
