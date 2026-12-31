"""Tests for the variant-analysis lab: fix commit -> rule -> hunt -> recurrence report."""
from datetime import date
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

v = load_lab_module(__file__, "variant_hunt")
FX = Path(__file__).resolve().parent / "fixtures"
BEFORE = (FX / "fix_commit" / "before.py").read_text(encoding="utf-8")
AFTER = (FX / "fix_commit" / "after.py").read_text(encoding="utf-8")
TODAY = date(2026, 12, 15)
CLASS = "CWE-89 SQL injection"


def exact_rule():
    return v.derive_rule(BEFORE, AFTER, "sqli-string-built-query", CLASS, "payments-api BUG-152 fix")


def hunt(rule=None):
    return v.scan_repos(rule or v.generalise(exact_rule()), FX / "repos")


def report(findings=None, window_days=365):
    return v.recurrence_report(v.load_json(FX / "history.json"), v.load_json(FX / "controls.json"),
                               hunt() if findings is None else findings, TODAY, window_days)


# ---- 1. derive and generalise


def test_rule_is_derived_from_what_the_fix_changed():
    r = exact_rule()
    assert r.sinks == ("execute",) and r.shapes == ("concat",) and r.follow_variables is False


def test_derive_refuses_a_commit_that_is_not_a_parameterisation_fix():
    with pytest.raises(ValueError):
        v.derive_rule(BEFORE, BEFORE, "x", CLASS, "no fix")


def test_generalise_widens_to_the_sink_family_and_every_string_building_shape():
    g = v.generalise(exact_rule())
    assert g.sinks == ("execute", "executemany")
    assert set(g.shapes) == {"concat", "fstring", "format", "percent"} and g.follow_variables


@pytest.mark.parametrize("make", [exact_rule, lambda: v.generalise(exact_rule())])
def test_self_test_flags_the_bug_and_accepts_the_fix(make):
    assert v.self_test(make(), BEFORE, AFTER) == {"flags_before": True, "quiet_after": True, "passed": True}


def test_a_rule_that_cannot_fail_fails_its_self_test():
    lazy = v.Rule("lazy", CLASS, ("fetchone",), ("concat",), False, "nothing")
    assert v.self_test(lazy, BEFORE, AFTER)["passed"] is False


# ---- 2. the hunt


def test_generalised_rule_finds_six_open_variants_the_exact_rule_finds_one():
    assert len(v.open_findings(hunt(exact_rule()))) == 1
    assert len(v.open_findings(hunt())) == 6


def test_every_shape_is_found_in_the_siblings():
    got = {(f.repo, f.function): f.shape for f in v.open_findings(hunt())}
    assert got[("orders-api", "order_by_id")] == "fstring"
    assert got[("orders-api", "orders_by_status")] == "format"
    assert got[("reports-batch", "monthly_report")] == "percent"
    assert got[("reports-batch", "purge_month")] == "concat"


def test_one_hop_variable_is_followed_and_marked():
    f = next(f for f in hunt() if f.function == "regional_report")
    assert f.via_variable and f.shape == "concat" and f.line == 10


def test_constants_parameters_and_folded_literals_are_quiet():
    names = {f.function for f in hunt()}
    for safe in ("orders_for_customer", "count_orders", "load_rows", "points", "tier_name"):
        assert safe not in names


def test_suppression_with_reason_is_honoured_and_kept_visible():
    f = next(f for f in hunt() if f.function == "region_summary")
    assert f.suppressed and "allow-list" in f.reason


def test_suppression_without_reason_is_rejected():
    f = next(f for f in hunt() if f.function == "search_members")
    assert not f.suppressed and f.problems == ["suppression has no reason: still counted as open"]


def test_unknown_shapes_are_not_guessed():
    src = "def f(q):\n    cur.execute(q)\n    cur.execute(build())\n"
    assert v.scan_source(v.generalise(exact_rule()), src) == []


def test_findings_are_sorted_and_carry_the_class():
    fs = hunt()
    assert fs == sorted(fs, key=lambda f: (f.repo, f.path, f.line))
    assert {f.bug_class for f in fs} == {CLASS} and {f.repo for f in fs} == {"orders-api", "reports-batch", "loyalty-web"}


# ---- 3. recurrence and the ladder


def test_recurring_class_with_open_variants_comes_first_and_needs_a_gate():
    top = report()[0]
    assert top["bug_class"] == CLASS and top["recurred"] and top["open_variants"] == 6
    assert top["variant_repos"] == ["loyalty-web", "orders-api", "reports-batch"]
    assert top["next_rung"] == "gate"


def test_class_with_gate_and_secure_default_next_needs_the_template():
    row = next(r for r in report() if r["bug_class"].startswith("CWE-798"))
    assert row["recurred"] and row["open_variants"] == 0 and row["next_rung"] == "template"


def test_window_decides_what_counts_and_same_repo_recurrence():
    short = next(r for r in report() if r["bug_class"] == CLASS)
    longer = next(r for r in report(window_days=450) if r["bug_class"] == CLASS)
    assert short["confirmed"] == 2 and not short["same_repo"]
    assert longer["confirmed"] == 3 and longer["same_repo"]          # payments-api had it in 2025 too


def test_suppressed_findings_do_not_count_as_open_variants():
    only_suppressed = [f for f in hunt() if f.suppressed]
    row = next(r for r in report(only_suppressed) if r["bug_class"] == CLASS)
    assert row["open_variants"] == 0


def test_report_text_and_semgrep_sketch():
    text = v.format_report(report())
    assert text.splitlines()[0].startswith("bug class") and "CWE-89 SQL injection" in text
    y = v.to_semgrep(v.generalise(exact_rule()))
    assert y.startswith("rules:") and '$CUR.executemany(f"...", ...)' in y and y.count("- pattern:") == 8
