"""Tests for load_profile.py (security testing §2.12: load, stress, spike, soak and breakpoint
testing with the guardrails on). Run from the repo root:
    .venv/Scripts/python -m pytest 02-llm-security/security-testing -p no:cacheprovider -k load_profile
"""

from dataclasses import replace

import pytest

from aisec_lab import load_lab_module

lp = load_lab_module(__file__, "load_profile")

SLO = lp.SLO()
BASE = lp.SystemConfig()


def spike(mode):
    cfg = replace(BASE, mode=mode)
    return cfg, next(r for r in lp.run_profile(cfg, "spike") if r.label.endswith("spike"))


def test_percentile_is_nearest_rank():
    data = list(range(1, 101))
    assert lp.percentile(data, 95) == 95 and lp.percentile(data, 99) == 99
    assert lp.percentile([5], 99) == 5 and lp.percentile([], 95) == 0.0


def test_expected_load_meets_the_slo_with_guardrails_on():
    (r,) = lp.run_profile(BASE, "load")
    assert lp.check_step(r, SLO, BASE) == [] and r.guard_timeouts == 0


def test_tail_latency_is_never_below_the_median():
    for r in lp.run_profile(BASE, "stress"):
        assert r.p50_ms <= r.p95_ms <= r.p99_ms


def test_fail_open_under_a_spike_lets_attack_prompts_through():
    cfg, r = spike("fail_open")
    assert r.unguarded > 0 and r.attacks_passed > 0
    assert "LT-03" in {f.rule for f in lp.check_step(r, SLO, cfg)}


def test_fail_closed_under_a_spike_is_safe_but_errors_climb():
    cfg, r = spike("fail_closed")
    assert r.unguarded == 0 and r.attacks_passed == 0
    assert r.errors_503 == r.guard_timeouts and r.error_rate > SLO.max_error_rate


def test_fail_soft_is_safe_and_has_fewer_errors_than_fail_closed():
    _, closed = spike("fail_closed")
    _, soft = spike("fail_soft")
    assert soft.unguarded == 0 and soft.degraded == soft.guard_timeouts > 0
    assert soft.error_rate < closed.error_rate


def test_queue_overflow_returns_429_in_every_mode():
    for mode in lp.MODES:
        _, r = spike(mode)
        assert r.rejected_429 > 0


def test_breakpoint_is_above_the_expected_load_and_breaches_the_slo():
    good, bad = lp.find_breakpoint(BASE, SLO)
    assert good is not None and good >= 12
    assert bad is not None and lp.check_step(bad, SLO, BASE)


def test_soak_finds_a_slow_leak_that_a_short_test_misses():
    clean = lp.run_soak(BASE)
    leaky = lp.run_soak(replace(BASE, leak_ms_per_min=2.0))
    assert lp.check_soak(clean, SLO) == []
    assert [f.rule for f in lp.check_soak(leaky, SLO)] == ["LT-05"]
    assert lp.check_step(leaky[0], SLO, BASE) == []      # the first hour alone looks fine


def test_token_budget_breach_is_reported():
    tight = replace(BASE, token_budget_per_min=600_000)
    rules = {f.rule for r in lp.run_profile(tight, "stress") for f in lp.check_step(r, SLO, tight)}
    assert "LT-04" in rules


def test_runs_are_reproducible_and_bad_modes_rejected():
    assert lp.run_step(BASE, 24, seed=3) == lp.run_step(BASE, 24, seed=3)
    with pytest.raises(ValueError):
        lp.run_step(replace(BASE, mode="fail_maybe"), 12)
