"""Quantitative AI risk tests (Lesson 07).

Assert decisions, not decimals: the heat map and the money ranking really disagree, the
appetite check catches the tail, red-team evidence moves the belief the right way, and the
same seed always gives the same answer.

Run from the repository root:
    python -m pytest 07-ai-governance -v
"""

import json
import random
import statistics
import tempfile
from pathlib import Path

import pytest

from aisec_lab import load_lab_module

q = load_lab_module(__file__, "quant_risk")

PORTFOLIO = q.load_portfolio()
TRIALS = 4000
RESULTS = q.assess_portfolio(PORTFOLIO, trials=TRIALS, seed=11)
BY_ID = {r.id: r for r in RESULTS}


# ---------------------------------------------------------------- sampling
def test_pert_samples_stay_in_range_and_have_the_pert_mean():
    rng = random.Random(1)
    xs = [q.pert(rng, 10, 20, 60) for _ in range(20000)]
    assert min(xs) >= 10 and max(xs) <= 60
    assert statistics.fmean(xs) == pytest.approx(q.pert_mean(10, 20, 60), rel=0.02)


def test_triangular_and_lognormal_ranges():
    rng = random.Random(2)
    tri = [q.triangular(rng, 1, 2, 9) for _ in range(5000)]
    assert 1 <= min(tri) and max(tri) <= 9
    assert statistics.fmean(tri) == pytest.approx(4.0, rel=0.03)
    logn = sorted(q.lognormal_from_ci(rng, 1000, 100000) for _ in range(20000))
    inside = sum(1000 <= x <= 100000 for x in logn) / len(logn)
    assert inside == pytest.approx(0.90, abs=0.02)  # the 90% interval really holds 90%


def test_poisson_mean_matches_rate_including_large_rates():
    rng = random.Random(3)
    for lam in (0.3, 4.0, 45.0):
        xs = [q.poisson(rng, lam) for _ in range(8000)]
        assert statistics.fmean(xs) == pytest.approx(lam, rel=0.05)


def test_bad_ranges_are_rejected():
    with pytest.raises(ValueError):
        q.pert(random.Random(0), 10, 5, 20)


# ---------------------------------------------------------------- simulation
def test_same_seed_same_result_different_seed_different_result():
    fair = PORTFOLIO["systems"][1]["fair"]
    assert q.simulate(fair, 500, seed=5) == q.simulate(fair, 500, seed=5)
    assert q.simulate(fair, 500, seed=5) != q.simulate(fair, 500, seed=6)


def test_summary_percentiles_are_ordered():
    for r in RESULTS:
        s = r.summary
        assert 0 <= s.p50 <= s.p90 <= s.p95 <= s.p99
        assert 0 < s.p_any <= 1


def test_loss_exceedance_curve_never_rises():
    years = BY_ID["Q-08"].years
    curve = q.exceedance(years, [0, 1e4, 1e5, 1e6, 5e6, 1e7, 1e9])
    probs = [p for _, p in curve]
    assert probs == sorted(probs, reverse=True)
    assert probs[0] == pytest.approx(BY_ID["Q-08"].summary.p_any)  # P(loss > 0)
    assert probs[-1] == 0


def test_portfolio_total_is_the_sum_per_simulated_year():
    total = q.portfolio_years(RESULTS)
    assert len(total) == TRIALS
    assert statistics.fmean(total) == pytest.approx(sum(r.summary.mean for r in RESULTS), rel=1e-9)


# ---------------------------------------------------------------- heat map vs money
def test_heat_map_and_money_ranking_disagree_on_the_top_risk():
    assert q.heat_ranking(RESULTS)[0] == "Q-01"     # frequent, small losses look "Critical"
    assert q.money_ranking(RESULTS)[0] == "Q-08"    # rare, huge losses are the real top risk
    assert BY_ID["Q-01"].heat_rating == "Critical" and BY_ID["Q-08"].heat_rating == "High"
    assert ("inverted", "Q-01", "Q-08") in q.disagreements(RESULTS)


def test_same_heat_cell_hides_a_large_money_difference():
    assert BY_ID["Q-02"].heat == BY_ID["Q-08"].heat == 10
    assert BY_ID["Q-08"].summary.mean > 2 * BY_ID["Q-02"].summary.mean
    assert ("same_cell", "Q-06", "Q-03") in q.disagreements(RESULTS)  # both 8, ~50x apart


def test_frequent_small_losses_vs_rare_large_losses():
    q01, q08 = BY_ID["Q-01"].summary, BY_ID["Q-08"].summary
    assert q01.p_any > 0.9 and q08.p_any < 0.5    # Q-01 almost always loses something
    assert q08.p95 > 10 * q01.p95                 # but Q-08's bad year is far worse


# ---------------------------------------------------------------- appetite
def test_appetite_line_flags_the_tail_risk_but_not_the_small_one():
    per_system = PORTFOLIO["risk_appetite"]["per_system"]
    assert q.appetite_breaches(BY_ID["Q-08"].years, per_system)
    assert not q.appetite_breaches(BY_ID["Q-03"].years, per_system)
    assert not q.appetite_breaches(BY_ID["Q-01"].years, per_system)  # "Critical" on the heat map


def test_portfolio_can_breach_appetite_even_when_reported_system_by_system():
    breaches = q.appetite_breaches(q.portfolio_years(RESULTS), PORTFOLIO["risk_appetite"]["portfolio"])
    assert any(t == 1_000_000 for t, _, _ in breaches)


# ---------------------------------------------------------------- Bayesian
def test_beta_cdf_matches_closed_forms():
    for x in (0.1, 0.5, 0.9):
        assert q.beta_cdf(x, 1, 1) == pytest.approx(x)
        assert q.beta_cdf(x, 2, 1) == pytest.approx(x * x)
        assert q.beta_cdf(x, 1, 3) == pytest.approx(1 - (1 - x) ** 3)
    b = q.Beta(7, 31)
    assert q.beta_cdf(b.quantile(0.37), 7, 31) == pytest.approx(0.37, abs=1e-6)


def test_red_team_update_and_interval_narrows_with_more_data():
    post = q.Beta(1, 1).update(3, 40)
    assert (post.a, post.b) == (4, 38)
    assert post.mean == pytest.approx(4 / 42)
    lo, hi = post.interval(0.9)
    assert lo < post.mean < hi
    bigger = q.Beta(1, 1).update(30, 400)          # same rate, ten times the evidence
    blo, bhi = bigger.interval(0.9)
    assert (bhi - blo) < (hi - lo) / 2


def test_sequential_updates_equal_one_batch_update():
    obs = [("red team", 3, 40), ("near misses", 6, 50), ("incident", 2, 10)]
    final = q.update_history(q.Beta(2, 18), obs)[-1][1]
    assert final == q.Beta(2, 18).update(11, 100)


def test_incident_raises_belief_and_expected_loss():
    q02 = next(s for s in PORTFOLIO["systems"] if s["id"] == "Q-02")
    calm = q.Beta(1, 1).update(3, 40)
    bad = calm.update(8, 20)                          # incident review: many bypasses
    assert bad.mean > calm.mean
    eal = {}
    for label, belief in (("calm", calm), ("bad", bad)):
        fair = dict(q02["fair"], vuln={"beta": [belief.a, belief.b]})
        eal[label] = q.summarize(q.simulate(fair, TRIALS, seed=99)).mean
    assert eal["bad"] > 1.5 * eal["calm"]


def test_redteam_spec_in_fixture_is_the_posterior():
    spec = {"redteam": {"prior": [1, 1], "bypasses": 3, "attempts": 40}}
    assert q.vulnerability_belief(spec) == q.Beta(4, 38)
    with pytest.raises(ValueError):
        q.Beta(1, 1).update(5, 3)


# ---------------------------------------------------------------- rapid audit and calibration
def test_rapid_audit_sends_agents_with_write_tools_to_deep_assessment():
    bands = {s["id"]: q.rapid_audit(s)[1] for s in PORTFOLIO["systems"]}
    assert bands["Q-08"] == bands["Q-02"] == "deep"
    assert bands["Q-03"] == "light"


def test_rapid_audit_penalises_no_owner_and_no_logging():
    q07 = next(s for s in PORTFOLIO["systems"] if s["id"] == "Q-07")
    score, _, why = q.rapid_audit(q07)
    fixed = json.loads(json.dumps(q07))
    fixed["rapid_audit"].update(owner=True, logging=True)
    assert "no_owner+2" in why and "no_logging+2" in why
    assert q.rapid_audit(fixed)[0] == score - 4


def test_calibration_hit_rate():
    assert q.calibration_hit_rate([(1, 2, 1.5), (1, 2, 3), (0, 10, 5), (5, 6, 9)]) == 0.5
    with pytest.raises(ValueError):
        q.calibration_hit_rate([])


def test_portfolio_loads_from_any_path():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "p.json"
        small = dict(PORTFOLIO, systems=PORTFOLIO["systems"][:2])
        path.write_text(json.dumps(small), encoding="utf-8")
        res = q.assess_portfolio(q.load_portfolio(path), trials=200, seed=1)
        assert [r.id for r in res] == ["Q-01", "Q-02"]
