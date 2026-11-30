"""Lesson 07 walk-through: rapid audit -> heat map vs money -> Bayesian update -> loss exceedance.

From the repository root:
    python 07-ai-governance/lab/demo_quant_risk.py
    python 07-ai-governance/lab/demo_quant_risk.py --trials 20000 --seed 7

Seeds are fixed, so the output is the same on every run with the same Python version.
All systems and numbers are FAKE (fixtures/ai_portfolio_quant.json).
"""

from __future__ import annotations

import argparse

import quant_risk as q

LEC_THRESHOLDS = [50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000, 5_000_000, 10_000_000]


def rapid_audit_section(portfolio: dict) -> None:
    print("=== 1. Rapid risk audit (30 minutes per system, yes/no facts only) ===")
    print(f"{'id':5} {'system':28} {'score':>5} {'band':8} reasons")
    for s in sorted(portfolio["systems"], key=lambda s: -q.rapid_audit(s)[0]):
        score, band, why = q.rapid_audit(s)
        print(f"{s['id']:5} {s['name'][:28]:28} {score:>5} {band:8} {' '.join(why)}")
    print("deep = full quantitative (FAIR) assessment; standard = normal review; light = register + baseline")


def ranking_section(results: list[q.SystemResult]) -> None:
    print("\n=== 2. Heat map vs money (Monte Carlo, FAIR-style) ===")
    print(f"{'id':5} {'system':28} {'LxI':>3} {'heat':8} {'EAL':>7} {'P95':>7} {'P(any)':>6}")
    for r in sorted(results, key=lambda r: (-r.heat, r.id)):
        s = r.summary
        print(f"{r.id:5} {r.name[:28]:28} {r.heat:>3} {r.heat_rating:8} {q.money(s.mean):>7} "
              f"{q.money(s.p95):>7} {s.p_any:>6.0%}")
    print("heat-map order :", " > ".join(q.heat_ranking(results)))
    print("money order    :", " > ".join(q.money_ranking(results)), "(by expected annual loss)")
    by_id = {r.id: r for r in results}
    print("where the heat map misleads:")
    for kind, a, b in q.disagreements(results):
        ra, rb = by_id[a], by_id[b]
        if kind == "inverted" and a == "Q-01":
            print(f"  inverted : {a} (LxI {ra.heat}) is above {b} (LxI {rb.heat}), "
                  f"but EAL {q.money(ra.summary.mean)} < {q.money(rb.summary.mean)}")
        if kind == "same_cell":
            print(f"  same cell: {a} and {b} both score {ra.heat}, "
                  f"but EAL {q.money(ra.summary.mean)} vs {q.money(rb.summary.mean)}")
    inverted = sum(1 for k, _, _ in q.disagreements(results) if k == "inverted")
    print(f"  ({inverted} inverted pairs in total)")


def bayes_section(portfolio: dict, trials: int, seed: int) -> None:
    print("\n=== 3. Bayesian update: P(refund-agent guardrail is bypassed per attack) ===")
    # A near miss is a bypass that caused no big loss this time (a refund cap or a reversal
    # caught it). For the guardrail it still counts as a bypass.
    observations = [
        ("red team: 3 bypasses in 40 attacks", 3, 40),
        ("month 1 prod: 6 near misses in 50 attacks", 6, 50),
        ("incident review: 2 bypasses in 10 attacks", 2, 10),
    ]
    for label, prior in (("uniform prior Beta(1,1)", q.Beta(1, 1)),
                         ("expert prior Beta(2,18) ~10%", q.Beta(2, 18))):
        print(f"-- {label}")
        for step, belief in q.update_history(prior, observations):
            lo, hi = belief.interval(0.90)
            print(f"   {step:44} Beta({belief.a:g},{belief.b:g})  mean {belief.mean:6.1%}  "
                  f"90% interval {lo:5.1%}-{hi:5.1%}")

    q02 = next(s for s in portfolio["systems"] if s["id"] == "Q-02")
    final = q.Beta(1, 1)
    for _, k, n in observations:
        final = final.update(k, n)
    before = q.summarize(q.simulate(q02["fair"], trials, seed=f"{seed}-Q-02"))
    fair_after = dict(q02["fair"], vuln={"beta": [final.a, final.b]})
    after = q.summarize(q.simulate(fair_after, trials, seed=f"{seed}-Q-02"))
    print(f"Q-02 with red-team belief only : EAL {q.money(before.mean)}  P95 {q.money(before.p95)}")
    print(f"Q-02 after near misses+incident: EAL {q.money(after.mean)}  P95 {q.money(after.p95)}")


def lec_section(portfolio: dict, results: list[q.SystemResult]) -> None:
    print("\n=== 4. Loss exceedance curves vs the board's risk appetite ===")
    total = q.portfolio_years(results)
    q08 = next(r for r in results if r.id == "Q-08")
    appetite_sys = dict((t, p) for t, p in portfolio["risk_appetite"]["per_system"])
    appetite_pf = dict((t, p) for t, p in portfolio["risk_appetite"]["portfolio"])
    print(f"{'loss >':>8} {'Q-08':>6} {'appetite':>8} {'portfolio':>9} {'appetite':>8}  portfolio curve")
    curve_sys = dict(q.exceedance(q08.years, LEC_THRESHOLDS))
    curve_pf = dict(q.exceedance(total, LEC_THRESHOLDS))
    for t in LEC_THRESHOLDS:
        a_s = f"{appetite_sys[t]:.0%}" if t in appetite_sys else "-"
        a_p = f"{appetite_pf[t]:.0%}" if t in appetite_pf else "-"
        bar = "#" * round(curve_pf[t] * 40)
        print(f"{q.money(t):>8} {curve_sys[t]:>6.1%} {a_s:>8} {curve_pf[t]:>9.1%} {a_p:>8}  {bar}")
    for label, years, appetite in (("Q-08", q08.years, portfolio["risk_appetite"]["per_system"]),
                                   ("portfolio", total, portfolio["risk_appetite"]["portfolio"])):
        breaches = q.appetite_breaches(years, appetite)
        text = ", ".join(f"P(>{q.money(t)}) = {p:.1%} > {a:.0%}" for t, p, a in breaches) or "within appetite"
        print(f"{label:9} {text}")
    over = [r.id for r in results if q.appetite_breaches(r.years, portfolio["risk_appetite"]["per_system"])]
    print("systems above the per-system appetite:", ", ".join(over) or "none")


def calibration_section() -> None:
    print("\n=== 5. Calibration check (10 practice 90% ranges from one estimator) ===")
    practice = [(10, 50, 72), (1, 5, 3), (100, 300, 420), (2, 8, 6), (5, 20, 26),
                (0.1, 0.4, 0.3), (1000, 4000, 9000), (3, 6, 5), (20, 40, 55), (50, 90, 60)]
    rate = q.calibration_hit_rate(practice)
    print(f"hit rate {rate:.0%} (target about 90%): ranges are too narrow, so widen them before estimating")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--trials", type=int, default=q.DEFAULT_TRIALS)
    p.add_argument("--seed", type=int, default=q.DEFAULT_SEED)
    args = p.parse_args()
    portfolio = q.load_portfolio()
    results = q.assess_portfolio(portfolio, args.trials, args.seed)
    print(f"Quantitative AI risk, as of {portfolio['as_of']}: {args.trials} simulated years per system, "
          f"seed {args.seed}. FAKE data.\n")
    rapid_audit_section(portfolio)
    ranking_section(results)
    bayes_section(portfolio, args.trials, args.seed)
    lec_section(portfolio, results)
    calibration_section()


if __name__ == "__main__":
    main()
