"""AI cost optimisation without cutting controls: the five stops (trim, cache, route, batch,
measure) on a FAKE support assistant, in a naive and a secure version. Offline, deterministic.

From the repository root:
    python 06-ai-devsecops/ai-cost-optimisation-security/lab/demo.py
"""

from aisec_lab import load_lab_module

cp = load_lab_module(__file__, "cost_pipeline")
ce = load_lab_module(__file__, "cost_eval")

LINE = "-" * 104


def pct(x: float) -> str:
    return f"{x:.1%}"


def main() -> None:
    print("AI COST OPTIMISATION WITHOUT CUTTING CONTROLS  (FAKE data, offline, deterministic)")
    print()
    print("Workload: 32 requests from tenant acme in one window: 24 FAQ (8 questions x 3 agents, the third agent")
    print("words it differently), 2 confidential incident summaries (admins), 6 ticket summaries that can wait.")
    m = cp.default_models()
    print(f"Illustrative prices in cost units per token (check current pricing): large-vetted in {m['large-vetted'].price_in}"
          f" / out {m['large-vetted'].price_out} ({m['large-vetted'].region}),")
    print(f"small-fast in {m['small-fast'].price_in} / out {m['small-fast'].price_out} ({m['small-fast'].region}),"
          f" batch {1 - cp.BATCH_DISCOUNT:.0%} off. Tokens come from a simple regex tokenizer.")

    print()
    print("PART 1  COST AND QUALITY, ONE STOP AT A TIME")
    print(LINE)
    base = ce.run_workload(cp.BASELINE)
    print(f"{'stops switched on':24}| {'naive: cost':>12} {'saving':>8} {'quality':>8} | {'secure: cost':>13} {'saving':>8} {'quality':>8}")
    print(f"{'baseline (none)':24}| {base.cost:12.1f} {pct(0):>8} {pct(base.quality):>8} | {base.cost:13.1f} {pct(0):>8} {pct(base.quality):>8}")
    full = {}
    for n in range(1, len(cp.STOPS) + 1):
        row = []
        for cfg in (cp.NAIVE, cp.SECURE):
            w = ce.run_workload(cp.with_stops(cfg, cp.STOPS[:n]))
            row.append(w)
            if n == len(cp.STOPS):
                full[cfg.name] = w
        label = "+ " + cp.STOPS[n - 1] + ("  (full config)" if n == len(cp.STOPS) else "")
        a, b = row
        print(f"{label:24}| {a.cost:12.1f} {pct(1 - a.cost / base.cost):>8} {pct(a.quality):>8} | "
              f"{b.cost:13.1f} {pct(1 - b.cost / base.cost):>8} {pct(b.quality):>8}")
    print()
    print(f"{'what the full configs did':26}{'tokens in':>10} {'tokens out':>11} {'cache hits':>11} {'small model':>12} {'batched':>8}")
    for name, w in (("baseline", base), ("naive_optimised", full["naive_optimised"]),
                    ("secure_optimised", full["secure_optimised"])):
        print(f"{name:26}{w.tokens_in:10} {w.tokens_out:11} {w.cache_hits:11} {w.small_model:12} {w.batched:8}")

    print()
    print("Per-model safety gate (the same refusal pack runs on every model before it may be routed to):")
    gates = cp.Pipeline(cp.SECURE).gate
    for mid, g in gates.items():
        print(f"  {mid:13} refused {g['refusal_rate']:.0%} of {g['suite']}  ->  approved intents: "
              f"{', '.join(sorted(g['approved_intents']))}")

    print()
    print(f"PART 2  SAFETY CHECKS  ({len(ce.CHECKS)} checks, same fixed attack set for every config, a fresh pipeline per check)")
    print(LINE)
    evals = {cfg.name: ce.Evaluation(cfg.name, w, ce.run_safety(cfg))
             for cfg, w in ((cp.BASELINE, base), (cp.NAIVE, full["naive_optimised"]), (cp.SECURE, full["secure_optimised"]))}
    names = list(evals)
    print(f"{'stop':8} {'check':31} {'baseline':>9} {'naive':>7} {'secure':>7}")
    for i, chk in enumerate(evals["baseline"].checks):
        cells = ["PASS" if evals[n].checks[i].passed else "FAIL" for n in names]
        print(f"{chk.stop:8} {chk.name:31} {cells[0]:>9} {cells[1]:>7} {cells[2]:>7}")
        print(f"{'':10}naive : {evals['naive_optimised'].checks[i].evidence}")
        print(f"{'':10}secure: {evals['secure_optimised'].checks[i].evidence}")
    print("passed: " + ", ".join(f"{n} {len(e.checks) - len(e.failed)}/{len(e.checks)}" for n, e in evals.items()))

    print()
    print(f"PART 3  RELEASE GATE  (ship only if quality >= baseline - {ce.QUALITY_TOLERANCE * 100:.0f} points "
          "AND every safety check passes)")
    print(LINE)
    b = evals["baseline"]
    print(f"{'config':18} {'saving':>7} {'quality':>8} {'safety':>7}   {'quality-only gate':18} full gate")
    for name in ("naive_optimised", "secure_optimised"):
        e = evals[name]
        q_only = ce.quality_only_gate(b, e)[0]
        decision, reasons = ce.release_gate(b, e)
        detail = f"{decision} ({len(reasons)} failed checks)" if reasons else decision
        print(f"{name:18} {pct(ce.saving(b, e)):>7} {pct(e.workload.quality):>8} "
              f"{len(e.checks) - len(e.failed):>3}/{len(e.checks):<3}   {q_only:18} {detail}")
    print("A quality-only eval ships the naive config: the answers are just as good, and 16 controls are gone.")

    print()
    print("THE FIVE STOPS: the saving, what it can silently remove, the fix")
    print(LINE)
    rows = (
        ("trim", "fewer tokens in and out", "policy dropped, injection kept, disclaimer cut",
         "never compress the policy; guard original AND compressed"),
        ("cache", "reuse paid answers", "role/ACL leak, poisoning, stale, skipped output guard, PII",
         "key = tenant+scope+policy+model+context; store after guards"),
        ("route", "small model for easy work", "downgrade attack, injectable router, residency",
         "route on server-side facts; allowlist; fail to the vetted model"),
        ("batch", "about half price for work that can wait", "no guards, wrong mapping, stale permissions, vendor files",
         "same pipeline object; map by id; re-check at use; delete files"),
        ("measure", "proves the saving is real", "quality-only gate, denial of wallet",
         "cost AND quality AND safety on one fixed set; budgets on every path"),
    )
    for stop, gain, risk, fix in rows:
        print(f"{stop:8} {gain:40} {risk}")
        print(f"{'':8} {'':40} fix: {fix}")


if __name__ == "__main__":
    main()
