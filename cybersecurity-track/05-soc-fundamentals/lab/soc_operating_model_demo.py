"""Demo: the SOC operating model on fake data.

  1. Daily state ledger with a catch-up after skipped days
  2. Ops metrics: mean vs median per severity, closed at creation, tuning backlog
  3. Verdict rules: unsanctioned software, insufficient evidence, absence checks
  4. Containment state machine: unknown result, log proof
  5. Four-block report and the speakable story

Run:  python cybersecurity-track/05-soc-fundamentals/lab/soc_operating_model_demo.py
"""

import sys
import tempfile
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import containment  # noqa: E402  (demo.py may import siblings)
import four_block  # noqa: E402
import ops_metrics  # noqa: E402
import state_ledger  # noqa: E402
import verdicts  # noqa: E402


def part(title: str) -> None:
    print("\n" + "=" * 72 + f"\n{title}\n" + "=" * 72)


def ledger_demo() -> None:
    part("1. DAILY STATE LEDGER")
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "ledger.json"
        state_ledger.run(path, date(2026, 12, 7))  # first run: everything is NEW
        print(state_ledger.render(state_ledger.run(path, date(2026, 12, 8))))
        print()
        print(state_ledger.render(state_ledger.run(path, date(2026, 12, 11))))


def metrics_demo() -> None:
    part("2. OPS METRICS (minutes converted; mean vs median)")
    incs = ops_metrics.sample_incidents()
    stats = ops_metrics.per_severity(incs)
    print(f"{'SEV':7} {'METRIC':6} {'N':>2}  {'MEAN':>9}  {'MEDIAN':>9}")
    for sev, metrics in stats.items():
        for m, s in metrics.items():
            print(f"{sev:7} {m:6} {s.n:>2}  {ops_metrics.fmt_minutes(s.mean):>9}  "
                  f"{ops_metrics.fmt_minutes(s.median):>9}")
    print("MTTD outliers (>10x severity median):", ", ".join(ops_metrics.outliers(incs)))
    share = ops_metrics.closed_at_creation_share(incs)
    print(f"Closed at creation: {share:.0%}; sample for human review:",
          ", ".join(ops_metrics.sample_closed_at_creation(incs, 2)))
    print("\nTuning backlog")
    for r in ops_metrics.tuning_backlog(incs):
        print(f"  {r['rule']:24} n={r['n']} TP={r['TP']} BTP={r['BTP']} FP={r['FP']}  -> {r['action']}")


def verdict_demo() -> None:
    part("3. VERDICT RULES")
    for name, s in verdicts.sample_scenarios().items():
        v = verdicts.classify(s)
        print(f"{name:30} {v.text()}")
        for g in v.gaps:
            print(f"{'':30}   gap: {g}")
        print(f"{'':30}   close allowed: {v.can_close}; confirm with: {v.confirm_with}")
    print("\nDraft confirmation question (S2):")
    print("  " + verdicts.classify(verdicts.sample_scenarios()["S2-unsanctioned-blocked"]).confirm_question)
    print("\nRe-check of provider-closed tickets")
    for f in verdicts.recheck_provider_closed(verdicts.sample_provider_closed()):
        print(f"  {f['id']} closed by {f['closed_by']} as {f['provider_verdict']}; re-check: {f['our_verdict']}")


def containment_demo() -> None:
    part("4. CONTAINMENT STATE MACHINE")
    book = containment.ContainmentBook()
    a = book.request("revoke_sessions", "ana@example.com", "2026-12-08T09:50Z")
    book.accept(a.id, "2026-12-08T09:51Z", "tool job 0001")
    book.result_unknown(a.id, "2026-12-08T09:56Z", "tool timed out")
    try:
        book.request("revoke_sessions", "ana@example.com", "2026-12-08T09:57Z")
    except containment.Refused as e:
        print("Refused:", e)
    try:
        book.verify(a.id, {"source": "tool_response", "record_id": "job 0001",
                           "observed_at": "2026-12-08T09:58Z", "shows": "no_signin_after_revoke"})
    except containment.Refused as e:
        print("Refused:", e)
    book.check_state(a.id, {"source": "SigninLogs", "record_id": "Q7",
                            "observed_at": "2026-12-08T11:05Z", "shows": "no_signin_after_revoke"})
    b = book.request("remove_inbox_rule", "ana@example.com", "2026-12-08T09:52Z")
    book.accept(b.id, "2026-12-08T09:53Z", "tool job 0002")
    print("\n".join(book.status_lines()))
    print("Contained:", book.contained())
    for line in a.history:
        print("  " + line)


def report_demo() -> None:
    part("5. FOUR-BLOCK REPORT AND SPEAKABLE STORY")
    case = four_block.sample_case()
    print(four_block.render_report(case))
    print("\nSpeakable story (chat):")
    for label, sentence in zip(four_block.STORY_PARTS, four_block.speakable_story(case)):
        print(f"  [{label}] {sentence}")


def main() -> None:
    ledger_demo()
    metrics_demo()
    verdict_demo()
    containment_demo()
    report_demo()


if __name__ == "__main__":
    main()
