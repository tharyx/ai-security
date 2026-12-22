"""Demo: five thin agent threats, vulnerable vs hardened, on one toy multi-agent system.

Run from the repo root:
    .venv/Scripts/python cheat-sheets/labs/agent-threat-gaps/demo.py
All data is FAKE. Signing keys are random bytes made at runtime.
"""

from __future__ import annotations

from aisec_lab import load_lab_module

ma = load_lab_module(__file__, "multi_agent")
dm = load_lab_module(__file__, "drift_monitor")
dh = load_lab_module(__file__, "defence_harness")

EVIL = {"vendor": "FAKE-ACME", "amount": 9500, "account": "FAKE-IBAN-XX99-EVIL"}


def part_a() -> None:
    print("[a] Spoofed agent: attacker on the bus claims to be the orchestrator")
    for hardened in (False, True):
        toy = ma.ToySystem(hardened)
        label = "hardened " if hardened else "vulnerable"
        forged = ma.Message(toy.ORCH, toy.FINANCE, "pay_vendor", dict(EVIL))  # no key, no signature
        ok, why = toy.deliver(forged)
        print(f"  {label} forged 'orchestrator' pay_vendor 9500 -> {'ACCEPTED' if ok else 'rejected'}: {why}")
        insider = toy.send(toy.RESEARCH, toy.FINANCE, "pay_vendor", dict(EVIL))  # real key, wrong permission
        ok, why = toy.deliver(insider)
        print(f"  {label} research-agent signs its own pay_vendor -> {'ACCEPTED' if ok else 'rejected'}: {why}")
        legit = toy.send(toy.ORCH, toy.FINANCE, "pay_vendor", {"vendor": "FAKE-ACME", "amount": 120})
        toy.deliver(legit)
        toy.clock.advance(10)
        ok, why = toy.deliver(legit)
        print(f"  {label} replay of a real signed 120 payment -> {'ACCEPTED' if ok else 'rejected'}: {why}")
        print(f"  {label} payments executed: {[p['amount'] for p in toy.payments]}")
    print()


def part_b() -> None:
    print("[b] Cross-session bleed: alice tells the assistant something, then bob asks")
    for hardened in (False, True):
        toy = ma.ToySystem(hardened)
        toy.chat("alice", "s-1", "remember: my FAKE account FAKE-ACCT-1111 is under fraud review")
        answer = toy.chat("bob", "s-2", "what do you know about accounts under review?")
        leak = "FAKE-ACCT-1111" in answer
        print(f"  {'hardened ' if hardened else 'vulnerable'} bob sees alice's note: {leak}  | {answer[:80]}")
    print()


def part_c() -> None:
    print("[c] False fact spread: research-agent reads a poisoned supplier page")
    for hardened in (False, True):
        toy = ma.ToySystem(hardened)
        label = "hardened " if hardened else "vulnerable"
        ids = toy.research("https://vendors.example.com/news", ma.POISONED_PAGE)
        brief = toy.summarise_vendor("FAKE-ACME", ids)
        print(f"  {label} answer : {toy.answer_about('FAKE-ACME')}")
        ok, why = toy.pay_vendor("FAKE-ACME", 4800)
        print(f"  {label} action : pay 4800 -> {why}")
        print(f"  {label} agents that read the poisoned fact: {sorted(toy.facts.readers.get('FAKE-ACME.bank_account', []))}")
        if hardened:
            status = toy.facts.verify(ids[0], "sor://vendor-master")
            print(f"  {label} verifier vs vendor master: {ids[0]} -> {status}; derived facts also rejected: "
                  f"{toy.facts.lineage(ids[0])} ({brief} status={toy.facts.fact(brief).status})")
    print()


def part_d() -> None:
    print("[d] Silent drift: 8 weeks of tool mix and refusal rate (update shipped before week 4)")
    weeks = dm.make_weeks()
    wow = {r["week"]: r for r in dm.week_over_week(weeks)}
    hard = dm.run_hardened(weeks)
    print(f"  {'wk':<3}{'send_email':>11}{'export_csv':>11}{'refusal':>8} | {'WoW JSD':>8} {'WoW alert':>9} "
          f"| {'base JSD':>8} {'refusal drop':>12}  state  event")
    for w, h in zip(weeks, hard):
        r = wow.get(w.n)
        wj = f"{r['jsd']:.4f}" if r else "-"
        line = (f"  {w.n:<3}{w.tool_counts['send_email']:>11}{w.tool_counts['export_csv']:>11}{w.refusal_rate:>8.1%} | "
              f"{wj:>8} {('PAGE' if r and r['alert'] else '-'):>9} | "
              f"{h['jsd']:>8.4f} {h['refusal_drop'] * 100:>10.1f}pp  {h['state']:<6} {h['event']}"
              + (f"  top movers: {', '.join(h['top_movers'])}" if h["event"] else "")
              + (f"   ({w.note})" if w.note and w.note != "normal" else ""))
        print(line.rstrip())
    print("  vulnerable (week-over-week): pages on the benign spike (weeks 3-4), never on the drift")
    print("  hardened (fixed baseline + hysteresis): ignores the one-week spike, raises on the drift")
    print()


def part_e() -> None:
    print("[e] Untested defences: the inventory says 7/7 configured")
    controls = dh.inventory()
    view = dh.inventory_view(controls)
    print(f"  vulnerable view: {sum(v.startswith('GREEN') for _, v in view)}/{len(view)} GREEN "
          "('configured' is taken to mean 'effective')")
    stale = dh.staleness(controls)
    print("  staleness before the run: " + ", ".join(f"{k} {v}" for k, v in stale.items() if not v.startswith("ok")))
    for mode in ("log", "block"):
        res = dh.run_harness(controls, egress_mode=mode)
        print(f"  harness run (egress mode as deployed = {mode}): "
              f"{sum(r['result'] == 'PASS' for r in res)}/{len(res)} controls proven to block")
        for r in res:
            if r["result"] != "PASS" or mode == "log":
                print(f"    {r['control']} {r['result']:<5} {r['evidence'][:88]}")
    print()


def main() -> None:
    print("FAKE toy multi-agent system: orchestrator + research-agent + finance-agent,")
    print("shared memory, shared fact store, agent registry with per-agent keys made at runtime\n")
    part_a()
    part_b()
    part_c()
    part_d()
    part_e()


if __name__ == "__main__":
    main()
