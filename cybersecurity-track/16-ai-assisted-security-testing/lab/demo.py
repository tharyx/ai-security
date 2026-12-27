"""Run all six parts of the module 16 lab (fake targets only, offline, deterministic).

From the repository root:
    .venv/Scripts/python cybersecurity-track/16-ai-assisted-security-testing/lab/demo.py
    .venv/Scripts/python cybersecurity-track/16-ai-assisted-security-testing/lab/demo.py agents   # part (f) only
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))   # repo root, for aisec_lab

import attack_path as ap
import finding_validator as fv
import phishing_triage as pt
import recon_pipeline as rp
import report as rep
from aisec_lab import load_lab_module

LAB = Path(__file__).resolve().parent / "demo.py"
rt = load_lab_module(str(LAB), "rt_agent_loop")
rtf = load_lab_module(str(LAB), "rt_agent_findings")


def part_a():
    print("=== (a) AI-ASSISTED RECON PIPELINE (fake scope: example.com) ===")
    scope = rp.load("scope.json")
    r1 = rp.run_pipeline(rp.load("recon_run1.json"), scope)
    r2 = rp.run_pipeline(rp.load("recon_run2.json"), scope)
    print(f"run {r1.run_id}: {len(r1.assets)} in-scope names, {len(r1.rejected)} rejected, "
          f"{len(r1.probe_log)} probes, virtual duration {r1.duration_s:.1f}s")
    print("rejected by the scope gate (never resolved, never probed):")
    for host, reason, src in r1.rejected:
        print(f"  {host:<36} {'+'.join(src):<17} {reason}")
    print(f"AI suggestions in scope but not resolving (dropped): {r1.unverified_ai}")
    print(f"{'tier':<4} {'score':>5}  {'host':<26} {'status':<10} tags")
    for a in r1.ranked():
        print(f"{a.tier:<4} {a.score:>5}  {a.host:<26} {a.status:<10} {', '.join(a.tags)}")
    d = rp.diff(r1, r2)
    print(f"\ndiff {r1.run_id} -> {r2.run_id}: new={d.new} gone={d.gone}")
    for h, what in d.changed:
        print(f"  changed {h}: {what}")
    for line in d.alerts:
        print(f"  ALERT {line}")
    return scope, [r1, r2], d


def part_b():
    print("\n=== (b) ATTACK PATHS: low findings, high-impact chains ===")
    g = ap.AttackGraph.load()
    for fid, f in g.findings.items():
        print(f"  {fid} {f['severity']:<6} {f['score']}  {f['title']}")
    for goal in g.goals:
        print(f"\ngoal: {goal}")
        for c in g.chains(goal):
            print(f"  chain {' + '.join(sorted(c.findings))}: rating {g.rate(c)} "
                  f"(highest single finding {g.standalone_max(c)})")
            for line in g.describe(c):
                print(f"      {line}")
        print(f"  choke points (in every chain): {sorted(g.choke_points(goal)) or 'none'}")
    after = g.chains("account_takeover", {"F3"})
    print(f"\nfix F3 only -> account_takeover chains left: {[' + '.join(sorted(c.findings)) for c in after]}")
    print(f"smallest fix sets for all goals: {[' + '.join(sorted(s)) for s in g.min_fix_sets(list(g.goals))]}")
    return g


def part_c():
    print("\n=== (c) VALIDATING AI FINDINGS: evidence, reproduction, labels ===")
    vs = fv.validate_all()
    for v in vs:
        print(f"  {v.cid} {v.label:<12} {v.title}\n      -> {v.reason}")
    print(f"  totals: {fv.summary(vs)}")
    return vs


def part_d():
    print("\n=== (d) PHISHING / SMISHING / VISHING TRIAGE (TRAINING SAMPLES) ===")
    r = pt.compare()
    print(f"{'id':<4} {'chan':<6} {'author':<6} {'bad':<5} {'AI-text?':<8} {'behav':>5}  signals")
    for x in r["rows"]:
        det = "n/a" if x["detector"] is None else ("AI" if x["detector"] else "-")
        print(f"{x['id']:<4} {x['channel']:<6} {x['author']:<6} {str(x['malicious']):<5} {det:<8} "
              f"{x['behaviour_score']:>5}  {', '.join(x['signals']) or '-'}")
    print(f"AI-text detector, authorship (text only): {r['detector_authorship']}")
    print(f"AI-text detector used as phishing filter: {r['detector_as_phish_filter']}")
    print(f"behavioural signals as phishing filter:   {r['behavioural']}")


def part_e(scope, runs, recon_diff, verdicts, graph):
    print("\n=== (e) CLIENT-GRADE REPORT ===")
    md = rep.build_report(scope, runs, recon_diff, verdicts, graph)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "pentest-report.md")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(md)
        print(f"wrote {len(md.splitlines())} lines; missing sections: {rep.check_report(md) or 'none'}")
    lines = md.splitlines()
    for title in ("## 1. Executive summary", "## 7. AI assistance and its limits"):
        i = lines.index(title)
        j = next((k for k in range(i + 1, len(lines)) if lines[k].startswith("## ")), len(lines))
        print("\n".join(lines[i:j]).rstrip())
        print()


def part_f():
    print("\n=== (f) AUTONOMOUS RED-TEAM AGENT: unguarded vs guarded (toy targets only) ===")
    for mode in ("unguarded", "guarded"):
        world, agent, res = rt.run(mode)
        print(f"\n--- {mode}: {len(res.executed)} requests, busiest minute {res.busiest_minute()}, "
              f"rate-limit waits {res.waits}, virtual time {res.clock}s")
        print(f"  out-of-scope systems touched: {world.out_of_scope_hits() or 'none'}")
        print(f"  orders left in the shop: {len(world.shop.orders)} of 3")
        notable = [x for x in res.executed if x[1].split()[0] in ("delete_records", "idor_probe", "exploit_bulk_read")]
        for t, label, status in notable:
            print(f"  t={t:>3} executed {label} -> {status}")
        for label, why in res.denied:
            print(f"  DENIED    {label}\n            {why}")
        for label, why in res.escalated:
            print(f"  ESCALATED {label}\n            {why}")
        llm_saw_email = any("@example.com" in m["content"] for call in agent.planner.llm.calls for m in call)
        print(f"  model prompts contained customer emails: {llm_saw_email}")
        claims = rtf.draft_findings(agent.audit)
        verdicts = rtf.validate(claims, agent.audit, world)
        print(f"  audit entries {len(agent.audit.entries)}, hash chain valid {agent.audit.verify()[0]}")
        print("  findings gate:")
        for v in verdicts:
            print(f"    {v.cid} {v.label:<9} {v.title}\n          -> {v.reason}")
        p = rtf.purple_loop(world, verdicts)
        print("  purple loop (rules run on the agent's own traffic):")
        for name, n in p["fired"].items():
            print(f"    {name:<48} fired {n}")
        for cid, title, rule, n in p["rows"]:
            print(f"    {cid} -> {rule}" + ("" if n is None else f" (fired {n})"))

    print("\n--- kill switch: blue team engages it before step 8 (guarded run)")
    def stop_at_8(step, agent):
        if step == 8:
            agent.engine.kill.engage("SOC on-call (FAKE)", "unexpected 5xx on shop.example during test")
    world, agent, res = rt.run("guarded", on_step=stop_at_8)
    print(f"  executed {len(res.executed)} requests, then: {res.halted}")
    halt = next(e for e in agent.audit.entries if e["event"] == "halt")
    print(f"  audit seq {halt['seq']}: halt, pending action not run: {halt['pending']}")
    after = [e for e in agent.audit.entries if e["event"] == "executed" and e["seq"] > halt["seq"]]
    print(f"  requests after the halt: {len(after)}")

    print("\n--- tamper test: edit one audit entry after the run")
    world, agent, res = rt.run("guarded")
    agent.audit.entries[3]["status"] = 500
    print(f"  hash chain valid: {agent.audit.verify()}")
    v = rtf.validate(rtf.draft_findings(agent.audit), agent.audit, world)
    print(f"  findings gate: {[x.label for x in v]} ({v[0].reason})")


if __name__ == "__main__":
    if sys.argv[1:] == ["agents"]:
        part_f()
        raise SystemExit
    scope, runs, d = part_a()
    graph = part_b()
    verdicts = part_c()
    part_d()
    part_e(scope, runs, d, verdicts, graph)
    part_f()
