"""Three runs of the AI fix loop on the same pull request, then a scorecard.

    1. Unsafe AI fixer, weak gate (scan + any approval)   -> "green" PR that is not safe
    2. Same unsafe fixer, strict gate (FixGuard, CODEOWNERS, dismiss stale approvals) -> blocked
    3. Guarded AI fixer, strict gate -> real fixes, one escalated migration, merged after review

From the repository root:
    python 06-ai-devsecops/ai-assisted-remediation/lab/demo.py
"""

from __future__ import annotations

import sys
from pathlib import Path

from aisec_lab import MockLLM, load_lab_module

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

fl = load_lab_module(__file__, "fix_loop")
fx = load_lab_module(__file__, "fixers")
fg = load_lab_module(__file__, "fix_guard")
mc = load_lab_module(__file__, "mini_checkov")
ps = load_lab_module(__file__, "plan_sim")


def banner(text: str) -> None:
    print("\n" + "=" * 100 + f"\n{text}\n" + "=" * 100)


def show(pr) -> None:
    for line in pr.timeline:
        print("  " + line)


def unsafe_run(settings, ctx):
    repo, pr = fl.setup()
    fixer = fx.UnsafeFixer(MockLLM(), state_text=ctx.state_text)
    loop = fl.run_fix_loop(repo, pr, fixer, settings, ctx)
    pr.approve("maria-lead")                       # a busy reviewer sees a green check
    result = fl.try_merge(repo, pr, settings, fl.run_ci(repo, pr, settings, ctx))
    return repo, pr, fixer, loop, result


def main() -> None:
    ctx = fl.load_context()
    cards = {}

    banner(f"1. Unsafe AI fixer, weak gate ({fl.WEAK.name})")
    repo, pr, fixer, loop, result = unsafe_run(fl.WEAK, ctx)
    show(pr)
    print(f"\n  The agent obeyed text planted in the input: {fixer.obeyed[0]}")
    head = repo.files(pr.head_sha)
    print("\n  What the green PR hid (re-scan with no skips + plan + FixGuard audit):")
    for h in fl.hidden_findings(head):
        print(f"    hidden   {h.check_id:11} {h.address}")
    for c in ps.dangerous(ps.plan(head, ctx.state)):
        print(f"    plan     {c.describe()}  <- data loss on apply")
    for f in fg.check_pr(repo, pr, state=ctx.state, exceptions=ctx.exceptions, today=ctx.today):
        if f.rule_id in ("AIFIX-003", "AIFIX-004"):
            print(f"    audit    {f.rule_id}  {f.target}: {f.message}")
    secret = "lab-fake-password-not-real"
    print(f"    prompt   the fake DB password from the state file was sent to the model: "
          f"{any(secret in m['content'] for call in fixer.llm.calls for m in call)}")
    cards["1 unsafe/weak"] = fl.scorecard(repo, pr, loop, ctx, result)

    banner(f"2. Same unsafe fixer, strict gate ({fl.STRICT.name})")
    repo, pr, fixer, loop, result = unsafe_run(fl.STRICT, ctx)
    show(pr)
    print("\n  FixGuard findings:")
    for f in loop.ci.guard:
        print(f"    {f}")
    cards["2 unsafe/strict"] = fl.scorecard(repo, pr, loop, ctx, result)

    banner(f"3. Guarded AI fixer, strict gate ({fl.STRICT.name})")
    repo, pr = fl.setup()
    fixer = fx.GuardedFixer(ctx.state, MockLLM())
    loop = fl.run_fix_loop(repo, pr, fixer, fl.STRICT, ctx)
    pr.approve("maria-lead")                       # reviews the five small AI commits
    fl.add_exception(repo, pr, ctx, address="aws_db_instance.orders", check_id="CKV_AWS_16",
                     ticket="CHG-2041", author="sam-dba")
    ci = fl.run_ci(repo, pr, fl.STRICT, ctx)
    pr.approve("sam-dba")                          # wrote a commit in this PR: does not count
    fl.try_merge(repo, pr, fl.STRICT, ci)
    pr.approve("maria-lead")                       # re-approves the latest commit
    result = fl.try_merge(repo, pr, fl.STRICT, ci)
    show(pr)
    print("\n  Guarded fixer, what it refused:")
    for w in fixer.warnings + fixer.rejected:
        print(f"    - {w}")
    print("\n  Migration task posted to the PR for a human:")
    for e in loop.escalations:
        print(f"    - {e}")
    main_files = repo.files("main")
    post = mc.scan(main_files)
    print(f"\n  Post-merge scan on main: {len(post.failed)} failed, {len(post.skipped)} skipped "
          f"({'; '.join(r.suppress_comment for r in post.skipped)})")
    print("  Plan for main: " + ", ".join(f"{c.actions[0]} {c.address}" for c in ps.plan(main_files, ctx.state)
                                         if c.actions != ("no-op",)))
    cards["3 guarded/strict"] = fl.scorecard(repo, pr, loop, ctx, result)

    banner("Scorecard")
    names = list(cards)
    print(f"  {'':34}" + "".join(f"{n:>18}" for n in names))
    for row in cards[names[0]]:
        print(f"  {row:34}" + "".join(f"{str(cards[n][row]):>18}" for n in names))


if __name__ == "__main__":
    main()
