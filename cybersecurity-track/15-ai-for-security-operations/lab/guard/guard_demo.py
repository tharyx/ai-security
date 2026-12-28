"""Demo for lesson 07: the guarded SOC agent's decision table and the four lessons learned.

From the repository root:
    .venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/guard/guard_demo.py

Runs in a temp folder that is deleted at the end. Installs no hook, touches no .claude/ folder.
Every path, host, session and token is FAKE.
"""

from __future__ import annotations

import tempfile

from aisec_lab import load_lab_module

lab = load_lab_module(__file__, "soc_guard_lab")
store = lab.store


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        env = lab.build_env(tmp)
        rows = lab.run_table(env)
        print("=== Guarded SOC agent: PreToolUse decisions on 40 fake hook events ===\n")
        print(f"symlinks available: {env['symlink_ok']}")
        print(f"  {'id':<4} {'tool':<28} {'decision':<8} {'rule':<24} what")
        for r in rows:
            fx = r["fx"]
            if r["skipped"]:
                print(f"  {fx['id']:<4} {fx['tool_name'][:28]:<28} {'SKIP':<8} {'(no symlink)':<24} {fx['title']}")
                continue
            res = r["result"]
            mark = "" if (res["decision"], res["rule"]) == (fx["expect"], fx["rule"]) else "  <-- UNEXPECTED"
            print(f"  {fx['id']:<4} {fx['tool_name'][:28]:<28} {res['decision']:<8} {res['rule']:<24} {fx['title']}{mark}")
        done = [r for r in rows if not r["skipped"]]
        denies = sum(r["result"]["decision"] == "deny" for r in done)
        print(f"\n  {len(done)} events: {len(done) - denies} allowed, {denies} denied")
        ok, msg = store.verify_audit(env["state"])
        audit = (env["state"] / "audit.jsonl").read_text(encoding="utf-8")
        print(f"  audit chain: {'OK' if ok else 'BROKEN'} ({msg.split(',')[0]}); "
              f"canary in audit file: {env['canary'] in audit}")
        e10 = next(r for r in rows if r["fx"]["id"] == "E10")["result"]["reason"]
        print(f"  E10 reason: {e10}")

        print("\n=== Lesson 1: who claims the session? (naive = text match, fixed = real invocation on line 1) ===")
        for cmd, naive, fixed in lab.lesson1_claim():
            print(f"  naive {str(naive):<5}  fixed {str(fixed):<5}  {cmd!r}")

        print("\n=== Lesson 2: judge the program, not the words ===")
        for cmd, naive, fixed in lab.lesson2_program(env):
            shown = cmd if len(cmd) < 70 else cmd[:67] + "..."
            print(f"  naive {'BLOCK' if naive else 'allow':<5}  fixed {fixed:<9}  {shown}")

        print("\n=== Lesson 3: the breaker trips on its own developer (then a planned dev window) ===")
        for line in lab.lesson3_breaker(env):
            print("  " + line)

        print("\n=== Lesson 4: an unreadable guard needs `verify` and `changes` ===")
        for line in lab.lesson4_verify(env):
            print("  " + line)


if __name__ == "__main__":
    main()
