"""Approved AI tools at the egress point: allow, redirect or block (Lesson 01, enforcement half).

From the repository root:
    python 07-ai-governance/lab/demo_ai_egress.py
    python 07-ai-governance/lab/demo_ai_egress.py --no-approve   # skip the human approval step

1. build the approved-tools policy from the register (release-gate decisions included)
2. shadow-AI discovery -> proposed policy entries -> a human approves (or not)
3. decide every request in a synthetic proxy log
4. the report: redirects and blocks per department, demand signal, coaching ratio, adoption
5. the matching pitfalls, naive substring matcher vs parsed host
6. close the loop: AI hosts the policy saw feed back into discovery

All data is FAKE (fixtures/ai_egress_policy.json, fixtures/ai_egress_traffic.log, *.example hosts).
"""

import argparse
from datetime import date
from pathlib import Path

import yaml

import ai_egress_policy as ep
import risk_register
import secure_register as sec

FIX = Path(__file__).with_name("fixtures")
REGISTER_AS_OF = date(2026, 11, 15)


def build(config: dict):
    systems = yaml.safe_load((FIX / "systems_governed.yaml").read_text(encoding="utf-8"))
    systems = systems + config["new_system_cards"]
    reg = sec.GovernedRegister(as_of=REGISTER_AS_OF)
    reg.load(systems, risk_register.load_csv(FIX / "risks_governed.csv"))
    decisions = {sid: a.decision for sid, a in reg.assessments.items()}
    return systems, ep.build_policy(config, ep.register_records(systems, decisions))


def policy_section(policy: ep.Policy) -> None:
    print("=== 1. Approved-tools policy, joined to the AI system register ===")
    for t in policy.tools:
        state = "effective" if t.effective else f"NOT effective: {t.not_effective_reason}"
        tenant = f" tenant={t.tenant_value}" if t.tenant_value else ""
        print(f"{t.id} {t.name[:44]:44} {t.category:17} depts={','.join(t.depts):18} "
              f"max={t.max_data_class:12}{tenant}  [{state}]")
    for w in policy.warnings:
        print(f"  warning   {w}")
    for ex in policy.exceptions:
        print(f"  exception {ex.id} valid: {ex.user} -> {ex.host} until {ex.expires} (max {ex.max_data_class})")
    for eid, problem in policy.exception_problems:
        print(f"  exception {eid} REJECTED: {problem}")


def loop_section(policy: ep.Policy, systems: list, approve: bool) -> ep.Policy:
    print("\n=== 2. Discovery -> proposed policy entries -> human approval ===")
    shadow = sec.discover_shadow_ai((FIX / "egress_log.txt").read_text(encoding="utf-8").splitlines(), systems)
    proposals = ep.propose_policy_entries(shadow, policy)
    for p in proposals:
        print(f"{p['id']} {p['host']:28} category={p['category']} ({p['category_source']})")
        print(f"        proposed {p['proposed_action']} -> {','.join(p['redirect_to']) or '-'}; {p['why']}; "
              f"evaluate_for_approval={p['evaluate_for_approval']} evidence={p['evidence']}")
    if approve:  # in real life a person does this in the change or GRC tool, not the script
        for p in proposals:
            p["status"], p["approved_by"] = "APPROVED", "ai-governance-board"
    new, applied, rejected = ep.apply_proposals(policy, proposals)
    print(f"applied={applied} rejected={rejected}")
    return new


def decisions_section(before: ep.Policy, policy: ep.Policy, lines: list) -> list:
    print("\n=== 3. Decisions for the synthetic proxy log ===")
    rows = ep.run_log(policy, lines)
    for req, d in rows:
        extra = d.tool_id or d.redirect_tool or d.exception_id or "-"
        flags = f" [{','.join(d.flags)}]" if d.flags else ""
        line = (f"{req.time[11:16]} {req.user:7} {req.dept:11} {d.host[:38]:38} {req.data_class:12} "
                f"{d.action:19} {extra:7}{flags}")
        print(line.rstrip())
    missed = [d.action for _, d in ep.run_log(before, lines) if d.host == "chat.free-ai-tool.example"]
    print(f"without the approved proposal, chat.free-ai-tool.example was: {missed} "
          "(discovery knew it, enforcement did not)")
    return rows


def report_section(rows: list) -> dict:
    print("\n=== 4. Report ===")
    r = ep.egress_report(rows)
    print(f"requests={r['requests']} actions={r['actions']}")
    print(f"coaching ratio (redirect / (redirect + block)) = {r['coaching_ratio']}")
    a = r["redirect_adoption"]
    print(f"redirect adoption: {a['adopted']} of {a['redirected']} redirected users later used the approved "
          f"tool (rate {a['rate']})")
    print("per department:", r["per_dept"])
    users = sorted(r["per_user"].items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))[:4]
    print("per user (top 4):", dict(users))
    print("top unapproved services:")
    for h in r["top_unapproved"]:
        print(f"  {h['host']:34} {h['category']:17} users={h['users']} depts={','.join(h['depts'])} "
              f"requests={h['requests']} actions={h['actions']}")
    print("evaluate for approval (demand signal):")
    for h in r["evaluate_for_approval"]:
        print(f"  {h['host']:34} {h['category']:17} users={h['users']} depts={','.join(h['depts'])}")
    print("category gaps (blocked, no approved tool):")
    for c, g in r["category_gaps"].items():
        print(f"  {c:17} users={g['users']} depts={','.join(g['depts'])} hosts={','.join(g['hosts'])}")
    print(f"flags: {r['flags']}")
    print(f"exceptions used: {r['exceptions_used']}")
    return r


def pitfalls_section(policy: ep.Policy) -> None:
    print("\n=== 5. Matching pitfalls: naive substring vs parsed host ===")
    approved = "chat.llm-vendor-a.example"
    cases = ["chat.llm-vendor-a.example", "eu.chat.llm-vendor-a.example", "CHAT.LLM-Vendor-A.example.:443",
             "notchat.llm-vendor-a.example", "chat.llm-vendor-a.example.evil.example",
             "https://chat.llm-vendor-a.example@evil.example/login", "chat.llm-vend\u043er-a.example",
             "198.51.100.24", "3325256728"]
    print(f"approved host: {approved}")
    for value in cases:
        naive = ep.naive_matches(approved, value.lower())
        try:
            parsed = ep.parse_host(value).host
            exact = ep.host_matches(approved, parsed)
        except ep.HostError:
            parsed, exact = "(invalid)", False
        d = ep.evaluate(policy, ep.Request("eng017", "engineering", value, tenant="acme-enterprise"))
        print(f"  {ascii(value)[1:-1][:52]:52} naive={str(naive):5} parsed={parsed[:34]:34} "
              f"match={str(exact):5} -> {d.action}")


def feedback_section(rows: list, systems: list, lines: list) -> None:
    print("\n=== 6. Close the loop: newly seen AI hosts feed discovery ===")
    update = ep.discovery_feed_update(rows, sec.KNOWN_AI_DOMAINS)
    for host, label in update.items():
        print(f"  add {host:34} {label}")
    before = {s["host"] for s in sec.discover_shadow_ai(lines, systems)}
    saved = dict(sec.KNOWN_AI_DOMAINS)
    try:
        sec.KNOWN_AI_DOMAINS.update(update)
        after = {s["host"] for s in sec.discover_shadow_ai(lines, systems)}
    finally:
        sec.KNOWN_AI_DOMAINS.clear()
        sec.KNOWN_AI_DOMAINS.update(saved)
    print(f"discover_shadow_ai on the same log: {len(before)} unregistered hosts before, {len(after)} after")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--no-approve", action="store_true", help="leave the proposals unapproved")
    args = p.parse_args()
    config = ep.load_config(FIX / "ai_egress_policy.json")
    lines = (FIX / "ai_egress_traffic.log").read_text(encoding="utf-8").splitlines()
    systems, policy = build(config)
    print(f"Policy date {policy.as_of}; register assessed {REGISTER_AS_OF}. FAKE data.\n")
    policy_section(policy)
    approved = loop_section(policy, systems, approve=not args.no_approve)
    rows = decisions_section(policy, approved, lines)
    report_section(rows)
    pitfalls_section(approved)
    feedback_section(rows, systems, lines)


if __name__ == "__main__":
    main()
