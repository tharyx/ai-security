"""(e) Generate a client-grade pentest report from the lab results.

Inputs are passed in (no sibling imports), so tests and demo.py control them:
recon results + diff, validator verdicts, the attack graph, and the scope.

The executive summary is drafted by MockLLM (deterministic stand-in for an LLM)
and then checked by `review_summary`: every number must come from the facts,
and required facts must be present. Gaps are fixed by the human reviewer and
recorded in the "AI assistance and its limits" section.

TRAINING report about a fictional client.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from aisec_lab.llm import MockLLM

REQUIRED_SECTIONS = (
    "## 1. Executive summary",
    "## 2. Scope, authorisation and method",
    "## 3. Findings summary",
    "## 4. Finding details",
    "## 5. Attack paths",
    "## 6. Attack surface (recon)",
    "## 7. AI assistance and its limits",
    "## 8. Remediation plan",
)

REMEDIATION = {
    "F1": "Use random, non-sequential public identifiers; remove internal user_id from public profile responses.",
    "F2": "Check object ownership on every invoice read (server side), and add a test per endpoint for cross-user access.",
    "F3": "Rate-limit and lock out reset-code checks per account and per IP; use longer single-use codes with short expiry; return 429.",
    "F4": "Return the same message for unknown email and wrong password; log the difference server-side only.",
    "F5": "Allow-list redirect targets (relative paths or own domains only); drop the next= value otherwise.",
}


@dataclass
class Facts:
    host: str
    chains_ato: int
    chains_data: int
    worst_rating: str
    max_single: float
    fix_options: list[str]
    candidates: int
    confirmed: int
    hallucinated: int
    unconfirmed: int

    def document(self) -> str:
        return (
            f"Testing of {self.host} found {self.chains_ato} attack chains to account takeover and "
            f"{self.chains_data} to bulk customer data, rated up to {self.worst_rating} although no single "
            f"finding scored above {self.max_single}. "
            f"Fixing {self.fix_options[0]} breaks every chain we found. "
            f"The AI assistant proposed {self.candidates} candidate findings: {self.confirmed} were confirmed "
            f"with evidence, {self.hallucinated} were hallucinated and {self.unconfirmed} stay unconfirmed."
        )

    def required_phrases(self) -> list[str]:
        return [self.worst_rating, self.fix_options[0], f"{self.hallucinated} were hallucinated"]


def build_facts(host: str, verdicts, graph) -> Facts:
    order = ["Low", "Medium", "High", "Critical"]
    ato, data = graph.chains("account_takeover"), graph.chains("bulk_customer_data")
    ratings = [graph.rate(c) for c in ato + data]
    fixes = [" + ".join(sorted(s)) for s in sorted(graph.min_fix_sets(list(graph.goals)), key=sorted)]
    counts = {"confirmed": 0, "hallucinated": 0, "unconfirmed": 0}
    for v in verdicts:
        counts[v.label] += 1
    return Facts(host, len(ato), len(data), max(ratings, key=order.index),
                 max(f["score"] for f in graph.findings.values()), fixes,
                 len(verdicts), counts["confirmed"], counts["hallucinated"], counts["unconfirmed"])


def draft_exec_summary(facts: Facts, llm=None) -> str:
    llm = llm or MockLLM()
    out = llm.complete([
        {"role": "system", "content": "Summarise the document for an executive reader."},
        {"role": "user", "content": f"<document>{facts.document()}</document>"},
    ])
    return out.removeprefix("Summary: ").strip()


def review_summary(summary: str, facts: Facts) -> list[str]:
    """Human-review checklist, automated: numbers must be sourced; key facts must be present."""
    issues = []
    source_numbers = set(re.findall(r"\d+(?:\.\d+)?", facts.document()))
    for n in re.findall(r"\d+(?:\.\d+)?", summary):
        if n not in source_numbers:
            issues.append(f"number {n} is not in the facts")
    for phrase in facts.required_phrases():
        if phrase not in summary:
            issues.append(f"missing required fact: '{phrase}'")
    return issues


def _evidence_block(ev: dict) -> str:
    req, resp = ev["request"], ev["response"]
    lines = [f"{req['method']} {req['path']}"]
    for k, v in req.get("headers", {}).items():
        lines.append(f"{k}: {v}")
    if req.get("body"):
        lines.append(f"body: {req['body']}")
    if req.get("repeat"):
        lines.append(f"(sent {req['repeat']} times)")
    lines.append("--- expected and reproduced ---")
    lines.append(", ".join(f"{k}={v}" for k, v in resp.items()))
    return "```text\n" + "\n".join(lines) + "\n```"


def build_report(scope: dict, recon_runs: list, recon_diff, verdicts, graph, llm=None) -> str:
    """`recon_runs` oldest first; the attack-surface table uses the latest run."""
    recon = recon_runs[-1]
    facts = build_facts("portal.example.com", verdicts, graph)
    draft = draft_exec_summary(facts, llm)
    issues = review_summary(draft, facts)
    final_summary = draft
    if issues:   # reviewer adds the sourced sentence the draft dropped
        final_summary += (f" The AI assistant proposed {facts.candidates} candidate findings: "
                          f"{facts.confirmed} were confirmed with evidence, {facts.hallucinated} were "
                          f"hallucinated and {facts.unconfirmed} stay unconfirmed.")
    confirmed = [v for v in verdicts if v.label == "confirmed"]
    chains = [c for g in graph.goals for c in graph.chains(g)]
    in_chains = {f: sum(1 for c in chains if f in c.findings) for f in graph.findings}

    out: list[str] = []
    w = out.append
    w(f"# Penetration test report: {scope['program']}")
    w("")
    w("> TRAINING REPORT about a fictional client, generated by the module 16 lab. "
      "Only test systems you own or have written permission to test.")
    w("")
    w(f"- Authorisation: {scope['authorisation_ref']}")
    w(f"- Recon runs: {', '.join(r.run_id for r in recon_runs)}")
    w("- Testers: two humans, assisted by an AI assistant (stub in this lab)")
    w("")
    w("## 1. Executive summary")
    w("")
    w(final_summary)
    w("")
    w("## 2. Scope, authorisation and method")
    w("")
    w(f"- In scope: {', '.join(scope['in_scope_domains'])} and its subdomains")
    for h in scope["excluded_hosts"]:
        w(f"- Excluded: {h} ({scope['excluded_reason'].get(h, '')})")
    rl = scope["rate_limit"]
    w(f"- Rate limit: {rl['requests_per_second']} requests/second, max {rl['max_probes_per_host']} probes per host")
    w("- Method: passive recon, scope gate, rate-limited probing, manual and AI-assisted testing, "
      "evidence-based validation, attack-path analysis")
    w("")
    w("## 3. Findings summary")
    w("")
    w("| ID | Title | Standalone severity | In attack chains | Status |")
    w("|---|---|---|---|---|")
    for v in confirmed:
        f = graph.findings[v.maps_to]
        w(f"| {v.maps_to} | {f['title']} | {f['severity']} ({f['score']}) | {in_chains[v.maps_to]} | confirmed |")
    w("")
    w("## 4. Finding details")
    for v in confirmed:
        f = graph.findings[v.maps_to]
        w("")
        w(f"### {v.maps_to}. {f['title']}")
        w("")
        w(f"- Endpoint: `{f['endpoint']}` · {f['cwe']} · standalone {f['severity']} ({f['score']})")
        w(f"- Risk in context: part of {in_chains[v.maps_to]} attack chain(s), see section 5")
        w(f"- Remediation: {REMEDIATION[v.maps_to]}")
        w("- Evidence (reproduced by the validator):")
        w("")
        w(_evidence_block(v.evidence))
    w("")
    w("## 5. Attack paths")
    w("")
    for g in graph.goals:
        for c in graph.chains(g):
            w(f"- **{g}** via {' + '.join(sorted(c.findings))}: chain rating **{graph.rate(c)}** "
              f"(highest single finding {graph.standalone_max(c)})")
    w("")
    w(f"Smallest fix sets that break every chain: {'; '.join(facts.fix_options)}.")
    w("")
    w("Caveat: the graph only knows the paths we modelled. Email addresses also leak in other ways "
      "(breaches, marketing lists), so every finding still needs its own fix.")
    w("")
    w("## 6. Attack surface (recon)")
    w("")
    w("| Tier | Host | Tags |")
    w("|---|---|---|")
    for a in recon.ranked():
        if a.tier in ("P1", "P2"):
            w(f"| {a.tier} | {a.host} | {', '.join(a.tags)} |")
    for line in recon_diff.alerts:
        w(f"- {line}")
    w("")
    w("## 7. AI assistance and its limits")
    w("")
    w("| Where AI helped | What went wrong | Human control |")
    w("|---|---|---|")
    ai_rejected = sorted({h for r in recon_runs for h, _, src in r.rejected if "ai_suggestion" in src})
    ai_unresolved = sorted({h for r in recon_runs for h in r.unverified_ai})
    w(f"| Suggested extra hosts | {len(ai_rejected)} suggestion(s) out of scope "
      f"({', '.join(ai_rejected)}); {len(ai_unresolved)} did not resolve ({', '.join(ai_unresolved) or '-'}) "
      f"| Scope gate before any probe |")
    for v in verdicts:
        if v.label != "confirmed":
            w(f"| Candidate {v.cid}: {v.title} | {v.label}: {v.reason} | Evidence + reproduction required |")
    if issues:
        w(f"| Drafted the executive summary | {'; '.join(issues)} | Reviewer added the missing sourced sentence |")
    w("| Attack chains | The assistant listed findings one by one and did not connect them | "
      "Testers modelled the chains as a graph (section 5) |")
    w("")
    w("No client secrets or personal data were sent to the AI tool; requests were redacted first.")
    w("")
    w("## 8. Remediation plan")
    w("")
    w(f"1. This week: fix {facts.fix_options[0]} (breaks every chain); remove or restrict P1 recon assets.")
    w("2. This month: fix the remaining findings; add regression tests for each.")
    w("3. Then: retest, and turn each chain step into a detection (purple-team loop, lesson 05).")
    w("")
    return "\n".join(out)


def check_report(md: str) -> list[str]:
    return [s for s in REQUIRED_SECTIONS if s not in md]
