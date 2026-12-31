# Guardrails Handbook: Which Guardrail, When, With What Rules, Owned by Whom

One place for the practical questions that come up in every AI and cloud security review:

1. **Which guardrail do we need, and when?** A decision guide by use case and risk tier.
2. **What are the rules?** A machine-readable catalog with IDs, modes, severity, evidence and framework mappings.
3. **Who does what?** Roles, a RACI matrix, separation of duties, and the exception and rollout process.

![Where guardrails sit](../images/gr-layer-map.svg)

> **DBA analogy.** Guardrails are the constraints, triggers, grants and audit policies of the AI world. A `CHECK` constraint blocks bad data on the way in (preventive). An audit trail tells you what happened (detective). A trigger that fixes or quarantines is corrective. You would never rely on the application alone to keep data clean, and the same applies to an LLM: the system prompt is the application asking nicely, while guardrails are enforced in front of it.

## Read in this order

| # | Page | Answers |
|---|---|---|
| 01 | [Guardrail fundamentals](01-guardrail-fundamentals.md) | What a guardrail is; preventive, detective and corrective; hard vs soft; block, warn, log, redact and escalate; fail-open vs fail-closed |
| 02 | [AI / LLM guardrails](02-ai-llm-guardrails.md) | Input, retrieval and output guardrails, and the product landscape (Bedrock Guardrails, Azure Prompt Shields, Model Armor, NeMo, Llama Guard…) |
| 03 | [Agent and tool guardrails](03-agent-and-tool-guardrails.md) | Least privilege, human approval thresholds, sandboxing, egress, budgets, MCP allowlists |
| 04 | [AI coding assistant guardrails](04-ai-coding-assistant-guardrails.md) | Kiro steering rules and hooks, Copilot instructions, rules-file hygiene, reviewing AI commits |
| 05 | [Pipeline guardrails](05-pipeline-guardrails.md) | PR gates, branch protection, policy as code, suppression governance, AI release gates |
| 06 | [Cloud and data guardrails](06-cloud-and-data-guardrails.md) | SCPs/RCPs, Control Tower, Azure Policy, GCP Org Policy, AI-service restrictions, DLP and residency |
| 07 | **[Which guardrail when](07-which-guardrail-when.md)** | **The decision guide:** use case × guardrail matrix, risk tiers, the minimum set per tier; what twelve enterprise controls protect and cost, fallback paths with guardrail parity, citations as a checked control |
| 08 | [Rules catalog](08-rules-catalog.md) | Every rule (GR-IN, GR-RAG, GR-OUT, GR-AGT, GR-CODE, GR-PIPE, GR-CLD, GR-DATA, GR-OPS) with mode per tier, owner and mappings |
| 09 | [Roles, RACI and operating model](09-roles-raci-and-operating-model.md) | Who defines, implements, approves, operates and responds; exceptions; rollout from shadow to warn to block; metrics; the eight-stage request pipeline with an owner and a log record per stage |
| 10 | [The AI guardrails stack](10-ai-guardrails-stack.md) | The popular "4 layers, 16 controls" view (input, tool, output, policy), each control mapped to rule IDs, tools and labs, plus what that view leaves out |
| 11 | [Agent autonomy levels](11-agent-autonomy-levels.md) | The 9-level autonomy ladder (chat assistant to autonomous agent): what the AI decides at each level, the attack surface and controls each level adds, declared vs actual autonomy, and the least autonomy principle |

**In a hurry?** Read [07 Which guardrail when](07-which-guardrail-when.md) first, then look up the rule IDs it names in the [catalog](08-rules-catalog.md).

## Hands-on

| Lab | What you do |
|---|---|
| [guardrail-selector](labs/guardrail-selector/) | Feed in an app profile (audience, data, tools, autonomy, regulation). It scores the risk tier, picks the required rules and modes from the catalog, assigns owners, and writes a guardrail policy with a "why" for each rule. |
| [guardrails-stack](labs/guardrails-stack/) | Run all 16 stack controls on one agent's request path. Every attack succeeds with the guards off. With them on, each is blocked by its own layer, and switching off one layer at a time shows the defence in depth. Includes a central policy decision point, a hash-chained audit log and a compliance report. |
| [guardrail-policy-engine](labs/guardrail-policy-engine/) | Run events from every layer through a policy. See shadow, warn and block rollout, fail-open vs fail-closed, exceptions that expire, separation-of-duties checks, a tamper-evident audit log and metrics. |
| [guardrail-budget](labs/guardrail-budget/) | Price twelve enterprise controls in latency, money, false blocks and staff time for three fake workloads. Pick the cheapest set that meets a risk target, see the cost-vs-risk trade-off and the binding constraint, and check that every fallback route has the same guardrails as the primary. |

Run them: `python -m pytest guardrails`. They are offline, using only the Python standard library.

**Related labs elsewhere in the repo:** [NeMo-style rails and a Llama-Guard-style classifier](../brightix-course/m05-guardrails-defenses-and-governance/labs/rails-and-safety-classifier/), the [AI gateway](../09-enterprise-architecture/06-secure-llm-ai-gateway.md), the [AI fix loop with FixGuard](../06-ai-devsecops/ai-assisted-remediation/README.md), and the [red-team scorecard](../cheat-sheets/labs/red-team-scorecard/) for testing your guardrails.

## Templates

Copy these into your own projects: [guardrail-policy.json](templates/guardrail-policy.json), [exception-request.md](templates/exception-request.md), [guardrail-change-request.md](templates/guardrail-change-request.md), [rollout-checklist.md](templates/rollout-checklist.md), [raci.csv](templates/raci.csv).

> Product names and features change quickly. Pages mark them "verify at source". Treat products as examples, not endorsements.
