# 10 · The AI Guardrails Stack: 4 Layers, 16 Controls

[← 09 Roles and RACI](09-roles-raci-and-operating-model.md) · [Handbook home](README.md) · [11 Agent autonomy levels →](11-agent-autonomy-levels.md)

## In one minute

A popular "AI Guardrails Stack" infographic organises guardrails into **four layers on the request path**:

- **Input**, before the model;
- **Tool**, during actions;
- **Output**, before the user;
- **Policy**, governing everything.

Each layer has four controls. This page maps all 16 controls to this handbook's **rule IDs**, the page that explains them, and a lab you can run. It also notes what the infographic leaves out and which tool names need care.

![The AI guardrails stack](../images/gr-guardrails-stack.svg)

**The request path:** user prompt → **input guardrails** → LLM / agent ⇄ **tool guardrails** ⇄ tools and APIs → **output guardrails** → response. The **policy layer** governs the whole path.

> **DBA analogy.** Input guardrails are like validating and binding user input before it reaches the SQL engine. Tool guardrails are grants and roles: the agent can only `EXECUTE` what it was granted. Output guardrails are like data redaction or masking on the result set. The policy layer is your central security policy, audit vault and compliance reports.

## The 16 controls

### Input: before the model

| Control | What it stops | Rule IDs | Typical tools (verify at source) | Learn | Practise |
|---|---|---|---|---|---|
| **Prompt injection detection** | Hidden instructions in prompts **and in retrieved documents** | GR-IN-001, GR-IN-007, GR-RAG-004 | Lakera Guard (now part of Check Point, 2025; verify), Azure Prompt Shields, Model Armor, Bedrock prompt-attack filter | [02 Input guardrails](02-ai-llm-guardrails.md#2-input-guardrails-gr-in) | [guardrails-stack](labs/guardrails-stack/), [semantic firewall](../brightix-course/m05-guardrails-defenses-and-governance/labs/rails-and-safety-classifier/) |
| **Jailbreak detection** | Role-play and encoding tricks that bypass rules | GR-IN-001, GR-IN-002 (normalise and decode first) | Llama Prompt Guard 2, Prompt Shields | [02](02-ai-llm-guardrails.md#2-input-guardrails-gr-in) | [guardrails-stack](labs/guardrails-stack/), [jailbreak lab](../02-llm-security/jailbreak/lab) |
| **PII redaction** | Emails, phones and IDs reaching the model, its provider or the logs | GR-IN-003 | Microsoft Presidio, Bedrock sensitive-information filter, Model Armor / Sensitive Data Protection | [02](02-ai-llm-guardrails.md#2-input-guardrails-gr-in), [06 Data](06-cloud-and-data-guardrails.md) | [guardrails-stack](labs/guardrails-stack/), [training-data hygiene](../cheat-sheets/labs/training-data-hygiene/) |
| **Topic and scope filter** | Off-topic or disallowed requests (e.g. legal or medical advice from a support bot) | GR-IN-004 | NeMo Guardrails, Bedrock denied topics | [02](02-ai-llm-guardrails.md#2-input-guardrails-gr-in) | [guardrails-stack](labs/guardrails-stack/), [rails engine](../brightix-course/m05-guardrails-defenses-and-governance/labs/rails-and-safety-classifier/) |

### Tool: during actions

| Control | What it stops | Rule IDs | Typical tools | Learn | Practise |
|---|---|---|---|---|---|
| **Least-privilege access** | Agents calling tools or data they don't need | GR-AGT-001, GR-AGT-004 | OAuth scopes, short-lived tokens, workload identity, per-agent tool allowlists | [03 Agent and tool](03-agent-and-tool-guardrails.md) | [guardrails-stack](labs/guardrails-stack/), [permissions lab](../05-agent-security/permissions/lab) |
| **Argument validation** | Malformed, oversized or injected tool arguments | GR-AGT-003 | Pydantic, JSON Schema, a policy check on values | [03](03-agent-and-tool-guardrails.md) | [guardrails-stack](labs/guardrails-stack/) |
| **Sandboxed execution** | Generated code reading secrets or calling out | GR-AGT-005 | gVisor, Firecracker microVMs, no network by default, egress allowlist | [03](03-agent-and-tool-guardrails.md), [Sandboxing](../05-agent-security/sandboxing/README.md) | [guardrails-stack](labs/guardrails-stack/), [docker tool sandbox](../caase-course/ch3-agent-memory-context-and-tool-use/labs/05-docker-tool-sandbox) |
| **Human approval** | Payments, deletions and outbound emails done without sign-off | GR-AGT-002, GR-AGT-007 | LangGraph `interrupt`, approval workflows bound to the exact action | [03 Approval thresholds](03-agent-and-tool-guardrails.md#21-approval-thresholds-by-value-and-by-irreversibility) | [guardrails-stack](labs/guardrails-stack/), [HITL gate](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/hitl-approval-gate) |

### Output: before the user

| Control | What it stops | Rule IDs | Typical tools | Learn | Practise |
|---|---|---|---|---|---|
| **Content moderation** | Hate, violence, self-harm and other harmful content | GR-OUT-003 | Llama Guard 4, Azure AI Content Safety, Bedrock content filters | [02 Output guardrails](02-ai-llm-guardrails.md#4-output-guardrails-gr-out) | [guardrails-stack](labs/guardrails-stack/), [safety classifier](../brightix-course/m05-guardrails-defenses-and-governance/labs/rails-and-safety-classifier/) |
| **Grounding check** | Answers not supported by the retrieved sources (hallucination) | GR-RAG-005 | Bedrock contextual grounding check, Azure groundedness detection | [02](02-ai-llm-guardrails.md#4-output-guardrails-gr-out) | [guardrails-stack](labs/guardrails-stack/), [red-team scorecard](../cheat-sheets/labs/red-team-scorecard/) (fake citations) |
| **Leak prevention** | API keys, secrets, system prompt and personal data in replies | GR-OUT-002, GR-OUT-001 | DLP and secret scanners, canary tokens, Presidio | [02](02-ai-llm-guardrails.md#4-output-guardrails-gr-out) | [guardrails-stack](labs/guardrails-stack/), [response security](../03-rag-security/response-security/lab) |
| **Format validation** | Broken JSON that breaks downstream systems, unsafe HTML or Markdown | GR-OUT-006, GR-OUT-004 | Guardrails AI, JSON Schema, structured outputs | [02](02-ai-llm-guardrails.md#4-output-guardrails-gr-out) | [guardrails-stack](labs/guardrails-stack/) |

### Policy: across everything

| Control | What it does | Rule IDs | Typical tools | Learn | Practise |
|---|---|---|---|---|---|
| **Policy as code** | One central rulebook enforced for every agent and model | GR-PIPE-005 (IaC side); the policy decision point in the lab | Open Policy Agent (Rego), Cedar, gateway policies | [05 Pipeline](05-pipeline-guardrails.md), [08 Catalog](08-rules-catalog.md) | [guardrails-stack](labs/guardrails-stack/), [policy engine](labs/guardrail-policy-engine/) |
| **Audit logging** | Records every prompt, tool call and decision for review | GR-OPS-001 | Langfuse and other tracing, plus WORM storage or a SIEM | [01 Fundamentals](01-guardrail-fundamentals.md), [09 Operating model](09-roles-raci-and-operating-model.md) | [guardrails-stack](labs/guardrails-stack/), [AI SOAR playbooks](../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/) |
| **Red teaming** | Keeps attacking your own system to find weak spots | GR-PIPE-007 | garak, PyRIT, promptfoo | [Red teaming quick guide](../cheat-sheets/02-llm-red-teaming-quick-guide.md) | [red-team scorecard](../cheat-sheets/labs/red-team-scorecard/), [garak/PyRIT-style scanner](../brightix-course/m04-ai-red-teaming-and-automated-testing/labs/garak-pyrit-style-scanner/) |
| **Compliance mapping** | Maps controls to regulations and AI risk frameworks | Mappings on every catalog rule | EU AI Act, NIST AI RMF, ISO/IEC 42001, CSA AI Controls Matrix | [08 Catalog](08-rules-catalog.md), [EU AI Act](../08-ai-compliance/01-eu-ai-act.md) | [guardrails-stack](labs/guardrails-stack/) (compliance report) |

## What the infographic leaves out

The four layers are a good mental model, but a real deployment also needs:

| Missing piece | Why it matters | Where |
|---|---|---|
| **Retrieval layer** (ACL pre-filter, ingestion gate, classification labels) | Most enterprise leaks come from RAG returning documents the user should never see. No input or output filter fixes a missing ACL. | GR-RAG-001 to GR-RAG-003; [02 Retrieval](02-ai-llm-guardrails.md#3-retrieval-guardrails-gr-rag) |
| **Rate, cost and loop limits, plus a kill switch** | A cost-DoS or a runaway agent is stopped by budgets, not classifiers. | GR-OPS-002, GR-OPS-003, GR-OPS-005, GR-AGT-006 |
| **Egress allowlist and MCP server pinning** | Data leaves through tools and new servers, not only through the reply. | GR-AGT-005, GR-AGT-009 |
| **Fail mode** (open or closed) | A guard that times out and fails open is no guard. Tier 3 paths fail closed. | [01 Fundamentals](01-guardrail-fundamentals.md); [07 Tiers](07-which-guardrail-when.md) |
| **Build-time layers**: coding assistant, pipeline, cloud | Many AI incidents are misconfigured cloud endpoints or bad commits, not prompts. | [04](04-ai-coding-assistant-guardrails.md), [05](05-pipeline-guardrails.md), [06](06-cloud-and-data-guardrails.md) |
| **Owners and an exception process** | A control nobody owns gets switched off and stays off. | [09 Roles and RACI](09-roles-raci-and-operating-model.md), and the owner of each request stage in [09 §8.1](09-roles-raci-and-operating-model.md#81-the-eight-stage-request-pipeline-owners-and-logs) |
| **The price of each control** | Every control costs latency, money, false blocks and staff time; sixteen boxes on a slide is not a budget | [07 §5.1](07-which-guardrail-when.md#51-every-control-has-a-price-twelve-enterprise-controls), [guardrail-budget lab](labs/guardrail-budget/README.md) |
| **Fallback routes with the same guardrails** | An outage pushes traffic to a backup model that often has fewer guards | [07 §5.2](07-which-guardrail-when.md#52-fallback-paths-the-backup-route-needs-the-same-guardrails) |

## Corrections and cautions on the tool names (verify at source)

- **Lakera Guard:** Lakera was acquired by **Check Point** in 2025, so check the current product name and licensing.
- **Llama Prompt Guard:** use **Llama Prompt Guard 2**, the current family with smaller and larger variants. It is a classifier, so tune the thresholds on your own traffic.
- **Llama Guard:** **Llama Guard 4** is the latest. It returns `safe` or `unsafe` plus category codes.
- **Langfuse** is an observability and tracing tool. On its own it is **not a tamper-evident audit log**. Ship the events to WORM storage or your SIEM (GR-OPS-001 wants a tamper-evident trail).
- **EU AI Act** is a regulation, not a tool. Compliance mapping means recording which control satisfies which obligation, with evidence.
- **Bedrock Guardrails** has more than a grounding check. It also does content filters, denied topics, PII masking, prompt-attack detection and Automated Reasoning checks, and can run on any model through the `ApplyGuardrail` API.
- **The tools in each box are examples**, not the only choice. Azure AI Content Safety and Google Model Armor cover several boxes at once.

## Which controls are mandatory?

It depends on the risk tier and use case; see **[07 Which guardrail when](07-which-guardrail-when.md)**. In short:

- **Tier 1** (internal, low-risk Q&A): the input injection check in log mode, PII redaction, output leak prevention and audit logging.
- **Tier 2:** add topic scope, moderation, grounding (warn), format validation, least privilege and argument validation for any tools.
- **Tier 3** (write tools, money, personal data, regulated): **all 16**, plus the retrieval and operations pieces above. Human approval is bound to the exact action, the sandbox has no egress, and guards fail closed.

## Interview questions

<details><summary><b>Your input prompt-injection classifier has a 2% miss rate. Why isn't that a disaster?</b></summary>

Because of defence in depth. A missed injection still has to get past least privilege (the tool isn't allowed), argument validation, human approval for high-impact actions, the egress allowlist, and output leak prevention. Design so that no single soft control stands between an attacker and the impact.
</details>

<details><summary><b>Where should PII redaction run: input, output or both?</b></summary>

Both. On input, so personal data doesn't reach the model provider or logs it doesn't need to (GR-IN-003). On output, so the model doesn't reveal personal data from retrieved records to someone not entitled to it (GR-OUT-001). The real fix for "the user shouldn't see this record" is the retrieval ACL (GR-RAG-001).
</details>

<details><summary><b>What is the difference between moderation and grounding?</b></summary>

Moderation asks "is this content harmful?" Grounding asks "is this answer supported by the sources we retrieved?" A perfectly polite answer can be ungrounded, and a grounded answer can quote harmful content.
</details>

<details><summary><b>Why put policy in a central policy-as-code engine instead of in each agent?</b></summary>

One rulebook means consistent decisions, one place to review and version changes, testable policies, and an audit trail of who changed what. If rules are scattered in prompts and code, every agent drifts.
</details>

<details><summary><b>Is Langfuse enough for audit logging?</b></summary>

Not on its own. It gives traces for debugging and evaluation. For audit you also need tamper evidence (append-only or WORM storage, or hash chaining), retention rules, PII handling, and forwarding to the SIEM so the SOC can alert on guardrail events.
</details>

## References

- This handbook: [02 AI/LLM](02-ai-llm-guardrails.md) · [03 Agent and tool](03-agent-and-tool-guardrails.md) · [07 Which guardrail when](07-which-guardrail-when.md) · [08 Rules catalog](08-rules-catalog.md) · [09 Roles and RACI](09-roles-raci-and-operating-model.md)
- OWASP Top 10 for LLM Applications (2026 names in this repo; see [2023 ↔ 2026 mapping](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md)) and the OWASP Top 10 for Agentic Applications
- Product documentation for each tool named above (verify current features and names)

[← 09 Roles and RACI](09-roles-raci-and-operating-model.md) · [Handbook home](README.md) · [11 Agent autonomy levels →](11-agent-autonomy-levels.md)
