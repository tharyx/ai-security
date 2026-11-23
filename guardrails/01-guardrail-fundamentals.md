# 01. Guardrail Fundamentals

> [Handbook home](README.md) · **01 Fundamentals** · Next: [02 AI/LLM guardrails](02-ai-llm-guardrails.md)
>
> **You will learn:** what a guardrail is, the main kinds, where they sit from the developer laptop to the SOC, the five modes, fail-open vs fail-closed, how to budget latency and cost, and why no single guardrail is a security boundary.

## In one minute

- A **guardrail** is an automatic check at a fixed point in a system. It has a defined decision (allow / block / warn / redact / escalate), a log entry, an owner and an exception process. If any of those is missing, you have a hope, not a guardrail.
- Guardrails are **preventive** (stop it before), **detective** (spot it after), **corrective** (fix or contain it) or **proactive** (check a planned change before it is made).
- **Hard** guardrails are deterministic and enforced outside the model: IAM, an allowlist, a schema check, branch protection. **Soft** guardrails are probabilistic or advisory: a system prompt, an ML classifier, a steering file. You need both, but only hard ones can carry a "must never happen" rule.
- Guardrails live in **layers**: laptop and AI IDE → pipeline → cloud platform → AI gateway → app input / retrieval / output → agent tools → SOC. Each layer stops what the others miss.
- Choose the **mode** and the **failure behaviour** deliberately. Start new rules in log (shadow) mode, then warn, then block. High-impact paths fail closed.
- Every guardrail costs **latency, money and false positives**. Put cheap deterministic checks first and spend the model-based checks where the risk is.

**DBA analogy.** You already run guardrails. A `CHECK` constraint or a trigger is a preventive guardrail on a table. `GRANT`/roles are least privilege. Database Vault realms and Data Redaction are hard guardrails the application cannot bypass. Unified Auditing / Audit Vault is the detective layer. The change advisory board (CAB) is the exception process. This handbook applies the same thinking to AI systems.

---

## 1. What counts as a guardrail

A useful guardrail has seven parts. Use this as a design checklist for every rule in the [rules catalog](08-rules-catalog.md).

| Part | Question | Example (PII in a chatbot answer) |
|---|---|---|
| **Point** | Where in the flow does it run? | After the model, before the reply reaches the user |
| **Check** | What does it test? | Indian PAN, Aadhaar-shaped numbers, emails, phone numbers |
| **Decision** | What outcomes are possible? | pass / redact / block |
| **Action** | What happens on a hit? | Replace with `[REDACTED-PAN]`, add a note to the reply |
| **Log** | What evidence is kept? | Rule ID, entity type, count, request ID. Not the PII itself |
| **Owner** | Who tunes it and answers for it? | AI/ML Engineer implements; Data Owner / DPO defines the entities |
| **Exception** | How is it bypassed, by whom, until when? | Ticket, approver who is not the requester, expiry date |

The rule IDs in this handbook use one prefix per layer: `GR-IN`, `GR-RAG`, `GR-OUT`, `GR-AGT`, `GR-CODE`, `GR-PIPE`, `GR-CLD`, `GR-DATA`, `GR-OPS`. The full list, with default modes per risk tier, is in [08-rules-catalog.md](08-rules-catalog.md). Who defines, approves and operates each one is in [09-roles-raci-and-operating-model.md](09-roles-raci-and-operating-model.md).

## 2. Control types: preventive, detective, corrective, proactive

| Type | When it acts | AI example | Cloud / pipeline example | DBA analogy |
|---|---|---|---|---|
| **Preventive** | Before the bad thing happens | Prompt-injection classifier blocks the request; tool allowlist refuses `delete_user` | SCP denies `bedrock:InvokeModel` on unapproved models; branch protection blocks merge | `CHECK` constraint, `REVOKE` |
| **Detective** | After, by watching | SOC alert when guardrail blocks spike for one user; daily scan of chat logs for leaked secrets | AWS Config rule flags a public AI endpoint; CSPM finding | Audit trail review, Audit Vault alert |
| **Corrective** | After, to fix or contain | Kill switch disables an agent's write tools; revoke the agent's token | Auto-remediation sets `publicNetworkAccess = Disabled`; Azure Policy `Modify` | Flashback, restore from backup |
| **Proactive** | Before a change is deployed | Release gate fails a model whose red-team attack success rate is above 5% | Checkov / Conftest on the Terraform plan; Control Tower proactive controls (CloudFormation hooks) | Reviewing the DDL script before the CAB approves it |

Rule of thumb: **prevent what is irreversible** (data leaving, money moving, resources deleted), **detect what is ambiguous** (odd usage, policy drift), and **make every preventive control also produce a detective signal** (its log).

## 3. Hard vs soft guardrails

| | Hard guardrail | Soft guardrail |
|---|---|---|
| **How it decides** | Deterministic code or platform policy | A model's judgement (classifier, LLM-as-judge) or text the model is asked to follow |
| **Can the attacker talk it out of it?** | No. It does not read instructions | Sometimes. It reads attacker text too |
| **Examples** | IAM / SCP, tool allowlist, JSON schema validation, regex DLP for secrets, egress allowlist, CODEOWNERS, approval service | System prompt, Kiro steering file, Copilot instructions, Llama Guard, Prompt Shields, Bedrock prompt-attack filter |
| **Error profile** | Exact but narrow: misses what it was not written for | Broad but fuzzy: false positives and misses, drifts with model versions |
| **Good for** | "Must never happen": payments without approval, data to an unapproved region, writes to `main` | "Usually shouldn't happen": harmful content, off-topic chat, likely injection |
| **Test it with** | Unit tests, policy tests (`opa test`, `conftest verify`) | Labelled eval sets: miss rate and false-positive rate, re-run on every model or threshold change |

**The core principle: guardrails are not a security boundary on their own.** A classifier that catches 99% of injections still lets 1 in 100 through, and attackers retry. So design as if every soft guardrail will be bypassed sometimes, and make sure the **blast radius** is limited by hard controls: least-privilege tools, ACL-filtered retrieval, approvals bound to the exact action, no secrets in the model's context. The [rails lab](../brightix-course/m05-guardrails-defenses-and-governance/labs/rails-and-safety-classifier/README.md) shows this honestly: the semantic firewall catches every encoded variant, but a novel paraphrase still gets through until the red-team finding is added.

## 4. Where guardrails sit: the layer map

![Guardrail layers from the developer laptop to the SOC](../images/gr-layer-map.svg)

| # | Layer | What it protects | Typical guardrails | Prefix | Lesson |
|---|---|---|---|---|---|
| 1 | Developer laptop / AI IDE | Source code, secrets, the repo | Kiro steering and hooks, Copilot instructions, MCP allowlist, trusted commands, pre-commit secret scan | `GR-CODE` | [04](04-ai-coding-assistant-guardrails.md) |
| 2 | CI/CD pipeline | What gets merged and released | Required checks (Checkov, SAST, secrets), CODEOWNERS, signed commits, policy as code, FixGuard, AI release gate | `GR-PIPE` | [05](05-pipeline-guardrails.md) |
| 3 | Cloud platform | Accounts, regions, AI services | SCP / RCP, Control Tower, AWS Config, Azure Policy, GCP Org Policy, private endpoints, CMK | `GR-CLD` | [06](06-cloud-and-data-guardrails.md) |
| 4 | Data | Personal and confidential data | Classification labels, DLP, masking, retention, residency | `GR-DATA` | [06](06-cloud-and-data-guardrails.md) |
| 5 | AI gateway | Every model call in the company | AuthN, rate and token budgets, model routing by data class, input/output DLP hooks, audit log | `GR-OPS`, `GR-IN`, `GR-OUT` | [02](02-ai-llm-guardrails.md), [gateway lesson](../09-enterprise-architecture/06-secure-llm-ai-gateway.md) |
| 6 | App: input | The prompt before the model | Injection/jailbreak classifier, PII redaction, denied topics, length limits, normalisation | `GR-IN` | [02](02-ai-llm-guardrails.md) |
| 7 | App: retrieval | RAG chunks before they enter the prompt | ACL pre-filter, source allowlist, poisoned-chunk screening, citation requirement | `GR-RAG` | [02](02-ai-llm-guardrails.md) |
| 8 | App: output | The answer before a user or system uses it | Safety classifier, PII/secret DLP, grounding check, schema validation, HTML/URL sanitisation | `GR-OUT` | [02](02-ai-llm-guardrails.md) |
| 9 | Agent tools | Actions in the real world | Least privilege, allowlists, argument validation, approvals, sandbox, egress allowlist, budgets | `GR-AGT` | [03](03-agent-and-tool-guardrails.md) |
| 10 | SOC / operations | Detection and response | Guardrail event logging, alerting on block spikes and `guard-error`, kill switch, incident playbooks | `GR-OPS` | [09](09-roles-raci-and-operating-model.md) |

Layers 1–4 are mostly **build-time and platform** controls: they make a dangerous deployment impossible or visible. Layers 5–9 are **run-time** controls on each request. Layer 10 watches all of them.

## 5. Modes: block, warn, log, redact, escalate

| Mode | What happens | Use it when | Watch out for |
|---|---|---|---|
| **Block** | Request or action is refused; user gets a safe message | High confidence and high impact: secret in output, tool outside allowlist, unapproved model | False positives hurt users; needs a fast exception path |
| **Warn** | Allowed, but the user or developer sees a warning (and it is logged) | Medium confidence; developer-facing checks; during rollout | Warning fatigue; people click through |
| **Log** (shadow / monitor) | Allowed silently; event recorded | New rules (measure before enforcing); low-risk signals; tuning | A log nobody reads is not a control. Route to the SOC or a dashboard |
| **Redact** (mask / transform) | The risky part is removed or replaced and the rest goes through | PII in prompts or answers; secrets in logs | Over-redaction breaks answers; keep a reversible token only if policy allows |
| **Escalate** | Paused until a human (or a second system) decides | Irreversible or high-value actions; ambiguous cases in Tier 3 | Approval fatigue; approvals not bound to the exact action |

**Rollout rule (shadow → warn → block).** A new rule runs in **log** mode for a defined shadow period (for example two weeks of real traffic) while you measure hit rate and false positives. Then **warn**, then **block**. Skipping the shadow period is the fastest way to get a guardrail switched off by an angry business owner. The lifecycle and who approves each step are in [09-roles-raci-and-operating-model.md](09-roles-raci-and-operating-model.md).

## 6. Fail-open vs fail-closed

What happens when the guardrail itself is **down, slow, or returns garbage**?

| Choice | Behaviour | Pick it for | Example |
|---|---|---|---|
| **Fail-closed** | No verdict = block (or escalate) | Tools with side effects, sensitive or regulated data, customer-facing high-risk content, anything Tier 3 | Payment agent: approval service unreachable → no payment |
| **Fail-open** | No verdict = allow, and log loudly | Low-risk internal chat where availability matters more, and the risk is written down and accepted | Internal IT FAQ bot: topic classifier timeout → answer anyway, alert on the error rate |
| **Degrade** | Fall back to a safer mode | Many real systems | Classifier down → disable tools and retrieval, answer from static FAQ only |

Three rules that always apply:

1. **A slow guardrail is a failed guardrail.** Set a timeout and a latency budget, and decide what a timeout means.
2. **Parse the verdict strictly.** A classifier that answers in prose, or with an unknown category, has failed. Treat it as "no verdict".
3. **Alert on `guard-error` rate** in either mode. A fail-open guardrail with no alert is an open door nobody knows about.

## 7. Latency and cost budget

Every request pays for every guardrail on the happy path, not only attacks.

| Check kind | Typical added latency (order of magnitude, measure your own) | Cost driver |
|---|---|---|
| Regex, allowlist, schema, length limit | Sub-millisecond to a few ms | CPU, negligible |
| Small classifier (tens of millions of parameters, e.g. Prompt Guard class) | Roughly 5–50 ms on CPU/GPU | Hosting |
| Guard LLM (1B–12B parameter class, e.g. Llama Guard) | Roughly 50–500 ms | GPU hosting or per-call price |
| Managed guardrail API (Bedrock Guardrails, Content Safety, Model Armor) | Tens to hundreds of ms plus a network hop | Per text unit / per call, check pricing |
| LLM-as-judge (grounding, policy) with a large model | Hundreds of ms to seconds | Tokens: can double the cost of a request |
| Human approval | Minutes to hours | People's time; approval fatigue |

How to stay inside the budget:

- **Order:** cheap deterministic checks first, so attacks short-circuit before the expensive ones run.
- **Parallelise** independent checks (input classifier and PII redaction can run at the same time).
- **Tier the spend:** a Tier 1 FAQ bot does not need an LLM-as-judge on every answer; a Tier 3 HR assistant might.
- **Cache** verdicts for repeated inputs (scoped per tenant, never across tenants).
- **Stream with care:** if you stream the answer, the output guardrail must check chunks or hold back the last part, or you leak before you block.

## 8. Defense in depth: one attack, many layers

The same attack is usually seen by more than one layer. That is the point.

| Attack | Laptop / pipeline | Cloud | Gateway / input | Retrieval | Output | Tools | SOC |
|---|---|---|---|---|---|---|---|
| Indirect prompt injection in a shared document | | | Injection classifier on the document | Chunk screening drops it | Output DLP stops the exfil link | Allowlist refuses `send_email` to outsiders | Alert on blocks for one doc |
| Leaking HR salaries through RAG | | Private endpoint, logging on | | ACL pre-filter (the real fix) | PII/DLP on output | | Alert on many denied retrievals |
| AI fix that suppresses a Checkov finding | Steering file says "no skips" (soft); FixGuard + CODEOWNERS block the merge (hard) | | | | | | Suppression-rate dashboard |
| Developer calls an unapproved model | | SCP denies the model ARN | Gateway routing refuses | | | | Config / CloudTrail finding |

## 9. Guardrail kinds at a glance

Every page in this handbook uses the same two tables: **when to use** a guardrail, and **how to run** it.

**When to use**

| Guardrail kind | What it stops | Use when (triggers) | Not needed / overkill when |
|---|---|---|---|
| System prompt / instructions | Off-topic or careless behaviour by an honest user | Always, as the first layer of intent | Never enough alone for anything you'd call a "must" |
| Deterministic filter (regex, allowlist, schema, length) | Known-bad patterns: secrets, malformed JSON, oversize prompts, unknown tools | Always where the pattern is known | Fuzzy meaning (toxicity, intent): it will miss paraphrases |
| ML classifier (Prompt Guard, Llama Guard, Content Safety) | Likely injection, jailbreak, harmful content | User-supplied or untrusted text reaches a model; public users | Fixed, trusted inputs (a batch job over your own templates) |
| LLM-as-judge (grounding, policy compliance) | Hallucination, subtle policy breaks | High-stakes answers (HR, finance, medical, legal); regulated use | Low-stakes chat where a wrong answer is cheap |
| Policy engine (OPA, Cedar, custom ABAC) | Actions outside policy: wrong user, wrong data class, wrong tool | Agents with tools; multi-tenant data; anything with "who may do what" | Pure text Q&A with no data access |
| Platform / org policy (SCP, Azure Policy, Org Policy) | Unapproved services, models, regions, public endpoints | Any AI workload in a cloud account | Never overkill at org level; keep them simple |
| Human approval (HITL) | Irreversible or high-value actions | Money, external email, deletes, production changes | Read-only or easily reversed actions: you'll train people to click "yes" |
| Monitoring and alerting | Slow attacks, abuse, guardrail failure | Always | Never; but a log nobody reads is not monitoring |

**How to run it**

| Guardrail kind | Typical mode | Fail default | Latency / cost | Typical products (examples, verify) | Owner role | Prefix |
|---|---|---|---|---|---|---|
| System prompt / instructions | n/a (guidance) | n/a | Tokens only | Any model | AI/ML Engineer | `GR-IN` |
| Deterministic filter | Block / redact | Closed | ~0 | Code, Presidio recognisers, JSON Schema, gateway policies | AI/ML Engineer | `GR-IN`, `GR-OUT` |
| ML classifier | Block (warn in rollout) | Closed for Tier 2–3; open + alert for Tier 1 | Low–medium | Llama Prompt Guard 2, Llama Guard 4, Azure Prompt Shields, Bedrock Guardrails, Model Armor | AI/ML Engineer; tuned with Application Security | `GR-IN`, `GR-OUT` |
| LLM-as-judge | Warn / escalate / block | Closed for Tier 3 | High | Bedrock contextual grounding, Azure groundedness detection, Granite Guardian, custom judge | AI/ML Engineer | `GR-OUT`, `GR-RAG` |
| Policy engine | Block / escalate | Closed | Low | OPA, Cedar / Amazon Verified Permissions, custom | Platform / DevOps Engineer; rules by Security Architect | `GR-AGT` |
| Platform / org policy | Block (deny) or audit | Closed (it's the platform) | ~0 | AWS SCP/RCP, Control Tower, Azure Policy, GCP Org Policy | Cloud Security Engineer | `GR-CLD` |
| Human approval | Escalate | Closed | Minutes+ | Approval service, ticketing, chat-ops card | AI Product Owner defines thresholds | `GR-AGT` |
| Monitoring and alerting | Log + alert | n/a | Storage | SIEM (Sentinel, Splunk), CloudTrail, gateway logs | SOC Analyst | `GR-OPS` |

---

## 10. Scenario: the guardrail nobody could see

**Situation.** A team ships an internal "policy Q&A" bot. They add a prompt-injection classifier in **block** mode on day one, with a 300 ms timeout and **fail-open** on timeout "so users are never stuck". Nobody routes the guardrail events anywhere.

**What happened.**
- Week 1: the classifier blocks 4% of real questions (anything containing "ignore" or "override", common in policy wording). Users complain; the product owner asks for it to be removed.
- Week 3: under load, the classifier times out on 30% of requests. Because it fails open and nothing alerts, the bot runs with no injection check for most of the afternoon. Nobody knows.

**What a guardrail design would have done.**

| Gap | Fix | Prefix |
|---|---|---|
| Block on day one, no data | Two weeks in log mode, measure false positives on real traffic, tune the threshold, then warn, then block | Rollout in [09](09-roles-raci-and-operating-model.md) |
| Fail-open with no alert | Fail-open is acceptable for this Tier 1 bot only with an alert on `guard-error` / timeout rate and a written risk acceptance | `GR-OPS` |
| No logs | Every decision logged with rule ID, mode, score and request ID; dashboard for the SOC | `GR-OPS` |
| Classifier as the only control | The bot has no tools and reads only public policy docs, so the blast radius is small. That is the real control | `GR-AGT`, `GR-RAG` |

---

## 11. Interview questions

<details><summary><b>Q1. What is a guardrail, and how is it different from a system prompt?</b></summary>

A guardrail is an automatic check at a defined point in the flow, with a defined decision (block, warn, log, redact, escalate), a log entry, an owner and an exception process. A system prompt is an instruction to the model. It is useful guidance, but the model can ignore it and an attacker can override it, so it is a soft control. A real guardrail is enforced by something the model cannot talk its way past, or at least is measured and logged like one.
</details>

<details><summary><b>Q2. Explain preventive, detective, corrective and proactive controls with an AI example of each.</b></summary>

Preventive: an SCP that denies invoking unapproved Bedrock models, or a tool allowlist. Detective: a SOC alert when one user triggers many guardrail blocks, or AWS Config flagging a public AI endpoint. Corrective: a kill switch that removes an agent's write tools, or Azure Policy `Modify` that disables public network access. Proactive: a release gate that fails a model with a red-team attack success rate above the threshold, or Checkov on the Terraform plan before deployment.
</details>

<details><summary><b>Q3. When do you choose fail-open over fail-closed?</b></summary>

Fail closed by default for anything with side effects, sensitive or regulated data, or Tier 3 risk: an outage then hurts availability, not confidentiality. Fail open only for low-risk use where availability matters more, with a written risk acceptance by the owner and an alert on the guardrail error rate. A middle option is to degrade: when the guard is down, turn off tools and retrieval and answer from a safe static source. Timeouts count as failures.
</details>

<details><summary><b>Q4. Why do people say "guardrails are not a security boundary"?</b></summary>

Most AI guardrails are probabilistic classifiers that read attacker-controlled text. They have a miss rate, attackers can retry and paraphrase, and the classifier itself can be attacked. So you design for the bypass: least-privilege tools, ACL-filtered retrieval, approvals bound to exact actions, no secrets in context, egress allowlists. Those hard controls limit what a successful injection can do. The soft guardrail reduces how often it happens and gives the SOC a signal.
</details>

<details><summary><b>Q5. How do you keep guardrails from making the application slow and expensive?</b></summary>

Run cheap deterministic checks first so attacks short-circuit, run independent checks in parallel, use small classifiers instead of large judges where possible, cache verdicts within a tenant, and spend LLM-as-judge checks only on high-risk tiers or high-stakes answers. Set a latency budget with timeouts and a defined timeout behaviour, and measure p95 latency and cost on benign traffic, because every user pays for every guardrail.
</details>

---

## References

- OWASP Top 10 for LLM Applications and Top 10 for Agentic Applications: https://genai.owasp.org/ · repo name mapping: [OWASP LLM 2023 vs 2026](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md)
- NIST AI RMF 1.0 and NIST AI 600-1 (Generative AI Profile): https://www.nist.gov/itl/ai-risk-management-framework
- MITRE ATLAS: https://atlas.mitre.org/
- AWS Control Tower control behaviours (preventive, detective, proactive): https://docs.aws.amazon.com/controltower/ (verify at source)
- Repo labs: [Rails engine, Llama-Guard-style classifier, semantic firewall](../brightix-course/m05-guardrails-defenses-and-governance/labs/rails-and-safety-classifier/README.md) · [CAISP guard-io](../caisp-course/ch4-ai-attacks-and-defenses-devops/labs/guard-io/README.md) · [CAASE guardrail model](../caase-course/ch2-agent-reasoning-goals-and-prompt-boundaries/labs/05-guardrail-model/)
- Repo lessons: [Secure LLM / AI gateway](../09-enterprise-architecture/06-secure-llm-ai-gateway.md) · [AI roles, policies and operating model](../07-ai-governance/02-roles-policies-and-operating-model.md) · [AI risk management](../07-ai-governance/03-ai-risk-management.md)

---

> [Handbook home](README.md) · **01 Fundamentals** · Next: [02 AI/LLM guardrails](02-ai-llm-guardrails.md)
