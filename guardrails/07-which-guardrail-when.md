# 07. Which Guardrail, When: the Decision Guide

> [Handbook home](README.md) · Previous: [06 Cloud and data guardrails](06-cloud-and-data-guardrails.md) · **07 Which guardrail when** · Next: [08 Rules catalog](08-rules-catalog.md)
>
> **Use this page when** someone asks "we want to build X with AI, which guardrails do we need?". It gives you a decision tree, a risk tier, a minimum guardrail set per tier, and a matrix of use cases × guardrails with required / recommended / optional, mode and owner.
>
> **See also:** the [AI security decision tree by asset](../cheat-sheets/07-ai-security-decision-tree-by-asset.md) starts from the asset (data, models, agents, users) instead of the use case; use both and take the union.

## In one minute

1. **Every AI use case gets the baseline:** cloud floor (approved models, regions, private endpoints, logging), gateway authentication and budgets, length limits, secret DLP, output sanitisation, PR gate, data classification, guardrail logging to the SOC.
2. **Answer seven questions** (the decision tree). Each "yes" adds a guardrail set and may raise the **risk tier**. The highest tier triggered wins.
3. **Tier 1 (low)** internal, no sensitive data, no actions. **Tier 2 (medium)** customer-facing, confidential data, untrusted content, read-only tools or code changes. **Tier 3 (high)** actions with side effects that are hard to undo, money, external communication, regulated use or decisions about people.
4. **Look up your use case in the matrix** (section 4) for required, recommended and optional guardrails, their mode and their owner.
5. **Roll out safely:** log (shadow) → warn → block; fail closed for Tier 3 and data paths; every exception has an approver who is not the requester and an expiry date.

The rules behind each prefix are in [08 Rules catalog](08-rules-catalog.md); who approves what is in [09 Roles, RACI and operating model](09-roles-raci-and-operating-model.md).

---

## 1. Start here: the 30-minute checklist

| # | Step | Output | Who |
|---|---|---|---|
| 1 | Write the use case in one line: **who** uses it, **what data** it reads, **what actions** it can take, **where** the output goes | One-line use case | AI Product Owner |
| 2 | Run the decision tree (section 2) | Risk tier + list of "yes" answers | AI Product Owner with Security Architect |
| 3 | Copy the **tier minimum set** (section 3) | Baseline guardrail list | Security Architect |
| 4 | Add the matrix entries for your use case (section 4) | Full guardrail list with mode and owner | Security Architect, AI/ML Engineer |
| 5 | For each guardrail write: mode, fail-open or fail-closed, owner, rule prefix, log destination | A per-application guardrail policy (see the policy template described in the [handbook home](README.md)) | AI/ML Engineer, Platform / DevOps Engineer |
| 6 | Plan the rollout: shadow period length, metrics (false positives, misses, latency), switch dates to warn and block | Rollout plan | Application Security / Security Champion |
| 7 | Wire the logs and alerts: block spikes, `guard-error` / timeout rate, approvals, exceptions | SOC use cases | SOC Analyst |
| 8 | Test before launch: eval and red-team suites against the release-gate thresholds | Release gate evidence | Application Security / Security Champion |
| 9 | Record exceptions with expiry; set the review cadence (quarterly for Tier 3) | Exception register entries | Risk Owner / CISO (approver) |
| 10 | Get sign-off at the right level for the tier | Approval record | Tier 1: AI Product Owner · Tier 2: + Security Architect · Tier 3: AI Governance Board |

---

## 2. The decision tree

![Decision tree: seven questions that add guardrails and set the risk tier](../images/gr-decision-tree.svg)

Start with the **baseline** (always). Then ask each question; every "yes" adds guardrails. The tier is the **highest** one any answer triggers.

| # | Question | If yes, add | Tier at least |
|---|---|---|---|
| 0 | (Always) | **Baseline:** cloud floor (`GR-CLD`), gateway authN + rate/token budgets + length limits (`GR-OPS`, `GR-IN`), secret DLP + output sanitisation (`GR-OUT`), data classification (`GR-DATA`), PR gate (`GR-PIPE`), guardrail logging to the SOC (`GR-OPS`) | 1 |
| 1 | Can it **take actions** with side effects (write, send, pay, delete, deploy, commit)? | Tool allowlist, argument validation, least privilege, budgets, on-behalf-of identity (`GR-AGT`). If irreversible, external or involving money: HITL approval bound to the action, sandbox + egress allowlist, kill switch | 2 (reversible, internal) / **3** (irreversible, external, money) |
| 2 | Does it make or support **decisions about people**, or is it **regulated** (EU AI Act high-risk, India DPDP personal data at scale, children's data, financial or health advice)? | Human oversight (escalate), grounding check, DPIA / impact assessment, transparency notice, record keeping, residency, two approvers for block-mode changes (`GR-OPS`, `GR-DATA`, `GR-OUT`) | **3** |
| 3 | Does it read data that **not every user may see** (HR, finance, legal, other customers' data)? | ACL pre-filter retrieval (`GR-RAG`), output PII/DLP (`GR-OUT`), classification labels + routing by data class (`GR-DATA`), CMK for Restricted data (`GR-CLD`) | 2 (3 if Restricted / special category) |
| 4 | Does it read **untrusted content** (web pages, emails, tickets, uploads, third-party documents, MCP tool output)? | Injection screening on that content (`GR-IN`, `GR-RAG`), session taint → approval for side effects (`GR-AGT`), strict output sanitisation (`GR-OUT`) | 2 |
| 5 | Is it used by **customers or the public**? | Input injection/jailbreak classifier in block mode, denied topics, output safety classifier, per-user rate limits, fail closed (`GR-IN`, `GR-OUT`, `GR-OPS`) | 2 |
| 6 | Does it **write code or IaC** in your repositories? | Steering / instructions, hooks, MCP allowlist, trusted commands (`GR-CODE`); FixGuard rules, CODEOWNERS on rules files, hidden-Unicode scan (`GR-PIPE`) | 2 |
| 7 | Does it **train or fine-tune** a model? | Dataset provenance and approval, PII scrub, poisoning screening, consent / lawful basis, model release gate (`GR-DATA`, `GR-PIPE`) | 2 (3 if personal data) |

**Then:** take the tier minimum set (section 3) plus everything added above, and roll it out log → warn → block.

---

## 3. Risk tiers and the minimum guardrail set

| | **Tier 1: low** | **Tier 2: medium** | **Tier 3: high** |
|---|---|---|---|
| **Typical use** | Internal Q&A over all-staff docs; drafting help; no tools | Customer-facing chatbot; RAG over confidential docs; batch summaries of untrusted content; coding assistant; read-only tools | Agent with write tools, payments or external email; regulated use; decisions about people; training on personal data |
| **Data** | Public / Internal | Confidential, some personal data | Restricted, personal data at scale, special categories |
| **Actions** | None, or read-only on public data | Read-only tools; reversible internal writes | Irreversible, external, financial |
| **Minimum guardrails** | Baseline only (question 0) | Baseline + injection/jailbreak classifier (block) + PII redaction + ACL pre-filter (if any non-public data) + output safety classifier + grounding (warn) + schema validation + tool allowlist and budgets (if tools) + AI release gate | Tier 2 + HITL approvals bound to the action + sandbox and egress allowlist + on-behalf-of identity + memory write guards + grounding (escalate/block) + kill switch + DPIA / impact assessment + human oversight + continuous monitoring |
| **Default mode for soft guardrails** | Log / warn | Block after shadow period | Block (escalate where a human decision is needed) |
| **Fail default** | Fail-open allowed **with alert and written risk acceptance** | Fail closed on data and tool paths; open + alert for topic filters | Fail closed everywhere; degrade to "no tools, static answers" |
| **Red-team / eval** | Smoke eval before launch; yearly | Full suite each major release; release gate thresholds | Before every release + continuous; external test yearly |
| **Approves the use case** | AI Product Owner | AI Product Owner + Security Architect | AI Governance Board |
| **Approves exceptions** (full rules in [09](09-roles-raci-and-operating-model.md)) | The rule's approver role; max 90 days | The rule's approver role, + Risk Owner / CISO for high or critical rules; max 60 days | The rule's approver role + Risk Owner / CISO (or + AI Governance Board when the CISO is the approver role); max 30 days; hard + critical rules can't be waived |
| **Review cadence** | Yearly | Half-yearly | Quarterly |

**Tier rule:** the highest tier any criterion triggers wins. A Tier 1 bot that gains one write tool is a Tier 2 or 3 system the day the tool ships.

**SOC agent exception (any tier):** an AI SOC agent's report is acted on directly (close, escalate, contain), so its grounding check is a **hard fail**, not "warn", and evidence it reads is **revealed, not stripped** (GR-IN-002 evidence mode). See [02 §4](02-ai-llm-guardrails.md#4-output-guardrails-gr-out) and [02 §2](02-ai-llm-guardrails.md#2-input-guardrails-gr-in).

---

## 4. The matrix: use case × guardrail

**Use cases**

| Code | Use case | Typical tier |
|---|---|---|
| **U1** | Internal Q&A chatbot (all-staff documents, no tools) | 1 |
| **U2** | Customer-facing chatbot | 2 (3 if it takes actions such as refunds) |
| **U3** | RAG over confidential / HR / financial documents | 2–3 |
| **U4** | Agent with write tools / payments / email | 3 |
| **U5** | AI coding assistant in the repo (Kiro, Copilot) | 2 |
| **U6** | Batch summarisation of untrusted content (emails, tickets) | 2 (3 if summaries trigger actions) |
| **U7** | Regulated use (EU AI Act high-risk, India DPDP personal data) | 3 |
| **U8** | Model training / fine-tuning pipeline | 2–3 |

**Legend:** **R** = required · **Rec** = recommended · **Opt** = optional · — = not applicable. Mode after the dot: **B** block · **W** warn · **L** log · **X** redact · **E** escalate. Example: `R·B` = required, block mode. Mode is the target state after the shadow period.

| # | Guardrail | Prefix | U1 | U2 | U3 | U4 | U5 | U6 | U7 | U8 | Owner |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Gateway authN + rate / token budgets | `GR-OPS` | R·B | R·B | R·B | R·B | Rec·B | R·B | R·B | Opt·B | Platform / DevOps Engineer |
| 2 | Length limits + Unicode / encoding normalisation | `GR-IN` | R·B | R·B | R·B | R·B | — | R·B | R·B | — | AI/ML Engineer |
| 3 | Injection / jailbreak classifier on user input | `GR-IN` | Rec·W | R·B | R·B | R·B | — | Rec·L | R·B | — | AI/ML Engineer |
| 4 | Injection screening of untrusted content (docs, emails, tool output) | `GR-IN`, `GR-RAG` | Opt·L | Rec·B | R·B | R·E | Rec·W | R·B | R·B | — | AI/ML Engineer |
| 5 | PII redaction in prompts | `GR-IN`, `GR-DATA` | Rec·X | R·X | Rec·X | Rec·X | Rec·B | R·X | R·X | R·X | AI/ML Engineer (entities: Data Owner / DPO) |
| 6 | Denied topics / scope (dialog rails) | `GR-IN` | Opt·W | R·B | Rec·B | Rec·B | — | Opt·L | R·B | — | AI Product Owner |
| 7 | ACL pre-filter on retrieval | `GR-RAG` | Rec·B | R·B | R·B | R·B | — | Rec·B | R·B | — | AI/ML Engineer (ACLs: Data Owner / DPO) |
| 8 | Source allowlist + citation requirement | `GR-RAG` | Rec·W | R·B | R·W | Rec·B | — | Opt·L | R·B | — | AI/ML Engineer |
| 9 | Output safety classifier | `GR-OUT` | Rec·W | R·B | Rec·B | Rec·B | — | Opt·L | R·B | — | AI/ML Engineer |
| 10 | Output PII / secret DLP | `GR-OUT` | R·X | R·X | R·X | R·B | R·B | R·X | R·X | Rec·B | AI/ML Engineer |
| 11 | Grounding / hallucination check | `GR-OUT` | Opt·L | Rec·W | R·W | Rec·E | — | Rec·W | R·E | — | AI/ML Engineer |
| 12 | Schema / JSON validation | `GR-OUT` | — | Rec·B | Opt·B | R·B | — | R·B | R·B | — | AI/ML Engineer |
| 13 | URL / Markdown / HTML sanitisation | `GR-OUT` | R·X | R·X | R·X | R·X | — | R·X | R·X | — | AI/ML Engineer |
| 14 | Tool allowlist + argument validation + least privilege | `GR-AGT` | — | Rec·B | Rec·B | R·B | R·B | Rec·B | R·B | — | AI/ML Engineer (policy: Security Architect) |
| 15 | HITL approval bound to the action | `GR-AGT` | — | Rec·E | — | R·E | R·E | Rec·E | R·E | R·E | AI Product Owner (thresholds) |
| 16 | Sandbox + egress allowlist | `GR-AGT` | — | Opt·B | — | R·B | R·B | Rec·B | Rec·B | R·B | Platform / DevOps Engineer |
| 17 | Budgets: steps, tool calls, cost, time | `GR-AGT`, `GR-OPS` | Rec·B | R·B | Rec·B | R·B | R·B | R·B | R·B | Rec·B | AI/ML Engineer |
| 18 | On-behalf-of identity for tool calls | `GR-AGT` | — | Rec·B | R·B | R·B | Rec·B | — | R·B | — | Platform / DevOps Engineer |
| 19 | Memory write guards | `GR-AGT` | — | Rec·B | Opt·B | R·B | Opt·W | — | R·B | — | AI/ML Engineer |
| 20 | Steering / instructions, hooks, MCP allowlist, trusted commands | `GR-CODE` | — | — | — | Rec·B | R·B | — | — | — | Application Security / Security Champion |
| 21 | PR gate: required checks, CODEOWNERS, signed commits, FixGuard, suppression governance | `GR-PIPE` | R·B | R·B | R·B | R·B | R·B | R·B | R·B | R·B | Platform / DevOps Engineer |
| 22 | AI release gate: evals, red-team thresholds, guardrail config present | `GR-PIPE` | Rec·W | R·B | R·B | R·B | — | Rec·B | R·B | R·B | Application Security / Security Champion |
| 23 | Cloud floor: model and region allowlist, private endpoints, CMK, logging on | `GR-CLD` | R·B | R·B | R·B | R·B | Rec·B | R·B | R·B | R·B | Cloud Security Engineer |
| 24 | Data classification + routing by class + residency | `GR-DATA` | R·B | R·B | R·B | R·B | R·B | R·B | R·B | R·B | Data Owner / DPO |
| 25 | Retention and deletion (prompts, logs, vectors, datasets) | `GR-DATA` | R | R | R | R | Rec | R | R | R | Data Owner / DPO |
| 26 | Training data provenance, PII scrub, poisoning screening, lawful basis | `GR-DATA`, `GR-PIPE` | — | — | — | — | — | — | R·B | R·B | Data Owner / DPO + AI/ML Engineer |
| 27 | Guardrail event logging, SOC alerts, kill switch | `GR-OPS` | R·L | R·L | R·L | R·L | R·L | R·L | R·L | R·L | SOC Analyst (alerts); Platform / DevOps Engineer (pipeline) |
| 28 | Regulatory set: DPIA / impact assessment, transparency notice, human oversight, record keeping | `GR-OPS`, `GR-DATA` | — | Rec | Rec | Rec | — | Opt | R | Rec | Legal & Compliance |

Notes on the matrix:
- **U5** rows 1 and 23 are "Rec" because the assistant is usually a vendor service. The cloud-floor equivalent is an **approved tool list, enterprise tenancy, SSO and content exclusion**.
- **U4** row 4 is "escalate" rather than "block": a tainted session can still work, but side-effecting tools then need approval.
- **U8** row 15: humans approve the **dataset** and the **model release**, not each training step.
- Where the cell says `R` with no mode (rows 25, 28), the guardrail is a process or a configuration, not a per-request decision.

### 4.1 Use-case notes: the one thing teams forget

| Use case | Tier | Most-forgotten guardrail | Why it matters |
|---|---|---|---|
| U1 Internal Q&A | 1 | Logging + data classification check on the corpus | Corpora grow; one HR file in the all-staff share turns a Tier 1 bot into a leak |
| U2 Customer chatbot | 2 | Output sanitisation and per-user rate limits | Markdown image exfiltration and scraping / denial of wallet |
| U3 Confidential RAG | 2–3 | ACL **pre**-filter with fail-closed on missing ACLs | Post-filtering leaks through counts, summaries and timing |
| U4 Write-tool agent | 3 | Approval **bound to the exact action** + deny-before-approve | Otherwise approvers rubber-stamp, or the agent swaps arguments after approval |
| U5 Coding assistant | 2 | CODEOWNERS + hidden-Unicode scan on rules files | The steering file is the attack surface (Rules File Backdoor) |
| U6 Batch summaries | 2 | Injection screening + "no tools at all" | Every email is attacker-written; a summariser with tools is an agent |
| U7 Regulated | 3 | Human oversight that is real (trained reviewer, time to review, ability to override) + record keeping | Regulators look for evidence, not a checkbox |
| U8 Training pipeline | 2–3 | Dataset approval record and lawful basis | You cannot "un-train" personal data cheaply |

---

## 5. Guardrail cheat sheet: what it stops, when you can skip it

| Guardrail | Stops | Skip / overkill when | Fail default | Latency | Detail |
|---|---|---|---|---|---|
| Length limits + normalisation | Floods, encoded bypasses | Never skip | Closed | ~0 | [02](02-ai-llm-guardrails.md) |
| Injection / jailbreak classifier | Direct and indirect prompt injection | Inputs are fixed templates you control | Closed (Tier 2–3) | Low | [02](02-ai-llm-guardrails.md) |
| PII redaction | Personal data to external models and logs | In-tenancy approved model, protected logs (use log mode) | Closed if external model | Low | [02](02-ai-llm-guardrails.md) |
| Denied topics | Off-scope advice, brand risk | General-purpose internal assistant | Open + alert (Tier 1) | Low–medium | [02](02-ai-llm-guardrails.md) |
| ACL pre-filter | Users reading what they may not | All content is truly all-staff or public | Closed | ~0 | [02](02-ai-llm-guardrails.md) |
| Chunk screening + source allowlist | Poisoned documents | Small trusted authors, reviewed ingestion | Closed with tools | Low (at ingestion) | [02](02-ai-llm-guardrails.md) |
| Output safety classifier | Harmful content | Output is a label or number, never free text | Closed (public) | Medium | [02](02-ai-llm-guardrails.md) |
| Output PII / secret DLP | Leaks from context, memory, training | Never skip secret scanning | Closed | Low | [02](02-ai-llm-guardrails.md) |
| Grounding check | Hallucinated facts people act on | Brainstorming; human edits every output | Closed (Tier 3) | High | [02](02-ai-llm-guardrails.md) |
| Schema validation | Malformed / injected structured output | Free text read only by humans | Closed | ~0 | [02](02-ai-llm-guardrails.md) |
| Sanitisation | Exfiltration via links / images, XSS | Plain-text channel that never renders | Closed | ~0 | [02](02-ai-llm-guardrails.md) |
| Tool allowlist + argument validation | Wrong tool, malicious arguments | No tools | Closed | ~0 | [03](03-agent-and-tool-guardrails.md) |
| HITL approval | Irreversible actions on an attacker's instruction | Reversible, low-value actions (fatigue) | Closed | Minutes | [03](03-agent-and-tool-guardrails.md) |
| Sandbox + egress allowlist | Code execution and exfiltration | No code execution, no network | Closed | Low–medium | [03](03-agent-and-tool-guardrails.md) |
| Budgets | Loops, denial of wallet | Never skip | Closed | ~0 | [03](03-agent-and-tool-guardrails.md) |
| Memory write guards | Persistent poisoning | Stateless | Closed | Low | [03](03-agent-and-tool-guardrails.md) |
| Steering, hooks, MCP allowlist, trusted commands | Wrong AI fixes, unsafe commands, rogue servers | No AI in the repo | Hooks open; allowlists closed | Seconds | [04](04-ai-coding-assistant-guardrails.md) |
| PR gate + FixGuard + suppression governance | Insecure merges; green-by-cheating | Never skip for deployable code | Closed | Minutes | [05](05-pipeline-guardrails.md) |
| AI release gate | Regressions in safety after model / prompt / config change | Tier 1 (smoke eval instead) | Closed | Minutes–hours | [05](05-pipeline-guardrails.md) |
| Cloud floor (SCP / Policy / Org Policy) | Unapproved models, regions, public endpoints, no logs | Never skip | Closed | ~0 | [06](06-cloud-and-data-guardrails.md) |
| Data classification, routing, residency, retention | Wrong data to wrong model / place / time | Never skip | Closed | ~0 | [06](06-cloud-and-data-guardrails.md) |
| Logging, SOC alerts, kill switch | Silent failure, slow attacks | Never skip | n/a | Storage | [09](09-roles-raci-and-operating-model.md) |

---

## 6. Common mistakes

| Mistake | What goes wrong | Do this instead |
|---|---|---|
| **Relying only on the system prompt** ("never reveal salaries", "always ask before paying") | The model ignores it or an injection overrides it; there is no evidence it ran | Keep the prompt, but enforce "musts" with hard controls: ACL pre-filter, tool policy, approval service |
| **Guardrails without logging** | Nobody knows hit rates, false positives or outages; the SOC is blind; no audit evidence | Log every decision (rule ID, mode, score, request ID, no raw PII); alert on block spikes and `guard-error` |
| **Block mode on day one, no shadow period** | False positives anger users; the owner disables the guardrail; trust is lost | Shadow (log) for a defined period on real traffic, tune, then warn, then block |
| **No exception expiry** | "Temporary" waivers live forever; risk silently accumulates | Every exception has a ticket, owner, compensating control and expiry; CI fails after expiry |
| **Same person writes and approves** (rules, exceptions, AI fixes) | No independent check; one mistake or one compromised account is enough | Requester ≠ approver; CODEOWNERS; two approvers for Tier 3 block-mode changes |
| Fail-open with no alert | The guardrail is off and nobody knows | Alert on error and timeout rate; written risk acceptance for fail-open |
| Input guardrails only | Leaks from retrieved context and memory pass straight out | Classify both sides; output DLP and sanitisation are mandatory |
| RAG permissions applied after retrieval | Leaks through counts, scores, summaries | ACL pre-filter; no ACL = not retrievable |
| Approval prompts for everything | Approval fatigue; people click "yes" | Deny the clearly bad, allow the clearly safe, approve only real decisions |
| Treating the soft guardrail as the boundary | One bypass and the agent has full power | Least privilege and blast-radius limits behind every classifier |
| No re-test after a model, prompt or guardrail-version change | Safety regresses silently | Release gate on every such change |
| Proactive cloud controls that only cover CloudFormation while teams use Terraform | False sense of coverage | Checkov / Conftest in the pipeline as the proactive layer |

---

## 7. Scenario: applying the guide to a real request

**Request from Finance:** "We want an assistant that reads incoming vendor invoice emails, summarises them for the AP team, and later (phase 2) schedules payments in the ERP."

**Phase 1: summaries only**

| Question | Answer | Effect |
|---|---|---|
| 1 Actions? | No (summaries only) | — |
| 2 Regulated / decisions about people? | No | — |
| 3 Data not every user may see? | Yes: vendor bank details, amounts | ACL pre-filter (AP team only), output DLP, classification `Confidential` → Tier 2 |
| 4 Untrusted content? | **Yes: every email is attacker-writable** | Injection screening on emails, output sanitisation, **no tools** → Tier 2 |
| 5 Customers / public? | No | — |
| 6 Code? | No | — |
| 7 Training? | No | — |

Result: **Tier 2.** Required (from the matrix row U6 plus tier minimums): injection screening on email content (block / drop), PII and bank-detail redaction in summaries, sanitisation, schema validation of the summary JSON, budgets, release gate, cloud floor, classification and retention (emails and summaries deleted after the AP retention period), logging. Owner of the use case: AI Product Owner in Finance; approval: AI Product Owner + Security Architect.

**Phase 2: schedule payments**

Question 1 becomes "yes, irreversible, money" → **Tier 3**. Add: tool allowlist (`schedule_payment` only, no `create_vendor`, no `change_bank_details`), argument validation (vendor must exist in the master, amount must match the PO within tolerance), on-behalf-of identity of the AP clerk, HITL approval bound to the exact payment with requester ≠ approver, two approvers above the limit, **deny** any payment where the email changed bank details (a classic invoice fraud pattern), sandbox and egress allowlist, kill switch, quarterly review, AI Governance Board approval, and block-mode changes with two approvers.

---

## 8. Interview questions

<details><summary><b>Q1. A team asks which guardrails they need for a new AI feature. How do you answer?</b></summary>

I ask four things: who uses it, what data it reads, what actions it can take, and where the output goes. Then I run a short decision tree: actions with side effects, regulated use or decisions about people, data not every user may see, untrusted content, public users, code changes, training. Each yes adds a guardrail set and may raise the risk tier; the highest tier wins. I start from the tier's minimum set, add the use-case specifics, assign a mode, fail behaviour and owner to each, and roll it out from log to warn to block.
</details>

<details><summary><b>Q2. What makes a use case Tier 3?</b></summary>

Any of: actions that are irreversible, external or involve money (payments, external email, deletes, production changes); regulated use such as EU AI Act high-risk categories or large-scale personal data under India's DPDP; decisions about people (hiring, credit, benefits); restricted or special-category data; or training on personal data. Tier 3 means fail-closed guardrails, approvals bound to actions, sandboxing, on-behalf-of identity, a DPIA, quarterly review and AI Governance Board approval.
</details>

<details><summary><b>Q3. Why is batch summarisation of emails not "low risk" even though no user is typing prompts?</b></summary>

Because every email is written by someone outside your control, so it is the most direct form of indirect prompt injection. The summary can carry exfiltration links or misleading content to staff who trust it, and if the summariser has tools it is effectively an agent driven by attackers. So it needs injection screening on the content, output sanitisation and DLP, and ideally no tools at all, with any downstream action going through approval.
</details>

<details><summary><b>Q4. What are the most common guardrail mistakes you have seen or would look for?</b></summary>

Relying only on the system prompt for things that must never happen; guardrails with no logging, so nobody sees false positives or outages; block mode on day one without a shadow period, so the business turns it off; exceptions without expiry; the same person writing and approving rules or exceptions; fail-open without alerts; checking input but not output; and applying RAG permissions after retrieval instead of before.
</details>

<details><summary><b>Q5. How do you roll out a new guardrail without breaking the product?</b></summary>

Run it in log (shadow) mode on real traffic for a defined period and measure hit rate, false-positive rate, misses from red-team tests and latency. Tune the threshold, then switch to warn so users and developers see it, then block. Each step has a named approver who did not write the rule, and Tier 3 block-mode changes need two approvers. Keep alerts on the guardrail's error rate and a fast, expiring exception path for genuine false positives.
</details>

---

## References

- OWASP Top 10 for LLM Applications (2026 names in this repo) and Top 10 for Agentic Applications: https://genai.owasp.org/ · [OWASP LLM 2023 vs 2026 mapping](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md)
- NIST AI RMF 1.0 (Govern, Map, Measure, Manage) and NIST AI 600-1: https://www.nist.gov/itl/ai-risk-management-framework
- ISO/IEC 42001:2023 AI management systems · EU AI Act (high-risk obligations from 2 Dec 2027 / 2 Aug 2028 after the Omnibus, verify) · India DPDP Act 2023 and Rules 2025 (verify)
- Repo: [AI risk management](../07-ai-governance/03-ai-risk-management.md) · [Model approval lifecycle and AI incidents](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md) · [EU AI Act](../08-ai-compliance/01-eu-ai-act.md) · [Privacy: GDPR and India DPDP](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md) · [Types of AI security cheat sheet](../cheat-sheets/01-types-of-ai-security.md) · [AI SOAR playbooks lab](../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/)
- This handbook: [01](01-guardrail-fundamentals.md) · [02](02-ai-llm-guardrails.md) · [03](03-agent-and-tool-guardrails.md) · [04](04-ai-coding-assistant-guardrails.md) · [05](05-pipeline-guardrails.md) · [06](06-cloud-and-data-guardrails.md) · [08 Rules catalog](08-rules-catalog.md) · [09 Roles, RACI and operating model](09-roles-raci-and-operating-model.md)

---

> [Handbook home](README.md) · Previous: [06 Cloud and data guardrails](06-cloud-and-data-guardrails.md) · **07 Which guardrail when** · Next: [08 Rules catalog](08-rules-catalog.md)
