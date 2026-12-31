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
6. **Price what you pick** (section 5.1): every control costs latency, money, false blocks and staff time. Choose the cheapest set that meets the risk target, give the fallback route the same guardrails (5.2), and check citations instead of only showing them (5.3).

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

### 5.1 Every control has a price: twelve enterprise controls

Leadership decks often list twelve "must-have" enterprise AI controls and stop there. Each one protects against something specific, and each one costs something. You pay in four currencies: **latency** (on every request), **money** (licences, tokens, storage), **false blocks** (benign users stopped) and **people's time** (reviews, approvals, tuning). On top of that, some controls cost **availability** when they fail closed or are pulled. A guardrail design is the set that meets your risk target inside those budgets. "Turn everything on" is not a design.

| Control (rule IDs) | What it protects | What it costs | How you measure that it works | Cheapest acceptable version | When NOT to use it |
|---|---|---|---|---|---|
| **Grounding check** (GR-RAG-005) | Answers the sources do not support, when people act on them (OWASP LLM07:2026 Misinformation) | The highest runtime latency of the twelve when an LLM judges the answer (hundreds of ms to seconds). Judge tokens can double the cost of a request. Blocks good paraphrases and summaries | Labelled set of supported and unsupported answers: catch rate and false-block rate. Weekly sample review of production answers | Only on answers that state facts, numbers or policy, or only at Tier 3. A small entailment model or the provider's groundedness feature. Async sampling at Tier 1 | Brainstorming and drafting that a human rewrites and owns; answers with no sources (nothing to ground against) |
| **Citations with a claim-to-source check** (GR-RAG-005, GR-OUT-005) | Unverifiable answers, made-up sources, citation laundering. Gives users and auditors a way to check ([§5.3](#53-citations-as-a-control-claim-to-source-checking)) | Low latency if deterministic (ID membership, span match). Prompt tokens for chunk IDs, screen space, and false blocks when the model cites loosely | Share of factual sentences with a valid citation. Share of citations that point to a chunk retrieved for this request and visible to this user. Sampled support check | Require chunk IDs from the retrieved set and reject unknown IDs (membership), then sample the support check | No retrieval; output read only by code (validate the schema instead); citing would reveal a title the user must not know exists (fix the ACL first) |
| **PII redaction** (GR-IN-003, GR-OUT-001) | Personal data reaching the provider, the logs or the wrong user (LLM02:2026; India DPDP) | Tens of ms. False positives that break the task (a support reply needs the customer's name), entity lists the DPO must maintain, misses on local formats and languages | Precision and recall on a labelled sample that includes Indian name, phone and ID formats; canary values that must never appear in logs | Deterministic patterns for the high-risk identifiers (cards, government IDs, phone, email) plus redaction **in the logs** | The task needs the data and the model is approved for that class in your tenancy. Then protect access and logs; don't break the task |
| **Access control** (GR-RAG-001, GR-AGT-001, GR-AGT-004) | Users reading what they may not; agents acting beyond the user's rights (LLM02:2026, LLM03:2026 Excessive Agency) | Near-zero latency but a big one-time build: ACL sync from the source systems, on-behalf-of tokens. Fail-closed on a missing ACL gives "no answer" complaints | Cross-user canary documents in CI; share of chunks with ACL metadata; denied-retrieval logs | Security-trimmed search filter on group IDs, or one index per audience; no ACL = not retrievable | Truly public corpora. Even then, keep tenant isolation |
| **Audit logs** (GR-OPS-001, GR-OPS-004) | "Nobody can say what happened." Enables investigation, SOC detections and evidence (EU AI Act Art 12 record-keeping for high-risk systems) | SIEM ingestion and retention, often the largest running cost. Full-prompt logs become a personal-data store of their own | One request ID reconstructs the whole path; every decision has rule ID and model version; the hash chain verifies; a test event fires the SOC rule | Decisions and metadata (hashed user, rule, verdict, versions) to the SIEM. Full prompts only at Tier 3, short retention, restricted access | Never skip. Skip *full-text* prompt logging where you don't need it |
| **Offline evals and a release gate** (GR-PIPE-007) | Silent regressions after a model, prompt, retriever or guardrail change | Building and labelling the set (people), tokens per run, minutes to hours on each release | The gate fails a build with a seeded known regression; every past incident and red-team finding is a test case; pass-rate trend | 50-200 cases from real tickets plus every red-team finding, run on every change, deterministic checks first | Throwaway prototypes in a sandbox. Never for production |
| **Red teaming** (GR-PIPE-007) | The bypasses your evals did not think of | Expert days, the most expensive hours in the table. Tooling, triage, and cost or rate-limit hits if run against production | Attack success rate per release; share of findings turned into regression tests; time to fix | Automated scanner runs in CI, plus a focused manual exercise before a Tier 3 launch and yearly | Tier 1 with no tools and only public data: a smoke eval is enough. Nothing changed since the last test: re-run the regression suite instead |
| **Human approval bound to the action** (GR-AGT-002, GR-AGT-007) | Irreversible or high-value actions taken on injected or wrong instructions (LLM03:2026) | Minutes per approval × volume, usually the most expensive control at scale. Approval fatigue, latency for the user, out-of-hours cover | Approval rate (≈100 % approved means rubber-stamping), time to decide, rejections; a red-team test where an injected action reaches the approver with a visible diff | Deterministic rules auto-allow tiny reversible actions and auto-deny clearly bad ones; people only see the middle, with the exact action and arguments | Reversible, low-value actions, where fatigue is worse than the risk; no tools |
| **Rate limits and token quotas** (GR-OPS-002, GR-OPS-003) | Denial of wallet, scraping, extraction, floods (LLM06:2026 Unbounded Consumption) | ~0 ms. Legitimate power users and batch jobs hit the limit; tuning per tier | 429 rate per user; cost-per-user distribution; a test that trips the cost anomaly alert | Per-user and per-app token quotas at the gateway, plus a daily budget cap with an alert | Never skip. Give internal batch jobs their own, larger quota |
| **Model cards and version inventory** (GR-OPS-008) | Unknown or unapproved model versions; nobody wrote down the limits; no evidence for auditors | People's time only; no runtime cost | Every deployed model version is in the inventory (diff the inventory against the deployment list); the card changes when the version changes | One page per model and use: intended and out-of-scope use, eval results, known limits, owner, version, data. Generate what you can from the pipeline ([model cards lesson](../07-ai-governance/05-model-cards-data-documentation-and-transparency.md)) | Never in production. Keep it to one page at Tier 1 |
| **Fallback paths** (GR-OPS-005) | An outage that stops the business, or that becomes a leak through an unguarded backup route ([§5.2](#52-fallback-paths-the-backup-route-needs-the-same-guardrails)) | Standby capacity or a second provider, duplicated guardrail configuration, failover drills, evals on the fallback model | Failover drill with the same guardrail decisions on both routes; parity diff = 0; fallback eval within tolerance; time to fail over | A degrade-to-safe answer (static message, queue for a person). Then the same model in a second region, before a different model | When people can absorb the work during an outage and the business accepts it. The static safe answer is still your fallback |
| **Kill switch** (GR-OPS-005, GR-AGT-006) | A runaway agent, an active attack, a bad release (EU AI Act Art 14(4)(e) "stop" button; NIST AI RMF MANAGE 2.4) | Availability when you pull it; engineering for a clean stop (pending actions, partial state); a rota of who may pull it | Drill: time from decision to zero traffic, pending actions cancelled, who pulled it logged | A gateway feature flag that disables the tools or the whole app, plus a credential-revocation runbook | Never skip when there are tools. For a pure FAQ bot, disabling the route at the gateway is enough |

How to use the table:

1. **Price every control in all four currencies** before you argue about it. The latency or false-block budget usually breaks first, not the money budget.
2. **Pick the cheapest version that meets the target.** A deterministic check that does 80 % of the job inside the budget beats an LLM judge that breaks it.
3. **"When not to use it" is a written decision,** with numbers and an approver ([09 §4](09-roles-raci-and-operating-model.md#4-exception-process)), and it is reopened when the workload changes (a new tool, new data, new users).
4. **If nothing fits, cut exposure, not controls:** a lower refund cap, less data in the context, templated replies, fewer tools.

**Try it:** the [guardrail-budget lab](labs/guardrail-budget/README.md) turns this table into numbers for three fake workloads, picks the cheapest set that meets a risk target, and shows the trade-off. Its "How to check the numbers" section is the checklist for a vendor's or an AI's cost claims. The opposite question, cutting AI cost without dropping controls, is in [Cutting AI cost without cutting controls](../06-ai-devsecops/ai-cost-optimisation-security/README.md).

### 5.2 Fallback paths: the backup route needs the same guardrails

A fallback is what serves the request when the primary route fails: a timeout, `429` throttling, a regional outage, a tripped guardrail service. There are three kinds. Use them in this order:

| Order | Kind | Example | Main risk |
|---|---|---|---|
| 1 | **Same model, another deployment or region** | The same model version in a second approved region | Its guardrail configuration, filters and logging were set up separately and have drifted |
| 2 | **Different model or provider** | A smaller model, or another provider's endpoint | Different behaviour on the same prompt, different safety tuning, different data terms and region |
| 3 | **Degrade to a safe answer** | Static message, "your request is queued for a person", read-only mode, tools off | Users are unhappy, but nothing leaks and nothing irreversible happens |

The chain **always ends in kind 3**. "Everything is down" must never mean "send it to any model that answers".

**Parity rules: what the fallback must match**

| Must match | Why | How you check it |
|---|---|---|
| Same guardrails, same or stronger modes | Attackers and outages both push traffic to the fallback; a weaker route is the one they will use | Diff the guardrail configuration of both routes (not the diagram) |
| Data residency and data classes | A backup in another region can move personal data across borders (DPDP, GDPR, contracts) | For each data class the route accepts, the region is on the allowed list |
| Identity and access | The fallback must use the same on-behalf-of identity and ACL pre-filter | Cross-user canary test on the fallback route |
| Logging | Requests on the fallback must reach the same SIEM, with a `route` field | Decision count per request is the same on both routes |
| Evals ("consistency") | A different model answers differently. It must pass the app's eval suite within an agreed tolerance | Run the same suite on the fallback model; record the result |
| Provider-side settings | Some platforms attach safety settings per deployment. In Azure, for example, a content-filter configuration is created at resource level and then associated with deployments, so a deployment in a second resource has its own (learn.microsoft.com, checked Dec 2026) | Compare the filter and safety configuration of each deployment |
| Tested, owned, dated | An untested failover fails on the day you need it. An "emergency" route with no expiry becomes permanent | Drill dates; owner; expiry on every emergency route |

**Triggers.** Gateways usually fail over on errors or throttling. Example: Azure API Management can group backends into **priority-based pools** with a **circuit breaker** on each backend, and uses a lower-priority group only when the higher-priority backends have tripped. Its documentation also warns that Azure OpenAI backends can return `429` with a long `Retry-After`, which the circuit breaker should honour (learn.microsoft.com, checked Dec 2026; other gateways have similar fallback lists). The trigger is part of the control: decide which errors fail over, which fail closed (01 [§6](01-guardrail-fundamentals.md#6-fail-open-vs-fail-closed)) and which degrade.

**What the frameworks say.** For high-risk systems the EU AI Act says robustness may be achieved through technical redundancy, which may include backup or fail-safe plans (Art 15(4); check the consolidated text on EUR-Lex after the Digital Omnibus amendments). NIST AI RMF asks that systems can fail safely (MEASURE 2.6), and that there are mechanisms to supersede, disengage or deactivate a system that behaves outside its intended use (MANAGE 2.4).

**What the SOC sees.** Put a `route` field on every guardrail decision. Then alert on two things: traffic moving to a fallback route, and guardrail decisions per request dropping while traffic stays the same, which suggests the fallback is skipping guardrails. Illustrative KQL over a custom table (the table name is an example; use your own):

```kusto
AIGuardrailDecisions_CL
| where TimeGenerated > ago(1h)
| summarize requests = dcount(RequestId), decisions = count() by Route, bin(TimeGenerated, 5m)
| extend decisions_per_request = todouble(decisions) / requests
| order by TimeGenerated asc
```

**How to check someone's fallback design (a colleague's, a vendor's or an AI's):** ask for the guardrail configuration of each route and diff it; ask for the last failover drill and the decision logs from it; ask which data classes the fallback accepts and where it runs; ask for the fallback model's eval result; look for any route marked "emergency" and its expiry. The gateway lesson's [outage-weekend scenario](../09-enterprise-architecture/06-secure-llm-ai-gateway.md) shows what happens without this. The [guardrail-budget lab](labs/guardrail-budget/README.md) has a parity checker that runs every check above.

### 5.3 Citations as a control: claim-to-source checking

A citation is a **claim that can be checked**: "this sentence comes from that chunk". A citation that nobody checks is decoration. Worse, it makes a false answer look official ("citation laundering"). Treat citations as a control with five checks:

| Check | Question | How | Cost |
|---|---|---|---|
| **Membership** | Is the cited ID one of the chunks retrieved for *this* request? | Set lookup | ~0 ms; catches made-up sources |
| **Entitlement** | May *this* user open the cited document? | The same ACL as retrieval | ~0 ms; stops title and existence leaks |
| **Support** | Does the cited span actually support the sentence? | Span or quote match first; an entailment model or LLM judge for paraphrase | Low (match) to high (judge) |
| **Coverage** | Does every factual sentence (numbers, dates, policy, names) carry a citation? | Sentence split plus a simple "is this a factual claim" rule | Low |
| **Freshness** | Is the cited version still the current one? | Compare the document version or hash with the index | ~0 ms; catches stale policy |

How to build it so it can be checked:

1. Ask the model for **structured output**: a list of claims, each with chunk IDs (and a quoted span where you can). Free-text "[1]" markers are hard to validate.
2. Validate in code: membership and entitlement **block**; coverage and support start in **warn** and move to block after a shadow period ([09 §5](09-roles-raci-and-operating-model.md#5-rollout-lifecycle-shadow--warn--block)).
3. Show citations the user can click and open, so they can check the source themselves.
4. Log the claim → chunk mapping with the request ID, so an auditor or the SOC can reconstruct why the answer said what it said.

**Cheap first, expensive only where needed.** Membership, entitlement and freshness are deterministic and nearly free, so run them on every answer. Run the support check on a sample at Tier 1 and on every answer that states policy, money or decisions about people at Tier 3. That is why, in the budget lab, the support assistant picks citations over an LLM grounding judge: most of the protection, at a fraction of the latency and false blocks.

**For your SOC work:** the same control applies to an AI triage report. Every claim ("the user signed in from a new country", "the hash is known-bad") should cite the alert ID, the log rows or the query that produced it. Checking the AI's work then means re-running the cited query and comparing, not trusting the summary. That is the evidence-mode rule in the SOC agent exception above, and the pattern in [SOC copilot and threat hunting](../cybersecurity-track/15-ai-for-security-operations/05-soc-copilot-and-threat-hunting.md). The deeper attack-and-defence treatment, with a lab that launders a false claim through a real policy citation, is in [Response security §2.3](../03-rag-security/response-security/README.md#23-what-citation-validation-really-checks).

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

<details><summary><b>Q6. Leadership wants all twelve enterprise AI controls on every app. How do you respond?</b></summary>

Each control costs latency, money, false blocks and staff time, and some cost availability. So I price each one for the workload, set a risk target with the business, and pick the cheapest set that meets it inside the latency, cost and false-block budgets. Some controls do nothing for some apps: human approval with no tools, grounding with no retrieval. If no set meets the target, I don't drop controls quietly. I cut exposure (a lower refund cap, less data, templated replies) or get a written risk acceptance from the right approver.
</details>

<details><summary><b>Q7. What must a fallback model route have before you allow it?</b></summary>

The same guardrails in the same or stronger modes, the same identity and ACL filtering, logging to the same SIEM with a route field, a region allowed for every data class it accepts, an eval result within tolerance of the primary, a recent failover drill and an owner. Emergency routes have an expiry. The chain ends in a static safe answer, so an outage can never turn into "send it to any model that answers".
</details>

<details><summary><b>Q8. Why are citations a control and not just a UX feature?</b></summary>

Because a citation is a checkable claim. Membership (the ID was retrieved for this request), entitlement (the user may open it) and freshness are cheap, deterministic checks that block made-up sources and existence leaks. Support and coverage checks catch citation laundering and unsupported facts. Logged claim-to-chunk mappings give auditors and the SOC a way to reconstruct an answer. Shown but unchecked, citations make false answers look more official.
</details>

---

## References

- OWASP Top 10 for LLM Applications (2026 names in this repo) and Top 10 for Agentic Applications: https://genai.owasp.org/ · [OWASP LLM 2023 vs 2026 mapping](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md)
- NIST AI RMF 1.0 (Govern, Map, Measure, Manage) and NIST AI 600-1: https://www.nist.gov/itl/ai-risk-management-framework
- ISO/IEC 42001:2023 AI management systems · EU AI Act (high-risk obligations from 2 Dec 2027 / 2 Aug 2028 after the Omnibus, verify) · India DPDP Act 2023 and Rules 2025 (verify)
- For §5.1-5.3: Regulation (EU) 2024/1689 Art 12 (record-keeping), Art 14(4)(e) (stop button), Art 15(4) (technical redundancy, backup or fail-safe plans): https://eur-lex.europa.eu/eli/reg/2024/1689/oj · NIST AI RMF core, MEASURE 2.6 and MANAGE 2.4: https://airc.nist.gov/airmf-resources/airmf/5-sec-core/ · Azure API Management backends, pools and circuit breaker (an example of gateway failover): https://learn.microsoft.com/en-us/azure/api-management/backends · Azure content filter configurations associated per deployment (an example of per-deployment safety settings): https://learn.microsoft.com/en-us/azure/ai-foundry/openai/how-to/content-filters
- Repo: [AI risk management](../07-ai-governance/03-ai-risk-management.md) · [Model approval lifecycle and AI incidents](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md) · [EU AI Act](../08-ai-compliance/01-eu-ai-act.md) · [Privacy: GDPR and India DPDP](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md) · [Types of AI security cheat sheet](../cheat-sheets/01-types-of-ai-security.md) · [AI SOAR playbooks lab](../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/)
- This handbook: [01](01-guardrail-fundamentals.md) · [02](02-ai-llm-guardrails.md) · [03](03-agent-and-tool-guardrails.md) · [04](04-ai-coding-assistant-guardrails.md) · [05](05-pipeline-guardrails.md) · [06](06-cloud-and-data-guardrails.md) · [08 Rules catalog](08-rules-catalog.md) · [09 Roles, RACI and operating model](09-roles-raci-and-operating-model.md)

---

> [Handbook home](README.md) · Previous: [06 Cloud and data guardrails](06-cloud-and-data-guardrails.md) · **07 Which guardrail when** · Next: [08 Rules catalog](08-rules-catalog.md)
