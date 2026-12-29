# Cheat Sheet: How Enterprises Build AI (4 Phases, 18 Steps, a Security Gate on Each)

[← 07 AI security decision tree by asset](07-ai-security-decision-tree-by-asset.md) · [Cheat sheets home](README.md)

The model is one box. Getting an AI system ready for an enterprise means 17 other steps: a brief, a council review, the data and its owners, permission-aware retrieval, an identity for the agent, evals, human review, guardrails, a release pipeline, a gateway, monitoring, and a loop that turns live failures into tests. This sheet started from a widely shared infographic with four phases (**Plan, Build, Prove, Run**) and 18 numbered steps. It is rewritten in the repo's own words, and for **each step** it adds the **security gate** (what must be true before you move on), the **evidence artifact** that proves it, the **failure you get if you skip it**, the **owner role** (from [guardrails 09](../guardrails/09-roles-raci-and-operating-model.md#1-role-cards)), and the lessons in this repo that teach it. The **NEW** [ai-build-lifecycle](labs/ai-build-lifecycle/) lab checks a project's evidence against all 18 gates.

> **How to use it.** Revise from the diagram in section 1 and the four tables in section 2. In an interview, when someone says "we're in production", ask which gates have evidence. Name the **first blocking gate**: that is the phase the project is really in, whatever the slide says. Then check the three loops (section 3): a system with no live failures turned into tests has stopped learning.

![The enterprise AI build lifecycle: 4 phases, 18 steps, the security-critical gates, the steps a PoC skips, and the three feedback loops](../images/cs-ai-build-lifecycle.svg)

## In one minute

- **The model is step 03 of 18.** Choosing it is the one step every proof of concept (PoC) does. Most of the security work is in the other 17: whose data it is, what the user may see, what identity the agent runs as, what blocks unsafe output, what stops an untested change, and who notices when it breaks.
- **Every step has a gate, and the gate needs evidence.** "We did evals" is not a gate. "The latest eval run on this exact build passed the thresholds, and every earlier failure has a recorded fix" is a gate, and the dated eval report is the evidence.
- **The first blocking gate is the truth.** Walk the steps in order. The first gate without evidence is where the project really is. **You cannot be "in Run" with gaps in Prove**: a PoC that is serving staff without permission-aware retrieval (06) or guardrails (12) is a Build-phase project with users.
- **14 of the 18 gates are security-critical.** Skipping them leaves an attack path open or blinds you to one. A typical PoC skips 9 steps, and almost all of them are security-critical (section 1).
- **Three loops keep it safe after launch.** A failed eval goes back to the build (10 → 07). Live failures become tests (16 → 17 → 10). The business report starts the next brief (18 → 01). Each loop leaves **dated** evidence, so you can check it is running.
- **Three different questions, three sheets.** [Sheet 07](07-ai-security-decision-tree-by-asset.md): *which controls does this asset need?* This sheet: *in what order are they built and proven, and who signs each gate?* [Sheet 05](05-enterprise-ai-controls-ecosystem.md): *do we own a tool for each control?*

> **DBA analogy.** You shipped database changes this way for years. The change request is the brief (01). The change advisory board is the AI council (02). Only certified, patched releases go in (03, the model catalog). Each schema has an owner who approves who reads it (04). The data load validates and keeps the source tags (05). VPD makes sure each user sees only their rows (06). The PL/SQL package is versioned and reviewed (07). The application gets its own schema account with only the grants it needs, never `SYSTEM` (08). DB links and APIs to other systems get their own accounts (09). Test cycles and business UAT (10, 11), Database Vault realms (12), release scripts through the pipeline (13), a guaranteed restore point before the change (14), Resource Manager limits (15), OEM and AWR (16), every incident gets a regression check (17), and the monthly service review (18).

> **SOC analogy.** It is the detection-engineering lifecycle. A use-case request, a review board, data sources with owners, the rule written as code, tested against simulated attacks, peer-reviewed, deployed in stages, watched for noise, and every missed incident turned into a new test case. A detection that was never tested against a real miss is the same as an AI system with an empty step 17.

---

## 1. The model is one box

```text
 PLAN                         BUILD                        PROVE                        RUN
 01 use-case brief            05 clean, chunk, embed  *    10 evals  *                  14 staged release
 02 AI council  *  P          06 user-scoped fetch  *  P   11 expert review  P          15 AI gateway  *  P
 03 THE MODEL  *              07 prompts, memory  *        12 guardrails  *  P          16 monitoring  *
 04 data and owners  *  P     08 agent identity  *  P      13 CI/CD gate  *  P          17 failures -> tests  *  P
                              09 connect systems  *                                     18 report to business

 loops   10 -> 07         a failed eval goes back to the build: fix, then retest
         16 -> 17 -> 10   every live failure becomes an eval case that later runs include
         18 -> 01         the business report starts the next brief

 *  security-critical gate (14)     P  a typical PoC skips it (9)     THE MODEL  the one box every PoC builds
```

**Security-critical** means: skip this gate and an attack path stays open, or you lose the ability to see one. 14 of 18: 02 AI council review, 03 Model from the approved catalog, 04 Find the data and its owners, 05 Clean, chunk and embed, 06 Fetch only what the user may see, 07 Wire prompts, memory and steps, 08 Agent gets its own identity, 09 Connect business systems, 10 Evals, 12 Guardrails block unsafe output, 13 CI/CD tests every change, 15 AI gateway routes and caps spend, 16 Monitoring: quality, speed, cost, 17 Live failures become new tests. The other four (01 brief, 11 expert review, 14 staged release, 18 report) still have gates, but skipping them costs quality, speed or accountability before it costs security.

**What a typical PoC skips (9 steps)**, and what that costs when the PoC quietly becomes production:

- **02 AI council review**: The system never gets a risk tier, so nobody knows which guardrails are mandatory, and a high-risk use goes live as a 'pilot'.
- **04 Find the data and its owners**: Confidential or personal data reaches the index or a vendor because nobody asked whose it was, and deletion requests cannot be honoured.
- **06 Fetch only what the user may see**: An intern asks about pay and the bot quotes the salary sheet; 'only answer from allowed documents' in the system prompt does not stop it.
- **08 Agent gets its own identity**: The agent runs on a developer's token or a shared key with broad rights; one injection can use all of them, and the logs cannot say who did what.
- **11 Experts check hard cases**: The automated judge agrees with itself while experts would have failed the answers, and nobody checked the cases that matter most.
- **12 Guardrails block unsafe output**: The system prompt is the only defence: injected text, leaked personal data and unsafe output go straight to the user or the tool.
- **13 CI/CD tests every change**: A prompt tweak or a vendor model update goes live untested, because only code changes ran the pipeline.
- **15 AI gateway routes and caps spend**: A leaked key runs up a large bill, Restricted data is routed to an unapproved model, or a shared cache serves one user's answer to another.
- **17 Live failures become new tests**: The same failure returns after the next prompt or model change, and the eval set only tests what the team imagined.

The pattern: the PoC builds the happy path (brief, model, data, chunking, prompts, a connector, a demo eval, a deployment) and skips the steps that only matter **when someone else uses it**: who may see what, who the agent is, what blocks bad output, how a change is tested, how failures are learned from.

---

## 2. The 18 steps and their gates

**Legend.** **Gate** = what must be true before the project moves past this step. **Evidence** = the artifact a reviewer asks for. **If skipped** = the failure you get. **Owner** = the role that signs the gate (role names from [guardrails 09](../guardrails/09-roles-raci-and-operating-model.md#1-role-cards); RACI in [section 2 there](../guardrails/09-roles-raci-and-operating-model.md#2-raci-matrix)). Tool names are **examples** of the kind of product used at that step, not recommendations. The lab's [lifecycle.json](labs/ai-build-lifecycle/lifecycle.json) holds the same data, and a test keeps this page in sync with it.

### Plan: should we build it, with what, on whose data?

| ID | Step | Flags | Tool examples | Gate (true before you move on) | Evidence | If skipped | Owner | Learn |
|---|---|---|---|---|---|---|---|---|
| LC-01 | **Use-case brief** | - | Jira, Confluence | The brief names an accountable owner, the users, the data classes, any actions the AI may take, a success measure, and what happens when the AI is wrong. | A dated use-case brief (intake form) with the owner's name, linked from the AI register entry. | Nobody can say later what the system was approved to do, so a new data source or a write tool never triggers a review. | AI Product Owner | [Lifecycle gates: intake](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#21-lifecycle-governance-gates-from-idea-to-retirement); [The system card](../07-ai-governance/01-ai-inventory-and-system-register.md#23-the-system-card-the-facts-about-one-ai-system) |
| LC-02 | **AI council review** | critical · PoC skips | Credo AI, OneTrust | A recorded decision (approved, approved with conditions, or rejected), the risk tier, the conditions, an expiry, and an entry in the AI register. | Council minutes or a governance-tool record with the decision, tier, conditions and expiry, plus the register entry ID. | The system never gets a risk tier, so nobody knows which guardrails are mandatory, and a high-risk use goes live as a 'pilot'. | AI Governance Board | [Roles and the operating model](../07-ai-governance/02-roles-policies-and-operating-model.md#21-the-operating-model); [Risk tiers and the minimum guardrail set](../guardrails/07-which-guardrail-when.md#3-risk-tiers-and-the-minimum-guardrail-set); [The AI register](../07-ai-governance/01-ai-inventory-and-system-register.md#25-the-register-more-than-a-list) |
| LC-03 | **Model from the approved catalog** | **the model** · critical | Amazon Bedrock, Hugging Face, Microsoft Foundry | The model and version are on the approved catalog for this data class, region and tier, pinned by an immutable ID or digest, with the vendor's retention and training terms reviewed. | A model approval record with the model ID or digest, version, expiry and the vendor assessment. | The team uses whichever model is newest or cheapest; it changes under them, may keep prompts, or (open weights) loads an unsafe file. | Security Architect | [Model governance: approve versions, not names](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#22-model-governance-approve-versions-not-names); [Approved AI tools: allow, redirect or block](../07-ai-governance/README.md#approved-ai-tools-allow-redirect-or-block); [Decision tree: MODELS branch](07-ai-security-decision-tree-by-asset.md#models-who-runs-it) |
| LC-04 | **Find the data and its owners** | critical · PoC skips | Databricks, BigQuery, Snowflake | Every source has a named data owner who approved this AI use, a classification label and a lawful purpose; Restricted data has an explicit sign-off. | A data inventory entry per source: owner, classification, approval for AI use, retention and lineage. | Confidential or personal data reaches the index or a vendor because nobody asked whose it was, and deletion requests cannot be honoured. | Data Owner / DPO | [AI data governance policy](../07-ai-governance/policies/04-ai-data-governance-policy.md); [Classification propagation](../07-ai-governance/05-model-cards-data-documentation-and-transparency.md#23-classification-propagation-the-data-security-idea-to-remember); [Data guardrails (GR-DATA)](../guardrails/06-cloud-and-data-guardrails.md#6-data-guardrails-gr-data) |

What happens at each step: **01** The business team writes down the problem, who will use the AI, what data it needs, what it may do, and how success will be measured. **02** A cross-functional group checks the brief: is this use allowed, what risk tier is it, and which controls and approvals does that tier need? **03** The team picks a model that is already approved for this data class and region, and pins the exact version. **04** Locate the data the use case needs, its classification, its owner, and the lawful purpose for using it with AI.

### Build: can it only see and do what it should?

| ID | Step | Flags | Tool examples | Gate (true before you move on) | Evidence | If skipped | Owner | Learn |
|---|---|---|---|---|---|---|---|---|
| LC-05 | **Clean, chunk and embed** | critical | Pinecone, Weaviate, pgvector | Ingestion accepts approved sources only, quarantines hidden text and embedded instructions, and copies the source ACL and classification onto every chunk. | Ingestion pipeline config, a scan report showing a seeded hidden-text file quarantined, and a sample of labelled chunks. | A planted document steers answers for everyone, and chunks lose the access label that the next step needs. | AI/ML Engineer | [Document security: the ingestion pipeline](../03-rag-security/document-security/README.md#22-the-ingestion-pipeline-and-its-risks); [Chunking and data classification](../03-rag-security/document-security/README.md#24-chunking-strategies-and-data-classification); [Embeddings are sensitive derived data](../03-rag-security/vector-db-security/README.md#23-embeddings-are-sensitive-derived-data) |
| LC-06 | **Fetch only what the user may see** | critical · PoC skips | metadata filters in the vector store | The retriever puts the user's identity into the search filter (pre-filter), and a cross-user test shows user A cannot retrieve user B's document. | Retriever code or config with the identity filter, and a passing cross-user leak test. | An intern asks about pay and the bot quotes the salary sheet; 'only answer from allowed documents' in the system prompt does not stop it. | AI/ML Engineer | [Pre-filter vs post-filter](../03-rag-security/access-control/README.md#24-pre-filter-vs-post-filter); [Secure HR assistant (permission-aware retrieval)](../03-rag-security/secure-hr-assistant/README.md); [Who can write the ACL metadata?](../03-rag-security/vector-db-security/README.md#25-who-can-write-the-acl-metadata) |
| LC-07 | **Wire prompts, memory and steps** | critical | LlamaIndex, LangGraph, CrewAI | Prompts and agent config are in version control; untrusted content is passed as data, not instructions; memory is scoped per user and session; step and loop limits are set; no secrets in prompts. | The versioned prompt and agent config (step limits, memory scope), reviewed in a pull request. | One user's memory shows up in another's session, an injected document becomes an instruction, or the agent loops and spends with no stop. | AI/ML Engineer | [Anatomy of an agent loop](../05-agent-security/permissions/README.md#23-anatomy-of-an-agent-loop); [Memory poisoning and context isolation](../05-agent-security/permissions/README.md#29-memory-poisoning-and-context-isolation-week-19); [Prompt injection: defend it](../02-llm-security/prompt-injection/README.md#3-defend-it); [What autonomy level does it need?](../guardrails/11-agent-autonomy-levels.md#4-what-level-does-this-use-case-actually-need) |
| LC-08 | **Agent gets its own identity** | critical · PoC skips | Okta, Microsoft Entra ID | The agent has a unique identity (no shared service account, no personal token), least-privilege scopes, short-lived credentials and a named owner. | The identity record (owner, scopes, credential lifetime) and an access review showing no standing admin rights. | The agent runs on a developer's token or a shared key with broad rights; one injection can use all of them, and the logs cannot say who did what. | Cloud Security Engineer | [Per-agent identity vs shared service accounts](../05-agent-security/agent-identity/README.md#25-per-agent-and-per-session-identity-vs-shared-service-accounts); [Short-lived credentials](../05-agent-security/agent-identity/README.md#26-short-lived-credentials); [Delegation: the agent acts for someone](../09-enterprise-architecture/07-centralized-ai-iam-and-zero-trust.md#23-delegation-the-agent-acts-for-someone); [Decision tree: USERS branch](07-ai-security-decision-tree-by-asset.md#users-and-access-who-is-signing-in) |
| LC-09 | **Connect business systems** | critical | SAP, Salesforce, ServiceNow | Each tool is on an allowlist with a schema and validated arguments, uses its own scoped credential (no token passthrough), and every write tool is classed by value and reversibility. | The tool manifest or MCP server allowlist with pinned versions, the scopes per tool, and the list of write tools that need approval. | A connector with admin scope lets an injected instruction change records, or an MCP server forwards the user's token to a system that never checked it. | Security Architect | [Architect's MCP review checklist](../04-mcp-security/README.md#architects-mcp-review-checklist); [The token-passthrough anti-pattern](../04-mcp-security/authentication/README.md#24-the-token-passthrough-anti-pattern); [Least-privilege tool design](../05-agent-security/permissions/README.md#25-least-privilege-tool-design); [Reference architecture: six security services](../09-enterprise-architecture/01-enterprise-ai-reference-architecture.md#27-the-six-security-services-every-ai-application-needs) |

What happens at each step: **05** Prepare documents for retrieval: remove hidden text and junk, keep each chunk's source, owner and access label, then embed into a knowledge index. **06** Retrieval filters by the signed-in user's own permissions before the search, so the AI can only quote what that person could open. **07** Assemble the system prompt, memory, retrieval call and tool steps into an agent or workflow. **08** Register the agent as its own non-human identity with only the access it needs, acting on behalf of the user where it acts for them. **09** Connect the agent to systems of record (ERP, CRM, ticketing) through MCP servers or APIs, one tool at a time.

### Prove: have we shown it works and fails safely?

| ID | Step | Flags | Tool examples | Gate (true before you move on) | Evidence | If skipped | Owner | Learn |
|---|---|---|---|---|---|---|---|---|
| LC-10 | **Evals** | critical | Ragas, Promptfoo, DeepEval | The latest eval run on this build passes the agreed thresholds, security cases included, and every earlier failure has a recorded fix before the passing retest. | Dated eval reports (build, eval-set version, scores, thresholds, result) and the fix record for each failure. | Quality and injection regressions reach users, or a failing eval 'passes' after someone lowers the threshold. | Application Security / Security Champion | [The red-team loop](../02-llm-security/security-testing/README.md#22-the-red-team-loop); [Run evaluations like a release gate](../02-llm-security/safety-evals-and-interpretability/README.md#3-defend-it-run-evaluations-like-a-release-gate); [Injection regression pack](../02-llm-security/prompt-injection/README.md#part-b-injection-regression-pack-for-a-soc-agent-l6) |
| LC-11 | **Experts check hard cases** | PoC skips | Argilla, Label Studio | Named experts reviewed a sample of hard and high-impact cases, disagreements are resolved, and the labels feed the eval set and calibrate any LLM judge. | A review log: sample size, reviewers, agreement, outcome, and the cases added to the eval set. | The automated judge agrees with itself while experts would have failed the answers, and nobody checked the cases that matter most. | AI Product Owner | [LLM-as-a-judge, calibrated on human labels](../06-ai-devsecops/ai-quality-monitoring/README.md#23-llm-as-a-judge-done-right); [Human-in-the-loop that actually works](../05-agent-security/permissions/README.md#27-human-in-the-loop-that-actually-works) |
| LC-12 | **Guardrails block unsafe output** | critical · PoC skips | NeMo Guardrails, Llama Guard | The guardrails the tier requires are in block mode where the tier says so, fail closed, and each has a test showing it blocks a seeded attack. | Guardrail config with modes, and a dated test run where seeded injection, PII and unsafe-output cases are blocked. | The system prompt is the only defence: injected text, leaked personal data and unsafe output go straight to the user or the tool. | AI/ML Engineer | [Input guardrails (GR-IN)](../guardrails/02-ai-llm-guardrails.md#2-input-guardrails-gr-in); [Output guardrails (GR-OUT)](../guardrails/02-ai-llm-guardrails.md#4-output-guardrails-gr-out); [The 16-control guardrails stack](../guardrails/10-ai-guardrails-stack.md#the-16-controls); [Guarded SOC agent: the guard sits in the harness](../cybersecurity-track/15-ai-for-security-operations/07-building-a-guarded-soc-agent.md#21-why-the-guard-sits-in-the-harness-not-in-the-prompt) |
| LC-13 | **CI/CD tests every change** | critical · PoC skips | GitHub Actions, MLflow | The pipeline blocks release unless tests, security evals and scans pass on this exact artifact; prompt and model changes go through the same gate as code; nobody approves their own change. | A pipeline run for the release candidate with test and eval results, the artifact digest and the approver. | A prompt tweak or a vendor model update goes live untested, because only code changes ran the pipeline. | Platform / DevOps Engineer | [The AI release gate](../06-ai-devsecops/cicd/README.md#26-the-ai-release-gate); [Pipeline guardrails: AI release gates](../guardrails/05-pipeline-guardrails.md#6-ai-release-gates) |

What happens at each step: **10** Run test sets for answer quality, grounding, safety and security (injection, leakage) before release. A failed eval goes back to the build: fix, then retest. **11** Domain experts review the cases automated evals judge badly (edge cases, high-impact answers) and label them. **12** Add input, retrieval, output and tool guardrails outside the model that block or redact unsafe content. **13** Every change (code, prompt, model version, eval set, guardrail rule) runs the tests and evals in the pipeline before it can be released.

### Run: is it still safe, affordable and worth it?

| ID | Step | Flags | Tool examples | Gate (true before you move on) | Evidence | If skipped | Owner | Learn |
|---|---|---|---|---|---|---|---|---|
| LC-14 | **Staged release, easy rollback** | - | Docker, Kubernetes | The release is the approved artifact (digest match), goes out in stages with rollback criteria that include safety metrics, and rollback has been tested. | A deploy record with the digest, the canary stages and criteria, and a dated rollback test. | A bad model or prompt reaches every user at once, and rolling back takes a day of manual work. | Platform / DevOps Engineer | [Lane 1: model deployment (canary and shadow)](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md#22-lane-1-model-deployment); [The isolated model server](../06-ai-devsecops/kubernetes/README.md#23-the-isolated-model-server); [Deployment approvals and environment protection](../06-ai-devsecops/cicd/README.md#27-deployment-approvals-and-environment-protection) |
| LC-15 | **AI gateway routes and caps spend** | critical · PoC skips | Kong, Cloudflare | No app calls a model directly; the gateway authenticates every caller, enforces rate and budget limits per user and per app, routes by data class, keys its cache per tenant, and logs without secrets. | Gateway config (routes, limits, budgets, cache key) and a test that a direct model call from the app network is blocked. | A leaked key runs up a large bill, Restricted data is routed to an unapproved model, or a shared cache serves one user's answer to another. | Platform / DevOps Engineer | [The AI gateway: eleven steps](../09-enterprise-architecture/06-secure-llm-ai-gateway.md#22-the-eleven-steps); [Caching: fast and dangerous](../09-enterprise-architecture/06-secure-llm-ai-gateway.md#25-caching-fast-and-dangerous); [Rate limiting for model endpoints](../06-ai-devsecops/runtime-security/README.md#24-api-gateway-and-rate-limiting-for-model-endpoints); [AI cost optimisation security](../06-ai-devsecops/ai-cost-optimisation-security/README.md) |
| LC-16 | **Monitoring: quality, speed, cost** | critical | Langfuse, LangSmith, Datadog | Traces and metrics for quality, latency, cost and guardrail events are collected with redaction, every alert has an owner, security events reach the SOC, and the record is current (30 days). | A current monitoring report or dashboard export with the alert rules, their owners, and the SOC integration. | Quality drift, injection attempts and cost spikes go unseen until a customer or the finance team notices. | SOC Analyst | [One AI quality dashboard](../06-ai-devsecops/ai-quality-monitoring/README.md#210-one-ai-quality-dashboard-and-privacy-in-sampling); [AI runtime monitoring](../06-ai-devsecops/runtime-security/README.md#25-ai-runtime-monitoring-what-to-collect-and-how-to-detect); [From assessment to AI security operations](../09-enterprise-architecture/08-continuous-assessment-and-ai-secops.md#25-from-assessment-to-ai-security-operations) |
| LC-17 | **Live failures become new tests** | critical · PoC skips | the eval set, in version control | Each live failure becomes a regression test within 14 days, dated on or after the day it was seen, and the eval-set version is bumped. | The failure log with dates, and for each failure the test case ID and the date it was added (eval-set changelog). | The same failure returns after the next prompt or model change, and the eval set only tests what the team imagined. | Application Security / Security Champion | [Keeping the golden eval set fresh](../06-ai-devsecops/ai-quality-monitoring/README.md#29-keeping-the-golden-eval-set-fresh); [Continuous assessment: the loop](../09-enterprise-architecture/08-continuous-assessment-and-ai-secops.md#21-the-loop) |
| LC-18 | **Report results to the business** | - | a dashboard and a review meeting | A report from the last 90 days covers value against the success measure, cost, incidents, open risks and exceptions, and the owner records a decision. | The periodic report and the owner's decision, with the updated brief if the scope changed. | The system keeps running after its value or risk changed; nobody re-approves it, and new uses creep in without a brief. | AI Product Owner | [What the board must see and decide](../07-ai-governance/02-roles-policies-and-operating-model.md#24b-the-boards-role-what-directors-must-see-and-decide); [Guardrail tuning and metrics](../guardrails/09-roles-raci-and-operating-model.md#6-tuning-and-metrics) |

What happens at each step: **14** Release to a small group or a canary first, compare against the old version, and keep a one-step rollback. **15** All model traffic goes through a gateway that authenticates callers, routes to approved models, caches, and caps spend per user and per app. **16** Track quality, latency, cost and security signals in production, and alert on drift and abuse. **17** Every real failure seen in production becomes a case in the eval or regression set, so it cannot come back unnoticed after the next change. **18** Report value, cost, incidents and open risks to the business owner, who decides to continue, change or retire; a change starts a new brief at step 01.

---

## 3. The three feedback loops

The infographic draws one loop (18 back to 01) and two arrows (failed evals back to the build, live failures back into tests). They are what keeps a system safe after the launch party. Each one leaves dated evidence, so you can prove it is turning.

| Loop | What it means | The evidence that proves it runs | The fake version |
|---|---|---|---|
| **10 → 07: fix and retest** | A failed eval sends the work back to the build steps (usually 07, sometimes 05, 06 or 09). Fix, then run the same eval again | For every failed run, a Build change (prompt, retrieval, config, tool) dated **between** the failure and the next passing run | The eval "passes" on the second run because the threshold was lowered or the failing cases were removed. There is no fix, only a weaker test |
| **16 → 17 → 10: live failures become tests** | Monitoring (16) finds a real failure: a wrong answer, a leak, an injection that got through. Step 17 adds it to the eval or regression set, so every later eval run (10) checks for it | A failure log with the date each failure was seen, and for each one a test case ID with the date it was added. The lab's rule: within **14 days**, never dated before the failure | A failure list in a spreadsheet that never reaches the eval set; or a test "added" with a date before the failure was even seen |
| **18 → 01: report starts the next brief** | The business owner reviews value, cost, incidents and open risks, and decides: continue, change or retire. A change is a new brief, so it goes back through the council | A dated report and decision, and a brief revision dated on or after it | New data sources and tools added "as part of the same project", with no new brief and no new review |

> **Why the loops are a security issue, not only a quality one.** Injection payloads, leaks and jailbreaks change. A system whose eval set was frozen at launch is tested against last year's attacks. Step 17 is where the SOC's findings become the developers' tests. That is the AI version of "every incident gets a detection".

---

## 4. Phase gates: the rules the lab applies

1. **Evidence or it did not happen.** Each step needs at least one dated record. Some steps also need a field: the council's `decision` is `approved` (02), the model is `pinned` (03), the cross-user test, evals, expert review, guardrail test and pipeline run have `result: pass` (06, 10, 11, 12, 13), and rollback was tested (14).
2. **The latest record decides.** An eval that passed in September and failed last week is failing.
3. **Records dated after the review date do not count.** The review date is passed in, never read from the clock, so the same evidence gives the same answer every time.
4. **Some gates go stale.** Monitoring evidence (16) must be 30 days old or less, the business report (18) 90 days or less. The lab's numbers are parameters in `lifecycle.json`; set your own per tier.
5. **The first blocking gate sets the real phase.** A project that claims a later phase than that is **BLOCKED**, even if its Run evidence looks good. Run evidence on top of Prove gaps means users are exposed to an unproven system.
6. **The loops are part of their gates.** A pass after a failure with no recorded fix does not pass gate 10. Live failures with no test after 14 days (or with impossible dates) fail gate 17.
7. **Silence is a warning.** A project in Run with **zero** recorded live failures is either perfect or not looking. The lab warns.

---

## 5. Scenarios

### 5.1 "The pilot is going well": the PoC that started serving staff

FAKE-Kite is an HR helpdesk bot. The council approved it as a 4-week pilot in August. In December it serves all staff, and the team describes it as "in production". The lab, judged on 2026-12-29:

| Finding | Evidence | Gate |
|---|---|---|
| Plan is complete: brief, council decision, pinned model, data inventory | Dated records for 01 to 04 | pass |
| **No permission-aware retrieval** | Nothing for 06. A live failure on 2026-11-03: the bot quoted another employee's salary band | **LC-06 missing: first blocking gate** |
| No agent identity | Nothing for 08; the connector runs on a developer's token | LC-08 missing |
| The eval failed, then "passed" | Run 1 failed at threshold 0.90; run 2 passed two days later after the threshold was lowered to 0.70; no Build change in between | LC-10 failing |
| No expert review, no guardrails | Nothing for 11 and 12 | missing |
| Live failures never became tests | Two failures (56 and 27 days old), no test cases, nothing for 17 | LC-17 missing; loop broken |

**Verdict: BLOCKED. It claims Run, but it has only earned Build.** The fix is not "add monitoring". It is: switch the retriever to pre-filtering by the user's identity (06) and prove it with a cross-user test, give the connector its own identity (08), re-run the eval at the original threshold, add the two live failures as test cases, and put the guardrails the tier needs in block mode. Until then the honest status is "pilot with real users". The council conditions expired in September, so it should also go back to 02.

### 5.2 "The eval passed": what changed between run 1 and run 2?

The most useful question in a release review: **what changed between the failed run and the passing one?** If the answer is a prompt version, a retrieval filter or a tool scope, there is a dated Build record for it. If the answer is "we adjusted the threshold" or "we removed some flaky cases", the system did not get better; the test got weaker. The lab marks this as "pass after fail with no recorded fix" and fails gate 10. In the FAKE-Atlas project the same pattern is healthy: eval run 1 failed on 2026-09-14, agent config v2 ("refuse when no source supports the answer") is dated 2026-09-16, and run 2 passed on 2026-09-18 with the threshold unchanged.

### 5.3 "We passed every gate": six weeks later

FAKE-Atlas, a claims assistant, passes all 18 gates on 2026-12-29: two live failures were turned into tests within 5 days, the third is 6 days old and still inside its 14-day window, and the brief was revised after the Q4 report. Judge the same evidence on 2027-02-15 and it is no longer ready: the monitoring record is 55 days old (gate 16 goes stale after 30), and the third live failure is now overdue. A gate is not a certificate. Run-phase gates have to be **re-earned** all the time.

---

## 6. How this fits with the other decision pages

| Page | Starts from | Answers |
|---|---|---|
| **This sheet** | The **delivery lifecycle** | In what order is an AI system built and proven, what gate does each step need, who signs it, and what phase is the project really in? |
| [Sheet 07: decision tree by asset](07-ai-security-decision-tree-by-asset.md) | The **asset** you protect | Which starter controls this system needs. Steps 05, 06, 08, 12 and 15 here are where most of its 24 controls get built |
| [Guardrails 07: which guardrail when](../guardrails/07-which-guardrail-when.md) | The **use case and risk tier** | How strong each gate must be. Step 02 sets the tier; steps 12 and 13 apply its minimum set |
| [Guardrails 11: agent autonomy levels](../guardrails/11-agent-autonomy-levels.md) | What the agent can do on its own | The autonomy level decided at 07 and 09, and the extra controls each level adds |
| [Governance lesson 06: lifecycle gates](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#21-lifecycle-governance-gates-from-idea-to-retirement) | The **governance** view | The same lifecycle as nine approval stages (intake to retirement). This sheet adds the engineering steps between them |
| [Sheet 05: enterprise AI controls](05-enterprise-ai-controls-ecosystem.md) | The **tool inventory** | Do we own a tool for each control? |

---

## 7. Corrections and hedges (read before quoting this sheet)

> - **Real projects are not a straight line.** Steps overlap and repeat; a small team may merge 01 and 02 into one meeting, or 13 and 14 into one pipeline. The gates still apply, and someone still has to hold each one.
> - **Retirement is missing.** The infographic stops at reporting. A real lifecycle ends with a retirement step: disable endpoints and keys, remove the agent identity, apply retention to logs and the index, and remove the entry from the register. See [governance lesson 06](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#21-lifecycle-governance-gates-from-idea-to-retirement).
> - **"MCP or APIs" (step 09) is not a security choice by itself.** MCP standardises how the agent finds and calls tools; it does not make them safe. The same allowlist, scopes and no-passthrough rules apply to both.
> - **The tool names are examples.** Products are renamed, merged and repositioned often (several model catalogs and identity products have changed names in the last two years). Check the current name and what the product actually enforces before you put one in a design.
> - **Guardrails come before evals in some teams.** The infographic puts guardrails (12) after evals (10) in Prove. Many teams build guardrails during Build and test them in Prove. What matters is that the eval run that passes includes the guardrails in their final mode.
> - **The 14-day, 30-day and 90-day numbers are this repo's choice**, not a standard. Pick your own per risk tier and write them down.
> - **The lab trusts the label on each record.** A real reviewer opens the eval report and checks that it was run on this build.

---

## Hands-on

| Lab | What you do |
|---|---|
| **NEW** [ai-build-lifecycle](labs/ai-build-lifecycle/) | `lifecycle.py`: give it a project's evidence record (dated records per step, plus its live failures) and a review date. It reports which gates pass, which are missing, failing or stale, per phase; the **first blocking gate** and the phase the project has really earned; and the health of the three loops, checked by date. Two FAKE projects (a PoC serving staff, and a production system), 52 tests. Offline, deterministic. |
| [ai-security-decision-tree](labs/ai-security-decision-tree/) | Which starter controls the system needs, and how proven they are |
| [guardrail-selector](../guardrails/labs/guardrail-selector/) | Work out the risk tier that step 02 records |
| [ai-quality-monitoring lab](../06-ai-devsecops/ai-quality-monitoring/README.md#4-hands-on-lab) | Golden eval sets, drift and judge calibration: steps 10, 11, 16 and 17 in code |

---

## Interview quick-fire

<details><summary><b>"Our AI assistant is in production." What do you ask first?</b></summary>

Which gates have evidence, in order. I would ask for the permission-aware retrieval test (06), the agent's identity record (08), the latest eval report and what changed since the last failure (10), the guardrail test (12) and the pipeline run for the current release (13). The first one they cannot show is the phase they are really in. "In production" describes who uses it, not what has been proven.
</details>

<details><summary><b>Why is the model only one box out of eighteen?</b></summary>

Because the model is the part you can buy. Everything that makes it safe for your company is specific to you: your data and its owners, your users' permissions, your systems and their credentials, your risk tier, your evals and your monitoring. Most AI incidents in companies come from those steps (a retriever that ignores ACLs, an agent on a shared admin key, an untested prompt change), not from the model choice.
</details>

<details><summary><b>Which steps does a PoC usually skip, and what is the risk?</b></summary>

Council review, data ownership, permission-aware retrieval, agent identity, expert review, guardrails, the CI gate, the gateway and the live-failure loop. Each is easy to skip in a demo with one friendly user and dummy data. The risk is that the PoC becomes production without anyone deciding it should, so real users meet a system that was never built for them. The fix is a rule: a PoC with real users or real data must pass the gates of the phase it is in.
</details>

<details><summary><b>An eval failed on Monday and passed on Wednesday. Is that good?</b></summary>

It depends on what changed. If there is a dated change in the build (prompt, retrieval filter, tool scope) between the two runs, and the threshold and eval set are the same, yes. If the threshold was lowered or cases were removed, the system is the same and the test is weaker. I would ask for the diff between the two runs: build, eval-set version and thresholds.
</details>

<details><summary><b>How do you know step 17 is really happening?</b></summary>

Dates. Every live failure has the date it was seen, and the test case that covers it has the date it was added and an ID in the eval set. I check that every failure older than the agreed window has a test, that no test is dated before its failure, and that the eval set version changed. Zero recorded live failures for a system in production is also a finding: it usually means nobody is looking.
</details>

<details><summary><b>Who owns the gates?</b></summary>

Different roles, which is the point. The AI Product Owner owns the brief, the expert review and the business report. The AI Governance Board owns the council decision. The Data Owner owns the data approval. Engineers own the build steps, the Cloud Security Engineer the agent identity, the Security Architect model approval and connectors, AppSec the evals and the live-failure loop, Platform the release, gateway and pipeline, and the SOC the monitoring. The person who builds a step should not be the only one who signs its gate.
</details>

---

## Checklist

- [ ] I can draw the four phases and name the 18 steps in order, and say which one is the model.
- [ ] For any step I can say its gate, the evidence that proves it, what goes wrong if it is skipped, and who owns it.
- [ ] I can list the steps a typical PoC skips and explain why most of them are security-critical.
- [ ] I can find the first blocking gate in an evidence pack and explain why a project cannot be "in Run" with Prove gaps.
- [ ] I can explain the three loops and the dated evidence that proves each one is running.
- [ ] I ran the lab, did at least two of its break-it exercises, and checked one project of my own (with FAKE names).

---

## References

- Repo pages this sheet links instead of repeating: [Governance lesson 06: lifecycle gates and model approval](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md) · [Guardrails 09: roles and RACI](../guardrails/09-roles-raci-and-operating-model.md) · [Guardrails 07: which guardrail when](../guardrails/07-which-guardrail-when.md) · [Enterprise AI reference architecture](../09-enterprise-architecture/01-enterprise-ai-reference-architecture.md) · [AI release gate](../06-ai-devsecops/cicd/README.md#26-the-ai-release-gate) · [AI quality monitoring](../06-ai-devsecops/ai-quality-monitoring/README.md)
- NIST AI Risk Management Framework 1.0 (NIST AI 100-1), especially MAP (context, data) and MEASURE (testing and monitoring): https://www.nist.gov/itl/ai-risk-management-framework
- ISO/IEC 42001:2023, AI management system (lifecycle and operational control): https://www.iso.org/standard/81230.html
- OWASP Top 10 for LLM Applications and for Agentic Applications: https://genai.owasp.org/ (verify current names and numbers)
- The "How enterprises actually build AI" infographic (a popular social-media graphic). The phases and step order follow it; the gates, evidence, failures, owners, loops and lab are this repo's.

[← 07 AI security decision tree by asset](07-ai-security-decision-tree-by-asset.md) · [Cheat sheets home](README.md) · Next: [09 MITRE ATLAS map →](09-mitre-atlas-map.md)
