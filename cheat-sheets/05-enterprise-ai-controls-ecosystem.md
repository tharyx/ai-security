# Cheat Sheet: The Enterprise AI Controls Ecosystem (14 Controls, 5 Stages, Three Clouds)

[← 04 Agent threat matrix](04-agent-threat-matrix.md) · [Cheat sheets home](README.md)

A one-page map of the **14 security controls** an enterprise puts around its AI apps and agents, in **5 stages** (build, gate, guard, assure, govern). For each control it gives what it stops, the risk tier that needs it, the guardrail rule IDs, the options on Azure, AWS, Google Cloud, open source and vendors, and the lesson and lab in this repo. It combines four widely shared infographics (Dec 2026):

1. "Securing enterprise AI: 14 controls, one ecosystem";
2. "AI governance on Azure: the Microsoft services behind every layer of responsible AI";
3. a 6-layer "AI security stack";
4. "Guardrails vs evals vs observability: three different moments to catch an AI failure".

Everything was re-checked against the repo's own pages. The **NEW** [ai-controls-coverage](labs/ai-controls-coverage/) lab turns the 14 controls into a coverage check you can run on a tool inventory.

> **How to use it.** Revise from the tables. In an interview, for any control, name what it stops, when it becomes mandatory, one option on your cloud and one open-source option, and how you would prove it works. For the guardrail products themselves (Bedrock Guardrails, Prompt Shields, Model Armor, NeMo, Llama Guard), this sheet **links** to the [guardrail product landscape](../guardrails/02-ai-llm-guardrails.md#6-product-landscape) instead of repeating it.

![Securing enterprise AI: 14 controls, 5 stages, and the three moments to catch an AI failure](../images/cs-enterprise-ai-controls.svg)

## In one minute

- **One ecosystem, five stages.** Every model call and agent action passes through a **gate** (the AI gateway and the MCP gateway), is **guarded** on the way (permissions, injection screening, PII redaction, data posture, endpoint control), is **assured** before and after launch (observability, responsible AI checks, red teaming, model scanning), and is **governed** end to end (register, risk tiers, approvals, audit evidence). **Build** comes first: the data sources and the platforms the AI is built on.
- **Tier decides the set.** Not every app needs all 14. The risk tier from [guardrails 07](../guardrails/07-which-guardrail-when.md#3-risk-tiers-and-the-minimum-guardrail-set) decides: a Tier 1 internal Q&A bot needs 6; a Tier 3 agent that moves money needs all that apply.
- **"We have a tool" is not coverage.** A tool in monitor-only mode, a preview feature on a Tier 3 app, a tool rolled out to two apps out of five: all of these are **partial**. The lab makes this visible.
- **Three moments, not one.** **Guardrails** run on every call, **evals** run before you ship, **observability** runs in production. Each catches failures the others miss, and each feeds the next: incidents become eval cases, and failed evals tune the guardrails.
- **Vendor names are examples**, not endorsements. Product names and preview/GA status change every few months: **verify at source**.

> **DBA analogy.** You already know this stack from databases. The **gate** is the listener and connection manager (one way in, with authentication and resource limits). **Guard** is VPD and Database Vault (who may see which rows, even as a privileged user), Data Redaction (mask PII in results) and DBSAT-style posture scans (where the sensitive columns are). **Assure** is unified auditing and AWR (what happened, how fast), plus penetration tests and verified patch binaries. **Govern** is the CMDB and the change advisory board. Nobody asks "do we have Oracle security?" They ask "which of these is on, for which database, in which mode?" Ask the same about AI.

> **SOC analogy.** The coverage matrix is a **detection coverage map** (like MITRE ATT&CK coverage), but for preventive and assurance controls. "Monitor-only" is a detection rule in log mode, and "rolled out to some apps" is a log source onboarded for half the estate.

---

## 1. The 14 controls in 5 stages

**Required from** = the lowest risk tier at which the control is part of the minimum set (tiers from [guardrails 07](../guardrails/07-which-guardrail-when.md#3-risk-tiers-and-the-minimum-guardrail-set); the lab uses the same rules). "If tools" / "if self-hosted" = only applies when the app has tools or runs model files you downloaded. **Rule IDs** are from the [guardrail rules catalog](../guardrails/08-rules-catalog.md).

| # | Stage | Control | What it stops | Required from | Rule IDs | Learn | Practise |
|---|---|---|---|---|---|---|---|
| C01 | BUILD | **Data sources** (permission-aware connectors: SharePoint, Snowflake, Neo4j, Jira) | The AI reading documents the user could never open; unlabelled data flowing into prompts | Tier 1 | GR-RAG-001, GR-RAG-003, GR-DATA-001 | [RAG access control](../03-rag-security/access-control/README.md) | [access-control lab](../03-rag-security/access-control/lab) |
| C02 | BUILD | **AI builders** (approved platforms: Copilot Studio, Container Apps, AKS, Bedrock, Vertex AI) | Shadow builds on unapproved models or regions, public endpoints, key auth left on | Tier 2 | GR-CLD-001 to GR-CLD-005, GR-PIPE-005 | [Cloud and data guardrails](../guardrails/06-cloud-and-data-guardrails.md) | [terraform lab](../06-ai-devsecops/terraform/lab); [09 reviewer lab](../09-enterprise-architecture/lab) |
| C03 | GATE | **AI gateway** (Azure API Management, Kong, LiteLLM) | Unauthenticated or untracked model calls, cost DoS, no single place to log or enforce | Tier 1 | GR-OPS-002, GR-OPS-003, GR-IN-006, GR-CLD-006 | [Secure LLM / AI gateway](../09-enterprise-architecture/06-secure-llm-ai-gateway.md) | [gateway lab](../09-enterprise-architecture/lab/gateway); [runtime-security lab](../06-ai-devsecops/runtime-security/lab) |
| C04 | GATE | **MCP gateway** (Azure API Management, Docker MCP Gateway, agentgateway) | Unapproved or typosquatted MCP servers, rug-pull updates, tool calls nobody logs | Tier 2, if tools | GR-AGT-009, GR-CODE-003 | [MCP server security](../04-mcp-security/mcp-server/README.md); [AI firewalls at the gateway](../cmcpse-course/ch5-devsecops-for-mcp-security/07-ai-firewalls-at-the-gateway.md) | [mcp-server lab](../04-mcp-security/mcp-server/lab) |
| C05 | GUARD | **Agent permissions** (Agent 365, Auth0, OpenFGA) | Excessive agency, confused deputy, shared admin keys, long-lived tokens | Tier 2, if tools | GR-AGT-001, GR-AGT-002, GR-AGT-004 | [Agent identity](../05-agent-security/agent-identity/README.md); [Centralized AI IAM](../09-enterprise-architecture/07-centralized-ai-iam-and-zero-trust.md) | [agent-identity lab](../05-agent-security/agent-identity/lab); [permissions lab](../05-agent-security/permissions/lab) |
| C06 | GUARD | **Prompt injection** (Prompt Shields, Prisma AIRS, NeMo) | Direct and indirect injection, jailbreaks, goal hijack via documents and tool results | Tier 2 (log mode at Tier 1) | GR-IN-001, GR-IN-002, GR-IN-007, GR-RAG-004 | [Prompt injection](../02-llm-security/prompt-injection/README.md) | [prompt-injection lab](../02-llm-security/prompt-injection/lab); [guardrails-stack](../guardrails/labs/guardrails-stack/) |
| C07 | GUARD | **PII redaction** (Presidio, Skyflow, Nightfall) | Personal data reaching the model provider, the logs, or the wrong user's reply | Tier 1 | GR-IN-003, GR-OUT-001, GR-DATA-002 | [Data leakage](../02-llm-security/data-leakage/README.md) | [training-data-hygiene](labs/training-data-hygiene/); [response-security lab](../03-rag-security/response-security/lab) |
| C08 | GUARD | **DSPM** (Purview, Varonis, Cyera) | Not knowing which sensitive data AI can reach: overshared sites, unlabelled stores, copies in AI logs | Tier 2 | GR-DATA-001, GR-RAG-003, GR-CLD-008 | [Continuous assessment and AI-SPM](../09-enterprise-architecture/08-continuous-assessment-and-ai-secops.md#22-what-ai-security-posture-management-covers) | partial: [09 posture lab](../09-enterprise-architecture/lab) |
| C09 | GUARD | **AI usage and endpoint control** (Defender for Cloud Apps, Purview Endpoint DLP, Intune) | Shadow AI: staff pasting customer data into unapproved AI sites and apps | Tier 1 (org-wide) | GR-DATA-006 | [AI discovery](../07-ai-governance/01-ai-inventory-and-system-register.md#22-how-to-find-ai-you-dont-know-about-discovery) | [07 register lab](../07-ai-governance/lab); [detection-signals](labs/detection-signals/) (DLP source) |
| C10 | ASSURE | **AI observability** (Log Analytics, LangSmith, Langfuse) | Silent failures, slow tools, cost spikes, drift, and incidents nobody can reconstruct | Tier 1 | GR-OPS-001, GR-OPS-004, GR-OPS-006, GR-CLD-006 | [AI quality monitoring](../06-ai-devsecops/ai-quality-monitoring/README.md) | [ai-quality-monitoring lab](../06-ai-devsecops/ai-quality-monitoring/lab); [agent-observability-dashboard](../caase-course/ch6-operationalizing-agentic-ai-security/labs/agent-observability-dashboard/) |
| C11 | ASSURE | **Responsible AI** (Content Safety, Fairlearn, Arize) | Harmful output, ungrounded answers, unfair outcomes for a group, protected material | Tier 2 | GR-IN-005, GR-OUT-003, GR-RAG-005, GR-OUT-007 | [AI quality monitoring 2.4-2.5 (bias)](../06-ai-devsecops/ai-quality-monitoring/README.md#24-bias-why-overall-accuracy-hides-group-gaps) | [rails-and-safety-classifier](../brightix-course/m05-guardrails-defenses-and-governance/labs/rails-and-safety-classifier/); [ai-quality-monitoring lab](../06-ai-devsecops/ai-quality-monitoring/lab) |
| C12 | ASSURE | **Red teaming** (PyRIT, garak, promptfoo) | Controls that are "configured" but never shown to block anything; regressions after a model or prompt change | Tier 2 (Tier 3: every release + continuous) | GR-PIPE-007 | [LLM red teaming quick guide](02-llm-red-teaming-quick-guide.md) | [red-team-scorecard](labs/red-team-scorecard/); [garak-pyrit-style-scanner](../brightix-course/m04-ai-red-teaming-and-automated-testing/labs/garak-pyrit-style-scanner/) |
| C13 | ASSURE | **Model scanning** (HiddenLayer, ModelScan, JFrog) | Malicious pickles, backdoored or swapped model files from public hubs | Tier 1, if self-hosted | GR-PIPE-006, GR-CLD-001 | [Supply chain overview](../caisp-course/ch6-supply-chain-attacks-in-ai/01-supply-chain-overview-and-ai-attacks.md) | [picklescan](../caisp-course/ch4-ai-attacks-and-defenses-devops/labs/picklescan); [model-code-injection-scan](../caisp-course/ch6-supply-chain-attacks-in-ai/labs/model-code-injection-scan) |
| C14 | GOVERN | **AI governance** (AI register, risk tiering, approvals and audit evidence: Agent 365, Credo AI, watsonx.governance) | AI nobody knows about, no owner, no risk tier, no evidence for the auditor | Tier 1 | GR-OPS-008, plus the framework mapping on every rule | [AI governance module](../07-ai-governance/README.md); [Agent controls and audit evidence](../07-ai-governance/08-agent-controls-and-audit-evidence.md) | [07 governance labs](../07-ai-governance/lab); [guardrail-selector](../guardrails/labs/guardrail-selector/) |

**Frameworks the whole set maps to:** NIST AI RMF ([07-03](../07-ai-governance/03-ai-risk-management.md)), ISO/IEC 42001 ([07-04](../07-ai-governance/04-iso-42001-ai-management-system.md)), OWASP Top 10 for LLM and for Agentic Applications ([04 matrix](04-agent-threat-matrix.md)), MITRE ATLAS ([01 types](01-types-of-ai-security.md)).

### 1.1 Options across clouds, open source and vendors

Examples only, not endorsements. One product often covers several controls. **(p)** = shown as preview on the source infographic or at the time of writing. Every status: **verify at source**.

| # | Azure | AWS | Google Cloud | Open source / build | Vendors (examples) |
|---|---|---|---|---|---|
| C01 | SharePoint permissions, Purview sensitivity labels, AI Search security filters | Bedrock Knowledge Bases metadata filters, Lake Formation | Vertex AI Search access controls, BigQuery row-level security | ACL pre-filter in your own retriever ([RAG access control](../03-rag-security/access-control/README.md)) | Connectors that keep source permissions (check each one) |
| C02 | Copilot Studio environment and DLP policies, Azure Policy, AKS / Container Apps baselines | SCPs, IAM conditions on Bedrock and SageMaker, Control Tower | Org Policy constraints, VPC Service Controls | OPA / Conftest, Checkov in CI | CNAPP / AI-SPM (Wiz, Prisma Cloud) |
| C03 | API Management AI gateway policies (token limits, content safety policy) | No first-party LLM gateway: API Gateway + Lambda, or a third-party gateway | Apigee AI policies (verify) | LiteLLM, Envoy AI Gateway | Kong AI Gateway, Cloudflare AI Gateway, Portkey |
| C04 | API Management MCP support **(p)** | Bedrock AgentCore Gateway | Verify the current option | agentgateway, Docker MCP Gateway | Kong (MCP features, verify) |
| C05 | Entra Agent ID **(p)**, Conditional Access, managed identities | Bedrock AgentCore Identity, IAM roles, Verified Permissions (Cedar) | Service accounts, Workload Identity Federation, IAM Conditions | OpenFGA, Cedar, OPA, SPIFFE/SPIRE | Auth0 for AI Agents, Okta |
| C06 | Prompt Shields; spotlighting **(p)** | Bedrock Guardrails prompt-attack filter | Model Armor | Llama Prompt Guard 2, NeMo Guardrails, LLM Guard | Prisma AIRS, Lakera Guard (now Check Point) |
| C07 | Content Safety PII detection **(p)**, Azure AI Language PII | Bedrock Guardrails sensitive-information filters, Comprehend | Sensitive Data Protection (also via Model Armor) | Presidio | Skyflow, Nightfall, Private AI |
| C08 | Purview DSPM for AI | Macie (S3 only) | Security Command Center DSPM, Sensitive Data Protection discovery (verify) | No mature option: build inventory scans | Varonis, Cyera, BigID |
| C09 | Defender for Cloud Apps, Purview Endpoint DLP, Intune | Use your SSE / CASB | Chrome Enterprise Premium DLP (verify) | DNS and proxy logs + a blocklist (weak) | Netskope, Zscaler, Nightfall |
| C10 | Log Analytics / Application Insights, Foundry tracing, Sentinel | CloudWatch, Bedrock invocation logging, AgentCore Observability | Cloud Trace + Cloud Monitoring + Cloud Logging (OpenTelemetry, ADK) | Langfuse, Phoenix, OpenTelemetry GenAI conventions | LangSmith, Arize, Datadog LLM Observability |
| C11 | Content Safety harm filters, groundedness **(p)**, protected material; Foundry evaluators | Bedrock Guardrails content filters and contextual grounding; Bedrock evaluations | Gemini safety settings, Model Armor responsible-AI filters, Vertex AI evaluation | Fairlearn, Llama Guard 4, LLM-judge evals | Arize, Fiddler, Credo AI (assessments) |
| C12 | Foundry AI Red Teaming Agent (PyRIT-based) **(p)** | No first-party tool: run open source | No first-party tool: run open source (verify) | PyRIT, garak, promptfoo | Prisma AIRS red teaming, Mindgard, HiddenLayer |
| C13 | Catalog models are scanned by Microsoft (verify); scan your own files in CI | Scan in CI | Scan in CI | ModelScan, picklescan, fickling | HiddenLayer, JFrog, Protect AI Guardian (now Palo Alto Networks; verify) |
| C14 | Agent 365 **(p)**, Purview Compliance Manager templates | SageMaker Model Registry and Model Cards, Audit Manager | Vertex AI Model Registry, model cards (verify) | AI register in Git ([07 lab](../07-ai-governance/lab)), CycloneDX ML-BOM | Credo AI, IBM watsonx.governance, OneTrust |

---

## 2. The Azure AI governance map (and its AWS and GCP counterparts)

The Azure infographic shows the Microsoft services behind each layer of responsible AI. Below, each capability is mapped to the control it implements and the rule IDs. **Status** is what the infographic or Microsoft's announcements showed at the time of writing. It changes every few months: **verify at source**. For product details, see the [Azure AI security lesson](../09-enterprise-architecture/03-azure-ai-security.md#26-guardrails-azure-ai-content-safety) and the [guardrail product landscape](../guardrails/02-ai-llm-guardrails.md#6-product-landscape).

| Layer | Service | Capability | Control | Rule IDs | Status (verify) |
|---|---|---|---|---|---|
| Regulation and policy | Regulations and standards | EU AI Act (prohibited practices, high-risk systems, GPAI, transparency), ISO/IEC 42001, ISO/IEC 23894, NIST AI RMF | C14 | mapping on every rule | Law and standards: see [EU AI Act](../08-ai-compliance/01-eu-ai-act.md), [07-03](../07-ai-governance/03-ai-risk-management.md), [07-04](../07-ai-governance/04-iso-42001-ai-management-system.md) |
| | Microsoft Purview Compliance Manager | Assessment templates for AI regulations and standards | C14 | GR-OPS-008 | GA; check which templates exist |
| | Microsoft Responsible AI Standard | 6 principles: fairness, reliability and safety, privacy and security, inclusiveness, transparency, accountability | C11, C14 | GR-OUT-008 | Policy reference, not a product |
| Guardrails | Azure AI Content Safety | Harm filters: hate, sexual, violence, self-harm; custom categories | C11 | GR-IN-005, GR-OUT-003 | GA; custom categories: verify |
| | | Prompt Shields: user prompt attacks and indirect (document) attacks | C06 | GR-IN-001, GR-IN-007, GR-RAG-004 | GA |
| | | Spotlighting (marks untrusted content) | C06 | GR-IN-007 | Preview |
| | | Output checks: protected material (text and code), groundedness, PII | C11, C07 | GR-OUT-007, GR-RAG-005, GR-OUT-001 | Mixed: PII preview; others verify |
| | | Agent checks: task adherence, tool call checks, tool response checks | C05, C06 | GR-AGT-003, GR-AGT-007 | Preview |
| Identity | Microsoft Entra Agent ID | Agent identities, agent ID blueprints, sign-in and audit logs, third-party agent platforms | C05 | GR-AGT-004, GR-OPS-001 | Preview |
| | Entra access controls | Conditional Access, ID Governance, least privilege for agents | C05 | GR-AGT-001, GR-AGT-004 | Core features GA; agent support verify |
| Agent inventory | Microsoft Agent 365 | Agent registry, tools registry, multi-tenant support | C14, C04 | GR-OPS-008, GR-AGT-009 | Mixed: infographic shows tools registry GA, multi-tenant preview |
| | | Agent risk: shadow AI discovery, dynamic agent risk, action center | C09, C14 | GR-DATA-006 | Verify |
| Controls: data | Microsoft Purview | Data discovery: DSPM for AI, AI interaction capture | C08 | GR-DATA-001 | Verify |
| | | Data protection: sensitivity labels, DLP | C01, C07, C09 | GR-RAG-003, GR-DATA-006 | GA |
| | | Audit and retention: audit, eDiscovery, data lifecycle management | C10, C14 | GR-OPS-001, GR-DATA-004 | GA |
| Controls: threats | Microsoft Defender for Cloud / XDR | Threat protection for AI: jailbreak, data leakage, credential theft, data poisoning | C06 (detective), C10 | GR-OPS-004 | GA for supported AI services; verify coverage |
| | | AI posture: AI-SPM recommendations, attack path analysis | C02, C08 | GR-CLD-008 | Verify |
| | | Incidents: Defender XDR correlated SOC incidents | C10 | GR-OPS-007 | GA |
| Controls: build and test | Microsoft Foundry (formerly Azure AI Foundry) | Observability: tracing, fleet monitoring | C10 | GR-OPS-001, GR-OPS-006 | Verify |
| | | Evaluations: continuous evaluation, multi-turn evaluation | C11 | GR-PIPE-007 | Infographic shows multi-turn GA; verify |
| | | Red teaming: AI Red Teaming Agent using PyRIT attack strategies | C12 | GR-PIPE-007 | Preview |

**AWS and Google Cloud counterparts, one row per layer.** These are the closest equivalents, not exact matches. Write the outcome first, then the product, as in the [multi-cloud control matrix](../09-enterprise-architecture/05-multi-cloud-control-matrix-and-shared-responsibility.md#21-outcome-first-product-second). Details: [AWS](../09-enterprise-architecture/02-aws-ai-security.md#26-guardrails) · [GCP](../09-enterprise-architecture/04-gcp-ai-security.md#26-guardrails-model-armor-and-safety-settings).

| Layer | Azure | AWS | Google Cloud |
|---|---|---|---|
| Guardrails | AI Content Safety | Bedrock Guardrails (also on any model via `ApplyGuardrail`) | Model Armor + Sensitive Data Protection |
| Agent identity | Entra Agent ID | Bedrock AgentCore Identity | Service accounts and agent identity in Vertex AI Agent Engine (verify) |
| Agent inventory | Agent 365 | No single registry: tags + AWS Config + your register (verify AgentCore features) | Verify current Agent Builder / Agent Engine features |
| Data posture | Purview DSPM for AI | Macie | Security Command Center DSPM (verify) |
| Threats and posture | Defender for Cloud (AI threat protection, AI-SPM) | GuardDuty, Security Hub | Security Command Center (AI protection features; verify) |
| Observability, evals, red teaming | Foundry tracing, evaluations, AI Red Teaming Agent | CloudWatch + AgentCore Observability, Bedrock evaluations; red teaming with open source | Cloud Trace + Monitoring, Vertex AI evaluation; red teaming with open source |
| Compliance templates | Purview Compliance Manager | Audit Manager | Security Command Center compliance, Assured Workloads (verify) |

---

## 3. Guardrails vs evals vs observability: three moments to catch an AI failure

They are often confused because the same tool can do two of them (for example an LLM-judge can be a runtime guardrail or an offline eval). The difference is **when** it runs and **what it can do about a failure**.

| | **Guardrails** | **Evals** | **Observability** |
|---|---|---|---|
| **When it runs** | Live, on every call, in the request path | Before you ship: on every prompt, model or code change, in CI | After, in production: continuously, on real traffic |
| **What it does** | Blocks, redacts or escalates **this** request | Scores a **version** on a fixed test set and gates the release | Records logs, metrics and traces; alerts on trends |
| **Catches** | Prompt injection, PII leaks, risky tool calls, harmful output | Regressions from prompt changes, model migrations (v1 vs v2), known edge cases, red-team attacks | Slow tool calls, cost spikes, silent failures, drift, new attack patterns, the cases nobody thought to test |
| **Misses** | Anything it has no rule or classifier for; subtle quality drops; anything that is wrong but harmless-looking | Anything not in the test set; behaviour on real traffic that the golden set does not represent | Nothing is stopped: it only tells you, and only if someone reads the alert |
| **How** | Classifiers, filters, policy checks (fast, deterministic where possible) | Golden test set **built from production traces**, edge cases, red-team cases; LLM judge **plus** code checks; a ship gate (for example pass rate of at least 90%, and 100% on "must never" cases) | Traces of every agent run (OpenTelemetry), metrics, sampled online evals, drift statistics |
| **Cost and latency** | Adds latency to **every** call (ms for small classifiers, tens to hundreds of ms for managed APIs); per-call price | No user latency; compute and judge-model cost per run; slows releases if the suite is slow | No user latency if async; storage and retention cost; **privacy cost** of keeping prompts |
| **Who owns it** | AI/ML engineering implements; security sets the rules and thresholds ([guardrails 09](../guardrails/09-roles-raci-and-operating-model.md)) | The product team owns the suite; security owns the attack cases and the gate threshold | Platform / SRE run it; the SOC gets the security alerts |
| **Azure** | AI Content Safety, Prompt Shields | Foundry evaluations, AI Red Teaming Agent | Log Analytics, Foundry tracing |
| **AWS** | Bedrock Guardrails | Bedrock evaluations; open-source red teaming | CloudWatch, Bedrock invocation logging, AgentCore Observability |
| **Google Cloud** | Model Armor + Sensitive Data Protection | Vertex AI evaluation (the infographic calls it "Agent Platform evals"; the name changes, verify) | Cloud Trace + Cloud Monitoring via OpenTelemetry / ADK |
| **Open source** | NeMo Guardrails, Llama Guard 4, Presidio | promptfoo, PyRIT, garak, LLM-judge harnesses | Langfuse, Phoenix, OpenTelemetry |
| **Practise in this repo** | [guardrails-stack](../guardrails/labs/guardrails-stack/), [gateway lab](../09-enterprise-architecture/lab/gateway) | [AI release gate](../06-ai-devsecops/cicd/README.md#26-the-ai-release-gate), [red-team-scorecard](labs/red-team-scorecard/), [redteam-release-gate](../caase-course/ch6-operationalizing-agentic-ai-security/labs/redteam-release-gate/) | [ai-quality-monitoring lab](../06-ai-devsecops/ai-quality-monitoring/lab), [agent-threat-gaps (d) drift](labs/agent-threat-gaps/), [agent-observability-dashboard](../caase-course/ch6-operationalizing-agentic-ai-security/labs/agent-observability-dashboard/) |

**How each feeds the others (the loop).**

1. **Observability → evals.** Every incident and every interesting production trace becomes a new eval case, so the golden set stays representative ([keeping the golden set fresh](../06-ai-devsecops/ai-quality-monitoring/README.md#29-keeping-the-golden-eval-set-fresh)).
2. **Evals → guardrails.** A red-team case that gets through tells you which guardrail rule or threshold to tune. The tuned rule gets a regression test (GR-PIPE-007), so it cannot silently break later.
3. **Guardrails → observability.** Every guardrail decision is logged (GR-OPS-001) and becomes a SOC signal (GR-OPS-004). A sudden rise in blocks is an attack, or a false-positive storm after a model update.

> **Common mistake.** Treating one of the three as enough. "We have guardrails" with no evals means you find out a model upgrade broke them from a customer. "We have evals" with no observability means the test set slowly stops matching reality. "We have dashboards" with no guardrails means you watch the leak happen.

---

## 4. Two framings of the same thing: the 6-layer stack vs the 14 controls

The 6-layer "AI security stack" infographic and the 14-control ecosystem describe the same estate. The layers answer "**what** are we protecting?"; the stages answer "**where in the flow**, and **when** in the lifecycle?" Map one onto the other and the gaps in each become visible.

| 6-layer stack | What the infographic lists (examples) | Controls (of the 14) | What this layer view misses |
|---|---|---|---|
| **1. Identity and access** | Okta, Entra ID, Keycloak-style IdPs | C05 agent permissions; C03 and C04 (authentication at the gateways) | Agent identities are not user identities: delegation (on-behalf-of), token lifetime and tool scopes ([09-07](../09-enterprise-architecture/07-centralized-ai-iam-and-zero-trust.md)) |
| **2. Data protection** | Masking, tokenisation, encryption | C01 data sources, C07 PII redaction, C08 DSPM, C09 usage and endpoint control | Encryption does not stop the AI reading what its connector can read: the retrieval ACL (C01) matters more |
| **3. Prompt and input security** | Input checks, prompt filtering, policy enforcement (Lakera, NeMo) | C06 prompt injection; C03 as the enforcement point | Indirect injection arrives in documents and tool results, not only in the prompt |
| **4. Governance and compliance** | GDPR, EU AI Act, ISO 42001; audit records, risk categorisation, decision tracking (OneTrust, Credo-style tools) | C14 AI governance | Governance without the register being fed from discovery (C09) only covers the AI you already know about |
| **5. Output validation** | Fact verification, policy validation, moderation (Guardrails AI etc.) | C11 responsible AI (moderation, groundedness); C07 on output | Safe output handling in the receiving system (HTML, SQL, shell): see [improper output handling](../caisp-course/ch3-llm-top-10-vulnerabilities/02-insecure-output-handling.md) |
| **6. Monitoring and observability** | Usage irregularities, accuracy, drift (Arize, WhyLabs, Langfuse / LangSmith) | C10 AI observability | Observing is not testing: no layer for evals before release |
| *(not in the 6 layers)* | | **C02 AI builders, C12 red teaming, C13 model scanning** | The build platform, attack testing and the model supply chain. These are exactly the controls teams forget. |

**What the 14-control view misses in return:** it has no explicit **output handling** box, no **egress / sandbox** control for agents, and no **kill switch**. Take those from the [guardrails stack page](../guardrails/10-ai-guardrails-stack.md#what-the-infographic-leaves-out) and the [agent threat matrix](04-agent-threat-matrix.md). No single infographic is complete. Use two, and know what each leaves out.

---

## 5. Build vs buy, and the minimum viable stack

### 5.1 Build vs buy, per control

| Usually **use what your cloud gives you** | Usually **build** (or run open source) | Usually **buy** (if you buy anything) |
|---|---|---|
| C02 platform policies, C05 workload and agent identity, C06/C07/C11 managed guardrails if your models run on that cloud, C10 logs and traces | C01 the retrieval ACL (it is your data model), C03 a LiteLLM-style gateway for a small team, C12 red-team suites (your attacks, your app), C13 a scanner in CI, C14 a register in Git | C08 DSPM and C09 endpoint / shadow-AI control at scale (they need broad connectors and endpoint agents), multi-cloud guardrails or observability when every cloud has a different native tool |

**Questions that decide it.** Do our models run on one cloud or several? (One: native first. Several: a cloud-neutral tool often closes more gaps. The lab's multi-cloud company shows this.) Do we have people to run open source 24/7? Do we need evidence for an auditor? (Bought tools often come with reports. Built tools need you to produce the evidence.) Is the feature GA? (A preview feature on a Tier 3 app needs a fallback or a written risk acceptance.)

### 5.2 The minimum viable stack: small company vs enterprise

| Control | Small company (one cloud, 2-5 AI apps, no dedicated AI security team) | Enterprise (many apps, several clouds, regulated) |
|---|---|---|
| C01 Data sources | Retrieval ACL in the app; only connect sources whose permissions you understand | Permission-aware connectors + sensitivity labels honoured in retrieval |
| C02 AI builders | One approved platform; keys off, private endpoints where cheap | Policy as code on every platform (Azure Policy, SCPs, Org Policy); CSPM drift alerts |
| C03 AI gateway | **Start here:** one gateway (LiteLLM or the cloud's) with per-app keys, budgets and logs | Central gateway per cloud or one multi-cloud gateway; per-team quotas; guardrail hooks |
| C04 MCP gateway | Allowlist of MCP servers in config, pinned versions | MCP gateway with a tool registry and approval workflow |
| C05 Agent permissions | Separate scoped credentials per agent, short-lived | Agent identities in the IdP, Conditional Access, on-behalf-of delegation, fine-grained authorisation (FGA / Cedar) |
| C06 Prompt injection | The cloud's managed screen (Prompt Shields, Bedrock prompt-attack filter or Model Armor) | Managed screen + a second detector for documents and tool results; tuned per app |
| C07 PII redaction | Same managed service, or Presidio | Central redaction at the gateway + record-aware output redaction |
| C08 DSPM | Skip until Tier 2 apps touch confidential data; use the cloud's free discovery | DSPM across SaaS and clouds |
| C09 AI usage and endpoint | A short AI use policy + DNS/proxy visibility | CASB / SSE + endpoint DLP in block mode for sensitive labels |
| C10 AI observability | Langfuse or the cloud's tracing, with retention limits | Central tracing + SIEM forwarding + tamper-evident audit |
| C11 Responsible AI | Provider content filters on; a small eval set for groundedness | Harm, groundedness and fairness evaluations per release; online evaluation in production |
| C12 Red teaming | promptfoo or garak in CI on every prompt change | Continuous automated red teaming + yearly external test for Tier 3 |
| C13 Model scanning | Only if you download model files: ModelScan in CI | Scanner in CI + signed models + an approved model registry |
| C14 AI governance | A one-page register (app, owner, tier, data, model) in Git | Full register with discovery, risk tiers, approvals, evidence packs ([07 module](../07-ai-governance/README.md)) |

The lab's startup (only an AI gateway) scores **1 of 14** controls. Its best next step is a single managed guardrail service that closes three controls at once (C06, C07, C11), then tracing and agent permissions. The enterprise's best next step is usually **configuration, not purchase**.

---

## 6. Scenario: "We bought all of Microsoft's AI security. Are we covered?"

FAKE-Northwind Insurance runs four AI apps on Azure and owns 14 Microsoft AI security features. The CISO asks for a yes or no before the board meeting. The [ai-controls-coverage lab](labs/ai-controls-coverage/) gives the real answer:

| Finding | Where it shows | What to do |
|---|---|---|
| Endpoint DLP and Content Safety PII detection are **monitor-only** since a false-positive storm | C07 and C09 are `OK` for the Tier 1 app, `PART` for the Tier 2 and Tier 3 apps | Tune, then switch to block with a false-positive budget ([rollout](../guardrails/09-roles-raci-and-operating-model.md)) |
| Entra Agent ID, the MCP gateway and Agent 365 are **preview** | `OK` with a note at Tier 2; `PART` for the Tier 3 claims agent that starts payments | GA fallback (scoped managed identity, MCP allowlist in config) or a written risk acceptance that expires |
| Prompt Shields is only on the claims agent | `PART` for the fraud model (owned, not rolled out) and for the HR agent (only spotlighting, in monitor mode) | Roll it out: a configuration change, not a purchase |
| The AI Red Teaming Agent ran **once, by hand**, on one app | `PART` everywhere | Put attack suites in the release pipeline for every Tier 2-3 app |
| Nobody scans the fine-tuned open-weight fraud model | C13 `MISS`, **critical** | The only real purchase/build: a model scanner in CI (open source is enough for one model) |

The answer for the board: "We own the tools for 13 of the 14 controls. All four apps have the gateway, data-source, logging and harm-filter controls they need. 17 gaps remain on the three higher-risk apps. 16 of them are configuration and rollout work. One needs a new tool, and it is open source."

---

## 7. Corrections and hedges (read before quoting this sheet)

> - **Vendor names are examples, not endorsements.** Every infographic picks three logos per box. Most boxes have ten credible options, and the right one depends on where your models run.
> - **Preview vs GA changes every quarter.** Microsoft's agent features (Entra Agent ID, Agent 365, spotlighting, task adherence, the AI Red Teaming Agent) were preview at the time of writing. AWS Bedrock AgentCore and Google's agent tooling are also changing fast. Check the product page and its "preview terms" before you rely on a feature for a Tier 3 app.
> - **Product names change.** Azure AI Foundry has been renamed Microsoft Foundry (see [09 · 03](../09-enterprise-architecture/03-azure-ai-security.md)); the old portal is now called "Foundry (classic)". Google's agent and evaluation products have been renamed several times ("Agent Platform" on the infographic). Lakera is now part of Check Point. Protect AI is now part of Palo Alto Networks. Name the **capability** first, the product second.
> - **"Responsible AI" on the infographic mixes three things:** runtime harm filters (a guardrail), fairness and groundedness evaluations (an eval), and drift monitoring (observability). This sheet files them under C11, but they run at three different moments (section 3).
> - **DSPM is not DLP.** DSPM finds where sensitive data is and who or what can reach it (posture). DLP blocks it moving (enforcement). You usually need both.
> - **An AI gateway is a place, not a control set.** It is where you enforce authentication, quotas, logging and guardrail calls. It is only as good as the checks it calls ([guardrails 02](../guardrails/02-ai-llm-guardrails.md#6-product-landscape)).
> - **The ≥ 90% ship gate** on the evals infographic is an example. Set thresholds per risk tier, and require 100% on "must never" cases (data leaks, unsafe actions).

---

## Hands-on

| Lab | What you do |
|---|---|
| **NEW** [ai-controls-coverage](labs/ai-controls-coverage/) | Feed in a FAKE company's tool inventory (tools, the controls they cover, which apps they reach, monitor or block, preview or GA). Get a coverage matrix per control and app, gaps ranked by risk tier, overlaps, the 6-layer view of the same data, and the minimum next purchase or build. Three companies: a startup with only a gateway, an Azure enterprise full of monitor-only and preview features, and a multi-cloud retailer with overlaps. 26 tests. |
| [guardrail-selector](../guardrails/labs/guardrail-selector/) | Work out an app's tier and required rules: the input to coverage |
| [agent-threat-gaps (e)](labs/agent-threat-gaps/) | Prove each control actually blocks something: the step after coverage |

---

## Interview quick-fire

<details><summary><b>Walk me through the controls between a user's prompt and an agent's tool call in an enterprise.</b></summary>

The request goes through the **AI gateway** (authentication, per-app quota, logging), then **prompt-injection screening** and **PII redaction**, then to the model. Retrieval uses **permission-aware data sources** (the user's ACL is applied before search). When the agent calls a tool, the call goes through the **MCP gateway** (approved, pinned server) under the agent's **own scoped identity** acting for the user, with human approval for high-impact actions. Output gets **harm and groundedness checks**. Everything is traced (**observability**), the build was **red-teamed** before release, and the app is in the **register** with a risk tier and an owner.
</details>

<details><summary><b>What is the difference between guardrails, evals and observability? Do I need all three?</b></summary>

Guardrails act on every live call and can block. Evals score a version before release and can stop the release. Observability watches production and can only alert. Yes, you need all three, because each misses what the others catch. Guardrails cannot detect a slow quality drop. Evals only know the cases in their test set. Observability does not stop anything. Wire them into a loop: incidents become eval cases, and eval failures tune guardrail rules.
</details>

<details><summary><b>A vendor says their platform covers "all 14 controls". How do you check?</b></summary>

Ask for each control: which apps it is rolled out to, whether it is in block or monitor mode, whether the feature is GA, and what evidence shows it worked last month. Build a coverage matrix per app, not per product. Then run one attack per control (red teaming) to prove it blocks. "Covers" on a slide usually means "has a feature with that name".
</details>

<details><summary><b>Your company is on Azure and AWS. Do you buy one cloud-neutral guardrail or use Content Safety and Bedrock Guardrails?</b></summary>

It depends on where the gaps are. Native services are cheaper to integrate and keep data in the same cloud, but they give you two policies to keep in sync and two sets of logs. A cloud-neutral tool gives one policy and one evidence trail. A common answer: enforce at a central gateway that calls the native guardrail for each cloud, with a single policy definition and a single log format, so the SOC sees one schema. Write the outcome first, then the products ([09-05](../09-enterprise-architecture/05-multi-cloud-control-matrix-and-shared-responsibility.md)).
</details>

<details><summary><b>Why is a preview feature a problem on a Tier 3 app but fine on a Tier 1 app?</b></summary>

Previews usually come without an SLA. Behaviour, APIs and pricing can change, and they may be excluded from compliance attestations. For a Tier 1 internal Q&A bot, a soft control that might change is acceptable. For a Tier 3 agent that moves money, the control must be supported and fail closed. Use a GA fallback (for example a scoped managed identity instead of a preview agent identity), or record a time-limited risk acceptance signed by the risk owner.
</details>

<details><summary><b>Which three controls would you put in place first at a 40-person startup that ships an AI agent?</b></summary>

1. An **AI gateway** with per-app keys, budgets and logging. It is the choke point that makes everything else possible.
2. **Scoped, short-lived credentials** for the agent's tools, plus human approval for irreversible actions. This caps the impact whatever the model does.
3. A **managed guardrail** for injection, PII and harmful output, plus a **red-team suite in CI** so every prompt change is tested.

Then tracing with retention limits and a one-page AI register. DSPM and endpoint control can wait until there is confidential data and more staff.
</details>

---

## References

- Repo pages this sheet links instead of repeating: [Guardrail product landscape](../guardrails/02-ai-llm-guardrails.md#6-product-landscape) · [Which guardrail when (tiers)](../guardrails/07-which-guardrail-when.md) · [Rules catalog](../guardrails/08-rules-catalog.md) · [The AI guardrails stack](../guardrails/10-ai-guardrails-stack.md) · [AI quality monitoring](../06-ai-devsecops/ai-quality-monitoring/README.md) · [Enterprise architecture module](../09-enterprise-architecture/README.md) ([AWS](../09-enterprise-architecture/02-aws-ai-security.md), [Azure](../09-enterprise-architecture/03-azure-ai-security.md), [GCP](../09-enterprise-architecture/04-gcp-ai-security.md)) · [AI governance module](../07-ai-governance/README.md) · [EU AI Act](../08-ai-compliance/01-eu-ai-act.md)
- Frameworks: NIST AI RMF 1.0 and the Generative AI Profile (NIST AI 600-1) · ISO/IEC 42001:2023 · ISO/IEC 23894:2023 · OWASP Top 10 for LLM Applications and for Agentic Applications (https://genai.owasp.org/) · MITRE ATLAS (https://atlas.mitre.org/)
- Vendor documentation for every product named (Microsoft Learn for Content Safety, Entra Agent ID, Agent 365, Purview, Defender for Cloud and Foundry; AWS docs for Bedrock Guardrails and AgentCore; Google Cloud docs for Model Armor and Vertex AI). **Verify current names, features and preview/GA status.**
- Source infographics (popular social-media graphics): "Securing enterprise AI: 14 controls, one ecosystem"; "AI Governance on Azure"; "AI Security Stack"; "Guardrails vs Evals vs Observability". Control names and example tools follow them; the mappings are this repo's.

[← 04 Agent threat matrix](04-agent-threat-matrix.md) · [Cheat sheets home](README.md) · [06 DevOps production issues →](06-devops-production-issues.md)
