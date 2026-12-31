# 09. Roles, RACI and the Guardrail Operating Model

> [Handbook home](README.md) · Previous: [08 Rules catalog](08-rules-catalog.md) · **09 Roles, RACI and operating model** · Next: [10 The AI guardrails stack](10-ai-guardrails-stack.md)

## In one minute

- **Eleven roles** run guardrails. One person can hold several roles in a small company, but **the person who requests or writes a change never approves it**.
- **RACI:** the Security Architect owns the guardrail standard. The AI Product Owner owns each use case and its risk tier. Engineers build the guardrails. AppSec tests them. The SOC watches them. Risk Owner / CISO and the AI Governance Board approve the high-risk exceptions.
- **Exceptions** are time-boxed (Tier 1: 90 days, Tier 2: 60, Tier 3: 30) and need a compensating control from Tier 2 up. Tier 3 needs two approvers, one of them Risk Owner / CISO. Hard + critical rules cannot be waived at Tier 3. When an exception expires, the block comes back on its own.
- **Rollout: shadow → warn → block.** A soft rule moves to the next stage only when the evidence meets the exit criteria (false-positive rate ≤ 5 %, red-team detection ≥ 80 %, latency p95 within budget, ≥ 20 labelled events). Changing a Tier 3 rule into or out of `block` needs two approvers.
- **Metrics:** block rate, false-positive rate, red-team bypass rate, latency, cost, open and expired exceptions, fail-open count and MTTR. They are reviewed on the cadence of the tier and handed to the SOC as alerts and cases.
- **By stage:** each of the eight request stages (prompt in → access check → trusted data → PII masking → injection scan → model → output check → deliver) has an owning role and a log record ([section 8.1](#81-the-eight-stage-request-pipeline-owners-and-logs)).

This page applies the general AI governance model in [07-ai-governance lesson 02](../07-ai-governance/02-roles-policies-and-operating-model.md) (three lines, board, policy lifecycle, exceptions) to guardrails. Read that lesson for the governance basics; this page does not repeat them. The tiers come from [07 · Which guardrail when](07-which-guardrail-when.md#3-risk-tiers-and-the-minimum-guardrail-set). The rules and their owner and approver roles are in [08 · Rules catalog](08-rules-catalog.md).

**DBA analogy.** You already run this model for databases. Grants and roles are least privilege. The change advisory board (CAB) approves risky changes, and a DBA never approves their own production change. Audit Vault keeps the tamper-evident trail. Database Vault simulation mode lets you watch a new realm rule before you enforce it. Guardrails reuse the same habits on a new kind of system.

---

## 1. Role cards

| Role | Responsibilities (guardrails) | Key skills | Typical background | Owns / approves in the catalog |
|---|---|---|---|---|
| **AI Product Owner** | Owns the use case, its risk tier and its residual risk up to the tier limit. Requests exceptions and sets business thresholds (refund limit, budget) | Product and risk judgement, writing clear acceptance criteria | Product manager, business analyst, service owner | Owns 3 rules (denied topics, HITL thresholds, version inventory). Approves 4 (grounding, agent budgets, cost, kill switch) |
| **AI/ML Engineer** | Builds the app-level guardrails: input and output rails, the RAG ACL filter, tool validation. Tunes the thresholds in shadow | Python, LLM APIs, evaluation, classifiers, prompt and RAG design | Software engineer, data scientist, ML engineer | Owns 16 rules (most GR-IN, GR-RAG, GR-OUT, GR-AGT) |
| **Platform / DevOps Engineer** | Runs the AI gateway, rate limits and budgets, the pipeline templates, branch protection, logging and the kill switch | CI/CD, Kubernetes, IaC, gateways, observability | DevOps, SRE, build and release engineer | Owns 14 rules (GR-PIPE, GR-OPS, some GR-AGT) |
| **Cloud Security Engineer** | Writes the SCPs and RCPs, Azure Policy and GCP Org Policy; restricts models, regions and public endpoints; runs CSPM and DLP egress controls | IAM, cloud networking, policy as code, CSPM/CNAPP | Cloud engineer, network or security engineer, **ex-DBA** (see the note below) | Owns 10 rules (all GR-CLD, GR-PIPE-005, GR-DATA-006) |
| **Application Security / Security Champion** | Writes the detection rules and the suppression governance, red-teams the guardrails, runs the CI regression suite, reviews rules files | Threat modelling, SAST/DAST, LLM red teaming, code review | AppSec engineer, pentester, senior developer (champion) | Owns 12 rules (GR-CODE, GR-PIPE-003/007/008). Approves 14 |
| **Security Architect** | Owns the guardrail standard, the decision guide and the catalog. Reviews tiering and guardrail selection, and is the default approver for mode changes | Architecture, security patterns, cloud and AI reference designs | Senior security or solution architect | Owns 1 rule (GR-AGT-007 taint rule). Approves 26 (the default approver role) |
| **SOC Analyst** | Monitors guardrail events, triages alerts, runs the AI incident playbooks, feeds false positives back to the rule owner | SIEM queries (KQL, SPL), triage, incident handling, log analysis | SOC L1/L2, **ex-DBA or sysadmin** moving into security operations | Owns 3 rules (GR-RAG-007, GR-OPS-004, GR-OPS-007) |
| **Data Owner / DPO** | Classifies data, owns the PII and privacy rules, approves data use for AI, and runs the notification clock for personal-data incidents | Data classification, privacy law (GDPR, India DPDP), DPIAs | Data governance, privacy officer, records manager, **ex-DBA** (data stewardship) | Owns 8 rules (PII redaction, labels, retention, purpose limitation) |
| **Legal & Compliance** | Maps rules to regulation (EU AI Act, DPDP, sector rules), owns disclosure and protected-material rules, reviews transfers | Regulatory analysis, contracts, AI Act and privacy | Lawyer, compliance officer | Owns 3 rules. Approves 8 (privacy and data rules) |
| **Risk Owner / CISO** | Accepts high residual risk, is the second approver on Tier 3 exceptions and on relaxing Tier 3 blocks, and is accountable for incident response | Risk management, executive communication | Security leadership | Approves 7 rules directly, plus every Tier 3 exception |
| **AI Governance Board** | Approves Tier 3 use cases, ratifies the standard, receives the quarterly metrics (ISO/IEC 42001 management review, NIST AI RMF Govern), and is the second approver when the CISO is the rule's approver | Cross-functional oversight | CISO, DPO, legal, risk, engineering and business leaders | Approves 1 rule (GR-OPS-008) and Tier 3 escalations |

The counts are read from [`rules/catalog.json`](rules/catalog.json) (owner_role and approver_role) at catalog v1.0.0.

### Career note: from Oracle DBA to Cloud Security Engineer or SOC

| DBA skill you already have | Where it lands in guardrails |
|---|---|
| Grants, roles, least privilege, proxy users | IAM roles, scoped tool credentials (GR-AGT-004), on-behalf-of access, the RAG ACL pre-filter (GR-RAG-001) |
| Database Vault realms and command rules | SCPs/RCPs and Azure Policy `Deny` (GR-CLD). Command rules work like "trusted commands" for coding assistants (GR-CODE-004) |
| Unified Auditing, Audit Vault | Guardrail decision logging and the hash-chained audit log (GR-OPS-001); SIEM queries in the SOC |
| Change management, CAB, maintenance windows | The exception and change process below; shadow → warn → block |
| Performance tuning, AWR, wait events | Latency p95 budgets, detector timeouts, threshold tuning |
| Data classification, masking (Data Redaction), TDE with keys | GR-DATA and GR-OUT PII redaction, CMK encryption (GR-CLD-005) |
| Backup, Data Guard, failover tests | Kill switch and safe fallback (GR-OPS-005), fail-closed design |

A practical path: start as the **Cloud Security Engineer** for the GR-CLD and GR-PIPE-005 rules (policy as code, Checkov, SCPs), and take a **SOC** rotation on guardrail alerts. SQL habits carry over to KQL and SPL. The [cloud security track](../cybersecurity-track/10-cloud-security/README.md) covers the platform side.

---

## 2. RACI matrix

R = Responsible (does the work), **A** = Accountable (exactly one per row), C = Consulted, I = Informed, - = not involved. Source: [`templates/raci.csv`](templates/raci.csv). A test checks that the CSV and this table match and that each row has one A.

Column key: **PO** AI Product Owner · **ML** AI/ML Engineer · **DEV** Platform / DevOps Engineer · **CSE** Cloud Security Engineer · **APPSEC** Application Security / Security Champion · **ARCH** Security Architect · **SOC** SOC Analyst · **DPO** Data Owner / DPO · **LEGAL** Legal & Compliance · **CISO** Risk Owner / CISO · **BOARD** AI Governance Board.

| Activity | PO | ML | DEV | CSE | APPSEC | ARCH | SOC | DPO | LEGAL | CISO | BOARD |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Define the guardrail standard (catalog + decision guide) | I | C | C | C | R | **A/R** | C | C | C | C | I |
| Classify the use case risk tier | **A** | R | I | I | C | C | I | C | C | I | C |
| Select guardrails for the application | **A** | R | C | C | R | C | I | C | I | I | - |
| Implement app guardrails (input / retrieval / output / agent) | I | **A/R** | C | - | C | C | I | C | - | - | - |
| Implement gateway / pipeline / cloud guardrails | I | C | **A/R** | R | C | C | I | - | - | - | - |
| Tune thresholds and detectors | C | **A/R** | C | C | C | I | C | C | - | - | - |
| Test and red-team guardrails | I | C | C | C | **A/R** | C | I | - | - | I | - |
| Approve a mode change (shadow -> warn -> block) | C | R | C | C | C | **A** | I | C | - | C | - |
| Request an exception | **A/R** | C | C | C | C | C | I | C | C | I | I |
| Approve an exception (tier rules) | I | - | - | - | C | R | I | C | C | **A** | C |
| Monitor guardrail events | I | C | R | C | I | I | **A/R** | - | - | - | - |
| Triage and respond to guardrail incidents | C | R | R | R | C | C | R | R | C | **A** | I |
| Quarterly review and metrics | C | C | C | C | R | R | R | C | C | C | **A** |
| Retire a rule | I | C | C | C | R | **A** | C | C | - | I | I |

Notes on the rows:

- **Classify the tier:** the AI Governance Board ratifies every Tier 3 classification. Sign-off by tier is AI Product Owner (Tier 1), + Security Architect (Tier 2) and AI Governance Board (Tier 3), as in 07.
- **Select guardrails:** start from the [guardrail-selector](labs/guardrail-selector/README.md) output. Leaving out a required rule is an exception, not a design choice.
- **Implement:** the Cloud Security Engineer is R for SCP / Azure Policy / Org Policy. Platform is A/R for the gateway and pipeline templates.
- **Approve a mode change:** "A" means the rule's `approver_role` in the catalog. The Security Architect is the default, so the column shows ARCH. A Tier 3 change into or out of `block` needs a second approver, and relaxing a Tier 3 block needs Risk Owner / CISO.
- **Approve an exception:** the rule's `approver_role` is R and signs; Risk Owner / CISO is A for the residual risk. See the tier rules in [section 4](#4-exception-process).
- **Monitor:** the SOC watches security signals (GR-OPS-004). Platform watches detector health and fail-open counts (GR-OPS-006).
- **Respond:** the DPO is R as soon as personal data is involved, because the notification clock starts (GDPR Art. 33: 72 hours; verify the DPDP timeline at source).
- **Quarterly review:** this is an input to the ISO/IEC 42001 management review (clause 9.3, verify) and NIST AI RMF Govern and Manage.

---

## 3. Separation of duties

| Rule | Why | Where it is enforced |
|---|---|---|
| The **requester of a change or exception never approves it** | One mistake or one compromised account must not be enough | `engine.py` rejects self-approval; templates have separate approver rows |
| A rule's **owner role ≠ approver role** | The person who tunes a rule should not sign off their own tuning | Catalog validation (`validate_catalog`) fails if they are the same |
| Only the **rule owner, the AI Product Owner or the Security Architect** may request a mode, stage or threshold change | A SOC analyst who is tired of alerts must not switch a rule to `log` | `request_change` role check |
| **Tier 3 block-mode changes need two independent approvers** (into or out of `block`) | Blocking customers, or no longer blocking attackers, are both high-impact | `request_change` |
| **Relaxing a Tier 3 block** (block → warn, log or off) needs **Risk Owner / CISO** as one approver | It is a risk acceptance, not a technical tweak | `request_change` |
| **AI-authored changes** (Kiro, Copilot) need a human reviewer who is not the requester | The assistant cannot be the second pair of eyes for itself | GR-CODE-007, GR-PIPE-001 |
| **Rules files and guardrail configuration are code** and go through CODEOWNERS review | A rules-file backdoor is a guardrail change | GR-CODE-001, GR-PIPE-007 |
| **Break-glass** access is logged and reviewed within one working day | Emergencies happen; silent ones are the problem | GR-PIPE-001 bypass events, GR-OPS-001 |

---

## 4. Exception process

An exception is a documented, approved, time-limited permission for **one application** to run **one rule** in a weaker mode. Use [`templates/exception-request.md`](templates/exception-request.md). The general model (exception register, non-waivable findings, the release gate that respects expiry) is in [07-ai-governance lesson 02, section 2.5](../07-ai-governance/02-roles-policies-and-operating-model.md#25-exceptions-the-safety-valve).

1. **Request.** The AI Product Owner (or the rule owner) fills in the template: rule, scope, current → requested mode, reason, compensating control, residual risk, expiry and exit plan.
2. **Check.** The tooling checks the rules in the table below. It rejects self-approval, missing compensating controls, durations over the limit and non-waivable rules.
3. **Approve.** The approvers sign in the ticket or the tool. The decision, approved or rejected, goes to the audit log.
4. **Apply.** The policy engine applies the exception mode **only** to that rule, that app and that scope, and only between the start and expiry dates.
5. **Monitor.** The exception stays visible on the dashboard. The SOC knows the affected detections.
6. **Expire.** On the day after expiry the normal mode comes back automatically. A renewal is a new request with new evidence.

| | Tier 1 | Tier 2 | Tier 3 |
|---|---|---|---|
| Approvers | The rule's `approver_role` | The rule's `approver_role`, **+ Risk Owner / CISO** if the rule is high or critical severity | The rule's `approver_role` **+ Risk Owner / CISO**. If the CISO is the approver role, the second approver is the AI Governance Board |
| Maximum duration | 90 days | 60 days | 30 days |
| Compensating control | Recommended | **Required** | **Required**, and live before the start date |
| Non-waivable | - | - | `hard` + `critical` rules (at catalog v1.0.0: GR-RAG-001, GR-OUT-002, GR-AGT-002, GR-AGT-005, GR-AGT-007, GR-CODE-002, GR-PIPE-004, GR-DATA-002) |
| Informed | SOC | SOC, Risk Owner / CISO | SOC, AI Governance Board (exception register at each meeting) |

07's tier table gives the same approvers in short form, and the [guardrail-policy-engine lab](labs/guardrail-policy-engine/README.md) enforces exactly this table.

**DBA analogy.** This is the CAB with a timer. A change approved for the Saturday window does not stay approved forever. When the window closes, the old configuration is the standard again.

---

## 5. Rollout lifecycle: shadow → warn → block

![Guardrail rollout lifecycle: shadow, warn, enforce, with tuning and exception loops](../images/gr-rollout-lifecycle.svg)

| Stage | What users see | What you measure | Exit criteria to move on | Who approves |
|---|---|---|---|---|
| **Shadow** (log only) | Nothing | Fires, labelled TP/FP, detection on the red-team set, latency p95, detector errors, cost | ≥ 20 labelled events (more for high volume); FP rate ≤ 5 %; detection ≥ 80 % with every miss added to the regression suite; p95 within budget (for example 150 ms); errors < 0.5 % | The rule's `approver_role` |
| **Warn** | A warning; nothing is stopped | The same metrics on warn traffic, user complaints, support tickets | The same criteria still met; the blocked-user runbook is ready; rollback is tested | The rule's `approver_role`; **two approvers at Tier 3** (the next step is `block`) |
| **Enforce** (block, redact or escalate) | Blocked, redacted or held for approval | Block rate, FP rate from sampled reviews, bypass rate from red-team runs, MTTR | Steady state; reviewed on the tier cadence | Relaxing it at Tier 3: two approvers incl. Risk Owner / CISO |

Rules for the lifecycle:

- **Soft rules start in shadow; deterministic hard rules can start enforced.** The selector does this automatically: an ACL pre-filter has no "false positive" to tune, but a classifier does.
- **No skipping stages.** Shadow → enforce is rejected; go through warn.
- **Tuning is a change.** A threshold change goes through a change request ([`templates/guardrail-change-request.md`](templates/guardrail-change-request.md)), and you re-measure after it.
- **Use the checklist:** [`templates/rollout-checklist.md`](templates/rollout-checklist.md).
- **Fail mode is part of the rollout.** Test what happens when the detector times out before you enforce. Tier 3 fails closed on every runtime path (07).

The [policy-engine lab](labs/guardrail-policy-engine/README.md) runs this whole loop. A shadow week at threshold 1 gives a 41 % FP rate and the promotion is rejected. Tuning to threshold 3 gives 0 % FP and 90 % detection. Then shadow → warn → enforce, with the second approver required at Tier 3.

---

## 6. Tuning and metrics

| Metric | Definition | Target / signal | Owner | Source |
|---|---|---|---|---|
| **Block rate** | blocked / total requests, per rule and app | Watch for sudden change (± 50 % week on week) | Rule owner | GR-OPS-001 decision log |
| **False-positive rate** | benign fires / all fires, from labelled samples | ≤ 5 % before enforce; investigate any rise | Rule owner + SOC | Sampled reviews, user complaints |
| **Bypass rate** | red-team attacks not stopped / attacks tried, per release | Release gate: ASR ≤ 5 %, no Critical (see the [scorecard](../cheat-sheets/labs/red-team-scorecard/README.md)) | AppSec | GR-PIPE-007 regression suite |
| **Detection rate** | 1 − bypass rate on the labelled attack set | ≥ 80 % to promote | AppSec | Shadow evidence |
| **Latency p95** | p95 time the guardrail adds | Within the tier budget (e.g. 150 ms) | Platform | Gateway / APM |
| **Cost** | guardrail cost per 1,000 requests; daily AI spend vs baseline | Within budget; spike alert at 3× (GR-OPS-003) | Platform + AI Product Owner | Billing, gateway |
| **Fail-open count / detector error rate** | timeouts and errors where the request was allowed unchecked | 0 at Tier 3; alert on any burst (GR-OPS-006) | Platform | Detector health |
| **Exceptions open / expired / renewed** | count and age by tier | No expired exception still applied; renewals ≤ 1 per rule per year | Risk Owner / CISO | Exception register |
| **MTTR** | time from guardrail alert to containment | Tier 3: hours, not days | SOC | Incident tickets |
| **Coverage** | share of Tier 2/3 apps with every required rule enforced | 100 % for Tier 3 | Security Architect | Selector output vs deployed policies |

A low block rate is not good news by itself: it can mean "no attacks" or "detector broken". Always read it next to the bypass rate and the fail-open count.

---

## 7. Review cadence

| When | What | Who |
|---|---|---|
| Daily / continuous | Guardrail alerts, fail-open bursts, cost spikes | SOC Analyst, Platform / DevOps Engineer |
| Weekly | FP samples, user complaints, tuning backlog; exceptions expiring next week | Rule owners, SOC |
| Monthly | Metrics per app; new red-team findings → regression tests; catalog change requests | AppSec, Security Architect |
| Quarterly | **Tier 3** apps: full review (metrics, exceptions, incidents, model changes); report to the AI Governance Board | Security Architect, AI Product Owners, CISO |
| Half-yearly | **Tier 2** apps: review | AI Product Owner, Security Architect |
| Yearly | **Tier 1** apps; the catalog and standard as a whole; retire rules no longer needed | Security Architect, AI Governance Board |
| On event | Model or provider change, new tool, new data source, incident, new regulation → re-run the selector and the regression suite | AI Product Owner (triggers), AppSec |

The cadence by tier matches 07's tier table.

---

## 8. SOC hand-off

Guardrail events are security telemetry. The SOC gets them the way it gets EDR or WAF alerts.

| Item | What the SOC receives |
|---|---|
| **Event fields** | time, app id, tier, rule id and version, mode, stage, action, score/detail, request id, hashed user id, session id, model and guardrail version, exception id if any |
| **Alert rules (GR-OPS-004)** | Repeated injection blocks from one user or IP; a block spike on one rule; new tool-call patterns; fail-open bursts; denied retrievals of Restricted documents; HITL rejections on high-value actions; cost spike × 3 |
| **Severity** | Rule severity × tier: a critical rule firing on Tier 3 is a P1 candidate; a low rule on Tier 1 is informational |
| **First actions** | Confirm the decision log entry and its hash chain; check for an active exception; look up the user's other sessions; check whether the action completed or was held |
| **Containment options** | Raise the mode (warn → block) as an emergency change; disable the tool or agent with the kill switch (GR-OPS-005); revoke the session or credentials; roll back the model or prompt version |
| **Escalation** | AI/ML Engineer (rule owner) for tuning or bugs; Data Owner / DPO for personal data; Risk Owner / CISO for P1; the AI Product Owner for user communication |
| **Closure** | Root cause, whether the guardrail worked, a new regression test, and a tuning or change request if needed |

Playbooks: [AI SOAR playbooks lab](../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/README.md) · [AI incident playbook template](../00-program/templates/ai-incident-playbook.md) · [AI incidents in the model lifecycle](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md) · [cloud incident response](../cybersecurity-track/10-cloud-security/06-cloud-incident-response.md).

### 8.1 The eight-stage request pipeline: owners and logs

The RACI above is by activity. During an incident the SOC needs it by **stage**: "the leak got past stage 7, who owns stage 7, and what did stage 7 log?" A common way to draw one request is eight stages. Each stage has one owning role (from the role cards in section 1), the rules it runs, and the log record it must write.

| # | Stage | What happens | Owner (role) | Rules | What gets logged |
|---|---|---|---|---|---|
| 1 | **Prompt in** | Gateway receives the request: authentication, size and token limits, rate limits, normalisation | Platform / DevOps Engineer | GR-IN-006, GR-OPS-002, GR-IN-002 | request ID, hashed user ID, app ID, size, limit decisions |
| 2 | **Access check** | Who is the user, and which data, tools and models may this app use for them (on-behalf-of identity) | Platform / DevOps Engineer (identity at the gateway); Cloud Security Engineer (model and endpoint allowlist) | GR-AGT-004, GR-CLD-001, GR-CLD-004 | identity and groups resolved, scopes granted, deny reasons |
| 3 | **Trusted data** | Retrieval with the ACL pre-filter, source allowlist and labels; untrusted content is marked as data | AI/ML Engineer (filter); Data Owner / DPO (the ACLs and labels themselves) | GR-RAG-001, GR-RAG-002, GR-RAG-003 | chunk IDs and labels returned, chunks denied by ACL, sources |
| 4 | **PII masking** | Personal data and secrets redacted from the prompt and retrieved text before the model or the logs see them | Data Owner / DPO (entity list, policy); AI/ML Engineer builds it | GR-IN-003, GR-DATA-001 | entity types and counts redacted (never the values) |
| 5 | **Injection scan** | The prompt **and the retrieved or tool content** are screened for direct and indirect injection | AI/ML Engineer; Application Security / Security Champion tests it | GR-IN-001, GR-IN-007, GR-RAG-004 | score, verdict, which input (prompt, chunk, tool output), mode and stage |
| 6 | **Model** | Approved model and region, pinned version, versioned system prompt, fallback route with the same guardrails | Cloud Security Engineer (allowlist, region); Platform / DevOps Engineer (routing, fallback) | GR-CLD-001, GR-CLD-002, GR-OPS-005, GR-OPS-008 | model and version, route (primary or fallback), prompt version, tokens, latency |
| 7 | **Output check** | Secret and PII DLP, safety classifier, grounding and citation checks, schema and rendering sanitisation | AI/ML Engineer; Application Security / Security Champion owns leak detection | GR-OUT-001 to GR-OUT-006, GR-RAG-005 | each verdict with rule ID, citations accepted or rejected, what was redacted or blocked |
| 8 | **Deliver** | Render the reply, or send the tool call through approval; SOC detections run on the stream | AI Product Owner (approval thresholds, user wording); SOC Analyst (monitoring) | GR-AGT-002, GR-OUT-004, GR-OPS-004 | approval request and decision (who, when, exact action), delivered or held, alert IDs |

Three notes on the order:

- **Normalise and decode before you scan** (stage 1 before stage 5), or an encoded payload walks past the scanner. 02 [§1](02-ai-llm-guardrails.md#1-the-request-path) draws the same path with the input checks before retrieval; both are fine as long as retrieved and tool content gets its own injection scan.
- **PII masking before the injection scan** keeps personal data out of a third-party detector and its logs. If your detector must see raw text, run it in-tenancy and keep its logs redacted.
- **Stage 6 includes the fallback.** A fallback route must pass through the same stages 2-7 with the same rules ([07 §5.2](07-which-guardrail-when.md#52-fallback-paths-the-backup-route-needs-the-same-guardrails)).

**How to check that every stage really runs** (an AI-drawn architecture diagram or a vendor's "end-to-end protection" slide proves nothing): pick one request ID and ask for its log records. You should get one record per stage, all with the same request ID. A missing stage means a control that is not running, or not logging, which for the SOC is the same thing. Illustrative KQL over a custom table (use your own table and stage names):

```kusto
AIGuardrailDecisions_CL
| where TimeGenerated > ago(1h)
| summarize stages = make_set(Stage) by RequestId, Route
| where array_length(stages) < 8
| summarize incomplete_requests = count() by Route
```

If the fallback route shows up here and the primary does not, the fallback is skipping stages.

---

## 9. Scenario: the Monday-morning block storm

The customer support bot with refunds (Tier 3) promoted GR-IN-001 (prompt-injection classifier) to `block` on Friday. On Monday a marketing email tells customers to "ignore the previous delivery notice". 6 % of chats are now blocked.

| Time | Who (role) | What happens | Rule / process |
|---|---|---|---|
| 08:10 | SOC Analyst | Block-spike alert on GR-IN-001. Samples show real customers, no attack pattern | GR-OPS-004, triage |
| 08:25 | AI Product Owner | Asks the AI/ML Engineer to switch the rule to `log` | **Rejected:** relaxing a Tier 3 block needs two approvers incl. Risk Owner / CISO |
| 08:40 | AI Product Owner | Raises an **exception**: GR-IN-001 → `warn` for 7 days. Compensating control: GR-AGT-007 taint rule and GR-AGT-002 HITL stay in `block` / `escalate`, so an injected prompt still cannot issue a refund; the SOC reviews warn events daily | Exception process, Tier 3 |
| 08:55 | Application Security + Risk Owner / CISO | Approve. The AI Product Owner cannot approve her own request | Separation of duties |
| Day 1-3 | AI/ML Engineer | Adds "ignore the previous delivery notice" to the benign set, tunes the classifier, re-measures in the warn stage | Change request, tuning |
| Day 4 | AppSec + Security Architect | Approve warn → enforce again with the new evidence (two approvers, Tier 3) | Rollout lifecycle |
| Day 8 | (nobody) | The exception would have expired anyway; the block would have come back on its own | Auto-expiry |
| Quarterly review | AI Governance Board | Sees one exception, its duration, the FP spike and the fix | Metrics |

What made this safe: the soft rule was relaxed only for a week, with a compensating hard control, and two people who did not request it signed.

---

## 10. How the labs implement this

| Operating-model rule | Lab code | Test |
|---|---|---|
| Tier by score + "highest criterion wins" | `guardrail-selector/selector.py` `score_profile`, `tier_criteria` | `test_each_fixture_gets_the_expected_tier`, `test_highest_criterion_wins_over_the_score` |
| Every selected rule has an owner and approver | `selector.owner_gaps` | `test_no_rule_selected_without_an_owner` |
| Owner role ≠ approver role, valid roles and modes | `selector.validate_catalog` | `test_validation_catches_broken_rules` |
| Shadow / warn / enforce, fail-open vs fail-closed | `guardrail-policy-engine/engine.py` `effective`, `Engine.evaluate` | `test_shadow_stage_logs_only_and_never_blocks`, `test_fail_closed_blocks_and_fail_open_allows_on_timeout` |
| Exit criteria for promotion; no stage skipping | `exit_criteria_failures`, `request_change` | `test_promotion_needs_evidence_and_cannot_skip_warn` |
| SoD, role authorisation, two approvers at Tier 3 | `request_change`, `_approvers_ok` | `test_self_approval_of_a_change_is_rejected`, `test_role_authorisation_for_mode_changes`, `test_tier3_block_needs_two_approvers` |
| Exceptions: tier approvers, duration, compensating control, non-waivable, expiry | `request_exception`, `active_exception` | `test_exception_rules_by_tier`, `test_exception_applies_until_expiry_then_block_returns` |
| Tamper-evident audit log | `AuditLog` | `test_audit_log_is_hash_chained_and_detects_tampering` |
| RACI has one A per row and matches this page | `templates/raci.csv` | `test_raci_csv_has_one_accountable_per_activity_and_valid_roles`, `test_raci_table_in_09_matches_csv` |

---

## 11. Interview questions

<details><summary><b>Q1. Who should own a guardrail rule, and who should approve changes to it?</b></summary>
The owner is the role that builds and tunes it: usually the AI/ML Engineer for app rails, Platform for gateway and pipeline rules, the Cloud Security Engineer for cloud policies, and the DPO for PII rules. The approver is a different role with the authority to accept the trade-off: AppSec or the Security Architect for most rules, the DPO or Legal for data rules, and Risk Owner / CISO for high-impact actions. Owner ≠ approver is enforced in the catalog, and the person who requests a change never approves it. At Tier 3, block-mode changes need a second approver.
</details>

<details><summary><b>Q2. A business owner wants a noisy guardrail switched off today. What do you do?</b></summary>
Don't switch it off; scope the problem. Check the false-positive samples with the SOC. If the noise is real, raise a time-boxed exception for that one rule: warn instead of block, for days, not months. Add a compensating control (keep the hard controls such as HITL and taint rules in block, and have the SOC review the warn events). It needs approvers who did not request it; at Tier 3 that is the rule's approver plus Risk Owner / CISO. Meanwhile tune the rule and re-promote it with fresh evidence. The exception expires on its own, so the block returns even if everybody forgets.
</details>

<details><summary><b>Q3. How do you know a guardrail is ready to move from shadow to block?</b></summary>
Exit criteria agreed in advance: enough labelled events, a false-positive rate at or below the target (5 % here), a detection rate on the red-team set at or above the target (80 %) with every miss added to the regression suite, latency p95 within budget, and a low detector error rate. Then a warn stage, because users change behaviour when they see warnings, and a tested rollback. At Tier 3 the step into block needs two approvers. Never skip a stage.
</details>

<details><summary><b>Q4. Which metrics would you put on a guardrail dashboard for the CISO?</b></summary>
Per tier and app: block rate and its trend, false-positive rate from sampled reviews, red-team bypass rate per release, fail-open count and detector error rate, latency p95 and cost, exceptions open, expired and renewed, and MTTR for guardrail incidents. Add coverage: the share of Tier 3 apps with every required rule enforced. Read block rate together with bypass and fail-open counts: a quiet dashboard can mean a broken detector.
</details>

<details><summary><b>Q5. How do guardrail events reach the SOC, and what does the SOC do with them?</b></summary>
Every decision is logged with the rule id, version, mode, stage, action, request id and hashed user id to the SIEM, in a tamper-evident store. Detection rules turn patterns into alerts: repeated injection blocks, block spikes, fail-open bursts, denied Restricted retrievals, refused high-value actions, cost spikes. The SOC triages with the decision log and the exception register, contains (emergency mode raise, kill switch, credential revoke, rollback), escalates to the rule owner, the DPO or the CISO, and closes with a regression test and, if needed, a tuning change. Severity is rule severity × tier.
</details>

<details><summary><b>Q6. Walk me through one AI request and who owns each step.</b></summary>
Prompt in at the gateway (Platform: authentication, limits, normalisation), access check (Platform for identity, Cloud Security for the model and endpoint allowlist), trusted data (AI/ML Engineer builds the ACL pre-filter, the Data Owner owns the ACLs and labels), PII masking (DPO owns the entity policy), injection scan on the prompt and on retrieved and tool content (AI/ML Engineer, tested by AppSec), model (approved, pinned version, fallback with the same guardrails), output check (DLP, safety, grounding and citations, schema), and deliver (the AI Product Owner sets approval thresholds, the SOC monitors). Every stage writes a log record with the same request ID, so I can prove each one ran. A request with fewer records than stages is a finding.
</details>

---

## References

- This handbook: [01 Fundamentals](01-guardrail-fundamentals.md) (modes, fail-open vs fail-closed) · [07 Which guardrail when](07-which-guardrail-when.md) (tiers, sign-off, cadence) · [08 Rules catalog](08-rules-catalog.md) · Labs: [guardrail-selector](labs/guardrail-selector/README.md), [guardrail-policy-engine](labs/guardrail-policy-engine/README.md) · Templates: [policy](templates/guardrail-policy.json), [exception](templates/exception-request.md), [change request](templates/guardrail-change-request.md), [rollout checklist](templates/rollout-checklist.md), [RACI](templates/raci.csv)
- Repo governance: [07-ai-governance lesson 02 (roles, policies, operating model, exceptions)](../07-ai-governance/02-roles-policies-and-operating-model.md) · [lesson 03 (AI risk management)](../07-ai-governance/03-ai-risk-management.md) · [lesson 06 (model approval lifecycle and AI incidents)](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md)
- NIST AI RMF 1.0 (Govern, Map, Measure, Manage) and NIST AI 600-1: https://www.nist.gov/itl/ai-risk-management-framework
- ISO/IEC 42001:2023 (clause 5 leadership and roles, clause 9 performance evaluation, Annex A.3 internal organization; verify against your copy): https://www.iso.org/standard/42001
- NIST SP 800-61 Rev. 3, Incident Response Recommendations (2025; verify): https://csrc.nist.gov/pubs/sp/800/61/r3/final
- The IIA Three Lines Model (2020): https://www.theiia.org/
- OWASP GenAI Security Project (LLM Top 10, Agentic Top 10, governance checklist): https://genai.owasp.org/
