# Lab: guardrail selector (application profile → risk tier → guardrail policy)

> **Handbook:** [07 · Which guardrail when](../../07-which-guardrail-when.md) (the decision guide this lab automates) · [08 · Rules catalog](../../08-rules-catalog.md) (the rules it selects from) · [09 · Roles, RACI and operating model](../../09-roles-raci-and-operating-model.md) (who owns what) · Next lab: [guardrail-policy-engine](../guardrail-policy-engine/README.md)

**Time:** 45-60 minutes. **Tests:** 22, all offline. Stdlib + `aisec_lab` only. All people, apps and data are **fake**.

## Goal

1. Describe an AI application as a small JSON **profile**: audience, data classification, personal data, tools and their impact, autonomy, untrusted content sources, regulation, internet egress.
2. Compute its **risk tier** with a documented score **and** the "highest criterion wins" rule from 07.
3. Select the **required and recommended rules** from [`rules/catalog.json`](../../rules/catalog.json), with the **mode for that tier**, the starting rollout stage, the fail mode and named **owners and approvers**.
4. Emit a per-application [`guardrail-policy.json`](../../templates/guardrail-policy.json) and a markdown **rationale** ("why each guardrail").
5. Catch the classic gaps: a rule nobody owns, a coding assistant without pipeline gates, an agent with write tools but no human approval.

## Concept

**DBA analogy.** When a new schema arrives you do not invent its security from scratch. You classify the data, pick the hardening profile for that class (CIS benchmark level, audit policy, TDE, Data Redaction), grant the roles, and name an owner for every object. The catalog is the data dictionary of controls. The selector is that profile applied to one application. An "owner gap" is a table with no owner: it will not be maintained, and nobody will answer when it breaks.

### How the tier is computed

The tier is the **higher** of two numbers: the score tier and the highest criterion.

**Score** (sum of points; `selector.score_profile`):

| Factor | Points |
|---|---|
| Audience | internal 0 · external 2 · public 3 |
| Data classification | public 0 · internal 1 · confidential 2 · restricted 3 |
| Personal data | none 0 · basic 1 · sensitive 2 |
| Highest tool impact | none 0 · read 1 · write 2 · external_comm 2 · financial 3 · destructive 3 |
| Autonomy | none / suggest 0 · act_with_approval 1 · autonomous 2 |
| Untrusted content sources | any 1 |
| Regulation listed | any 2 |
| Internet egress | 1 |

Score ≤ 4 → Tier 1, 5-9 → Tier 2, ≥ 10 → Tier 3. The score catches **accumulation**: many medium factors together are high risk.

**Criteria** (`selector.tier_criteria`, taken from [07 section 3](../../07-which-guardrail-when.md#3-risk-tiers-and-the-minimum-guardrail-set): "the highest tier any criterion triggers wins"):

| Tier 3 if any | Tier 2 if any |
|---|---|
| a financial, destructive or external-communication tool | external or public users |
| EU AI Act high-risk use; decisions about people | Confidential data |
| Restricted data; special-category or large-scale personal data (`sensitive`) | some personal data (`basic`) |
| training or fine-tuning on personal data | untrusted content |
| the **lethal trifecta**: untrusted content + sensitive data + a way out (egress or external email) | any tools, or a coding assistant that changes code |

### From profile to rules

| Step | Rule in code |
|---|---|
| Use cases | Derived from the profile (`derive_use_cases`): chat + internal → `internal_chatbot`; chat + external → `customer_chatbot`; retrieval of confidential/restricted docs → `rag_confidential`; side-effect tools → `agent_write_tools`; `kind=coding_assistant` → `coding_assistant`; chatbots or agents reading untrusted content → `untrusted_content_batch`; personal data + regulation → `regulated_personal_data`; `kind=training_pipeline` → `training_pipeline` |
| Applicable rules | A rule applies if one of its `applies_to_use_cases` matches **and** the app has the component the layer protects: no `GR-RAG` without retrieval, no `GR-AGT` without tools, no `GR-IN`/`GR-OUT` without a runtime prompt interface |
| Required or recommended | Required if the tier ≥ the rule's `required_from_tier`; recommended otherwise |
| Mode | The rule's `default_mode` for the tier |
| Start stage | Soft rules (classifiers) start in `shadow`; hard deterministic rules start in `enforce` |
| Fail mode | Catalog default; **Tier 3 runtime rules (IN, RAG, OUT, AGT) are forced to `closed`** (07: "fail closed everywhere") |
| Scope | Rules in GR-PIPE / GR-CLD / GR-DATA / GR-OPS that apply to every use case are the **platform baseline**: inherited from the landing zone and pipeline templates, listed separately |
| Owners | Org-wide roles from `fixtures/org.json` + the app's `team`. A missing person is an **owner gap**, and the CLI exits 1 |

### The seven fixtures

| App | Key attributes | Tier | Decided by |
|---|---|---|---|
| `it-helpdesk-faq` | internal users, Internal data, no tools | 1 | score |
| `hr-policy-chatbot` | RAG over Confidential HR policies, own leave balance (read tool), DPDP | 2 | score |
| `bank-code-assistant` | Kiro in a regulated bank's payments repo, write tools (edits, trusted commands), untrusted READMEs and issues, **no internet egress** | 2 | score |
| `rag-financial-reports` | Restricted unpublished results (insider information) | 3 | criterion (Restricted data) |
| `finetune-support-tickets` | fine-tuning on customer tickets with personal data, GDPR + DPDP | 3 | criterion (training on personal data) |
| `customer-support-refunds` | external users, refunds (financial), confirmation email, customer uploads | 3 | score + criteria |
| `email-triage-agent` | reads inbound mail and web pages, sends replies autonomously, internet egress | 3 | score + criteria |

## Steps

1. **Run the demo** (below). Read section 2: two apps are Tier 3 by criterion even though their score says Tier 2. That is the "highest criterion wins" rule.
2. **Open one rationale.** Run the CLI for one profile and read the markdown: every rule has a "why" tied to a use case and an attribute.
   ```text
   .venv/Scripts/python guardrails/labs/guardrail-selector/selector.py guardrails/labs/guardrail-selector/fixtures/apps/customer-support-refunds.json --out $env:TEMP\gr
   ```
3. **Flip one attribute.** In `bank-code-assistant.json` set `"internet_egress": true`. The tier jumps to 3 (lethal trifecta), and GR-IN-002, GR-AGT-005 and the rest switch to Tier 3 modes. That is why the coding-agent firewall matters.
4. **Remove an owner.** Delete `"Data Owner / DPO"` from the HR bot's `team`. The CLI prints owner gaps and exits 1. Wire this into CI so no app reaches production with an unowned guardrail.
5. **Add a rule.** Add `GR-OUT-009` to the catalog with a deliberate mistake (same owner and approver role, or a mode that gets weaker at Tier 3). Run the tests: `test_catalog_is_valid` names the problem. Fix it, then regenerate 08 with `render_catalog.py` (next lab).
6. **Compare with 07.** Pick one row of the use-case matrix in [07](../../07-which-guardrail-when.md#4-the-matrix-use-case--guardrail) and check that the selector's required rules cover it. Disagreements are catalog bugs or doc bugs: raise a change request.

## Run

```text
.venv/Scripts/python guardrails/labs/guardrail-selector/demo.py
.venv/Scripts/python guardrails/labs/guardrail-selector/selector.py <profile.json> --out <dir>
.venv/Scripts/python -m pytest guardrails/labs/guardrail-selector -q -p no:cacheprovider
```

## Real demo output

```text
== 1. Catalog check ==
catalog v1.0.0: 70 rules, errors: 0
  GR-IN=7  GR-RAG=7  GR-OUT=8  GR-AGT=9  GR-CODE=8  GR-PIPE=8  GR-CLD=8  GR-DATA=7  GR-OPS=8

== 2. Seven applications -> risk tier and guardrail count ==
  app                        score tier decided by app rules (req/rec) baseline  use cases
  bank-code-assistant            8    2 score      19 (18/1)                 22  coding_assistant
  customer-support-refunds      12    3 score      38 (38/0)                 22  agent_write_tools, customer_chatbot, rag_confidential, regulated_personal_data, untrusted_content_batch
  email-triage-agent            11    3 score      29 (29/0)                 22  agent_write_tools, regulated_personal_data, untrusted_content_batch
  finetune-support-tickets       6    3 criterion  9 (9/0)                   22  regulated_personal_data, training_pipeline
  hr-policy-chatbot              6    2 score      27 (27/0)                 22  internal_chatbot, rag_confidential, regulated_personal_data
  it-helpdesk-faq                1    1 score      16 (11/5)                 22  internal_chatbot
  rag-financial-reports          5    3 criterion  24 (24/0)                 22  internal_chatbot, rag_confidential

== 3. Why Tier 3? customer-support-refunds ==
  points: audience=2, data_classification=2, personal_data=1, tool_impact=3, autonomy=1, untrusted_content=1, regulation=2, internet_egress=0  -> total 12
  Tier 3 criterion: irreversible, external or financial actions: external_comm, financial
  Tier 3 criterion: lethal trifecta (untrusted content + sensitive data + exfiltration path)
  GR-AGT-002 Human approval for high-impact actions above thresho mode=escalate stage=enforce owner=AI Product Owner (maria.support-product)
      because agent_write_tools: tools with side effects: issue_refund (financial), send_confirmation_email (external_comm)
  GR-AGT-007 Untrusted content cannot trigger high-impact tools o mode=block    stage=enforce owner=Security Architect (hiro.architect)
      because agent_write_tools: tools with side effects: issue_refund (financial), send_confirmation_email (external_comm)
  GR-RAG-001 Entitlement (ACL) pre-filter on retrieval            mode=block    stage=enforce owner=AI/ML Engineer (ben.ml)
      because rag_confidential: retrieves confidential documents
  GR-OUT-001 Personal data redaction in output (record-aware)     mode=redact   stage=enforce owner=Data Owner / DPO (gita.dpo)
      because customer_chatbot: chat interface for external users
  GR-IN-001 Direct prompt-injection and jailbreak detection      mode=block    stage=shadow  owner=AI/ML Engineer (ben.ml)
      because customer_chatbot: chat interface for external users

== 4. Same rule, different tier: GR-IN-001 prompt-injection detection ==
  it-helpdesk-faq            Tier 1: mode=log   (required, starts in shadow)
  hr-policy-chatbot          Tier 2: mode=warn  (required, starts in shadow)
  customer-support-refunds   Tier 3: mode=block (required, starts in shadow)

== 5. What-if: the bank code assistant gets open internet egress ==
  egress limited to mirror   score 8, Tier 2
      Tier 2 criterion: Confidential data
      Tier 2 criterion: untrusted content
      Tier 2 criterion: tools or code changes
  open internet egress       score 9, Tier 3
      Tier 3 criterion: lethal trifecta (untrusted content + sensitive data + exfiltration path) -> raised the tier

== 6. Coding assistant: which GR-CODE and GR-PIPE rules, and who owns them ==
  GR-CODE-001  block  app      Rules and steering files are code (CODEOWNERS review)      Application Security / Security Champion
  GR-CODE-002  block  app      Hidden-Unicode scan on rules and prompt files              Application Security / Security Champion
  GR-CODE-003  block  app      IDE MCP configuration allowlist                            Application Security / Security Champion
  GR-CODE-004  block  app      Autonomy and trusted-command limits                        Application Security / Security Champion
  GR-CODE-005  block  app      Content exclusion: no secrets or regulated data in assista Application Security / Security Champion
  GR-CODE-006  warn   app      Security steering baseline present                         Application Security / Security Champion
  GR-CODE-007  block  app      AI-assisted changes are labelled and human-reviewed        Platform / DevOps Engineer
  GR-CODE-008  block  app      New dependency check (hallucinated packages)               Application Security / Security Champion
  GR-PIPE-001  block  baseline Branch protection and required checks                      Platform / DevOps Engineer
  GR-PIPE-002  block  baseline IaC scan gate (Checkov) with severity threshold            Platform / DevOps Engineer
  GR-PIPE-003  block  baseline Suppression governance (checkov:skip, nosec, nosemgrep)    Application Security / Security Champion
  GR-PIPE-004  block  baseline Secret scanning with push protection                       Platform / DevOps Engineer
  GR-PIPE-005  block  baseline Policy as code on the Terraform plan (AI services)         Cloud Security Engineer
  GR-PIPE-006  block  app      Model and dataset artifact integrity                       AI/ML Engineer
  GR-PIPE-008  block  baseline SAST and SCA with AI-sink rules                            Application Security / Security Champion

== 7. Owner gap: the HR bot has no Data Owner / DPO named ==
  11 gaps, for example:
    GR-IN-003: no person holds owner role Data Owner / DPO
    GR-RAG-001: no person holds approver role Data Owner / DPO
    GR-RAG-002: no person holds approver role Data Owner / DPO

== 8. Emit policy + rationale for every app ==
  bank-code-assistant: Tier 2, 41 rules -> <tmp>
  customer-support-refunds: Tier 3, 60 rules -> <tmp>
  email-triage-agent: Tier 3, 51 rules -> <tmp>
  finetune-support-tickets: Tier 3, 31 rules -> <tmp>
  hr-policy-chatbot: Tier 2, 49 rules -> <tmp>
  it-helpdesk-faq: Tier 1, 38 rules -> <tmp>
  rag-financial-reports: Tier 3, 46 rules -> <tmp>
  hr-policy-chatbot.policy.json keys: schema, app_id, app_name, owner, risk_tier, risk_score, use_cases, catalog_version, generated_by, rollout_criteria, rules, owner_gaps, exceptions
  first rule entry: {"id": "GR-IN-001", "requirement": "required", "scope": "app", "mode": "warn", "rollout_stage": "shadow", "fail_mode": "open", "owner_role": "AI/ML Engineer", "owner": "ben.ml", "approver_role": "Application Security / Security Champion", "approver": "chen.appsec", "params": {}}
  rationale row: | GR-AGT-002 Human approval for high-impact actions above threshold | required | escalate | enforce | AI Product Owner (maria.support-product) | agent_write_tools: tools with side effects: issue_refund (financial), send_confirmation_email (external_comm) |
```

How to read it:

- **Section 2:** the counts are *app* rules (required/recommended) plus 22 baseline rules every app inherits. Tier 1 has 5 recommended rules (for example GR-IN-003 input DLP, required from Tier 2).
- **Section 4:** one rule, three tiers: `log` → `warn` → `block`. The rule never gets weaker as the tier rises (the catalog validation enforces this).
- **Section 5:** the code assistant's score only moves from 8 to 9, but the trifecta criterion moves it to Tier 3. Scores alone hide step changes in risk.
- **Section 6:** the coding assistant gets all eight GR-CODE rules plus the pipeline gates. GR-CODE-006 (steering) is only `warn`: steering is guidance, the pipeline is the gate.
- **Section 7:** a missing DPO creates 11 gaps, because the DPO owns or approves the PII, labelling and retention rules.

## What you learned

- A risk tier needs **both** a score (accumulation) and hard criteria (step changes such as a payment tool, Restricted data or training on personal data).
- Guardrail selection is a lookup, not a debate, once use cases and layer prerequisites are explicit. The debate moves to the catalog, where it is reviewed once.
- Platform baseline rules are inherited, not rebuilt per app. App teams own the app-layer rules.
- Every rule needs a named owner and a different approver before go-live. Make the gap a failing check.
- Soft rules start in shadow; hard deterministic rules can start enforced; Tier 3 runtime rules fail closed.

## Interview questions

<details><summary><b>Q1. How would you decide which guardrails a new AI application needs?</b></summary>
Profile it: who uses it, what data it touches, which tools and how much autonomy, which untrusted content it reads, which regulations apply and whether it can reach the internet. Derive the use cases and the risk tier, using both an additive score and hard criteria where the highest one wins. Then select the catalog rules for those use cases, with the mode for that tier, and name an owner and an approver for each. Leaving out a required rule is an exception with an expiry, not a design choice.
</details>

<details><summary><b>Q2. Why combine a risk score with "highest criterion wins"?</b></summary>
A score alone averages away step changes: a training pipeline on customer PII can score like an internal chatbot, but a data leak from a trained model cannot be patched. Criteria alone miss accumulation: an external chatbot with personal data, read tools, untrusted uploads and regulation has no single Tier 3 trigger, but together it is high risk. Taking the higher of the two catches both and stays explainable.
</details>

<details><summary><b>Q3. What is the lethal trifecta, and how does it change your guardrails?</b></summary>
Untrusted content the model reads, sensitive data it can access, and a way to send data out (internet egress, email, links or images). With all three, one indirect prompt injection can exfiltrate data. Break at least one leg: remove egress (a coding-agent firewall, a URL allowlist), keep the data out of the context, or require human approval before any external action (taint tracking). In the selector, the trifecta forces Tier 3: block modes, fail-closed and two-approver changes.
</details>

<details><summary><b>Q4. A coding assistant is "just a developer tool". Why does it get pipeline and rules-file guardrails?</b></summary>
It writes code and config that go to production and runs commands with the developer's credentials, and its instructions live in rules and steering files anyone can edit. So rules files are code (CODEOWNERS, hidden-Unicode scans), MCP servers and trusted commands are allowlisted, AI-authored changes need a human reviewer, and the pipeline gates (Checkov, suppression governance, secret scanning, plan-time policy) are the hard backstop when steering is ignored.
</details>
