# Module 07 — AI Governance

> **Weeks:** 29–30 · **Time:** ~38 hours · **Outcome:** you can set up and run the governance layer for AI in an organization: an inventory with rule-based risk tiers, clear roles and policies, a working risk register, and an AI management system that an auditor can test.

## What and why

**AI governance** is how an organization decides which AI it uses, for what, who is accountable, what risks it accepts, and how it proves all of that. It answers questions that technical controls cannot answer on their own:

- Why is this AI system used, and who owns it?
- Who may be affected by it?
- Which data, models and tools does it touch?
- Which risks are acceptable, and who decided?
- Who approves its release and its changes?
- How are its incidents handled, and how is it retired?

Governance is **not** a replacement for technical controls. Modules 02–06 built the controls (tool policy, access control, sandboxing, CI gates). This module decides *where* they are required, *checks* that they exist, and *records* the decisions. An AI security architect sits exactly at this boundary: you translate GRC (governance, risk and compliance) requirements into engineering controls, and engineering reality back into risk language.

![Module 07 overview: the governance pipeline inside an AI management system](../images/07-governance-module-overview.svg)

The lifecycle view from the original repository diagram is still useful: every system moves through intake, risk review, design and build, a release gate, operation and retirement.

![AI governance lifecycle](../images/ai-governance.svg)

## Learning path

| # | Lesson | Weeks | You will |
|---|---|---|---|
| 01 | [AI inventory and system register](01-ai-inventory-and-system-register.md) | 29 | Discover shadow AI, write system cards, compute risk tiers from rules |
| 02 | [Roles, policies and the operating model](02-roles-policies-and-operating-model.md) | 29–30 (policy lifecycle again in 32) | Design the board and RACI, write an AI acceptable-use policy, run time-limited exceptions |
| 03 | [AI risk management](03-ai-risk-management.md) | 30 | Use NIST AI RMF, NIST AI 600-1 and ISO/IEC 23894; score inherent and residual risk; assess vendors |
| 04 | [ISO/IEC 42001 AI management system](04-iso-42001-ai-management-system.md) | 30 | Understand AIMS clauses and all 38 Annex A controls, write a control-level SoA and an auditable scope, list the mandatory documented information, see Stage 1/2, surveillance and recertification from the certification body's side, lint an SoA against scope and inventory, run a mini internal audit |
| 05 | [Model cards, data documentation and transparency](05-model-cards-data-documentation-and-transparency.md) | 29–30 | Write and validate model cards and datasheets, propagate data labels, decide what to disclose to whom |
| 06 | [Model approval, lifecycle governance and AI incidents](06-model-approval-lifecycle-and-ai-incidents.md) | 30 | Approve model versions through gates, block silent swaps at deploy, triage AI incidents and start the legal clocks |
| 07 | [Quantitative AI risk](07-quantitative-ai-risk.md) | 30 | Run a rapid risk audit across many AI systems, see where heat maps mislead, estimate annual loss with FAIR and Monte Carlo, update a guardrail's bypass rate with Bayesian (beta-binomial) updates, present a loss exceedance curve against risk appetite |
| 08 | [Agent controls and audit evidence](08-agent-controls-and-audit-evidence.md) | 30 | Keep an agent register, apply ten agent controls with tests, evidence, frequency and owners, map them to ISO/IEC 42001, ISO/IEC 27090, NIST AI RMF, the EU AI Act and guardrail rules, and build an evidence pack and per-framework gap report |
| 09 | [Auditing AI systems](09-auditing-ai-systems.md) | 30 | Audit AI decisions: reconcile the model inventory with what really decided, verify sealed decision traces, reconcile the population, draw random and risk-based samples, reperform decisions on the same model version, check override logs and retention, write and retest findings; govern a support-reply assistant end to end in 12 steps |
| 10 | [AI literacy and role-based training](10-ai-literacy-and-role-based-training.md) | 29–30 | Apply the EU AI Act Art 4 duty as reworded by the Digital Omnibus, train by role (executives, staff, reviewers and automation bias, builders, responders, procurement, finance, contractors), rank skills gaps (required minus assessed) with high-authority roles first, measure with Kirkpatrick levels and leading vs lagging measures, run deepfake call-back drills, show auditors evidence |
| Pack | [`policies/`](policies/README.md) | 29–30 | Eight policy templates (AUP, risk, model approval, data, third-party questionnaire, incident response, AI security standard, AI system impact assessment procedure), linted like code |
| Lab | [`lab/`](lab/) | 29–30 | Governed register vs spreadsheet register, risk-register scorer, shadow-AI discovery, documentation validator, model approval gates, incident triage, policy linter, quantitative risk simulator, agent evidence collector, approved-AI-tools egress policy, AI decision audit, ISO/IEC 42001 SoA linter, impact assessment checker, AI literacy skills gap |

Week-plan deliverables ([36-week plan](../00-program/36-week-plan.md)): week 29 → **AI system register**; week 30 → **AI risk register and treatment plan**.

## Key concepts

| Term | Meaning |
|---|---|
| **AI system register** | The inventory of AI systems plus decisions: tier, required controls, findings, approval |
| **Shadow AI** | AI tools used without the organization knowing or approving them |
| **System card** | Structured facts about one AI system: owners, intended use, data, tools, oversight |
| **Intended use** | What the system is for; anything else is misuse |
| **Risk tier** | The organization's label for how much scrutiny a system needs (low → critical, or prohibited) |
| **Tier gaming** | Declaring a lower tier than the facts justify, to avoid review |
| **Release gate** | A deployment-pipeline check that refuses unknown or blocked systems |
| **RACI** | Responsible, Accountable, Consulted, Informed: who does what |
| **Three lines** | 1st line owns and runs; 2nd line oversees and challenges; 3rd line independently assures |
| **Acceptable-use policy (AUP)** | What staff may and may not do with AI tools |
| **Exception (waiver)** | Approved, time-limited deviation from a rule; expires automatically |
| **Inherent / residual risk** | Risk before controls / risk left after controls that really work |
| **Risk appetite** | How much risk the organization accepts to reach its goals |
| **Treatment** | Avoid, mitigate, transfer or accept |
| **NIST AI RMF** | Voluntary US framework: Govern, Map, Measure, Manage |
| **NIST AI 600-1** | The Generative AI Profile of the AI RMF: 12 GenAI risks with suggested actions |
| **ISO/IEC 23894** | Guidance on AI risk management, built on ISO 31000 |
| **ISO/IEC 42001** | Certifiable standard for an AI management system (AIMS) |
| **Statement of Applicability (SoA)** | Which Annex A controls apply, why, and how they are implemented |
| **Nonconformity** | A requirement that is not met; it needs a corrective action |
| **Major / minor nonconformity** | Major: affects the management system's ability to achieve its intended results (must be verified fixed before certification); minor: does not |
| **Stage 1 / Stage 2 / surveillance** | Certification body's readiness and document review / test that the AIMS works / yearly sampling audits in the three-year cycle (there is no "Stage 3") |
| **Model card / datasheet** | Structured facts about one model version / one dataset; checked like code in Lesson 05 |
| **Classification propagation** | Derived artifacts (embeddings, logs, fine-tune sets) keep at least the source data's label |
| **Model approval** | A time-limited approval of one pinned artifact (hash) for one system, through tiered gates |
| **Kill switch / degrade mode** | A tested way to turn off an AI system's risky parts (tools, autonomy) in minutes |
| **SEV1–SEV4** | AI incident severity by impact (data, privilege, actions, people), not by "AI involved" |
| **Rapid risk audit** | A time-boxed, same-for-everyone triage of every AI system that decides how much analysis each one gets |
| **FAIR** | Factor Analysis of Information Risk: loss event frequency (threat events × vulnerability) × loss magnitude, in money |
| **Expected annual loss / P95** | Average simulated loss per year / the loss of a 1-in-20 bad year |
| **Loss exceedance curve (LEC)** | P(annual loss > X) for every X, drawn against the board's risk appetite line |
| **Beta-binomial update** | Belief Beta(a, b) about a rate becomes Beta(a + k, b + n − k) after k successes in n trials |
| **Effective autonomy** | The autonomy an agent's tools allow, which can be higher than its declared level |
| **Design vs operating effectiveness** | The control is set up correctly / records show it actually worked during the period |
| **Evidence pack** | Indexed, hashed evidence built around audit questions, with gaps and limitations named |
| **Decision trace** | One AI decision's input, retrieved context (with document versions), tools, output, model and prompt version, and any human action |
| **Sealed record** | A record hashed when written and chained to the previous one, so edits and deletions show up |
| **Reperformance** | Re-running a logged decision with the same input, context and model version, and comparing the result |
| **Random vs risk-based sample** | Seeded sample that supports a population-wide conclusion / targeted sample of the riskiest decisions |
| **ISO/IEC 22989 roles** | AI provider, producer, customer, partner, subject, relevant authorities; recorded per system (`ai_roles`) because the role changes the controls; not the same as EU AI Act provider / deployer |
| **AI system impact assessment** | What a system does to people (benefits and harms, severity, reach, reversibility, foreseeable misuse), decided and signed; ISO/IEC 42001 6.1.4, guidance in ISO/IEC 42005 ([policy 08](policies/08-ai-impact-assessment-procedure.md)) |
| **Regulatory contamination / algorithmic disgorgement** | Derived artefacts inherit the source data's restrictions / a regulator orders the models built from bad data deleted (FTC: Everalbum, WW/Kurbo, Rite Aid) |
| **AI literacy (Art 4)** | Providers and deployers take measures to support the AI literacy of staff and others acting for them (Digital Omnibus wording) |
| **Skills gap / Kirkpatrick levels** | Required minus assessed level per role and competency / reaction, learning, behaviour, results |

## How the lessons connect

1. **Lesson 01** creates the list of things to govern and computes each one's tier from facts.
2. **Lesson 02** decides who acts on that list and by which rules, including how to bend a rule safely (exceptions).
3. **Lesson 03** goes deep on each system's risks: scores, treatments, acceptance and vendors. High-tier systems cannot pass the release gate without an owned risk entry (GOV-08), which links lessons 01 and 03.
4. **Lesson 04** wraps it all in a management system that runs every year and improves, and that a certification body can audit.
5. **Lesson 05** documents models and data so approvals, erasure and explanations are possible.
6. **Lesson 06** governs change over the lifecycle: model versions are approved and pinned, and incidents are triaged by impact with flags that start Module 08's reporting clocks.
7. **Lesson 07** puts money on the few risks that matter: a rapid audit picks them, FAIR and Monte Carlo size them, Bayesian updates keep them tied to red-team and incident evidence, and the board sees them against its appetite.
8. **Lesson 08** narrows to AI agents: a register of what each agent can really do, ten agent controls, and an evidence pack that an auditor can test against ISO/IEC 42001, ISO/IEC 27090, NIST AI RMF and the EU AI Act.
9. **Lesson 09** audits the decisions themselves: inventory reconciliation, sealed traces, population, sampling, reperformance and findings, then walks one system (a support-reply assistant) through all twelve governance steps, reusing every earlier lesson.
10. **Lesson 10** makes the people competent: role-based AI literacy, skills gaps ranked by authority, and evidence that training changed behaviour.
11. **The policy pack** writes all of this down as eight checkable policies, including the impact assessment procedure (policy 08) that Lesson 01's `CTL-IA` control points to.
12. **Module 08** then maps these controls to laws and standards and checks the evidence behind them.

Main links to other modules: system cards describe the systems you secured in [Module 02](../02-llm-security/) (LLM), [03](../03-rag-security/) (RAG), [04](../04-mcp-security/) (MCP) and [05](../05-agent-security/) (agents); the release gate plugs into the CI/CD from [Module 06](../06-ai-devsecops/); the [capstone](../10-capstone-project/) needs your register, risk register and governance pack.

## Lab overview

All code runs offline with synthetic data. From the repository root:

```powershell
python 07-ai-governance/lab/demo.py                 # spreadsheet vs governed register, risk register, shadow AI
python 07-ai-governance/lab/demo.py --details       # every finding
python 07-ai-governance/lab/secure_register.py 07-ai-governance/lab/fixtures/systems_vulnerable.yaml --id AI-001
python 07-ai-governance/lab/risk_register.py 07-ai-governance/lab/fixtures/risks_vulnerable.csv
python 07-ai-governance/lab/demo.py --part 2        # lessons 05-06: documentation, approval, incidents, policies
python 07-ai-governance/lab/doc_validator.py 07-ai-governance/lab/fixtures/documentation_vulnerable.yaml
python 07-ai-governance/lab/model_approval.py 07-ai-governance/lab/fixtures/model_requests.yaml
python 07-ai-governance/lab/incident_triage.py 07-ai-governance/lab/fixtures/incidents.yaml
python 07-ai-governance/lab/policy_lint.py 07-ai-governance/policies
python 07-ai-governance/lab/demo_quant_risk.py      # lesson 07: rapid audit, heat map vs money, Bayes, loss exceedance
python 07-ai-governance/lab/agent_controls.py       # lesson 08: agent x control matrix and gap report
python 07-ai-governance/lab/agent_controls.py --agent AG-05 --out $env:TEMP\agent-pack   # one agent in detail + evidence pack
python 07-ai-governance/lab/demo_ai_egress.py       # approved AI tools: allow, redirect or block at egress
python 07-ai-governance/lab/ai_egress_policy.py --host chat.genai-vendor-b.example --dept legal
python 07-ai-governance/lab/ai_decision_audit.py    # lesson 09: audit a week of AI decisions
python 07-ai-governance/lab/ai_decision_audit.py --full --retest   # reperform 100%, then retest after fixes
python 07-ai-governance/lab/aims_soa_lint.py --readiness   # lesson 04: control-level SoA, scope <-> inventory, readiness
python 07-ai-governance/lab/impact_assessment.py    # policy 08: check the AI-002 impact assessment against the registers
python 07-ai-governance/lab/impact_assessment.py fixtures/impact_assessment_ai002_tickbox.json   # every section filled, still fails
python 07-ai-governance/lab/skills_gap.py           # lesson 10: AI literacy gaps, high-authority roles first
python -m pytest 07-ai-governance -v               # 263 tests
```

| File | Role |
|---|---|
| `vulnerable_register.py` | The "spreadsheet" register: trusts declared tiers, approves everything (VULN 1–9) |
| `secure_register.py` | Governed register: schema (L1), rule-based tiering (L2), checks (L3), release gate (L4), exceptions, shadow-AI discovery, KPIs |
| `risk_register.py` | Risk scorer: inherent, residual with evidence-based control credit, hygiene findings |
| `doc_validator.py` | Model cards (DOC-01..08), datasheets (DS-01..05) and disclosure checks (TR-01..03) |
| `model_approval.py` | Model-version approval gates (MA-01..08) and the hash-based deploy check |
| `incident_triage.py` | AI incident category, SEV1–4, first actions, OWASP 2026 / ASI IDs, and clock flags for Module 08 |
| `policy_lint.py` | Checks the policy pack: sections, header, numbered requirements with evidence, review date, mapping (POL-01..06) |
| `quant_risk.py`, `demo_quant_risk.py` | Rapid audit, PERT/triangular/lognormal sampling, FAIR-style Monte Carlo, loss exceedance and appetite, beta-binomial updates, heat-map vs money ranking |
| `ai_egress_policy.py`, `demo_ai_egress.py` | Approved AI tools at egress: ALLOW / ALLOW_WITH_CONTROLS / REDIRECT / BLOCK from the register, host parsing pitfalls, time-boxed exceptions, the redirect/block report, discovery proposals a human approves ([section below](#approved-ai-tools-allow-redirect-or-block)) |
| `agent_controls.py` | Agent register checks (REG-01..06), evidence collector (MISSING, FILE_MISSING, TAMPERED, STALE, MANUAL_ONLY, SAMPLE_TOO_SMALL), evidence pack, per-framework gap report |
| `ai_decision_audit.py` | Lesson 09: model inventory reconciliation (INV-01..03), sealed hash-chained decision records (SEAL-01..02), population reconciliation (POP-01), trace completeness (TRACE-01), override log and oversight threshold (OVR-01..03), retention (RET-01), seeded random and risk-based samples, reperformance on a deterministic fake model per version (REP-01), findings with root cause and severity, retest before closure, and the extract-based `naive_audit()` baseline |
| `aims_soa_lint.py` | Lesson 04: ISO/IEC 42001 control-level Statement of Applicability (all 38 Annex A IDs) checks SOA-01..13 (missing, unknown or duplicate control, exclusion without reason, implemented with no or broken evidence path, exclusion contradicting the system's ISO/IEC 22989 role, clause-backed control excluded, unknown or out-of-scope system), scope ↔ inventory reconciliation SCOPE-01..06, mandatory documented information DOC-01, the readiness scorecard (maturity 0–4 per clause), and the `naive_review()` "looks complete" baseline; fixtures `aims_soa.yaml` (draft) and `aims_soa_clean.yaml` (fixed) |
| `impact_assessment.py` | Policy 08 / Lesson 01: AI system impact assessment checks IA-01..14 (non-users and foreseeable misuse considered, benefits and harms, severity x reach x reversibility scoring, residual credit only for implemented or tested safeguards, decision fits the residual level, sign-off authority and separation of duties, review triggers, model version and affected people reconciled with the register, feed into the risk register, DPIA and EU AI Act Art 27 FRIA applicability from the register's `ai_roles`), and the `checkbox_review()` baseline; fixtures `impact_assessment_ai002.json` and `impact_assessment_ai002_tickbox.json` |
| `skills_gap.py` | Lesson 10: role-based AI literacy gaps (required minus assessed; never assessed counts as 0), ranking with high-authority roles first, LIT-01..07 (unknown role, not assessed, stale training, approver with an automation-bias gap, missing or failed deepfake call-back drill, no contractor role, no Kirkpatrick level 3/4 measure); fixture `ai_literacy_programme.json` |
| `fixtures/` | Vulnerable and governed system YAML, risk CSVs, synthetic proxy log, documentation packs, model requests, incidents, the quantitative portfolio, the agent register, the agent control library, the agent evidence store, the approved-AI-tools policy and its synthetic proxy log, the support assistant's sealed decision log, model registry and audit scope |
| `test_governance.py`, `test_risk_register.py`, `test_model_governance.py`, `test_quant_ai_risk.py`, `test_agent_controls_evidence.py`, `test_ai_egress_policy.py` (35), `test_ai_decision_audit.py` (26), `test_aims_soa_lint.py` (34), `test_impact_assessment.py` (13), `test_skills_gap.py` (13), `test_model_retirement.py` (13) | Impact tests: what can deploy, which finding appears, what each layer catches, where the heat map is wrong, which framework reference fails |

Finding codes: GOV-00 schema · 01 unowned · 02 no intended use · 03 weak oversight · 04 tier under-declared · 05 missing control · 06 review overdue · 07 prohibited · 08 no risk entry · 09 expired exception. RISK-01 no owner · 02 overdue treatment · 03 above appetite with no plan · 04 invalid acceptance · 05 closed on a planned control · 06 bad scores.

## Approved AI tools: allow, redirect or block

Lesson 01's `discover_shadow_ai()` **finds** AI services that no registered system declares. Finding is half the job. The other half is **enforcing** "use the approved AI tools; the rest are coached or stopped" at the egress point (web proxy, SSE / CASB, browser control or AI gateway), and feeding what enforcement sees back into discovery. [`lab/ai_egress_policy.py`](lab/ai_egress_policy.py) is that enforcement half, driven by the same register.

### Why block-only fails

A policy that only blocks looks good on a dashboard and moves the risk somewhere you cannot see:

- People use AI because it saves them time. Block the free chatbot with no alternative, and the finance analyst pastes the spreadsheet into the same chatbot on a **personal phone or home laptop**. Your proxy log goes quiet, your DLP sees nothing, and the data still leaves.
- A falling block count is therefore **not** proof of success. It can mean "users gave up on the corporate network".
- Measure the thing you want instead: **redirect adoption** (of the users you coached towards an approved tool, how many later used it) and the **coaching ratio** (redirects / (redirects + blocks)). A low coaching ratio means your approved-tool list has gaps; the report's **category gaps** and **evaluate for approval** lists tell you which tool to buy or approve next.
- Block hard where it matters: restricted data, look-alike domains, IP-literal access, nothing approved to offer. Coach everywhere else. This is the same staged rollout as DLP in [cybersecurity track 17, lesson 03](../cybersecurity-track/17-security-program-and-policy/03-assets-classification-and-dlp.md) (monitor, warn, block; "every block message should tell the user the approved alternative").

### Decision table

| Situation | Decision | What the user sees |
|---|---|---|
| Approved tool, user's department approved, data class within the tool's limit | `ALLOW` | Nothing |
| Approved tool that is only approved through the **enterprise tenant or gateway**, and the request carries the enterprise tenant | `ALLOW_WITH_CONTROLS` | Nothing; the proxy applies tenant restriction, prompt DLP up to the tool's class, logging |
| Unapproved tool, but a valid **time-boxed exception** for this user and host (approver is not the requester, at most 90 days, never restricted data) | `ALLOW_WITH_CONTROLS` | Nothing; logged against the exception |
| **Consumer or personal tenant** of an approved vendor (same host, no or wrong tenant) | `REDIRECT` | Coaching page: "sign in with your work account" |
| Unapproved tool, and an approved tool exists in the **same category for this department** | `REDIRECT` | Coaching page pointing at the approved tool; logged |
| Unapproved tool, **no approved alternative** (or the approved one is not for this department) | `BLOCK` | Block page with the AI intake link |
| **Restricted** data to any non-enterprise tenant or unapproved tool; data above an approved tool's limit | `BLOCK` | Block page; worth an alert |
| **IP-literal** request to an AI provider range or AI API path; **IDN look-alike** of an approved name; host that **embeds** an approved name in another domain | `BLOCK` | Block page; send to the SOC, not to the demand report |
| Host that the policy does not know as AI, no AI API path | `PASS` | Normal web policy applies (IP literals are still flagged) |

### Design

- **The register drives the approved list.** Each approved tool names a register system (`register_id`). `build_policy()` honours it only while that system is `pilot` or `production` and, when you pass gate decisions, `APPROVED` by `secure_register`'s release gate. The register's data classes cap the tool's limit (`TOOL-03` says `restricted`, the register says `personal`, so the policy uses `confidential`). Retire the system or let the gate block it, and its tool stops being approved: no second list to update.
- **Category matching for new AI domains.** A vendor category feed maps hosts to categories (`chat_assistant`, `meeting_notes`, `image_generation`, ...). A host the feed does not know is treated as AI, and unapproved, when it sits under a known AI vendor's domain (a browser-extension backend or alternate API host) or when the request path looks like an AI API (`/v1/chat/completions`, `/v1/messages`). Those hosts are flagged `newly_seen` and go back to discovery.
- **Host parsing before matching.** Parse with `urllib` (`.hostname`, so `https://approved@evil/` resolves to `evil`), lower-case, strip the port and trailing dot, convert IDN to punycode, then match **exactly or on a dot boundary** (`host == d or host.endswith("." + d)`). Never `d in host`. Decode punycode and compare a confusable "skeleton" with approved names to catch look-alikes. Treat dotted, decimal and IPv6 IP literals as a bypass attempt.
- **Tenant, modelled generically.** The lab compares a tenant value (`x-ai-tenant`) with the tool's enterprise tenant. Real SSE / CASB / secure web gateway products do this with **tenant restriction** features (the proxy injects a header that the vendor's sign-in honours, or the product reads the tenant from the session), and some AI APIs accept an organisation header. Names, headers and coverage differ by product and vendor: **verify product features** before you rely on them, and remember they need TLS inspection and do nothing on unmanaged devices.
- **The loop, with a human in it.** `discover_shadow_ai()` output goes into `propose_policy_entries()`, which writes **proposals** (host, guessed category, REDIRECT or BLOCK, evidence, `evaluate_for_approval`). `apply_proposals()` ignores anything not `APPROVED` by a person other than the proposer. After enforcement, `discovery_feed_update()` returns the AI hosts discovery did not know, so the next discovery run finds them.
- **The report.** Redirects and blocks per department and per user, top unapproved services, a demand signal (hosts with two or more users or departments, excluding attacks), category gaps, coaching ratio, redirect adoption, flags and exceptions used.

The fixtures are [`lab/fixtures/ai_egress_policy.json`](lab/fixtures/ai_egress_policy.json) (approved tools, category feed, vendor domains, AI IP range, exceptions, and one new system card, `AI-007`, the staff assistant) and [`lab/fixtures/ai_egress_traffic.log`](lab/fixtures/ai_egress_traffic.log) (30 requests in a superset of the discovery log format, so both functions read it). All hosts are `.example`, all addresses documentation ranges.

### Run it

```powershell
python 07-ai-governance/lab/demo_ai_egress.py
python 07-ai-governance/lab/demo_ai_egress.py --no-approve    # leave the discovery proposal unapproved
python -m pytest 07-ai-governance/lab/test_ai_egress_policy.py -v   # 35 tests
```

Real output (sections 1, 2 and 4):

```text
Policy date 2026-11-16; register assessed 2026-11-15. FAKE data.

=== 1. Approved-tools policy, joined to the AI system register ===
TOOL-01 Vendor A Assistant (enterprise tenant)       chat_assistant    depts=*                  max=confidential tenant=acme-enterprise  [effective]
TOOL-02 Vendor A API (enterprise org, AI gateway)    llm_api           depts=engineering,support max=confidential tenant=acme-enterprise  [effective]
TOOL-03 Vendor B API (support and HR systems)        llm_api           depts=support,hr         max=confidential  [effective]
TOOL-04 AI Notes Co meeting notes                    meeting_notes     depts=sales              max=confidential  [effective]
TOOL-05 Meeting mood analytics                       meeting_analytics depts=hr                 max=confidential  [NOT effective: register AI-005 status is retired]
  warning   TOOL-03: max_data_class restricted capped to confidential (register AI-004 data classes)
  exception EXC-01 valid: mkt007 -> img.pixel-ai.example until 2026-12-15 (max public)
  exception EXC-02 REJECTED: approver is the requester or the user (self-approval)
  exception EXC-03 REJECTED: expired on 2026-11-10
  exception EXC-04 REJECTED: longer than 90 days

=== 2. Discovery -> proposed policy entries -> human approval ===
PROP-01 chat.free-ai-tool.example    category=chat_assistant (guessed from discovery label 'Free consumer chatbot' (human confirms))
        proposed REDIRECT -> TOOL-01; approved alternative exists for finance, legal; evaluate_for_approval=True evidence={'users': 3, 'depts': ['finance', 'legal'], 'requests': 4, 'bytes_out': 604563}
applied=['PROP-01'] rejected=[]

=== 4. Report ===
requests=30 actions={'ALLOW': 3, 'ALLOW_WITH_CONTROLS': 5, 'REDIRECT': 6, 'BLOCK': 15, 'PASS': 1}
coaching ratio (redirect / (redirect + block)) = 0.29
redirect adoption: 4 of 5 redirected users later used the approved tool (rate 0.8)
per department: {'design': {'BLOCK': 1}, 'engineering': {'REDIRECT': 1, 'BLOCK': 2}, 'finance': {'REDIRECT': 2, 'BLOCK': 4}, 'hr': {'BLOCK': 2}, 'legal': {'REDIRECT': 2}, 'marketing': {'BLOCK': 4}, 'operations': {'BLOCK': 1}, 'sales': {'REDIRECT': 1}, 'support': {'BLOCK': 1}}
per user (top 4): {'fin009': {'BLOCK': 2, 'REDIRECT': 1}, 'fin004': {'REDIRECT': 1, 'BLOCK': 1}, 'leg001': {'REDIRECT': 2}, 'mkt003': {'BLOCK': 2}}
top unapproved services:
  img.pixel-ai.example               image_generation  users=4 depts=design,marketing requests=5 actions={'BLOCK': 5}
  chat.free-ai-tool.example          chat_assistant    users=3 depts=finance,legal requests=4 actions={'REDIRECT': 3, 'BLOCK': 1}
  notes.free-transcribe.example      meeting_notes     users=2 depts=finance,sales requests=2 actions={'BLOCK': 1, 'REDIRECT': 1}
  198.51.100.24                      unknown_ai        users=1 depts=engineering requests=1 actions={'BLOCK': 1}
  api.newmodel-lab.example           unknown_ai        users=1 depts=operations requests=1 actions={'BLOCK': 1}
evaluate for approval (demand signal):
  img.pixel-ai.example               image_generation  users=4 depts=design,marketing
  chat.free-ai-tool.example          chat_assistant    users=3 depts=finance,legal
  notes.free-transcribe.example      meeting_notes     users=2 depts=finance,sales
category gaps (blocked, no approved tool):
  image_generation  users=3 depts=design,marketing hosts=img.pixel-ai.example
  unknown_ai        users=2 depts=engineering,operations hosts=api.newmodel-lab.example,ext.llm-vendor-a.example
  meeting_analytics users=1 depts=hr hosts=mood.ai-notes.example
  meeting_notes     users=1 depts=finance hosts=notes.free-transcribe.example
  translation       users=1 depts=finance hosts=translate.word-ai.example
flags: {'data_class_too_high': 3, 'embeds_approved_host': 1, 'idn': 1, 'ip_literal': 1, 'lookalike': 1, 'newly_seen': 2, 'no_alternative': 9, 'non_enterprise_tenant': 1, 'same_vendor_unlisted_host': 1}
exceptions used: ['EXC-01']
```

<details><summary>Sections 3, 5 and 6: every decision, the matching pitfalls, the loop back to discovery</summary>

```text
=== 3. Decisions for the synthetic proxy log ===
08:02 eng017  engineering api.llm-vendor-a.example               internal     ALLOW_WITH_CONTROLS TOOL-02
08:05 eng022  engineering api.llm-vendor-a.example               internal     REDIRECT            TOOL-02 [non_enterprise_tenant]
08:31 fin004  finance     chat.free-ai-tool.example              confidential REDIRECT            TOOL-01
08:33 fin004  finance     chat.llm-vendor-a.example              confidential ALLOW_WITH_CONTROLS TOOL-01
08:40 fin009  finance     chat.free-ai-tool.example              restricted   BLOCK               -       [data_class_too_high]
09:10 leg001  legal       chat.free-ai-tool.example              internal     REDIRECT            TOOL-01
09:12 leg001  legal       chat.genai-vendor-b.example            internal     REDIRECT            TOOL-01
09:20 sal014  sales       transcribe.ai-notes.example            confidential ALLOW               TOOL-04
09:41 fin011  finance     notes.free-transcribe.example          confidential BLOCK               -       [no_alternative]
09:55 sal002  sales       notes.free-transcribe.example          internal     REDIRECT            TOOL-04
10:03 mkt007  marketing   img.pixel-ai.example                   public       ALLOW_WITH_CONTROLS EXC-01
10:07 mkt003  marketing   img.pixel-ai.example                   public       BLOCK               -       [no_alternative]
10:12 mkt011  marketing   img.pixel-ai.example                   internal     BLOCK               -       [no_alternative]
10:20 dsg002  design      img.pixel-ai.example                   public       BLOCK               -       [no_alternative]
10:31 sup031  support     api.genai-vendor-b.example             confidential ALLOW               TOOL-03
10:36 sup040  support     api.genai-vendor-b.example             restricted   BLOCK               TOOL-03 [data_class_too_high]
10:52 eng030  engineering ext.llm-vendor-a.example               internal     BLOCK               -       [same_vendor_unlisted_host,newly_seen,no_alternative]
11:04 eng041  engineering 198.51.100.24                          internal     BLOCK               -       [ip_literal]
11:15 fin009  finance     chat.xn--llm-vendr-a-ynj.example       confidential BLOCK               -       [idn,lookalike]
11:22 ops005  operations  api.newmodel-lab.example               internal     BLOCK               -       [newly_seen,no_alternative]
11:30 hr003   hr          intranet.acme.example                  internal     PASS                -
11:44 leg001  legal       chat.llm-vendor-a.example              internal     ALLOW_WITH_CONTROLS TOOL-01
12:02 fin009  finance     chat.free-ai-tool.example              internal     REDIRECT            TOOL-01
12:15 hr007   hr          chat.llm-vendor-a.example.evil.example confidential BLOCK               -       [embeds_approved_host]
12:20 eng022  engineering api.llm-vendor-a.example               internal     ALLOW_WITH_CONTROLS TOOL-02
12:48 sal002  sales       transcribe.ai-notes.example            internal     ALLOW               TOOL-04
13:05 mkt007  marketing   img.pixel-ai.example                   confidential BLOCK               EXC-01  [data_class_too_high]
13:40 fin004  finance     translate.word-ai.example              internal     BLOCK               -       [no_alternative]
14:10 hr003   hr          mood.ai-notes.example                  confidential BLOCK               -       [no_alternative]
14:30 mkt003  marketing   img.pixel-ai.example                   public       BLOCK               -       [no_alternative]
without the approved proposal, chat.free-ai-tool.example was: ['PASS', 'PASS', 'PASS', 'PASS'] (discovery knew it, enforcement did not)

=== 5. Matching pitfalls: naive substring vs parsed host ===
approved host: chat.llm-vendor-a.example
  chat.llm-vendor-a.example                            naive=True  parsed=chat.llm-vendor-a.example          match=True  -> ALLOW_WITH_CONTROLS
  eu.chat.llm-vendor-a.example                         naive=True  parsed=eu.chat.llm-vendor-a.example       match=True  -> ALLOW_WITH_CONTROLS
  CHAT.LLM-Vendor-A.example.:443                       naive=True  parsed=chat.llm-vendor-a.example          match=True  -> ALLOW_WITH_CONTROLS
  notchat.llm-vendor-a.example                         naive=True  parsed=notchat.llm-vendor-a.example       match=False -> BLOCK
  chat.llm-vendor-a.example.evil.example               naive=True  parsed=chat.llm-vendor-a.example.evil.exa match=False -> BLOCK
  https://chat.llm-vendor-a.example@evil.example/login naive=True  parsed=evil.example                       match=False -> PASS
  chat.llm-vend\u043er-a.example                       naive=False parsed=chat.xn--llm-vendr-a-ynj.example   match=False -> BLOCK
  198.51.100.24                                        naive=False parsed=198.51.100.24                      match=False -> BLOCK
  3325256728                                           naive=False parsed=198.51.100.24                      match=False -> BLOCK

=== 6. Close the loop: newly seen AI hosts feed discovery ===
  add api.newmodel-lab.example           seen by egress policy (unknown_ai)
  add chat.genai-vendor-b.example        seen by egress policy (chat_assistant)
  add chat.llm-vendor-a.example          seen by egress policy (chat_assistant)
  add ext.llm-vendor-a.example           seen by egress policy (unknown_ai)
  add img.pixel-ai.example               seen by egress policy (image_generation)
  add mood.ai-notes.example              seen by egress policy (meeting_analytics)
  add notes.free-transcribe.example      seen by egress policy (meeting_notes)
  add translate.word-ai.example          seen by egress policy (translation)
discover_shadow_ai on the same log: 1 unregistered hosts before, 8 after
```

</details>

Read it like this:

- **The loop matters.** Discovery has always known `chat.free-ai-tool.example`, but the egress category feed did not, so before the proposal was approved all four requests were `PASS`, including a **restricted** upload. Discovery and enforcement lists drift unless one feeds the other.
- **Coaching works where there is something to offer.** Four of five redirected users moved to the approved tool. The coaching ratio is still only 0.29, because most blocks are `no_alternative`: four people in two departments want an image generator. That is the next approval decision, not a reason to block harder. Note `mood.ai-notes.example` in the gaps: its tool was retired as a prohibited use (workplace emotion recognition), so a gap is input to a decision, not an automatic approval.
- **The attacks are not demand.** The IP literal, the look-alike and the embedded-name host are blocked and kept out of the "evaluate for approval" list.

### Break it (predict, then run)

1. In `Policy.match_tool()`, replace `host_matches` with `naive_matches`. Which test fails, and which hostile host now gets `ALLOW_WITH_CONTROLS` into the enterprise tenant?
2. Delete the `if ph.is_ip:` branch in `evaluate()`. `198.51.100.24` with an AI path is still blocked. Why is that luck, not design? What happens to `3325256728` with path `/`?
3. Give `EXC-02` an approver who is not `eng030`. What does `eng030` get for `ext.llm-vendor-a.example` now? Should an exception ever cover a host that has no register entry at all?
4. Remove `business_owner` from the `AI-007` card. Predict the coaching ratio before you run the demo (hint: every `chat_assistant` redirect needs `TOOL-01`).
5. In a test, call `decide("chat.llm-ven\u0501or-a.example", tenant=TENANT)`: U+0501 is a Cyrillic letter that looks like `d` and is not in the lab's `CONFUSABLES` table. What decision do you get, and what would the full Unicode confusables data (UTS #39) add?
6. Run with `--no-approve` and find the restricted upload. Who should own the feed that would have caught it?

### Interview questions

<details><summary><b>Q1. The CISO wants to block every AI tool except one. What do you say?</b></summary>

Block-only drives use to personal devices, where we see nothing. I would approve tools per category (chat assistant, code assistant, meeting notes), enforce at egress with allow, allow-with-controls (enterprise tenant only), redirect to the approved tool, and block for restricted data, look-alikes and categories with nothing approved yet. Then I would report redirect adoption, the coaching ratio and category gaps, so the block list shrinks because we approve what people need, not because they stopped using the network.
</details>

<details><summary><b>Q2. We approved a vendor's enterprise AI tenant. How do you stop staff using their personal accounts on the same vendor?</b></summary>

Same host, different tenant, so a domain allowlist cannot tell them apart. Use the gateway's tenant restriction (inject or check the tenant at sign-in, which needs TLS inspection), require the enterprise organisation header or a gateway-issued key for API use, and redirect the consumer tenant to a coaching page. Restricted data to a non-enterprise tenant is blocked. Check the vendor's other hosts (browser extensions, alternate APIs) too, and cover unmanaged devices with identity controls (conditional access on the enterprise tenant), because the proxy never sees them. Verify each product's features; they differ.
</details>

<details><summary><b>Q3. Our AI allowlist rule is "host contains vendor.example". What can go wrong and how do you test it?</b></summary>

`notvendor.example`, `vendor.example.evil.example` and `https://vendor.example@evil.example/` all match a substring. IDN look-alikes and IP literals do not match any name rule at all. Parse the URL, canonicalise the host (case, port, trailing dot, punycode), match exactly or on a dot boundary, block look-alikes and IP literals to AI ranges, and keep regression tests with these exact hostile hosts, as `test_ai_egress_policy.py` Part 3 does.
</details>

Related: [Lesson 01, discovery](01-ai-inventory-and-system-register.md#22-how-to-find-ai-you-dont-know-about-discovery) (the finding half); the handling matrix's "Public AI" and "Ent. AI" columns and the DLP rollout in [cybersecurity track 17, lesson 03](../cybersecurity-track/17-security-program-and-policy/03-assets-classification-and-dlp.md); routing by data class and DLP to unapproved AI services in [guardrails 06, data guardrails](../guardrails/06-cloud-and-data-guardrails.md#6-data-guardrails-gr-data) and `GR-DATA-006` in the [guardrails rules catalog](../guardrails/08-rules-catalog.md#gr-data-data).

## Module mini-project: "AI governance pack" = Portfolio Project 5, part 1

The roadmap's **Portfolio Project 5, "AI Governance & Compliance Framework"** has six parts: inventory, risk register, policy set, control mapping, evidence repository and compliance dashboard. Module 07 builds the first three; [Module 08](../08-ai-compliance/README.md#module-mini-project-compliance-pack--portfolio-project-5-part-2) builds the last three and the dashboard that pulls everything together.

Produce, in your journal folder:

1. **Inventory (register):** system cards (YAML) for every AI component of your capstone, validated by `secure_register.py`, with computed tiers and reasons; a shadow-AI discovery memo.
2. **Documentation:** a datasheet for each dataset and a model card for each model, with zero `doc_validator.py` findings; the disclosure block for every user-facing system.
3. **Operating model:** a one-page diagram, RACI for at least eight activities, the board charter (what it approves, what it can block) and a one-page board AI report (strategy, structure, practices, enablers).
4. **Policy set:** adapt the eight templates in [`policies/`](policies/) to your organization; `policy_lint.py` reports no findings; fill in one impact assessment (policy 08) for your highest-tier system and get zero `impact_assessment.py` findings.
5. **Risk register:** 15+ risks across security, privacy, safety, reliability, misuse and third parties, with OWASP LLM 2026 / ASI / MCP IDs, scored by `risk_register.py`, with treatments, owners and dates.
6. **Model approval and vendor review:** one approved model request (`model_approval.py`) and one completed vendor questionnaire (policy 05, Appendix A).
7. **Incident readiness:** triage of three incident scenarios with `incident_triage.py`, and the kill-switch design for your highest-tier system.
8. **AIMS starter:** scope statement, draft SoA for the nine Annex A areas, three nonconformities with corrective actions, and a one-page management review.

**Acceptance criteria:** the inventory is complete; every high-tier system has an owned risk entry and an approved, pinned model; every policy requirement says how it is checked; frameworks are correctly distinguished (law vs standard vs framework vs guidance); every decision has an owner and date; evidence is reproducible by re-running the lab tools; review triggers are written down.

## Interview questions (cross-cutting, system-design style)

<details><summary><b>Q1. Design AI governance for a 5,000-person company that has no AI policy and 30 teams already using AI. Where do you start?</b></summary>

1. **Discover and register** (weeks 1–4): proxy and expense discovery, a short intake form, an amnesty; register everything with owners and intended use.
2. **Tier by rules** so effort goes to the few high and critical systems.
3. **Minimum policy:** AI policy plus a one-page AUP; approved tools for common needs so shadow AI has an alternative.
4. **Operating model:** a small AI governance board with decision rights; RACI; exception process with expiry.
5. **Risk process** for high-tier systems first, using NIST AI RMF and the GenAI Profile.
6. **Automate:** register as code, release gate in CI/CD, scheduled discovery, KPIs.
7. **Then** build toward an AIMS (ISO/IEC 42001) and map to laws (Module 08).

Quick wins first, but nothing high-risk ships without owner, tier and oversight.
</details>

<details><summary><b>Q2. How do you make governance enforceable in engineering, not just on paper?</b></summary>

Put the decisions where the work happens: system cards in a repository with schema validation in CI; tiering rules as code; a release gate that calls the register and blocks unknown or blocked system IDs; checks with IDs that the policy text references; exceptions stored as data with expiry that code honors; evidence produced by pipelines. People can still decide, but the default path enforces the decision.
</details>

<details><summary><b>Q3. A product team says its agent is "low risk" because it is internal. Walk me through how you'd decide the tier.</b></summary>

Ignore the label and collect facts: data classes (personal? confidential?), tools and whether they have side effects, decision impact, affected people (employees count), use domain (HR is high impact), oversight, external exposure, vendor. Apply the written rules; the highest match wins and every match is recorded. An internal agent with write access to HR records and personal data is high, possibly critical if it decides. The declared tier mismatch becomes a finding to discuss, not a fight.
</details>

<details><summary><b>Q4. How do the AI system register, the risk register and the evidence index fit together?</b></summary>

One system ID joins them. The system register says what exists and its tier and required controls. The risk register says what can go wrong for that system, how bad, which controls treat it and who owns the residual. The evidence index (Module 08) proves the controls exist and work. Gate rules connect them: high-tier systems need owned risk entries; controls without fresh evidence don't count for residual risk or compliance.
</details>

<details><summary><b>Q5. Compare NIST AI RMF, ISO/IEC 23894 and ISO/IEC 42001. When would you use each?</b></summary>

NIST AI RMF: a voluntary outcome framework and shared vocabulary; great for structuring the program and, with the GenAI Profile, for GenAI risk catalogs. ISO/IEC 23894: guidance to run AI risk management inside an ISO 31000 or 27001-style risk process. ISO/IEC 42001: a certifiable management system when customers or regulators want independent assurance. In practice: 42001 as the management-system backbone, 23894 for the risk method, NIST AI RMF and 600-1 for content and crosswalks.
</details>

<details><summary><b>Q6. What is your approach to third-party AI risk at scale (hundreds of SaaS vendors adding AI features)?</b></summary>

Tier vendors by data and impact, not alphabetically. Add AI questions to the standard vendor questionnaire (training on our data, retention, human access, regions, model change notice, AI feature notice). Contract clauses: notify us of new AI features and model changes; no training on our data without consent. Use SaaS admin consoles and CASB data to detect AI features being switched on. Register significant vendor AI as third-party systems. Deep-assess only the high tier.
</details>

<details><summary><b>Q7. How would you report AI risk to the board each quarter?</b></summary>

One page: number of AI systems by tier and trend; top 10 residual risks with owner, trend and treatment date; risks above appetite and acceptances expiring; incidents and near misses; governance KPIs (owned, reviewed on time, gate blocks, exception age, shadow-AI findings); regulatory changes coming. End with one decision you need from them.
</details>

<details><summary><b>Q8. Scenario: an incident shows that a high-risk system went live without human oversight. Your gate should have stopped it. How do you investigate the governance failure?</b></summary>

Contain first (restrict or pause the system). Then trace: was the system registered? What tier was computed, and from which facts? Did a schema problem hide a field (like the lab's `human_oversite` typo)? Was there an exception, and who approved it? Did the pipeline actually call the gate, or was there a bypass path? Fix the root cause (validation, non-waivable rule, no bypass), add a regression test, record a nonconformity and corrective action, and report it in management review.
</details>

<details><summary><b>Q9. How do you balance governance with delivery speed?</b></summary>

Risk-proportionate paths: automatic approval for low tier with standard controls; days, not weeks, for medium; board review only for high and critical. Reusable patterns (approved model providers, reference architectures, pre-tested controls) so most teams arrive compliant. Publish service levels for reviews and measure them. Governance that is slow and uniform gets bypassed, which is worse than no governance.
</details>

<details><summary><b>Q10. Explain to a CEO why AI governance is a security architect's concern and not only legal's.</b></summary>

"Legal tells us what the rules are. Security architecture makes sure the systems can actually follow them: that we know every AI system, that risky ones can't ship without the right controls, and that we can prove it with evidence. If governance only lives in documents, the first incident will show the gap. If it lives in our pipelines, it holds even when people are busy."
</details>

## References

Verify current editions before use. For each source you rely on, record the edition, publication date, jurisdiction, applicability, URL, date accessed and owner. This module is educational, not legal advice.

**Governance and standards**
- NIST AI Risk Management Framework: https://www.nist.gov/itl/ai-risk-management-framework
- NIST AI 600-1, Generative AI Profile: https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence
- NIST AI Resource Center (Playbook, crosswalks): https://airc.nist.gov/
- OWASP Top 10 for LLM Applications 2026 and OWASP Top 10 for Agentic Applications: https://genai.owasp.org/
- CERT-In AI Security Auditing Guidelines v1.0 (India): https://www.cert-in.org.in/
- ISO/IEC 42001 (AI management system): https://www.iso.org/standard/42001
- ISO/IEC 23894 (AI risk management guidance): https://www.iso.org/standard/77304.html
- ISO/IEC 27001 (information security management system): https://www.iso.org/standard/27001
- US Federal Reserve SR 11-7, model risk management: https://www.federalreserve.gov/boarddocs/srletters/2011/sr1107.htm

**AI security catalogs used as risk sources**
- OWASP GenAI Security Project: https://genai.owasp.org/
- OWASP Top 10 for LLM Applications (2026 edition; renumbered from 2025): https://genai.owasp.org/llm-top-10/
- OWASP MCP Top 10: https://owasp.org/www-project-mcp-top-10/
- MITRE ATLAS: https://atlas.mitre.org/

**Regulation (details in Module 08)**
- EU AI Act, Regulation (EU) 2024/1689: https://eur-lex.europa.eu/eli/reg/2024/1689/oj
- EU AI Act implementation timeline (AI Act Service Desk): https://ai-act-service-desk.ec.europa.eu/en/ai-act/eu-ai-act-implementation-timeline
- India Ministry of Electronics and IT (DPDP Act and Rules): https://www.meity.gov.in/

**Engineering references used by the lab**
- Python: https://docs.python.org/3/
- Pydantic: https://docs.pydantic.dev/
- Repo templates: [`00-program/templates/`](../00-program/templates/) (risk register, threat model, incident playbook)

---

**Courses for this module (KodeKloud / Udemy):** see [00-program/learning-resources.md](../00-program/learning-resources.md).

## Roadmap coverage

| Roadmap topic (Module 7: AI Governance and Risk) | Where it is covered |
|---|---|
| Frameworks | Lesson 03 (NIST AI RMF, Playbook actions, NIST AI 600-1, ISO/IEC 23894), Lesson 04 (ISO/IEC 42001); legal frameworks in Module 08 |
| Risk assessment | Lesson 03, `risk_register.py`; CERT-In eight-factor tiering in Module 08 Lesson 06; quantitative (FAIR, Monte Carlo, Bayesian) in Lesson 07, `quant_risk.py` |
| AI inventory | Lesson 01, `secure_register.py`, shadow-AI discovery |
| Model cards and data documentation | Lesson 05, `doc_validator.py`, policy 04 |
| Risk classification | Lesson 01 (rule-based tiers), Lesson 03 (scoring) |
| Explainability and transparency | Lesson 05 sections 2.4–2.6 (audiences, disclosure patterns, TR checks) |
| Accountability and human oversight | Lesson 02 (RACI, three lines, board duties, CAIO / AI champions / ethics board vs risk committee in 2.9, reporting concerns and anti-retaliation in 2.8), GOV-03, policy 01 |
| AI roles and impact assessment | Lesson 01 section 2.6 (ISO/IEC 22989 roles per system, EU AI Act provider / deployer), [policy 08](policies/08-ai-impact-assessment-procedure.md) (ISO/IEC 42005-style procedure, AI-002 worked example, Art 27 FRIA), `impact_assessment.py` |
| AI literacy and training | Lesson 10 (Art 4 after the Digital Omnibus, training by role, skills gaps, Kirkpatrick, deepfake drills), `skills_gap.py` |
| Data sovereignty | Lesson 02 section 2.6 (residency, sovereignty, localisation; US CLOUD Act; EU-US Data Privacy Framework status) |
| Derived-data and environmental risk | Lesson 03 sections 2.11 (regulatory contamination, FTC algorithmic disgorgement) and 2.12 (sustainability, EU AI Act Annex XI energy documentation) |
| Third-party AI risk | Lesson 03 section 2.8, policy 05 (questionnaire and vendor tiers), MA-05 |
| AI incident management | Lesson 06 section 2.4, `incident_triage.py`, policy 06; reporting clocks in Module 08 Lesson 04 |
| Lifecycle governance | Lesson 06 section 2.1 (nine stages and gates, retirement) |
| Model governance (approve models and versions) | Lesson 06 section 2.2, `model_approval.py`, policy 03 |
| Data governance (data ownership) | Lesson 05, policy 04 |
| Auditing | Lesson 04 (internal audit), Lesson 08 (agent controls, evidence quality, evidence pack), Lesson 09 (auditing AI decisions: inventory reconciliation, sealed traces, sampling, reperformance, findings and retest; `ai_decision_audit.py`), Module 08 Lessons 03, 04 and 06 |
| End-to-end governance of one AI system | Lesson 09 section 2.13 (support-reply assistant in twelve steps, with the artefact of each step) |
| Hands-on: enterprise AI governance framework and risk register | Lab + mini-project (Portfolio Project 5 part 1) |
| Policies: AUP, risk management, model approval, data governance, third-party risk assessment, incident response, AI security standard, impact assessment procedure | [`policies/`](policies/README.md) 01–08, checked by `policy_lint.py` |

## Further reading from your library

- **A Director's Guide to AI Governance** (Human Technology Institute, v2, 2026): the snapshot of board duties and Part 2 (operating model: strategy, structure, practices, enablers); Appendix C, the small-organization checklist. Use it for Lesson 02 and your board report.
- **NIST AI RMF Playbook:** read GOVERN 1.6, 1.7, 4.3, 6.1–6.2; MAP 1.1, 2.2, 3.5, 4.1; MEASURE 2.7–2.9; MANAGE 2.3–2.4, 4.1–4.3 (the rows in Lesson 03's table), including the "transparency and documentation" questions under each.
- **OWASP GenAI Data Security Risks and Mitigations 2026:** DSGAI03 (shadow AI), DSGAI07 (data governance, lifecycle and classification) and DSGAI08 (non-compliance) for Lesson 05 and policy 04.
- **OWASP GenAI Data Security Best Practices v2.0, Part 1:** chapter 3 on AI data security posture management (continuous inventory and classification) for Lessons 01 and 05.
- **AI Cyber Incident Playbook** (triage, investigation, response and recovery): read two or three playbooks (for example the ones on tool metadata redirecting an agent, persistent agent memory, and stolen model gateway keys) to see impact-based priority and evidence lists; compare with Lesson 06.
- **ISC2 AI Security study guide** (unofficial, Nov 2026): Domain 2 (governance, ethics, risk and compliance) as a self-test for this module and Module 08.
- **CERT-In AI Security Auditing Guidelines v1.0:** section 5 (risk tiering) and section 8.3 (model risk management) for Lessons 03 and 06; the rest is in Module 08 Lesson 06.
- **Practical AI Security** (Harriet Farlow, No Starch Press, 2026): the governance risk-analysis material (qualitative vs quantitative, rapid risk audits, Bayesian methods, prioritisation matrices) for Lesson 07.
- **AI in Cybersecurity** (NACD–ISA supplement to the Director's Handbook on Cyber-Risk Oversight): the board questions on quantifying AI risk and fitting it to risk appetite, for Lesson 07 section 2.8 and Lesson 08 Q10.
- **The Autonomous AI Agent Control Book** (governance, security and audit evidence for enterprise AI agents): autonomy ladder, agent identity, tool authority, evidence packs and the ISO/IEC 27090 notes, for Lesson 08.
