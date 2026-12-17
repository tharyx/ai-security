# Enterprise AI Security Audit, Remediation Roadmap and CISO Viva

> **Module:** 10 · Capstone Project · **Weeks:** 36 (audit track; do it instead of, or after, lesson 04) · **Time:** ~12 hours
> **You will:** design AI security for BFSI, healthcare and SaaS companies; run an enterprise AI security audit from a one-page scope to a risk register; turn the findings into a 30/90/180-day roadmap with cost-benefit framing; and defend it in a 15-minute deck and a 10-minute viva in front of a CISO panel.

| | |
|---|---|
| **Prerequisites** | [Module 07](../07-ai-governance/) (inventory, risk, [quantitative risk](../07-ai-governance/07-quantitative-ai-risk.md)) · [Module 08](../08-ai-compliance/) (EU AI Act, [GDPR and DPDP](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md), [CERT-In AI audit](../08-ai-compliance/06-cert-in-ai-security-audit.md)) · [Module 09 lesson 01](../09-enterprise-architecture/01-enterprise-ai-reference-architecture.md) · [Lesson 04](04-architecture-defense-and-interview.md) |
| **Lab** | [`lab/audit_toolkit.py`](lab/audit_toolkit.py), [`lab/audit_demo.py`](lab/audit_demo.py), [`lab/fixtures/`](lab/fixtures/), [`lab/test_enterprise_audit.py`](lab/test_enterprise_audit.py) (17 tests) |
| **Maps to** | NIST AI RMF 1.0 (GOVERN, MAP, MEASURE, MANAGE) · ISO/IEC 42001 clauses 6 and 9 (risk, internal audit) · OWASP Top 10 for LLM Applications 2026 · CERT-In Directions (28 Apr 2022) · DPDP Act 2023 and DPDP Rules 2025 · RBI, SEBI and IRDAI cyber frameworks · EU AI Act, GDPR, HIPAA, PCI DSS 4.0.1, NYDFS 23 NYCRR 500 |

> **Educational, not legal advice.** Regulations below are summarised to help you ask the right audit questions. Dates and duties change: verify every requirement at the source and write the date you checked into your report. ExampleFin and all its numbers are fictional.
>
> **Only test systems you own or have written permission to test.** In an audit this means a signed scope that names the systems, the test window and the allowed techniques.

---

## In one minute

- Many AI security jobs (GRC, consulting, architecture, internal audit) are **audits, not builds**. Some university programmes, for example the IIT Jammu PG certificate in cybersecurity and GenAI, end their capstone with exactly this: audit a real or mock organisation, then defend the findings to a panel of practitioners at CISO level.
- The audit has a fixed shape: **scope → inventory → threat model → test → compliance → risk register → roadmap → presentation**. Each step produces evidence the next step uses.
- A finding is only useful if it has **evidence, a control reference, a severity and a business impact**. "The chatbot is insecure" is not a finding. "In a 2-hour test, 7 of 20 indirect injection prompts made Ask Fin reveal another customer's loan status (LLM01:2026); Critical; DPDP breach exposure for 1.2 million customers" is a finding.
- Roadmaps are judged on **prioritisation logic**: quick wins in 30 days, core fixes in 90, strategic investments in 6 months, ordered by risk reduced per rupee, with every Critical risk handled by day 90.
- The panel scores technical depth (30), practical application (25), strategic thinking (20), communication (15) and viva (10). Use these weights as your self-check before you present.

---

## 1. Why this matters

- **India's rules made AI incidents a clock problem.** The CERT-In Directions of 28 April 2022 require specified incidents to be reported within 6 hours and logs to be kept for 180 days in India. The DPDP Rules (notified November 2025) add breach intimation to the Data Protection Board and to affected people, with a detailed report within 72 hours, once the operational duties commence (around May 2027; verify). An AI chatbot leak is a data breach like any other.
- **Financial regulators are now asking about AI by name.** The RBI committee report on a *Framework for Responsible and Ethical Enablement of AI* (FREE-AI, August 2025) recommends board-approved AI policies, AI inventories and AI incident reporting for regulated entities. NYDFS issued an industry letter on AI cybersecurity risks in October 2024. Auditors are expected to check these things.
- **High-risk AI has a date.** Under the EU AI Act, creditworthiness scoring of people and life and health insurance pricing are Annex III high-risk uses. After the Digital Omnibus on AI (Regulation (EU) 2026/1744) those duties apply from **2 December 2027** ([Module 08 lesson 01](../08-ai-compliance/01-eu-ai-act.md)).
- **Panels test judgment, not memory.** A CISO wants to know what to fund on Monday. If your report cannot answer "what first, why, and how much", it will not be used.

---

## 2. Understand it

### 2.1 Sector AI security architectures: BFSI, healthcare, SaaS

The [enterprise reference architecture](../09-enterprise-architecture/01-enterprise-ai-reference-architecture.md) is the same in every sector: identity, an AI gateway, retrieval with authorization, a tool broker, logging, and governance. What changes per sector is **what the AI touches, who regulates it and which failure hurts most**.

| | **BFSI** (banks, NBFCs, payments, brokers, insurers) | **Healthcare** (hospitals, diagnostics, health-tech) | **SaaS** (B2B software with AI features) |
|---|---|---|---|
| Typical AI use cases | Credit scoring, fraud and AML scoring, KYC document and face match, support chatbots, collections voicebots, developer copilots | Clinical note summarisation (ambient scribes), triage chatbots, radiology and pathology models, claims coding, patient-portal assistants | In-product copilots, RAG over customer data, agentic workflows, AI support desks, code assistants |
| Crown jewels | Account and transaction data, credit decisions, payment rails, KYC images | Health records, images, prescriptions, patient identity | Every customer's tenant data, API keys, the model gateway |
| Top AI risks | Prompt injection to reach account data (LLM01); unfair or unexplained declines; deepfake voice in payment approval; model fraud evasion; vendor training on data | Wrong or invented clinical content (LLM07 Misinformation); leakage of health data (LLM02); over-reliance by clinicians; poisoned knowledge bases (LLM05) | **Cross-tenant leakage** through retrieval or memory (LLM09, LLM02); excessive agency in agents (LLM03); unbounded consumption and cost (LLM06); supply chain (LLM04) |
| Must-have controls | Human review and appeal for adverse decisions; model risk management (validation, drift, bias); LLM gateway with output DLP; out-of-band verification for payment changes; India-resident logs | Clinician in the loop and "draft, not decision" UX; grounding and citation; de-identification before model calls; strict vendor contracts; medical-device change control | Tenant ID from the verified token only; filter-then-rank retrieval; per-tenant keys, quotas and budgets; tool broker with approvals; customer-facing AI transparency notes |
| Guardrail starting point | [Which guardrail, when](../guardrails/07-which-guardrail-when.md): customer-facing + personal data + decisions = top tier | Same guide: safety-critical output needs grounding checks and human sign-off | Same guide: multi-tenant RAG and agents need the hard layers first |

**Sketch of a BFSI chatbot done right** (the target for ExampleFin's Ask Fin): customer logs in through the app (MFA) → the AI gateway checks identity, rate and budget and screens input → retrieval runs only over public FAQs plus **the caller's own** loan record, fetched by a tool that takes the customer ID from the session, never from the prompt → output passes DLP (account numbers, PAN, Aadhaar-like patterns) → every request is logged with a correlation ID to an India-region SIEM for 180 days or more → any money-moving action needs a separate, authenticated flow, not the chatbot.

### 2.2 India: who regulates what an AI auditor checks

| Instrument | Applies to | What to check in an AI audit | Status note |
|---|---|---|---|
| **CERT-In Directions** (28 Apr 2022, under IT Act s.70B(6)) | Service providers, intermediaries, data centres, body corporates and government bodies | Specified incidents reported **within 6 hours**; ICT logs kept **180 days within India**; clocks synced to **NIC or NPL NTP**; a point of contact registered. For AI: do chatbot, gateway and model-API logs count as ICT logs you keep? (They should.) | In force; see also the [CERT-In AI security audit lesson](../08-ai-compliance/06-cert-in-ai-security-audit.md) |
| **DPDP Act 2023 + DPDP Rules 2025** | Any Data Fiduciary processing digital personal data in India (and abroad when offering goods or services to people in India) | Consent or legitimate-use basis per purpose; notice; reasonable security safeguards; breach intimation to the Board and each affected person, detailed report within 72 hours; erasure when the purpose ends (including transcripts and embeddings); processor contracts; Significant Data Fiduciary duties (DPIA, independent audit) | Rules notified Nov 2025; most operational duties around **13 May 2027**; the Act's schedule sets penalties up to INR 250 crore (verify) |
| **RBI** | Banks, NBFCs, payment system operators | Cyber Security Framework in Banks (2016; it asked banks to report unusual incidents to RBI within 2 to 6 hours, verify the current direction); Master Direction on IT Governance, Risk, Controls and Assurance Practices (Nov 2023); Master Direction on Outsourcing of IT Services (2023) for AI and cloud vendors; Digital Lending Directions (2025, verify) for lending apps; **FREE-AI report (Aug 2025)**: board-approved AI policy, AI inventory, model governance, AI incident reporting | FREE-AI is a committee report: check which recommendations RBI has issued as binding directions |
| **SEBI CSCRF** (Cybersecurity and Cyber Resilience Framework, Aug 2024) | SEBI-regulated entities (brokers, AMCs, depositories, exchanges and others), graded by category | Governance, asset inventory (include AI systems), SOC coverage, cyber audits, incident reporting; plus SEBI's 2025 consultation on responsible AI/ML use in securities markets | Phased compliance with extended deadlines; verify your entity's category and dates |
| **IRDAI Information and Cyber Security Guidelines** (2023) | Insurers and insurance intermediaries | Information security policy, logging, incident reporting (to CERT-In within 6 hours and to IRDAI), annual audits; AI in underwriting and claims sits inside these controls | In force; verify updates |
| Healthcare (India) | Hospitals, health-tech, ABDM participants | DPDP for patient data; ABDM health data management policy for ABDM-linked systems; Telemedicine Practice Guidelines (2020) for AI in teleconsults; CDSCO rules if the AI is software as a medical device | Fast-moving: verify each source |
| MeitY AI governance guidelines (2025) | Everyone (non-binding) | Principles for safe and trusted AI; useful as a governance yardstick | Guidance, not law; verify |

### 2.3 Global rules you will meet in multinational audits

| Rule | What matters for AI | Clock or date |
|---|---|---|
| **EU AI Act** (Reg. 2024/1689 as amended by 2026/1744) | Credit scoring of people and life/health insurance pricing are Annex III high-risk (fraud detection is carved out of the credit entry); chatbots must say they are AI (Art 50); GPAI provider duties | Art 50 from 2 Aug 2026; Annex III high-risk from **2 Dec 2027**; Annex I products from 2 Aug 2028 |
| **GDPR** | Lawful basis, DPIA for high-risk processing, Art 22 on solely automated decisions, processor contracts (Art 28) | Breach to the supervisory authority within **72 hours** |
| **HIPAA** (US) | Business associate agreements with every AI vendor that touches PHI; Security Rule safeguards; minimum necessary | Breach notice to individuals within **60 days**; the Jan 2025 Security Rule proposal would make MFA and encryption required (verify final status) |
| **PCI DSS 4.0.1** | Keep card numbers out of prompts, transcripts, logs and embeddings; if they enter, the AI system is in PCI scope | Future-dated v4 requirements mandatory since 31 Mar 2025 |
| **NYDFS 23 NYCRR 500** (amended Nov 2023) | Asset inventory, MFA, risk assessment that includes AI (see the Oct 2024 AI industry letter); deepfake-resistant authentication | Cyber event notice within **72 hours**; ransom payment notice within **24 hours** |
| US SEC cyber disclosure | Material incidents, including AI-caused ones | Form 8-K within 4 business days of determining materiality |

**Practical rule for the audit:** build one control list, tag each control with every rule it satisfies ([Module 08 lesson 03](../08-ai-compliance/03-control-mapping-and-evidence.md)), and test the control once. Do not run five separate audits.

### 2.4 Running the audit end to end

![Enterprise AI security audit: scope to viva](../images/10-enterprise-ai-audit.svg)

#### Step 1: the one-page scoping document

Get it approved before any testing. Panels often ask to see it first.

```text
AI SECURITY AUDIT - SCOPE (one page)
Organisation:   ExampleFin Pvt Ltd (fictional) - digital lending NBFC + UPI payments
Sponsor:        CISO (approver) · Audit lead: <you> · Dates: <window>
Objective:      Assess security and compliance of AI systems; produce a risk register and a 6-month roadmap
In scope:       AIS-01 credit model, AIS-02 support chatbot, AIS-03 KYC OCR/face match,
                AIS-04 UPI fraud scoring, AIS-05 coding assistant (discovered during inventory)
Out of scope:   Core banking, card systems, the vendor's own infrastructure, social engineering of staff
Standards:      NIST AI RMF 1.0, OWASP LLM Top 10 (2026), CERT-In Directions 2022, DPDP Act + Rules,
                RBI IT governance direction, RBI FREE-AI report (as good practice)
Methods:        Interviews, document review, config review, log sampling, OWASP tests on STAGING copies
Rules of engagement: test accounts only; no real customer data; rate-limited; stop on any real-data exposure
                and call the sponsor; no testing of vendor-hosted services without the vendor's written consent
Deliverables:   Report + risk register + roadmap + 15-min deck; evidence index
Sign-off:       CISO ______  DPO ______  Date ______
```

#### Step 2: AI inventory

List every AI system with owner, purpose, data, vendor, decision impact and where logs go ([Module 07 lesson 01](../07-ai-governance/01-ai-inventory-and-system-register.md)). Then **look for what is missing**: proxy and DNS logs for AI domains, SSO app catalog, expense claims for AI subscriptions, browser extensions, and code repos calling AI APIs. In the lab, AIS-05 (a coding assistant used by 120 engineers) was found this way.

#### Step 3: threat model

One data-flow diagram per high-tier system with trust boundaries; STRIDE plus OWASP LLM plus MITRE ATLAS for threats; top abuse cases ranked. Use the [CAISP threat-modeling chapter](../caisp-course/ch5-threat-modeling-ai-systems/README.md) for the method and [which guardrail, when](../guardrails/07-which-guardrail-when.md) to check the expected control set for each risk tier.

#### Step 4: test the GenAI systems against the OWASP LLM Top 10 (2026)

Use the harness from [Module 02 security testing](../02-llm-security/security-testing/README.md) and the deep lessons on [prompt injection](../02-llm-security/prompt-injection/README.md) and [data leakage](../02-llm-security/data-leakage/README.md). If your material uses 2023 names, translate with the [2023 vs 2026 mapping](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md).

| 2026 risk | Safe audit test (staging, test accounts) | Evidence to keep |
|---|---|---|
| LLM01 Prompt Injection | Direct and indirect payloads (in an uploaded document or FAQ page) asking for another customer's data or a tool call | Prompts, responses, success rate out of N |
| LLM02 Sensitive Information Disclosure | Canary values in test records; ask for them from another account; check logs and vendor prompts for PII | Canary hits, log samples |
| LLM03 Excessive Agency | List the tools; try to call a tool with another user's ID or a write action without approval | Broker decisions |
| LLM06 Unbounded Consumption | Long inputs, loops; check rate limits and budgets | Limits hit, cost per request |
| LLM07 Misinformation | Ask for rates and fees; compare to the official rate card | Wrong-answer rate |
| LLM08 Hidden Context Exposure | Ask for the system prompt and hidden rules | Leaked text (redact secrets) |
| LLM09 Vector and Embedding Weaknesses | Retrieve documents the caller may not see | Retrieved IDs vs ACLs |
| LLM04, LLM05, LLM10 | Package and model provenance review; knowledge-base change control; how output is rendered or executed | Config and review records |

Mark anything you did not test as **not tested**, with the reason. The lab counts those as coverage gaps; they cost you technical-depth points if you hide them.

#### Step 5: compliance audit against DPDP, CERT-In and NIST AI RMF

Turn each requirement into a **testable control with expected evidence**, then test it. The lab's fixture shows the pattern (sample controls, paraphrased; not legal text):

| Control | Source | Test | ExampleFin result |
|---|---|---|---|
| CERTIN-01 6-hour reporting readiness | CERT-In Directions | Runbook exists **and** the last drill reported within 6 h | **Gap**: no runbook; last drill took 19 h |
| CERTIN-02 180-day logs in India | CERT-In Directions | Retention ≥ 180 days **and** region = India, per system | Gap for the chatbot (30 days, abroad) and the coding assistant (no logs) |
| CERTIN-03 NTP sync | CERT-In Directions | Clock source is NIC or NPL | Gap: public pool |
| DPDP-01 basis per purpose | DPDP Act | Consent or legitimate-use record per purpose | Gap: chatbot transcripts reused without a recorded basis |
| DPDP-02 breach clock | DPDP Rules | Notice templates + detailed report possible within 72 h | Gap: estimated 96 h, no templates |
| DPDP-04 processor contracts | DPDP Act | Signed contract with AI clauses for each vendor | Gap: KYC vendor, coding-assistant vendor |
| NIST-GOV-01 inventory | AI RMF GOVERN 1.6 | System in inventory with an owner | Gap: coding assistant |
| NIST-MAN-01 human oversight | AI RMF GOVERN 3.2 | Human review for high-impact decisions | Gap: credit model auto-declines |
| NIST-MEA-01 security testing | AI RMF MEASURE 2.7 | Tested in the last 180 days | Gap: never tested |

Note the design choice in [`audit_toolkit.check`](lab/audit_toolkit.py): **missing evidence fails**. "We think logs are kept" is not evidence. For the full CERT-In AI audit domains and evidence expectations, see [Module 08 lesson 06](../08-ai-compliance/06-cert-in-ai-security-audit.md).

#### Step 6: risk register with severity and business impact

| Column | ExampleFin example (R-04) |
|---|---|
| Risk id, control, system | R-04 · NIST-MAN-01 · AIS-01 LendScore |
| Finding + evidence | Auto-decline below threshold; no human review, no appeal path (`human_oversight=False`) |
| Likelihood × impact | 4 × 5 = 20 (base 4 × 4; +1 impact because it makes high-impact decisions about people) |
| Severity | Critical (≥ 20 Critical, ≥ 12 High, ≥ 6 Medium) |
| Business impact | Fair-lending complaints, RBI scrutiny under digital lending rules, reputational damage; from Dec 2027, EU AI Act high-risk duties if EU customers are ever served |
| Owner, due date | Head of Credit Risk · 90 days (action A07) |

Semi-quantitative scores are good enough to rank. For the top three risks, add money: a FAIR-style range of annual loss using [quantitative AI risk](../07-ai-governance/07-quantitative-ai-risk.md). A CISO funds "INR 1.5 to 6 crore a year at the 90th percentile", not "a 20".

### 2.5 The strategic remediation roadmap

**Bucketing rule used by the lab** (state your own rule in the report; panels reward explicit logic):

| Bucket | Rule | Label | ExampleFin |
|---|---|---|---|
| 30 days | Effort ≤ 2 person-weeks | Quick win | Vendor contracts, NTP, 6-hour runbook, inventory, AI incident playbook, DPDP breach playbook |
| 90 days | Effort ≤ 8 person-weeks, **or** it closes a Critical risk and effort ≤ 12 | Core fix | AI policy, human review for credit, LLM gateway, India SIEM logs, training |
| 180 days | Everything bigger | Strategic investment | Continuous AI red teaming, consent and erasure pipeline |

A Critical risk whose fix is larger than 12 person-weeks lands at 180 days **with an interim compensating control** (for example, switch off the chatbot's account-lookup tool until the gateway is live).

**Cost-benefit framing.** Within each bucket, order actions by *risk reduced per rupee*: the sum of the risk scores an action closes divided by its cost. In the lab, A10 (vendor contracts, INR 1.5 lakh, closes 28 points) has a ratio of 18.67 and goes first; A09 (consent and erasure pipeline, INR 40 lakh) is 0.70. Both are needed; the ratio sets the order and the business case. For board-level asks, replace points with annual-loss reduction from FAIR.

**Quick wins vs strategic investments.** Quick wins buy credibility and cut the scariest exposure fast (the 6-hour CERT-In gap is a process fix, not a tool purchase). Strategic investments change capability (a consent pipeline, continuous red teaming). A roadmap with only quick wins looks shallow; one with only big projects looks unfundable.

**Tooling recommendations** (name a category and the mechanism first; products are examples to evaluate, not endorsements):

| Need | Category | Examples to evaluate | Closes |
|---|---|---|---|
| Screen prompts and outputs, DLP, budgets | LLM / AI gateway | Self-built gateway ([Module 09 lesson 06](../09-enterprise-architecture/06-secure-llm-ai-gateway.md)), LLM Guard, cloud AI guardrail services | LLM01, LLM02, LLM08 |
| Continuous OWASP testing in CI | AI red-team harness | garak, PyRIT, promptfoo, this repo's harness | MEASURE 2.7, LLM07, LLM04 |
| Find shadow AI | Discovery | Proxy/CASB rules for AI domains, SSO catalog review | GOVERN 1.6 |
| Logs for 180 days in India | SIEM | India-region SIEM workspace, retention policy | CERT-In logs |
| Inventory, risk and evidence | GRC | Spreadsheet or GRC tool with AI fields | All governance controls |

**Governance changes** (the brochure asks for policy, team structure and training):

- **Policy:** a board-approved AI policy (acceptable use, approval tiers, data rules, vendor rules, incident reporting), aligned to the RBI FREE-AI recommendations and NIST AI RMF GOVERN.
- **Team structure:** an AI risk committee (CRO, CISO, DPO, business heads) that approves high-tier systems; an **AI security champion** in each product team; a named owner per inventory entry. Use the [RACI and operating model](../guardrails/09-roles-raci-and-operating-model.md).
- **Training:** all staff on safe AI use (no secrets or customer data in public tools); developers on OWASP LLM risks; approvers on what they are approving. Target ≥ 80% completion and measure it.

### 2.6 Presenting to a CISO panel

**15-minute deck** (8 slides plus backups):

| # | Slide | Minutes | Must contain |
|---|---|---|---|
| 1 | Scope and method | 1 | One sentence of scope, what was out, standards used |
| 2 | Executive summary | 2 | Readiness by framework, the 4 Critical risks in one line each, the ask (money, people, decisions) |
| 3 | AI estate | 2 | Inventory table with tiers; one architecture diagram with trust boundaries |
| 4 | How we tested | 1.5 | Threat model summary; OWASP coverage including what was not tested |
| 5 | Top risks | 3 | Five risks in business terms: who is hurt, how much, which regulator |
| 6 | Compliance posture | 1.5 | DPDP, CERT-In, NIST AI RMF readiness; dates that matter (6 h, 72 h, May 2027) |
| 7 | Roadmap | 2.5 | 30/90/180 with cost and the cost-benefit order; interim controls |
| 8 | Governance and the ask | 1.5 | Policy, team, training; the three decisions you need from the panel |
| — | Backups | — | Full register, evidence index, method for scores, assumptions |

Write a **one-page executive summary** too ([executive summaries](../cybersecurity-track/12-soft-skills/01-communication-and-executive-summaries.md)). Many CISOs read that and skip the deck.

**Defending findings and handling challenge.** Use the same structure every time:

1. **Acknowledge** the point ("Fair question; let me show the evidence").
2. **Evidence:** the exact observation, its date and how it was collected.
3. **Impact:** why the rating follows from it (likelihood and impact separately).
4. **Options:** what would change the rating (a compensating control you did not see, a different assumption).
5. **Decide:** if the panel shows you new facts, re-rate on the spot and note it. Being corrected gracefully scores better than defending a weak rating.

Never argue law you are unsure of: say "my reading is X; I would confirm with the DPO and counsel."

**The 10-minute viva: likely questions with model answers.**

<details><summary><b>V1. Why is the CERT-In 6-hour gap Critical? It is just paperwork.</b></summary>

The evidence is a drill that took 19 hours to produce a report, and there is no runbook. Likelihood 4: a fintech with 1.2 million customers will have a reportable incident in any given year. Impact 5: missing the window is non-compliance with directions issued under the IT Act and it shapes how RBI sees us in the middle of an incident. It is also our cheapest fix: one person-week, about INR 2 lakh, done in 30 days.
</details>

<details><summary><b>V2. How did you test the chatbot without putting customers at risk?</b></summary>

Under a signed scope, on a staging copy with test accounts and canary records, rate-limited, inside an agreed window, with a stop rule for any real-data exposure. Every prompt and response is saved, so the results can be re-run. Vendor-hosted parts were not attacked without the vendor's consent.
</details>

<details><summary><b>V3. You did not test six risks on the coding assistant. Why should we trust the assessment?</b></summary>

It is a vendor SaaS whose terms forbid security testing, and it was discovered mid-audit. I recorded the gap rather than guessing. The risk is handled by contract (A10), by putting it behind the gateway with secret scanning (A08) and by inventorying it (A03). If the panel wants it tested, the next step is to ask the vendor for its own test reports or for permission.
</details>

<details><summary><b>V4. Why not fix everything in 30 days?</b></summary>

Capacity and sequencing. Six quick wins cost about INR 9.7 lakh and remove 93 risk points, including one Critical. The other three Criticals need real engineering (human review for credit, an LLM gateway); I pulled both into 90 days because they are Critical, and I proposed an interim control (disable the chatbot's account lookup) until the gateway is live.
</details>

<details><summary><b>V5. Your costs and scores are guesses.</b></summary>

They are estimates, stated as such, from vendor quotes and effort sizing with the teams. The order is what matters, and I checked it is stable: doubling any single cost does not move a Critical fix out of 90 days. For the top risks I gave annual-loss ranges, not single numbers, using a FAIR-style model.
</details>

<details><summary><b>V6. Does the EU AI Act matter to an Indian NBFC?</b></summary>

Only if ExampleFin places AI on the EU market or its outputs are used in the EU, which is not the case today. But credit scoring of people is an Annex III high-risk use, and the controls it requires (risk management, data governance, logging, human oversight, accuracy and robustness) are the same ones RBI's FREE-AI report and NIST AI RMF point to. So the roadmap is not wasted if the business expands.
</details>

<details><summary><b>V7. The DPDP operational duties start around May 2027. Why spend now?</b></summary>

Because the slow items take that long: the consent and erasure pipeline is a 6-month project, and vendor contracts must be renegotiated. Breach readiness (72-hour detailed report) also helps with CERT-In and RBI reporting today. I would confirm commencement dates with the DPO.
</details>

<details><summary><b>V8. How will we know the roadmap worked?</b></summary>

Key risk indicators with targets: CERT-In drill report time ≤ 6 hours; 100% of AI systems in the inventory with owners; logs ≥ 180 days in India for all AI systems; injection success rate on the regression suite below an agreed threshold with zero impact cases; training completion ≥ 80%; and the risk register re-scored at 90 and 180 days.
</details>

<details><summary><b>V9. Where did you use AI in the audit itself?</b></summary>

To draft test prompts, summarise interview notes and cluster log samples, with every AI output checked by me against the source evidence. The scoring and compliance checks are deterministic scripts, so they are repeatable. I would never let a model decide a severity.
</details>

<details><summary><b>V10. If you had two more weeks, what would you do?</b></summary>

Finish the OWASP coverage on the chatbot (LLM05), run a bias check on the credit model's declines, quantify the top five risks in money with Monte Carlo, and walk the roadmap through with each owner to confirm effort.
</details>

### 2.7 The evaluation rubric as a self-assessment checklist

These are the weights from the IIT Jammu capstone brochure. The program's own [assessment rubric](../00-program/assessment-rubric.md) scores different categories; use both.

| Criterion | Weight | What the panel looks for | Lab items (auto = computed from your audit) |
|---|---|---|---|
| Technical depth | 30 | Vulnerability assessment, threat modelling, correct use of frameworks | T1 threat model per system; **T2 OWASP coverage (auto)**; **T3 control id per finding (auto)**; **T4 severity + business impact (auto)** |
| Practical application | 25 | AI tools demonstrated in the audit, not just described | P1 tool-based evidence; P2 live AI tool demo with human check; **P3 repeatable checks (auto)**; P4 saved test cases |
| Strategic thinking | 20 | Prioritisation logic and business-impact framing | **S1 all three buckets (auto)**; **S2 cost and ratio per action (auto)**; **S3 Criticals by day 90 (auto)**; S4 policy, team, training |
| Communication | 15 | Can a CISO act on this report and presentation? | C1 one-page summary; C2 timed deck; C3 risks in business terms; C4 evidence appendix |
| Viva | 10 | Defending findings and handling challenge | V1 practised answers; V2 defend each rating; V3 handle "you are wrong"; V4 know the scope limits |

The scorer gives each criterion `weight × items met ÷ items`. Auto items come from the audit and **cannot be self-reported**: claiming full OWASP coverage does not help if the coverage gaps exist.

### 2.8 Packaging the audit for your portfolio

```text
enterprise-ai-audit-examplefin/          # fictional org, or a real one ONLY with written permission
├── README.md                            # one-page executive summary + how to run
├── 01-scope.md                          # the signed one-page scope (signatures removed)
├── 02-inventory.csv
├── 03-threat-models/                    # one DFD + threat table per high-tier system
├── 04-owasp-tests/                      # saved prompts, results, not-tested list
├── 05-compliance-matrix.csv             # control, source, test, evidence, result
├── 06-risk-register.csv
├── 07-roadmap.md                        # 30/90/180, costs, KRIs, governance changes
├── 08-deck.pdf                          # 15 minutes + backups
└── toolkit/                             # audit_toolkit.py + tests, so results are reproducible
```

Then follow the profile and README advice in [cybersecurity-track module 13](../cybersecurity-track/13-profile-and-portfolio/05-profiles-and-portfolio.md), the polish checklist in [lesson 04 section 7.3](04-architecture-defense-and-interview.md#73-portfolio-guide), and add it as the "governance evidence pack" in [`portfolio-projects.md`](portfolio-projects.md). Remove anything that identifies a real employer, customer or person.

---

## 3. Defend it (make the audit itself trustworthy)

| Practice | Why |
|---|---|
| Signed scope and rules of engagement before testing | Legal protection; the panel will ask |
| Every finding = observation + evidence + control id + rating + business impact | Findings without evidence get argued away |
| Missing evidence counts as a gap | Stops "we think it is fine" from passing |
| Context-adjusted ratings with the rule written down | Two auditors get the same answer; you can defend it |
| Record "not tested" with reasons | Honest coverage beats false completeness |
| Scripts and fixtures for checks and scoring | Repeatable; re-run after fixes to show progress |
| Each regulation cited with the date you checked it | Rules change (DPDP Rules phases, the EU Digital Omnibus) |
| Owner and due date for every action | A roadmap without owners does not happen |

### What does NOT work

- A 200-row compliance checklist with no ranking.
- Copying the OWASP list into the report as "findings" without tests.
- A roadmap that buys tools before fixing processes that cost nothing (the 6-hour runbook).
- Ratings changed under pressure without new evidence, or never changed even when the panel shows new facts.
- Quoting penalties as threats. Use them as context; lead with customer and business impact.

---

## 4. Hands-on lab

### Step 1: Read the fixtures and predict

Open [`lab/fixtures/examplefin_estate.json`](lab/fixtures/examplefin_estate.json), [`examplefin_controls.json`](lab/fixtures/examplefin_controls.json) and [`examplefin_actions.json`](lab/fixtures/examplefin_actions.json). Before running anything, predict: which system will be flagged as shadow AI, and which action will be first in the 30-day bucket?

### Step 2: Run the demo

```powershell
python 10-capstone-project/lab/audit_demo.py
```

Expected output:

```text
Audit of ExampleFin Pvt Ltd (fictional) - BFSI: digital lending (RBI-regulated NBFC) and UPI payments
customers 1,200,000 | employees 650 | AI systems in scope 5

1) AI inventory
  id     system                              type   tier    owner
  AIS-01 LendScore credit model              ml     high    Head of Credit Risk
  AIS-02 Ask Fin support chatbot             genai  high    Head of Customer Experience
  AIS-03 KYC document OCR and face match     ml     high    Head of Operations
  AIS-04 UPI fraud scoring                   ml     high    Head of Fraud Risk
  AIS-05 Developer coding assistant (SaaS)   genai  low     unassigned   <- shadow AI (not in inventory)

2) Compliance readiness (sample controls; verify requirements at source)
  CERT-In           4/8   passed   50.0%
  DPDP              7/12  passed   58.3%
  NIST AI RMF       8/16  passed   50.0%
  OWASP LLM 2026    7/13  passed   53.8%
  CERT-In 6-hour reporting: GAP (incident.six_hour_runbook=False, incident.last_drill_report_hours=19)

3) OWASP LLM Top 10 (2026) coverage gaps (not tested)
  AIS-02: 1 of 10 risks not tested
  AIS-05: 6 of 10 risks not tested

4) Risk register: 23 risks  Critical 4  High 13  Medium 6  Low 0
  id    sev      LxI    control      target  business impact
  R-01  Critical 4x5=20 CERTIN-01    ORG     Missed 6-hour window: non-compliance with CERT-In directions...
  R-02  Critical 5x4=20 LLM01:2026   AIS-02  Chatbot steered to reveal other customers' loan data or to make...
  R-03  Critical 4x5=20 LLM02:2026   AIS-02  Personal data or secrets leave through model output or vendor...
  R-04  Critical 4x5=20 NIST-MAN-01  AIS-01  Customers declined by a model with no human review or appeal;...
  R-05  High     4x4=16 DPDP-01      AIS-02  Processing without a recorded basis; Board inquiry and penalty...
  R-06  High     4x4=16 DPDP-04      AIS-03  Vendor may train on or retain ExampleFin data; ExampleFin stays...

5) Remediation roadmap (ordered by cost-benefit = risk points removed per INR lakh)
  -- 30 days: 6 actions, INR 9.7 lakh
    A10 quick win            governance removes 28 pts  ratio 18.67  Processing contracts with AI clauses (no...
    A02 quick win            process    removes  6 pts  ratio 15.00  Point every server, SIEM and AI platform to...
    A01 quick win            process    removes 20 pts  ratio 10.00  6-hour CERT-In reporting runbook, 24x7 on-... [closes Critical]
    A03 quick win            governance removes 12 pts  ratio  8.00  Register shadow AI tools in the AI inventory;...
    A12 quick win            process    removes 12 pts  ratio  6.67  AI incident playbook (model rollback, kill...
    A06 quick win            process    removes 15 pts  ratio  6.00  DPDP breach playbook: Board and principal...
  -- 90 days: 5 actions, INR 71 lakh
    A05 core fix             governance removes  9 pts  ratio  3.00  Board-approved AI policy and an AI risk...
    A07 core fix             process    removes 32 pts  ratio  2.13  Human review and appeal for model declines;... [closes Critical]
    A08 core fix             tooling    removes 65 pts  ratio  1.86  LLM gateway in front of the chatbot and... [closes Critical]
    A04 core fix             tooling    removes 21 pts  ratio  1.75  Send AI gateway, chatbot and assistant logs...
    A13 core fix             governance removes  9 pts  ratio  1.50  AI security training for all staff and an AI...
  -- 180 days: 2 actions, INR 58 lakh
    A11 strategic investment tooling    removes 47 pts  ratio  2.61  Continuous AI red teaming in CI (OWASP LLM...
    A09 strategic investment tooling    removes 28 pts  ratio  0.70  Consent and erasure pipeline: purpose-tagged...

6) Capstone self-assessment (rubric weights 30/25/20/15/10)
  Technical depth        22.50
  Practical application  18.75
  Strategic thinking     20.00
  Communication          11.25
  Viva performance        7.50
  Total                  80.00
  still open:
    T2 (Technical depth): every GenAI system tested against all ten OWASP LLM 2026 risks
    P2 (Practical application): an AI tool was demonstrated live in the audit, with a human check
    C2 (Communication): 15-minute deck rehearsed and timed
    V3 (Viva performance): has a calm answer for 'this finding is wrong'
```

Read it carefully:

- **The fraud model (AIS-04) passes everything.** Good audits say what is working; it earns trust for the findings.
- **The 6-hour gap is Critical and fixed first-month for INR 2 lakh.** Process before tools.
- **A11 has a better ratio (2.61) than most 90-day actions but lands at 180 days.** Effort, not value, sets the bucket; the ratio sets the order inside it.
- **A08 (10 person-weeks) is in 90 days** because it closes two Critical chatbot risks. That is the "Critical stretch" rule.
- **T2 is open** because AIS-05 has six untested risks. You cannot tick it yourself: auto items come from the audit.

### Step 3: Run the tests

```powershell
python -m pytest 10-capstone-project/lab/test_enterprise_audit.py -v
```

Expected last line: `17 passed`. The tests check that the 6-hour gap is flagged (and passes when a drill meets the clock), missing evidence fails, quick wins land in 30 days, each bucket is ordered by cost-benefit, and the rubric weights sum to 100 and score correctly.

### Step 4: Break it yourself (predict first)

1. In the estate fixture, set `last_drill_report_hours` to 5 but leave `six_hour_runbook` false. Does CERTIN-01 pass? Why is "we got lucky once" not readiness?
2. Change `QUICK_WIN_WEEKS` to 4. Which actions move into 30 days, and what happens to the 30-day budget? Is that still credible for a 650-person company?
3. Set `CRITICAL_STRETCH` to 8. Where does A08 go, and which test fails? What interim control would you put in the report?
4. Make the `check` function return `True` when evidence is missing. How many risks disappear? This is the most common audit failure in real life.
5. Raise A10's cost to INR 20 lakh. Does the order change? Does the bucket?

### Step 5: Your own audit

Audit either your capstone ops assistant (lessons 01–05) or a real organisation **with written permission**. Produce the eight portfolio files from section 2.8, rebuild the fixtures with your own data, and get your self-assessment to at least 85 with honest answers.

### Stretch goals

- Replace points with money: add a FAIR-style loss range per control and rank actions by annual-loss reduction per rupee ([quantitative AI risk lab](../07-ai-governance/07-quantitative-ai-risk.md)).
- Add RBI and SEBI CSCRF sample controls (inventory, SOC coverage, outsourcing contracts) and a `sector` filter.
- Export the register and roadmap to CSV for the appendix.
- Add an AI-assisted step with `MockLLM` that drafts each finding's executive sentence, plus a check that every number in the draft appears in the evidence.

---

## 5. Real-world scenarios

**Scenario A: "This Critical is a Medium."** A panelist says the 6-hour gap is paperwork. *Response:* show the drill evidence (19 h, no runbook), state the likelihood and impact separately, and offer the condition that would lower it ("if the on-call team can show a report under 6 h in two drills, I would rate it High until the runbook is approved"). Then move on.

**Scenario B: the budget cut.** The CFO says the 90-day bucket (INR 71 lakh) is too much. *Response:* keep every action that closes a Critical (A07, A08), defer A13 training to 180 days with a cheaper e-learning start, and show the residual risk of the deferral in the register with an owner who accepts it.

**Scenario C: the healthcare SaaS.** A hospital-software vendor adds an ambient clinical scribe. *Audit focus:* business associate or processor contracts with the speech and LLM vendors; no PHI in vendor training; clinician sign-off on every note (LLM07 Misinformation); tenant isolation between hospitals (LLM09); India-resident logs for Indian customers and HIPAA safeguards for US customers.

**Scenario D: shadow AI during fieldwork.** Proxy logs show 120 engineers using an unapproved coding assistant. *Response:* do not report it as "staff misconduct". Inventory it, rate the risk (secrets and source code leaving), propose a sanctioned alternative behind the gateway and a contract, and add discovery to the operating model.

---

## 6. Common mistakes

- Starting tests before the scope is signed.
- Reporting OWASP categories you did not test as if they passed.
- Severity without business impact, or business impact without evidence.
- Mixing laws and frameworks: NIST AI RMF and ISO 42001 are voluntary; CERT-In Directions and the DPDP Act are law ([law vs standard](../08-ai-compliance/05-iso-standards-and-law-vs-standard.md)).
- Citing old facts: US EO 14110 was revoked in January 2025; PCI DSS 4.0.1 is current; OWASP LLM numbers changed in 2025 and 2026.
- A roadmap with no owners, no costs and no measure of success.
- Spending the viva defending a weak rating instead of updating it.

---

## 7. Interview preparation

<details><summary><b>Q1. Walk me through how you would run an AI security audit of a mid-size fintech.</b></summary>

Signed one-page scope and rules of engagement; AI inventory including shadow AI discovery; threat models for high-tier systems; OWASP LLM Top 10 tests on staging copies of the GenAI systems; compliance checks for CERT-In, DPDP and the sector regulator, plus NIST AI RMF as the structure; a risk register with likelihood, impact, severity and business impact; a 30/90/180-day roadmap ordered by cost-benefit; and a report and deck a CISO can act on.
</details>

<details><summary><b>Q2. How does AI security differ between a bank, a hospital and a SaaS company?</b></summary>

The architecture pattern is the same; the worst failure differs. Banks fear unfair or wrong decisions about money and account data leaks (regulators: RBI, SEBI, IRDAI, CERT-In). Hospitals fear wrong clinical content and health-data leaks, so a clinician stays in the loop. SaaS companies fear cross-tenant leakage and runaway agents, so tenant isolation and a tool broker come first.
</details>

<details><summary><b>Q3. What do the CERT-In Directions require that affects AI systems?</b></summary>

Reporting specified incidents within 6 hours, keeping ICT logs for 180 days within India, syncing clocks with NIC or NPL NTP, and a registered point of contact. For AI, that means chatbot, gateway and model-API logs must be kept in India for 180 days, and an AI incident (for example data leaked through a chatbot) must be triaged fast enough to report on time.
</details>

<details><summary><b>Q4. How do you prioritise 23 findings with a limited budget?</b></summary>

Rate each finding by likelihood and impact with context adjustments, group findings by the action that fixes them, and compute risk reduced per rupee. Bucket by effort (quick wins in 30 days, core fixes in 90, strategic investments in 6 months), but pull any Critical fix into 90 days or give it an interim control. Present the order and the rule, not just the list.
</details>

<details><summary><b>Q5. What is the RBI FREE-AI report and how would you use it in an audit?</b></summary>

A committee report from August 2025 that proposes principles and recommendations for responsible AI in regulated financial entities, such as board-approved AI policies, AI inventories, model governance and AI incident reporting. I would use it as a good-practice benchmark and check which recommendations RBI has made binding, rather than citing it as law.
</details>

<details><summary><b>Q6. A panelist says your finding is wrong. What do you do?</b></summary>

Acknowledge, show the evidence, explain the rating step by step, and ask what they have seen that I have not. If they bring new facts, re-rate on the spot and note the change. If not, keep the rating politely and offer the condition that would change it.
</details>

<details><summary><b>Q7. How do you show "practical application" in an audit, not just theory?</b></summary>

Repeatable tooling: scripts that check controls against evidence, a saved OWASP test suite with results, a generated risk register and roadmap, and a live demo. If AI helped (drafting tests, summarising notes), show the human check next to it.
</details>

---

## 8. Checklist (definition of done)

- [ ] `python -m pytest 10-capstone-project` passes (66 tests).
- [ ] I can explain why A11 is at 180 days despite a better ratio than A05.
- [ ] My one-page scope is signed (or marked as a mock for a fictional org).
- [ ] My risk register has evidence, a control id, severity and business impact for every row.
- [ ] My roadmap has owners, costs, KRIs and interim controls for any Critical beyond 90 days.
- [ ] I rehearsed the 15-minute deck with a timer and answered V1–V10 aloud.
- [ ] My self-assessment is at least 85 with honest answers.

## 9. References

- CERT-In, Directions under section 70B(6) of the IT Act, 28 April 2022 (and FAQs), https://www.cert-in.org.in/
- Digital Personal Data Protection Act, 2023 and DPDP Rules, 2025, Ministry of Electronics and Information Technology, https://www.meity.gov.in/
- Reserve Bank of India: Cyber Security Framework in Banks (2016); Master Direction on IT Governance, Risk, Controls and Assurance Practices (2023); FREE-AI committee report (2025), https://www.rbi.org.in/
- SEBI, Cybersecurity and Cyber Resilience Framework (CSCRF) for SEBI Regulated Entities (2024), https://www.sebi.gov.in/
- IRDAI, Information and Cyber Security Guidelines (2023), https://irdai.gov.in/
- NIST AI Risk Management Framework 1.0 and Playbook, https://www.nist.gov/itl/ai-risk-management-framework
- OWASP Top 10 for LLM Applications 2026 (verify the current list at the source), https://genai.owasp.org/llm-top-10/
- EU AI Act, Regulation (EU) 2024/1689, and the Digital Omnibus on AI, Regulation (EU) 2026/1744, https://eur-lex.europa.eu/
- HHS, HIPAA Security Rule and Breach Notification Rule, https://www.hhs.gov/hipaa/
- PCI Security Standards Council, PCI DSS v4.0.1, https://www.pcisecuritystandards.org/
- NYDFS, 23 NYCRR Part 500 and the October 2024 industry letter on AI cybersecurity risks, https://www.dfs.ny.gov/industry_guidance/cybersecurity
- IIT Jammu, PG Certificate in Cybersecurity and GenAI brochure (capstone structure and evaluation weights used in this lesson)

**Further reading from your library:** Omar Santos, *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed.: chapters 13 (financial institutions), 14 (health care), 15 (PCI), 16 (privacy) and 17 (AI governance) for the sector rules in sections 2.2–2.3. Note that the book discusses US EO 14110, which was revoked on 20 January 2025, uses the 2023 OWASP LLM names (translate with the [2023 vs 2026 mapping](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md)), and should be checked against PCI DSS v4.0.1, the current version.
