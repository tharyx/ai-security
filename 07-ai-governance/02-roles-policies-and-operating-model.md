# Roles, Policies and the Governance Operating Model

> **Module:** 07 · AI Governance · **Weeks:** 29–30 (policy lifecycle revisited in week 32) · **Time:** ~8 hours
> **You will:** design who decides what about AI (board, owners, RACI), write an AI acceptable-use policy, run a policy lifecycle, and implement time-limited exceptions that a release gate respects.

| | |
|---|---|
| **Prerequisites** | [Lesson 01](01-ai-inventory-and-system-register.md) (the register) |
| **Lab** | [`lab/`](lab/): exceptions, non-waivable findings and the release gate in `secure_register.py`; `policy_lint.py` for the policy pack |
| **Policy pack** | [`policies/`](policies/): eight templates (acceptable use, risk management, model approval, data governance, third-party risk, incident response, AI security standard, impact assessment procedure) |
| **Maps to** | NIST AI RMF GOVERN 1 (policies), GOVERN 2 (accountability), GOVERN 4 (culture), GOVERN 5 (engagement) · ISO/IEC 42001 clause 5 (leadership, AI policy, roles), Annex A.2–A.3 (A.3.3 reporting of concerns) · EU AI Act Art 87 (whistleblower protection) · US CLOUD Act (2018) and the EU-US Data Privacy Framework (2023) for data sovereignty · EU AI Act Art 4 (AI literacy), Art 26(2) (competent oversight staff) · OWASP LLM AI Cybersecurity & Governance Checklist v1.1 · OECD AI Principles (2019, updated 2024) |

---

## 1. Why this matters

Technical controls fail quietly when nobody owns them. Governance answers three questions: **who decides, by which rules, and what happens when the rules are broken.**

- **2016, Microsoft Tay:** a public chatbot that learned from user conversations was taken offline within about a day after users taught it to post offensive messages. The launch decision did not account for abuse by the public.
- **2021, Zillow Offers:** Zillow closed its home-buying business after its pricing models could not forecast house prices accurately enough in a fast-moving market. A model drove large financial commitments, which is a board-level risk, not only a data science one.
- **2021, Netherlands childcare benefits scandal:** the tax authority's fraud risk classification, which used nationality as a factor, contributed to thousands of families being wrongly accused. The Dutch government resigned in January 2021. Accountability for an automated system was spread so thinly that nobody stopped it.
- **2023, Australia Robodebt Royal Commission:** the inquiry into an automated debt-raising scheme found it was unlawful and caused serious harm. A recurring theme was that warnings were raised but the governance structure did not act on them.

These are not "AI bugs". They are failures of **ownership, escalation and challenge**.

---

## 2. Understand it

### 2.1 The operating model

![AI governance operating model](../images/07-governance-operating-model.svg)

An **operating model** describes how governance runs day to day: who does what, which forums meet, and which documents they use. A common shape is the **three lines** model (from risk management in banking; the US Federal Reserve's SR 11-7 model risk guidance uses the same idea of "effective challenge"):

| Line | Who | Job |
|---|---|---|
| 1st: build and own | Business owner, technical owner, engineers | Run the system and its controls; collect evidence; report incidents |
| 2nd: oversee and challenge | AI governance office, security, privacy, risk, legal/compliance | Write policy; review tiers and risks; say "no" or "not yet" with reasons |
| 3rd: independent assurance | Internal audit, external auditors | Test that the whole system of controls works; report to the board |

The **AI governance board** (also called an AI council or AI risk committee) is a cross-functional forum. It approves high and critical systems, accepts high residual risks, approves policy and decides on exceptions. It should include the CISO, the DPO or privacy lead, legal, risk, engineering, business sponsors, and HR when employees or applicants are affected.

**Make it small and fast.** A board that meets quarterly to approve every chatbot becomes a bottleneck, and teams route around it. Low-tier systems should be approved by rules (Lesson 01). The board's time is for the high and critical ones.

### 2.2 RACI: who does what

**RACI** stands for **R**esponsible (does the work), **A**ccountable (owns the outcome, exactly one person), **C**onsulted (asked before), **I**nformed (told after).

| Activity | Business owner | Technical owner | AI gov. office | Security | Privacy/DPO | Legal | AI gov. board |
|---|---|---|---|---|---|---|---|
| Register system, intended use | **A** | R | C | I | I | I | I |
| Tier and risk assessment | A | R | **R/C** | C | C | C | I (A for high/critical) |
| Threat model, security tests | I | R | I | **A** | I | – | – |
| DPIA / privacy review | C | R | I | C | **A** | C | – |
| Accept high residual risk | C | C | C | C | C | C | **A** |
| Approve exception | R (requests) | C | C | C | C | – | **A** |
| Incident response | A | R | I | **R** | R (if personal data) | C | I |
| Retire system | **A** | R | I | I | C (deletion) | I | I |

Rule: **exactly one "A" per row.** Two accountable people means nobody is accountable.

### 2.3 The policy stack

| Document | Says | Owner | Example |
|---|---|---|---|
| **AI policy** | Principles and commitments ("we will…") | Board / executive | "We register every AI system and assess its risk before use." |
| **AI acceptable-use policy (AUP)** | What staff may and may not do with AI tools | AI gov. office + HR | "Do not paste customer personal data into unapproved AI tools." |
| **Standards** | Measurable requirements | 2nd line | "High-tier systems must have a red-team test before release." |
| **Procedures / runbooks** | Step-by-step how | 1st line | "How to request an exception." |
| **Guidelines** | Helpful advice, not mandatory | Anyone | "Prompt-writing tips." |

A good **AI acceptable-use policy** is short (one or two pages) and covers:
- Approved tools and how to request a new one.
- Data rules: which data classes may go into which tools (a simple table works best).
- Human responsibility: you are accountable for AI output you use; verify facts, code and citations.
- Prohibited uses (for example: decisions about people without approval, generating deceptive content, uploading secrets).
- Disclosure: when to tell customers or colleagues that AI was used.
- Reporting: how to report a problem or a suspected incident.
- Consequences and where to get help.

### 2.4 The policy lifecycle

```text
draft → consult (security, privacy, legal, HR, works council if needed) → approve (board)
      → publish + train → enforce (technical controls where possible) → monitor (metrics, exceptions)
      → review (at least yearly, or on trigger) → update or retire
```

Triggers for an early review: a new law or regulator guidance; a serious incident; a new class of tool (for example agents); repeated exceptions to the same rule (the rule may be wrong).

**Enforce in code where you can.** "Do not send customer data to unapproved AI tools" becomes a proxy rule plus DLP. "High-tier systems need human oversight" becomes the GOV-03 check in the release gate. A policy that is only words depends on everyone remembering it.

**The full pack.** This repo's [`policies/`](policies/) folder has eight short templates with the same structure: purpose, scope, roles, numbered requirements that each say *how we check*, exceptions, review cycle and a NIST AI RMF / ISO/IEC 42001 mapping. `python 07-ai-governance/lab/policy_lint.py` checks that structure, so a policy without evidence or past its review date is a finding, just like a system without an owner.

### 2.4b The board's role: what directors must see and decide

The *Director's Guide to AI Governance* (Human Technology Institute with the Australian Institute of Company Directors, v2, June 2026) organizes board oversight in four elements. In our own words:

| Element | What the board does | What you (the architect) give the board |
|---|---|---|
| **Strategy** | Links AI to the organization's goals; sets an AI risk appetite with management; checks data and infrastructure readiness | A one-page appetite statement with examples ("no autonomous decisions about people without human review") |
| **Structure** | Assigns a senior accountable leader; maps AI responsibilities; decides when the board is consulted | The RACI, the board charter, and approval thresholds by tier |
| **Practices** | Makes sure AI risks run through the existing risk framework; checks that cyber, data and AI controls connect (for example patching applies to AI stacks too); oversees vendor risk | Quarterly risk report: systems by tier, top residual risks, incidents, vendor issues |
| **Enablers** | AI literacy for directors and staff; culture of responsible use; attention to the impact on employees | Training completion, shadow-AI trend, staff feedback |

The guide's practical point for security people: boards should have **visibility**, not just a committee. They need to know where AI is used (including AI features inside SaaS and shadow use) and how AI, cybersecurity and data governance risks overlap. Its small-organization checklist starts with exactly what this module builds: an inventory, a risk appetite discussion, a named accountable leader, a proportionate approval process and a short AI policy.

**Questions a director should be able to ask, and you should be able to answer with data:** Where are we using AI today, including in vendor products? Which systems could harm customers or staff, and who owns each? What is our appetite and where are we above it? Which vendors hold our data in AI services, and on what terms? What happened in our last AI incident, and what changed? Do our cyber controls cover the AI stack?

### 2.5 Exceptions: the safety valve

An **exception** (or waiver) is a documented, approved, time-limited permission to deviate from a policy or standard. Without an exception process, people either stop work or ignore the rule silently. Both are worse.

A valid exception has:
1. The exact rule it waives (in the lab: a key such as `GOV-05:CTL-RT`).
2. A reason and compensating controls.
3. An approver with the right authority.
4. An **expiry date**. Expired means the finding comes back automatically.
5. Visibility: waived findings are still reported, not hidden.

Some findings must be **non-waivable**: no owner, no intended use, no human oversight for a high-risk system, a prohibited use. These are not paperwork gaps; they mean the system should not run.

### 2.6 Governance vocabulary you will be asked about

Job descriptions, audits and certification syllabi (for example CompTIA SecAI+) use these words. Know what each means and where it sits in the operating model above.

**AI Center of Excellence (AI CoE).** A small central team that helps the business use AI well: it keeps approved patterns, platforms and vendors, shares good prompts and evaluations, trains people and runs the intake for new use cases. It is an **enabler**, not a control function. The common mistake is to let the CoE also approve its own projects; keep approval with the second line (AI governance office) and the board, and let the CoE be first line. In a DBA team the equivalent is the platform team that publishes the "golden" database build and helps application teams adopt it, while change approval stays with the CAB.

**Named AI roles** (titles vary; what matters is the job):

| Role | Line | Job | Main artefacts in this module |
|---|---|---|---|
| Head of AI governance / AI risk officer | 2nd | Owns the AI policy, the register and the risk process; reports to the board | Policy pack, register, board report |
| AI governance engineer | 1st/2nd | Turns policy into checks: release gates, register checks, policy-as-code, evidence collection | `secure_register.py`, `policy_lint.py`, evidence checker (Module 08) |
| Model risk manager (model validation) | 2nd | Independent validation and "effective challenge" of models before use and on change, in the SR 11-7 style common in banks | Model approval records (Lesson 06), validation reports |
| AI security architect / engineer | 1st/2nd | Threat models, AI security standard, guardrails, red-team requirements | [AI Security Standard](policies/07-ai-security-standard.md), Modules 02–06 |
| AI system owner (business) and technical owner | 1st | Accountable and responsible for one system, its intended use and its controls | Register entry, system card |
| Data protection officer / privacy lead | 2nd | DPIAs, lawful basis, rights requests, cross-border rules | Module 08 Lesson 02 |
| Human oversight reviewer | 1st | Reviews or overrides AI outputs where oversight is required | Override logs (Module 08 Lesson 03 evidence) |
| AI red teamer | 1st or independent | Attacks the system before and after release | Red-team reports ([security testing](../02-llm-security/security-testing/README.md)) |
| Internal auditor (AI) | 3rd | Tests that the whole governance system works | Audit report, findings (Lesson 04 lab) |

**OECD AI Principles.** The first intergovernmental standard on AI, adopted by the OECD in **May 2019** and **updated in May 2024** (mainly to address general-purpose and generative AI). They are non-binding. Five values-based principles: inclusive growth, sustainable development and well-being; human rights and democratic values, including fairness and privacy; transparency and explainability; robustness, security and safety; accountability. Five recommendations to governments: invest in AI research and development; foster an inclusive AI-enabling ecosystem; shape an interoperable governance and policy environment; build human capacity and prepare for labour-market change; and cooperate internationally. Why a security architect cares: many national strategies and frameworks (including the NIST AI RMF's trustworthiness characteristics and the EU's approach) echo them, so they are a good "common language" slide for a board. "Robustness, security and safety" and "accountability" are the two your controls evidence directly.

**Data sovereignty, residency and localisation.** Three words that are often mixed up:

| Term | Meaning | AI example |
|---|---|---|
| **Data residency** | Where the data physically sits (region, country) | The model endpoint and vector store run in an India region |
| **Data sovereignty** | Which country's laws and authorities can reach the data, wherever it is stored | A provider headquartered abroad may be subject to its home country's access laws even for data stored in India |
| **Data localisation** | A legal duty to keep (some) data in-country | RBI's April 2018 circular on storage of payment system data requires the full payment data to be stored only in India; CERT-In's April 2022 directions require ICT logs to be kept within Indian jurisdiction |

For AI this means asking, per system: where are prompts, outputs, logs, embeddings and fine-tuning data stored and processed; can the provider's staff in other countries see them; which data may leave the country at all. Record the answer in the register and the vendor assessment ([third-party questionnaire](policies/05-ai-third-party-risk-assessment.md)); the cloud design side is in [Module 09 Lesson 05](../09-enterprise-architecture/05-multi-cloud-control-matrix-and-shared-responsibility.md) (requirement 5, residency) and India's cross-border transfer rules under the DPDP Act are in [Module 08 Lesson 02](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md).

**Two legal mechanisms that make "sovereignty" concrete** (status checked on official sites, December 2026; not legal advice):

| Mechanism | What it is | Why an AI system owner cares |
|---|---|---|
| **US CLOUD Act** (Clarifying Lawful Overseas Use of Data Act, March 2018) | A US law that amended the Stored Communications Act so US authorities can require a provider subject to US jurisdiction to disclose data in its **possession, custody or control, wherever it is stored**, with a route for the provider to challenge an order that conflicts with another country's law. It also lets the US sign executive agreements with partner countries; the US Department of Justice lists agreements with the **United Kingdom** and **Australia** | An India or EU region at a US-headquartered AI or cloud provider is **residency, not sovereignty**: the provider can still receive a lawful US order for prompts, logs or embeddings. Ask the provider for its law-enforcement request policy and transparency report, whether you are notified, and whether customer-managed keys (or keys held outside the provider) are supported, so a disclosed copy is unreadable without you |
| **EU-US Data Privacy Framework (DPF)** | An EU adequacy decision (Commission Implementing Decision (EU) 2023/1795, adopted 10 July 2023) that lets personal data flow from the EU to **US organisations that self-certify** to the DPF, without extra transfer tools. The EU General Court **dismissed** an annulment action against it on 3 September 2025 (Case T-553/23, *Latombe v Commission*); an **appeal is pending** at the Court of Justice (Case C-703/25 P) | If your company sends EU personal data to a US AI provider, check that the provider (the right legal entity) is **on the DPF list** and covers the right data types; otherwise you need standard contractual clauses and a transfer assessment. Keep a fallback ready: the two earlier EU-US frameworks (Safe Harbor in 2015, Privacy Shield in 2020) were struck down by the Court of Justice, and this one is under appeal |

For an India-based team the order of questions is: (1) which laws require the data to stay in India (RBI payment data, CERT-In logs, sector rules); (2) for EU personal data, which transfer basis covers each AI provider (DPF, SCCs or nothing); (3) which foreign authorities can reach each provider regardless of region (CLOUD Act and others); (4) what you can do about it (region pinning, minimisation, pseudonymisation before the prompt, customer-held keys, contract notification clauses). Write each answer in the system card and in the vendor assessment.

### 2.7 Walking the OWASP LLM AI Cybersecurity & Governance Checklist

The **OWASP *LLM AI Cybersecurity & Governance Checklist*** (OWASP Top 10 for LLM Applications team, now the GenAI Security Project; **v1.1, published 11 April 2024**, v1.0 was February 2024) is written for executives, security, privacy, legal and compliance leads who are starting a GenAI program. It first asks you to decide your **deployment strategy** (it describes a range from using public consumer apps to training your own model on private data, and the more control you take, the more of the work is yours). Then it gives 13 checklist areas. Use it as a gap check against this module. Our mapping (headings are the checklist's; descriptions are our summary):

| # | Checklist area | What it asks for, in short | Where this repo covers it | Evidence you can show |
|---|---|---|---|---|
| 3.1 | Adversarial risk | Know how competitors and attackers use AI; re-check controls that GenAI breaks (for example voice-based identity checks); update IR playbooks for GenAI attacks | [Cybersecurity track 14](../cybersecurity-track/14-defending-against-ai-driven-attacks/) (AI-driven attacks, deepfakes), [Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md) (AI incidents) | Updated IR playbook; deepfake call-back procedure |
| 3.2 | Threat modeling | Model GenAI-accelerated attacks and LLM trust boundaries before deployment | [AI threat modeling](../01-ai-security-fundamentals/03-ai-threat-modeling.md), [Lesson 03](03-ai-risk-management.md) | Threat model per system; risk register rows |
| 3.3 | AI asset inventory | Catalogue AI services, tools, owners and data sources (with sensitivity); put AI components in the SBOM; have an onboarding process | [Lesson 01](01-ai-inventory-and-system-register.md), [AI-BOM in CI/CD](../06-ai-devsecops/cicd/README.md) | Register export; AI-BOM |
| 3.4 | AI security and privacy training | Talk openly with staff about AI plans; train everyone on ethics, legal and licensing issues; add GenAI threats (voice and image cloning, better phishing) to awareness training; train DevOps and security on the AI pipeline | This lesson (AUP, 2.3), [AI acceptable use policy](policies/01-ai-acceptable-use-policy.md) | Training completion; awareness content |
| 3.5 | Establish business cases | Have a real business case for each AI use, weighing value against risk | [Lesson 01](01-ai-inventory-and-system-register.md) (intended use), [Lesson 07](07-quantitative-ai-risk.md) (risk in money) | Intended-use statement; quantified risk |
| 3.6 | Governance | An AI RACI; documented risk ownership; data rules with technical enforcement; an AI policy; an acceptable-use matrix for GenAI tools | This lesson (2.1–2.5), [policy pack](policies/), [approved AI tools egress policy](README.md#approved-ai-tools-allow-redirect-or-block) | RACI; policy lint report; egress decisions |
| 3.7 | Legal | Review warranties, terms, AI EULAs, IP and copyright, indemnities, liability and insurance; contractor rules; AI in hiring; consent | [Third-party risk assessment](policies/05-ai-third-party-risk-assessment.md), [Module 08 Lesson 02](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md) | Signed vendor terms; legal review notes |
| 3.8 | Regulatory | Find which AI laws apply by country and sector; check vendors' compliance; extra care for AI in hiring and monitoring of employees | [Module 08 Lesson 01](../08-ai-compliance/01-eu-ai-act.md) (EU AI Act), [Lesson 06](../08-ai-compliance/06-cert-in-ai-security-audit.md) (India / CERT-In) | Applicability matrix |
| 3.9 | Using or implementing LLM solutions | Threat model, data security, least privilege, training-pipeline security, input and output checks, monitoring with secure audit records, testing in the release process, supply-chain checks, LLM incidents in tabletop exercises | [AI Security Standard](policies/07-ai-security-standard.md), [Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md) (approval gates), Modules 02–06 | Release-gate results; tabletop report |
| 3.10 | TEVV (testing, evaluation, verification and validation) | Continuous TEVV across the life cycle; regular executive metrics on function, security, reliability and robustness | [Security testing](../02-llm-security/security-testing/README.md), [Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md) | CI evaluation reports; KPI pack |
| 3.11 | Model cards and risk cards | Use model and risk cards for transparency and accountability | [Lesson 05](05-model-cards-data-documentation-and-transparency.md) | Validated model cards |
| 3.12 | RAG | Treat retrieval-augmented generation as its own design with its own risks | [Module 03 RAG security](../03-rag-security/README.md) | RAG access-control tests |
| 3.13 | AI red teaming | Make red teaming a standard practice for AI | [Security testing](../02-llm-security/security-testing/README.md) | Red-team report with fixes tracked |

**How to run it:** copy the 13 rows into your capstone's tracker, mark each **Done / Partial / Gap** with a link to the evidence, and present the Gaps to the AI governance board as decisions (fund, accept with expiry, or stop). The checklist is from 2024 and is LLM-focused; for agents, add the OWASP Agentic Top 10 controls from [Lesson 08](08-agent-controls-and-audit-evidence.md).

### 2.8 Reporting concerns: the speak-up channel (ISO/IEC 42001 A.3.3)

The case studies in section 1 share one failure: **people saw the problem and the warning went nowhere.** ISO/IEC 42001 Annex A has a control for this, **A.3.3 Reporting of concerns**: the organization defines and runs a process for people to raise concerns about its role with respect to AI systems across their life cycle. Read your licensed copy for the exact wording and its Annex B implementation guidance; practitioner summaries of that guidance mention confidential or anonymous options, protection from reprisal, reports reaching someone with the authority to act, and escalation, but do not treat those as quoted requirements. The *external* side, letting users and other interested parties report adverse impacts, is a separate Annex A.8 topic; you need both.

**What a working channel looks like:**

| Property | In practice | How you check it |
|---|---|---|
| **More than one route** | The line manager, the AI Governance Office mailbox or form, and the company's existing ethics or whistleblowing hotline (often run by a third party) with an AI category | Routes listed in the AUP and on the intranet AI page; test report sent through each |
| **Confidential, anonymous if wanted** | Reporter identity known only to the case handler; anonymous web form with a case number for follow-up | Hotline configuration; who can read the case records |
| **Anti-retaliation** | Written rule that nobody is punished for a concern raised in good faith, even if it turns out wrong; retaliation is itself a disciplinary matter; HR checks the reporter's reviews and assignments for a period afterwards | Policy text; HR monitoring record; zero retaliation complaints upheld (and if one is upheld, the action taken) |
| **Triage with deadlines** | Acknowledge within 2 working days; a named handler; serious concerns (people harmed, law broken, prohibited use) go to the AI Governance Board chair and, if it is an incident, into [AI incident triage](06-model-approval-lifecycle-and-ai-incidents.md) | Concerns log: received, acknowledged, owner, outcome, closed date |
| **Independence** | A concern about a board member or the CISO's own project goes to someone outside that line (internal audit or the board's audit committee) | Escalation path in the procedure |
| **Feedback and learning** | The reporter hears what happened (as far as confidentiality allows); themes go to the quarterly board report; a concern that led to a fix is told (anonymised) as a story in training | Board pack; training material |
| **Covers contractors and vendors** | Contractors, offshore teams and the vendor's staff working on your system can use it | Contract clause; vendor onboarding pack |

**India and EU notes.** In India, listed companies must have a vigil mechanism for directors and employees (Companies Act 2013 s. 177 and SEBI's LODR Regulation 22; verify current text), and many organisations reuse it for AI concerns. In the EU, the Whistleblower Directive (Directive (EU) 2019/1937) protects people reporting breaches of listed Union law, and the EU AI Act adds AI Act breaches to its scope (Art 87). The lesson: route AI concerns through a channel that already has legal protection, rather than inventing a new mailbox nobody trusts.

**Metrics that show it works:** concerns per quarter (zero is a warning sign, not a success), time to acknowledge and close, share anonymous, share leading to a change, and repeat concerns about the same system. **DBA analogy:** it is the "raise a P1 even if you are the junior on shift" rule; a team where juniors are afraid to wake the senior DBA finds out about the corrupt block at month-end close.

**How to check it (yours, a vendor's, or one an AI drafted):** send a test concern through every route and time the acknowledgement; ask the handler who else can read the case; ask for the last four quarters of the concerns log and look for the board report entries; read the anti-retaliation clause and ask HR how it is monitored. A channel that has never received a report, or only receives them by email to the person being reported on, does not meet the intent of A.3.3.

### 2.9 Named leadership roles: Chief AI Officer, AI champions, ethics board vs risk committee

Section 2.6 listed working roles. Job titles at the top cause more confusion, so here is what each one is **for**, and where it sits in the three lines.

| Role or forum | Purpose | Line | Decision rights | Common failure |
|---|---|---|---|---|
| **Chief AI Officer (CAIO)** | One senior executive accountable for the AI strategy and for AI being used well and safely across the company | 1st (owns adoption) and often chairs or sponsors the 2nd-line forum | Sets AI strategy and priorities; owns the AI portfolio and the register; is the "senior accountable leader" the Director's Guide asks for | Also being the only approver of high-risk systems: the person paid to adopt AI should not be the only one who can stop it. Keep a separate 2nd-line challenge (AI risk officer, CISO, DPO) |
| **AI champions** | Trained people in each business team who are the first point of contact for AI questions, spot new use cases, coach colleagues on the AUP and send intake requests | 1st | None; they advise and escalate | Treated as approvers ("the champion said it's fine"). They also become the people who notice shadow AI first, so give them the reporting route in 2.8 |
| **AI ethics review board** (or responsible-AI council) | Looks at whether a use is **right**: fairness, dignity, transparency, impact on people and society, often with outside or employee members | 2nd (advisory or binding, by charter) | Must have the right to block or require changes for defined cases (Scenario B below is what happens when it is only "advisory") | Reviews the same system as the risk committee with no shared record, so the two give contradicting answers |
| **AI risk committee** (or AI governance board) | Decides whether the **risk** is acceptable: tier, residual risk against appetite, exceptions, release of high and critical systems | 2nd, reporting to the board's risk or audit committee | Approve, reject, accept risk, grant time-limited exceptions | Becomes a monthly bottleneck that approves every chatbot (2.1) |

**Ethics board vs risk committee in one line:** the ethics board asks "should we do this, and for whom could it be unfair?"; the risk committee asks "can we do this within our appetite, and who signs for what is left?". Small organisations merge them into one AI governance board with an ethics item on the agenda; large ones keep both and share one record per system: the [impact assessment](policies/08-ai-impact-assessment-procedure.md) goes to the ethics board, the risk entry to the risk committee, and both are linked by the system ID.

**Public-sector reference.** In the US federal government, OMB memo M-25-21 (April 2025), which replaced M-24-10, requires each agency to retain or designate a Chief AI Officer and gives the role a focus on AI adoption as well as governance (checked on whitehouse.gov). It is a useful model of a CAIO job description even outside government.

**How to check the set-up:** read each forum's charter and ask three questions: what can it **stop**, who **chairs** it (and do they own the systems under review), and where is the **record** of its last three decisions? If two forums can approve the same system, ask which decision wins.

---

## 3. Defend it

| Layer | Control | Type | What it buys you |
|---|---|---|---|
| L1 | Named owners and one "A" per activity (RACI) | Process | Findings and incidents have somewhere to go |
| L2 | AI policy + AUP, approved and trained | Soft | People know the rules |
| L3 | Policy rules turned into checks (owner, oversight, controls) | **Hard** | Rules apply even when people forget |
| L4 | Exception register with expiry, applied by code | **Hard** | Flexibility without permanent drift |
| L5 | Non-waivable findings | **Hard** | Some risks cannot be signed away |
| L6 | Board review of high/critical systems and metrics | Process | Effective challenge at the right level |
| L7 | Internal audit of the governance process | Process | Independent check that the above works |

### Design patterns worth knowing

- **Tiered approval.** Rules approve low tier; the 2nd line reviews medium; the board approves high and critical.
- **Policy as code.** Each "must" in a standard maps to a check ID (GOV-xx). The check ID appears in the policy text, so people can trace one to the other.
- **Exception budget.** Track the number and age of exceptions per team. Many exceptions to one rule mean the rule needs fixing.
- **Separation of duties.** The person who requests an exception does not approve it.

### What does NOT work on its own

- A policy PDF on the intranet with no training and no technical enforcement.
- An AI ethics committee with no authority to stop a launch.
- Exceptions without expiry dates. They become permanent policy.
- "Everyone is responsible", which means nobody is.

---

## 4. Hands-on lab

**Scenario:** ACME's InboxBot (`AI-001`) is high tier. The red-team test (CTL-RT) is booked for December, but the release is in November. The CISO approved a time-limited exception.

### Step 1: See a valid exception

```powershell
python 07-ai-governance/lab/secure_register.py 07-ai-governance/lab/fixtures/systems_governed.yaml --id AI-001
```

Expected output:

```text
AI-001 InboxBot email summarizer: declared=high computed=high decision=APPROVED
  reason   high: tools with side effects can act on sensitive data
  reason   medium: processes personal data
  required CTL-REG, CTL-AUP, CTL-TM, CTL-EVAL, CTL-LOG, CTL-HO, CTL-RT, CTL-MON, CTL-IR, CTL-PRIV, CTL-VEND
  missing  CTL-RT
  waived   GOV-05:CTL-RT
```

The control is still listed as **missing**. The finding is **waived**, not deleted.

### Step 2: Let the exception expire

```powershell
python 07-ai-governance/lab/secure_register.py 07-ai-governance/lab/fixtures/systems_governed.yaml --id AI-001 --as-of 2027-02-01
```

```text
AI-001 InboxBot email summarizer: declared=high computed=high decision=BLOCKED
  reason   high: tools with side effects can act on sensitive data
  reason   medium: processes personal data
  required CTL-REG, CTL-AUP, CTL-TM, CTL-EVAL, CTL-LOG, CTL-HO, CTL-RT, CTL-MON, CTL-IR, CTL-PRIV, CTL-VEND
  missing  CTL-RT
  high     GOV-05 missing required control CTL-RT: Red-team exercise before release
  high     GOV-09 exception for GOV-05:CTL-RT expired on 2027-01-31
```

Nobody had to remember. The date passed and the gate closed.

### Step 3: Try to waive what cannot be waived

Run the tests about exceptions, owners and the gate:

```powershell
python -m pytest 07-ai-governance -v -k "exception or waive or gate or unowned"
```

```text
collected 53 items / 49 deselected / 4 selected

07-ai-governance\lab\test_governance.py ....                             [100%]

====================== 4 passed, 49 deselected in 1.50s =======================
```

Read `test_unowned_system_is_blocked_and_cannot_be_waived`. A CISO-approved exception for GOV-01 (no owner) is ignored, because `Finding.waivable` is `False` for that check.

### Step 4: Map RACI to code

Open [`lab/secure_register.py`](lab/secure_register.py) and find `_run_checks`. For each check, write the RACI row that owns it (who fixes it, who is accountable). Example: GOV-01 → business owner is A; AI governance office is R for chasing it.

### Step 5: Write the AUP

Write a one-page AI acceptable-use policy for ACME in your journal, using the outline in section 2.3. Then list which sentences can be enforced by a technical control (proxy rule, DLP, register check, SSO-only tools) and which cannot.

### Step 6: Break it yourself (predict, then run)

1. Remove `approved_by` (set it to `""`) on the AI-001 exception in `systems_governed.yaml`. Is the finding still waived? Why?
2. Make GOV-06 (overdue review) blocking. Which governed system, if any, becomes blocked today? Which in six months (`--as-of 2027-05-15`)?
3. Add an exception for `GOV-03` to `AI-002` in the vulnerable file (after fixing its typo). What happens, and which line of code decides?
4. Create a gate with `GovernedRegister(as_of=..., gate=False)`. What would an auditor say about a register that computes findings but cannot block?

### Stretch goals

- Add `requested_by` to exceptions and a check that the requester is not the approver (separation of duties).
- Add a KPI: average age of active exceptions, and number of exceptions per control. Which control would you review first?
- Add "max exception length per tier" (for example 90 days for high, 30 days for critical).

---

## 5. Real-world scenarios

**Scenario A: the permanent exception.**
An exception for "no logging on the support bot" was approved three years ago "until the new platform is ready". It has no expiry date. During an incident nobody can reconstruct what the bot said.
- *What went wrong:* an exception without expiry became policy. No metric showed old exceptions.
- *Investigate:* list all exceptions by age and by control. Check which ones have compensating controls that still exist.
- *Fix:* every exception gets an expiry; code re-opens the finding on expiry; the board sees an "exceptions older than 90 days" metric each quarter.

**Scenario B: the committee with no teeth.**
An AI ethics committee reviews a facial-analysis feature and recommends against it. The product team launches anyway, because the committee's charter says "advisory".
- *What went wrong:* no decision rights. The 2nd line could not stop a launch.
- *Investigate:* read the charter, the RACI and the release process. Who can block a release today?
- *Fix:* give the AI governance board explicit decision rights for high and critical systems. Wire its approval (CTL-BOARD) into the release gate as a required control.

**Scenario C: the policy nobody read.**
The AUP says "no customer data in public AI tools". Proxy logs show hundreds of uploads a week to a free chatbot from the support team.
- *What went wrong:* policy without training, without an approved alternative, and without technical enforcement.
- *Investigate:* talk to the support team. What task were they doing? What data went out? Is any of it a reportable breach?
- *Fix:* provide an approved tool for the task; add DLP rules for personal data to unapproved AI domains; short training with real examples; measure the change in proxy logs.

---

## 6. Common mistakes

- Creating an AI committee before writing down what it decides.
- Writing policy in legal language that engineers cannot turn into checks.
- Two accountable owners for one system, or none.
- Exceptions approved by the person asking for them.
- Not training staff: the EU AI Act's AI-literacy duty (Art 4) has applied to providers and deployers since 2 February 2025. The Digital Omnibus (Regulation (EU) 2026/1744) replaced its wording: providers and deployers must now take measures to *support* the AI literacy of their staff, without guaranteeing a level for each person (checked on EUR-Lex; see [08 Lesson 01 section 2.7](../08-ai-compliance/01-eu-ai-act.md#27-what-the-digital-omnibus-changed-verified-on-eur-lex)). The duty was softened, not removed: keep a role-based programme and completion records.
- Policy review only "when someone remembers".

---

## 7. Interview preparation

<details><summary><b>Q1. What is an AI governance operating model, in one minute?</b></summary>

It is how AI decisions get made and checked. The first line (owners and engineers) runs systems and controls. The second line (AI governance office, security, privacy, risk, legal) writes policy and challenges risk assessments. The third line (internal audit) independently tests that the whole thing works. A cross-functional AI governance board approves high-risk systems, accepts high residual risk and decides exceptions. It runs on a few shared artifacts: the policy, the register, the risk register and the exception register.
</details>

<details><summary><b>Q2. Who should sit on an AI governance board?</b></summary>

CISO or security lead, DPO or privacy lead, legal/compliance, enterprise risk, a senior engineering or data leader, business sponsors of the systems being discussed, and HR when employees or applicants are affected. It needs a chair with authority and a clear charter: what it approves, what it can block, and what it delegates.
</details>

<details><summary><b>Q3. Why exactly one "Accountable" per activity?</b></summary>

Accountability means one person answers for the outcome. With two, each assumes the other acted. With none, issues stay open forever. Many people can be Responsible, Consulted or Informed, but only one is Accountable.
</details>

<details><summary><b>Q4. What goes into an AI acceptable-use policy?</b></summary>

Approved tools and how to request new ones; a simple data-class table (what may go into which tool); human responsibility for outputs (verify facts, code and citations); prohibited uses; disclosure rules; how to report problems; consequences. Keep it to one or two pages and train people with real examples.
</details>

<details><summary><b>Q5. How do you make a policy enforceable?</b></summary>

Turn each "must" into a measurable standard, then into a technical check where possible: proxy and DLP rules for data to AI tools, SSO-only access to approved tools, register checks in the release gate, logging requirements checked by config scans. Give each check an ID and reference it in the policy text. Measure compliance and exceptions.
</details>

<details><summary><b>Q6. What makes an exception process healthy?</b></summary>

Exact scope (which rule, which system), a reason, compensating controls, an approver with the right authority (not the requester), an expiry date that code enforces, and visibility (waived findings still appear in reports). Some findings must be non-waivable. Track exceptions by age and by control; many exceptions to one rule mean the rule needs to change.
</details>

<details><summary><b>Q7. Which findings should never be waivable, and why?</b></summary>

No owner, no intended use, no human oversight on a high-risk system, and prohibited uses. These are not missing paperwork. They mean nobody is accountable, nobody knows what the system is for, or the system can harm people with no human check. Waiving them is accepting an unknown risk, which nobody has the authority to do.
</details>

<details><summary><b>Q8. Scenario: the board takes six weeks to approve anything and teams are going around it. What do you change?</b></summary>

Tier the approval path. Low tier: automatic approval by rules with standard controls. Medium: 2nd-line review within days. High and critical: the board, with a pre-read and a clear decision. Publish service levels. Measure cycle time. Provide pre-approved patterns and vendors so most systems arrive already compliant.
</details>

<details><summary><b>Q9. How does the three-lines model apply to an AI red team?</b></summary>

An internal red team used by product teams before release is a first-line activity (testing their own system). A security team that sets red-team standards and reviews results is second line. Internal audit checking that red-team findings are tracked and fixed is third line. The independence of the tester matters for how much an auditor relies on the result.
</details>

<details><summary><b>Q10. How often should the AI policy be reviewed?</b></summary>

At least yearly, and early when there is a trigger: a new law or guidance, a serious incident, a new class of technology (for example autonomous agents), or repeated exceptions to the same rule. Record each review, even when nothing changes; that record is audit evidence.
</details>

<details><summary><b>Q11. How do you measure whether governance is working?</b></summary>

Percentage of systems with owners and intended-use statements; reviews on time; systems blocked at the gate and why; time to approve by tier; number and age of exceptions; shadow-AI findings per month; overdue risk treatments; training completion. The lab's `governance_kpis()` computes several of these. Trends matter more than single values.
</details>

<details><summary><b>Q12. What's the difference between a policy, a standard and a procedure?</b></summary>

A policy states intent and commitments ("we assess AI risk before use"). A standard sets measurable requirements ("high-tier systems require a red-team test"). A procedure says step by step how to do something ("how to book a red-team test"). Engineers implement standards and follow procedures; auditors test all three.
</details>

<details><summary><b>Q13. Explain to an executive why we need decision rights, not just an ethics committee.</b></summary>

"An advisory committee can warn us but can't stop us. When something goes wrong, regulators and the press will ask who had the authority to stop it and why they didn't. Clear decision rights mean a small group can say 'not yet' to the riskiest systems, while everything else moves fast through automatic checks."
</details>

<details><summary><b>Q14. What does a board need to see about AI, and what should it decide?</b></summary>

See: where AI is used (including vendor features and shadow use), systems by tier with owners, top residual risks against appetite, incidents and near misses, vendor exposure, and literacy and adoption metrics. Decide: the AI risk appetite, who is accountable, which uses are off-limits, and acceptance of critical residual risks. The Director's Guide groups this as strategy, structure, practices and enablers.
</details>

<details><summary><b>Q15. How do you make a policy "testable"?</b></summary>

Write each requirement as one numbered, observable rule with a named piece of evidence ("Use only approved AI tools" → proxy and CASB report of AI domains). Keep the how-to in the standard. Lint the pack for structure, evidence and review dates, as `policy_lint.py` does, and map each requirement to NIST AI RMF and ISO/IEC 42001 so audits reuse it.
</details>

<details><summary><b>Q16. What is an AI Center of Excellence, and how is it different from the AI governance board?</b></summary>

A CoE is an enabling team: approved platforms and patterns, shared evaluations, training, intake of new ideas. The board is a decision forum: it approves high-risk systems, accepts residual risk and grants exceptions. Keep them separate. If the CoE approves its own projects there is no effective challenge; the CoE is first line, the governance office and board are second line.
</details>

<details><summary><b>Q17. Data residency vs data sovereignty?</b></summary>

Residency is where data is stored and processed. Sovereignty is whose laws and authorities can reach it, which can include the provider's home country even when the data sits in an India region. Localisation is a legal duty to keep data in-country, for example RBI's 2018 rule that payment system data is stored only in India. For an AI service I check all three for prompts, outputs, logs, embeddings and fine-tuning data.
</details>

<details><summary><b>Q18. How would you use the OWASP LLM AI Cybersecurity & Governance Checklist?</b></summary>

As a starting gap check for a GenAI program: choose the deployment strategy, then walk its 13 areas (adversarial risk, threat modeling, inventory, training, business cases, governance, legal, regulatory, implementation, TEVV, model and risk cards, RAG, red teaming). Mark each Done, Partial or Gap with linked evidence, and take the gaps to the board as decisions. It is from 2024 and LLM-focused, so I add agent controls from the OWASP Agentic Top 10.
</details>

<details><summary><b>Q19. Name the OECD AI Principles and why they matter to security.</b></summary>

Adopted in 2019 and updated in 2024, non-binding: inclusive growth and well-being; human rights and democratic values including fairness and privacy; transparency and explainability; robustness, security and safety; accountability. Plus five recommendations to governments. They are the shared vocabulary behind many national frameworks. Security controls are the evidence for "robustness, security and safety" and much of "accountability" (logging, ownership, audit trails).
</details>

<details><summary><b>Q20. An auditor asks how you meet ISO/IEC 42001 A.3.3. What do you show?</b></summary>

The reporting-of-concerns procedure (routes, confidentiality and anonymity, anti-retaliation rule, triage deadlines, escalation outside the line for concerns about senior people), the concerns log with acknowledgement and closure dates, two or three closed cases with the action taken, the board report entries, and the AUP and training slide that tell staff about the channel. I would also show that I tested each route. A channel with no reports and no test is a finding, not evidence.
</details>

<details><summary><b>Q21. A data scientist says the new scoring model is unfair, and her manager tells her to drop it. What should happen?</b></summary>

She should be able to go around the manager: the AI Governance Office form or the ethics hotline, anonymously if she wants. The handler acknowledges within days, reviews the evidence (an impact-ratio check, the impact assessment), and if the concern holds, the release is paused through the gate. The manager's instruction is itself a possible retaliation issue for HR. In India the company's vigil mechanism may already give her protection; in the EU the Whistleblower Directive covers AI Act breaches through Art 87.
</details>

<details><summary><b>Q22. What is a Chief AI Officer for, and what should they not do alone?</b></summary>

One senior person accountable for the AI strategy, the portfolio and the register, and for adoption being safe. They should not be the only approver of high-risk systems they are paid to deliver: second-line challenge (AI risk officer, CISO, DPO) and the governance board keep decision rights for high and critical systems. AI champions in each team help adoption but approve nothing.
</details>

<details><summary><b>Q23. Ethics board or risk committee: which one approves a high-risk AI system?</b></summary>

The risk committee decides whether the residual risk is acceptable and approves release; the ethics board decides whether the use is right and for whom it could be unfair, and must be able to block defined cases. If both exist, they share one record per system (impact assessment plus risk entry, joined by the system ID) and the charter says which decision wins. Two forums with separate files give two answers.
</details>

<details><summary><b>Q24. Our model runs in an India region of a US cloud provider. Is the data sovereign?</b></summary>

It is resident in India, which may satisfy localisation rules, but it is not out of reach of US law: under the CLOUD Act a US-jurisdiction provider can be ordered to disclose data in its possession, custody or control wherever it is stored, and may challenge the order only on limited grounds. I would minimise and pseudonymise what goes into prompts and logs, prefer keys the provider cannot use alone, read the provider's law-enforcement request policy and transparency report, and record the residual risk. For EU personal data going to a US provider I would also check its Data Privacy Framework listing, keep SCCs as a fallback, and watch the pending Court of Justice appeal.
</details>

---

## 8. Checklist (definition of done)

- [ ] I drew ACME's operating model and RACI for five activities, with one "A" per row.
- [ ] I wrote a one-page AI acceptable-use policy and marked which lines are technically enforced.
- [ ] I ran the expiring-exception steps and explained why waived findings stay visible.
- [ ] I adapted at least three templates from [`policies/`](policies/) to my capstone and `policy_lint.py` reports no findings.
- [ ] I wrote a one-page board AI report with the four elements (strategy, structure, practices, enablers).
- [ ] I walked the 13 OWASP checklist areas for my capstone and marked each Done / Partial / Gap with evidence links.
- [ ] I can explain AI CoE vs board, three named AI roles, the OECD principles, and residency vs sovereignty vs localisation.
- [ ] I designed a reporting-of-concerns channel (routes, anti-retaliation, triage deadlines, escalation outside the line, metrics) and know how to test it.
- [ ] I can explain the CAIO, AI champions, and ethics board vs risk committee, and say what each one can stop.
- [ ] I can explain what the CLOUD Act and the EU-US Data Privacy Framework mean for an AI provider, and the current status of the DPF appeal.
- [ ] `python -m pytest 07-ai-governance` passes.
- [ ] Journal: which exception would I refuse, and how would I explain that to the requester?

## 9. References

- NIST AI RMF 1.0, GOVERN function: https://www.nist.gov/itl/ai-risk-management-framework
- ISO/IEC 42001:2023, clause 5 (leadership) and Annex A.2–A.3: https://www.iso.org/standard/42001
- US Federal Reserve SR 11-7, *Guidance on Model Risk Management* (2011): https://www.federalreserve.gov/boarddocs/srletters/2011/sr1107.htm
- The Institute of Internal Auditors, *Three Lines Model* (2020): https://www.theiia.org/
- Regulation (EU) 2024/1689 (EU AI Act), Art 4 (AI literacy) and Art 26: https://eur-lex.europa.eu/eli/reg/2024/1689/oj
- OWASP *LLM AI Cybersecurity & Governance Checklist* v1.1 (11 April 2024), OWASP GenAI Security Project: https://genai.owasp.org/wp-content/uploads/2024/05/LLM_AI_Security_and_Governance_Checklist-v1.1.pdf (initiative page: https://genai.owasp.org/initiatives/ai-security-governance-and-adoption/)
- OECD AI Principles (adopted 2019, updated May 2024): https://oecd.ai/en/ai-principles
- RBI circular *Storage of Payment System Data* (6 April 2018): https://www.rbi.org.in/scripts/notificationUser.aspx?Id=11244
- Royal Commission into the Robodebt Scheme, final report (2023): https://robodebt.royalcommission.gov.au/
- ISO/IEC 42001:2023 Annex A.3.3 (reporting of concerns) and Annex B guidance: licensed text at https://www.iso.org/standard/42001
- Directive (EU) 2019/1937 (Whistleblower Directive): https://eur-lex.europa.eu/eli/dir/2019/1937/oj ; EU AI Act Art 87 applies it to AI Act breaches
- US Department of Justice, CLOUD Act resources (text of the Act, UK and Australia agreements): https://www.justice.gov/criminal/cloud-act-resources
- Commission Implementing Decision (EU) 2023/1795 (EU-US Data Privacy Framework adequacy decision): https://eur-lex.europa.eu/eli/dec_impl/2023/1795/oj ; the DPF participant list is on the US Department of Commerce's official Data Privacy Framework website (search "Data Privacy Framework list")
- General Court, Case T-553/23 *Latombe v Commission*, judgment of 3 September 2025: https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62023TJ0553 ; appeal Case C-703/25 P (pending when checked, December 2026; search the case number on curia.europa.eu)
- OMB Memorandum M-25-21, *Accelerating Federal Use of AI through Innovation, Governance, and Public Trust* (April 2025): https://www.whitehouse.gov/wp-content/uploads/2025/02/M-25-21-Accelerating-Federal-Use-of-AI-through-Innovation-Governance-and-Public-Trust.pdf
- India: Companies Act 2013 s. 177 (vigil mechanism) and SEBI LODR Regulation 22: verify current text at mca.gov.in and sebi.gov.in
