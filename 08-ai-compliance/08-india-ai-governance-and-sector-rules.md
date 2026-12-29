# India AI Governance and Sector Rules: MeitY, RBI, SEBI and CERT-In's AIBOM

> **Module:** 08 · AI Compliance · **Weeks:** 32 · **Time:** ~7 hours
> **You will:** place an AI system built or used in India under the right instruments (MeitY's India AI Governance Guidelines, RBI's FREE-AI report, Responsible-AI guidance and model risk management guidance, SEBI's AI responsibility rule and consultation, CERT-In's AIBOM guideline, the DPDP Act), tell binding rules from voluntary guidance, turn them into one control set with evidence, and check a vendor's AI bill of materials against CERT-In's 19 minimum elements.

| | |
|---|---|
| **Prerequisites** | [Lesson 02](02-privacy-gdpr-and-india-dpdp.md) (DPDP Act and Rules), [Lesson 03](03-control-mapping-and-evidence.md) (control mapping and evidence), [Lesson 06](06-cert-in-ai-security-audit.md) (CERT-In AI audit tiering) |
| **Lab** | [`lab/certin_aibom_check.py`](lab/certin_aibom_check.py), fixtures [`aibom_vendor_claims_triage.cdx.json`](lab/fixtures/aibom_vendor_claims_triage.cdx.json), [`aibom_hardened_claims_triage.cdx.json`](lab/fixtures/aibom_hardened_claims_triage.cdx.json), [`aibom_vex.json`](lab/fixtures/aibom_vex.json), tests [`lab/test_certin_aibom.py`](lab/test_certin_aibom.py) |
| **Maps to** | MeitY India AI Governance Guidelines (Nov 2025) · RBI FREE-AI Committee report (Aug 2025), RBI Guidance on Responsible Adoption of AI in the Financial Sector, 2026, RBI Guidance on Regulatory Principles for Model Risk Management, 2026 · SEBI (Intermediaries) Regulations, 2008, reg. 16C · CERT-In Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM v2.0 · DPDP Act 2023 and Rules 2025 · NIST AI RMF GOVERN 1.1, 6.1 (third-party) · ISO/IEC 42001 A.10 (third-party relationships) · OWASP LLM03:2026 Supply Chain · MITRE ATLAS supply-chain techniques |

> **Educational, not legal advice.** This lesson summarises official documents in our own words and was checked against the issuers' own sites on **30 December 2026**. India's approach is moving fast and is mostly guidance, not statute: before relying on anything here, open the current document on the regulator's website, check which parts bind *your* entity, and record the date you checked.

---

## In one minute

- **India has no AI Act, on purpose.** MeitY's India AI Governance Guidelines (5 November 2025) say a separate AI law is not needed at this stage: existing laws (IT Act, DPDP Act, consumer protection, criminal law) apply to AI, sector regulators enforce, and voluntary measures plus "techno-legal" design fill the gaps.
- **Seven sutras, used everywhere.** The same seven principles appear in RBI's FREE-AI report (August 2025) and MeitY's guidelines: Trust is the Foundation, People First, Innovation over Restraint, Fairness and Equity, Accountability, Understandable by Design, Safety Resilience and Sustainability.
- **Finance moves first.** RBI issued final **model risk management** guidance (3 December 2026) that covers AI and third-party models, and principle-based **Responsible Adoption of AI** guidance (10 December 2026). SEBI has made regulated entities **solely responsible** for AI tool output since 10 February 2025 (reg. 16C).
- **CERT-In wants an AIBOM.** Its BOM guideline v2.0 (9 July 2025) lists 19 minimum AIBOM elements and says AI solutions supplied to government, public sector and essential services **must** come with one, plus VEX statements for vulnerabilities.
- **Security work is the same as everywhere:** an AI inventory, risk tiers, independent validation, red teaming, a kill switch, logging, incident reporting (CERT-In 6 hours still applies), vendor due diligence and an AIBOM you actually check.

---

## 1. Why this matters

- **Your next employer is probably regulated.** A cloud-security or SOC engineer in India often works for, or supplies, a bank, NBFC, broker, insurer or government department. Their AI chatbots, fraud models and agents now sit under RBI or SEBI expectations, and auditors will ask the security team for evidence.
- **Most of it is "should", some of it is "must".** MeitY's guidelines and RBI's Responsible-AI guidance are voluntary; SEBI reg. 16C is a regulation; RBI's MRM guidance sets supervisory expectations for regulated entities; CERT-In's AIBOM "must" applies to supplies to government and public-sector buyers. Getting the level wrong either wastes effort or leaves a real gap.
- **Supply chain is where AI breaks.** Poisoned or swapped models, unpinned dependencies and silent vendor model updates are classic AI incidents (Module 02 model threats, caisp chapter 6). An AIBOM that lists the model version, hash, datasets and known vulnerabilities is the first thing an incident responder needs, exactly like an SBOM after a library CVE.
- **The incident clocks still run.** None of these AI documents replaces CERT-In's Directions of 28 April 2022 (6-hour reporting) or the DPDP breach duties from 13 May 2027 (Lesson 02, Lesson 04).

---

## 2. Understand it

### 2.1 The map: who says what

| Instrument | Issuer and date | Binding? | Applies to | What a security team takes from it |
|---|---|---|---|---|
| **India AI Governance Guidelines** | MeitY, released 5 Nov 2025 | No: guidelines and an action plan | Everyone developing or deploying AI in India (practical guidelines in Part 4) | Comply with existing law; adopt voluntary frameworks; grievance redressal; transparency reports; techno-legal controls; report AI incidents |
| **IndiaAI Safety Institute** | IndiaAI Mission (MeitY), announced Jan 2025 | Not a regulator | – | Future source of India-specific standards, tests and benchmarks |
| **FREE-AI Committee report** | RBI, 13 Aug 2025 | No: a committee report with 26 recommendations | Financial sector (regulated entities, "REs") | The blueprint the later RBI guidance builds on |
| **Guidance on Regulatory Principles for Model Risk Management, 2026** | RBI, draft 24 Jun 2026, final 3 Dec 2026 | Supervisory guidance for the listed REs | Banks, NBFCs, AIFIs, ARCs, CICs (list in 2.4) | Model inventory, risk tiers, independent validation, AI-model controls, third-party models |
| **Guidance on Responsible Adoption of AI (RAAI) in the Financial Sector, 2026** | RBI, 10 Dec 2026 | No: voluntary, non-prescriptive reference | All entities in the AI value chain for financial services in India, including fintechs and vendors | Board AI policy, AI inventory, lifecycle, third-party AI, agentic AI limits, customer protection, kill switch, audit, disclosure |
| **SEBI (Intermediaries) Regulations, reg. 16C** | SEBI, in force 10 Feb 2025 | **Yes** (regulation) | Every person regulated by SEBI that uses AI/ML tools | You own the output, the data security and the legal compliance of every AI tool, bought or built |
| **Consultation on guidelines for responsible usage of AI/ML** | SEBI, 20 Jun 2025 | Proposal | Securities-market participants | Five proposed principles; "regulatory lite" tier for internal uses |
| **Technical Guidelines on SBOM, QBOM & CBOM, AIBOM, HBOM v2.0** | CERT-In, dated 9 Jul 2025 | Technical guideline; "must" for supplies to government, public sector, essential services | Producers and buyers of software, AI, crypto, quantum and hardware | 19 AIBOM minimum elements, SPDX or CycloneDX, VEX, keep it updated |
| **AI Security Auditing Guidelines v1.0** | CERT-In, 2026 | Through audits, contracts and sector rules | AI systems linked to India | [Lesson 06](06-cert-in-ai-security-audit.md) |
| **DPDP Act 2023 and Rules 2025** | Parliament / MeitY | **Yes** (law) | Digital personal data | [Lesson 02](02-privacy-gdpr-and-india-dpdp.md) |

**DBA analogy.** Think of a database estate. The *law* (DPDP, SEBI reg. 16C) is like the licence agreement: breaking it has consequences. The *supervisory guidance* (RBI MRM) is like the auditor's standard checklist: not a statute, but the inspector will use it. The *voluntary guidance* (MeitY guidelines, RBI RAAI) is like the vendor's best-practice hardening guide: optional on paper, but if something goes wrong the first question is why you ignored it.

### 2.2 MeitY's India AI Governance Guidelines (5 November 2025)

A drafting committee constituted by MeitY in July 2025 wrote the guidelines; they were released under the IndiaAI Mission on 5 November 2025. They have four parts.

**Part 1: seven sutras** (adapted from RBI's FREE-AI report so they work across sectors):

| Sutra | Meaning, in short | What it asks of a security architect |
|---|---|---|
| Trust is the Foundation | Without trust, adoption stalls; trust across technology, organisations and supervisors | Security and assurance are preconditions, not add-ons |
| People First | Human-centric design; humans keep final control where possible | Human oversight and override paths (Module 05 approvals) |
| Innovation over Restraint | All else equal, responsible innovation beats cautious restraint | Proportionate controls, risk tiers, not blanket bans |
| Fairness and Equity | No discrimination, inclusive outcomes | Bias tests and monitoring (Lesson 06 domain 8.4) |
| Accountability | Responsibility assigned by function, risk and due diligence | Named owners in the AI register; vendor contracts |
| Understandable by Design | Disclosures and explanations users and regulators can follow | Model cards, AIBOM, explanations ([Lesson 07](07-privacy-preserving-ai-and-explainability.md)) |
| Safety, Resilience and Sustainability | Safe, secure, robust systems that detect anomalies; resource-efficient | Adversarial testing, monitoring, kill switch, smaller models where they fit |

**Part 2: six pillars in three domains.** *Enablement:* Infrastructure, Capacity Building. *Regulation:* Policy and Regulation, Risk Mitigation. *Oversight:* Accountability, Institutions. The recommendations that matter most for security work:

- **No separate AI law for now.** Existing laws can govern AI applications; targeted amendments (for example copyright for training, platform classification) may follow. As the ecosystem matures, some voluntary measures may become mandatory and be enforced by sector regulators.
- **An India-specific risk classification framework** based on real evidence of harm, and **voluntary measures** (codes, standards, self-certification) proportionate to risk: transparency reporting and grievance handling for low-risk uses, more safeguards in sensitive sectors such as health and finance.
- **Techno-legal approach:** build legal requirements into system design so the architecture enforces the rule (compliance by design), for example content authentication and provenance, privacy-enhancing technologies, bias detection, machine unlearning, algorithmic auditing. For you this is "policy as code" (Module 07's policy linter, Module 06's release gate).
- **AI incident database:** a national, federated database of AI incidents that organisations are encouraged to report to without fear of penalty; existing CERT-In mechanisms should be used to watch AI vulnerabilities in critical sectors. Grievance redressal should stay separate from incident reporting.
- **Graded liability** by function performed, level of risk and whether due diligence was done, plus more transparency about who does what in the AI value chain.
- **Institutions:** an **AI Governance Group (AIGG)** to coordinate policy, supported by a **Technology and Policy Expert Committee (TPEC)**; the **AI Safety Institute (AISI)** for research, risk assessment, testing and draft standards; sector regulators (RBI, SEBI, TRAI and others) keep enforcement powers; standards bodies (BIS, TEC) develop standards.

**Part 3: action plan.** Short term: set up institutions, India-specific risk frameworks, voluntary commitments, suggested legal amendments, liability clarity, awareness. Medium term: common standards, amended laws, an operational AI incident system, pilot regulatory sandboxes. Long term: keep reviewing, and draft new laws if new risks and capabilities require them.

**Part 4: practical guidelines for industry** (in short): comply with all Indian laws and be able to demonstrate it; adopt voluntary measures (privacy, security, fairness, transparency); set up a **grievance mechanism** for AI harms; publish **transparency reports** (share sensitive parts confidentially with regulators); use **techno-legal** risk controls.

### 2.3 IndiaAI Safety Institute

The IndiaAI Safety Institute (AISI) was announced in January 2025 under the Safe and Trusted AI pillar of the IndiaAI Mission (PIB, January 2025). Official material describes a hub-and-spoke set-up in which partner institutions run projects for the hub, with a mandate around indigenous safety research, India-specific frameworks, standards, tools, benchmarks and training. The November 2025 guidelines ask that it be resourced to test and evaluate AI systems, develop draft standards and testing methods, advise regulators and industry, and represent India in the International Network of AI Safety Institutes. It is **not a regulator** and does not certify systems. Watch it as a future source of India-specific evaluation benchmarks (for example multilingual safety tests) that auditors may start to cite.

### 2.4 RBI: from the FREE-AI report to two 2026 guidance documents

**FREE-AI Committee report (13 August 2025).** RBI set up the committee on 26 December 2024 to develop a Framework for Responsible and Ethical Enablement of AI in the financial sector. The report has the seven sutras, six pillars and **26 recommendations**, split evenly between *innovation enablement* (pillars Infrastructure, Policy, Capacity: recommendations 1–13, for example shared data infrastructure, an AI innovation sandbox, indigenous models, a liability framework with tolerance for first-time aberrations) and *risk mitigation* (pillars Governance, Protection, Assurance: recommendations 14–26). The risk-mitigation half reads like a security programme:

| # | Recommendation (short title) | Pillar | Repo lesson that builds it |
|---|---|---|---|
| 14 | Board-approved AI policy | Governance | [Module 07 Lesson 02](../07-ai-governance/02-roles-policies-and-operating-model.md) |
| 15 | Data lifecycle governance | Governance | [Module 07 Lesson 05](../07-ai-governance/05-model-cards-data-documentation-and-transparency.md), Lesson 02 |
| 16 | AI system governance framework | Governance | [Module 07 Lesson 06](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md) |
| 17 | Product approval process | Governance | Module 07 Lesson 06 (model approval) |
| 18 | Consumer protection | Protection | Lesson 07 (explanations), Module 05 (human review) |
| 19 | Cybersecurity measures | Protection | Modules 02–06 |
| 20 | Red teaming | Protection | [Module 02 security testing](../02-llm-security/security-testing/) |
| 21 | Business continuity plan for AI systems | Protection | [cybersecurity-track 14 lesson 04](../cybersecurity-track/14-defending-against-ai-driven-attacks/04-containment-and-recovery-at-ai-speed.md) |
| 22 | AI incident reporting and sectoral risk intelligence | Protection | [Lesson 04](04-audit-readiness-and-ai-incidents.md) |
| 23 | AI inventory and sector-wide repository | Assurance | [Module 07 Lesson 01](../07-ai-governance/01-ai-inventory-and-system-register.md) |
| 24 | AI audit framework | Assurance | [Lesson 06](06-cert-in-ai-security-audit.md) |
| 25 | Disclosures by REs | Assurance | Module 07 Lesson 05 (transparency) |
| 26 | AI compliance toolkit | Assurance | This module's lab |

The report also suggests red teaming at least half-yearly for medium- and high-risk uses, updating the AI inventory at least half-yearly, internal audit at all risk levels with third-party audit for high-risk uses, and an ability to stop an AI system immediately if it risks significant harm.

**Guidance on Regulatory Principles for Model Risk Management, 2026 (final 3 December 2026).** RBI issued a draft on 24 June 2026 (comments until 24 July 2026) and the final guidance on 3 December 2026. It applies to the regulated entities listed in it (commercial banks including foreign banks, small finance, payments, local area and regional rural banks, urban and rural co-operative banks, NBFCs in all layers, all-India financial institutions, asset reconstruction companies and credit information companies) and covers **all models they use, including third-party models and AI models**. It replaces the credit-risk-models chapter of RBI's 2002 guidance note on credit risk management. Points that matter for security:

- **What is a model:** any method that applies statistical, economic, financial or analytical theory, *including AI*, to turn inputs into estimates, predictions, scores or decisions. Deterministic rule-based tools are not models, but material ones still need risk management. (So a probability-of-default score is a model; a fixed-spread rate calculator is not.)
- **Inventory first:** every active and decommissioned model is in the inventory with owner, developer, validator, approver, risk tier, intended use and dependencies; **a model that is not in the inventory may not be used.**
- **Risk tiers** (reviewed at least yearly) drive validation depth, approval level, controls, monitoring and continuity planning.
- **Independent validation** before and after deployment, after changes and periodically; reports to a board-level risk committee (RMCB) or a senior model risk management committee (MRMC).
- **AI models:** explainability thresholds set by materiality, with compensating controls where full explanation is not possible (generative and agentic AI); bias testing; out-of-sample testing; drift monitoring; stress and adversarial testing, red teaming, and tests of override and **kill-switch** mechanisms.
- **Generative and agentic AI:** MRMC approval before deploying generative AI; controls against hallucination; cyber controls against **prompt injection, jailbreaking, poisoning and leakage**; tightly scoped tool actions with **least privilege and end-to-end traceability**; tell customers they are dealing with AI and offer a human.
- **Third-party models:** the same policy applies in full; where internals are hidden, use alternative validation (benchmarks, back-testing, challenger models); due diligence before use; contracts with documentation, audit rights for the RE **and RBI**, continuity and exit; compensating controls for concentration risk and provider-driven updates.

**DBA analogy.** "No model in production unless it is in the inventory" is the same rule as "no database goes live unless it is in the CMDB, the backup schedule and the patch calendar". Independent validation is the change advisory board plus a second DBA reviewing the migration script, and the kill switch is the tested rollback plan.

**Guidance on Responsible Adoption of AI in the Financial Sector, 2026 (RAAI, 10 December 2026).** A **voluntary, non-prescriptive**, principle-based reference built on the FREE-AI report, for every entity in the AI value chain of Indian financial services (regulated entities, fintechs, technology providers, model developers). RBI says it complements existing rules and may be followed by more formal directions. It is organised as: strategy and policy (board-approved AI strategy and policy, risk appetite, governance, roles, materiality and risk tiering, human involvement, institutional readiness, control of staff use of AI tools); innovation; lifecycle (use-case assessment, data, development or procurement, pre-deployment testing, approval, monitoring for drift, change control, suspension triggers, decommissioning); third-party AI (due diligence, contracts with incident notification and exit, concentration risk, advance notice of model updates; the entity stays fully accountable); evolving capabilities (**agentic AI**: defined autonomy, permission limits, human approval for defined actions, traceable actions, independent means to override, suspend or stop the agent); customer protection (tell customers when they deal with AI, explain significant decisions, a human and a non-AI channel, staff who can override, grievance handling); security and resilience (data poisoning, model extraction, adversarial testing, structured red teaming for high-impact systems, fallback and a tested **kill switch**, internal detection, escalation and root-cause analysis); and assurance (monitoring, internal audit, proportionate public disclosure). Where an AI system relies on a model, it points to the MRM guidance above.

### 2.5 SEBI: responsibility for AI tools and the AI/ML guidelines

**Regulation 16C (in force 10 February 2025).** Inserted into the SEBI (Intermediaries) Regulations, 2008 as a new chapter on the use of AI. Any person regulated by SEBI that uses AI or ML tools, whether built in-house or bought from a technology vendor, and whatever the scale, is **solely responsible** for (a) the privacy, security and integrity of investors' and stakeholders' data, (b) the output of the tools it relies on, and (c) compliance with applicable law. The explanation covers tools offered to investors and tools used internally, including for compliance. SEBI can act on violations under the regulations' enforcement chapter. *"The vendor's model did it" is not a defence.*

**Reporting AI/ML systems (since 2019).** SEBI circulars of 4 January 2019 (market intermediaries such as brokers and depository participants), 31 January 2019 (stock exchanges, depositories, clearing corporations) and 9 May 2019 (mutual funds) require quarterly reporting of AI/ML applications and systems, to build an inventory of AI use in the market; SEBI later folded them into the master circulars. So securities-market entities have kept an AI inventory for years: check that yours matches what you report.

**June 2025 consultation.** SEBI's consultation paper on guidelines for responsible usage of AI/ML in Indian securities markets (20 June 2025; comments until 11 July 2025) proposed five guiding principles: **model governance** (a skilled internal team, documentation, versioning, replay for diagnosis, fallback plans, senior-management oversight), **investor protection and disclosure**, **testing framework**, **fairness and bias**, and **data privacy and cybersecurity**. It proposed a **"regulatory lite"** tier: for AI used for internal compliance, surveillance or cyber-security tools (not directly affecting clients), only a subset of the principles would apply. **Status:** on 30 December 2026 we found no final SEBI circular issuing these guidelines on sebi.gov.in; treat them as proposals and check the circulars page. SEBI's 2026 master circulars for investment advisers and research analysts also carry AI responsibility and disclosure-of-AI-use requirements (reported in search results from sebi.gov.in; verify the exact provisions before citing them).

### 2.6 CERT-In's AIBOM guideline (v2.0, 9 July 2025)

CERT-In's *Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM* (Version 2.0, dated 09.07.2025) extend its earlier SBOM guidance to cryptographic and quantum BOMs, hardware BOMs and an **AI Bill of Materials**: a list of what was used to build, train and deploy an AI model (hardware, software, models, frameworks, data sources). CERT-In lists four benefits: security (find vulnerable components, faster incident response), transparency, compliance and risk management.

**The 19 minimum AIBOM elements** (CERT-In's element names; our short descriptions):

| # | Element | Means | # | Element | Means |
|---|---|---|---|---|---|
| 1 | Model Name | official name | 11 | Hardware | compute to run it |
| 2 | Model Version | exact version | 12 | Security Requirements | encryption, access control |
| 3 | Model Type | e.g. text generation, image classifier | 13 | Input | what it accepts |
| 4 | Model Developer | who built it | 14 | Output | what it produces |
| 5 | Model Licensing Information | licences of model and parts | 15 | Intended Usage | designed use cases |
| 6 | Software Dependencies | libraries, frameworks, OS | 16 | Out of Scope Usage | uses to avoid |
| 7 | ML Models and Algorithms | models and algorithms inside | 17 | Environmental Impact | energy, resources |
| 8 | Model Performance Metrics | accuracy, precision, recall, F1 | 18 | Vulnerabilities | known weaknesses, severity, advisories |
| 9 | Data Source | origin of training data | 19 | Attestations | signature over model or AIBOM |
| 10 | Data Sets | names, versions, formats, limitations | | | |

**Key recommendations (section 9.4, in short):**
- Government, public-sector and essential-services organisations, and organisations doing AI development, **should** put AIBOM requirements into all AI procurements; AI solutions **supplied to** government, public sector and essential services **must** come with an AIBOM containing the minimum elements, and those buyers **must** maintain AIBOMs for all AI systems they use, buy or build.
- Use an established format: **SPDX or CycloneDX**.
- After a vulnerability is found, the supplier should publish a **VEX** (Vulnerability Exploitability eXchange) statement with one of four statuses: **Not Affected**, **Affected** (with recommended actions), **Fixed** (fix available in named versions), **Under Investigation**.
- Link AIBOM data to vulnerability databases, **CERT-In vulnerability notes**, threat intelligence and vendor advisories; feed it into vulnerability management; audit the AIBOM process; protect AIBOM data (it describes your attack surface); and **update the AIBOM whenever models or components change**.

**Where the repo already builds AIBOMs, and what each covers:**

| Repo lab | What it produces or checks | CERT-In elements it covers well | Gaps against CERT-In |
|---|---|---|---|
| [caisp ch6 SBOM and ML-BOM](../caisp-course/ch6-supply-chain-attacks-in-ai/04-transparency-and-integrity-sbom-mlbom-signing.md) (`labs/sbom-and-mlbom/sbom_gen.py`) | CycloneDX-style SBOM with a model component, model card and dataset components | 1–7, 10, dependency graph | Security requirements, out-of-scope use, environmental impact, VEX |
| [caase ch6 AIBOM for an agent harness](../caase-course/ch6-operationalizing-agentic-ai-security/05-aibom-provenance-and-signing.md) (`labs/aibom-harness/`) | AIBOM listing model, tools, MCP servers, skills and prompts with hashes; diff between versions | 1–2, 4–6, hashes, change detection (9.4.1.13) | Data sets, metrics, intended and out-of-scope use: agents add components CERT-In's table does not name (tools, MCP servers, prompts), so keep them as extra entries |
| [06 CI/CD release gate](../06-ai-devsecops/cicd/README.md) (`lab/release_gate.py`) | Blocks a release unless the AI-BOM's digest, format, source, signature, scan and licences check out | 2, 5, 18 (scan, dependency vulns), 19 (signature verified) | Not a completeness check of the 19 elements |
| **This lesson** (`lab/certin_aibom_check.py`) | Checks all 19 elements, quality (pinned versions, hashes, dataset versions), MUST vs SHOULD by buyer, VEX statuses, freshness against production | All 19 (presence and basic quality) | Does not verify signatures cryptographically: use the caisp ch6 model-signing lab or caase ch6 sign-verify harness |

### 2.7 Related 2026 rule: labelling synthetic content under the IT Rules

MeitY amended the IT (Intermediary Guidelines and Digital Media Ethics Code) Rules in February 2026 (notification G.S.R. 120(E) dated 10 February 2026, in force 20 February 2026, as reported in MeitY's FAQ and PIB): intermediaries that let users create "synthetically generated" audio, images or video must label such content and embed permanent metadata or an identifier, must not let labels be removed, and large social media platforms must collect user declarations and verify them; takedown deadlines were also shortened. This is the Indian counterpart of EU AI Act Art 50(2) marking ([Lesson 01](01-eu-ai-act.md)). We could not open the Gazette text from the MeitY site during this check, so read the notified rules before relying on details (definitions, label size, exact hours).

### 2.8 One control set for an Indian AI system

Example: a bank (RBI-regulated) runs a customer-service agent on a vendor model, sold also to a state government department.

| Requirement | Source | Control | Evidence | Lab |
|---|---|---|---|---|
| AI inventory; no model in use unless inventoried | RBI MRM, FREE-AI rec 23, RAAI | Register with owner, tier, version, vendor | Register export, diff with production | Module 07 `secure_register.py` |
| Risk tiers drive depth | RBI MRM, RAAI, CERT-In audit | Tiering with escalation rules | Tier records with evidence | `certin_audit.py` |
| Independent validation, red teaming, adversarial tests | RBI MRM, FREE-AI rec 20 | Pre-release and periodic test suites | CI test reports on the model digest | Module 06 release gate |
| Prompt injection, jailbreak, leakage controls | RBI MRM (generative AI) | Input/output guardrails, least-privilege tools | Test results, gateway config | Modules 02, 05 |
| Kill switch and fallback, tested | RBI MRM, RAAI, FREE-AI rec 21 | Feature flag to stop the agent; non-AI channel | Drill records | cybersecurity-track 14 lesson 04 |
| Vendor accountability | SEBI 16C (if SEBI-regulated), RBI MRM third-party, RAAI | Contract with audit rights, change notice, exit | Contract, due-diligence file | Module 07 policies |
| AIBOM with 19 elements; VEX; keep updated | CERT-In BOM v2.0 (must for the government sale) | AIBOM required at procurement, checked in CI | Checker output, VEX file | `certin_aibom_check.py` |
| Tell customers it is AI; human option; grievance | RAAI, RBI MRM, MeitY Part 4 | Disclosure, escalation path | Screenshots plus logs of escalations | Lesson 07 |
| Incident reporting | CERT-In Directions (6 h); MeitY incident database (voluntary); FREE-AI rec 22 | AI-aware incident runbook | Tabletop report | `incident_clock.py` |
| Personal data | DPDP Act and Rules | Notice, consent (consent managers since 13 Nov 2026), safeguards, erasure | DPIA, erasure receipts | `privacy_rights.py` |

---

## 3. Defend it (be ready for an Indian AI review)

| Layer | Control | Type | What it buys you |
|---|---|---|---|
| L1 | Classify each instrument as law, supervisory guidance or voluntary guidance for *your* entity, with source and date | Process | You neither ignore a "must" nor gold-plate a "should" |
| L2 | One AI inventory that feeds RBI/SEBI reporting, the CERT-In audit scope and the AIBOM list | **Hard** (data) | One source of truth; mismatches are visible |
| L3 | AIBOM required in every AI procurement, checked by `certin_aibom_check.py` in the intake pipeline | **Hard** | Vendors cannot ship "latest" with no vulnerability list |
| L4 | VEX statements tracked for every listed vulnerability; "affected" needs an action and an owner | **Hard** | Known AI vulnerabilities are not forgotten |
| L5 | Freshness check: AIBOM version equals the deployed model version, on every deploy | **Hard** | Silent vendor model updates are caught |
| L6 | Kill switch and fallback drills for consequential AI systems; results kept as evidence | Process + **Hard** | Meets RBI expectations and limits incidents |
| L7 | Contracts: audit rights for you and the regulator, change notification, exit | Process | Third-party accountability that SEBI 16C and RBI expect |

### What does NOT work on its own

- "India has no AI law, so nothing applies." Sector rules, the DPDP Act, the IT Act and CERT-In's Directions all apply.
- "The vendor is responsible for its model." SEBI reg. 16C and RBI's guidance say the regulated entity stays accountable.
- Accepting a vendor's CycloneDX file because it parses. The lab's naive check does exactly this.
- An AIBOM produced once at purchase and never updated.
- Treating the IndiaAI Safety Institute or the MeitY guidelines as a certification scheme. They are not.

---

## 4. Hands-on lab

**Scenario:** a fictional vendor sells `claims-triage`, an AI model that routes insurance claims, to ACME and to a state public-sector insurer. The vendor sends an AIBOM. Check it the way CERT-In's guideline expects a public-sector buyer to.

### Step 1: The naive check

```python
from vulnerable_compliance import naive_aibom_check   # run from 08-ai-compliance/lab
```

It returns `COMPLIANT` for the vendor file: the file is CycloneDX and contains a model. That is all it checks (VULN 11–13 in `vulnerable_compliance.py`).

### Step 2: Check the vendor AIBOM against the 19 elements

```powershell
python 08-ai-compliance/lab/certin_aibom_check.py 08-ai-compliance/lab/fixtures/aibom_vendor_claims_triage.cdx.json --deployed claims-triage=2.1.0
```

Real output:

```text
AIBOM urn:uuid:00000000-0000-4000-8000-000000000802  supplied to: public_sector  requirement: MUST (9.4.1.2/9.4.1.4)
  minimum elements OK: 10/19 (19 CERT-In elements x each model)
  WEAK     claims-triage  Model Version                floating version 'latest': cannot tell which model this describes
  WEAK     claims-triage  Software Dependencies        unpinned dependency: transformers@latest
  WEAK     claims-triage  Model Performance Metrics    metric listed without a value
  WEAK     claims-triage  Data Sets                    dataset without name and version: claims-forms-synthetic
  MISSING  claims-triage  Security Requirements        not in the AIBOM
  MISSING  claims-triage  Out of Scope Usage           not in the AIBOM
  MISSING  claims-triage  Environmental Impact         not in the AIBOM
  MISSING  claims-triage  Vulnerabilities              absent: never assessed, not 'none'
  MISSING  claims-triage  Attestations                 not in the AIBOM
  STALE    claims-triage  Deployed version             AIBOM describes latest, production runs 2.1.0
  VERDICT: FAIL
```

Read it like an auditor: half the elements are missing or useless, the version is `latest` (so the file describes nothing in particular), and there is no vulnerabilities list at all. An absent list is different from an empty one: empty means "we looked and found none", absent means "we never looked".

### Step 3: Same file, private buyer

```powershell
python 08-ai-compliance/lab/certin_aibom_check.py 08-ai-compliance/lab/fixtures/aibom_vendor_claims_triage.cdx.json --supplied-to private_sector
```

The findings are identical, but the header says `requirement: SHOULD (9.4.1.1)` and the verdict is `WARN`. CERT-In's "must" applies to supplies to government, public-sector and essential-services organisations; for a private bank it is a strong recommendation, and RBI's guidance on third-party AI and model inventories gives you the reason to insist anyway.

### Step 4: The hardened AIBOM, with VEX, then a silent model update

```powershell
python 08-ai-compliance/lab/certin_aibom_check.py 08-ai-compliance/lab/fixtures/aibom_hardened_claims_triage.cdx.json --vex 08-ai-compliance/lab/fixtures/aibom_vex.json --deployed claims-triage=2.1.0
```

```text
AIBOM urn:uuid:00000000-0000-4000-8000-000000000801  supplied to: public_sector  requirement: MUST (9.4.1.2/9.4.1.4)
  minimum elements OK: 19/19 (19 CERT-In elements x each model)
  VERDICT: PASS
```

Now pretend the vendor pushed 2.2.0 to production without a new AIBOM:

```powershell
python 08-ai-compliance/lab/certin_aibom_check.py 08-ai-compliance/lab/fixtures/aibom_hardened_claims_triage.cdx.json --vex 08-ai-compliance/lab/fixtures/aibom_vex.json --deployed claims-triage=2.2.0
```

```text
AIBOM urn:uuid:00000000-0000-4000-8000-000000000801  supplied to: public_sector  requirement: MUST (9.4.1.2/9.4.1.4)
  minimum elements OK: 19/19 (19 CERT-In elements x each model)
  STALE    claims-triage  Deployed version             AIBOM describes 2.1.0, production runs 2.2.0
  VERDICT: FAIL
```

A complete AIBOM for the wrong version is a stale AIBOM. This is the check that catches the "provider-driven updates" RBI's MRM guidance warns about.

### Step 5: Run the tests

```powershell
python -m pytest 08-ai-compliance/lab/test_certin_aibom.py -v
```

All 34 tests pass. Read `test_naive_check_calls_the_incomplete_vendor_bom_compliant`, `test_absent_vulnerabilities_list_means_never_assessed`, `test_missing_elements_only_warn_for_private_buyers`, `test_bad_vex_statements_fail` and `test_stale_aibom_fails_even_if_complete`.

### Step 6: Break it yourself (predict, then run)

1. In a copy of the hardened AIBOM, delete the model's `hashes`. Which element turns WEAK, and why does a signature without a hash bind nothing?
2. Change the VEX statement to `"status": "affected"` with no `action`. What fails?
3. Set `"vulnerabilities": []`. Is that a pass? When would an auditor still challenge it?
4. Add a second model component (for example an OCR model) without a `dependencies` entry. What does the checker report, and for which model only?
5. Run the vendor file with `--supplied-to essential_services`. What changes compared with `private_sector`?

### Step 7: Week-32 deliverable addition

Add an "India" column block to your applicability matrix (Lesson 01 Step 4): for each system, which of the instruments in section 2.1 apply, at which level (law, supervisory guidance, voluntary), and which control in your control set answers each. Add an AIBOM check for your capstone's model and record its output as evidence.

### Stretch goals

- Teach the checker to read the caase ch6 harness AIBOM (`aibom.cdx.json`): map its tools, MCP servers and prompts as extra components and report which CERT-In elements are missing.
- Add HBOM minimum elements for the GPU servers your model runs on (CERT-In section 10) as a second table.
- Export the findings as a CERT-In style audit finding (condition, criteria, cause, effect) with `certin_audit.check_finding`.

---

## 5. Real-world scenarios

**Scenario A: the vendor model update nobody saw (hypothetical).** An NBFC's credit-decision assistant starts approving more thin-file applicants. The vendor had updated its hosted model; the NBFC's AIBOM and model inventory still list the old version.
- *What went wrong:* no freshness check, no change notification in the contract, no post-change validation.
- *Investigate:* when the provider changed the model, what validation ran, which decisions were affected.
- *Fix:* RBI MRM third-party controls (change notice, re-validation on provider updates, compensating controls), a deploy-time AIBOM freshness check, back-testing of affected decisions, and a customer-protection review.

**Scenario B: "the AI vendor is responsible" at a stockbroker (hypothetical).** A broker's AI research summariser gives clients a wrong recommendation. The broker says the bought-in tool was at fault.
- *What went wrong:* under SEBI reg. 16C the broker is solely responsible for the output of AI tools it relies on.
- *Investigate:* what testing, human review and disclosure existed; what the contract says about vendor support.
- *Fix:* human review for client-facing outputs, output testing, clear AI-use disclosure, a contract with audit rights and incident duties, and an entry in the AI inventory SEBI already expects you to report.

**Scenario C: the government tender (hypothetical).** Your company bids to supply an AI document-classification service to a state department. The tender cites CERT-In's BOM guideline.
- *What to do:* produce a CycloneDX or SPDX AIBOM with all 19 minimum elements, pinned versions and hashes, a vulnerabilities list, a signature; publish VEX statements when issues are found; keep the AIBOM updated with every model release. Run `certin_aibom_check.py` in CI so the tender evidence is generated, not hand-written.

---

## 6. Common mistakes

- Mixing up MeitY's guidelines (voluntary, cross-sector) with a law.
- Quoting RBI's 2025 FREE-AI report as if it were the 2026 guidance. The report is the blueprint; the December 2026 MRM and RAAI guidance are what RBI now points entities to.
- Forgetting that CERT-In's 6-hour incident rule still applies to AI incidents.
- Accepting `latest` as a model version in any inventory or BOM.
- Treating an empty vulnerabilities list and a missing one as the same thing.
- Leaving agent components (tools, MCP servers, prompts) out of the AIBOM because CERT-In's table does not name them. List them as extra components.

---

## 7. Interview preparation

<details><summary><b>Q1. How does India regulate AI today, in one minute?</b></summary>

There is no AI-specific statute. MeitY's India AI Governance Guidelines (November 2025) choose a sector-led, pro-innovation approach: existing laws such as the IT Act, the DPDP Act and consumer law apply to AI; sector regulators enforce; voluntary frameworks and techno-legal design handle new risks; an AI Governance Group, an expert committee and the AI Safety Institute coordinate. Sector regulators are going further: SEBI makes regulated entities solely responsible for AI tool output, RBI has model risk management and responsible-AI guidance, and CERT-In expects AIBOMs for supplies to the public sector.
</details>

<details><summary><b>Q2. Name the seven sutras and one security control for each.</b></summary>

Trust is the Foundation (assurance programme), People First (human override), Innovation over Restraint (risk tiers instead of bans), Fairness and Equity (bias tests), Accountability (named owners, contracts), Understandable by Design (model cards, AIBOM, explanations), Safety Resilience and Sustainability (adversarial testing, monitoring, kill switch).
</details>

<details><summary><b>Q3. What does RBI's model risk management guidance expect for an LLM chatbot at a bank?</b></summary>

It is a model, so it must be in the inventory, risk-tiered and independently validated before and after deployment. Generative AI needs approval by the senior model risk committee, controls against hallucination, cyber controls against prompt injection, jailbreaks, poisoning and leakage, scoped tool actions with least privilege and traceability, customer disclosure and a human option. If it is a vendor model, the bank still owns the outcome, validates with benchmarks or challenger models, and needs audit rights, change notice and an exit plan.
</details>

<details><summary><b>Q4. What does SEBI regulation 16C change for a broker using a vendor's AI?</b></summary>

The broker is solely responsible for the data privacy, security and integrity, for the output it relies on, and for legal compliance, whether the tool is in-house or bought and whatever the scale. In practice: inventory and report it, test it, have humans review client-facing output, disclose AI use, and write vendor contracts with audit rights and incident duties.
</details>

<details><summary><b>Q5. List ten of CERT-In's AIBOM minimum elements and say which ones vendors usually leave out.</b></summary>

Model name, version, type, developer, licensing, software dependencies, ML models and algorithms, performance metrics, data source, data sets, hardware, security requirements, input, output, intended usage, out-of-scope usage, environmental impact, vulnerabilities, attestations. The usual gaps are out-of-scope usage, security requirements, environmental impact, a real vulnerabilities list and a signature.
</details>

<details><summary><b>Q6. What is a VEX and why does CERT-In ask for one with an AIBOM?</b></summary>

A Vulnerability Exploitability eXchange statement says, for a known vulnerability, whether the product is Not Affected, Affected (with recommended actions), Fixed (in named versions) or Under Investigation. An AIBOM tells you a vulnerable component is present; the VEX tells you whether it matters and what to do, so the SOC does not chase every match.
</details>

<details><summary><b>Q7. Does CERT-In's AIBOM guideline bind a private company?</b></summary>

It is a technical guideline. Its "must" language applies to AI solutions supplied to government, public-sector and essential-services organisations and to those buyers' own AIBOM maintenance; for others it recommends including AIBOM requirements. Contracts, tenders and sector regulators can make it binding in practice.
</details>

<details><summary><b>Q8. How would you reconcile RBI, SEBI, CERT-In and DPDP requirements for one AI system?</b></summary>

One AI inventory and one control set. Map each requirement to a control with an owner and evidence (Lesson 03), note its level (law, supervisory guidance, voluntary), and generate evidence from pipelines: inventory diffs, AIBOM checks, test reports, kill-switch drills, incident tabletop reports. Track each reporting route separately (CERT-In 6 hours, sector regulator, DPDP from May 2027).
</details>

<details><summary><b>Q9. What is the "techno-legal approach" in MeitY's guidelines, in engineering terms?</b></summary>

Build the rule into the system so the architecture enforces it: policy as code, release gates that block unapproved models, content provenance and labels on generated media, privacy-enhancing technologies, automated bias checks, machine unlearning. The evidence is the system's own logs and gate decisions rather than a policy document.
</details>

<details><summary><b>Q10. Explain to a CISO why the AIBOM check belongs in CI and not in procurement only.</b></summary>

"Models change after we buy them. If we only check the AIBOM at purchase, we have a perfect description of a model we no longer run. Checking at every deploy that the AIBOM matches what is in production costs seconds, and it is how we catch silent vendor updates and keep the evidence fresh for RBI, CERT-In and our auditors."
</details>

---

## 8. Checklist (definition of done)

- [ ] I can place each instrument in section 2.1 as law, supervisory guidance or voluntary guidance, with issuer and date.
- [ ] I can name the seven sutras and the six pillars of MeitY's guidelines.
- [ ] I can explain what RBI's MRM guidance requires for AI and third-party models, and what SEBI reg. 16C changes.
- [ ] I ran `certin_aibom_check.py` on both fixtures and explained every finding.
- [ ] `python -m pytest 08-ai-compliance` passes.
- [ ] My applicability matrix has an India block and an AIBOM check for my capstone model.

## 9. References

- MeitY, *India AI Governance Guidelines: Enabling Safe and Trusted AI Innovation* (released 5 November 2025): PDF via PIB, https://static.pib.gov.in/WriteReadData/specificdocs/documents/2025/nov/doc2025115685601.pdf · PIB release: https://pib.gov.in/PressReleasePage.aspx?PRID=2186639
- IndiaAI Mission and IndiaAI Safety Institute: https://indiaai.gov.in/ · PIB, January 2025 announcement: https://www.pib.gov.in/PressReleasePage.aspx?PRID=2097709
- RBI, Report of the Committee to develop a Framework for Responsible and Ethical Enablement of AI (FREE-AI) in the Financial Sector (13 August 2025): https://www.rbi.org.in/Scripts/PublicationReportDetails.aspx?ID=1306 · press release: https://www.rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=61018
- RBI, Guidance on Regulatory Principles for Model Risk Management, 2026 (3 December 2026): https://www.rbi.org.in/scripts/bs_viewcontent.aspx?Id=5240 · press release: https://www.rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=64113 · draft (24 June 2026): https://www.rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx?prid=63006
- RBI, Guidance on Responsible Adoption of AI (RAAI Guidance) in the Financial Sector, 2026 (10 December 2026): https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13782&Mode=0 · press release: https://www.rbi.org.in/scripts/BS_PressReleaseDisplay.aspx?prid=64170
- SEBI (Intermediaries) Regulations, 2008, reg. 16C (inserted w.e.f. 10 February 2025), consolidated text: https://www.sebi.gov.in/sebi_data/attachdocs/oct-2026/1792753250139.pdf
- SEBI, Consultation paper on guidelines for responsible usage of AI/ML in Indian securities markets (20 June 2025): https://www.sebi.gov.in/sebi_data/attachdocs/jun-2025/1750415065695.pdf · SEBI circulars list: https://www.sebi.gov.in/
- SEBI, Reporting for AI and ML applications and systems offered and used by market infrastructure institutions (31 January 2019): https://www.sebi.gov.in/legal/circulars/jan-2019/reporting-for-artificial-intelligence-ai-and-machine-learning-ml-applications-and-systems-offered-and-used-by-market-infrastructure-institutions-miis-_41927.html
- CERT-In, Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM, Version 2.0 (dated 09.07.2025): https://www.cert-in.org.in/PDF/TechnicalGuidelines-on-SBOM,QBOM&CBOM,AIBOM_and_HBOM_ver2.0.pdf
- CERT-In (Directions of 28 April 2022, advisories, vulnerability notes): https://www.cert-in.org.in/
- MeitY (IT Rules amendments, DPDP Rules): https://www.meity.gov.in/ · Data Protection Board of India: https://dpbi.gov.in/
- CycloneDX (ML-BOM, VEX): https://cyclonedx.org/ · SPDX: https://spdx.dev/

---

Previous: [Lesson 07: Privacy-preserving AI and explainability](07-privacy-preserving-ai-and-explainability.md) · Module: [Module 08 README](README.md) · Next: [Module 09: Enterprise architecture](../09-enterprise-architecture/)
