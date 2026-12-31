# 06. COSO 2013, SOX 404 vs SOC 2, and sufficient audit evidence

> **Module:** 19 · GRC and Audit · **Time:** ~6 hours
> **You will:** explain the COSO 2013 internal control framework (5 components, 17 principles, points of focus, "present and functioning"), connect principle 11 to IT general controls and to AI controls, compare a SOX 404 audit with a SOC 2 examination side by side (authority, scope, 404(a) vs 404(b), Type 1 vs Type 2, deficiency ratings vs exceptions, evidence reuse), place India's internal financial controls (IFC) next to them, judge whether audit evidence is sufficient and appropriate, and grade a fake evidence pack with a script, including one an AI assistant helped build.
> **Certification map:** ISACA CISA domains 1 and 2; COSO *Internal Control: Integrated Framework* (2013); PCAOB AS 2201 and AS 1105; AICPA SOC 2 and the 2017 Trust Services Criteria (revised points of focus, 2022); Companies Act 2013 IFC provisions (verify at source).
> **Lab:** [`lab/evidence_grader.py`](lab/evidence_grader.py) with [`lab/fixtures/evidence/evidence_pack.json`](lab/fixtures/evidence/evidence_pack.json).

---

## In one minute

- **COSO 2013** is the internal control framework most auditors use. It has **5 components** (control environment, risk assessment, control activities, information and communication, monitoring) and **17 principles** under them. Internal control is effective only when every component and every relevant principle is **present** (designed) **and functioning** (operating), and the five components **operate together**.
- **Principle 11** is about general controls over technology: this is where **ITGCs** live, and COSO's own 2026 GenAI guidance puts models, prompts and RAG indexes under the same access and change controls.
- **SOX 404** is US law for companies listed in the US: management reports on internal control over financial reporting (404(a)), and for larger filers an external auditor also gives an opinion on it (404(b)), under PCAOB AS 2201. **SOC 2** is a voluntary **attestation report** by a CPA firm on a service organisation's controls against the AICPA Trust Services Criteria. Neither is a certification.
- Both test the same kinds of controls (access, change, operations), so evidence can often be shared, but only if the control, system, period and tester's independence line up.
- **Evidence** must be **sufficient** (enough) and **appropriate** (relevant and reliable). Inquiry alone is never enough. A system report is only as good as the check that it is complete and accurate.

---

## 1. Why it matters in a SOC / cloud-security job

- Many Indian technology and services companies are subsidiaries of US-listed groups or serve US customers. The parent's SOX team will ask your team for ITGC evidence; customers will ask for your SOC 2 report.
- The controls in both are the ones you run: who has admin in Entra ID or on the database, how changes reach production, whether backups and restores work, whether alerts are reviewed.
- An AI triage skill, a GRC tool or a vendor can produce an evidence pack in minutes. Someone still has to decide whether it would convince an auditor. That skill, grading evidence, is what this lesson trains.
- **DBA angle.** You already know the difference between "the DBA says the backup ran" (inquiry), the RMAN job log (system report) and a restore you did yourself (reperformance). Audit evidence is graded the same way.

---

## 2. Understand it

### 2.1 COSO in one paragraph

COSO (the Committee of Sponsoring Organizations of the Treadway Commission) is a private-sector body sponsored by five US professional associations: the AAA, AICPA, FEI, IMA and The IIA. It first issued *Internal Control: Integrated Framework* in 1992 and refreshed it in May 2013; COSO treated the 1992 version as superseded after 15 December 2014 (COSO FAQ, May 2013). The framework covers three categories of objectives: **operations, reporting and compliance**. For SOX the reporting objective (external financial reporting) is the one that matters, but security teams use the same structure for operations and compliance objectives too. COSO also publishes separate guidance that builds on it, for example on sustainability reporting (2023), robotic process automation (2024) and generative AI (2026).

### 2.2 The five components and 17 principles

The principle wording below is our own short paraphrase. Read the official framework (sold by COSO's publishers; the executive summary and FAQ are free on coso.org) before quoting it.

| # | Component | Principle (our words) | What it looks like for a security team | Where this repo teaches it |
|---|---|---|---|---|
| 1 | Control environment | Leaders show commitment to integrity and ethical values | Code of conduct applies to admins and executives too; no "MFA exemptions for the CEO" | [Ethics, due care](../04-risk-management-and-iso27001/01-risk-concepts.md#26-professional-ethics-the-isc2-code-of-ethics-due-care-and-due-diligence); [culture audit](02-audit-types-and-it-general-controls.md#27-the-culture-audit-and-why-security-culture-matters) |
| 2 | Control environment | The board oversees internal control independently of management | Risk committee sees security and AI risk, audit findings and overdue actions | [The board's role in AI governance](../../07-ai-governance/02-roles-policies-and-operating-model.md#24b-the-boards-role-what-directors-must-see-and-decide) |
| 3 | Control environment | Management sets structures, reporting lines, authority and responsibility | Three lines, RACI, a named owner for every control | [Three lines model](01-grc-and-cybersecurity-who-owns-what.md#25-where-grc-and-security-sit-in-the-three-lines-model); [who authorises policy](../17-security-program-and-policy/01-building-a-cybersecurity-program.md#23-who-authorises-policy-and-who-does-what) |
| 4 | Control environment | The organisation attracts, develops and keeps competent people | Training plans, NICE work roles, succession for key control owners | [Awareness, training, education](../17-security-program-and-policy/04-people-security-and-workforce.md#23-awareness-vs-training-vs-education) |
| 5 | Control environment | People are held accountable for their control duties | Control ownership in job descriptions and objectives; consequences for bypassing | [Accountability vs responsibility](05-grc-vocabulary-and-registers.md#21-governance-terms) |
| 6 | Risk assessment | Objectives are specified clearly enough to identify risks | Security objectives tied to business goals and risk appetite | [Strategic alignment](../17-security-program-and-policy/01-building-a-cybersecurity-program.md#22-strategic-alignment-from-business-goal-to-control) |
| 7 | Risk assessment | Risks to the objectives are identified and analysed | Risk register with likelihood, impact, owner | [Risk concepts](../04-risk-management-and-iso27001/01-risk-concepts.md#24-the-risk-process); [AI risk](../../07-ai-governance/03-ai-risk-management.md#22-the-risk-workflow) |
| 8 | Risk assessment | Fraud risk is considered | SoD conflicts, privileged misuse, insider threat, payment fraud | [Segregation of duties](03-user-access-reviews-and-segregation-of-duties.md#24-segregation-of-duties); [insider threat](../17-security-program-and-policy/04-people-security-and-workforce.md#26-insider-threat-basics) |
| 9 | Risk assessment | Significant changes that could affect internal control are identified and assessed | New cloud platform, merger, new AI model or vendor, reorganisation | [Model approval lifecycle](../../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#21-lifecycle-governance-gates-from-idea-to-retirement); [policy change drivers](../17-security-program-and-policy/02-policy-hierarchy-and-writing-policy.md#26-the-policy-life-cycle-and-change-drivers) |
| 10 | Control activities | Control activities are selected and developed to reduce risks | A mix of preventive, detective and corrective controls, manual and automated | [Control types](05-grc-vocabulary-and-registers.md#26-control-types-in-full-and-the-corrective-control); [defense in depth](../03-security-foundations/07-defense-in-depth-and-control-testing.md) |
| 11 | Control activities | **General controls over technology** are selected and developed | ITGCs: access, change, operations, acquisition and development of systems | [ITGCs](02-audit-types-and-it-general-controls.md#24-the-it-general-controls); [Oracle controls](../11-database-security/02-oracle-security-controls.md) |
| 12 | Control activities | Controls are deployed through policies and procedures | Policy says what, procedure says how, the control owner runs it on time | [Policy hierarchy](../17-security-program-and-policy/02-policy-hierarchy-and-writing-policy.md#21-the-hierarchy) |
| 13 | Information and communication | Relevant, quality information is used | Complete, accurate populations; log sources you can trust | [Population first](03-user-access-reviews-and-segregation-of-duties.md#23-population-first-completeness-and-accuracy) |
| 14 | Information and communication | Internal control information is communicated internally | Reporting channels, escalation, whistleblowing, clear case notes | [Reporting channels](../18-incident-forensics-and-regulatory-compliance/01-incident-response-program-csirt-psirt.md#22-how-incidents-are-reported-design-the-channels); [executive summaries](../12-soft-skills/01-communication-and-executive-summaries.md) |
| 15 | Information and communication | The organisation communicates with external parties | Regulator and customer notifications, SOC 2 report to customers | [Breach notification](../18-incident-forensics-and-regulatory-compliance/03-breach-notification-across-jurisdictions.md) |
| 16 | Monitoring activities | Ongoing and/or separate evaluations check that controls are present and functioning | Continuous control monitoring, internal audit, control self-assessment | [Audit lifecycle](04-the-audit-lifecycle.md); [continuous compliance](../../08-ai-compliance/03-control-mapping-and-evidence.md#26-continuous-compliance) |
| 17 | Monitoring activities | Deficiencies are evaluated and communicated in time to those who must act | Five-part findings, ratings, owners, retests, escalation to the audit committee | [Writing a finding](04-the-audit-lifecycle.md#25-writing-a-finding-the-five-parts); [registers](05-grc-vocabulary-and-registers.md#27-risk-vs-issue-vs-incident-vs-event) |

Memory aid for the counts: control environment 5 (P1 to P5), risk assessment 4 (P6 to P9), control activities 3 (P10 to P12), information and communication 3 (P13 to P15), monitoring 2 (P16 and P17).

### 2.3 Points of focus, "present and functioning", and "operating together"

| Idea | What it means | Why it matters to you |
|---|---|---|
| **Points of focus** | Typical characteristics listed under each principle to help design and assess it | They are guidance, not a checklist. COSO does not require management to assess each one separately, and some may not fit your organisation (COSO FAQ, May 2013) |
| **Present** | The principle and its controls exist in the design | Close to "test of design" in [lesson 04](04-the-audit-lifecycle.md#22-test-of-design-vs-test-of-operating-effectiveness) |
| **Functioning** | They actually operate as designed | Close to "test of operating effectiveness" |
| **Operating together** | The five components work as one system: deficiencies across components, added up, do not amount to a **major deficiency** | A clean control activity cannot make up for an absent control environment (for example, executives who override controls) |
| **Relevant principles** | COSO presumes all 17 are relevant; only rare situations make one not relevant | "We don't do principle 8" needs a strong written reason |

Under SOX the severity scale is the PCAOB/SEC one (section 2.8), not COSO's "major deficiency"; the ideas line up, the words differ.

### 2.4 Principle 11 is where ITGCs live

COSO's principle 11 groups the technology controls that the rest of the system depends on. The points of focus cover, in our words: knowing which business processes depend on technology, controls over the technology infrastructure, security management (access), and controls over acquiring, developing and maintaining technology. That is the ITGC list from [lesson 02](02-audit-types-and-it-general-controls.md#24-the-it-general-controls):

| Principle 11 area | ITGC domain | Typical evidence |
|---|---|---|
| Dependency of processes on technology | Scoping: which systems matter to which objective | System inventory with process mapping |
| Technology infrastructure | Computer operations: backups, restores, job monitoring, patching | Backup and restore logs, scheduler reports, VM tool exports |
| Security management | Access to programs and data: provisioning, deprovisioning, UAR, privileged access | Directory and database exports, access tickets, review sign-offs |
| Acquisition, development, maintenance | Program change and development: change approval, testing, SDLC | Deploy log reconciled to tickets, test evidence, go-live approvals |

**COSO and AI.** COSO's 2026 publication *Achieving Effective Internal Control Over Generative AI* maps all five components and 17 principles to GenAI use. Under principle 11 it says to treat models and their configurations, fine-tuning artefacts, embeddings and RAG indexes as configuration items under access control, change management and SoD, with independent validation in CI/CD for AI changes, and to keep enough records (prompts, outputs, system messages, model version, parameters, plug-ins) to support investigations and audits. It deliberately does not repeat traditional ITGC guidance, which still applies. In this repo that maps to the agent controls and audit evidence in [07-ai-governance lesson 08](../../07-ai-governance/08-agent-controls-and-audit-evidence.md#23-the-control-set) and the model approval gates in [lesson 06](../../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#22-model-governance-approve-versions-not-names); how to audit the AI system itself (decision traces, reperformance, sampling AI decisions) is in [07-ai-governance lesson 09](../../07-ai-governance/09-auditing-ai-systems.md#24-the-decision-trace-and-data-lineage).

| COSO component | AI control example | Evidence an auditor would ask for |
|---|---|---|
| Control environment | Named owner for each AI system; AI acceptable use policy | AI register with owners; signed policy |
| Risk assessment | AI risk assessment before go-live, re-done on model change (principle 9) | Risk record per model version |
| Control activities | Prompt and model changes go through change management; human review proportionate to risk | Change tickets for prompt or model updates; review logs |
| Information and communication | Decision traces: input, retrieved context, tools, output, model version | Trace records for a sample of decisions |
| Monitoring | Drift and quality monitoring; periodic re-evaluation; AI incidents fed back | Eval results over time; incident register |

### 2.5 SOX 404 in brief

The US Sarbanes-Oxley Act of 2002 applies to companies that file reports with the SEC. Two sections matter most for security teams:

- **Section 302:** the CEO and CFO certify each quarterly and annual report, including that they are responsible for internal controls and have disclosed significant deficiencies and material weaknesses to the auditors.
- **Section 404(a):** management's annual report on **internal control over financial reporting (ICFR)**: it states management's responsibility, names the framework used (almost always COSO 2013), and gives management's assessment of effectiveness **as of the fiscal year end**. Management cannot call ICFR effective if a material weakness exists.
- **Section 404(b):** the external auditor's attestation on ICFR, performed as an integrated audit under **PCAOB AS 2201**. Required for accelerated and large accelerated filers.

Who is exempt from 404(b) (verify the current SEC rules before relying on this):

| Who | 404(a) management report | 404(b) auditor attestation | Source |
|---|---|---|---|
| Non-accelerated filers | Yes | No (permanent exemption since the Dodd-Frank Act, 2010) | SEC rules |
| Smaller reporting companies with annual revenue under US$100 million | Yes | No: the SEC's March 2020 amendments took them out of the accelerated filer definition (effective 27 April 2020) | SEC release 2020-58 |
| Emerging growth companies | Yes | No, while they keep EGC status (JOBS Act, 2012) | SEC rules |
| Newly public companies | Not in the first annual report (transition period) | Not in the first annual report | SEC rules |

**Watch this space.** In May 2026 the SEC proposed (release 33-11419, file S7-2026-18) to simplify filer status into large accelerated and non-accelerated filers, which commentators expect would remove 404(b) for many companies that have it today. When we checked, the SEC page still listed it as a **proposed** rule. Check its status before you quote it.

What AS 2201 asks of the auditor (paraphrased, paragraph numbers from the PCAOB page):

- Use the **same suitable framework** as management (.05).
- Work **top-down**: start at the financial statements and entity-level controls, then significant accounts and their assertions, then the controls that address them (.21 to .24). IT risk is part of that top-down work, not a separate exercise (.36).
- Do a **walkthrough** of each significant process (.37 to .38).
- Inquiry alone does not provide sufficient evidence that a control is effective (.50, note).
- The auditor may use the work of internal audit and others, depending on their competence and objectivity, and less so as risk rises (.16 to .19).
- One or more material weaknesses mean an **adverse opinion** on ICFR (.90).

### 2.6 SOC 2 in brief

- A **SOC 2 examination** is an attestation engagement performed by an independent CPA firm under the AICPA attestation standards. It reports on a **service organisation's** description of its system and on its controls relevant to one or more categories: **security, availability, processing integrity, confidentiality, privacy**.
- The criteria are the AICPA **2017 Trust Services Criteria (with revised points of focus, 2022)**. Security (the **common criteria**, CC1 to CC9) is always in scope. CC1 to CC5 follow COSO's five components and 17 principles; CC6 to CC9 add logical and physical access, system operations, change management and risk mitigation (verify in the AICPA criteria document).
- **Type 1** reports on the description and the suitability of control design **as of a date**. **Type 2** also reports on **operating effectiveness throughout a period** (often 6 to 12 months; the parties agree the period), with the auditor's tests and results, including **exceptions**.
- The report is meant for the service organisation's customers and others with enough knowledge to understand it, usually under NDA. **SOC 3** covers the same areas with much less detail and is a general-use report that can be shared freely. **SOC 1** is the one aimed at a customer's financial statement auditors (ICFR), which is why a SOX team usually asks a payroll or payments provider for a **SOC 1 Type 2**, not a SOC 2.
- Read three things in every SOC 2 before relying on it: the **period and scope** (which services, which locations, any **carved-out subservice organisations** such as the cloud provider), the **complementary user entity controls** (CUECs: what *you* must do, for example review your own users' access), and **section 4 exceptions** with management's responses. A **bridge letter** from the vendor covers the gap between the end of the report period and today; it is the vendor's statement, not the auditor's.
- **Coming change.** On 28 October 2026 the AICPA released an exposure draft of **2027 Trust Services Criteria**: consolidated and reworded criteria plus new considerations for AI governance, model monitoring, prompt manipulation, data poisoning, training data and automated decisions. Comments were due 15 January 2027; if adopted, it would apply to engagements starting on or after 31 December 2027, with early adoption allowed. It is a draft until the AICPA says otherwise.

### 2.7 SOC 2 is an attestation report, not a certification

You will hear "we are SOC 2 certified". The correct wording is "we have a SOC 2 Type 2 report for the period X to Y". There is no certificate and no pass mark: the CPA gives an **opinion** (unmodified, or modified, for example **qualified**, when exceptions mean a criterion was not met), and the reader decides whether the exceptions matter to them. ISO/IEC 27001, by contrast, is a **certification** of a management system by an accredited certification body ([module 04, lesson 03](../04-risk-management-and-iso27001/03-iso-27001-2022.md#26-certification-path)).

### 2.8 SOX 404 vs SOC 2 side by side

| | SOX 404 (ICFR) | SOC 2 |
|---|---|---|
| **Purpose** | Reliable external financial reporting | Assurance to customers about a service's security and the other chosen categories |
| **Authority** | US law (Sarbanes-Oxley s.404) and SEC rules; auditors follow PCAOB standards (AS 2201) | Voluntary; AICPA attestation standards and the Trust Services Criteria |
| **Who must do it** | Companies with SEC reporting obligations (404(b) only for accelerated and large accelerated filers) | Nobody by law; driven by customer contracts and sales |
| **Framework** | Usually COSO 2013 | Trust Services Criteria (CC1 to CC5 built on COSO's 17 principles) |
| **Scope** | Controls over significant accounts and disclosures, top-down; ITGCs over the systems that feed them | The system described by the service organisation (services, infrastructure, software, people, data, procedures) for the chosen categories |
| **Point in time vs period** | Management and auditor conclude **as of** fiscal year end, based on testing during the year plus roll-forward | Type 1 **as of** a date; Type 2 **throughout** a period |
| **Who tests** | Management (with internal audit or SOX team) for 404(a); the external auditor for 404(b), who may use others' work | The CPA firm; management does its own readiness work |
| **Severity words** | **Deficiency** (design or operation), **significant deficiency** (less than material but merits the audit committee's attention), **material weakness** (a reasonable possibility that a material misstatement is not prevented or detected on time) | **Exceptions** (deviations found in testing), each with management's response; a modified opinion if a criterion is not met |
| **Output** | Management's report and the auditor's opinion in the annual report (10-K): public | SOC 2 report shared with customers under NDA; SOC 3 for the public |
| **Main readers** | Investors, audit committee, regulators | Customers' security, risk and procurement teams |

**Where they overlap.** The ITGC domains are the same: **access** (provisioning, deprovisioning, reviews, privileged access), **change** (approval, testing, segregation of developer and deployer) and **operations** (backups, job monitoring, incident handling). A Kestrel-style company that is both a US-listed group's subsidiary and a SaaS provider may run one quarterly access review that serves both.

**When evidence can be reused.** Ask four questions before you hand one test to two audits:

1. **Same control on the same system?** A SOC 2 test of the SaaS platform's change control does not cover the ERP that feeds the general ledger.
2. **Same period?** A SOC 2 period ending in September does not reach a December year end without roll-forward work or a bridge.
3. **Same attributes tested?** SOX may need precision the SOC 2 test did not check (for example, that the reviewer looked at financially significant roles).
4. **Can the other auditor rely on the tester?** The SOX auditor judges the competence and objectivity of whoever did the work (AS 2201 .16 to .19). A control owner testing their own control will not be relied on.

### 2.9 India: internal financial controls (IFC)

India has its own version for companies under the Companies Act 2013 (verify the current text on India Code or the MCA site):

- **Directors' responsibility statement** (section 134(5)(e)): for **listed** companies, the directors state that they laid down internal financial controls and that these are adequate and operating effectively. The Act defines IFC broadly: orderly and efficient conduct of business, adherence to policies, safeguarding assets, preventing and detecting fraud and errors, accurate and complete records, and timely financial information.
- **Statutory auditor's report** (section 143(3)(i)): the auditor reports whether the company has adequate IFC **with reference to financial statements** and whether they operate effectively. ICAI's *Guidance Note on Audit of Internal Financial Controls over Financial Reporting* explains how; in practice many companies use COSO 2013 as the framework.
- **Audit committee** (section 177): evaluates internal financial controls and risk management systems.
- **Exemptions:** an MCA notification of June 2017 relieved some private companies (by size, borrowings and filing record) from the auditor's IFC reporting. Check the current thresholds before you use them.
- SEBI's listing rules add CEO/CFO certification for listed companies (check the current regulation).

ITGC testing for an IFC audit looks very similar to SOX ITGC testing. An Indian company with a US parent may face both.

### 2.10 Sufficient appropriate audit evidence

**Sufficiency** is about quantity: is there enough to support the conclusion? **Appropriateness** is about quality: is it **relevant** (does it test the actual objective, in the right period, at the right level of detail?) and **reliable** (can you trust where it came from?). More of a weak kind does not make up for poor quality (PCAOB AS 1105 .04 to .06, paraphrased).

**The procedures.** AS 1105 lists them; here they are with a security example of each.

| Procedure | What the auditor does | Security example | On its own? |
|---|---|---|---|
| **Inquiry** | Asks knowledgeable people | "How do you remove leavers?" | Never enough |
| **Observation** | Watches a process being done | Watches the CAB approve three changes | One moment only; people behave better when watched |
| **Inspection** | Examines records or documents | Reads approved change tickets; reads signed review sheets | Depends on the record's source |
| **Confirmation** | Gets a direct written reply from a third party | The cloud provider's or bank's direct confirmation | Strong, external |
| **Recalculation** | Checks the arithmetic | Recomputes patch age against the SLA from raw dates | Strong for what it covers |
| **Reperformance** | Runs the control again independently | Re-runs the leaver-vs-account match and gets the same result | Strongest for controls |
| **Analytical procedures** | Compares data with expectations, trends and ratios | Number of admin accounts per quarter; sudden drop in log volume | Points to where to look; does not show a control ran |

**Why inquiry alone is never enough.** People describe how a process is meant to work, not how it ran last March, and they have an interest in the answer. Both AS 1105 (.17, note) and AS 2201 (.50, note) say inquiry alone is not sufficient. Use inquiry to understand and to plan, then **corroborate** with inspection, observation or reperformance.

**The reliability ladder** (generalisations from AS 1105 .08, in our words; each has exceptions):

| More reliable | Less reliable | Why |
|---|---|---|
| From an independent external source | Produced inside the company | The company could shape its own records |
| System-generated under effective ITGCs | Typed or edited by hand | Controls over the system protect the data; a spreadsheet has none |
| Obtained directly by the auditor | Passed on by the auditee | Fewer hands, fewer chances to filter |
| Original | Copy, scan, cropped screenshot | Copies hide edits and context |
| Recorded at the time | Reconstructed later | Memory and motive change things |

**Information produced by the entity (IPE).** When the evidence is a report the company produced (a user list, a deploy log, a patch export), the auditor must check it is **complete and accurate** (or test the controls over it) and precise enough for the purpose (AS 1105 .10). In practice: keep the query or report name, who ran it and when; reconcile the row count to the system's own count; trace a few rows from the report to the system and a few from the system to the report. [Lesson 03, section 2.3](03-user-access-reviews-and-segregation-of-duties.md#23-population-first-completeness-and-accuracy) shows this for a UAR.

**Sample sizes by control frequency.** Use the table in [lesson 04, section 2.3](04-the-audit-lifecycle.md#23-sampling) (annual 1, quarterly 2, monthly 2, weekly 5, daily 20, many times a day 25; event-driven by population). That table is **common practice and varies by firm**: the real numbers come from your firm's or regulator's methodology. An automated control can be tested with one instance only when the ITGCs over its system are effective.

**Red flags in an evidence pack:**

- Only statements: "we always do this", an e-mail from the owner, an AI-written summary with no link to its source.
- Screenshots with no date, no system name, cropped edges, or dates that do not match the request.
- A spreadsheet "export" with no query, no run time and no row count you can reconcile.
- Evidence dated outside the audit period, or a report that covers only part of it (a 30-day log for a six-month period is a **scope limitation**, report it).
- A review signed by the person whose work was reviewed, or with no reviewer at all.
- All samples chosen by the auditee, or a sample with no recorded seed.
- Sign-offs all on the same day for a quarter's worth of reviews, or approvals seconds apart (rubber-stamping, see [lesson 03](03-user-access-reviews-and-segregation-of-duties.md)).
- A SOC 2 offered as evidence for a control it does not cover, for a different service, or for a period that ended a year ago.

**Checking an evidence pack an AI, a vendor or a colleague built.** Treat each item as a claim. For every control: (1) find at least one record the control itself produced, not a description of it; (2) check the date range against the audit period; (3) for each report, look for the completeness and accuracy check; (4) for review controls, check the reviewer's name, date and independence; (5) recount the sample against the frequency table and re-draw it from the seed; (6) open the source document behind every summary and compare. An AI summary of a vendor's SOC 2 that says "clean" is worth nothing until you have read section 4 yourself.

---

## 3. Hands-on: grade an evidence pack

The fixture is an evidence pack for twelve controls that a fictional control owner, helped by an AI assistant, handed to internal audit at Kestrel Payments. Each control shows one common problem. The script grades evidence quality only; whether the control *worked* is the ITGC test's job ([lesson 02](02-audit-types-and-it-general-controls.md#3-hands-on-test-the-itgcs)).

```bash
.venv/Scripts/python cybersecurity-track/19-grc-and-audit/lab/evidence_grader.py
```

Real output (the grade table and the first lines of the "what to ask for" list):

```text
IA-2026-H2-EVID  period 2026-07-01 to 2026-12-15  as of 2026-12-20
control  grade         frequency   pop items  best    flags
AC-01    INSUFFICIENT  quarterly     2 1/1    none    INQUIRY_ONLY
AC-02    WEAK          as_needed    14 2/2    weak    NO_TIMESTAMP, NO_SOURCE
CHG-01   SUFFICIENT    as_needed    30 2/2    strong  -
BKP-02   INSUFFICIENT  quarterly     2 0/1    none    OUTSIDE_PERIOD, NO_EVIDENCE_IN_PERIOD
LOG-01   WEAK          daily       168 1/1    medium  SAMPLE_TOO_SMALL
CHG-03   INSUFFICIENT  as_needed     3 1/1    medium  SOD_SELF_REVIEW
AC-03    SUFFICIENT    automated     1 1/1    strong  -
VND-01   INSUFFICIENT  annual        1 1/1    none    AI_SUMMARY_UNSUPPORTED
PAT-01   WEAK          as_needed    10 1/1    weak    IPE_NOT_TESTED
AC-04    INSUFFICIENT  quarterly     2 1/1    medium  MISSING_REVIEWER
CHG-05   WEAK          weekly       24 1/1    weak    POINT_IN_TIME
BKP-01   WEAK          daily       168 1/1    strong  PARTIAL_COVERAGE

what to ask for:
  AC-01   INQUIRY_ONLY               -     only inquiry; it must be corroborated by inspection, observation or reperformance
                                           -> ask for the record the control produces (signed review, ticket, system export); a statement is not evidence
  AC-02   NO_TIMESTAMP               E-02  screenshot shows no date or time
                                           -> ask for a version that shows the date and time it was taken, or better, a system export
```

and the last line:

```text
summary: {'SUFFICIENT': 2, 'WEAK': 5, 'INSUFFICIENT': 5}
```

### How to read it

- **AC-01**: one statement from the DBA lead. Inquiry only, so INSUFFICIENT, however senior the person.
- **AC-02**: a cropped screenshot plus a statement. Adding inquiry to a weak screenshot does not make it strong; the grader asks for a dated system export instead.
- **CHG-01** is the model: a pipeline deploy log whose row count was reconciled to the pipeline's own counter (IPE tested), plus a seeded sample of five approved tickets with performer and reviewer named. SUFFICIENT.
- **BKP-02**: the only restore test record is from May, before the period. Nothing counts, so INSUFFICIENT.
- **LOG-01**: five daily review sheets for a daily control. The rule-of-thumb size is 20.
- **CHG-03**: the post-implementation reviews were "reviewed" by the person who made the changes. Segregation of duties fails; the evidence does not show an independent review happened.
- **AC-03**: one export of an automated conditional access policy is enough *because* the fixture says the ITGCs over the directory were effective. Turn that off and it becomes WEAK (the tests prove it).
- **VND-01**: an AI summary saying the processor's SOC 2 is "clean", with no link to the report. Treated like inquiry. Even with a link, it stays INSUFFICIENT until the report itself is in the pack.
- **PAT-01**: a real system export, but nobody compared its host list with the CMDB, so completeness is unknown.
- **AC-04**: certification sheets with no reviewer sign-off on a review control.
- **CHG-05**: the auditor watched one CAB meeting. One moment does not cover 24 weeks.
- **BKP-01**: a strong report, but the backup tool keeps 30 days, so most of the period is a scope limitation (the same problem as BKP-01 in [lesson 02](02-audit-types-and-it-general-controls.md#how-to-read-it)).

### Do it by hand

Pick one control you own at work (or in a home lab) and build its evidence the way CHG-01 is built: (1) run the export with a read-only account and save the exact query and run time; (2) write down the system's own count and reconcile; (3) draw a sample with a recorded seed and the size from the frequency table; (4) attach the performer and reviewer for each sampled item, with dates; (5) hash the files (lesson 03's evidence pack). Then grade it with the six checks at the end of section 2.10.

### Break it yourself (predict first, then run)

1. In a copy of `evidence_pack.json`, change E-06's `date` to `2026-09-30`. What is BKP-02's grade now, and why is it not SUFFICIENT? (Hint: population 2.)
2. Give E-07 a sample `size` of 20. What happens to LOG-01? Then delete its `seed`.
3. Set E-08's `reviewer` to `sanjay.bose`. Which control moves, and to what?
4. Add a `"links": ["E-11"]` to E-10. Does VND-01 change grade? Read `test_ai_summary_does_not_become_evidence_just_by_adding_links` to see why.
5. Run the tests: `.venv/Scripts/python -m pytest cybersecurity-track/19-grc-and-audit -p no:cacheprovider -k evidence`.

---

## 4. Real-world scenarios

**1. "The US parent's SOX team wants Q4 ITGC evidence by Friday."** You work for the Indian subsidiary of a fictional US-listed group. The SOX team lists four controls on the ERP and its Oracle database. *Do:* confirm which systems are in scope and the as-of date; give system exports with the query and run time, not screenshots; reconcile counts; name a reviewer for each review control who is not the performer; flag any log retention gap now as a scope limitation rather than letting the auditor find it. If your team also has a SOC 2 for a different product, say so but do not offer it as evidence for the ERP.

**2. "The vendor says they are SOC 2 certified."** A procurement colleague forwards a vendor's ISO/IEC 27001 certificate, a SOC 3 and a bridge letter, and the vendor's sales team says "SOC 2 certified". *Do:* ask for the SOC 2 Type 2 report under NDA; check the period, scope and carved-out subservice organisations; list the CUECs your team must operate; read section 4 for exceptions and management responses; note the opinion. The certificate covers the management system's scope, not the controls' operation over a period; the SOC 3 lacks the detail; the bridge letter is the vendor's own statement.

**3. "The AI skill built the evidence pack."** Your manager's agent pulled evidence for twelve controls from Jira, the SIEM and SharePoint and wrote a one-page summary saying all controls are "evidenced". *Do:* run the six checks from section 2.10 on each control, or a script like the lab's; you will usually find statements in place of records, missing reviewers and items outside the period. Write down what the AI got wrong so the prompt or skill can be fixed, and never forward its summary to the auditor as evidence.

---

## 5. Common mistakes

- Saying "SOC 2 certified" or "SOX certified". SOC 2 is an attestation report; SOX 404 is a management assessment plus, for some filers, an auditor's opinion.
- Sending a SOC 2 to a SOX auditor who needs a SOC 1, or for a service the report does not cover.
- Treating COSO's points of focus as a mandatory checklist, or ignoring the control environment because "we only do ITGCs".
- Accepting a report without checking its completeness and accuracy.
- Letting the person who did the work sign as reviewer.
- Calling every deficiency a material weakness, or calling a material weakness "an observation". Use the agreed scale.
- Reusing evidence across audits without checking system, period, attributes and tester independence.
- Quoting the 2026 SEC filer-status proposal or the 2027 TSC draft as if they were final.

---

## 6. Interview questions

<details><summary><b>Q1. Name the five COSO components and how many principles sit under each.</b></summary>Control environment (5), risk assessment (4), control activities (3), information and communication (3), monitoring activities (2): 17 principles in total.</details>

<details><summary><b>Q2. What does "present and functioning" mean?</b></summary>Present means the principle and its controls exist in the design; functioning means they actually operate as designed. COSO also requires the five components to operate together, so that deficiencies added up across components do not make a major deficiency.</details>

<details><summary><b>Q3. Which COSO principle covers ITGCs?</b></summary>Principle 11: the organisation selects and develops general control activities over technology. It covers the technology infrastructure, security management (access) and acquisition, development and maintenance of technology. COSO's 2026 GenAI guidance applies the same principle to models, prompts and RAG indexes.</details>

<details><summary><b>Q4. What is the difference between SOX 404(a) and 404(b)?</b></summary>404(a) is management's annual assessment of internal control over financial reporting. 404(b) is the external auditor's attestation on it under PCAOB AS 2201, required for accelerated and large accelerated filers. Non-accelerated filers, emerging growth companies and newly public companies in their first annual report do not need 404(b) under the current rules.</details>

<details><summary><b>Q5. Deficiency, significant deficiency, material weakness: what is the difference?</b></summary>A deficiency means a control is missing, badly designed or not operating as designed. A significant deficiency is less severe than a material weakness but important enough to merit the audit committee's attention. A material weakness is a deficiency, or combination, with a reasonable possibility that a material misstatement will not be prevented or detected on time. A material weakness means ICFR is not effective and leads to an adverse auditor opinion.</details>

<details><summary><b>Q6. SOC 2 Type 1 vs Type 2?</b></summary>Type 1 reports on the system description and the design of controls as of a date. Type 2 also reports on operating effectiveness throughout a period, with the auditor's tests and any exceptions. Vendor risk teams want Type 2.</details>

<details><summary><b>Q7. Is SOC 2 a certification?</b></summary>No. It is an attestation report by an independent CPA firm, with an opinion, against the AICPA Trust Services Criteria. ISO/IEC 27001 is a certification of a management system by an accredited certification body.</details>

<details><summary><b>Q8. Your company has a SOC 2. Can the SOX auditor use it?</b></summary>Only where it covers the same control on the same system, for an overlapping period, testing the attributes SOX needs, and the SOX auditor accepts the tester's competence and objectivity. For a service that affects financial reporting, the auditor usually wants a SOC 1 Type 2 instead.</details>

<details><summary><b>Q9. Why is inquiry alone never enough?</b></summary>People describe the designed process, not what actually happened, and they have an interest in the answer. PCAOB standards say inquiry alone is not sufficient evidence that a control works. Corroborate it with inspection, observation, reperformance or system data.</details>

<details><summary><b>Q10. What is IPE and how do you test it?</b></summary>Information produced by the entity: reports and extracts the auditee gives you. Check completeness and accuracy: keep the query and run time, reconcile the row count to the source system, and trace rows in both directions. A perfect test of an incomplete list proves nothing.</details>

<details><summary><b>Q11. What makes evidence more reliable?</b></summary>An independent external source, system generation under effective ITGCs, obtained directly by the auditor, original rather than copy, and recorded at the time rather than reconstructed. These are generalisations; a forged external letter is not reliable.</details>

<details><summary><b>Q12. What is India's equivalent of SOX 404?</b></summary>Internal financial controls under the Companies Act 2013: the directors of listed companies state that IFC are adequate and operating effectively (section 134(5)(e)), the statutory auditor reports on IFC with reference to financial statements (section 143(3)(i)), and the audit committee evaluates them (section 177). ICAI publishes the guidance note auditors follow.</details>

<details><summary><b>Q13. An AI assistant says all twelve controls are evidenced. What do you do?</b></summary>Treat the summary as a claim. For each control, find a record the control produced, check dates against the period, check report completeness, reviewer independence and sample size, and open the source behind every summary. Fix the skill's prompt for what it got wrong; never send its summary to the auditor as evidence.</details>

---

## 7. Checklist

- [ ] I can list the five COSO components and the 17 principles in my own words, with one security example each.
- [ ] I can explain points of focus, present and functioning, and operating together.
- [ ] I can map principle 11 to the four ITGC domains and to two AI controls.
- [ ] I can compare SOX 404 and SOC 2 on authority, scope, timing, severity words and readers.
- [ ] I can say when evidence from one audit can be reused in the other.
- [ ] I can explain India's IFC provisions and where to verify them.
- [ ] I graded the lab's twelve controls and can explain every flag.
- [ ] I built evidence for one real control the way CHG-01 is built.

---

## 8. References

- COSO, *Internal Control: Integrated Framework* (2013), its executive summary and *Frequently Asked Questions* (May 2013): https://www.coso.org/
- COSO, *Achieving Effective Internal Control Over Generative AI* (2026): https://www.coso.org/internal-control
- PCAOB AS 2201, *An Audit of Internal Control Over Financial Reporting That Is Integrated with An Audit of Financial Statements*: https://pcaobus.org/oversight/standards/auditing-standards/details/AS2201
- PCAOB AS 1105, *Audit Evidence*: https://pcaobus.org/oversight/standards/auditing-standards/details/AS1105 · AS 2315, *Audit Sampling*
- SEC, press release 2020-58 (accelerated filer definitions): https://www.sec.gov/newsroom/press-releases/2020-58 · proposed rule S7-2026-18 (filer status, May 2026): https://www.sec.gov/rules-regulations/2026/05/s7-2026-18
- AICPA, SOC 2 guide and the 2017 Trust Services Criteria (revised points of focus, 2022); exposure draft of the 2027 Trust Services Criteria (28 October 2026): https://www.aicpa-cima.com/
- Companies Act 2013, sections 134(5)(e), 143(3)(i) and 177 (India Code and the Ministry of Corporate Affairs publish the current text); ICAI, *Guidance Note on Audit of Internal Financial Controls over Financial Reporting*: https://www.icai.org/ (verify current edition)
- ISACA, *CISA Review Manual*: https://www.isaca.org/

---

Previous: [05. GRC vocabulary and registers](05-grc-vocabulary-and-registers.md) · [Module home](README.md) · Next: [07. AI-assisted GRC](07-ai-assisted-grc.md)
