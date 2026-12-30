# 01. Building a cybersecurity program

> **Module:** 17 · Security Program and Policy · **Time:** ~4 hours
> **You will:** tell governance from management, link security objectives to business goals, name who authorises policy, choose between central and distributed governance, write a one-page program charter, pick metrics that drive decisions, and anchor all of it in the NIST CSF 2.0 Govern function.
> **Certification map:** CISSP Domain 1 (security and risk management); Security+ (governance, policies, roles); ISO/IEC 27001:2022 clauses 4, 5, 6.2 and 9; NIST CSF 2.0 GV; NIST IR 8596 Cyber AI Profile (draft).
> **Lab:** the whole [`lab/`](lab/) produces the numbers that feed the program metrics in section 2.7.

---

## In one minute

- A **program** is the long-running system that makes security happen: people, decisions, documents, money and measurement. Tools and projects live inside it.
- **Governance** decides direction, risk appetite and accountability. **Management** plans and runs the work inside those limits. Mixing them is how a CISO ends up approving their own exceptions.
- Every security objective should trace to a business goal or an obligation (law, regulator, contract). If it traces to neither, ask why you are funding it.
- Policy is **authorised** by the people who can accept risk for the organisation (board or executive committee), **owned** by the CISO, and **followed** by everyone.
- NIST CSF 2.0 put **Govern** at the centre for this reason. Its six categories are a ready-made checklist for a program.
- A program without metrics is a set of opinions. Measure a few things that lead to a decision.

---

## 1. Why it matters in a SOC / cloud-security job

You will spend most of your time inside someone else's program. Knowing how it is built helps you every week:

- **Escalation:** you know who can accept a risk at 2 a.m. and who cannot (see the decision rights in [module 14, lesson 02](../14-defending-against-ai-driven-attacks/02-leadership-decisions-before-the-incident.md)).
- **Audits:** when an auditor asks "which policy requires this alert?", you can point to the chain policy → standard → procedure (lesson 02).
- **Career:** senior SOC, cloud-security lead and AI-security roles are all asked to "write the standard", "propose the metric" or "brief the steering committee". This lesson is that toolkit.

As a former DBA you already know the pattern. The data owner decides who may see salary data (governance); the DBA grants the role and keeps the audit trail (management). A security program is the same split, applied to everything.

---

## 2. Understand it

### 2.1 Governance vs management

| | Governance | Management |
|---|---|---|
| Question | Are we doing the right things, within our appetite? | Are we doing things right, on time and on budget? |
| Who | Board, risk committee, executive committee | CISO, security managers, IT and cloud teams |
| Outputs | Risk appetite, policy approval, priorities, funding, oversight reports | Standards, procedures, projects, controls, operations, metrics |
| Horizon | Years | Weeks to quarters |
| DBA analogy | The data owner decides who may read payroll | The DBA creates the role, grants it and reviews the audit log |
| Failure mode | No one sets the appetite, so every risk becomes a debate | Strategy on paper, nothing changes on the servers |

ISO/IEC 27001 puts the governance duties in clause 5 (leadership: policy, roles, commitment) and the management duties in clauses 6 to 10 (planning, support, operation, evaluation, improvement). See [module 04, lesson 03](../04-risk-management-and-iso27001/03-iso-27001-2022.md#22-the-clauses-410).

### 2.2 Strategic alignment: from business goal to control

Alignment means the security plan reads like a supporting chapter of the business plan, not a separate wish list. Work top-down:

| Business goal or obligation (fictional bank) | Security objective | Example controls and projects | Metric |
|---|---|---|---|
| Launch UPI-based merchant payments in 2027 | Payments platform meets regulator and card-scheme rules before go-live | Threat model, PCI DSS v4.0.1 scoping, pen test, fraud monitoring | Go-live with zero open critical findings |
| Move 60% of workloads to cloud by 2028 | Cloud estate is governed from day one | Landing zone guardrails, CSPM, cloud IR runbooks ([module 10](../10-cloud-security/)) | % accounts in the landing zone; CSPM critical findings age |
| Comply with CERT-In Directions and the DPDP Act | Detect, report and evidence incidents on time | 180-day log retention in India, NTP sync, 6-hour reporting playbook, breach-notice workflow | Reporting drills inside the deadline |
| Use GenAI for customer service | AI is used inside agreed data limits | AI inventory, AI AUP, prompt DLP ([07-ai-governance](../../07-ai-governance/)) | Shadow-AI events per month; % AI systems with an owner |
| Keep customer trust | Fewer, smaller, faster-handled incidents | Phishing-resistant MFA, EDR, tested restores | Time to contain; restore test pass rate |

Sources of obligation in India that a program normally lists (verify the current text at source): the IT Act 2000 and the **CERT-In Directions of 28 April 2022** (report specified incidents within 6 hours, keep ICT logs for 180 days in India, sync clocks to NIC/NPL NTP), the **DPDP Act 2023 with the DPDP Rules notified in November 2025** (phased in to about May 2027), and sector rules: **RBI** (the 2016 cyber security framework for banks asks for a board-approved cyber security policy separate from the IT policy; the 2023 IT governance master direction), **SEBI CSCRF** (August 2024, phased) and **IRDAI** information and cyber security guidelines (2023). Privacy detail is in [08-ai-compliance lesson 02](../../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md) and the CERT-In audit view in [lesson 06](../../08-ai-compliance/06-cert-in-ai-security-audit.md).

### 2.3 Who authorises policy, and who does what

| Role | Responsibility in the program | Typical artefact they sign |
|---|---|---|
| **Board** (or its risk committee) | Sets risk appetite, approves the top-level policy and program charter, receives oversight reports | Board minutes approving the security policy |
| **Executive / risk committee** | Approves topic policies, resolves trade-offs between business units, accepts high risks | Policy approval record; risk acceptance |
| **CISO** | Owns the program and the policy library, proposes priorities and budget, reports status and risk | Program charter, standards, metrics report |
| **Security steering committee** | Cross-functional forum (IT, HR, legal, risk, business) that reviews drafts, exceptions and metrics | Meeting notes, exception decisions |
| **Data and system owners** | Classify their assets, approve access, accept residual risk for their systems | Classification, access approvals |
| **Custodians** (IT, cloud, DBA teams) | Run the controls the owner chose | Change records, backups, audit logs |
| **All staff and contractors** | Follow policy, complete training, report issues | AUP acknowledgement |
| **Internal audit** | Independent assurance that the program works | Audit report |

A useful sanity check is the **three lines model** (IIA): first line runs the business and owns risk, second line (security, risk, compliance) sets the frame and challenges, third line (internal audit) gives independent assurance. A CISO who also signs their own audit is breaking that separation.

**Rule:** the person who approves a policy must have the authority to accept the risk of *not* following it. That is why "approved by: IT Department" is a finding in the lab (lesson 02).

### 2.4 Central vs distributed governance

| Model | How it works | Good when | Watch out for |
|---|---|---|---|
| **Central** | One security team writes all policy and runs most controls | Small or single-regulator organisations | Bottleneck; business units see security as outsiders |
| **Distributed (federated)** | A central team sets policy and minimum standards; business units have their own security leads (often called BISOs) who adapt and run them locally | Large groups, several regulators, acquisitions, several countries | Drift between units; local exceptions become the norm |
| **Hybrid** | Central for identity, SOC, policy and crypto; local for applications and business processes | Most mid-to-large firms | Needs a clear RACI and a shared metrics set |

Whichever you choose, write down: which decisions are central (policy, risk appetite, identity platform), which are local (local procedures, application risk), and how a unit asks for an exception. The guardrails handbook has a worked RACI for AI controls in [guardrails 09](../../guardrails/09-roles-raci-and-operating-model.md).

### 2.5 The program charter

A charter is the program's "constitution": one or two pages, approved by the board or executive committee. Without it, the CISO's authority is whatever people agree to on the day.

| Section | What to write (in your own words) |
|---|---|
| Mission | One sentence that a non-technical director understands |
| Scope | Entities, countries, IT, OT, cloud, AI systems, third parties |
| Authority | The CISO may set standards, require evidence, stop a go-live that breaks policy, and escalate |
| Reporting line and independence | Who the CISO reports to; direct access to the board or risk committee |
| Governance bodies | Steering committee membership, frequency, quorum |
| Framework | NIST CSF 2.0 as the structure; ISO/IEC 27001 for the management system; sector rules listed |
| Funding | How the budget is set and reviewed |
| Measurement | The 6 to 10 metrics reported (section 2.7) and to whom |
| Review | Charter reviewed every year or after a major change |

### 2.6 NIST CSF 2.0 Govern: the backbone

CSF 2.0 (February 2024) added **Govern (GV)** and placed it around the other five functions. Its six categories map directly to the pieces of a program:

| GV category | Meaning | Program artefact (this module) |
|---|---|---|
| **GV.OC** Organizational Context | Mission, stakeholders, legal and regulatory duties are understood | Alignment table (2.2), obligations register |
| **GV.RM** Risk Management Strategy | Appetite, tolerance, risk methods agreed | Risk appetite statement ([module 04](../04-risk-management-and-iso27001/01-risk-concepts.md)) |
| **GV.RR** Roles, Responsibilities, and Authorities | Who is accountable, resourced and trained | Role table (2.3), charter (2.5), people security (lesson 04) |
| **GV.PO** Policy | Policy is set, communicated, enforced and reviewed | Policy library and lint (lesson 02) |
| **GV.OV** Oversight | Results are reviewed and the strategy adjusted | Metrics report (2.7), management review |
| **GV.SC** Cybersecurity Supply Chain Risk Management | Supplier risk is managed across the life cycle | Third-party risk ([module 04, lesson 04](../04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md)); SBOM links in lesson 06 |

Profiles and tiers (how to describe "current" and "target" state) are covered in [module 04, lesson 02](../04-risk-management-and-iso27001/02-nist-csf-2.md#23-profiles).

### 2.7 Metrics that lead to decisions

A good metric has an owner, a target, a trend and a decision attached ("if it goes red, we do X"). Separate **KPIs** (is the program doing its work?) from **KRIs** (is risk moving towards the appetite line?).

| Metric | Type | Source in this module | Example target | Decision if red |
|---|---|---|---|---|
| Policies past review date | KPI | Lab (a) PL-07 | 0 | Owner escalated to steering committee |
| Leaver access removed inside SLA | KRI | Lab (c) JML-01 | 100% privileged same day | HR-IAM process fix; audit sample |
| Movers with old-role privileges after 30 days | KRI | Lab (c) JML-02 | 0 privileged | Quarterly access recertification |
| Handling violations by class | KRI | Lab (b) | No Restricted violations | DLP rule change; targeted training |
| Phishing **report** rate | KPI | Awareness program (lesson 04) | Over 60% and rising | Change training content |
| Long-lived data on quantum-vulnerable key exchange | KRI | Lab (d) Wave 1 count | Falling each quarter | Fund the PQC wave |
| Open exceptions past expiry | KRI | Exception register | 0 | Revoke or re-approve |
| Time to contain (high severity) | KPI | SOC case data ([module 14](../14-defending-against-ai-driven-attacks/05-board-oversight-of-ai-driven-cyber-risk.md)) | Under 60 minutes | Pre-approved actions review |

Avoid vanity metrics ("we blocked 4 million attacks"). They do not lead to any decision.

### 2.8 Evaluating the program

- **Internal audit** tests whether controls in the policy actually run (sample-based).
- **Independent assessment** (external audit, ISO certification, regulator inspection) adds credibility.
- **Maturity scoring** (CSF tiers, or a simple 0 to 5 scale per GV category) shows direction year to year. Score honestly; a maturity jump with no evidence is a finding.
- **Management review** (ISO 27001 clause 9.3) is where results become decisions. Write the decisions down.

### 2.9 The NIST Cyber AI Profile: CSF 2.0 for AI

If your program already speaks CSF 2.0, you do not need a second framework for AI. NIST is writing a **Community Profile** that says how CSF 2.0 outcomes change when AI is involved: **NIST IR 8596, *Cybersecurity Framework Profile for Artificial Intelligence (Cyber AI Profile)***. Status on csrc.nist.gov in December 2026: **initial preliminary draft** of 16 December 2025, comments closed 30 January 2026; NIST's next step is an initial public draft (not yet published at the time of writing). Cite it as a draft.

It looks at AI from three sides, called focus areas:

| Focus area | Plain meaning | Who in your team cares |
|---|---|---|
| **Secure** (securing AI system components) | AI is a new asset class in the estate: models, prompts, agents, vector stores, AI APIs, AI-BOMs | Cloud security, AppSec, data owners |
| **Defend** (conducting AI-enabled cyber defence) | Using AI inside the SOC and security tools, and managing the risks of doing so | SOC, detection engineering |
| **Thwart** (thwarting AI-enabled cyber attacks) | Attackers using AI: phishing at scale, deepfakes, faster exploitation, malware that calls models | SOC, fraud, awareness, IR |

It is organised by the CSF 2.0 Functions, Categories and Subcategories, so it plugs into the same current/target profile you build for the rest of the program ([module 04, lesson 02](../04-risk-management-and-iso27001/02-nist-csf-2.md#23-profiles)). Our own short version, by function, with where this repo teaches each concern:

| CSF 2.0 function | AI concern for a SOC / cloud learner | Where to learn and practise it |
|---|---|---|
| **Govern (GV)** | AI inventory and owners; AI acceptable use and approved tools; AI risk appetite; AI suppliers in GV.SC | [07-ai-governance lessons 01–03](../../07-ai-governance/), [approved AI tools egress policy](../../07-ai-governance/README.md#approved-ai-tools-allow-redirect-or-block) |
| **Identify (ID)** | Find shadow AI and AI features inside SaaS; AI-BOM for models and datasets; AI threat modelling | [AI register](../../07-ai-governance/01-ai-inventory-and-system-register.md), [06-ai-devsecops CI/CD (AI-BOM)](../../06-ai-devsecops/cicd/README.md), [AI threat modelling](../../01-ai-security-fundamentals/03-ai-threat-modeling.md) |
| **Protect (PR)** | Least privilege for agents and AI service identities; prompt-injection defences; guardrails; an AI gateway; data rules for prompts | [Agent permissions](../../05-agent-security/permissions/README.md), [prompt injection](../../02-llm-security/prompt-injection/README.md), [guardrails](../../guardrails/), [secure AI gateway](../../09-enterprise-architecture/06-secure-llm-ai-gateway.md) |
| **Detect (DE)** | Log prompts, tool calls and agent actions; detect AI-enabled attacks; watch the AI tools you run in the SOC | [Agent monitoring and response](../../05-agent-security/monitoring-and-response/README.md), [detection engineering with AI](../15-ai-for-security-operations/04-detection-engineering-with-ai.md), [module 14](../14-defending-against-ai-driven-attacks/) |
| **Respond (RS)** | AI incidents (model misbehaviour, leaked prompts, rogue agent actions); containment at machine speed; guarded SOC agents | [AI incidents](../../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md), [containment at AI speed](../14-defending-against-ai-driven-attacks/04-containment-and-recovery-at-ai-speed.md), [guarded SOC agent](../15-ai-for-security-operations/07-building-a-guarded-soc-agent.md) |
| **Recover (RC)** | Roll back to an approved model or prompt version; revoke and re-issue AI keys; restore poisoned data stores from trusted snapshots | [Model approval and rollback](../../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md), [containment and recovery](../14-defending-against-ai-driven-attacks/04-containment-and-recovery-at-ai-speed.md) |

**How to use it in the program:** add "AI" rows to your current and target profiles (for example "GV.OC: AI uses and obligations listed", "DE.CM: agent tool calls logged centrally"), score them like any other subcategory, and report them in the same metrics pack (2.7). The control-level companion for organizations on NIST SP 800-53 is the AI overlay series (NIST IR 8605 drafts), covered in [08-ai-compliance lesson 03](../../08-ai-compliance/03-control-mapping-and-evidence.md#28-nist-sp-800-53-control-overlays-for-ai-cosais-now-cosis).

### 2.10 Compliance areas beyond security: AML/CTF and anti-bribery

Security+ SY0-801 objective 5.4 lists anti-money laundering (AML), counter-terrorist financing (CTF) and anti-bribery among the compliance areas a security professional should recognise. The compliance team owns these programmes; the security team supplies many of the controls and most of the evidence. In a bank, NBFC, payments company or fintech you will meet them in your first month.

**The ideas in plain words.** **Money laundering** is making criminal money look legitimate (place it, move it around to hide the trail, bring it back as "clean" income). **Terrorist financing** is moving money, often small and clean, to fund terrorism. **Sanctions screening** checks customers and payments against government lists. **Bribery** is offering or accepting something of value to influence a decision; anti-bribery laws increasingly make the **company** liable when a person acting for it pays a bribe, unless it can show it had adequate procedures to prevent it.

| Programme element | What the law or regulator wants | What security supplies | What the SOC watches |
|---|---|---|---|
| **KYC / customer due diligence** | Verify who the customer and the beneficial owner are; keep the records | Protection of KYC data (Restricted class: ID documents, Aadhaar-linked data, PAN), encryption, access control, retention and secure disposal | Bulk access to or export of KYC files; video-KYC fraud with deepfakes |
| **Transaction monitoring** | Detect and report suspicious activity | Integrity of the monitoring system: change control on rules and thresholds, segregation of duties, audit trails, availability | A rule threshold raised without a change ticket; one analyst closing hundreds of alerts; monitoring jobs that silently stopped |
| **Sanctions screening** | Do not deal with listed parties | A list feed that updates on time and cannot be tampered with; screening that fails closed when the list is unavailable | List update failures; payments released while screening was down |
| **Suspicious-activity reporting** | Report to the financial intelligence unit; do not tip off the customer | Need-to-know access to case files, logging of every view, a secure reporting channel | Access to case files by staff outside compliance, or by a relationship manager of the customer |
| **Record keeping** | Keep transaction and identity records for a set period | Retention rules, immutable storage, legal-hold handling | Deletion attempts on records inside their retention period |
| **Anti-bribery controls** | Prevent bribery by staff and third parties | Gifts and hospitality register, due diligence on intermediaries ([third-party risk](../04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md#21-third-party-vendor-risk)), expense and payment-approval controls, a confidential whistleblowing channel | Payments to new intermediaries just under approval limits, edits to vendor bank details, access to whistleblower reports |

**India.** The **Prevention of Money-laundering Act, 2002 (PMLA)**, in force since 1 July 2005, sets the rules; **FIU-IND** (the Financial Intelligence Unit, under the Ministry of Finance) receives and analyses the reports. Per FIU-IND's public FAQ (checked 30 December 2026; confirm against the current Act, the PML (Maintenance of Records) Rules, 2005, and your regulator's KYC directions before you rely on any number):

- **Reporting entities** include banks, financial institutions (for example NBFCs, payment system operators, housing finance companies), intermediaries (for example stock-brokers) and persons carrying on designated businesses or professions.
- Reports include **cash transaction reports** (cash above ₹10 lakh, including integrally connected transactions in a month), **suspicious transaction reports** (cash or not, attempted transactions too, filed no later than seven working days after the entity decides the transaction is suspicious), **cross-border wire transfer reports** (above ₹5 lakh), and reports on counterfeit currency and on receipts by non-profit organisations. Reports are filed through FIU-IND's FINGate portal.
- Records of transactions are kept for **five years** from the transaction, and identity records for five years after the business relationship ends.
- Each entity names a **Principal Officer** (who furnishes the reports) and a **Designated Director** (responsible for compliance) to FIU-IND.

For anti-bribery, the **Prevention of Corruption Act, 1988**, as amended in 2018, made a **commercial organisation** liable when a person associated with it bribes a public servant, with a defence if it had **adequate procedures** in line with guidelines the central government is to prescribe (legal commentaries in 2025–2026 report that no such guidelines had been issued; verify the current position). Companies working internationally also meet the UK Bribery Act 2010 (its "failure to prevent" offence also has an adequate-procedures defence) and the US Foreign Corrupt Practices Act; ISO 37001 is the management-system standard many use as the "adequate procedures" evidence. The international AML/CTF standard-setter is the Financial Action Task Force (FATF).

**For a SOC analyst:** these programmes are a source of insider and fraud use cases. An attacker who takes over customer accounts can use them as money-mule accounts; an insider who is paid to whitelist an account or raise a threshold is both a bribery case and an AML failure, and the evidence is in your logs (who changed the rule, when, from where, with which ticket). Treat changes to monitoring rules, screening lists and payee bank details as high-value audit events, and keep compliance case data in its own access group. Privacy duties for the same data are in [module 18, lesson 05](../18-incident-forensics-and-regulatory-compliance/05-privacy-laws-compared.md#23-rights-compared).

---

## 3. Hands-on

There is no separate script for this lesson. Use the module lab as the program's data source:

```bash
.venv/Scripts/python cybersecurity-track/17-security-program-and-policy/lab/demo.py
```

From the real output (pasted in the [README](README.md#lab)) fill in this one-page **program status** for the fictional bank:

| Metric | Value from the lab | Target | RAG |
|---|---|---|---|
| Policies past review date | 1 (POL-DATA-02) | 0 | Red |
| Library documents with findings | 3 of 8 | 0 | Amber |
| Leavers with access after SLA | 2 (E101 used VPN after leaving) | 0 | Red |
| Movers keeping old privileges | 1 person, 2 privileged entitlements | 0 | Red |
| Orphan privileged accounts | 1 (E099) | 0 | Red |
| Restricted-data handling violations | 5 | 0 | Red |
| Wave 1 PQC items | 6 of 12 | Falling | Amber (plan exists) |

Then write the charter (section 2.5) for the same bank in under 400 words and add three decisions you would ask the risk committee to make.

---

## 4. Scenario: a new CISO, ninety days

A mid-size Indian NBFC (fictional) hires its first full-time CISO. There is an IT policy from 2019, a firewall team and an outsourced SOC.

1. **Weeks 1 to 3:** list obligations (RBI directions for NBFCs, CERT-In, DPDP), interview business heads about their goals, read incident and audit history.
2. **Weeks 4 to 6:** draft the charter, propose a steering committee, and set an interim risk appetite with the CRO.
3. **Weeks 7 to 10:** run a CSF 2.0 current profile, mostly from interviews and evidence; agree a target profile for 24 months.
4. **Weeks 11 to 13:** board approves the charter and a top-level cyber security policy (separate from the IT policy, as RBI expects of banks); first metrics report with five measures.

Note what is **not** in the first ninety days: buying tools. Tools come after the program knows what it must achieve.

---

## 5. Common mistakes

- Treating a tool purchase as a program.
- The CISO approves policies and exceptions alone, so no one with business authority ever accepts risk.
- Reporting forty metrics with no targets. Directors stop reading after five.
- Copying another company's policy set; it describes their systems, not yours.
- A distributed model with no shared minimum standard, so each unit invents its own.
- No review cycle for the charter; the reporting line changes and the authority quietly disappears.

---

## 6. Interview questions

<details><summary><b>Q1. What is the difference between governance and management in security?</b></summary>Governance sets direction, appetite and accountability and oversees results (board, executives). Management plans and runs the controls within those limits (CISO and teams). Governance asks "right things?", management asks "things done right?".</details>

<details><summary><b>Q2. Who should approve an information security policy?</b></summary>Someone with the authority to accept the risk of not following it, usually the board or an executive risk committee. The CISO owns and maintains it. An IT department approving its own policy is a governance gap.</details>

<details><summary><b>Q3. How do you show that a security program is aligned to the business?</b></summary>Every objective traces to a business goal or an obligation, and the metrics are ones the business cares about (for example time to contain, readiness for a product launch). I show the trace in a single table.</details>

<details><summary><b>Q4. Central or distributed governance?</b></summary>Central suits a small or single-regulator firm. Distributed suits a group with many units or countries. Most firms end up hybrid: central policy, identity, SOC and crypto; local application risk and procedures, with BISOs and shared metrics.</details>

<details><summary><b>Q5. What did NIST CSF 2.0 add and why does it matter?</b></summary>The Govern function: context, risk strategy, roles, policy, oversight and supply chain risk. It makes governance a first-class outcome instead of an assumption, and gives a checklist for building a program.</details>

<details><summary><b>Q6. What goes into a security program charter?</b></summary>Mission, scope, CISO authority, reporting line and independence, governance bodies, the framework used, funding, the metrics reported, and the review cycle. It is approved by the board or executive committee.</details>

<details><summary><b>Q7. Give two good and one bad security metric.</b></summary>Good: percentage of leaver accounts removed inside SLA; phishing report rate trend. Bad: "attacks blocked", because no decision follows from it.</details>

<details><summary><b>Q8. What is the three lines model?</b></summary>First line (business and IT) owns and manages risk; second line (security, risk, compliance) sets the frame and challenges; third line (internal audit) gives independent assurance to the board.</details>

<details><summary><b>Q9. How would you bring AI into a CSF 2.0-based program?</b></summary>Use NIST's Cyber AI Profile (IR 8596, still a draft: preliminary draft December 2025). It keeps the CSF 2.0 structure and looks at AI three ways: securing AI components (Secure), using AI in defence (Defend) and countering AI-enabled attacks (Thwart). I add AI rows to the current and target profiles per function, for example AI inventory under Govern and Identify, agent least privilege under Protect, tool-call logging under Detect, and model rollback under Recover, and I report them in the normal metrics pack.</details>

<details><summary><b>Q10. AML and anti-bribery are compliance programmes. What does the security team contribute?</b></summary>Protection of KYC data, integrity and availability of the transaction-monitoring and sanctions-screening systems (change control on rules and thresholds, segregation of duties, audit trails, fail-closed screening), need-to-know access and logging for suspicious-activity case files, retention and legal hold for records, and controls that support anti-bribery: vendor due diligence, payment-approval and bank-detail change controls, and a confidential whistleblowing channel. The SOC also detects the insider and fraud cases these programmes care about.</details>

<details><summary><b>Q11. In India, which law and which agency deal with money-laundering reports?</b></summary>The Prevention of Money-laundering Act, 2002, with its rules; reporting entities such as banks, NBFCs, payment system operators and intermediaries file reports (for example cash transaction and suspicious transaction reports) with FIU-IND, under the Ministry of Finance. They keep records for five years and name a Principal Officer and a Designated Director. I would check the current thresholds and deadlines on FIU-IND's site and in the regulator's KYC directions rather than quote them from memory.</details>

<details><summary><b>Q12. Scenario: a transaction-monitoring rule's threshold was raised from ₹10 lakh to ₹50 lakh on a Sunday night, with no change ticket. What do you do?</b></summary>Treat it as a possible insider or compromised-account action. Find who changed it, from which device and session, and whether it was approved anywhere. Roll it back with the compliance owner, review which transactions passed unscreened while it was in force so compliance can reassess them, preserve the evidence, and raise it as an incident; if a person was paid to do it, it is also a bribery matter. Then add an alert on rule changes without a ticket.</details>

---

## 7. Checklist

- [ ] I can explain governance vs management with a DBA example.
- [ ] I wrote an alignment table with at least four rows.
- [ ] I can list the six CSF 2.0 Govern categories and a program artefact for each.
- [ ] I can name the three Cyber AI Profile focus areas and add one AI row per CSF function to a target profile.
- [ ] I drafted a one-page charter and a five-metric status report.
- [ ] I can say what the security team supplies to an AML/CTF and an anti-bribery programme, and name the Indian law and agency for money-laundering reports.

---

## 8. References

- NIST Cybersecurity Framework 2.0 (Govern function): https://www.nist.gov/cyberframework
- NIST IR 8596 (initial preliminary draft, 16 December 2025), *Cybersecurity Framework Profile for Artificial Intelligence (Cyber AI Profile)*: https://csrc.nist.gov/pubs/ir/8596/iprd
- NIST news, "Draft NIST Guidelines Rethink Cybersecurity for the AI Era" (December 2025): https://www.nist.gov/news-events/news/2025/12/draft-nist-guidelines-rethink-cybersecurity-ai-era
- ISO/IEC 27001:2022, clauses 4 to 10 (purchase from ISO or BIS)
- The IIA Three Lines Model (2020): https://www.theiia.org/
- CERT-In Directions under section 70B(6), 28 April 2022: https://www.cert-in.org.in/
- RBI master directions and circulars (cyber security framework; IT governance): https://www.rbi.org.in/
- SEBI Cybersecurity and Cyber Resilience Framework (CSCRF): https://www.sebi.gov.in/
- FIU-IND (Financial Intelligence Unit, India), FAQs on PMLA reporting obligations (checked 30 December 2026): https://fiuindia.gov.in/files/FAQs/FAQs.html
- India Code (official text of the Prevention of Money-laundering Act, 2002 and the Prevention of Corruption Act, 1988): https://www.indiacode.nic.in/
- UK Bribery Act 2010: https://www.legislation.gov.uk/ukpga/2010/23/contents
- CompTIA Security+ SY0-801 exam objectives (objective 5.4): https://www.comptia.org/en-us/certifications/security/v8/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos, Pearson, 2025), chapters 1 and 5 (governance, strategic alignment, who authorises policy, distributed governance). Note: the book's US references to EO 14110 are out of date; that order was revoked on 20 January 2025.
