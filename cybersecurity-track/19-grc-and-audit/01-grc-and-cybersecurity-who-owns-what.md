# 01. GRC and cybersecurity: who owns what

> **Module:** 19 · GRC and Audit · **Time:** ~4 hours
> **You will:** explain what governance, risk and compliance each do, separate GRC oversight from cybersecurity execution in seven shared areas, place both on the three lines model, describe how they work together (govern, assess, protect, assure), and turn your DBA change-control and audit experience into GRC language for your CV.
> **Certification map:** ISACA CISA domains 1 and 2; ISACA CRISC; ISC2 CGRC; CISSP Domain 1; ISO/IEC 27001:2022 clauses 5, 6 and 9 (verify current exam outlines at source).

---

## In one minute

- **GRC** answers *what must be true, how much risk is acceptable, and can we prove it*. **Cybersecurity** answers *how do we protect, detect and respond*. Different jobs, one goal: a resilient business.
- They meet in seven areas: **governance, risk, policy, controls, third parties, incidents, assurance**. In each, GRC sets the frame and checks the result; security builds, runs and fixes.
- Neither side works alone. Policy with no enforcement is paperwork. Controls with no policy, owner or evidence are a hobby that fails the first audit.
- The cycle is **Govern, Assess, Protect, Assure**, and audit findings feed the next cycle.
- If you raised change tickets, sat in a CAB, answered "who has DBA?" for auditors or ran restore drills, you have done GRC work already. This module gives you the words for it.

![GRC and cybersecurity: who owns what, the four-step cycle, the risk-event-incident-issue chain and the five audit types](../../images/cyb-19-grc-audit.svg)

---

## 1. Why it matters in a SOC / cloud-security job

- Every SOC alert sits inside GRC decisions you did not make: which logs are mandatory, what severity means, who must be told, how fast. Knowing who owns those decisions tells you who to escalate to.
- Cloud-security engineers get audit requests weekly: "show me who can assume the production admin role", "prove the CloudTrail logs cannot be deleted". This is assurance, and you are the one producing the evidence.
- Many security jobs in India (banks, NBFCs, fintechs, GCCs and the Big Four) are GRC-heavy: IT audit, ITGC testing, third-party risk, ISO 27001 and SOC 2 readiness. A DBA with audit experience is a strong candidate for these roles.

---

## 2. Understand it

### 2.1 What G, R and C each mean

| Part | Question it answers | Main outputs | Typical owners |
|---|---|---|---|
| **Governance** | Who decides, what are the objectives, what is the risk appetite, how do we know it is working? | Charter, policies, risk appetite statement, committee minutes, metrics | Board, executive committee, CISO, CIO |
| **Risk management** | What could stop us reaching our objectives, how likely and how bad, and what do we do about it? | Risk register, risk assessments, treatment plans, risk acceptances | Risk owners in the business, risk function |
| **Compliance** | What must we do because of laws, regulators, contracts and our own policies, and are we doing it? | Obligations register, control mapping, compliance reports, exceptions | Compliance officer, DPO, legal, control owners |

Governance and management are not the same thing: governance sets direction and holds people accountable; management plans and runs the work. This split is in [module 17, lesson 01](../17-security-program-and-policy/01-building-a-cybersecurity-program.md#21-governance-vs-management), and the basic risk words (likelihood, impact, inherent and residual risk, appetite) are in [module 04, lesson 01](../04-risk-management-and-iso27001/01-risk-concepts.md#21-the-words). This module does not repeat them.

### 2.2 GRC vs cybersecurity at a glance

| | GRC | Cybersecurity |
|---|---|---|
| Core question | Are we doing the right things, within appetite, and can we prove it? | Are we protected now, can we see attacks, can we recover? |
| Scope | Enterprise-wide: finance, HR, vendors, legal, IT, security | Technology, data and identities |
| Time horizon | Quarters and years (plans, cycles, audits) | Minutes to weeks (alerts, patches, incidents) |
| Language | Objectives, obligations, risk, control, evidence, finding | Threats, vulnerabilities, detections, hardening, response |
| Typical outputs | Policies, risk register, control library, audit reports | Configurations, detections, playbooks, incident reports |
| Success looks like | No surprises for the board or regulator; findings closed on time | Attacks blocked or caught early; fast recovery |
| Typical failure | Paper controls that nobody runs | Good tools nobody can prove are working |

### 2.3 The seven shared areas: oversight vs execution

The rule of thumb: **GRC says what and checks; security does how and proves.** The handoff is always a document or a record, and that record is what an auditor will ask for.

| Area | GRC oversight | Cybersecurity execution | Handoff record | When one side is missing |
|---|---|---|---|---|
| **Governance** | Set objectives, risk appetite and accountability | Translate goals into security priorities and a roadmap | Security strategy approved by the risk committee | Security works hard on the wrong things |
| **Risk** | Evaluate enterprise risk; name a risk owner for each | Assess threats and vulnerabilities on the assets behind each risk | Risk register entry with a technical assessment attached | The risk register is guesswork, or scan results never reach decision makers |
| **Policy** | Define policies and legal or contract obligations | Enforce the requirements in configuration, pipelines and code | Policy, standard and the baseline that implements it ([module 17, lesson 02](../17-security-program-and-policy/02-policy-hierarchy-and-writing-policy.md)) | Policies nobody follows, or settings nobody can justify |
| **Controls** | Specify control objectives and who owns each control | Implement and operate the technical safeguards | Control library: objective, owner, frequency, evidence | Controls exist but have no owner, so they drift |
| **Third parties** | Assess suppliers, contracts and concentration risk | Validate vendor security: access, integrations, SBOMs, findings | Vendor risk assessment plus technical review ([module 04, lesson 04](../04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md#21-third-party-vendor-risk)) | Signed contracts with no technical check, or vendor accounts nobody owns |
| **Incidents** | Own escalation, crisis decisions and regulator reporting | Detect, contain, eradicate and recover | Incident register and the notification decision ([module 18](../18-incident-forensics-and-regulatory-compliance/README.md)) | Good containment but a missed 6-hour CERT-In clock, or the reverse |
| **Assurance** | Audit controls and compliance; report to the board | Monitor, test and prove that controls work every day | Test results and evidence packs ([control testing](../03-security-foundations/07-defense-in-depth-and-control-testing.md#29-across-all-layers-governance-monitoring-response-and-control-testing)) | Annual audit panic, or "we are secure" with no proof |

The lab's user access review is a clean example. GRC owns the requirement ("privileged access is recertified every quarter"), the reviewer design and the audit. Security (or IAM) produces the account exports, runs the comparison, removes access and keeps the evidence. If either half is missing, the auditor writes a finding.

### 2.4 How they work together: Govern, Assess, Protect, Assure

| Step | GRC does | Security does | Artifact |
|---|---|---|---|
| **Govern** | Sets objectives, appetite, policy, roles | Advises on what is technically possible and what it costs | Charter, policies, RACI |
| **Assess** | Runs the enterprise risk process, names owners | Supplies threat, vulnerability and exposure data | Risk register, risk assessments |
| **Protect** | Specifies control objectives, approves exceptions | Builds and runs the controls; detects and responds | Configurations, detections, runbooks, exception records |
| **Assure** | Audits and reports; tracks findings to closure | Produces evidence, fixes gaps, proves the fix with a retest | Evidence packs, audit reports, closed findings |

Findings from **Assure** feed the next **Govern** and **Assess**: a repeat finding changes the risk rating, and a control that keeps failing may need a different design rather than more effort.

### 2.5 Where GRC and security sit in the three lines model

The IIA **three lines model** is explained in [module 17, lesson 01](../17-security-program-and-policy/01-building-a-cybersecurity-program.md#23-who-authorises-policy-and-who-does-what) and, for AI, in [07-ai-governance lesson 02](../../07-ai-governance/02-roles-policies-and-operating-model.md#21-the-operating-model). Applied here:

| Line | Who | In GRC and security terms |
|---|---|---|
| First | IT operations, DBAs, developers, SOC, cloud engineers, and the business owners of systems | Own and run controls; produce evidence; fix findings |
| Second | Security GRC team (often in the CISO office), enterprise risk, compliance, privacy | Set policy and standards; challenge; monitor risk and compliance |
| Third | Internal audit (and external auditors, regulators as outside parties) | Independent assurance to the board's audit committee |

In small companies the CISO team often does first-line work (runs the SIEM) and second-line work (writes policy). That is normal, but the same person must not **audit** their own work. An auditor who designed the control cannot give independent assurance on it.

### 2.6 GRC and audit roles you can apply for

| Role | Day-to-day work | Certifications often asked for (verify at source) |
|---|---|---|
| IT auditor / ITGC tester | Walkthroughs, ITGC testing, SOX or IFC support, writing findings | ISACA CISA |
| Security GRC analyst | Policies, control library, ISO 27001 or SOC 2 readiness, evidence collection | ISO/IEC 27001 Lead Implementer or Lead Auditor; ISC2 CGRC |
| IT risk analyst | Risk assessments, risk register, KRIs, risk acceptances | ISACA CRISC |
| Third-party risk analyst | Vendor questionnaires, SOC 2 report review, contract clauses | CISA or CRISC; vendor-risk courses |
| Compliance analyst (tech) | Obligation mapping (RBI, SEBI, DPDP, PCI DSS), regulator returns | Sector-specific courses; CISA |

Exam outlines, names and prices change. Check the ISACA, ISC2 and certification body pages before you plan a booking.

---

## 3. From DBA to GRC: you already did this

| What you did as a DBA | GRC name for it | Where it is in this module |
|---|---|---|
| Raised a change ticket, waited for CAB approval, attached a backout plan | Change management ITGC | [Lesson 02](02-audit-types-and-it-general-controls.md#24-the-it-general-controls) |
| Granted `DBA` only after a manager approved the request | Access provisioning control | [Lesson 03](03-user-access-reviews-and-segregation-of-duties.md) |
| Sent auditors a list of everyone with `DBA`, `SYSDBA` or `SELECT ANY TABLE` | Privileged user access review, population extract (IPE) | [Lesson 03](03-user-access-reviews-and-segregation-of-duties.md#23-population-first-completeness-and-accuracy) |
| Ran RMAN restore drills and wrote down the time taken | Backup and recovery testing against RTO | [Lesson 02](02-audit-types-and-it-general-controls.md#3-hands-on-test-the-itgcs) |
| Applied the quarterly Oracle patch within the agreed window | Patch management SLA | [Lesson 02](02-audit-types-and-it-general-controls.md#24-the-it-general-controls) |
| Answered a "PBC list" (prepared by client) before a SOX or RBI review | Audit evidence request | [Lesson 04](04-the-audit-lifecycle.md) |
| Fixed an audit point, then waited for the auditor to check it | Remediation and retest | [Lesson 04](04-the-audit-lifecycle.md#28-remediation-retest-and-closure) |

On your CV, write the control and the result, not the task: "Operated quarterly privileged-access recertification for 40 Oracle databases; zero repeat audit findings over 3 years" says GRC; "Managed Oracle users" does not. More examples are in [from DBA to security](../00-career-plan-and-certifications/02-from-dba-to-security.md#2-what-transfers-with-the-new-name).

---

## 4. Scenario: "Are we ready for ransomware?" from the board

The audit committee of a fictional payments company asks one question. Watch how it splits across the seven areas.

1. **Governance:** the CEO states the appetite: "payments may be down for at most 4 hours". That is the RTO, and it is a business decision, not an IT one.
2. **Risk:** the risk owner (Head of Finance, who owns the payments service) holds risk R-02 "ransomware encrypts PAYDB and backups fail". Security adds the technical view: immutable backups exist, but restore tests are old.
3. **Policy:** the backup standard requires a restore test every 90 days for critical systems. Security has configured backups but not scheduled the tests.
4. **Controls:** control BKP-02 has an owner on paper, but the owner moved to another team in July (this is the lab's root cause).
5. **Third parties:** the managed backup vendor's SOC 2 report is reviewed by GRC; security checks the vendor's access path into the backup network.
6. **Incidents:** the incident response plan names who decides to pay or not pay (legal and the board), who reports to CERT-In within 6 hours, and who restores.
7. **Assurance:** internal audit tests BKP-01 and BKP-02 and finds the restore test 159 days old. The answer to the board is honest: "backups run, but recovery within 4 hours is unproven; a test is scheduled for January with an owner and a date".

That answer needed both sides. GRC alone could not have known the tests were missing; security alone would not have framed it as a 4-hour business promise.

---

## 5. Common mistakes

- Treating GRC as "the people who make us fill in spreadsheets". GRC turns security work into decisions the board can fund.
- Treating security as "the tool team". Without security input, risk ratings and control designs are guesses.
- A control with no named owner. When the owner changes job, the control silently stops (lab BKP-02).
- Auditing your own work, or letting the person who designed a control be the only one who tests it.
- Saying "compliant" when you mean "secure". You can pass an audit and still be breached, and you can be secure and fail an audit for lack of evidence.

---

## 6. Interview questions

<details><summary><b>Q1. What is the difference between GRC and cybersecurity?</b></summary>GRC sets objectives, risk appetite and obligations, and gives assurance that controls work. Cybersecurity protects, detects and responds. They share seven areas (governance, risk, policy, controls, third parties, incidents, assurance) where GRC oversees and security executes.</details>

<details><summary><b>Q2. Give an example of GRC oversight and security execution in the same area.</b></summary>Third parties: GRC assesses the supplier's contract, financial health and SOC 2 report; security validates the actual integration, removes unused vendor accounts and reviews the vendor's access logs.</details>

<details><summary><b>Q3. Where does a security GRC team sit in the three lines model?</b></summary>Usually the second line: it sets policy and challenges the first line (IT, DBAs, SOC) that runs controls. Internal audit is the third line and must stay independent of both.</details>

<details><summary><b>Q4. What does "Govern, Assess, Protect, Assure" mean?</b></summary>A cycle: set direction and appetite, assess risks with owners, build and run controls, then test and prove them. Audit findings from the assure step feed the next governance and risk decisions.</details>

<details><summary><b>Q5. Why should a DBA consider a GRC or IT audit role?</b></summary>DBAs already run change control, access approvals, privileged-user lists, restore drills and patch windows, and they answer auditors. These are the IT general controls that IT auditors test, so the learning curve is short and the technical depth is rare in audit teams.</details>

<details><summary><b>Q6. Is a company that passed its ISO 27001 audit secure?</b></summary>Not necessarily. Certification shows a working management system and controls that were in place for the sample tested. It does not prove every system is safe today. Security testing and monitoring answer that question.</details>

<details><summary><b>Q7. What goes wrong when policy exists but security does not enforce it?</b></summary>The policy becomes paperwork, people follow habits instead, and the first audit or incident shows the gap. The fix is a standard and baseline per policy, technical enforcement where possible, and evidence that it runs.</details>

---

## 7. Checklist

- [ ] I can explain governance, risk management and compliance in one sentence each.
- [ ] I can fill in the seven shared areas table from memory with one example each.
- [ ] I mapped five of my own past tasks to GRC terms for my CV.
- [ ] I can explain why an auditor must not audit their own control design.

---

## 8. References

- The IIA, *Three Lines Model* (2020) and *Global Internal Audit Standards* (2024): https://www.theiia.org/
- ISACA: CISA, CRISC and COBIT 2019: https://www.isaca.org/ · ISC2 CGRC: https://www.isc2.org/
- NIST CSF 2.0, Govern function: https://www.nist.gov/cyberframework
- ISO/IEC 27001:2022, clauses 5 (leadership), 6 (planning) and 9 (performance evaluation)
- OCEG, the organisation that defined "GRC" as a discipline: https://www.oceg.org/

---

[Module home](README.md) · Next: [02. Audit types and IT general controls](02-audit-types-and-it-general-controls.md)
