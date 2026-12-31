# 02 · NIST Cybersecurity Framework (CSF) 2.0

> **Module:** 04 Risk Management and ISO 27001 · **Week:** 7 · **Time:** ~5 hours
> **You will:** name the six CSF 2.0 functions (including the new Govern), explain profiles and tiers, and use the NIST ransomware profile as a worked example. Then go one level down: read and write CSF 2.0 subcategory IDs (PR.DS-11, GV.OC-05), trace a policy library to a target profile with a lab, use the CIS Controls v8.1 Implementation Groups, score an IG1 self-assessment, and check someone else's mapping.
> **Certification:** Security+ SY0-701/801 domain 5 · ISC2 CC domains 1 and 2 · background for SC-200 and cloud security roles
> **Labs:** [`../17-security-program-and-policy/lab/policy_lint.py --csf`](../17-security-program-and-policy/lab/policy_lint.py) (policy → CSF subcategory coverage) · [`lab/cis_ig1_scorer.py`](lab/cis_ig1_scorer.py) (CIS IG1 self-assessment)

---

## 1. Why it matters in a SOC / cloud-security job

The CSF is a common language. Many companies describe their security program, their gaps and their reports with its six function names. When a CISO says "we are weak in Detect and Recover", you should know what that covers.

- Cloud security posture tools and GRC platforms often map findings to CSF categories.
- NIST SP 800-61 Rev. 3 (April 2025) aligns incident response with the CSF 2.0 functions.
- Cyber insurers and customers often ask "which framework do you follow?" The CSF is a frequent answer. It is voluntary and free.

---

## 2. Understand it

![NIST CSF 2.0 functions](../../images/cyb-04-csf-functions.svg)

NIST published **CSF 2.0 in February 2024**. It is for organizations of any size and sector (version 1.1 was aimed at critical infrastructure). The big change: a new **Govern** function, plus more help on supply chain risk and on using profiles.

### 2.1 The six functions

| Function | Question it answers | Example categories (paraphrased) | Example activity |
|---|---|---|---|
| **Govern (GV)** | How do we direct and oversee cyber risk? | Organizational context, risk strategy, roles and authority, policy, oversight, supply chain risk | Board approves risk appetite; policies have owners |
| **Identify (ID)** | What do we have and what are the risks? | Asset management, risk assessment, improvement | Asset inventory, vulnerability and risk assessment |
| **Protect (PR)** | How do we reduce the chance and impact? | Identity and access control, awareness and training, data security, platform security, infrastructure resilience | MFA, encryption, patching, training |
| **Detect (DE)** | How do we find bad events? | Continuous monitoring, adverse event analysis | SIEM and EDR alerts, log review |
| **Respond (RS)** | What do we do about an incident? | Incident management, analysis, reporting and communication, mitigation | Playbooks, containment, notifying regulators |
| **Recover (RC)** | How do we get back to normal? | Recovery plan execution, recovery communication | Restore from backup, post-incident communication |

**Govern** sits in the middle because it affects all the others. Identify, Protect, Detect, Respond and Recover run as a cycle around it.

### 2.2 Structure

Function → **Category** → **Subcategory** (a specific outcome) → optional **implementation examples** and **informative references** (links to other standards such as ISO/IEC 27001 and NIST SP 800-53). Outcomes say *what* to achieve, not *how*.

### 2.3 Profiles

A **profile** is your own picture of the framework, using the outcomes that matter to you.

- **Current profile:** what you achieve now.
- **Target profile:** what you want to achieve.
- **Gap:** the difference. It becomes your action plan.
- **Community profiles** are ready-made targets for a sector or a threat. CSF 2.0 introduced the idea of community profiles on purpose.

### 2.4 Tiers

Tiers describe *how* an organization manages cyber risk (not how many controls it has).

| Tier | Name | Meaning in short |
|---|---|---|
| 1 | Partial | Ad hoc, reactive, little awareness |
| 2 | Risk Informed | Risk-aware, approved practices but not organization-wide |
| 3 | Repeatable | Formal policy, regular updates, consistent across the organization |
| 4 | Adaptive | Continuous improvement, uses threat intelligence, learns from incidents |

Higher is not always better. Choose the tier your risk and budget justify.

### 2.5 Worked example: NIST ransomware profile (NIST IR 8374 Rev. 1)

NIST published a **community profile for ransomware risk management**, built on CSF 2.0 (revision 1 of IR 8374, approved in 2026, replacing the 2022 version). It selects the CSF outcomes that matter most for preventing, detecting, responding to and recovering from ransomware, so a team can use it as a ready-made *target profile*. Use it as a checklist and map your own controls to it.

Typical themes you will see when you apply it:

| Function | Ransomware focus (paraphrased) |
|---|---|
| Govern | Named owners, ransomware in the risk register, supplier expectations |
| Identify | Know critical systems and data, know your backup coverage |
| Protect | MFA, patching exposed services, restricted admin rights, protected and offline backups |
| Detect | Alerts on mass file changes, unusual admin tools, backup deletion attempts |
| Respond | Tested playbook, decision path on payment and law enforcement contact |
| Recover | Restore order of critical systems, tested clean rebuild process |

Read the document itself for the exact subcategory list.

### 2.6 CSF vs ISO/IEC 27001

| | NIST CSF 2.0 | ISO/IEC 27001:2022 |
|---|---|---|
| Nature | Framework of outcomes, voluntary | Certifiable management-system standard |
| Certification | No | Yes, by an accredited body |
| Cost | Free | Standard must be bought; audits cost money |
| Use together | Use CSF to assess and communicate; use ISO 27001 to build and prove a management system | Many control mappings exist |

> **From DBA to security**
> - Think of the CSF as a **health-check list for the whole security program**, like a database health check covers performance, backup, security and capacity.
> - **Identify** = your CMDB and inventory of instances. **Protect** = grants, encryption, patching. **Detect** = audit and alert monitoring. **Respond** = runbooks for a failed node. **Recover** = RMAN restore and failover.
> - **Govern** is what a DBA rarely sees: who approves the standards, who signs exceptions, and who is accountable.

### 2.7 The 22 categories

The CSF 2.0 Core (Appendix A of NIST CSWP 29) has **6 functions, 22 categories and 106 subcategories**. You do not need to memorise the 106, but you should know the 22 category IDs, because every GRC tool, CSPM report and audit spreadsheet uses them.

| Function | Categories (ID and NIST's short name) |
|---|---|
| Govern (GV) | GV.OC Organizational Context · GV.RM Risk Management Strategy · GV.RR Roles, Responsibilities, and Authorities · GV.PO Policy · GV.OV Oversight · GV.SC Cybersecurity Supply Chain Risk Management |
| Identify (ID) | ID.AM Asset Management · ID.RA Risk Assessment · ID.IM Improvement |
| Protect (PR) | PR.AA Identity Management, Authentication, and Access Control · PR.AT Awareness and Training · PR.DS Data Security · PR.PS Platform Security · PR.IR Technology Infrastructure Resilience |
| Detect (DE) | DE.CM Continuous Monitoring · DE.AE Adverse Event Analysis |
| Respond (RS) | RS.MA Incident Management · RS.AN Incident Analysis · RS.CO Incident Response Reporting and Communication · RS.MI Incident Mitigation |
| Recover (RC) | RC.RP Incident Recovery Plan Execution · RC.CO Incident Recovery Communication |

### 2.8 CSF 2.0 at subcategory level: IDs, mappings and tracing a policy

**Reading an ID.** `PR.DS-11` = function **PR** (Protect) . category **DS** (Data Security) - subcategory **11**. In CSF 2.0 the subcategory number always has **two digits** (`ID.AM-05`, not `ID.AM-5`). CSF 1.1 wrote one digit, had 5 functions, 23 categories and 108 subcategories, and had categories that no longer exist (for example PR.IP, "information protection processes and procedures", and PR.AC, access control). So a document that says `ID.AM-5` or `PR.IP-4` was written against 1.1.

**The gaps are on purpose.** PR.DS has only 01, 02, 10 and 11. NIST says in Appendix A that gaps in the numbering mark CSF 1.1 subcategories that were moved elsewhere in 2.0. NIST also publishes the 2.0 Core with the withdrawn 1.1 elements shown, which is the place to look when you migrate an old mapping.

**Subcategories a SOC and cloud-security analyst touches every week** (outcomes in our own words; read the exact text in the CSF):

| ID | What the outcome is about | Where you see it in the job |
|---|---|---|
| GV.OC-05 | What **your organisation depends on** (cloud, SaaS, IdP, power, suppliers) is understood and communicated | The dependency list behind a BIA; "if the IdP is down, can we still respond?" |
| ID.AM-08 | Systems, software, services and data are managed through their **whole life cycle** | Decommissioning, end-of-support software, orphaned cloud resources |
| PR.AA-05 | Access rights follow policy, least privilege and separation of duties, and are **reviewed** | Access reviews, PIM, joiner-mover-leaver (lesson 17.04) |
| PR.DS-10 | Data **in use** is protected | Memory, confidential computing, what an AI tool can read while it works |
| PR.DS-11 | **Backups** are created, protected, maintained and tested | Immutable backups, restore tests, backup-deletion alerts |
| PR.PS-04 | **Log records** are generated and made available for monitoring | Log source onboarding, diagnostic settings, Sentinel connectors |
| DE.CM-09 | Hardware, software, runtime environments and their data are **monitored** | EDR, cloud workload alerts, container runtime monitoring |
| DE.AE-03 | Information is **correlated** from several sources | SIEM correlation rules, incidents grouping alerts |
| DE.AE-08 | Incidents are **declared** when adverse events meet defined criteria | Your severity matrix and the "is this an incident?" decision |
| RS.AN-07 | Incident data and metadata are collected with **integrity and provenance** kept | Evidence handling, chain of custody (module 18) |
| RC.RP-03 | Backups and other restoration assets are **checked for integrity before** you restore from them | Restoring ransomware victims from a clean point, not an infected one |

**Three template errors you will meet.** Free "policy to CSF" templates and slide decks often carry these. Teach the right version when you see them:

1. **PR.DS-11 described as "data-in-use".** Wrong: data-in-use is **PR.DS-10**. PR.DS-11 is **backups**. (In 1.1, backups were PR.IP-4.)
2. **GV.OC-05 given the same wording as GV.OC-04.** They are opposites. **GV.OC-04** is about what *external stakeholders depend on or expect from you*; **GV.OC-05** is about what *you depend on*. Copy-paste errors here hide supplier and cloud dependency risk.
3. **1.1 IDs inside a "CSF 2.0" document.** Sometimes the old idea survives with a new number format (1.1 `ID.AM-5` and 2.0 `ID.AM-05` are both about prioritising assets). Often it does not: 2.0 has no `PR.DS-05`, `ID.AM-06` or `DE.CM-04`, and the whole PR.IP and PR.AC categories are gone. Never just add a zero: look the ID up.

**Official mappings (informative references).** NIST keeps the CSF 2.0 Core, implementation examples and informative references online: browse or export them in the **CSF 2.0 Reference Tool**, part of NIST's Cybersecurity and Privacy Reference Tool (CPRT). Mappings submitted through the **Online Informative References (OLIR)** programme include CSF 2.0 ↔ SP 800-53 Rev. 5 (release 5.2.0), CIS Controls v8.1 → CSF 2.0, ISO/IEC 27001:2022, PCI DSS 4.0.1, SP 800-171 Rev. 3 and others. NIST says it runs conformance testing on submissions but does **not** check the correctness of mappings made by other organisations. A mapping is a starting point: read both sides before you rely on it.

**Tracing a policy to subcategories (how to do it by hand).**

1. Pick the **target profile**: the subcategories that matter to you (a community profile, a regulator's mapping, or your own list).
2. For each policy and standard, write down which subcategories its statements serve. Put the IDs in **one header field** of the document, not scattered in the text, so a tool can read them.
3. Check every ID exists in CSF 2.0 (two digits, real category, not a relocated 1.1 number).
4. Join the two lists. Every target subcategory with **no in-date document** is a gap: write or extend a standard, or record the gap as an accepted risk with an owner.
5. A subcategory "covered" only by a document past its review date is **weak**: the auditor will ask why it was not reviewed.
6. A declared ID proves only that someone *intended* the document to serve that outcome. Evidence that the outcome is met comes from controls and records (the SoA in lesson 03, the evidence pack in module 19).

> **From DBA to security.** Treat the subcategory IDs like a parent table and the policy declarations like a child table with a foreign key. A declared ID that is not in CSF 2.0 is an **orphan row** (PL-09). A target subcategory with no declaring document is the result of `SELECT ... FROM profile p LEFT JOIN declarations d ON d.csf_id = p.csf_id WHERE d.csf_id IS NULL`. The lab does exactly that join.

**Lab: policy library → CSF coverage.** The module 17 policy linter reads an optional header field `CSF subcategories` from each document of its fake library and compares it with a target profile in [`fixtures/csf_profiles.json`](../17-security-program-and-policy/lab/fixtures/csf_profiles.json) (our own selections for a fictional bank, not official profiles).

```bash
.venv/Scripts/python cybersecurity-track/17-security-program-and-policy/lab/policy_lint.py --csf identity-and-data
```

Real output:

```text
CSF 2.0 coverage for profile 'identity-and-data': 6/12 subcategories covered by an in-date document (50.0%)
  covered     GV.PO-01  POL-IAM-01
  covered     PR.AA-01  POL-IAM-01, STD-IAM-01
  covered     PR.AA-02  STD-IAM-01
  covered     PR.AA-03  BAS-WIN-01, POL-IAM-01, STD-IAM-01, STD-NET-03
  covered     PR.AA-05  PRC-HR-04, STD-IAM-01
  covered     PR.IR-01  STD-NET-03
  STALE ONLY  PR.DS-01  POL-DATA-02 (past next review)
  STALE ONLY  PR.DS-02  POL-DATA-02 (past next review)
  STALE ONLY  ID.AM-07  POL-DATA-02 (past next review)
  UNCOVERED   GV.PO-02
  UNCOVERED   PR.DS-11
  UNCOVERED   PR.AT-01
  also declared, not in this profile: PR.PS-01
```

How to read it: the identity documents are fine; data protection rests on one policy that is 18 months past review (`STALE ONLY`); nobody wrote a backup standard (`PR.DS-11`), a policy-review rule (`GV.PO-02`) or an awareness standard (`PR.AT-01`). Note what coverage does **not** say: `PRC-HR-04` "covers" PR.AA-05 even though the plain lint (lesson 17.02) shows it has no parent policy. Coverage and quality are separate checks; run both. The exit code is 1 while anything is uncovered, stale-only or invalid in the profile, so the check can gate a policy repository in CI.

**Break it yourself.** In a copy of the library, change `POL-IAM-01`'s field to `GV.PO-01, PR.AC-1, PR.IP-04` and run the plain lint: two **PL-09** findings, one saying "CSF 1.1 numbering", one saying "not in the CSF 2.0 Core". Then add `PR.IP-4` to a profile: it is listed as `BAD PROFILE` and left out of the percentage, because a profile with invalid IDs gives a meaningless score.

### 2.9 CIS Controls v8.1 and Implementation Groups

The **CIS Critical Security Controls** (CIS Controls) are a prioritised list of concrete defensive actions. Version **8.1** (June 2024) has **18 Controls** and **153 Safeguards**. Where the CSF says *what outcome* to reach, a CIS Safeguard says *what to do* ("keep a software inventory", "require MFA for remote network access"). v8.1 realigned its security-function mapping to CSF 2.0 and added **Govern** as a security function, plus revised asset classes (including Documentation).

**Implementation Groups (IGs)** are self-assessed tiers that say where to start:

| Group | Who it is for (our summary of CIS's description) | Safeguards |
|---|---|---|
| **IG1** "essential cyber hygiene" | Small to medium enterprise, limited IT and security staff, mostly employee and financial data; aims to stop common, untargeted attacks with off-the-shelf tools | **56** |
| **IG2** (includes IG1) | Has staff who run and protect IT, several departments, some regulatory burden, sensitive client data | IG1 + 74 = **130** |
| **IG3** (includes IG1 and IG2) | Has security specialists; data and functions under regulatory oversight; must resist targeted, sophisticated attackers | All **153** |

**IG1 by control** (counts read from the CIS Controls v8.1 guide; the lab holds the IDs):

| # | Control (short name) | Safeguards | In IG1 |
|---|---|---|---|
| 1 | Inventory and control of enterprise assets | 5 | 2 |
| 2 | Inventory and control of software assets | 7 | 3 |
| 3 | Data protection | 14 | 6 |
| 4 | Secure configuration of enterprise assets and software | 12 | 7 |
| 5 | Account management | 6 | 4 |
| 6 | Access control management | 8 | 5 |
| 7 | Continuous vulnerability management | 7 | 4 |
| 8 | Audit log management | 12 | 3 |
| 9 | Email and web browser protections | 7 | 2 |
| 10 | Malware defenses | 7 | 3 |
| 11 | Data recovery | 5 | 4 |
| 12 | Network infrastructure management | 8 | 1 |
| 13 | Network monitoring and defense | 11 | 0 |
| 14 | Security awareness and skills training | 9 | 8 |
| 15 | Service provider management | 7 | 1 |
| 16 | Application software security | 14 | 0 |
| 17 | Incident response management | 9 | 3 |
| 18 | Penetration testing | 5 | 0 |
| | **Total** | **153** | **56** |

**What IG1 does not give a SOC.** IG1 collects audit logs (8.2) and keeps enough storage (8.3), but **time synchronisation (8.4), detailed logs (8.5), centralised logs (8.9), retention (8.10) and log reviews (8.11) are IG2**. Centralised alerting (13.1) is IG2, **restore testing (11.5) is IG2**, and a written incident response process (17.4), roles (17.5) and exercises (17.7) are IG2 too. A company that says "we meet IG1" has the hygiene basics, not a monitored environment. If you are hired as its first SOC or cloud-security person, IG2's Control 8, 11.5, 13 and 17 are your first project. In India, the CERT-In Directions of April 2022 (180-day log retention in India, clock sync to NIC/NPL NTP, 6-hour reporting; summarised in [17.01](../17-security-program-and-policy/01-building-a-cybersecurity-program.md)) already ask for more than IG1 gives you.

**CSF, CIS and ISO 27001 side by side**

| | NIST CSF 2.0 | CIS Controls v8.1 | ISO/IEC 27001:2022 |
|---|---|---|---|
| What it gives you | Outcomes (what to achieve) | Prioritised actions (what to do first) | A management system plus 93 Annex A controls |
| Prioritisation | Profiles and tiers | Implementation Groups IG1–IG3 | Your own risk assessment and SoA |
| Certifiable? | No | No (self-assessment; CIS offers tools and mappings) | Yes |
| Typical use | Board reporting, gap plans, regulator mappings | A small or mid-size team's to-do list; hardening programmes | Proving a programme to customers and auditors |

**Lab: score an IG1 self-assessment.** [`lab/cis_ig1_scorer.py`](lab/cis_ig1_scorer.py) reads a fake self-assessment ([`lab/samples/cis_ig1_selfassessment.json`](lab/samples/cis_ig1_selfassessment.json)) and scores it with a simple, visible house rule (implemented = 1, partial = 0.5, not implemented = 0, N/A with a reason leaves the denominator). It refuses to take claims at face value: "implemented" with no evidence scores 0.5, N/A with no reason scores 0, N/A on something every company has (asset inventory, accounts, backups, an isolated backup copy, incident handling) scores 0, and rows that cite IG2/IG3 safeguards do not raise the IG1 score.

```bash
.venv/Scripts/python cybersecurity-track/04-risk-management-and-iso27001/lab/cis_ig1_scorer.py
```

Real output:

```text
CIS Controls v8.1 IG1 self-assessment - Example Traders Pvt Ltd (fictional)
Claimed by the team (rows at face value, N/A dropped): 94.1%
Scored after checks 86.4%  (55 scored, 1 N/A with reason, 56 IG1 safeguards in all)

By control:
   1 Enterprise asset inventory             100.0%
   2 Software asset inventory               100.0%
   3 Data protection                        91.7%
   4 Secure configuration                   100.0%
   5 Account management                     100.0%
   6 Access control management              80.0%
   7 Continuous vulnerability management    75.0%
   8 Audit log management                   100.0%
   9 Email and browser protections          100.0%
  10 Malware defenses                       66.7%
  11 Data recovery                          75.0%
  12 Network infrastructure management      100.0%
  14 Security awareness and skills training 75.0%
  15 Service provider management            100.0%
  17 Incident response management           66.7%

By CIS security function:
  Detect    100.0%
  Govern    90.9%
  Identify  100.0%
  Protect   82.3%
  Recover   50.0%
  Respond   100.0%

Fix first (lowest points, then control order):
  7.4   automated application patching (0.0)
  10.3  autorun/autoplay off for removable media (0.0)
  11.4  isolated copy of recovery data (0.0)
  14.7  training: report missing security updates (0.0)
  14.8  training: insecure networks (0.0)
  17.3  enterprise process for reporting incidents (0.0)
  3.6   encrypt end-user devices (0.5)
  6.3   MFA on externally exposed apps (0.5)

Findings (9):
  IG-01  14.7  not assessed (training: report missing security updates); scored 0
  IG-01  14.8  not assessed (training: insecure networks); scored 0
  IG-02  6.3   claimed implemented with no evidence; scored 0.5
  IG-03  10.3  marked N/A with no reason; scored 0
  IG-04  11.4  marked N/A, but every enterprise needs 'isolated copy of recovery data'; scored 0
  IG-05  5.5   not an IG1 safeguard in v8.1 (IG2/IG3 or unknown ID): it does not count towards the IG1 score
  IG-05  13.1  not an IG1 safeguard in v8.1 (IG2/IG3 or unknown ID): it does not count towards the IG1 score
  IG-06  12.1  no owner
  IG-07  8.3   last reviewed 2025-06-30 (549 days ago)
```

How to read it: the team believes it is at 94%; after the checks it is at 86%, and **Recover is at 50%** because "our backups are in the cloud" was used as a reason to skip the isolated copy (11.4), the safeguard that saves you when ransomware or a compromised admin deletes the cloud backups too. 6.3 is probably done, but "probably" is not evidence. The IG-05 rows show someone mixing IG2 work into an IG1 claim. The score rule is ours, not an official CIS method: CIS provides its own self-assessment tooling and the scoring you report should follow whatever your auditor or customer asked for.

**Break it yourself.** Mark 11.2 (automated backups) as N/A with the reason "we trust the cloud" and re-run: IG-04 fires and the score drops. Then give 6.3 an evidence file and watch it move from 0.5 to 1.

### 2.10 Checking a mapping or a self-assessment (AI's, vendor's, colleague's)

An AI assistant, a GRC tool or a consultant will happily produce "Policy X → PR.DS-11, CIS 11.2, ISO 8.13" tables. Check them like this:

- **Every ID exists in the version claimed.** Two-digit CSF 2.0 subcategories; v8.1 Safeguard numbers (v7.1 used 20 Controls and different numbering; verify which version you were given); 2022 ISO numbering (lesson 03 §2.8). Run the IDs through the lab tools rather than reading them by eye.
- **The text matches the ID.** Open the CSF or the Reference Tool and compare the outcome with what the table says. The PR.DS-11 and GV.OC-05 errors above survive for years because nobody reads the ID's own text.
- **Direction and strength of the mapping.** "Related to" is not "satisfies". A policy that *mentions* backups does not achieve PR.DS-11; a tested, immutable backup with a restore record does.
- **N/A and exclusions have reasons**, and the reason is true for the whole scope (cloud servers are still servers).
- **IG claims cite only that IG's Safeguards.** An "IG1 complete" claim that leans on IG2 items is mixing scopes; an IG1 claim does not mean logs are centralised or reviewed.
- **Evidence is per row and in date**, with an owner. Inquiry ("the team said so") is not evidence (module 19 lesson 04).
- **Ask the AI for its source**: which document, which version, which row. If it cannot show the row, treat the mapping as a draft.

---

## 3. Hands-on

Two labs go with this lesson (both shown with real output in §2.8 and §2.9):

```bash
.venv/Scripts/python cybersecurity-track/17-security-program-and-policy/lab/policy_lint.py --csf identity-and-data
.venv/Scripts/python cybersecurity-track/17-security-program-and-policy/lab/policy_lint.py --csf ransomware-starter
.venv/Scripts/python cybersecurity-track/04-risk-management-and-iso27001/lab/cis_ig1_scorer.py
.venv/Scripts/python -m pytest cybersecurity-track/04-risk-management-and-iso27001 cybersecurity-track/17-security-program-and-policy -p no:cacheprovider
```

Then do the exercises below, and use the labs in lessons 01 and 03 for the register and the SoA.

1. **Current-profile mini assessment (1 hour).** Take your own team's work. For each of the six functions write 3 things your team does now, and 3 you do not. Score each function 1–4 (tiers).
2. **Gap plan.** Pick a target tier for each function, then list the five most valuable actions and an owner for each.
3. **Map the lab.** The risk register scorer is a Govern and Identify activity. The SoA gap checker supports Govern. Which functions do the SOC tools you will meet in modules 05–07 support?
4. **Read the ransomware profile.** Skim the NIST IR 8374 Rev. 1 table. Pick 5 outcomes you could test in your environment this month.
5. **Optional:** the NIST CSF 2.0 Reference Tool on the NIST website lets you browse and export the framework as a spreadsheet.
6. **Trace your own policies (1 hour).** Take three real or sample policies. Write the CSF 2.0 subcategories each one serves in a header field, pick 10 target subcategories, and do the left join from §2.8 by hand. Then copy the documents into the lab's format and let `policy_lint.py --csf` check you.
7. **Fix a template.** Find any free "NIST CSF policy mapping" spreadsheet. Check five rows against the Reference Tool: two-digit IDs? Text matches the ID? PR.DS-11 = backups? GV.OC-05 = what *you* depend on?
8. **IG1 for a small office.** Fill the lab's JSON for a small business you know (a family shop, a clinic). Which IG1 Safeguards did you want to mark N/A, and is the reason really true?

---

## 4. Practice platforms

- **TryHackMe:** search for "NIST", "Frameworks" or "Governance" rooms. SOC Level 1 also touches how detection and response fit a framework.
- **HTB Academy:** search "risk", "compliance", "frameworks".
- **Free:** NIST's CSF 2.0 Quick Start Guides and the Small Business Quick Start Guide.

---

## 5. Five realistic scenarios

**1. The board asks "are we secure?"** *What happened:* the CISO needs a one-page answer. *Do:* show current vs target tier per function, three biggest gaps, and what they cost. Use the CSF names as the headings (the executive summary template is in `../12-soft-skills/templates/`).

**2. Incident response has no owner.** *What happened:* in a real incident nobody knew who may shut down a system. *Investigate:* check roles under Govern and Respond. *Do:* name an incident commander and the authority to isolate systems; add it to the policy and the playbook.

**3. Customer questionnaire.** *What happened:* a big customer asks which framework you follow. *Do:* answer honestly: "we align with NIST CSF 2.0 and are working toward ISO/IEC 27001", and show the current profile and target profile. Do not claim certification you do not have.

**4. "Show me PR.DS-11."** *What happened:* a customer's assessor picks one subcategory from your profile and asks for evidence. Your GRC tool maps it to the "Data Protection Policy". *Investigate:* PR.DS-11 is backups; check that a backup standard exists, that backups are immutable or isolated (CIS 11.4), and that the last restore test (CIS 11.5, IG2) passed. *Do:* show the backup job report, the immutability setting and the restore-test record; fix the mapping so PR.DS-11 points at the backup standard, not the general policy.

**5. The AI-made IG1 report.** *What happened:* an AI assistant filled a CIS IG1 questionnaire from your wiki and reported 95%. *Investigate:* run the rows through the scorer: N/A reasons, evidence per row, IG2 items counted as IG1, review dates. *Do:* report the checked score with the gaps and owners, and keep the AI's draft only as a starting point.

---

## 6. Common mistakes

- Thinking the CSF is a checklist to "pass". It is a way to organize and improve.
- Calling it certifiable. There is no CSF certificate.
- Skipping Govern because it feels like paperwork.
- Chasing Tier 4 everywhere without a business reason.
- Using version 1.1 function names (five functions) in new documents.
- Writing 1.1-style IDs (`ID.AM-5`, `PR.IP-4`) in a 2.0 document, or "fixing" them by adding a zero without checking the ID still exists.
- Copying a template that says PR.DS-11 is data-in-use (it is backups; data-in-use is PR.DS-10) or gives GV.OC-05 the text of GV.OC-04.
- Treating a mapping table as proof. A policy that names a subcategory is intent; the evidence is the control working.
- Saying "we meet CIS IG1" and assuming that means monitored logs, tested restores or an IR process. Those are IG2.
- Marking IG1 Safeguards N/A because "it's in the cloud". Cloud VMs are servers, cloud backups can be deleted, cloud accounts need inventories.

---

## 7. Interview questions

<details><summary><b>Q1. Name the six CSF 2.0 functions.</b></summary>
Govern, Identify, Protect, Detect, Respond, Recover.
</details>

<details><summary><b>Q2. What changed from CSF 1.1 to 2.0?</b></summary>
A new Govern function, a broader audience (all organizations), more focus on supply chain risk, and more help with profiles and implementation examples.
</details>

<details><summary><b>Q3. What does Govern cover?</b></summary>
Context, risk strategy, roles and authority, policy, oversight and supply chain risk management. It sets direction for the other five functions.
</details>

<details><summary><b>Q4. What is a profile?</b></summary>
A selection of CSF outcomes describing your current or target cybersecurity posture. The gap between them is the plan.
</details>

<details><summary><b>Q5. What are tiers?</b></summary>
Four levels (Partial, Risk Informed, Repeatable, Adaptive) describing how mature your risk management practice is.
</details>

<details><summary><b>Q6. Is the CSF a certification?</b></summary>
No. It is a voluntary framework. ISO/IEC 27001 is the certifiable standard.
</details>

<details><summary><b>Q7. Where would you put "SIEM alert triage" in the CSF?</b></summary>
Detect (adverse event analysis), with parts in Respond once an incident is declared.
</details>

<details><summary><b>Q8. Where do backups appear?</b></summary>
Protect (resilience, data security) for making them, and Recover for using them. Identify also needs to know what is backed up.
</details>

<details><summary><b>Q9. What is a community profile? Give an example.</b></summary>
A shared profile for a sector or threat. NIST IR 8374 Rev. 1 is a ransomware community profile built on CSF 2.0.
</details>

<details><summary><b>Q10. How does CSF relate to ISO 27001?</b></summary>
They map to each other. The CSF is a flexible outcome framework. ISO 27001 is a management-system standard you can be certified against. Many companies use both.
</details>

<details><summary><b>Q11. Scenario: you have to present a security gap plan to executives. How do you use the CSF?</b></summary>
Assess current vs target per function, rank gaps by risk, propose 3–5 funded actions with owners, and show progress over time using the same function names.
</details>

<details><summary><b>Q12. How many categories and subcategories does CSF 2.0 have, and how do you read PR.DS-11?</b></summary>
6 functions, 22 categories, 106 subcategories. PR.DS-11 is Protect → Data Security → subcategory 11: backups are created, protected, maintained and tested.
</details>

<details><summary><b>Q13. A spreadsheet maps your data-in-use control to PR.DS-11. Is that right?</b></summary>
No. Data in use is PR.DS-10; PR.DS-11 is backups. I would check every row of that sheet against the CSF 2.0 Reference Tool, because one copy-paste error usually means more.
</details>

<details><summary><b>Q14. What is the difference between GV.OC-04 and GV.OC-05?</b></summary>
GV.OC-04 is about what external stakeholders depend on or expect from us (our critical services). GV.OC-05 is about what we depend on (suppliers, cloud, IdP, utilities). One feeds customer commitments, the other feeds supplier and dependency risk.
</details>

<details><summary><b>Q15. Why does CSF 2.0 have gaps such as PR.DS-01, 02, 10, 11, and why is "ID.AM-5" a warning sign?</b></summary>
NIST kept 1.1 numbers where outcomes stayed and left gaps where 1.1 subcategories were moved. "ID.AM-5" uses 1.1 one-digit numbering, so the document was written against 1.1 and its mapping needs checking, not just reformatting.
</details>

<details><summary><b>Q16. How would you show that your policy library covers a target profile?</b></summary>
Each policy and standard declares its subcategories in a header; I check the IDs exist in 2.0, join them with the target profile, and list uncovered and stale-only subcategories. Then I show evidence per covered subcategory, because a declaration is intent, not proof.
</details>

<details><summary><b>Q17. What are the CIS Controls Implementation Groups?</b></summary>
Self-assessed tiers in CIS Controls v8.1: IG1 (essential cyber hygiene, 56 Safeguards), IG2 (130, includes IG1), IG3 (all 153). They tell an organisation where to start based on its size, data and staff.
</details>

<details><summary><b>Q18. A small company says it "meets IG1". What does that not tell you?</b></summary>
That logs are centralised, retained and reviewed, that restores are tested, or that a written incident response process exists. Those Safeguards (8.4, 8.9–8.11, 11.5, 17.4–17.8) are IG2. I would also ask for row-level evidence and the reasons for every N/A.
</details>

<details><summary><b>Q19. CSF, CIS Controls or ISO 27001: which would you recommend to a 40-person company with no security staff?</b></summary>
Start with CIS IG1 as the to-do list (asset and software inventory, MFA, patching, backups with an isolated copy, awareness, incident contacts), describe progress in CSF terms for management, and consider ISO 27001 later if customers ask for a certificate.
</details>

<details><summary><b>Q20. An AI tool gave you a policy-to-CSF mapping. How do you check it?</b></summary>
Validate every ID against the 2.0 Core, compare the ID's text with the claim, check direction and strength ("related to" is not "meets"), check N/A reasons, and ask for the source row. I run the IDs through a script instead of trusting my eyes.
</details>

---

## 8. Checklist

- [ ] I can list the six functions and give one example activity each.
- [ ] I can explain profiles and tiers in my own words.
- [ ] I skimmed the NIST ransomware profile and know what it is for.
- [ ] I can compare CSF and ISO 27001 in three sentences.
- [ ] I can name the 22 category IDs and read any subcategory ID (PR.DS-11 = backups, PR.DS-10 = data in use, GV.OC-05 = what we depend on).
- [ ] I can spot a 1.1 ID in a 2.0 document and know not to "fix" it by adding a zero.
- [ ] I ran `policy_lint.py --csf` and can explain covered, stale-only and uncovered.
- [ ] I can state the CIS v8.1 numbers (18 Controls, 153 Safeguards, IG1 56, IG2 130) and say what IG1 leaves out for a SOC.
- [ ] I ran `cis_ig1_scorer.py` and can explain why the claimed score and the checked score differ.

## 9. References

- NIST CSWP 29, *The NIST Cybersecurity Framework (CSF) 2.0* (26 February 2024), Appendix A (Core: 6 functions, 22 categories, 106 subcategories; note on numbering gaps): https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf
- NIST CSF 2.0 informative references, OLIR catalogue and CSF 2.0 Reference Tool: https://www.nist.gov/cyberframework/informative-references · Cybersecurity and Privacy Reference Tool (CPRT): https://csrc.nist.gov/projects/cprt
- CIS Controls v8.1 (June 2024; guide revised August 2024) and Implementation Groups (153 Safeguards; IG1 = 56): https://www.cisecurity.org/controls/v8-1 · https://www.cisecurity.org/controls/implementation-groups · https://www.cisecurity.org/controls/implementation-groups/ig1
- NIST Cybersecurity Framework (CSF) 2.0 (February 2024), NIST CSWP 29, and the CSF 2.0 Reference Tool.
- NIST IR 8374 Rev. 1, *Ransomware Risk Management: A CSF 2.0 Community Profile*.
- NIST SP 800-61 Rev. 3 (incident response, April 2025).
- CompTIA Security+ objectives, domain 5.

**Next:** [03 · ISO/IEC 27001:2022](03-iso-27001-2022.md) · Government systems and the 800-53 control catalogue: [05 · NIST RMF and SP 800-53](05-nist-rmf-and-800-53.md)
