# 02. Audit types and IT general controls

> **Module:** 19 · GRC and Audit · **Time:** ~6 hours
> **You will:** tell the five audit types apart and see where they overlap, explain IT general controls (ITGCs) and how they differ from application controls, write test procedures with evidence and sample sizes for access, change, operations, patching, logical security and SDLC, map ITGCs to SOX, ISO/IEC 27001 Annex A, SOC 2 and NIST SP 800-53, explain why auditors now look at culture, and run the ITGC test lab.
> **Certification map:** ISACA CISA domains 1, 3 and 4; ISO/IEC 27001:2022 Annex A 5.15 to 5.18, 8.2, 8.8, 8.13, 8.25, 8.32; AICPA Trust Services Criteria CC6 to CC8 (verify at source).
> **Lab:** [`lab/itgc_tests.py`](lab/itgc_tests.py) with [`lab/fixtures/itgc/`](lab/fixtures/itgc/).

---

## In one minute

- There are five common audit types: **financial, operational, IT, compliance and culture**. They overlap all the time; a payment-approval test is financial *and* IT *and* compliance.
- **IT general controls** are the controls around the systems (who can get in, how changes reach production, whether backups and jobs run, whether patches are applied). **Application controls** are inside one system (a three-way match, a payment limit). If ITGCs fail, nobody can rely on the application controls.
- Every ITGC test has the same shape: **control objective, population, test procedure, sample, evidence, conclusion**.
- When the full population is in a system, test **100% with a script**. Sample only when a human must inspect each item.
- Auditors increasingly test **culture**: whether people can speak up without retaliation, and whether incentives reward hiding problems. Security depends on the same culture: people who report their own mistakes quickly.

---

## 1. Why it matters in a SOC / cloud-security job

- The evidence for ITGCs comes from systems you run: the directory, the PAM tool, the CI/CD pipeline, the backup console, the vulnerability scanner, the SIEM. An analyst who can export a clean, complete population saves the audit team days.
- ITGC failures are often security problems: a deploy without approval is how a malicious change gets in; a leaver account is how data walks out.
- Cloud makes ITGCs code: an approval gate in the pipeline, a scheduled restore test, an SCP that blocks disabling CloudTrail. The [defense in depth lesson](../03-security-foundations/07-defense-in-depth-and-control-testing.md#29-across-all-layers-governance-monitoring-response-and-control-testing) covers *technical* control testing; this lesson covers the *audit* view of the same controls.

---

## 2. Understand it

### 2.1 The five audit types

| Type | Question it answers | What auditors look at (examples) | Usually done by | Security link |
|---|---|---|---|---|
| **Financial** | Are the numbers in the financial statements fairly stated? | Cash balances, receivables, inventory counts, asset values, lease accounting | External auditor (statutory), internal audit | Depends on ITGCs over the finance systems; fraud via access and SoD |
| **Operational** | Is the process efficient and effective? | Staffing, wait times, backlogs, overtime, error rates, processing time | Internal audit, consultants | SOC metrics: alert backlog, time to triage, analyst overtime |
| **IT** | Are systems and data controlled, available and secure? | User access, patch management, backups, recovery tests, system changes | IT auditors (internal or external) | This module; your evidence |
| **Compliance** | Are we following laws, rules and contracts? | Procurement rules, grant terms, filing deadlines, contract terms, regulator directions | Compliance, internal audit, regulators | CERT-In, DPDP, RBI, PCI DSS duties ([module 18](../18-incident-forensics-and-regulatory-compliance/README.md)) |
| **Culture** | Do behaviours match the stated values? | Leadership behaviour, incentives, speaking up, retaliation | Internal audit with HR, ethics office | Whether people report phishing clicks, near misses and their own mistakes |

### 2.2 Where they overlap

| Situation | Audit types involved | Why |
|---|---|---|
| A finance clerk can create a beneficiary and approve a payment to it | Financial + IT + compliance | Fraud risk in the numbers, an access control failure, and a breach of the payment-approval policy |
| Backups succeed but restores are never tested | IT + operational | Control failure and an unproven RTO promised to the business |
| A vendor holds an admin account nobody owns | IT + compliance + third party | Orphan privileged access, and a likely breach of the contract's access clause |
| Staff do not report a misdirected email full of customer data because the last person who did was blamed | Culture + compliance + IT | A notifiable breach may be hidden; the clock under the DPDP Rules or GDPR keeps running |
| A sales bonus rewards closing deals before security review | Culture + operational + IT | Incentives push people to skip the control |

This overlap is what **control assurance** means in practice: one control (for example "payments need a second approver who cannot create beneficiaries") can give comfort to the financial auditor, the IT auditor and the compliance team at once. Map it once, test it once, and reuse the evidence ("test once, comply many" in [08-ai-compliance lesson 03](../../08-ai-compliance/03-control-mapping-and-evidence.md#23-one-control-set-many-frameworks)).

### 2.3 IT general controls vs application controls

| | IT general controls (ITGC) | Application controls |
|---|---|---|
| Scope | All applications on the platform | One business process in one application |
| Examples | Access provisioning and reviews, change management, backups, job monitoring, patching | Three-way match, payment approval limit, mandatory field checks, interest calculation |
| Who runs them | IT, security, DBAs, platform teams | The application (automated) or business users (manual) |
| Test approach | Design walkthrough, then operating effectiveness over the period, often sampled | Automated: test once with good ITGCs ("benchmarking"); manual: sample like any manual control |
| Why they matter | If ITGCs fail, an automated application control may have been changed or bypassed, so it cannot be relied on | Directly prevent or detect errors in transactions |

The key idea for interviews: **ITGCs are the foundation.** If a developer can deploy to production without approval (failed change ITGC), the auditor cannot assume the payment-limit check in the code is the one that was tested.

### 2.4 The IT general controls

Each row is a control objective, what the auditor does, what evidence they want, and how much they test. Sample sizes are illustrative (see [lesson 04, section 2.3](04-the-audit-lifecycle.md#23-sampling)).

| Domain | Control objective | Test procedure | Evidence | Typical test size |
|---|---|---|---|---|
| **Access: provisioning** | New access is approved by the right person before it is granted | Take new accounts and role grants in the period from the system; trace each to an approved request dated before the grant | Account creation export, access request tickets | Sample by population (event-driven) |
| **Access: deprovisioning** | Leavers lose access within the SLA | Match the HR leaver list to account status and last login in every in-scope system | HR leaver report, account exports with disable dates | 100% by script |
| **Access: user access review** | Access is recertified on time by the right reviewer, and revocations are carried out | Re-perform one review; check completeness of the reviewed population, reviewer independence, and that "revoke" decisions were executed | Review exports, reviewer sign-off, post-review account export | Each quarterly review (2 of 4 in a year is common) |
| **Access: privileged** | Admin and DBA access is limited, approved, logged and monitored | List all privileged accounts; check owners, approvals, PAM vaulting, session logs reviewed | PAM inventory, `DBA_ROLE_PRIVS` export, log review sign-offs | 100% of the list |
| **Change management** | Production changes are authorised, tested and approved before deployment; emergency changes are reviewed after | Reconcile the deploy log to the change tool; check approval date, approver independence, test evidence, post-implementation review | Pipeline or deploy log (system-generated), change tickets | 100% by script for dates and names; sample for ticket content |
| **SDLC** | New systems and major changes follow a secure development process | Pick projects; check requirements, security review, test sign-off, go-live approval, data migration checks | Project documents, threat model, test reports | Sample of projects |
| **Operations: backups** | Backups run, failures are followed up | Job history for critical systems: success rate, every failure has a ticket | Backup console export, incident tickets | 100% of the log retention window |
| **Operations: recovery tests** | Restores are tested within the RTO on a schedule | Latest restore test per critical system: date, result, time to restore vs RTO | Restore test records, DR test report | All critical systems |
| **Operations: job monitoring** | Failed scheduled jobs (batch, ETL, payment files) are detected and resolved | Job failure report; trace failures to tickets and resolution | Scheduler logs, tickets, daily sign-off | Sample of days |
| **Patch management** | Security patches are applied within SLA or have an approved exception | Patch age per host against the SLA; exceptions approved and not expired | VM tool export, exception register | 100% by script |
| **Logical security** | Authentication and logging settings meet the standard | Inspect password and MFA policies, lockout, session timeouts, audit settings, log forwarding | Configuration exports, screenshots only if nothing better exists | Each in-scope system |

**DBA angle.** For Oracle, the auditor will ask for `DBA_USERS` (account status, created, last login), `DBA_ROLE_PRIVS` and `DBA_SYS_PRIVS` (who holds `DBA`, `SYSDBA`, `AUDIT_ADMIN`, `SELECT ANY TABLE`), the profile settings, and the unified audit policies. The control details are in [module 11, lesson 02](../11-database-security/02-oracle-security-controls.md). Run the query with a read-only account and keep the exact SQL; the query is part of the evidence.

### 2.5 How auditors gather evidence

| Method | What it means | Strength | Example |
|---|---|---|---|
| **Inquiry** | Ask the control owner | Weakest; never enough alone | "Do you review emergency changes?" |
| **Observation** | Watch the control happen | Point in time only | Watch the CAB meeting |
| **Inspection** | Examine documents or records | Good if records are system-generated | Read the approved change ticket |
| **Re-performance** | The auditor runs the control again | Strongest | Re-run the leaver-vs-account comparison and get the same result |
| **Data analytics** | Script the test over the whole population | Strong and complete, if the data is complete and accurate | The lab's CHG-01: every deploy matched to a ticket |

The evidence-strength ladder, freshness and hashing are covered in [08-ai-compliance lesson 03](../../08-ai-compliance/03-control-mapping-and-evidence.md#24-what-auditors-accept-as-evidence) and [07-ai-governance lesson 08](../../07-ai-governance/08-agent-controls-and-audit-evidence.md#25-evidence-quality-what-makes-an-auditor-say-yes).

### 2.6 Mapping ITGCs to the frameworks you will meet

Control numbers below are as we understand the current versions; check the official text before you put them in an audit report.

| ITGC area | SOX ITGC domain (ICFR) | ISO/IEC 27001:2022 Annex A | SOC 2 (2017 TSC) | NIST SP 800-53 Rev. 5 |
|---|---|---|---|---|
| Provisioning, deprovisioning, reviews | Access to programs and data | 5.15 access control, 5.16 identity management, 5.18 access rights | CC6.1, CC6.2, CC6.3 | AC-2 |
| Privileged access | Access to programs and data | 8.2 privileged access rights | CC6.1, CC6.3 | AC-6 |
| Segregation of duties | Access to programs and data | 5.3 segregation of duties | CC5.1 (control activities), CC6.3 | AC-5 |
| Change management | Program changes | 8.32 change management | CC8.1 | CM-3 |
| SDLC | Program development | 8.25 secure development life cycle | CC8.1 | SA-3, SA-8 |
| Backups and restore tests | Computer operations | 8.13 information backup | A1.2, A1.3 (availability) | CP-9, CP-4 |
| Job monitoring and IT incidents | Computer operations | 8.16 monitoring activities | CC7.2 to CC7.4 | SI-4, IR-4 |
| Patching | Computer operations (often), or logical security | 8.8 management of technical vulnerabilities | CC7.1 | SI-2, RA-5 |

Notes, all to verify at source:

- **SOX** (US Sarbanes-Oxley Act, sections 302 and 404) applies to companies listed in the US, including Indian subsidiaries of US-listed groups and US-listed Indian companies. Auditors use the PCAOB standards and often the COSO 2013 framework.
- **India's equivalent** is internal financial controls (IFC): the Companies Act 2013 asks the statutory auditor to report on internal financial controls over financial reporting (section 143(3)(i)), with ICAI guidance. ITGC testing for IFC looks very similar to SOX ITGC testing. Sector regulators (RBI, SEBI, IRDAI) add their own IT audit expectations ([module 18, lesson 04](../18-incident-forensics-and-regulatory-compliance/04-sector-regulation-finance-health-payments.md)).
- **SOC 2 Type I** reports on design at a point in time; **Type II** reports on operating effectiveness over a period (commonly 6 to 12 months). Reading a vendor's SOC 2 report is a core third-party risk skill.
- **ISO 27001** certification audits sample Annex A controls listed in your Statement of Applicability ([module 04, lesson 03](../04-risk-management-and-iso27001/03-iso-27001-2022.md#24-statement-of-applicability-soa)).
- COSO's 17 principles, SOX 404(a) vs 404(b), and a full SOX 404 vs SOC 2 comparison are in [lesson 06](06-coso-sox-404-and-soc-2.md#28-sox-404-vs-soc-2-side-by-side).

### 2.7 The culture audit, and why security culture matters

A culture audit asks whether people behave the way the policies say. It does not count controls; it looks for signals.

| Area | What auditors look for | Signals of a problem | Security version |
|---|---|---|---|
| **Leadership behaviour** | Do leaders follow the rules they set? | Executives exempt from MFA "for convenience"; leaders override controls | The CEO's assistant shares the CEO's password |
| **Incentives** | What do bonuses and targets reward? | Targets that can only be met by skipping a control | Release bonuses tied to dates, not to passing security review |
| **Speaking up** | Can people raise concerns safely and through more than one channel? | Few reports; reports only after people leave; anonymous channel unused | Nobody reports phishing clicks; incidents found by the SOC, never by staff |
| **Retaliation** | What happens to people who raise concerns? | Reporters moved, sidelined or blamed | The analyst who escalated a missed alert is blamed for it |

How auditors test culture: anonymous surveys, focus groups, interviews at several levels, analysis of whistleblower and grievance cases (how many, how fast closed, outcomes for reporters), exit interview themes, and comparing incentives with risk appetite. In India, listed companies must run a vigil (whistleblower) mechanism under the Companies Act and SEBI listing rules; check the current text.

**Why security cares.** Your detection depends on people. A culture that punishes mistakes gives you a low phishing click rate and a near-zero report rate, which is the worst combination ([module 17, lesson 04](../17-security-program-and-policy/04-people-security-and-workforce.md#24-measuring-awareness)). Blameless post-incident reviews ([module 12](../12-soft-skills/README.md)) and a "thank you for reporting" response are culture controls.

---

## 3. Hands-on: test the ITGCs

The fixtures describe the second-half 2026 audit of a fictional payments company (Kestrel Payments): 30 production deploys, 29 change tickets, 30 days of backup history, restore tests, 10 patch records and a control set with design attributes.

```bash
.venv/Scripts/python cybersecurity-track/19-grc-and-audit/lab/itgc_tests.py
```

Real output (the workpaper part; the findings part is in [lesson 04](04-the-audit-lifecycle.md#3-hands-on-from-deviation-to-closed-finding)):

```text
IA-2026-H2-ITGC  period 2026-07-01 to 2026-12-15  as of 2026-12-20  seed 'IA-2026-H2-ITGC/kestrel'
control conclusion         pop tested  exc  method
CHG-01  NOT_EFFECTIVE       30     30    3  100% data analytics (deploy log vs ITSM)
        x DEP-1009 (2026-08-16): deployed with no ticket
        x DEP-1017: ticket CR-2017 is 'draft', never approved
        x DEP-1024: CR-2024 approved 2 day(s) AFTER deployment
CHG-02  NOT_EFFECTIVE       28     28    1  100% data analytics (approver vs implementer)
        x DEP-1013: CR-2013 approved and deployed by rahul.kumar
CHG-03  NOT_EFFECTIVE        3      3    2  100% of emergency changes
        x DEP-1020: reviewed after 9 days (limit 5)
        x DEP-1028: emergency change never reviewed
CHG-04  NOT_EFFECTIVE       25      5    1  sample of 5 from 25 approved normal changes (seed recorded)
        sample: DEP-1019, DEP-1030, DEP-1004, DEP-1002, DEP-1008
        x DEP-1019: CR-2019 missing test evidence
BKP-01  NOT_EFFECTIVE       60     60    3  100% of the backup job log
        x PAYDB: 27/30 succeeded (90.0%), below target 95%
        x PAYDB: failed backup on 2026-11-23 has no incident ticket
        x PAYDB: failed backup on 2026-12-07 has no incident ticket
        - scope limitation: the backup tool keeps 30 days of history (2026-11-16 to 2026-12-15), the audit period has 168 days
        - PAYHUB-INT: 29/30 succeeded (96.7%)
BKP-02  NOT_EFFECTIVE        3      3    1  latest restore test for every system
        x PAYDB: last restore test 2026-07-14 is 159 days old (limit 90)
        - FILESRV: restored in 6.0 h on 2026-02-10 (RTO 24 h, 313 days ago)
        - PAYHUB-INT: restored in 2.5 h on 2026-11-02 (RTO 4 h, 48 days ago)
PAT-01  NOT_EFFECTIVE       10     10    3  100% of patch records (VM tool export)
        x db-prod-01.kestrel.example ORA-CPU-2026-10 (critical): installed after 30 days (SLA 15)
        x app-prod-02.kestrel.example OS-KB-2026-1201 (critical): STILL OPEN after 19 days (SLA 15)
        x file-01.kestrel.example OS-KB-2026-1102 (high): STILL OPEN after 48 days (SLA 30)
        - app-prod-03.kestrel.example OS-KB-2026-1201: open 19 days, covered by EXC-PAT-12 until 2027-01-31 (host taken out of the load-balancer pool; WAF virtual patch rule enabled)
JOB-01  DESIGN_DEFICIENT     0      0    0  test of design only; operating test skipped
```

### How to read it

- **CHG-01** compares the *deploy log* (from the pipeline, system-generated) with the *change tool*. Starting from the deploy log is the point: if you start from tickets, you never see deploys that had no ticket (DEP-1009). The approval two days after deployment (DEP-1024) is a classic "retro-approval".
- **CHG-02** population is 28, not 30: the two deploys without an approved ticket have no approver to compare. Always say why a population shrank.
- **CHG-03** tests every emergency change because there are only three.
- **CHG-04** is the only sampled test: a person has to open each ticket and judge the test evidence. One deviation in five makes the control **not effective**; for a key control the tolerable deviation is usually zero. Notice that the full population has two more bad tickets the sample did not catch (the tests prove it). That is **sampling risk**, and it is why you script whatever you can.
- **BKP-01** reports a **scope limitation**: the tool keeps 30 days of history, so the auditor cannot test the whole period. A good audit says so in the report rather than quietly testing what exists.
- **BKP-02** uses the *latest* test per system. PAYHUB-INT failed its October test (9 hours against a 4-hour RTO) but passed in November, so it is fine now; PAYDB has not been tested for 159 days.
- **PAT-01** treats an approved, unexpired exception with compensating controls as compliant but still lists it, so nothing is hidden.
- **JOB-01** has no procedure and no owner. That is a **design deficiency**: there is nothing to test for operating effectiveness, so the test stops at design.

### Break it yourself (predict first, then run)

1. In `fixtures/itgc/controls.json`, change `emergency_review_days` to 10. Which CHG-03 deviation disappears?
2. Change `sample_seed` to your own name. Does CHG-04 still find a deviation? Why is that a problem for the auditor, and why must the seed be recorded before testing?
3. Set the expiry of `EXC-PAT-12` in `patch_exceptions.json` to `2026-12-10`. How many PAT-01 deviations now?
4. Run `.venv/Scripts/python -m pytest cybersecurity-track/19-grc-and-audit -p no:cacheprovider -k "change or patch"`.

---

## 4. Scenario: the auditor's first week at a fintech

You join the internal audit team of a fictional Indian NBFC as an IT auditor. The audit committee wants ITGC comfort for the loan management system before the statutory auditor's IFC work.

1. **Understand the system:** application, database (Oracle), hosting (one cloud region), interfaces (credit bureau, payment gateway), and who supports it.
2. **Walk through each ITGC** with its owner: ask them to show, not tell. For change management, watch one change go from ticket to deploy.
3. **Get populations from systems,** not from people: the pipeline deploy log, `DBA_USERS`, the directory export, the backup console. Record the query, time and person for each (lesson 03, section 2.3).
4. **Test** with scripts where possible and samples where needed; record the seed.
5. **Look sideways:** the DBA team approves its own changes when the manager is on leave (CHG-02). That is an IT finding, but it also weakens the financial auditor's reliance on the loan interest calculation. Tell them early.
6. **Report** findings in the five-part format (lesson 04) and agree root causes with owners before the report goes out.

---

## 5. Common mistakes

- Starting the change test from the ticket system instead of the deploy log, so unticketed changes are invisible.
- Accepting a population from a spreadsheet the auditee typed. Ask for the system export and the query.
- Testing operating effectiveness of a control that has no design. Stop at design and report the gap.
- Sampling when the whole population is already in a database.
- Treating culture as "soft" and out of scope. Many large frauds and breaches had warning signs that staff did not feel safe to raise.

---

## 6. Interview questions

<details><summary><b>Q1. Name the five common audit types.</b></summary>Financial (are the numbers right), operational (is the process efficient), IT (are systems controlled and secure), compliance (are we following laws and contracts) and culture (do behaviours match values). They overlap; one control can support several.</details>

<details><summary><b>Q2. What is the difference between an ITGC and an application control?</b></summary>An ITGC covers the environment all applications run in: access, change, operations, patching. An application control sits in one process, such as a payment limit. If ITGCs fail, you cannot rely on automated application controls, because they could have been changed or bypassed.</details>

<details><summary><b>Q3. How would you test change management?</b></summary>Get the production deploy log for the period from the pipeline. Match every deploy to a ticket in the change tool. Check the ticket was approved before deployment, the approver was not the implementer, emergency changes were reviewed within the standard's window, and (on a sample) that test evidence and a backout plan were attached.</details>

<details><summary><b>Q4. Why start the change test from the deploy log rather than the tickets?</b></summary>Because the risk is changes that have no ticket. Starting from tickets only proves that ticketed changes were approved. Starting from what actually reached production finds the unapproved ones.</details>

<details><summary><b>Q5. What is inquiry, and why is it not enough?</b></summary>Inquiry is asking the control owner how the control works. People describe the process as designed, not as it runs. Auditors corroborate inquiry with inspection, observation or re-performance.</details>

<details><summary><b>Q6. What is a SOC 2 Type II report and how is it different from Type I?</b></summary>Both are reports by an independent auditor on a service organisation's controls against the AICPA Trust Services Criteria. Type I covers the design at a point in time; Type II covers design and operating effectiveness over a period, so it is far more useful for vendor risk.</details>

<details><summary><b>Q7. Why would an auditor look at incentives in a culture audit?</b></summary>Because people do what they are rewarded for. If targets can only be met by skipping a control, the control will be skipped, and staff will not speak up if raising concerns has hurt others.</details>

<details><summary><b>Q8. Backups run every night. Is the backup control effective?</b></summary>Not yet proven. You also need failures followed up, a success rate within the standard, and a recent restore test within the RTO. Backups that are never restored are a hope, not a control.</details>

---

## 7. Checklist

- [ ] I can give one example where financial, IT and compliance audits overlap.
- [ ] I can write the objective, procedure, evidence and test size for each ITGC domain.
- [ ] I explained every line of the lab output, including the scope limitation and the design deficiency.
- [ ] I can map change management to SOX, ISO/IEC 27001, SOC 2 and NIST SP 800-53.
- [ ] I can name four culture signals and the security version of each.

---

## 8. References

- ISACA, *CISA Review Manual* and the ITAF audit and assurance framework: https://www.isaca.org/
- PCAOB AS 2201 (audit of internal control over financial reporting) and AS 2315 (audit sampling): https://pcaobus.org/
- COSO *Internal Control: Integrated Framework* (2013): https://www.coso.org/
- AICPA Trust Services Criteria (SOC 2): https://www.aicpa-cima.com/
- ISO/IEC 27001:2022 and ISO/IEC 27002:2022 (control guidance)
- NIST SP 800-53 Rev. 5 and SP 800-53A Rev. 5 (assessment procedures): https://csrc.nist.gov/
- ICAI, *Guidance Note on Audit of Internal Financial Controls over Financial Reporting*: https://www.icai.org/ (verify current edition)
- The IIA, resources on auditing culture: https://www.theiia.org/

---

Previous: [01. GRC and cybersecurity](01-grc-and-cybersecurity-who-owns-what.md) · [Module home](README.md) · Next: [03. User access reviews and SoD](03-user-access-reviews-and-segregation-of-duties.md)
