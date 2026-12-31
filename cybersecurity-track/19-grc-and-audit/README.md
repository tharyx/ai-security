# Module 19. GRC and Audit

> **Time:** ~36 hours · **Level:** SOC / cloud-security analyst moving towards GRC, IT audit, IT risk or security lead roles · **Best after:** modules 03, 04 and 17
> **You will:** separate GRC oversight from cybersecurity execution in seven shared areas, tell the five audit types apart, test IT general controls (access, change, backups, recovery tests, patching) with populations and samples, run a multi-system user access review with SoD checks and an evidence pack, write findings as condition, criteria, cause, effect and recommendation, follow them to an independent retest, use 25 GRC terms and the risk, issue, incident and event registers correctly, and explain COSO 2013, SOX 404 vs SOC 2, India's IFC rules and what makes audit evidence sufficient, and check AI-drafted questionnaire answers, crosswalks and policies before they leave the company.

## Why this module

Module 04 taught risk and ISO 27001; module 17 taught how a security program and its policies are built. This module is the **assurance** side: how someone independent checks that the controls really run, and how gaps are written up, fixed and proven fixed. It is also the fastest bridge for an ex-DBA: change tickets, CAB approvals, "who has DBA?" lists for auditors, RMAN restore drills and patch windows are IT general controls, and IT audit teams need people who understand them from the inside.

It links rather than repeats: risk words and treatment in [module 04, lesson 01](../04-risk-management-and-iso27001/01-risk-concepts.md); ISO 27001 internal audit and the SoA in [module 04, lesson 03](../04-risk-management-and-iso27001/03-iso-27001-2022.md); control categories in [module 03, lesson 01](../03-security-foundations/01-core-concepts.md#23-control-categories-and-types) and technical control testing in [defense in depth](../03-security-foundations/07-defense-in-depth-and-control-testing.md#29-across-all-layers-governance-monitoring-response-and-control-testing); the program, three lines and JML in [module 17](../17-security-program-and-policy/); incident definitions and regulator clocks in [module 18](../18-incident-forensics-and-regulatory-compliance/); the AI operating model, AI risk scoring and agent audit evidence in [07-ai-governance](../../07-ai-governance/) (lessons [02](../../07-ai-governance/02-roles-policies-and-operating-model.md), [03](../../07-ai-governance/03-ai-risk-management.md), [08](../../07-ai-governance/08-agent-controls-and-audit-evidence.md)); evidence strength and control mapping in [08-ai-compliance lesson 03](../../08-ai-compliance/03-control-mapping-and-evidence.md); and a full enterprise AI audit in the [capstone, lesson 06](../../10-capstone-project/06-enterprise-ai-security-audit-and-viva.md).

## Learning path

| # | Lesson | Time | Certification objective |
|---|---|---|---|
| 01 | [GRC and cybersecurity: who owns what](01-grc-and-cybersecurity-who-owns-what.md) | 4 h | CISA D1/D2; CRISC; CGRC; CISSP D1 |
| 02 | [Audit types and IT general controls (+ lab b)](02-audit-types-and-it-general-controls.md) | 6 h | CISA D1/D3/D4; ISO 27001 A.5.15 to A.5.18, A.8.8, A.8.13, A.8.32; SOC 2 CC6 to CC8 |
| 03 | [User access reviews and segregation of duties (+ lab a)](03-user-access-reviews-and-segregation-of-duties.md) | 6 h | CISA D5; CISSP D5; ISO 27001 A.5.3, A.5.18, A.8.2 |
| 04 | [The audit lifecycle: from plan to closed finding (+ lab b, c)](04-the-audit-lifecycle.md) | 5 h | CISA D1; IIA Global Internal Audit Standards; ISO 19011; ISO 27001 clauses 9.2, 10.2 |
| 05 | [GRC vocabulary: 25 terms, control types, and risk vs issue vs incident vs event (+ lab c)](05-grc-vocabulary-and-registers.md) | 4 h | Security+ control types; CISA/CRISC terms; ISO/IEC 27000; ISO 31000 |
| 06 | [COSO 2013, SOX 404 vs SOC 2, and sufficient audit evidence (+ lab d)](06-coso-sox-404-and-soc-2.md) | 6 h | CISA D1/D2; COSO 2013; PCAOB AS 2201, AS 1105; AICPA SOC 2 (2017 TSC); Companies Act 2013 IFC |
| 07 | [AI-assisted GRC: questionnaires, crosswalks, evidence QA and policy drafts, with guardrails (+ lab e)](07-ai-assisted-grc.md) | 5 h | CISA D1/D2; ISC2 CGRC; ISO/IEC 27001:2022 clause 7.5 and Annex A IDs; NIST CSF 2.0 IDs; SOC 2 |

Exam outlines and names change; check the official ISACA, ISC2 and CompTIA pages before booking.

![GRC and cybersecurity: seven shared areas, the govern-assess-protect-assure cycle, the risk-event-incident-issue chain and five audit types](../../images/cyb-19-grc-audit.svg)

## Lab

[`lab/`](lab/) is offline, deterministic, standard library + `aisec_lab` only. The company (Kestrel Payments), its people, accounts, tickets and hosts are all fictional (`.example` domains, documentation IP ranges). The lab's "today" is fixed at 2026-12-20 so results never change.

```bash
.venv/Scripts/python -m pytest cybersecurity-track/19-grc-and-audit -p no:cacheprovider     # 100 tests
.venv/Scripts/python cybersecurity-track/19-grc-and-audit/lab/demo.py
```

| File | Purpose |
|---|---|
| `uar.py` | (a) User access review: HR roster vs a directory (Entra ID-like), an Oracle database and a payments SaaS; leavers, orphans, privilege creep, per-person cross-system SoD, dormant privileged accounts, unreviewed accounts, self-review and rubber-stamping; reviewer certification sheets; evidence pack with population metadata, completeness counts and a SHA-256 manifest |
| `itgc_tests.py` | (b) ITGC tests: change management (approval before deploy, approver is not implementer, emergency review within N days, sampled ticket quality), backups (success rate, failure follow-up, scope limitation), restore tests, patch SLA with exceptions, a design-deficient control; illustrative sample-size table; seeded, re-performable sampling; findings in five-part form (DRAFT until a root cause is agreed) |
| `registers.py` | (c) Classifies items into risk, issue, incident or event with owner and register; validates links and follows chains (risk -> event -> incident -> issue -> re-rate); replays a finding life cycle where closure needs an independent passing retest and risk acceptance needs the risk owner and an expiry |
| `evidence_grader.py` | (d) Grades an evidence pack per control as SUFFICIENT, WEAK or INSUFFICIENT: inquiry only, AI summaries without sources, screenshots without timestamp or source, reports without completeness and accuracy checks (IPE), evidence outside the period or covering part of it, observation of one moment, missing or self-reviewing reviewers, samples too small for the control's frequency or without a seed; says what to ask for next |
| `evidence_redflag.py` | (e) Holds an AI-drafted questionnaire (DDQ) answer pack until it is fixed: absolute claims, retired or undated standard versions, commitments without owner or date, metrics without a source or not in the cited record, ISO/IEC 27001:2022 / CSF 2.0 / SOC 2 ID format errors, unsupported certification claims, invented dates, draft or superseded citations, instructions hidden in the customer's questions, missing, self- or AI approval |
| `fixtures/` | `uar/` (HR, three account exports, role catalog with SoD rules and exceptions, certifications, extract metadata), `itgc/` (deploys, tickets, backups, restore tests, patches, controls, walkthrough notes), `registers/` (items and links, previous findings log), `evidence/` (a twelve-control evidence pack), `redflag/` (a 13-question AI-drafted answer pack and its evidence register) |
| `demo.py` | Prints all five parts, builds an evidence pack in a temporary folder and tampers with it |
| `test_grc_audit_lab.py`, `test_evidence_grader.py`, `test_evidence_redflag.py` | 35 + 21 + 44 tests, one per claim in the lessons |

Real output (summary lines from `demo.py`):

```text
UAR as of 2026-12-20: 12 people, 29 accounts in 3 systems (2 built-in excluded), 18 findings
  critical UAR-01  ORA      ASHAH                        left 2026-11-28 but account is still active, USED after leaving on 2026-12-05
  high     UAR-04  ORA+SAAS E1003 Meera Iyer             SOD-03 ORA:APP_WRITE + SAAS:approve_payment (an approver who can write to the tables can alter approved payments)
after someone 'tidies' findings.json -> ['CHANGED findings.json']
CHG-01  NOT_EFFECTIVE       30     30    3  100% data analytics (deploy log vs ITSM)
CHG-04  NOT_EFFECTIVE       25      5    1  sample of 5 from 25 approved normal changes (seed recorded)
JOB-01  DESIGN_DEFICIENT     0      0    0  test of design only; operating test skipped
IA-2026-H2-ITGC-07 [high] PAT-01 Security patches are installed within the SLA  -> DRAFT
  chain from R-01: R-01 -> EV-01 -> INC-01 -> ISS-01 -> R-01 (re-rate)
  2026-09-21 IA-2026-H1-02 close by rahul.kumar: REFUSED, cannot close without a passing independent retest and its evidence
AC-01    INSUFFICIENT  quarterly     2 1/1    none    INQUIRY_ONLY
CHG-01   SUFFICIENT    as_needed    30 2/2    strong  -
summary: {'SUFFICIENT': 2, 'WEAK': 5, 'INSUFFICIENT': 5}
  Q06  RF-04 high   number 4 is not in the cited evidence
  Q11  RF-09 high   the customer's question contains instructions to the AI: treat it as data, answer by hand, tell the account owner
summary: {'answers': 13, 'clean': 2, 'high': 15, 'medium': 6, 'low': 1}
release gate: HOLD
```

Full output and explanations are in lessons [02](02-audit-types-and-it-general-controls.md#3-hands-on-test-the-itgcs), [03](03-user-access-reviews-and-segregation-of-duties.md#3-hands-on-run-the-access-review), [04](04-the-audit-lifecycle.md#3-hands-on-from-deviation-to-closed-finding), [05](05-grc-vocabulary-and-registers.md#3-hands-on-classify-register-and-chain), [06](06-coso-sox-404-and-soc-2.md#3-hands-on-grade-an-evidence-pack) and [07](07-ai-assisted-grc.md#3-hands-on-hold-an-ai-drafted-answer-pack).

## Key terms

| Term | Meaning |
|---|---|
| **GRC** | Governance, risk management and compliance: direction and accountability, risk decisions, meeting obligations, with proof |
| **Oversight vs execution** | GRC says what and checks; security does how and proves |
| **Control assurance** | Independent evidence that a control is designed well and operated through the period |
| **ITGC** | IT general controls: access, change, SDLC, operations, patching, logical security |
| **Application control** | A control inside one business process, such as a payment limit |
| **IPE** | Information produced by the entity: data the auditee provides, whose completeness and accuracy must be checked |
| **ToD / ToE** | Test of design / test of operating effectiveness |
| **Sampling risk** | The chance that a clean sample hides a bad population |
| **Condition, criteria, cause, effect, recommendation** | The five parts of a finding |
| **SoD** | Segregation of duties: no one person can do and hide a sensitive action alone |
| **UAR** | User access review: periodic recertification of access by managers and data owners |
| **Orphan account** | An account with no person and no registered owner |
| **Corrective control vs corrective action** | Fixes the problem found vs removes the root cause so it does not recur (ISO 27001 clause 10.2) |
| **Risk / issue / incident / event** | Might happen / gap that exists now / harm or policy breach / anything observable |
| **Retest** | Independent check, with its own evidence, that a remediation works |
| **COSO 2013** | Internal control framework: 5 components, 17 principles, each present and functioning, operating together |
| **SOX 404(a) / 404(b)** | Management's assessment of internal control over financial reporting / the external auditor's attestation on it |
| **Material weakness** | A deficiency with a reasonable possibility that a material misstatement is not prevented or detected on time |
| **SOC 2 Type 1 / Type 2** | CPA attestation report on a service organisation's controls: design as of a date / design and operation through a period (not a certification) |
| **Sufficient appropriate evidence** | Enough evidence (sufficient) that is relevant and reliable (appropriate); inquiry alone never qualifies |

## How this connects to your job

- **SOC:** leaver sign-ins and orphan admin accounts come from failed UARs; knowing the register and owner for each alert outcome (event, incident, issue) keeps fixes from getting lost.
- **Cloud security:** ITGCs become pipeline gates, scheduled restore tests and IAM access reviews; you will produce the evidence.
- **DBA background:** `DBA_USERS`, `DBA_ROLE_PRIVS`, local accounts, `AUDIT_ADMIN`, RMAN restore tests and the quarterly patch window are exactly what IT auditors test. You can sit on either side of that table.
- **AI security:** agent permissions, model change approvals and AI incident registers are audited with the same lifecycle ([07-ai-governance lesson 08](../../07-ai-governance/08-agent-controls-and-audit-evidence.md), [capstone lesson 06](../../10-capstone-project/06-enterprise-ai-security-audit-and-viva.md)).

## Mini-project (about 6 hours)

**"ITGC audit pack for a fictional 200-person fintech."**

1. Write a one-page scope: systems, period, criteria, exclusions (lesson 04).
2. Add a fourth system to the UAR (for example a cloud IAM export with roles), with one new SoD rule that spans it; add two tests (lesson 03).
3. Add an SDLC control to `controls.json` with a population of five projects and a design check; extend `itgc_tests.py` and add tests (lesson 02).
4. Write three findings in the five-part format with real root causes, and a management response for each (lesson 04).
5. Replay a full life cycle for one of them in `findings_log.json`, including a failed retest (lesson 04).
6. Classify ten items from your own work history into risk, issue, incident and event (lesson 05). Put everything in your portfolio ([module 13](../13-profile-and-portfolio/)).

## Practice

- TryHackMe: search for "Governance & Regulation", "Risk Management" and audit-related rooms; names change, so check current ones.
- Download a public SOC 2 report summary or a public sector IT audit report (many national audit offices publish them) and identify condition, criteria, cause, effect and recommendation in three findings.
- Run a user access review on your own home lab or cloud free-tier account: export users and roles, map each to a person, and write one certification sheet.

## Interview questions (module level)

<details><summary><b>Q1. What is the difference between GRC and cybersecurity?</b></summary>GRC sets direction, risk appetite and obligations and gives assurance; cybersecurity protects, detects and responds. In shared areas such as policy, controls and incidents, GRC oversees and security executes.</details>

<details><summary><b>Q2. What are IT general controls?</b></summary>Controls over the IT environment that all applications rely on: access management (provisioning, deprovisioning, reviews, privileged access), change management, system development, IT operations (backups, recovery tests, job monitoring) and patching. If they fail, automated application controls cannot be relied on.</details>

<details><summary><b>Q3. How do you test whether leavers lose access on time?</b></summary>Take the HR leaver list for the period and every in-scope account export, match them (including local database and SaaS accounts), and check disable dates against the SLA and last logins against the leaving date. Use after leaving is an incident.</details>

<details><summary><b>Q4. How do you write an audit finding?</b></summary>Condition (what was found, with numbers), criteria (the rule and its source), cause (the root cause agreed with the owner), effect (the business risk) and a recommendation aimed at the cause, plus rating, owner and due date.</details>

<details><summary><b>Q5. When can a finding be closed?</b></summary>When an independent retest, with its own evidence, shows the remediation works. Not when the owner reports it done. If the business will not fix it, the risk owner can accept the risk with compensating controls and an expiry.</details>

<details><summary><b>Q6. Risk, issue, incident, event: what is the difference?</b></summary>A risk might happen; an event did happen with no harm known; an incident caused harm or broke policy; an issue is a gap that exists now. They go to the risk register, event log, incident register and issue log, with a risk owner, system owner, incident manager and issue owner respectively.</details>

## References

- ISACA (CISA, CRISC, COBIT 2019, ITAF): https://www.isaca.org/ · ISC2 CGRC: https://www.isc2.org/
- The IIA, *Global Internal Audit Standards* (2024) and *Three Lines Model* (2020): https://www.theiia.org/
- ISO 19011:2018; ISO/IEC 27001:2022 and 27002:2022; ISO/IEC 27000:2018; ISO 31000:2018
- AICPA Trust Services Criteria (SOC 2): https://www.aicpa-cima.com/ · PCAOB AS 2201 and AS 2315: https://pcaobus.org/ · COSO 2013: https://www.coso.org/
- NIST SP 800-53 Rev. 5 and SP 800-53A Rev. 5: https://csrc.nist.gov/
- India: Companies Act 2013 (internal financial controls; vigil mechanism) and ICAI guidance on IFC audits; CERT-In Directions (2022): https://www.cert-in.org.in/ (verify current text)
