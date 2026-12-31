# 04. The audit lifecycle: from plan to closed finding

> **Module:** 19 · GRC and Audit · **Time:** ~5 hours
> **You will:** walk an IT audit from planning and scoping through walkthroughs, test of design, test of operating effectiveness and sampling, to findings written as condition, criteria, cause, effect and recommendation; find a root cause rather than a symptom; handle the management response; and run remediation, independent retest and closure, including risk acceptance and overdue escalation.
> **Certification map:** ISACA CISA domain 1 (the audit process); IIA Global Internal Audit Standards (2024); ISO 19011:2018; ISO/IEC 27001:2022 clauses 9.2 and 10.2 (verify at source).
> **Lab:** [`lab/itgc_tests.py`](lab/itgc_tests.py) (findings) and [`lab/registers.py`](lab/registers.py) (finding life cycle) with [`lab/fixtures/registers/findings_log.json`](lab/fixtures/registers/findings_log.json).

---

## In one minute

- An audit is a project with a fixed shape: **plan, scope, walk through, test design, test operation, evaluate, report, follow up**.
- **Test of design** asks "if this control ran as described, would it meet the objective?" **Test of operating effectiveness** asks "did it actually run, every time, through the period?" Fail design, and you stop there.
- **Sample** only when a person must inspect each item; draw it from the full population with a recorded seed so anyone can re-perform it.
- A finding has five parts: **condition** (what is), **criteria** (what should be), **cause** (why), **effect** (so what), **recommendation** (what to do). No agreed cause, no issued finding.
- A finding is **closed only after an independent retest passes with evidence**. Not when the owner says "done".

---

## 1. Why it matters in a SOC / cloud-security job

- You will be on the receiving end first: auditors will walk through your controls, request populations and test samples. Knowing what they need cuts weeks of back-and-forth.
- Security teams run their own assurance too: control self-assessments, ISO 27001 internal audits ([module 04, lesson 03](../04-risk-management-and-iso27001/03-iso-27001-2022.md#25-internal-audit-and-management-review)), purple-team retests. The same lifecycle applies.
- Writing a finding well is the same skill as writing a good incident report: facts, standard, cause, impact, action ([module 12, lesson 02](../12-soft-skills/02-incident-reports-and-case-notes.md)).

---

## 2. Understand it

### 2.1 The lifecycle at a glance

| Phase | What happens | Output |
|---|---|---|
| **1. Planning** | Risk-based annual plan from the audit universe (systems, processes, vendors), regulator requirements and past findings | Annual audit plan approved by the audit committee |
| **2. Scoping** | Objectives, systems, period, criteria (which standard or law), exclusions, team, timeline | Engagement memo or letter; kickoff meeting |
| **3. Evidence request** | List of populations and documents the auditee must provide | PBC ("prepared by client") request list |
| **4. Walkthrough** | Follow one transaction end to end with the control owner; confirm understanding | Process narrative or flowchart, risk and control matrix (RCM) |
| **5. Test of design (ToD)** | Would the control, as designed, meet the objective? | Design conclusion per control |
| **6. Test of operating effectiveness (ToE)** | Did it run as designed through the period? Analytics or samples | Workpapers with population, sample, results |
| **7. Evaluate deviations** | Is each exception real? Is the control effective? How severe? | Control conclusions; draft findings |
| **8. Root cause and draft findings** | Agree facts and cause with the owner | Draft findings in the five-part format |
| **9. Management response** | Owner agrees (or not), names one person and a date | Action plans |
| **10. Report** | Findings, ratings, overall opinion | Audit report to management and the audit committee |
| **11. Follow-up** | Track action plans; escalate overdue items | Findings tracker |
| **12. Retest and closure** | Independent retest of the fix; close or reopen | Retest workpaper; closed finding |

The end-to-end audit of an AI estate in the capstone ([10-capstone-project lesson 06](../../10-capstone-project/06-enterprise-ai-security-audit-and-viva.md#24-running-the-audit-end-to-end)) and the CERT-In AI audit phases ([08-ai-compliance lesson 06](../../08-ai-compliance/06-cert-in-ai-security-audit.md#23-the-six-audit-phases)) follow the same shape.

### 2.2 Test of design vs test of operating effectiveness

| | Test of design (ToD) | Test of operating effectiveness (ToE) |
|---|---|---|
| Question | If it runs as described, does it meet the objective? | Did it run as described, consistently, over the period? |
| Timing | A point in time | The whole audit period |
| Methods | Inquiry plus inspection of the procedure and one walkthrough | Inspection, re-performance, analytics over a population or sample |
| Example pass | Change standard requires approval before deploy, the pipeline blocks unapproved deploys | All 30 deploys in the period had approvals dated before deployment |
| Example fail | No procedure and no owner (lab JOB-01) | 3 of 30 deploys without a valid approval (lab CHG-01) |
| If it fails | Do not test operation; report a design deficiency | Report an operating deficiency |
| SOC 2 analogy | Type I report | Type II report |

### 2.3 Sampling

When the whole population sits in a system, script the test over 100% of it. Sample when a person must look at each item (does the test evidence actually test the change?).

**Sample size.** The lab uses a common rule-of-thumb table. Real sizes come from your audit methodology (firm, regulator, or internal audit manual), so verify there.

| How often the control runs | Illustrative sample | Event-driven ("as needed") population | Illustrative sample |
|---|---|---|---|
| Annual | 1 | 1 to 4 | All |
| Quarterly | 2 | 5 to 12 | 2 |
| Monthly | 2 | 13 to 52 | 5 |
| Weekly | 5 | 53 to 365 | 20 |
| Daily | 20 | More than 365 | 25 |
| Many times a day | 25 | | |

**Rules that matter more than the number:**

- **Population completeness first.** Reconcile the population with the system (the UAR lesson's IPE checks). A perfect sample of an incomplete list is worthless.
- **Random and re-performable.** The lab ranks every item by `sha256(seed|id)` and takes the first *n*. Record the seed *before* testing; anyone can reproduce the sample, and the auditee cannot pick the good ones.
- **Tolerable deviations.** For a key control, the usual expectation is zero deviations in the sample. One deviation means the control is not effective; you may extend testing to understand the size of the problem, but you do not "average it away".
- **Sampling risk.** A clean sample does not prove a clean population. In the lab, the sample finds one ticket without test evidence; the full population has three.
- Automated controls: test one instance when ITGCs over that system are effective, and re-test when the configuration changes.

### 2.4 Evidence quality

| Property | Meaning | Lab example |
|---|---|---|
| **Sufficient** | Enough to support the conclusion | 30 of 30 deploys, not "a few we looked at" |
| **Relevant** | Tests the objective, not something near it | Approval *date before deploy*, not just "approval exists" |
| **Reliable** | System-generated, from an independent source, hard to edit | Pipeline deploy log over a screenshot of the change tool |
| **Timely** | Covers the period under audit | Backup history covers 30 of 168 days: a scope limitation, reported |
| **Re-performable** | Another auditor gets the same result | Recorded seed, query and extract metadata |
| **Integrity** | Unchanged since collection | SHA-256 manifest in the UAR evidence pack |

The evidence-strength ladder (re-performance down to screenshots and interviews) is in [08-ai-compliance lesson 03](../../08-ai-compliance/03-control-mapping-and-evidence.md#24-what-auditors-accept-as-evidence). Sufficiency vs appropriateness, the seven audit procedures, why inquiry alone is never enough, the reliability ladder, IPE checks and red flags, with a script that grades an evidence pack, are in [lesson 06, section 2.10](06-coso-sox-404-and-soc-2.md#210-sufficient-appropriate-audit-evidence).

### 2.5 Writing a finding: the five parts

| Part | Question | Good | Weak |
|---|---|---|---|
| **Condition** | What did we find? (facts, numbers, examples) | "1 of 3 systems tested: PAYDB's last restore test was 2026-07-14, 159 days ago" | "Restore testing is not done properly" |
| **Criteria** | What should be true, and where is it written? | "STD-OPS-02 s.4: restore test within RTO every 90 days for critical systems" | "Best practice says test regularly" |
| **Cause** | Why did it happen? (the root, not the symptom) | "The calendar's owner moved teams in July; it was never reassigned" | "The DBA forgot" |
| **Effect** | So what? (risk in business terms) | "Recovery of payments data within the 4-hour RTO is unproven" | "Non-compliance with the standard" |
| **Recommendation** | What should change? (addresses the cause) | "Name an owner and a deputy for the calendar; record time-to-restore against RTO" | "Do a restore test" |

Add an ID, title, **rating** (high, medium, low by likelihood and impact), the owner, the agreed date and evidence references. The CERT-In AI audit guidelines use the same structure with severity levels and corrective action plans ([08-ai-compliance lesson 06](../../08-ai-compliance/06-cert-in-ai-security-audit.md#25-findings-opinions-and-follow-up)).

### 2.6 Root cause: get past the symptom

Ask "why?" until the answer is something the organisation can change in its **process, ownership, technology or incentives**, not a person's bad day.

| Why? | Answer (lab BKP-02) |
|---|---|
| Why was PAYDB not restore-tested? | The test was not scheduled after July |
| Why was it not scheduled? | The person who scheduled it moved to cloud security |
| Why did that stop the tests? | The calendar was in her personal reminders; no owner field in the control library |
| Root cause | Control ownership is tied to a person, not a role, and moves are not checked against the control library |

Now the recommendation changes from "do a test" to "assign controls to roles, add control ownership to the mover checklist". That fixes this control and the next one that would have failed the same way. In ISO 27001 language this is **corrective action** (clause 10.2): action to remove the cause so the nonconformity does not happen again (lesson 05 explains how this differs from a *corrective control*).

In the lab, PAT-01 has no agreed root cause yet, so the finding stays **DRAFT** and cannot be issued.

### 2.7 Management response and action plans

| Response | Meaning | What the auditor does |
|---|---|---|
| **Agree** | Facts and risk accepted; action plan given | Record owner, actions, due date |
| **Partly agree** | Facts accepted, but the fix or the timeline is different | Check the alternative still addresses the cause; note the difference |
| **Disagree on facts** | The condition is wrong | Re-check evidence; correct the finding if the auditee is right |
| **Accept the risk** | No fix; the business lives with it | Needs the risk owner's signature, compensating controls and an expiry; escalate high risks to the audit committee |

Good action plans have **one named owner** (a person, not a team), concrete steps, a realistic date, and say what evidence will prove completion.

### 2.8 Remediation, retest and closure

The lab models this as a state machine. Refused moves are the point of the exercise.

| State | How you get there | Rule |
|---|---|---|
| NEW | Drafted by the auditor | |
| ISSUED | `issue` | Needs one named owner, a due date and a management response |
| IN_REMEDIATION | `start`, or a failed retest | |
| READY_FOR_RETEST | `submit` | Needs remediation evidence |
| VALIDATED | `retest` with result pass | Retester must be independent of the remediation owner and the risk owner; needs its own workpaper |
| CLOSED | `close` | Only from VALIDATED with retest evidence |
| RISK_ACCEPTED | `accept_risk` | Only the named risk owner; needs compensating controls and an expiry date |

Also tracked: **overdue** days past the due date (escalate to the audit committee), **reopened** count after failed retests, and **acceptance expiry** (an expired acceptance reopens the finding). A **repeat finding** (the same control failing in the next audit) is usually rated higher and reported separately: the lab's H2 finding on emergency changes (CHG-03) repeats H1-03, which is still in remediation.

---

## 3. Hands-on: from deviation to closed finding

### 3.1 Findings from the ITGC tests

```bash
.venv/Scripts/python cybersecurity-track/19-grc-and-audit/lab/itgc_tests.py
```

Real output (two of the eight findings):

```text
IA-2026-H2-ITGC-06 [high] BKP-02 Restore tests prove recovery within the RTO  -> READY_TO_ISSUE
    condition      1 exception(s) in 3 item(s) tested (latest restore test for every system): PAYDB: last restore test 2026-07-14 is 159 days old (limit 90).
    criteria       STD-OPS-02 s.4: a restore test within RTO every 90 days for critical systems and every 365 days for others.
    cause          The restore-test calendar was owned by the DBA who moved to cloud security in July; it was never reassigned.
    effect         Backups that have not been restored recently may not work, and the RTO promised to the business is unproven.
    recommendation Assign the restore-test calendar to a named owner with a deputy; record each test with time to restore against RTO.
IA-2026-H2-ITGC-07 [high] PAT-01 Security patches are installed within the SLA  -> DRAFT
    condition      3 exception(s) in 10 item(s) tested (100% of patch records (VM tool export)): db-prod-01.kestrel.example ORA-CPU-2026-10 (critical): installed after 30 days (SLA 15); app-prod-02.kestrel.example OS-KB-2026-1201 (critical): STILL OPEN after 19 days (SLA 15); file-01.kestrel.example OS-KB-2026-1102 (high): STILL OPEN after 48 days (SLA 30).
    criteria       Vulnerability Management Standard STD-VM-01: critical within 15 days, high within 30, medium within 90, unless an approved exception exists.
    cause          MISSING: agree the root cause with the owner before issuing
    effect         Known vulnerabilities on payment systems stay open longer than the company accepted.
    recommendation Track patch age per host in the VM tool and escalate items at 75% of SLA.
```

The condition is generated from the test results, so it always matches the workpaper. The cause comes from `fixtures/itgc/walkthrough_notes.json`: what the owner and auditor agreed in interviews. PAT-01 has none yet, so it is **DRAFT**. Patch SLAs and exceptions are explained in [module 08, lesson 04](../08-vulnerability-management/04-remediation-operations-and-db-patching.md#21-patch-slas).

### 3.2 Following up the previous audit's findings

```bash
.venv/Scripts/python cybersecurity-track/19-grc-and-audit/lab/registers.py
```

Real output (the follow-up part):

```text
=== finding follow-up (as of 2026-12-20) ===
  IA-2026-H1-01 [high]   READY_FOR_RETEST Quarterly access review not performed for PayHub  (OVERDUE 50 days (due 2026-10-31); reopened 1x after a failed retest)
  IA-2026-H1-02 [high]   CLOSED           Oracle audit trail not sent to the SIEM
  IA-2026-H1-03 [medium] IN_REMEDIATION   Emergency changes not reviewed after implementation  (OVERDUE 20 days (due 2026-11-30))
  IA-2026-H1-04 [medium] RISK_ACCEPTED    DBAs can approve their own database changes  (accepted by sanjay.bose until 2027-03-31)
  2026-08-15 IA-2026-H1-04 accept_risk by rahul.kumar: REFUSED, only the risk owner (sanjay.bose) can accept this risk, not rahul.kumar
  2026-09-21 IA-2026-H1-02 close by rahul.kumar: REFUSED, cannot close without a passing independent retest and its evidence
  2026-10-02 IA-2026-H1-01 retest by anita.desai: REFUSED, retester anita.desai is not independent of the remediation owner / risk owner
```

### How to read it

- **H1-02** is the model path: the DBA forwarded the audit trail, tried to close it himself the next day (refused), internal audit retested 25 sampled records in the SIEM, and audit closed it.
- **H1-01** shows why retests matter. The owner ran the Q3 review and tried to retest it herself (refused). The independent retest **failed**: three items approved in 12 seconds and a mover's `DBA` kept (the same evidence the UAR lab found). It reopened, was resubmitted on 18 December, and is still overdue.
- **H1-03** is overdue, and the H2 audit found the same control failing (CHG-03). Report it as a **repeat finding**.
- **H1-04** was accepted by the right person (the Head of IT as risk owner, not the DBA who benefits) with a compensating control and an expiry. The H2 audit's CHG-02 deviation (a DBA approving his own change) falls under this acceptance, so the auditor's job becomes testing the **compensating control**: is the weekly change-log review really happening and signed?

### Break it yourself (predict first, then run)

1. In a copy of `findings_log.json`, add a `close` action for IA-2026-H1-01 dated 2026-12-19. What is refused, and why?
2. Add a passing `retest` by `ia.auditor` for H1-01, then a `close`. What is the final state, and does the overdue count still show?
3. Add a `"PAT-01"` root cause to `fixtures/itgc/walkthrough_notes.json` (for example "patch windows for payment hosts need business sign-off, which takes two weeks") and rerun `itgc_tests.py`. What changes in the status? Does your cause lead to a better recommendation than the one in `controls.json`?

---

## 4. Scenario: "That finding is unfair"

The Head of IT at a fictional fintech reads the draft finding on emergency changes and pushes back: "Two late reviews out of three is not a pattern. We were firefighting."

1. **Check the facts together.** Show the population (all three emergency changes in the period) and the dates. The facts are not disputed.
2. **Separate condition from judgement.** The standard says 5 days; it is his own standard. The deviation rate is 2 of 3.
3. **Find the cause together.** Nobody owns post-implementation reviews and the tool sends no reminder. Firefighting explains the delay; the lack of an owner explains why nobody caught it afterwards.
4. **Agree a proportionate fix.** An automatic review task with a 5-day due date and escalation. Cheap, and it fixes the cause.
5. **Note the repeat.** This is the second audit in a row with the same issue (H1-03). The rating stays medium, but the report shows it as a repeat, and the audit committee sees it.

A finding is not an accusation. The best findings are written so that the owner can take them to their own manager to get budget or headcount.

---

## 5. Common mistakes

- Testing operating effectiveness of a control whose design already fails.
- Hand-picking samples, or letting the auditee choose them.
- Findings with a symptom as the cause ("staff forgot") and a recommendation that repeats the criteria ("follow the standard").
- Letting the control owner close their own finding, or retest their own fix.
- Risk acceptances with no expiry, signed by someone who is not the risk owner.
- Not reporting scope limitations (missing logs, short retention), so the report claims more than the evidence supports.

---

## 6. Interview questions

<details><summary><b>Q1. What is the difference between a test of design and a test of operating effectiveness?</b></summary>Design asks whether the control, as described, would meet its objective. Operating effectiveness asks whether it actually ran as described throughout the period. If design fails, you report a design deficiency and do not test operation.</details>

<details><summary><b>Q2. What are the five parts of an audit finding?</b></summary>Condition (what we found), criteria (what should be, with the source), cause (root cause), effect (risk or impact) and recommendation (what to change, aimed at the cause). Plus rating, owner, due date and evidence references.</details>

<details><summary><b>Q3. How do you choose a sample?</b></summary>Confirm the population is complete, choose a size from the methodology based on how often the control runs or how many times it ran, then draw randomly from the full population with a recorded seed so it can be re-performed. If the data is all in a system, test 100% with a script instead.</details>

<details><summary><b>Q4. You find one deviation in a sample of 25 for a key control. Is the control effective?</b></summary>Usually not: for key controls the tolerable deviation rate in the sample is normally zero. Understand the cause, consider extending testing to size the problem, and report it. Do not ignore it as a one-off without evidence.</details>

<details><summary><b>Q5. Why can't the control owner close their own finding?</b></summary>Closure needs independent evidence that the fix works. The owner has an interest in closing it. An independent retest, with its own workpaper, is what gives the audit committee assurance.</details>

<details><summary><b>Q6. What is a root cause, and how do you find it?</b></summary>The underlying reason in process, ownership, technology or incentives that, if fixed, stops the problem repeating. Ask "why?" until you reach something the organisation controls, not a person's mistake.</details>

<details><summary><b>Q7. Management wants to accept the risk instead of fixing a finding. What do you need?</b></summary>The named risk owner's approval (not the person who benefits), the residual risk, compensating controls, an expiry date and a review. High risks above appetite go to the audit or risk committee.</details>

<details><summary><b>Q8. What is a scope limitation?</b></summary>Something that stops the auditor testing all of the planned scope, such as logs kept for only 30 days in a 168-day period. It must be reported so readers know what the conclusion does and does not cover.</details>

---

## 7. Checklist

- [ ] I can list the twelve lifecycle phases and the output of each.
- [ ] I can explain ToD vs ToE with a lab example of each failing.
- [ ] I can draw a re-performable sample and explain sampling risk.
- [ ] I rewrote one weak finding into the five-part format with a real root cause.
- [ ] I can explain why each of the three refused actions in the lab was refused.

---

## 8. References

- The IIA, *Global Internal Audit Standards* (2024; effective 2025): https://www.theiia.org/
- ISO 19011:2018, *Guidelines for auditing management systems*
- ISACA, ITAF (IT Audit Framework) and *CISA Review Manual*: https://www.isaca.org/
- PCAOB AS 2315, *Audit Sampling*: https://pcaobus.org/ · AICPA *Audit Guide: Audit Sampling*
- ISO/IEC 27001:2022 clause 9.2 (internal audit) and 10.2 (nonconformity and corrective action)

---

Previous: [03. User access reviews and SoD](03-user-access-reviews-and-segregation-of-duties.md) · [Module home](README.md) · Next: [05. GRC vocabulary and registers](05-grc-vocabulary-and-registers.md)
