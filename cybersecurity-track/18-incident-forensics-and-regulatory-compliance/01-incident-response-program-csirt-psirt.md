# 01. The incident response program: CSIRT, PSIRT, sharing and exercises

> **Module:** 18 · Incident Forensics and Regulatory Compliance · **Time:** ~6 hours
> **You will:** define what counts as an incident in your organisation, design the reporting channels, tell a CSIRT from a PSIRT, run product vulnerability intake to a published advisory, share information safely (ISACs, CERT-In, TLP 2.0), and plan tabletop exercises that test the program rather than the people.
> **Certification map:** NIST SP 800-61 Rev. 3; NIST CSF 2.0 GV, DE, RS, RC; ISO/IEC 27001:2022 A.5.24–A.5.28; ISO/IEC 27035; ISO/IEC 29147 and 30111 (PSIRT); CySA+ and GCIH incident-handling objectives.
> **Lab:** [`lab/psirt_intake.py`](lab/psirt_intake.py) (part c of [`lab/demo.py`](lab/demo.py)).

---

## In one minute

- You already know the **incident lifecycle** from [module 05, lesson 05](../05-soc-fundamentals/05-incident-response-nist-800-61.md). This lesson is about the **program** around it: definitions, authority, channels, teams, sharing and practice.
- An **event** is anything observable. An **incident** is an event that harms, or threatens, confidentiality, integrity or availability, or breaks a policy. A **breach** is an incident with a legal meaning (usually personal data), and it starts legal clocks (lesson 03).
- A **CSIRT** handles incidents in the systems *you run*. A **PSIRT** handles vulnerabilities in the products *you ship*. Different inputs, different outputs (case closure vs public advisory), same need for speed and evidence.
- Share early and safely: **ISACs**, **CERT-In** and **TLP 2.0** labels. Share indicators and techniques, not personal data.
- A program you have not exercised does not exist. Tabletops find the missing phone number, the unclear authority and the 03:00 approval that nobody can give.

---

## 1. Why it matters in a SOC / cloud-security job

The SOC is where incidents are *noticed*. Whether they are *handled well* depends on decisions made months earlier: who may declare an incident, who may isolate the payments server, who talks to the regulator, where the PSIRT mailbox goes. Interviewers for incident lead and security engineer roles ask about these program pieces, and regulators (RBI, SEBI, NYDFS, HIPAA auditors) ask to see them in writing.

---

## 2. Understand it

### 2.1 Event, incident, breach: write the definitions down

| Term | Plain meaning | Example | Who decides |
|---|---|---|---|
| **Event** | Anything observable in a system or network | A failed login | Nobody; it is just data |
| **Alert** | An event a rule or person flagged for review | 50 failed logins from one IP | SOC triage |
| **Incident** | An event that harms or threatens CIA, or violates policy | Password spray succeeded on one account | Incident manager, per the policy |
| **Breach** (legal sense) | An incident that meets a law's definition, usually unauthorised access to personal data | That account's mailbox held customer KYC files | Legal / DPO, with facts from the IR team |
| **Reportable incident** | An incident on a regulator's list | CERT-In's list includes, for example, unauthorised access to IT systems and data breaches | Incident manager + compliance |

Write these into the **incident response policy**, together with severity levels ([module 05, lesson 05, section 2.4](../05-soc-fundamentals/05-incident-response-nist-800-61.md)). A vague definition causes two failures: people do not report ("it was only a phishing click"), and legal clocks start before anyone notices (lesson 03).

> **Tip.** Say "incident" in case notes and "breach" only after legal has decided. The word "breach" in an email can become evidence that you knew about a notifiable event at that time.

### 2.2 How incidents are reported: design the channels

| Channel | Source | Design rule |
|---|---|---|
| Detection tools | SIEM, EDR, cloud alerts | Routed to the SOC queue with severity ([06 SIEM](../06-siem-sentinel-splunk/), [07 EDR](../07-edr-xdr-mdr/)) |
| Staff | "I clicked a link", "my laptop was stolen" | One easy channel (report button, phone, chat). No blame for fast reporting |
| Help desk | Password resets, odd calls | Script for escalation: unusual reset requests, voice-clone suspicion ([module 14](../14-defending-against-ai-driven-attacks/)) |
| Customers and partners | "We got a strange invoice from you" | A monitored security contact; contract clauses that require partners to tell you |
| Researchers | Vulnerabilities in your products and sites | `security.txt` (RFC 9116) and a disclosure policy pointing to the PSIRT |
| Authorities | CERT-In, law enforcement, a regulator telling *you* | A named point of contact (CERT-In requires one) and a 24x7 route |
| Suppliers | "Our platform was breached" | Contract notification duties and a third-party incident playbook ([04 third-party risk](../04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md)) |

### 2.3 The IR program, aligned with NIST SP 800-61 Rev. 3

Rev. 3 (April 2025) treats incident response as part of risk management and maps it to the CSF 2.0 functions. Use it to check your program has all its parts:

| CSF 2.0 function | Program element | Evidence an auditor asks for |
|---|---|---|
| **Govern** | IR policy, definitions, authority to act, roles (RACI), regulatory duties | Approved policy, authority matrix, legal register |
| **Identify** | Asset and data inventory, critical services, lessons learned feeding improvement | Asset register, service map, improvement log |
| **Protect** | Logging, backups, hardening, training, playbooks ready | Log retention settings (CERT-In: 180 days), training records |
| **Detect** | Monitoring, triage, declaration criteria | Use cases, triage SLAs, declaration records |
| **Respond** | Playbooks, containment authority, evidence handling, communications, notifications | Case files, custody logs, notification records |
| **Recover** | Restore order, verification, return to normal, post-incident review | Restore tests, review reports, closed actions |

Pre-approved containment authority is covered in depth in [module 14, lesson 02](../14-defending-against-ai-driven-attacks/02-leadership-decisions-before-the-incident.md). Roles inside one incident (commander, scribe, comms) are in [module 05, lesson 05](../05-soc-fundamentals/05-incident-response-nist-800-61.md).

### 2.4 CSIRT vs PSIRT (and other response teams)

| | CSIRT | PSIRT |
|---|---|---|
| **Protects** | The organisation's own systems and data | Customers who run the organisation's products |
| **Typical input** | Alerts, user reports, threat intel | Researcher reports, customer cases, coordinator (CERT/CC, CERT-In) notices, internal findings |
| **Main output** | Contained incident, case report, lessons | Fixed release, **security advisory**, CVE record |
| **Clock** | Minutes to hours (containment), legal clocks | Days to weeks (fix SLA), disclosure date (often 90 days) |
| **Standards** | NIST SP 800-61, ISO/IEC 27035 | ISO/IEC 30111 (handling), ISO/IEC 29147 (disclosure), FIRST PSIRT Services Framework |
| **Works with** | SOC, IT, legal, comms | Engineering, product management, support, legal, comms |

Other teams you will meet: **national CSIRTs** (CERT-In in India, which also runs advisories and coordination), **coordination centres** (CERT/CC), **sector teams** (in Indian banking, IDRBT's IB-CART is a sharing centre; verify current names), and **MSSP/MDR** teams that act as your CSIRT under contract ([07 EDR/MDR](../07-edr-xdr-mdr/)).

> **They meet in one place.** When a vulnerability in *your* product is exploited at *your* customers and in *your* own SaaS, the PSIRT owns the fix and advisory, and the CSIRT owns your own exposure. Agree in advance who leads, or both teams will email the same customer different stories.

### 2.5 The PSIRT workflow

1. **Intake.** A monitored address and web form, an acknowledgement within a set time (the lab uses 3 days), a ticket per report.
2. **Triage.** In scope? Duplicate? Reproducible? Score it (CVSS; see [08 scoring](../08-vulnerability-management/03-scoring-and-prioritization.md)) and set a fix target. **Known exploitation shortens the target**, as with KEV in vulnerability management.
3. **Remediation.** Engineering fixes and backports to supported versions; QA confirms the fix and checks for variants.
4. **Disclosure.** An advisory with affected and fixed versions, score, workarounds, credit and a timeline; a CVE through a CNA. Coordinated with the reporter; 90 days from report is a common default.
5. **Feedback.** Root cause into secure development (threat modelling, tests), metrics (time to acknowledge, time to fix, re-opened fixes).

For AI products the process is the same, with extra rules on scope, safe harbour and what not to publish: see [AI vulnerability scoring and disclosure](../../02-llm-security/ai-vuln-scoring-and-disclosure/README.md).

### 2.6 Information sharing and coordination

| Mechanism | What it is | Use it for |
|---|---|---|
| **ISACs / ISAOs** | Sector sharing groups (FS-ISAC, Health-ISAC; Indian sector centres) | Early warning, indicators, playbooks from peers |
| **CERT-In** | India's national CSIRT under the IT Act | Mandatory reporting (lesson 03), advisories, vulnerability coordination |
| **NCIIPC** | India's agency for critical information infrastructure | Protected systems in critical sectors |
| **Threat-intel platforms** | MISP, STIX 2.1 over TAXII 2.1 | Machine-readable sharing ([05 threat intel](../05-soc-fundamentals/04-threat-intelligence-basics.md)) |
| **TLP 2.0** | FIRST's labels: TLP:RED, AMBER, AMBER+STRICT, GREEN, CLEAR | Saying how far a report may travel |

Rules that keep sharing safe:

- Share **indicators and techniques**, not customer personal data. Strip names and account numbers.
- Respect TLP. AMBER+STRICT means your organisation only, not your clients.
- Ask legal once, in advance, which sharing is pre-approved (indicators to the ISAC: yes; incident narrative naming a customer: needs approval).
- Record what you shared and when. Regulators may ask, and so may the next incident.

### 2.7 Playbooks, tabletops and training

| Exercise | What happens | Tests | Cost |
|---|---|---|---|
| **Walk-through** | Read the playbook step by step together | Is the document complete and current? | Low |
| **Tabletop** | Facilitator gives injects; people talk through decisions | Authority, communication, legal and notification decisions | Low to medium |
| **Functional / simulation** | Teams actually perform steps in test systems | Tools, access, timings | Medium |
| **Full-scale / red or purple team** | Realistic attack against production-like systems | Detection, response and recovery end to end | High |

Good tabletop design: one realistic scenario per session, the **legal and comms people in the room**, a real clock (see [module 14, lesson 04, section 2.6](../14-defending-against-ai-driven-attacks/04-containment-and-recovery-at-ai-speed.md)), at least one inject that starts a **regulatory clock** (run `breach_clock.py` live), and written actions with owners. CISA publishes free tabletop packages (CTEPs) you can adapt.

> **From DBA to security**
> A playbook is a runbook, and a tabletop is the DR switchover rehearsal. You know the rehearsal always finds something: an expired password on the standby, a missing tnsnames entry, a manager who must approve but is on leave. Incident exercises find the same kinds of gaps.

---

## 3. From DBA to security

| DBA practice | IR program equivalent |
|---|---|
| Severity 1 database outage definition and call tree | Incident definition, severity scheme, escalation contacts |
| Oracle Critical Patch Update advisories you consumed | The advisories your PSIRT now *writes* |
| My Oracle Support SR with the vendor | PSIRT intake from researchers and customers |
| DR rehearsal with a stopwatch | Tabletop with a real clock |
| Change advisory board pre-approved standard changes | Pre-approved containment actions |

---

## 4. Hands-on: PSIRT intake to advisory

```bash
.venv/Scripts/python cybersecurity-track/18-incident-forensics-and-regulatory-compliance/lab/demo.py
```

Real output, part (c). Five reports arrive for a fake product, Acme EdgeGW:

```text
=== (c) PSIRT: intake -> triage -> advisory ===
  R-101 ACCEPTED     Critical severity: 30-day fix target. CVSS 9.8 Critical, fix by 2026-10-31, disclose by 2026-12-30
  R-102 DUPLICATE    same root cause as R-101.
  R-103 ACCEPTED     Medium severity: 90-day fix target. CVSS 6.1 Medium, fix by 2027-01-31, disclose by 2027-01-31
  R-104 OUT_OF_SCOPE 'marketing website' is not a product component; route to the CSIRT/web team.
  R-105 ACCEPTED     exploited in the wild: emergency fix target. CVSS 7.8 High, fix by 2026-11-27, disclose by 2027-02-18

ACME-SA-2026-0001  Acme EdgeGW: Authentication bypass in the web admin login handler
  CVE-2099-10001 | Critical 9.8 | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
  affected: 3.1.0, 3.1.1, 3.2.0
  fixed in: 3.2.1
  workaround: Restrict the admin interface to the management VLAN
  credit: researcher-a (credited as 'A. Researcher') (also reported: R-102)
  timeline: received 2026-10-01; acknowledged 2026-10-02; triaged 2026-10-05; fix_released 2026-10-28
  publish now? YES - fixed version released

ACME-SA-2026-0002  Acme EdgeGW: Reflected XSS in the help page search parameter
  CVE-2099-10002 | Medium 6.1 | CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
  affected: 3.1.0, 3.1.1, 3.2.0, 3.2.1, 3.3.0
  fixed in: not yet (planned 3.3.1)
  workaround: Disable the online help page in Settings > System
  credit: researcher-c
  timeline: received 2026-11-02; acknowledged 2026-11-04; triaged 2026-11-09
  publish now? NO - embargo until fix or 2027-01-31

ACME-SA-2026-0003  Acme EdgeGW: Local privilege escalation via the diagnostics helper, seen exploited
  CVE-2099-10003 | High 7.8 | CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H | KNOWN EXPLOITED
  affected: 3.1.0, 3.1.1, 3.2.0, 3.2.1
  fixed in: 3.3.0
  workaround: Disable the diagnostics helper service
  credit: national CSIRT (coordinator)
  timeline: received 2026-11-20; acknowledged 2026-11-20; triaged 2026-11-21; fix_released 2026-11-25
  publish now? YES - fixed version released
```

### How to read this

- **Four different decisions from five reports.** The duplicate is linked, not discarded, so the second reporter can be thanked and the advisory lists it. The out-of-scope report is *routed* (to the CSIRT or web team), not ignored: a missing DMARC record is still a real issue for someone.
- **Exploitation beats the score.** R-105 is "only" 7.8 but exploited, so it gets the 7-day emergency target, the same logic as KEV-first prioritisation in [module 08](../08-vulnerability-management/03-scoring-and-prioritization.md).
- **The CVSS calculator is reused** from the [AI vulnerability scoring lab](../../02-llm-security/ai-vuln-scoring-and-disclosure/lab/aivss.py), not copied. One scoring function in the company means one number in every report.
- **Publishing rule.** Publish when a fix exists, or when the disclosure date arrives without a fix (then with the workaround). `test_advisory_versions_credit_and_publish_rules` checks both branches.

### Break it yourself

1. Set R-103's `exploited` to `true`. Predict the new fix date. Is the advisory still embargoed?
2. Add R-106: a report on version 2.9.0, which is not in `releases`. What should triage do? Add a test.
3. Change `disclosure_days` to 45 (CERT/CC's long-standing default). Which advisory becomes publishable today?

---

## 5. Three realistic scenarios

1. **A researcher tweets that you ignored them for 60 days.** *Response:* find the report (it went to a former employee's mailbox). Acknowledge publicly and privately, agree a date, fix the intake: shared mailbox, ticket per report, acknowledgement SLA monitored.
2. **The ISAC shares TLP:AMBER+STRICT indicators; your MSSP asks for them.** *Response:* AMBER+STRICT stays inside your organisation. Ask the source for permission or for a TLP:GREEN version.
3. **A tabletop reveals nobody knows who files with CERT-In at 02:00 on a Sunday.** *Response:* name a primary and backup, store the reporting format and portal access in the IR binder, and test it in the next exercise.

---

## 6. Common mistakes

- No written definition of "incident", so reporting depends on who is on shift.
- Using the word "breach" in early emails before legal has decided.
- A PSIRT address that nobody monitors, or a disclosure policy without safe harbour.
- Sharing raw case data (with customer names) with an ISAC.
- Tabletops without legal, comms or the business owner, so every decision looks easy.
- Exercises with no written actions, so the same gap appears next year.

---

## 7. Interview questions

<details><summary><b>Q1. What is the difference between an event, an incident and a breach?</b></summary>An event is anything observable. An incident is an event that harms or threatens confidentiality, integrity or availability, or breaks policy. A breach is a legal term, usually unauthorised access to personal data, and it can start notification deadlines. The IR team supplies facts; legal decides whether it is a breach.</details>

<details><summary><b>Q2. How is a PSIRT different from a CSIRT?</b></summary>A CSIRT responds to incidents in the organisation's own environment and closes cases. A PSIRT handles vulnerabilities in products the organisation ships: intake from researchers and customers, triage, fix with engineering, coordinated disclosure, advisory and CVE. They must coordinate when the same flaw affects both the product and internal systems.</details>

<details><summary><b>Q3. What goes into a good security advisory?</b></summary>Identifier and CVE, title, affected and fixed versions, severity with the CVSS vector, whether it is known to be exploited, workarounds, credit, a timeline and how to get the fix. Not exploit code.</details>

<details><summary><b>Q4. How does NIST SP 800-61 Rev. 3 change the way you build an IR program?</b></summary>It frames incident response as part of risk management, organised by the CSF 2.0 functions. So the program includes governance (policy, authority, legal duties), preparation in Identify and Protect, and recovery and improvement, not only the analyst's response steps.</details>

<details><summary><b>Q5. What would you share with an ISAC after an incident?</b></summary>Indicators (hashes, domains, IPs), techniques mapped to ATT&CK, detection logic and what worked, labelled with TLP. Not customer personal data and not details legal has not approved. Record what was shared.</details>

<details><summary><b>Q6. What makes a tabletop exercise useful?</b></summary>A realistic scenario for one business service, the decision-makers present (legal, comms, business owner), a real clock, injects that force authority and notification decisions, and written actions with owners and due dates that are tracked to closure.</details>

<details><summary><b>Q7. What does TLP:AMBER+STRICT mean?</b></summary>Share only inside your own organisation on a need-to-know basis. Plain TLP:AMBER also allows sharing with clients who need it to protect themselves. Check FIRST's current TLP 2.0 definitions.</details>

---

## 8. Checklist

- [ ] I wrote definitions of event, incident, breach and reportable incident for one organisation.
- [ ] I listed every reporting channel and who monitors it 24x7.
- [ ] I can explain CSIRT vs PSIRT with an example where they meet.
- [ ] I ran part (c) of the lab and did one "break it" task.
- [ ] I designed one tabletop with a regulatory-clock inject.

---

## 9. References

- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- ISO/IEC 27035 (incident management), ISO/IEC 29147 (disclosure), ISO/IEC 30111 (handling): https://www.iso.org/
- FIRST PSIRT Services Framework and CSIRT Services Framework: https://www.first.org/standards/frameworks/
- FIRST TLP 2.0: https://www.first.org/tlp/
- CERT-In (reporting, advisories): https://www.cert-in.org.in/
- RFC 9116 security.txt: https://www.rfc-editor.org/rfc/rfc9116
- CISA Tabletop Exercise Packages: https://www.cisa.gov/resources-tools/services/cisa-tabletop-exercise-packages
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World* (Omar Santos, 4th ed., Pearson), chapter 9: the sections on incident definitions, the IR program, CSIRTs and PSIRTs, information sharing and tabletop exercises. The book follows SP 800-61 Revision 2; Rev. 3 (April 2025) replaced it, so use the CSF 2.0 mapping in section 2.3.
