# 05. GRC vocabulary: 25 terms, control types, and risk vs issue vs incident vs event

> **Module:** 19 · GRC and Audit · **Time:** ~4 hours
> **You will:** use 25 core GRC terms correctly with real examples, name all control types (preventive, detective, corrective, recovery, deterrent, compensating, directive) and tell corrective controls from corrective actions, separate a risk, an issue, an incident and an event by status, owner, action and register, and link them into chains in the lab.
> **Certification map:** ISACA CISA and CRISC terminology; Security+ control types; ISC2 CC and CISSP Domain 1; ISO/IEC 27000:2018 vocabulary; ISO 31000:2018 (verify at source).
> **Lab:** [`lab/registers.py`](lab/registers.py) with [`lab/fixtures/registers/items.json`](lab/fixtures/registers/items.json).

---

## In one minute

- GRC people judge you by your words. "Risk", "issue", "incident" and "breach" mean different things, go to different owners and land in different registers.
- **Risk** might happen. **Event** did happen, no harm known. **Incident** did happen and caused harm or broke policy. **Issue** is a gap that exists now and needs fixing.
- They often form a chain, **risk -> event -> incident -> issue**, and the issue then changes the risk rating. Not always: most events never become incidents, and some incidents leave no new issue because the controls worked.
- Controls come in types by what they do. A **corrective control** fixes the problem after it is found (patch, quarantine, revoke, roll back). A **recovery control** brings the service back (restore, failover). A **corrective action** (ISO 27001 clause 10.2) is different again: it removes the root cause so it does not happen again.

---

## 1. Why it matters in a SOC / cloud-security job

- Saying "breach" in a case note when you mean "incident" can start legal clocks or create evidence against the company ([module 18, lesson 01](../18-incident-forensics-and-regulatory-compliance/01-incident-response-program-csirt-psirt.md#21-event-incident-breach-write-the-definitions-down)).
- If you log a control gap as an incident, it gets closed when the incident is contained, and the gap stays open. If you log an incident as an issue, nobody contains it.
- Interviews for GRC, audit and senior SOC roles test this vocabulary directly.

---

## 2. Understand it

Each table uses examples from the fictional Kestrel Payments in this module's lab. The basic risk words (asset, threat, vulnerability, inherent risk, appetite, tolerance) are in [module 04, lesson 01](../04-risk-management-and-iso27001/01-risk-concepts.md#21-the-words) and not repeated here.

### 2.1 Governance terms

| Term | Plain meaning | Example | Do not confuse with |
|---|---|---|---|
| **Governance** | How the organisation is directed and held to account: who decides, on what, and how they check | The board's risk committee approves the security strategy and reviews audit findings quarterly | Management (running the work day to day) |
| **Policy** | A short, approved statement of what must happen and why | "Access to customer data is granted on least privilege and reviewed every quarter for privileged users" | A procedure (the steps) |
| **Procedure** | Step-by-step instructions for one task, traced to a policy or standard | "How to run the quarterly PAYDB privileged access review: export `DBA_ROLE_PRIVS`, send sheets, execute revokes, re-export" | A guideline (advice, optional) |
| **Accountability** | One person answers for the outcome, even if others do the work | The Head of Finance is accountable for who can approve payments, though IAM grants the access | Responsibility (doing the work; can be shared) |
| **Delegation** | Formally passing authority for a task to someone else, within limits, while keeping accountability | The Head of Finance delegates holiday payment approval to an AP clerk for two weeks under exception EX-07 | Abdication (handing over and no longer checking) |

The full policy hierarchy is in [module 17, lesson 02](../17-security-program-and-policy/02-policy-hierarchy-and-writing-policy.md); RACI and the operating model in [07-ai-governance lesson 02](../../07-ai-governance/02-roles-policies-and-operating-model.md#22-raci-who-does-what).

### 2.2 Risk terms

| Term | Plain meaning | Example | Do not confuse with |
|---|---|---|---|
| **Risk** | Something that might happen and would affect objectives; likelihood combined with impact | "Ransomware encrypts PAYDB and backups cannot be restored within 4 hours" | An issue (already true) |
| **Likelihood** | How probable the risk is in a period | "Possible (3 of 5): restore tests are old, backups are immutable" | Frequency of past events (an input, not the same thing) |
| **Impact** | How bad it would be: money, customers, law, safety, reputation | "Payments down for a day: about 40,000 customers affected, regulator reporting, penalties" | Likelihood |
| **Risk owner** | The person accountable for deciding how the risk is treated | Head of Finance owns the payments-outage risk; the DBA team owns some of the controls | Control owner (runs one control) |
| **Residual risk** | Risk left after current controls | Inherent 20 (4 x 5); with immutable backups and an untested restore, residual 12; with a passing quarterly restore test, 8 | Inherent risk (before controls) |

Scoring inherent and residual risk, and why evidence must back the residual score, is covered in [07-ai-governance lesson 03](../../07-ai-governance/03-ai-risk-management.md#26-scoring-inherent-residual-and-why-evidence-matters).

### 2.3 Compliance terms

| Term | Plain meaning | Example | Do not confuse with |
|---|---|---|---|
| **Obligation** | Something you must do because of a law, regulator, contract or your own policy | Report certain cyber incidents to CERT-In within 6 hours; keep ICT logs for 180 days (verify the current Directions) | A best practice (optional) |
| **Compliance** | Meeting obligations, and being able to show it | Evidence pack showing every critical patch met the SLA or had an approved exception | Security (you can be compliant and insecure) |
| **Exception** | Approved, documented, time-limited permission to deviate from a rule, with compensating controls | EXC-PAT-12: a host stays unpatched until 31 January, taken out of the load balancer pool, with a WAF virtual patch | A violation (unapproved deviation) |
| **Breach** (compliance sense) | Failing to meet an obligation | Reporting an incident to the regulator after the deadline; storing card data against PCI DSS | A *data* breach (unauthorised access to personal data, a legal term) |
| **Incident** (compliance sense) | An event that harms or threatens systems or data, or breaks policy, and may trigger reporting duties | A leaver's database account was used to query 1,200 customer rows | An event (no harm established) |

Exceptions are handled in [07-ai-governance lesson 02](../../07-ai-governance/02-roles-policies-and-operating-model.md#25-exceptions-the-safety-valve) and, for patches, [module 08, lesson 04](../08-vulnerability-management/04-remediation-operations-and-db-patching.md#23-exceptions-and-risk-acceptance).

### 2.4 Audit terms

| Term | Plain meaning | Example | Do not confuse with |
|---|---|---|---|
| **Audit** | An independent, planned, evidence-based check against criteria | IA-2026-H2-ITGC: internal audit tests seven IT general controls for July to December | An assessment (often by the team itself) |
| **Finding** | A gap between what is and what should be, written with condition, criteria, cause, effect and recommendation | "PAYDB last restore test 159 days old; standard requires 90" | An observation (minor, no formal action required) |
| **Root cause** | The underlying reason that, if fixed, stops it happening again | Control ownership tied to a person who moved teams, not to a role | The symptom ("the test was not done") |
| **Remediation** | The actions taken to fix the finding and its cause | Assign the restore calendar to the DBA team lead role with a deputy; schedule tests; run one | A workaround |
| **Retest** | An independent check that the fix works, with its own evidence | Internal audit samples 25 audit records in the SIEM after the forwarding fix | The owner saying "done" |

The full lifecycle is in [lesson 04](04-the-audit-lifecycle.md).

### 2.5 Control terms

| Term | Plain meaning | Example | Do not confuse with |
|---|---|---|---|
| **Control** | Anything that reduces a risk: a policy, process, technical setting or physical measure, with an owner | "Production deploys are blocked unless the ticket is approved" | A tool (a tool may implement many controls, or none) |
| **Preventive** | Stops the bad thing happening | MFA; pipeline approval gate; `AUDIT_ADMIN` not granted to DBAs | Detective |
| **Detective** | Finds it when it happens or after | SIEM rule for a leaver account signing in; the quarterly user access review | Preventive |
| **Corrective** | Fixes the problem once found and returns things to the intended state | Disable the leaver's account; roll back an unapproved change; apply the missed patch; quarantine a host | Recovery (restores service) |
| **Evidence** | Records that prove a control was designed and operated | Deploy log reconciled to approved tickets, with the query and a hash | A statement ("we always do this") |

### 2.6 Control types in full, and the corrective control

The [module 03 core concepts](../03-security-foundations/01-core-concepts.md#23-control-categories-and-types) list categories (technical, managerial, operational, physical) and types. Here is the full set of types with security, DBA and AI examples:

| Type | What it does | Security / cloud example | DBA example | AI example |
|---|---|---|---|---|
| **Directive** | Tells people what to do | Acceptable use policy | "No direct DML in production without a ticket" standard | AI acceptable use policy |
| **Deterrent** | Discourages the attempt | Login banner, visible monitoring | "All DBA sessions are recorded" notice | Warning that prompts are logged |
| **Preventive** | Stops it | MFA, SCP denying CloudTrail deletion | Least-privilege roles; no `AUDIT_ADMIN` for DBAs | Tool allowlist for an agent |
| **Detective** | Finds it | SIEM rule, access review | Unified audit to SIEM; dormant-account report | Output filter alerts; eval regression |
| **Corrective** | Fixes the problem and removes the immediate cause | Revoke sessions and keys; patch; block an IP; roll back a change | Lock the leaver account; revoke the extra grant; restore a changed parameter | Roll back a model or prompt version; revoke a leaked tool token |
| **Recovery** | Restores normal operations after an incident | Restore from immutable backup; fail over to the DR region | RMAN restore; Data Guard switchover | Redeploy the last good model and index |
| **Compensating** | An alternative when the ideal control is not possible | WAF virtual patch while a host cannot be patched (EXC-PAT-12) | Weekly independent review of DBA changes when SoD is impossible | Human review of every output when automated filtering is not reliable |

Three distinctions interviewers like:

1. **Corrective vs recovery.** Corrective fixes the *problem* (the vulnerable component, the bad access, the changed setting). Recovery brings the *service* back. After ransomware, re-imaging hosts and closing the entry point are corrective; restoring data from backup is recovery. Some frameworks (and Security+) merge recovery into corrective, so be ready for both views.
2. **Corrective control vs corrective action.** A corrective *control* acts on an incident or deviation (disable the account). A corrective *action* in ISO 27001 clause 10.2 acts on the *root cause* of a nonconformity so it does not recur (add Oracle local accounts to the leaver workflow). Audits ask for both.
3. **One control, several types.** A user access review is detective (finds excess access) and, when revokes are executed, corrective. Classify by what it does in the scenario you are discussing.

### 2.7 Risk vs issue vs incident vs event

| | Risk | Issue | Incident | Event |
|---|---|---|---|---|
| **Definition** | Something that might happen and would affect objectives | A problem or gap that exists now and needs resolving | An event that caused harm, threatened confidentiality, integrity or availability, or broke policy | Any observable occurrence in a system or process |
| **Status** | Future, uncertain | Present, known | Present or recent, adverse | Happened; harm not established |
| **Example** | A leaver's database account could be used to copy customer data | No control removes Oracle local accounts when HR records a leaver | ASHAH, a leaver's account, queried 1,200 customer rows | Successful login to PAYDB as ASHAH |
| **Owner** | Risk owner (business leader) | Issue owner (control or process owner) | Incident manager | System owner; SOC for monitoring |
| **Action** | Assess, treat (mitigate, transfer, avoid, accept), monitor | Root cause, action plan, due date, verify fix | Contain, eradicate, recover, notify if required, lessons learned | Record, correlate, triage; escalate if adverse |
| **Document** | Risk register | Issue log (audit findings are one source) | Incident register | Event log (SIEM, system logs) |

Three yes/no questions sort almost anything:

1. **Has it happened?** No: **risk**.
2. **Is it a standing condition that needs fixing** (a gap, not a one-off occurrence)? Yes: **issue**.
3. **Did it cause harm or break policy?** Yes: **incident**. No: **event**.

### 2.8 The chain, and why "not always" matters

```text
risk  ->  event  ->  incident  ->  issue  ->  (re-rate the risk)
R-01      EV-01      INC-01        ISS-01      R-01
```

- A **risk materialises** as an event. Record the event: it is the evidence that links the risk to what happened.
- An event becomes an **incident** only when triage shows harm or a policy breach. Most events stop here (the port scan, the 40 blocked phishing emails).
- An incident leaves an **issue** when the post-incident review finds a gap. If the controls worked (MFA blocked the stolen password), there may be no new issue, only a lesson.
- An issue can also come straight from an event or an audit without any incident (a failed backup job revealing that restores are untested).
- Every issue linked to a risk should **re-rate** that risk: the likelihood is no longer theoretical.

---

## 3. Hands-on: classify, register and chain

```bash
.venv/Scripts/python cybersecurity-track/19-grc-and-audit/lab/registers.py
```

Real output (classification and chains):

```text
=== classify 10 items (as of 2026-12-20) ===
  R-01    RISK      -> risk register      owner: risk owner (accountable business leader)
          Customer data could be copied through a leaver's local database account that is never disabled
  EV-01   EVENT     -> event log (SIEM)   owner: system owner / SOC monitoring
          Successful login to PAYDB as ASHAH from 198.51.100.23
  INC-01  INCIDENT  -> incident register  owner: incident manager
          ASHAH belongs to a developer who left on 2026-11-28; 1,200 customer rows were queried
  ISS-01  ISSUE     -> issue log          owner: issue owner (control or process owner)
          No control removes Oracle local accounts when HR records a leaver
  R-02    RISK      -> risk register      owner: risk owner (accountable business leader)
          Ransomware encrypts PAYDB and the backups cannot be restored within the 4-hour RTO
  EV-02   EVENT     -> event log (SIEM)   owner: system owner / SOC monitoring
          PAYDB nightly backup job failed
  ISS-02  ISSUE     -> issue log          owner: issue owner (control or process owner)
          PAYDB restore not tested for 159 days (audit finding IA-2026-H2-ITGC-06)
  EV-03   EVENT     -> event log (SIEM)   owner: system owner / SOC monitoring
          Mail gateway blocked 40 phishing emails imitating PayHub
  INC-02  INCIDENT  -> incident register  owner: incident manager
          An AP clerk entered credentials on a phishing page; sign-in from 203.0.113.50 was blocked by MFA
  EV-04   EVENT     -> event log (SIEM)   owner: system owner / SOC monitoring
          Port scan from 192.0.2.77 against the VPN gateway
register sizes: risk register 2, issue log 2, incident register 2, event log (SIEM) 4

=== 7 valid links, 1 rejected ===
  x R-02 -> INC-02: risk -> incident is not an allowed link (record the event that shows the risk happened first)
  chain from R-01: R-01 -> EV-01 -> INC-01 -> ISS-01 -> R-01 (re-rate)
  chain from R-02: R-02 -> EV-02 -> ISS-02
  chain from EV-03: EV-03 -> INC-02
  chain from EV-04: EV-04
  risks with a linked event (re-rate likelihood): R-01, R-02
```

### How to read it

- **R-01 -> EV-01 -> INC-01 -> ISS-01 -> R-01** is the full chain from the UAR lab: the risk was in the register in September, the login was an event, triage made it an incident, the review found the gap (Oracle local accounts outside the leaver process), and the risk must now be re-rated.
- **R-02 -> EV-02 -> ISS-02**: a failed backup is an event, not an incident; following it up revealed a standing gap (no recent restore test). No incident happened, but the issue is real.
- **EV-03 -> INC-02**: one email in a blocked campaign got through and a clerk entered her password. That is an incident even though MFA stopped the sign-in (credentials were compromised; the password must be reset). No new issue: the controls worked as designed.
- **EV-04** stays an event. Most do.
- The rejected link **R-02 -> INC-02** is wrong twice: a risk should link to the event that shows it happened, and this incident belongs to a different risk (phishing, not ransomware).
- The classifier is deliberately simple: three yes/no facts per item. In real life, the hard part is getting those three facts right, which is a human judgement made by the right owner.

### Break it yourself (predict first, then run)

1. Change EV-04's `adverse` to `true` (the scan was followed by a successful VPN login). What does it become, and who owns it now?
2. Add an item `ISS-03` "VPN gateway exposes a version banner" with `standing: true`, and link EV-04 to it. Is the link allowed?
3. Run the tests: `.venv/Scripts/python -m pytest cybersecurity-track/19-grc-and-audit -p no:cacheprovider -k "register or chain or classif"`.

---

## 4. Scenario: Monday morning triage of the GRC inbox

Five items arrive at a fictional fintech's security GRC analyst. Decide kind, owner and register for each.

| Item | Kind | Owner | Register | Why |
|---|---|---|---|---|
| "A new law may require us to keep payment logs for 5 years; we keep 1" | Issue (if the law applies now) or risk (if it starts next year) | Compliance officer with the logging control owner | Issue log or risk register | Depends on whether the obligation is current |
| "SIEM shows 300 failed logins to the VPN from one IP overnight; no success" | Event | SOC | Event log | No harm; watch for a later success |
| "Customer support e-mailed a full customer file to the wrong customer" | Incident (and possibly a personal data breach) | Incident manager, with the DPO | Incident register | Harm to confidentiality; legal clocks may start |
| "Our cloud provider may raise prices 30% next year" | Risk (business, not security) | CFO or procurement | Enterprise risk register | Not yet happened; affects objectives |
| "Penetration test: admin panel reachable from the internet" | Issue | Application owner | Issue log (from the pentest report) | A gap that exists now; also re-rate the related risk |

---

## 5. Common mistakes

- Calling an existing gap a "risk" so it can sit in the register for a year without an action plan. It is an issue; it needs an owner and a date.
- Closing an incident and forgetting the issue it revealed, so the same incident happens again.
- Writing "breach" in a case note before legal has decided.
- Treating "corrective" as "after the fact" and forgetting the root-cause corrective action.
- A risk owner who is the person running the control. The owner should be the person who carries the business consequence.

---

## 6. Interview questions

<details><summary><b>Q1. What is the difference between a risk and an issue?</b></summary>A risk might happen; an issue is a problem that exists now. Risks are assessed and treated by a risk owner in the risk register; issues get a root cause, an action plan and a due date from an issue owner in the issue log.</details>

<details><summary><b>Q2. When does an event become an incident?</b></summary>When it harms or threatens confidentiality, integrity or availability, or breaks policy, as defined in the incident response policy. A failed login is an event; a successful login by a former employee is an incident.</details>

<details><summary><b>Q3. What is a corrective control? Give an example.</b></summary>A control that fixes a problem once it has been found and returns the system to its intended state, such as disabling a leaver's account, rolling back an unapproved change or applying a missed patch.</details>

<details><summary><b>Q4. How is a corrective control different from a recovery control?</b></summary>Corrective fixes the cause of the immediate problem (patch the hole, remove the access). Recovery restores normal operations (restore data from backup, fail over). Some frameworks treat recovery as a kind of corrective control.</details>

<details><summary><b>Q5. What is a corrective action in ISO 27001?</b></summary>Under clause 10.2, after a nonconformity you react, find the root cause and take action to remove it so it does not recur, then check the action worked and keep records. It targets the cause, not the single event.</details>

<details><summary><b>Q6. Who should be the risk owner?</b></summary>The person accountable for the business outcome the risk affects, with the authority to decide treatment and accept residual risk. Often a business leader, not the IT person who runs the controls.</details>

<details><summary><b>Q7. What is the difference between an exception and a breach?</b></summary>An exception is an approved, documented, time-limited deviation with compensating controls. A breach (compliance sense) is an unapproved failure to meet an obligation.</details>

<details><summary><b>Q8. Does every incident produce an issue?</b></summary>No. If the controls worked as designed (MFA stopped a stolen password), the incident is closed with lessons learned and no new gap. If the review finds a gap, it is logged as an issue and linked to the incident and the related risk.</details>

---

## 7. Checklist

- [ ] I can define all 25 terms with my own example from my DBA or SOC work.
- [ ] I can name seven control types with one example each, including a corrective and a recovery control.
- [ ] I can explain corrective control vs corrective action.
- [ ] I can sort any item into risk, issue, incident or event with three questions, and name the owner and register.
- [ ] I traced the R-01 chain in the lab and explained why EV-04 stops on its own.

---

## 8. References

- ISO/IEC 27000:2018, vocabulary for information security management (free to read on the ISO Online Browsing Platform)
- ISO 31000:2018, *Risk management: Guidelines*, and ISO Guide 73 (risk vocabulary)
- ISO/IEC 27001:2022 clause 10.2 (nonconformity and corrective action)
- NIST SP 800-61 Rev. 3 (incident response) and NIST glossary: https://csrc.nist.gov/glossary
- CompTIA Security+ exam objectives: control types (verify the current objectives): https://www.comptia.org/
- ISACA glossary: https://www.isaca.org/resources/glossary

---

Previous: [04. The audit lifecycle](04-the-audit-lifecycle.md) · [Module home](README.md) · Next: [06. COSO 2013, SOX 404 vs SOC 2, and sufficient audit evidence](06-coso-sox-404-and-soc-2.md)
