# 03. User access reviews and segregation of duties

> **Module:** 19 · GRC and Audit · **Time:** ~6 hours
> **You will:** run a user access review (UAR) across a directory, an Oracle database and a SaaS application against an HR roster and a role model; find leavers with access, orphan accounts, privilege creep, segregation of duties (SoD) conflicts, dormant privileged accounts and unreviewed accounts; judge the quality of the review itself; and produce reviewer certification sheets and a hashed evidence pack.
> **Certification map:** ISACA CISA domain 5 (identity and access); CISSP Domain 5; ISO/IEC 27001:2022 A.5.3, A.5.15, A.5.16, A.5.18, A.8.2; SOC 2 CC6.1 to CC6.3 (verify at source).
> **Lab:** [`lab/uar.py`](lab/uar.py) with [`lab/fixtures/uar/`](lab/fixtures/uar/).

---

## In one minute

- A **user access review** asks the people who know (managers and data owners) to confirm, account by account, that access is still needed, then removes what is not.
- It is a **detective** control that catches what the joiner-mover-leaver process missed. JML is the preventive side ([module 17, lesson 04](../17-security-program-and-policy/04-people-security-and-workforce.md#3-hands-on-reconcile-hr-with-access)); the UAR is the safety net and the audit evidence.
- **Population first:** a perfect review of an incomplete account list proves nothing. Every extract needs a source, a query, a time and a person.
- **SoD is checked per person across systems**, not per account. The approver in the SaaS app who also has write access to the database table behind it is a conflict even though each account looks fine alone.
- Review the review: self-certification and "approve all in four seconds" are findings too. A review is complete only when the "revoke" decisions have actually been executed.

---

## 1. Why it matters in a SOC / cloud-security job

- Valid accounts that should not exist are one of the most common ways in. The lab's leaver database account was used a week after the developer left; the directory account was disabled, the Oracle local account was not.
- In the cloud, access sprawls across IAM roles, SSO groups, SaaS admin consoles and database users. Someone has to join them up, and the SOC often owns the identity data.
- Auditors test the UAR in almost every ITGC, ISO 27001, SOC 2 and RBI or SEBI IT review. If you can produce a complete, reproducible review with evidence, you remove one of the most common findings.

---

## 2. Understand it

### 2.1 JML vs UAR vs PAM

| | Joiner-mover-leaver (JML) | User access review (UAR) | Privileged access management (PAM) |
|---|---|---|---|
| Type | Preventive (and corrective for leavers) | Detective, then corrective | Preventive and detective |
| Trigger | HR event | Calendar (quarterly for privileged, yearly for standard is common) | Every privileged session |
| Question | Did access change when the person's job changed? | Does everyone still need what they have? | Is each use of admin power approved and recorded? |
| Owner | HR plus IAM | Managers and data owners certify; IAM executes | Platform or security team |
| Covered in | [Module 03, lesson 04](../03-security-foundations/04-identity-and-access-management.md#21-identity-lifecycle-joiner-mover-leaver) and [module 17, lesson 04](../17-security-program-and-policy/04-people-security-and-workforce.md) | This lesson | [Module 03, lesson 04](../03-security-foundations/04-identity-and-access-management.md#25-privileged-access-management-pam) |

### 2.2 What a UAR finds

| Code | Finding | Why it matters | Usual action |
|---|---|---|---|
| UAR-01 | **Leaver with an active account** | Former staff, or whoever has their password, can still get in. Critical if used after the leaving date | Disable now; investigate any use after leaving as an incident |
| UAR-02 | **Orphan account**: no HR match, not a registered service account | Nobody is accountable; may be a backdoor, an old migration account or a vendor login | Find an owner within days or disable |
| UAR-03 | **Excess access / privilege creep**: entitlement outside the role model with no valid exception | Least privilege broken; movers carry old access into new jobs | Remove, or approve a time-limited exception |
| UAR-04 | **SoD conflict**: one person holds both sides of a toxic pair | One person can commit and conceal fraud or error | Remove one side, or add a documented compensating control |
| UAR-05 | **Dormant privileged account** | Unused admin access is pure risk with no benefit, and nobody notices if it is misused | Disable; re-grant through PAM or just-in-time when needed |
| UAR-06 | **Not reviewed** within the required frequency | The control did not run for this account | Add to the next campaign; fix the campaign scope |
| UAR-07 | **Poor review quality**: self-certification, rubber-stamping | The review ran but proved nothing | Reassign reviewers; coach; reject the campaign result |

### 2.3 Population first: completeness and accuracy

Auditors call data that the company produces itself **information produced by the entity (IPE)**. Before they trust any count, they check how it was produced. The lab records this in `fixtures/uar/extracts.json`.

| Check | Question | Lab example |
|---|---|---|
| **Source** | Did it come from the system of record, not a copy or a spreadsheet? | Directory export job; `DBA_USERS` joined to `DBA_ROLE_PRIVS`; PayHub console export |
| **Filter** | Does the extract include disabled, locked and service accounts? | "all user objects including disabled; no filter" |
| **Who and when** | Who ran it, at what time, with which account? | `karan.singh`, 2026-12-20 06:05, read-only account |
| **Reconcile** | Does the count match the system's own total? | `completeness.json`: ORA 9 rows, 8 open, 2 built-ins excluded, 7 in scope |
| **Exclusions** | Are excluded accounts listed and justified? | `SYS`, `SYSTEM` excluded as documented built-ins (still counted, still visible) |
| **Identity mapping** | How is each account tied to a person? | Directory: `employee_id` attribute; SaaS: e-mail; Oracle: naming convention (first initial + surname) |

Naming conventions break (two people called R. Kumar, a renamed user, a contractor). Prefer an authoritative identifier stored on the account, or a mapping table kept by IAM. The Oracle example shows why DBAs matter here: local database accounts are outside SSO, so they are exactly where leavers and orphans hide.

### 2.4 Segregation of duties

SoD means no single person can carry out, and hide, a sensitive transaction alone. The basic rule (separation of duties) is in [module 03, lesson 01](../03-security-foundations/01-core-concepts.md#25-least-privilege-need-to-know-separation-of-duties). For a review, you need it as data: a list of conflicting pairs.

| Rule | Side A | Side B | Risk |
|---|---|---|---|
| SOD-01 | SaaS: create beneficiary | SaaS: approve payment | Add a fake beneficiary and approve a payment to it |
| SOD-02 | Oracle: `DBA` | Oracle: `AUDIT_ADMIN` | Change payment data, then change or purge the audit trail that recorded it |
| SOD-03 | Oracle: write to payment tables | SaaS: approve payment | Alter an approved payment directly in the database |
| (common) | Developer: commit code | Deploy to production without review | Ship an unreviewed change |
| (common) | Create a vendor | Approve the vendor's invoice | Pay a fictitious vendor |

Rules:

- **Aggregate per person across all systems** before checking pairs. SOD-03 is invisible if you review each system separately.
- An **access exception is not an SoD waiver.** In the lab, Vikram's approval right is covered by a valid, time-limited exception (holiday cover), so it is not excess access, but he still holds both sides of SOD-01. The conflict needs its own decision.
- In small teams, full SoD may be impossible (two DBAs, one on leave). Then you need a **compensating control**: an independent, regular review of what the person did (for example the Head of IT reviews the database change log weekly and signs it), with evidence. That is exactly finding IA-2026-H1-04 in lesson 04.

Oracle note: `AUDIT_ADMIN` and `AUDIT_VIEWER` are the unified auditing roles; giving `AUDIT_ADMIN` to the same DBA who changes data defeats the audit trail. Forward audit records to the SIEM so a DBA cannot be the only keeper of the evidence ([module 11, lesson 03](../11-database-security/03-activity-monitoring-and-siem.md)).

### 2.5 Designing the review

| Design choice | Good practice | Why |
|---|---|---|
| **Reviewer** | Manager for "does this person need it"; data or system owner for privileged and orphan items. Never the account owner | Independence; the person who knows the business need |
| **Frequency** | Privileged quarterly, standard yearly (common; your standard decides) | Privileged misuse does more damage, faster |
| **Scope** | All accounts in scope, including service accounts, vendor and test accounts | Service and vendor accounts are the most often forgotten (lab UAR-06, UAR-02) |
| **What the reviewer sees** | Entitlements in business words, last use, flags and a recommended action | Reviewers approve what they do not understand |
| **Decision** | Keep or revoke per line, with a comment for privileged keeps | A blanket approval is not a review |
| **Close the loop** | IAM executes revokes; a post-review export proves they are gone | Auditors re-check that "revoke" became revoked |
| **Quality checks** | Flag self-review, all-keep in seconds, reviewers who never revoke | The review of the review |

**Certification sheets.** The lab writes one CSV per reviewer with every in-scope account they must certify, its flags, a recommended action (`REVOKE`, `REVIEW`, `KEEP`) and blank `decision` and `reviewer_comment` columns. Orphans go to the system owner (for the Oracle payments database that is the Head of Finance as data owner, not the DBA who administers it).

### 2.6 The evidence pack

`uar.py --out <folder>` writes:

| Part | Content | Question it answers |
|---|---|---|
| `population/` | The exact HR, directory, Oracle and SaaS extracts, role catalog, certifications and extract metadata | What was reviewed, and how was it produced? |
| `completeness.json` | Rows, active, excluded and in-scope counts per system, with extract time and method | Is the population complete? |
| `findings.json` | Every finding, plus items covered by a valid exception | What is wrong, and what was accepted? |
| `sheets/certify-<reviewer>.csv` | One sheet per reviewer | Who must decide what? |
| `manifest.sha256` | SHA-256 of every file | Has anything changed since the pack was built? |

`verify_manifest` reports files that **changed**, went **missing** or were **added** after the manifest. Evidence integrity and packs in general are covered in [07-ai-governance lesson 08](../../07-ai-governance/08-agent-controls-and-audit-evidence.md#26-the-evidence-pack).

---

## 3. Hands-on: run the access review

```bash
.venv/Scripts/python cybersecurity-track/19-grc-and-audit/lab/uar.py --out uar-pack
```

Real output (without `--out`):

```text
UAR as of 2026-12-20: 12 people, 29 accounts in 3 systems (2 built-in excluded), 18 findings
  critical UAR-01  ORA      ASHAH                        left 2026-11-28 but account is still active, USED after leaving on 2026-12-05
  critical UAR-02  ORA      TEMP_MIGR                    no HR match, not a registered service account; holds DBA; last used 2025-02-11
  critical UAR-02  SAAS     vendor.support@payhub-vendor.example no HR match, not a registered service account; holds admin; last used 2026-09-03
  high     UAR-01  SAAS     neha.gupta@kestrel.example   left 2026-10-31 but account is still active
  high     UAR-02  DIR      ext.audit.temp               no HR match, not a registered service account; holds All Staff, VPN Users; last used 2026-08-14
  high     UAR-03  DIR      priya.menon                  outside role 'Cloud Security Engineer': Server Admins; kept from previous role DBA (moved 2026-07-01); exception EX-03 expired 2026-11-30
  high     UAR-03  ORA      PMENON                       outside role 'Cloud Security Engineer': DBA, APP_READ; kept from previous role DBA (moved 2026-07-01)
  high     UAR-03  ORA      RKUMAR                       outside role 'DBA': AUDIT_ADMIN
  high     UAR-04  ORA      E1004 Rahul Kumar            SOD-02 ORA:DBA + ORA:AUDIT_ADMIN (could change payment data, then purge the audit trail)
  high     UAR-04  ORA+SAAS E1003 Meera Iyer             SOD-03 ORA:APP_WRITE + SAAS:approve_payment (an approver who can write to the tables can alter approved payments)
  high     UAR-04  SAAS     E1002 Vikram Nair            SOD-01 SAAS:create_beneficiary + SAAS:approve_payment (could add a fake beneficiary and approve the payment to it)
  high     UAR-05  DIR      adm.sanjay.bose              privileged, unused for 201 days (last used 2026-06-02)
  high     UAR-06  DIR      svc-backup                   never certified (privileged, due every 92 days); service accounts were not in any campaign
  high     UAR-06  SAAS     vikram.nair@kestrel.example  last certified 2026-03-31 (264 days ago, limit 92)
  medium   UAR-03  ORA      MIYER                        outside role 'Finance Manager': APP_WRITE
  medium   UAR-06  ORA      PAY_BATCH                    never certified (standard, due every 366 days); service accounts were not in any campaign
  medium   UAR-07  DIR      adm.sanjay.bose              self-certification in C-2026-Q3-PRIV: reviewer approved their own access
  medium   UAR-07  review   C-2026-Q3-PRIV               rubber-stamp risk: reviewer E1011 kept all 3 items in 12 s (4 s per item)
  noted    SAAS vikram.nair@kestrel.example: 'approve_payment' outside role, covered by EX-07 until 2027-01-15 (cover while the Finance Manager is on leave)
certification sheets: E1003 (5 rows), E1011 (7 rows), E1012 (11 rows), E1013 (4 rows)
```

From `demo.py`, the evidence pack and a tamper test:

```text
evidence pack: 14 files, manifest verify -> OK
after someone 'tidies' findings.json -> ['CHANGED findings.json']
```

### How to read it

- **ASHAH**: the directory account was disabled on the leaving day, so SSO apps were safe, but the Oracle local account stayed open and was used on 5 December. This is an **incident**, not just an audit finding; it is the start of the chain in [lesson 05](05-grc-vocabulary-and-registers.md#3-hands-on-classify-register-and-chain).
- **TEMP_MIGR** is a `DBA` account created for a 2025 migration and never removed. **vendor.support** is a vendor's admin login nobody owns. **ext.audit.temp** is the *last auditor's* VPN account: auditors create risk too.
- **PMENON** is the DBA who moved to cloud security in July (sound familiar?) and still has `DBA`. The directory side had an exception for the handover, but it expired on 30 November, so it no longer counts.
- **SoD**: Rahul (DBA) also holds `AUDIT_ADMIN`; Meera's conflict only appears when her SaaS and Oracle access are combined; Vikram's approval right is covered by an exception for excess access but not for SoD.
- **vikram.nair UAR-06**: his SaaS account was certified in March as a standard account. The holiday-cover approval right made it privileged, so it now needs a quarterly review. New privileged access should trigger a review, not wait for the calendar.
- **Service accounts** were outside both campaigns. That is a campaign *scope* failure and will repeat every quarter until the scope is fixed.
- **UAR-07**: Sanjay certified his own admin account, and the Head of Finance kept three privileged items, including the mover's `DBA`, in 12 seconds. The review happened on paper and failed in substance. This is why the previous audit's finding on access reviews failed its retest (lesson 04).
- Divya joined in October and has never been certified, but she is **not** flagged: her first yearly review is not due yet.

### Break it yourself (predict first, then run)

1. Change `as_of` in `role_catalog.json` to `2027-01-20`. What happens to Vikram's excess access now that EX-07 has expired?
2. Delete the `MIYER` row from `oracle_paydb_users.csv` in a copy of the fixtures. Which SoD finding disappears?
3. Build the evidence pack with `--out`, change one cell in `population/hr_roster.csv`, then run `verify_manifest` in a Python shell.
4. Run the tests: `.venv/Scripts/python -m pytest cybersecurity-track/19-grc-and-audit -p no:cacheprovider -k "uar or sod or leaver or orphan"`.

---

## 4. Scenario: "Show me your Q3 privileged access review"

The statutory auditor asks a fictional fintech for evidence that the Q3 privileged access review ran. The security GRC analyst sends a PDF of the review tool's "campaign complete" screen. The auditor asks for more:

1. **Population:** "How do I know the campaign included every privileged account?" The analyst produces the directory and `DBA_ROLE_PRIVS` extracts with timestamps and the query, and reconciles the counts. Service accounts are missing.
2. **Reviewers:** "Who reviewed what?" The export shows the Head of IT reviewed his own admin account.
3. **Quality:** "How long did reviewers spend?" One reviewer approved everything in 12 seconds.
4. **Execution:** "You recorded two revokes in the tool. Show me they happened." The post-review export shows one revoke was never executed.

The auditor raises one finding on the UAR control with four conditions. The fix is not "try harder next quarter": add service accounts to scope, block self-review in the tool, require comments for privileged keeps, and add an automatic post-review reconciliation that IAM signs.

---

## 5. Common mistakes

- Reviewing each system separately, so cross-system SoD conflicts never appear.
- Excluding service, vendor and break-glass accounts "because nobody manages them". That is exactly why they need review.
- Sending reviewers raw technical role names (`APP_WRITE`, `AUDIT_ADMIN`) with no explanation.
- Counting a campaign as done when reviewers clicked "approve all".
- Recording "revoke" in the review tool and never checking that the access was removed.
- Disabling the directory account and assuming every app follows. Local database, SaaS and cloud keys often do not.

---

## 6. Interview questions

<details><summary><b>Q1. What is a user access review and why is it needed if you have a JML process?</b></summary>A periodic recertification of access by managers and data owners. JML can fail (a missed ticket, a mover nobody told IAM about, a local account outside SSO). The UAR is the detective control that catches those failures and gives auditors evidence.</details>

<details><summary><b>Q2. How do you know the population for a UAR is complete?</b></summary>Take it from the system of record with a documented query or export, include disabled and service accounts, record who ran it and when, reconcile the count to the system's own total, and list exclusions with reasons.</details>

<details><summary><b>Q3. What is an orphan account and what do you do with one?</b></summary>An account that maps to no person in HR and is not a registered service account. Treat it as suspicious: check creation and recent use, find an owner within a short deadline, otherwise disable it, and investigate any recent use.</details>

<details><summary><b>Q4. Give a database example of a segregation of duties conflict.</b></summary>A DBA who also holds the audit administration role can change data and then change or purge the audit trail that recorded the change. Separate the roles, forward audit records to a SIEM the DBA cannot change, and review DBA activity independently.</details>

<details><summary><b>Q5. Why must SoD be checked per person across systems?</b></summary>Because conflicts often span systems: a payment approver in a SaaS app who also has write access to the database behind it. Each account looks fine alone; the person is the conflict.</details>

<details><summary><b>Q6. What makes an access review low quality, even if it was completed on time?</b></summary>Self-certification, approving everything in seconds, reviewers who never revoke anything, missing service or vendor accounts, and revoke decisions that were never executed.</details>

<details><summary><b>Q7. A team is too small for full SoD. What do you do?</b></summary>Document the conflict, have the risk owner accept it for a limited time, and add a compensating control: an independent person regularly reviews what the conflicted user did, with signed evidence.</details>

<details><summary><b>Q8. Why is a dormant privileged account a finding even if nobody misused it?</b></summary>Unused admin access gives no business value and adds risk: its credentials may be weak or stolen, and nobody notices unusual use of an account that is never used. Disable it and grant admin rights just in time when needed.</details>

---

## 7. Checklist

- [ ] I can explain each of the seven UAR finding codes with an example.
- [ ] I can list the IPE checks for an access extract.
- [ ] I found the cross-system SoD conflict in the lab and can explain why per-system reviews miss it.
- [ ] I built the evidence pack and detected a tampered file with the manifest.
- [ ] I can design a review: reviewers, frequency, scope, quality checks and loop closure.

---

## 8. References

- ISO/IEC 27002:2022 controls 5.3, 5.15, 5.16, 5.18 and 8.2
- NIST SP 800-53 Rev. 5, AC-2 (account management), AC-5 (separation of duties), AC-6 (least privilege): https://csrc.nist.gov/
- ISACA, *CISA Review Manual*, identity and access management sections: https://www.isaca.org/
- Oracle Database Security Guide: unified auditing roles (`AUDIT_ADMIN`, `AUDIT_VIEWER`) and `DBA_USERS` / `DBA_ROLE_PRIVS` views (check the guide for your database version)
- MITRE ATT&CK T1078 (Valid Accounts): https://attack.mitre.org/techniques/T1078/

---

Previous: [02. Audit types and IT general controls](02-audit-types-and-it-general-controls.md) · [Module home](README.md) · Next: [04. The audit lifecycle](04-the-audit-lifecycle.md)
