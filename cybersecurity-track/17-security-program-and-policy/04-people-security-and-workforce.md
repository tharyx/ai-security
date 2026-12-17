# 04. People security: life cycle, agreements, awareness and the NICE framework

> **Module:** 17 · Security Program and Policy · **Time:** ~4 hours
> **You will:** put security controls into every phase of the employee life cycle, explain why termination is the most dangerous phase, use NDAs and acceptable use agreements (including AI tool use), separate awareness from training and education, map your own career path with the NICE Workforce Framework, measure awareness by report rate, and set up insider-threat basics. You will reconcile HR events against access in the lab.
> **Certification map:** CISSP Domain 1 (personnel security) and 5 (identity life cycle); Security+ (security awareness, personnel policies); ISO/IEC 27001:2022 A.6.1 to A.6.6, A.5.10, A.5.18; NIST SP 800-181 Rev. 1.
> **Lab:** [`lab/joiner_mover_leaver.py`](lab/joiner_mover_leaver.py) with [`lab/fixtures/hr_and_access.json`](lab/fixtures/hr_and_access.json).

---

## In one minute

- People join, move and leave. Each step is a security event. HR knows *who* and *when*; IAM knows *what access*. Problems live in the gap.
- **Leavers** are the highest-risk moment: emotions, knowledge and access are all present at once. Privileged access goes the same day; involuntary leavers lose access during the meeting.
- **Movers** cause privilege creep: they collect new access and keep the old. The DBA who moved to cloud security and still has `db-prod-admin` is the textbook case (it is in the lab).
- Sign an **NDA** before access and an **acceptable use agreement** (now including AI tools) before day one ends; re-acknowledge yearly.
- **Awareness** changes attention, **training** builds a skill, **education** builds understanding. Measure awareness by how many people **report**, not only by how few click.
- **NICE** (NIST SP 800-181 Rev. 1) gives a common language for work roles and skills. Use it to plan hiring, training and your own path.

---

## 1. Why it matters in a SOC / cloud-security job

- Many real intrusions use valid accounts that should not exist any more: a leaver's VPN, a contractor's API key, an orphan admin. The SOC sees the sign-in; HR data tells you it is wrong.
- Access reviews, leaver audits and UEBA alerts land on your desk. This lesson gives you the rules to judge them.
- The identity life cycle itself (provisioning, MFA, PAM) is in [module 03, lesson 04](../03-security-foundations/04-identity-and-access-management.md#21-identity-lifecycle-joiner-mover-leaver). Here we add the HR, legal and training side, and reconcile them.

---

## 2. Understand it

### 2.1 The employee life cycle

| Phase | Security risk | Controls | Owner |
|---|---|---|---|
| **Recruitment** | Job adverts reveal internal tools and versions; fake candidates (including deepfake video interviews and stolen identities) | Generic job adverts; identity verification at interview and on joining; camera-on final interview; reference and document checks | HR, hiring manager |
| **Screening** | Hiring someone with a history that matters for the role | Background checks proportionate to the role (education, employment, criminal record or police verification where lawful), with the candidate's informed consent and DPDP-compliant handling of their data | HR, legal |
| **Onboarding** | Access before obligations; generic shared accounts | NDA and AUP signed **before** non-birthright access; named account; role-based birthright access only | HR, IAM |
| **Provisioning** | Over-granting "to save time" | Access by role, extra access needs owner approval with an expiry; privileged access via PAM/JIT | IAM, data owners |
| **Orientation** | People do not know the rules or how to report | Security induction in week one; how to report phishing and incidents; AI tool rules | Security awareness |
| **Role change (mover)** | Privilege creep | New role's access granted, old role's access removed after a short grace period; manager attests | IAM, both managers |
| **Termination (leaver)** | Data theft, sabotage, continued access | Planned revocation at a set time; same-day removal of privileged access; collect devices and keys; remind of continuing NDA duties; check for data exfiltration in the notice period | HR, IAM, manager, SOC |

**Why termination is the most dangerous phase.** The person still has access and knowledge, may be upset, and may already have accepted a job elsewhere. In the notice period, watch for unusual downloads, forwarding rules to personal mail and bulk exports. For an **involuntary** termination, coordinate so that access is revoked while the conversation happens. For privileged users, rotate shared secrets they knew (break-glass passwords, service-account credentials, API keys). In the cloud, revoke sessions and keys, not just the password ([module 14, lesson 03](../14-defending-against-ai-driven-attacks/03-exposure-and-identity-revocation.md)).

### 2.2 Agreements

| Agreement | Purpose | When | Notes |
|---|---|---|---|
| **NDA / confidentiality agreement** | Legal duty to protect confidential information, during and after employment | Before access to anything confidential | Covers contractors and vendors too; survives termination |
| **Acceptable use agreement (AUP)** | What staff may and may not do with company systems, data and devices | Before or on day one; re-acknowledge yearly | Short, plain language, linked to the full policy |
| **AI acceptable use** | Which AI tools are approved, which data classes may go into them, human responsibility for AI output | With the AUP, or as an addendum | Template: [07-ai-governance AI AUP](../../07-ai-governance/policies/01-ai-acceptable-use-policy.md) |
| **Privileged user agreement** | Extra duties for admins (no personal use of admin accounts, session recording) | Before privileged access | Often part of the PAM onboarding |
| **Monitoring notice** | Tells staff what is monitored and why | Onboarding | Needed for lawful, proportionate monitoring |

The lab flags **JML-03** when access was granted before the NDA, or when an active person has not signed the NDA, AUP or AI-AUP.

### 2.3 Awareness vs training vs education

| | Awareness | Training | Education |
|---|---|---|---|
| Goal | Attention and habits | A skill for a role | Understanding and judgement |
| Audience | Everyone | Specific roles (developers, admins, SOC, finance approvers) | Security staff and leaders |
| Method | Short campaigns, posters, simulations, just-in-time messages | Hands-on courses, labs, playbook drills | Degrees, certificates, long courses |
| Example | "Report suspicious calls asking for payment changes" | Secure code review for developers; voice-clone callback procedure for finance | This curriculum |
| Measure | Report rate, time to report | Skill test pass rate, fewer defects | Certifications, role readiness |

Make it relevant: finance staff need payment-change and deepfake-voice scenarios; developers need secrets and dependency scenarios; DBAs need privileged-access and data-export scenarios. Phishing simulation design (and its ethics) is in [defense in depth, section 2.8.1](../03-security-foundations/07-defense-in-depth-and-control-testing.md#281-a-phishing-simulation-programme). Any simulated lure you build must stay clearly marked as a TRAINING SAMPLE.

### 2.4 Measuring awareness

| Metric | Why it is useful | Target direction |
|---|---|---|
| **Report rate** (share of recipients who report a simulation) | Shows people act, and feeds the SOC | Up |
| Time to first report | How fast the SOC can respond to a real campaign | Down |
| Click or credential-entry rate | Useful, but rewards hiding mistakes if used alone | Down |
| Repeat clickers | Shows who needs a different kind of help | Down |
| Real suspicious-email reports confirmed malicious | Proves value beyond simulations | Up |
| Training completion on time | Hygiene metric (lab JML-04) | 100% |

Never use simulation results to shame people. A culture where people report their own mistakes quickly is worth more than a low click rate.

### 2.5 NICE Workforce Framework

NIST SP 800-181 Rev. 1 (2020) defines the **NICE Framework**: a common language of **Task, Knowledge and Skill statements**, grouped into **work roles** and **competency areas**. The framework's components were updated in 2024 (version 1.0.0) and are maintained online, so check the current names and IDs in the NICE Framework Resource Center.

The 2024 components organise work roles into seven categories: Oversight and Governance, Design and Development, Implementation and Operation, Protection and Defense, Investigation, Cyberspace Intelligence and Cyberspace Effects.

**Map your own path** (role names are as of the 2024 components; verify):

| Stage | Example NICE work roles | Category | Evidence you can show |
|---|---|---|---|
| Where you started: DBA | Database Administration; Data Analysis | Implementation and Operation | Oracle hardening, TDE, backups, audit ([module 11](../11-database-security/)) |
| Now: cloud security / SOC | Defensive Cybersecurity; Incident Response; Infrastructure Support; Vulnerability Analysis | Protection and Defense | Detections, cases, IR runbooks ([modules 05 to 10](../05-soc-fundamentals/)) |
| Next: AI security | Secure Software Development; Cybersecurity Architecture; Security Control Assessment; plus AI-related competencies NIST has been adding | Design and Development; Oversight and Governance | AI red-team labs, guardrails, governance ([02 to 10 AI modules](../../README.md)) |
| Program side (this module) | Cybersecurity Policy and Planning; Insider Threat Analysis | Oversight and Governance; Protection and Defense | Policy lint, JML reconciliation, PQC roadmap |

Uses inside a company: write job descriptions from Task statements, plan training per role, and find skill gaps in a team. Uses for you: show a hiring manager that your DBA tasks already cover many Implementation and Operation statements.

### 2.6 Insider threat basics

| Type | Example | Typical signals |
|---|---|---|
| **Malicious** | A leaver copies the customer list before joining a competitor | Bulk downloads in the notice period, new forwarding rules, USB use, access outside role |
| **Negligent** | A developer pastes a production connection string into a public AI tool | DLP warnings, secrets scanning hits |
| **Compromised** | An attacker uses an employee's session or token | Impossible travel, new device, unusual API use |

A basic insider-threat program has: an executive sponsor and a small cross-functional group (HR, legal, security, privacy), least privilege and JML hygiene (the lab), monitoring that is **lawful, proportionate and disclosed**, a clear case process that protects employee rights, and links to HR for non-technical signals (grievances, performance issues) handled under legal advice. In India, monitoring of personal data must respect the DPDP Act's purpose and notice rules; involve the DPO.

---

## 3. Hands-on: reconcile HR with access

```bash
.venv/Scripts/python cybersecurity-track/17-security-program-and-policy/lab/joiner_mover_leaver.py
```

Real output:

```text
as of 2026-12-17: 7 people, 24 grants, 8 findings
  critical JML-01  E101  leaver (2026-12-10): standard 'vpn' still active (SLA 1 day(s)), USED after leaving on 2026-12-12
  critical JML-05  E099  'db-prod-admin' belongs to no one in HR (last used 2026-10-02)
  high     JML-01  E102  leaver (2026-12-15): privileged 'db-prod-admin' revoked 1 day(s) late (SLA 0 day(s))
  high     JML-02  E100  mover dba -> cloud-sec on 2026-09-01 still holds 'db-prod-admin' (last used 2026-11-28)
  high     JML-02  E100  mover dba -> cloud-sec on 2026-09-01 still holds 'oracle-oem' (last used 2026-07-15)
  medium   JML-03  E103  'edr-console' granted 2026-12-01 before the NDA was signed on 2026-12-03
  medium   JML-03  E103  missing signed agreement(s): AI-AUP
  low      JML-04  E104  training last completed 2025-06-01 (564 days ago)
```

How to read it:

- **E101** left on 10 December; email and ERP were removed on time, but the VPN was forgotten and **used two days later**. This is an incident, not an audit finding: open a case, find out who used it and from where.
- **E099** has production database admin rights and does not exist in HR. It could be an old contractor, a renamed account or a backdoor. Treat it as suspicious until proven otherwise.
- **E102** shows the strict SLA for privileged access: revoked the next morning is already late.
- **E100** is the DBA who moved to cloud security three months ago and still has `db-prod-admin`, used two weeks ago. Maybe they helped the old team "just once". The fix is a time-boxed, approved exception or removal, not silence.
- **E103** got EDR console access on day one, two days before signing the NDA, and has not signed the AI-AUP. Email on day one is **not** flagged, because it is birthright access.
- **E104** has not done training for 564 days. Low severity, but it shows the process is not tracking.

**Your turn:** change `as_of` to `2027-01-05` in a copy of the fixture and predict which new finding appears (hint: E103's 30-day training window). Then run the tests with `-k "leaver or mover"`.

---

## 4. Scenario: a hostile resignation in the DBA team

A senior DBA at a fictional bank resigns after a dispute and will serve a 30-day notice period. HR tells security on day 3.

1. **Same day:** review the DBA's access against the role; remove anything not needed for handover; put privileged work behind PAM with session recording; turn on enhanced monitoring for bulk exports, new database links and backup copies (with HR and legal agreeing that this is lawful and proportionate).
2. **During notice:** handover tasks are explicit; any production change needs a second person.
3. **Last day, planned time:** revoke directory, VPN, database, cloud and PAM access; revoke sessions and tokens; rotate shared secrets the DBA knew (wallet passwords, service accounts, break-glass); collect laptop and keys; HR reminds of the NDA.
4. **After:** run the JML reconciliation for this person the next day and again after 30 days; review exports in the notice period.

---

## 5. Common mistakes

- HR and IAM systems not connected, so leavers depend on someone remembering to raise a ticket.
- Only disabling the directory account, leaving VPN certificates, database accounts, SaaS and cloud keys active.
- Movers keep everything; access reviews rubber-stamp it.
- Contractors and vendors outside the HR system, so they never "leave".
- Awareness measured only by click rate, which teaches people to hide mistakes.
- Monitoring staff without notice or legal basis.

---

## 6. Interview questions

<details><summary><b>Q1. Why is termination the most dangerous phase of the employee life cycle?</b></summary>The person still has access and knowledge, may be upset or joining a competitor, and revocation often depends on manual steps across many systems. Privileged access must go the same day, sessions and keys must be revoked, and shared secrets rotated.</details>

<details><summary><b>Q2. What is privilege creep and how do you stop it?</b></summary>Access that piles up as people change roles. Stop it with role-based access, removal of old-role access after a short grace period, time-boxed exceptions, and periodic recertification by managers and data owners.</details>

<details><summary><b>Q3. NDA vs acceptable use agreement?</b></summary>The NDA is a legal duty to keep information confidential, during and after employment. The AUP sets the rules for using company systems, data and AI tools. Both are signed before access; the AUP is re-acknowledged yearly.</details>

<details><summary><b>Q4. Awareness vs training vs education?</b></summary>Awareness changes attention for everyone (campaigns, simulations). Training builds a role-specific skill (secure coding, callback procedures). Education builds deeper understanding (degrees, certifications).</details>

<details><summary><b>Q5. How do you measure a security awareness program?</b></summary>Report rate and time to report first, then click rate, repeat clickers, real reports confirmed malicious, and completion. Trends matter more than a single result.</details>

<details><summary><b>Q6. What is the NICE Framework used for?</b></summary>A common language of tasks, knowledge and skills grouped into work roles and competency areas. Companies use it for job descriptions, training plans and gap analysis; individuals use it to map experience to target roles.</details>

<details><summary><b>Q7. How do you handle an account in the access register that does not match anyone in HR?</b></summary>Treat it as suspicious: check its owner, recent use and creation record, disable or vault it if no owner is found, and investigate any recent use. Then fix the process that created it.</details>

<details><summary><b>Q8. What are the three kinds of insider threat?</b></summary>Malicious (intends harm), negligent (makes a careless mistake) and compromised (an attacker uses their identity). Controls differ: monitoring and least privilege, training and guardrails, and identity protection respectively.</details>

---

## 7. Checklist

- [ ] I can list a control for each life-cycle phase.
- [ ] I explained every finding in the lab output.
- [ ] I mapped my own path to NICE work roles with one piece of evidence each.
- [ ] I can explain why report rate beats click rate.

---

## 8. References

- NIST SP 800-181 Rev. 1, Workforce Framework for Cybersecurity (NICE Framework), and the NICE Framework Resource Center: https://www.nist.gov/itl/applied-cybersecurity/nice
- ISO/IEC 27001:2022 Annex A 6.1 to 6.6 (people controls)
- CISA Insider Threat Mitigation Guide: https://www.cisa.gov/topics/physical-security/insider-threat-mitigation
- India DPDP Act 2023 and DPDP Rules 2025 (verify current text): https://www.meity.gov.in/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos, Pearson, 2025), chapter 7 (employee life cycle, agreements, education and training, NICE work roles, insider threat analysis).
