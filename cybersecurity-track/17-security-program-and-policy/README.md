# Module 17. Security Program and Policy

> **Time:** ~24 hours · **Level:** SOC / cloud-security analyst moving towards security engineer, GRC or security lead · **Best after:** modules 03, 04 and 10
> **You will:** build a security program on the NIST CSF 2.0 Govern function, write a policy library that people follow (and lint it like code), classify and handle data including for GenAI tools, secure the employee life cycle, protect facilities and dispose of media correctly, and run a post-quantum cryptography migration as a program.

## Why this module

Most of the track teaches you to **operate** controls. This module teaches how the controls get decided, written down, owned and measured: the program around them. It is where "the SOC found it" turns into "the policy said so, the standard said how, the procedure said who, and the metric showed it was fixed".

It links rather than repeats: risk, ISO/IEC 27001, NIST CSF 2.0 and BIA/BCDR in [module 04](../04-risk-management-and-iso27001/); crypto, PKI and IAM in [module 03](../03-security-foundations/) (and [defense in depth](../03-security-foundations/07-defense-in-depth-and-control-testing.md)); cloud shared responsibility in [module 10](../10-cloud-security/); communication in [module 12](../12-soft-skills/); AI policies, the AI register and the operating model in [07-ai-governance](../../07-ai-governance/); and GenAI data rules in the [guardrails catalogue](../../guardrails/08-rules-catalog.md#gr-data-data).

## Learning path

| # | Lesson | Certification objective |
|---|---|---|
| 01 | [Building a cybersecurity program](01-building-a-cybersecurity-program.md) | CISSP D1; ISO/IEC 27001 clauses 4 to 10; NIST CSF 2.0 GV; NIST IR 8596 Cyber AI Profile (draft) |
| 02 | [The policy hierarchy, and writing policy people follow (+ lab a)](02-policy-hierarchy-and-writing-policy.md) | CISSP D1; Security+ governance documents; ISO/IEC 29147 / 30111; RFC 9116 |
| 03 | [Assets, classification, labeling, handling and DLP (+ lab b)](03-assets-classification-and-dlp.md) | CISSP D2; Security+ data protection; ISO/IEC 27001 A.5.9 to A.5.14, A.8.12 |
| 04 | [People security: life cycle, agreements, awareness and NICE (+ lab c)](04-people-security-and-workforce.md) | CISSP D1/D5; ISO/IEC 27001 A.6; NIST SP 800-181 Rev. 1 |
| 05 | [Physical and environmental security](05-physical-and-environmental-security.md) | CISSP D3; ISO/IEC 27001 A.7; NIST SP 800-88 |
| 06 | [Running a post-quantum cryptography migration program (+ lab d)](06-post-quantum-migration-program.md) | CISSP D3; Security+ cryptography; FIPS 203/204/205; NIST IR 8547 (draft) |

Check the official ISC2 and CompTIA pages before booking any exam.

![Policy hierarchy](../../images/cyb-17-policy-hierarchy.svg)

## Lab

[`lab/`](lab/) is offline, deterministic, standard library + `aisec_lab` only. Every policy, person, dataset, host and system is fake (`.example` names, fictional bank). The lab's "today" is fixed at 2026-12-17 so results never change.

```bash
.venv/Scripts/python -m pytest cybersecurity-track/17-security-program-and-policy -p no:cacheprovider     # 55 tests
.venv/Scripts/python cybersecurity-track/17-security-program-and-policy/lab/demo.py
```

| File | Purpose |
|---|---|
| `policy_lint.py` | (a) Lints a policy library: required components per document type, owner/version/review header, procedure steps inside policies, orphan or wrong-level parents, Flesch Reading Ease computed by hand, passive and jargon sentences, stale review dates, guidelines that say "must". With `--csf PROFILE` it traces each document's declared NIST CSF 2.0 subcategories to a target profile in `fixtures/csf_profiles.json` and lists uncovered and stale-only subcategories (taught in [04.02 §2.8](../04-risk-management-and-iso27001/02-nist-csf-2.md#28-csf-20-at-subcategory-level-ids-mappings-and-tracing-a-policy)) |
| `handling_matrix.py` | (b) Classification + handling standard as data; checks a data-flow inventory for personal-mail, unencrypted, public-AI, enterprise-AI-over-class, print, storage and disposal violations |
| `joiner_mover_leaver.py` | (c) Reconciles HR events with access grants: leavers past SLA (and used after leaving), privilege creep on movers, missing NDA/AUP/AI-AUP, access before NDA, overdue training, orphan accounts |
| `pqc_inventory.py` | (d) Scores a crypto inventory by quantum risk x data shelf life x exposure, applies Mosca's inequality, assigns waves, flags agility and vendor issues, exports a CBOM-shaped JSON |
| `data_protection.py` | (e) Lesson 03 sections 2.8 to 2.11: data structure types, vault tokenisation (format-preserving, fails Luhn, logged detokenise), static and role-based masking, keyed pseudonyms vs a reversible plain hash, residency and geofenced access; run it directly |
| `fixtures/` | Fake policy library (8 documents), data flows, HR and access data, crypto inventory |
| `demo.py` | Prints parts (a) to (d) |
| `test_security_program_policy.py` | 30 tests, one per claim in the lessons |
| `test_data_protection_lab.py` | 16 tests for `data_protection.py` |
| `test_policy_lint_csf.py` | 9 tests for the CSF 2.0 traceability check in `policy_lint.py` |

Real output (summary lines from `demo.py`):

```text
POL-DATA-02 policy    parent=-           Flesch  16.3  14 finding(s)
POL-IAM-01  policy    parent=-           Flesch  73.5  PASS
PRC-HR-04   procedure parent=-           Flesch  69.2  1 finding(s)
    PL-04  procedure has no parent; it must trace to a baseline or policy or standard
15 data flows checked, 10 violations
  F04  HM-03  critical Restricted data pasted into a public AI tool
  F06  HM-04  critical Restricted data is above what the enterprise AI service is approved for
as of 2026-12-17: 7 people, 24 grants, 8 findings
  critical JML-01  E101  leaver (2026-12-10): standard 'vpn' still active (SLA 1 day(s)), USED after leaving on 2026-12-12
  high     JML-02  E100  mover dba -> cloud-sec on 2026-09-01 still holds 'db-prod-admin' (last used 2026-11-28)
C05  Wave 1 (start now)                   40  5 4 2 LATE  RSA-OAEP-2048   backup key wrapping (data keys wrapped by KMS)
C06  Wave 3 (with normal refresh)          6  3 1 2 -     RSA-2048        API access tokens (JWT RS256, 15-minute life)
CBOM-style export: 12 cryptographic assets (CycloneDX 1.6 shape)
```

Full output and explanations are in lessons [02](02-policy-hierarchy-and-writing-policy.md#3-hands-on-lint-a-policy-library), [03](03-assets-classification-and-dlp.md#3-hands-on-check-a-data-flow-inventory-against-the-standard), [04](04-people-security-and-workforce.md#3-hands-on-reconcile-hr-with-access) and [06](06-post-quantum-migration-program.md#3-hands-on-from-inventory-to-roadmap).

## Key terms

| Term | Meaning |
|---|---|
| **Governance vs management** | Deciding direction, appetite and accountability vs planning and running the work |
| **Program charter** | Board-approved document giving the security program its mission, scope, authority and metrics |
| **Policy / standard / baseline / guideline / procedure** | What and why / how much / exact settings / advice / steps |
| **Change driver** | An event that triggers early policy review (law, incident, new technology, repeated exceptions) |
| **VDP** | Vulnerability disclosure policy; published with `security.txt` (RFC 9116) |
| **Owner / custodian** | Decides about an asset / runs its controls |
| **Handling standard** | Per-class rules for storing, sending, printing, AI use and disposal |
| **DLP** | Data loss prevention on endpoints, network, email, cloud and AI prompts |
| **JML** | Joiner, mover, leaver: the identity side of the employee life cycle |
| **Privilege creep** | Access that accumulates as people change roles |
| **NICE Framework** | NIST SP 800-181 Rev. 1: tasks, knowledge, skills, work roles, competency areas |
| **Clear / purge / destroy** | NIST SP 800-88 sanitisation levels; crypto-erase is a purge technique |
| **CRQC** | Cryptographically relevant quantum computer |
| **HNDL** | Harvest now, decrypt later |
| **ML-KEM / ML-DSA / SLH-DSA** | FIPS 203 / 204 / 205 post-quantum algorithms |
| **CBOM** | Cryptographic bill of materials |
| **Mosca's inequality** | x (shelf life) + y (migration time) > z (time to CRQC) means you are late |

## How this connects to your job

- **SOC:** leaver sign-ins, orphan admins, DLP and badge alerts become clear-cut when you know the policy and the HR record behind them.
- **Cloud security:** handling rules decide bucket encryption, sharing and AI service approvals; the PQC inventory starts with your load balancers, KMS and certificates.
- **DBA background:** you were the custodian of Restricted data. Owner vs custodian, masking, TDE, backup key wrapping and media disposal all come straight from that job.
- **AI security:** AI AUPs, prompt DLP and the AI register are this module applied to AI systems.

## Mini-project (about 6 hours)

**"Security program starter pack for a fictional 300-person fintech."**

1. Write a one-page program charter and a five-metric status report (lesson 01).
2. Write a policy, a standard, one baseline and one procedure for **data handling**, run `policy_lint.py` on them and get them to PASS (lesson 02).
3. Extend `HANDLING` with one new row of your choice (for example "may be shared with vendors under NDA") and add two flows and two tests (lesson 03).
4. Add a contractor who left but is not in HR, and a mover with an approved, time-boxed exception, to the JML fixture; extend the checker so approved exceptions are reported but not flagged (lesson 04).
5. Write a one-page PQC board answer from your own inventory of 10 items (lesson 06). Put everything in your portfolio ([module 13](../13-profile-and-portfolio/)).

## Practice

- TryHackMe: search for "Governance & Regulation", "Security Principles" and "Risk Management" rooms; GRC-oriented learning paths change often, so check current names.
- Write a real `security.txt` for your personal site or a test site you own, and check it with an online validator.
- Read one public policy library (many universities publish theirs) and classify each document as policy, standard, guideline or procedure.

## Interview questions (module level)

<details><summary><b>Q1. How would you start a security program in a company that has none?</b></summary>Understand obligations and business goals, agree an interim risk appetite, get a charter approved, run a CSF 2.0 current profile, write a short top-level policy, and report five metrics. Tools come after the program knows what it must achieve.</details>

<details><summary><b>Q2. What is the difference between a policy and a procedure?</b></summary>A policy states what must happen and why, is technology-neutral and is approved by executives. A procedure gives the steps for a specific task, is owned by the team that does it, and must trace to a parent policy or standard.</details>

<details><summary><b>Q3. How do you stop staff leaking data into AI tools?</b></summary>Classification and labels, a handling standard with an AI column, an approved enterprise AI service, an AI acceptable use agreement, and DLP on prompts and uploads moved from monitor to warn to block.</details>

<details><summary><b>Q4. What is the riskiest phase of the employee life cycle?</b></summary>Termination: access, knowledge and possible grievance at once. Privileged access goes the same day, sessions and keys are revoked, shared secrets rotated, and HR and access records reconciled.</details>

<details><summary><b>Q5. How do you dispose of an SSD that held Restricted data?</b></summary>Purge with the drive's sanitize or cryptographic erase function (if all data was encrypted from day one) or destroy it, record the serial number and method, and keep a certificate of sanitisation.</details>

<details><summary><b>Q6. Where would you start a post-quantum migration?</b></summary>With a cryptographic inventory (CBOM), then prioritise key exchange protecting long-lived data, using Mosca's inequality, fix crypto agility, ask vendors for dated roadmaps, and migrate in waves with hybrid key exchange first.</details>

## References

- NIST CSF 2.0: https://www.nist.gov/cyberframework · ISO/IEC 27001:2022 (ISO or BIS)
- RFC 9116 (security.txt): https://www.rfc-editor.org/rfc/rfc9116 · ISO/IEC 29147 and 30111
- NIST SP 800-181 Rev. 1 (NICE Framework): https://www.nist.gov/itl/applied-cybersecurity/nice
- NIST SP 800-88 (media sanitisation): https://csrc.nist.gov/
- NIST PQC (FIPS 203, 204, 205) and NIST IR 8547 (draft): https://csrc.nist.gov/projects/post-quantum-cryptography
- CERT-In Directions (2022): https://www.cert-in.org.in/ · India DPDP Act 2023 and Rules 2025 (verify current text)
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos, Pearson, 2025), chapters 1, 2, 5, 6, 7, 8 and the cryptography part of 11. It predates some changes: US EO 14110 was revoked on 20 January 2025, the book uses the 2023 OWASP LLM Top 10 names (see [OWASP LLM 2023 vs 2026](../../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md)), and PCI DSS v4.0.1 is the current version.
