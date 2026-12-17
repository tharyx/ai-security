# 02. The policy hierarchy, and writing policy people follow

> **Module:** 17 · Security Program and Policy · **Time:** ~5 hours
> **You will:** separate policy, standard, baseline, guideline, procedure and plan; follow one authentication chain from policy to procedure; write in plain language and measure it; use the standard policy components; run the policy life cycle with change drivers and exceptions; and publish a vulnerability disclosure policy with `security.txt`.
> **Certification map:** CISSP Domain 1 (policies, standards, procedures, guidelines); Security+ (governance documents); ISO/IEC 27001:2022 clause 5.2 and A.5.1, A.5.37; NIST CSF 2.0 GV.PO.
> **Lab:** [`lab/policy_lint.py`](lab/policy_lint.py) with the fake library in [`lab/fixtures/policies/`](lab/fixtures/policies/).

---

## In one minute

- **Policy** says *what* must happen and *why*. **Standard** says *how much*, measurably. **Baseline** gives the exact settings for one platform. **Guideline** gives advice (not mandatory). **Procedure** gives the steps. A **plan** is a time-bound set of actions; a **program** is the ongoing system that runs all of them.
- Every lower document points to its parent. A procedure with no parent is an orphan; a policy full of "click here" is a procedure in disguise.
- Write for the reader: active voice, "you" and "we", short sentences, "must" for rules, tables for conditions. You can measure readability (Flesch) and the lab does.
- A policy has a life cycle: develop, publish, adopt, review. Change drivers (laws, incidents, new technology, repeated exceptions) trigger early review.
- A **vulnerability disclosure policy** tells outsiders how to report bugs safely; `security.txt` (RFC 9116) tells them where.

![Policy hierarchy](../../images/cyb-17-policy-hierarchy.svg)

---

## 1. Why it matters in a SOC / cloud-security job

- Your detections and runbooks are **procedures**. They are stronger in an audit, and easier to defend in a post-incident review, when they cite the standard and policy they implement.
- When a cloud engineer asks "why must I enable this?", the answer is "STD-CLD-02 requirement 4, which comes from the data protection policy", not "security says so".
- In interviews for GRC-adjacent roles, "explain the difference between a standard and a baseline" is a near-certain question.

The 07-ai-governance module has a short policy stack for AI and seven AI policy templates ([lesson 02, section 2.3](../../07-ai-governance/02-roles-policies-and-operating-model.md#23-the-policy-stack) and [`policies/`](../../07-ai-governance/policies/)). This lesson covers the general library that those AI policies plug into.

---

## 2. Understand it

### 2.1 The hierarchy

| Document | Answers | Mandatory? | Who approves | Changes | Technology-specific? |
|---|---|---|---|---|---|
| **Program charter** | Why, who decides, how we measure | Sets direction | Board / executive | Rarely | No |
| **Policy** | What must happen, and why | Yes | Executive committee; CISO owns | Yearly review | No |
| **Standard** | How much, in measurable terms | Yes | CISO | When technology or threats change | Partly (algorithms, lengths) |
| **Baseline** | Exact configuration for one platform | Yes, for that platform | Platform owner, with security | Often (each OS or service version) | Yes |
| **Guideline** | Good advice where there is a choice | No | Team lead | Any time | Either |
| **Procedure** | Steps, roles and order | Yes, for the team doing it | Process owner | Often | Usually |
| **Plan** | Time-bound actions for a goal or event (IR plan, BCP, PQC migration plan) | Yes, when triggered | Owner of the outcome | Per event or project | Either |

Two tests catch most mistakes:

1. **Could this sentence survive a change of vendor?** If not, it does not belong in a policy.
2. **Can someone check it with a yes/no answer?** If not, it does not belong in a standard.

### 2.2 One chain from policy to procedure

The lab fixtures form a complete chain. Read them in this order:

| Level | Lab fixture | Example sentence |
|---|---|---|
| Policy | [`POL-IAM-01`](lab/fixtures/policies/POL-IAM-01-authentication-policy.md) | "Staff must use multi-factor sign-in for email, VPN, cloud consoles and admin tools." |
| Standard | [`STD-IAM-01`](lab/fixtures/policies/STD-IAM-01-authentication-standard.md) | "Admin accounts must use a phishing-resistant method: a passkey or a FIDO2 key." |
| Baseline (Windows) | [`BAS-WIN-01`](lab/fixtures/policies/BAS-WIN-01-windows-sign-in-baseline.md) | Lockout after 10 attempts for 15 minutes; Windows LAPS for local admin |
| Guideline | [`GDL-IAM-01`](lab/fixtures/policies/GDL-IAM-01-passphrase-guideline.md) | "Pick four or five random words…" |
| Procedure | [`PRC-IAM-01`](lab/fixtures/policies/PRC-IAM-01-passkey-enrolment.md) | "Select 'Add sign-in method' and choose 'Passkey'." |

The same standard drives a Linux baseline too. A short example for an SSH bastion (illustrative; test before use):

| Setting | Value | Traces to |
|---|---|---|
| `PasswordAuthentication` in `sshd_config` | `no` | STD-IAM-01 req. 2 (no password-only sign-in) |
| `PermitRootLogin` | `no` | POL-IAM-01 statement 3 (separate admin account) |
| `pam_faillock` | `deny=10 unlock_time=900` | STD-IAM-01 req. 4 |
| `AuthenticationMethods` | `publickey` (FIDO2-backed `sk-` keys for admins) | STD-IAM-01 req. 1 |

Notice what moved where: the policy never names Windows, Linux or a product; the baseline names nothing but settings; the guideline uses no "must".

### 2.3 What makes a policy work in practice

In our own words, a policy that people actually follow:

- **Is visibly followed by leaders.** The fastest way to kill an MFA policy is an executive who demands an exemption "because it is slow".
- **Fits real work.** If the rule ignores how the sales team travels or how DBAs do emergency fixes, people will work around it.
- **Can be met with today's tools,** or states a dated plan to get there.
- **Survives change.** Technology-neutral wording; detail lives in standards and baselines.
- **Has a check and a consequence.** Someone measures it, and breaking it leads to a predictable response.
- **Covers everyone it should:** contractors, vendors, interns, the board.
- **Has a safe way to say "not yet":** the exception process (section 2.7).
- **Is short and easy to find.** One home, searchable, linked from the intranet and onboarding.

### 2.4 Policy components and format

| Component | Purpose | Lab check |
|---|---|---|
| Header / version control | ID, version, owner, approver, effective and next-review dates, change history | PL-02, PL-07 |
| Purpose | Why the policy exists, in one or two sentences | PL-01 |
| Scope | Who and what it covers (people, systems, locations, third parties) | PL-01 |
| Roles | Who owns, approves, runs and follows it | PL-01 |
| Policy statements | The mandatory rules, numbered | PL-01, PL-03 |
| Exceptions | How to ask, who approves, maximum duration | PL-01 |
| Enforcement | How it is checked and what happens on a breach | PL-01 |
| Definitions | Terms a reader might not know | (optional) |
| Related documents | Parent and child documents | PL-04 for non-policies |

**Formats.** Small organisations often keep one consolidated document with numbered sections. Larger ones keep one file per topic, each with its own header; this makes ownership and review easier and is what the lab assumes.

**Audiences.** Write the policy for all staff. Write standards for engineers and auditors. Write procedures for the person doing the task, at the moment they do it. If one document tries to serve all three, nobody reads it.

### 2.5 Plain language, and how to measure it

| Technique | Before (from `POL-DATA-02`) | After |
|---|---|---|
| Active voice, name the actor | "Responsibilities shall be determined by the IT Department as deemed appropriate." | "The data owner classifies each dataset. IT runs the controls." |
| "Must" for rules, not "shall" | "All information shall be classified by the originator…" | "You must label every document you create." |
| Common words | "utilising", "facilitate", "commensurate" | "using", "help", "in line with" |
| Short sentences, one idea each | 34-word scope sentence with "notwithstanding" | "This policy covers all company data, wherever it is stored." |
| Tables for conditions | Long "unless… except… provided that…" sentences | A handling matrix (lesson 03) |
| Steps go to procedures | "To encrypt a file, open 7-Zip, select…" | Move to a procedure; the policy says "Encrypt Confidential data you send outside." |

The lab computes the **Flesch Reading Ease** score by hand:

```text
FRE = 206.835 - 1.015 x (words / sentences) - 84.6 x (syllables / words)
```

60 or more reads as plain English; below 50 is hard; legal text is often below 30. Syllables are counted with a simple heuristic (vowel groups, minus a silent ending), so treat the score as a ranking signal, not a grade. The lab also flags **passive** sentences ("is classified by"), **jargon** ("pursuant", "heretofore", "shall") and sentences over 30 words.

### 2.6 The policy life cycle and change drivers

| Stage | What happens | Evidence |
|---|---|---|
| **Develop** | Draft from risks and obligations; consult IT, HR, legal, privacy, business, works council if needed; approve | Draft history, consultation log, approval record |
| **Publish** | One authoritative location; announce; brief managers; link from onboarding | Intranet page, comms, attestation campaign |
| **Adopt** | Implement controls, train, enforce, help people comply, track exceptions | Training records, control evidence, exception register |
| **Review** | At least yearly, or early on a change driver; update, keep or retire | Review record with decision and new date |

**Change drivers** that should trigger an early review: a new law or regulator direction (for example the DPDP Rules), a serious incident or near miss, a new kind of technology (GenAI assistants, AI agents), a merger or new country, audit findings, organisational changes (new owner), and **repeated exceptions to the same rule**, which usually mean the rule is wrong. The 07-ai-governance lesson shows the same life cycle for AI policies: [section 2.4](../../07-ai-governance/02-roles-policies-and-operating-model.md#24-the-policy-lifecycle).

### 2.7 Exceptions

A documented, approved, time-limited deviation, with a compensating control and still visible in reports. The full pattern (and non-waivable rules) is in [07-ai-governance lesson 02, section 2.5](../../07-ai-governance/02-roles-policies-and-operating-model.md#25-exceptions-the-safety-valve). In a policy library, write the exception process **once** in a top-level policy and have standards point to it, as `STD-IAM-01` does.

### 2.8 Vulnerability disclosure policy (VDP)

Researchers will find bugs in your websites, apps and now AI features. A VDP tells them how to report safely, and tells your teams how to handle reports.

| VDP section | Content |
|---|---|
| Scope | Which domains, apps and AI features are in and out of scope |
| How to report | Channel (web form or email), what to include, encryption key |
| Rules of engagement | No data exfiltration beyond proof, no denial of service, no social engineering, stop and report on finding personal data |
| Safe harbour | A commitment not to pursue legal action for good-faith research inside the rules (written with legal counsel) |
| What we promise | Acknowledge within N days, keep the reporter informed, credit if wanted |
| Disclosure | Coordinated timeline (often 90 days), how public disclosure is agreed |

Standards behind it: **ISO/IEC 29147** (how to receive reports and publish advisories) and **ISO/IEC 30111** (how to handle them internally: triage, fix, verify). The **CISA VDP template** (written for US federal agencies) is a good plain-language starting point. Under the **EU Cyber Resilience Act**, manufacturers of products with digital elements need a coordinated vulnerability disclosure policy; its reporting duties start in 2026 and the main duties in 2027 (verify the dates). In India, CERT-In also receives and coordinates vulnerability reports (check its site for the current process).

Publish the contact in **`security.txt`** at `/.well-known/security.txt` (RFC 9116). `Contact` and `Expires` are required:

```text
Contact: mailto:security@example.com
Contact: https://example.com/security/report
Expires: 2027-12-31T23:59:59Z
Encryption: https://example.com/security/pgp-key.txt
Policy: https://example.com/security/disclosure-policy
Acknowledgments: https://example.com/security/thanks
Preferred-Languages: en, hi
Canonical: https://example.com/.well-known/security.txt
```

For AI findings (prompt injection, data leakage through a chatbot), scoring and routing need extra care: see [AI vulnerability scoring and disclosure](../../02-llm-security/ai-vuln-scoring-and-disclosure/README.md#25-coordinated-vulnerability-disclosure-cvd-for-ai).

---

## 3. Hands-on: lint a policy library

```bash
.venv/Scripts/python cybersecurity-track/17-security-program-and-policy/lab/policy_lint.py
```

Real output (as of the lab's fixed date, 2026-12-17):

```text
BAS-WIN-01  baseline  Flesch   n/a  PASS
GDL-IAM-01  guideline Flesch  81.0  PASS
POL-DATA-02 policy    Flesch  16.3  14 finding(s)
    PL-02  header field 'Owner' is missing or empty
    PL-01  policy is missing section 'exceptions'
    PL-01  policy is missing section 'enforcement'
    PL-03  procedure-level step in a policy: '4. To encrypt a file, open 7-Zip, select "Add to archive", c'
    PL-03  procedure-level step in a policy: '5. Click "Send" only after the recipient has been verified b'
    PL-05  Flesch Reading Ease 16.3 is below 50.0
    PL-06  passive: 'The purpose of this policy is to facilitate the establishment of appro'
    PL-06  jargon: heretofore, notwithstanding, shall: 'Notwithstanding any departmental arrangements heretofore established, '
    PL-06  passive: 'Responsibilities shall be determined by the Information Technology Dep'
    PL-06  passive: 'All information shall be classified by the originator utilising the cl'
    PL-06  passive: 'Confidential information shall not be transmitted externally unless ap'
    PL-06  passive: 'Restricted information must be encrypted at rest.'
    PL-06  passive: 'Click "Send" only after the recipient has been verified by telephone.'
    PL-07  next review 2025-07-01 has passed (as of 2026-12-17)
POL-IAM-01  policy    Flesch  73.5  PASS
PRC-HR-04   procedure Flesch  69.2  1 finding(s)
    PL-04  procedure has no parent; it must trace to a baseline or policy or standard
PRC-IAM-01  procedure Flesch  79.1  PASS
STD-IAM-01  standard  Flesch  59.6  PASS
STD-NET-03  standard  Flesch  59.8  1 finding(s)
    PL-04  parent 'POL-NET-09' does not exist in the library
```

How to read it:

- **POL-DATA-02** fails almost everything: no owner, "approved by IT Department", no exceptions or enforcement, click-steps inside a policy, a Flesch score of 16 (legal text), and a review date 18 months in the past. This is what a policy written once for an audit and never touched looks like.
- **POL-IAM-01** says the same kind of thing in plain words and scores 73.5.
- **PRC-HR-04** is a sensible leaver procedure, but nobody can tell which policy it implements, so nobody owns keeping it consistent. Lesson 04 shows why the leaver process matters so much.
- **STD-NET-03** points to a policy that was never written, or was renamed. In a real library this is common after reorganisations.
- **BAS-WIN-01** is mostly a settings table, so it has too little prose to score (`n/a`). That is fine for a baseline.

**Your turn:** rewrite `POL-DATA-02` so it passes, moving steps 4 and 5 into a new procedure `PRC-DATA-01` with `Parent: POL-DATA-02`. Re-run the lint. Then add a "must" to the guideline and watch PL-08 fire (a guideline with mandatory words is really a standard).

The 07-ai-governance linter ([`07-ai-governance/lab/policy_lint.py`](../../07-ai-governance/lab/policy_lint.py)) checks a different thing: that every AI requirement says how it is evidenced. Use both.

---

## 4. Scenario: the 60-page policy nobody reads

A fictional insurer has a single 60-page "Information Security Policy" from 2018, written by a consultant. It mixes board-level principles, password lengths, Windows settings and help-desk steps. The auditor finds that 40% of the settings no longer match any system.

What you would do:

1. Keep a 4 to 6 page **policy** with principles, roles, exceptions and enforcement; get it re-approved by the executive committee.
2. Move measurable rules into 8 to 12 **standards** (identity, cryptography, logging, cloud, data handling, vendor, AI use…).
3. Move settings into **baselines** maintained by platform teams, ideally as code (CIS benchmarks, cloud policies).
4. Move steps into **procedures** owned by the teams that run them.
5. Put the whole library under version control and run a linter like the lab in CI, so stale reviews and orphans show up automatically.

---

## 5. Common mistakes

- Product names and click-paths in a policy, so it is out of date at the next upgrade.
- Guidelines written with "must"; staff cannot tell which advice is mandatory.
- "Shall", "heretofore" and passive voice everywhere; nobody can tell who must act.
- Orphan procedures and standards pointing at renamed policies.
- Review dates that pass silently because no one is measured on them.
- No exception path, so teams ignore the rule instead of asking.
- A VDP with no safe-harbour wording, or a `security.txt` whose `Expires` date has passed.

---

## 6. Interview questions

<details><summary><b>Q1. Policy vs standard vs baseline vs procedure?</b></summary>Policy: what and why, technology-neutral, approved by executives. Standard: measurable requirements (for example "admins use FIDO2"). Baseline: exact settings for one platform. Procedure: step-by-step instructions for a task. Guidelines are advice and not mandatory.</details>

<details><summary><b>Q2. Why keep product names out of policies?</b></summary>Policies need executive approval and change slowly. Products change often. Putting product detail in standards and baselines lets you update them without re-approving the policy.</details>

<details><summary><b>Q3. What are the required parts of a policy?</b></summary>Header with version, owner, approver and review date; purpose; scope; roles; numbered policy statements; exceptions; enforcement; plus definitions and related documents.</details>

<details><summary><b>Q4. How do you make a policy readable?</b></summary>Active voice, "you" and "we", short sentences, common words, "must" for rules, tables for conditions, steps moved to procedures. I check it with a readability score and a test reader from the target audience.</details>

<details><summary><b>Q5. When would you review a policy before its annual date?</b></summary>On a change driver: new law or regulator direction, a major incident, new technology such as AI agents, a merger, audit findings, a new owner, or repeated exceptions to the same rule.</details>

<details><summary><b>Q6. What is a vulnerability disclosure policy and what is security.txt?</b></summary>A VDP tells researchers what is in scope, how to report, the rules, safe harbour and what we promise in return. security.txt (RFC 9116) is a file at /.well-known/ that lists the contact and links to the policy; Contact and Expires are required.</details>

<details><summary><b>Q7. ISO/IEC 29147 vs 30111?</b></summary>29147 covers the external side: receiving vulnerability reports and publishing advisories. 30111 covers the internal handling process: triage, investigation, remediation and verification.</details>

<details><summary><b>Q8. A team keeps asking for the same exception. What do you do?</b></summary>Treat it as a signal that the rule may be wrong or unachievable. Review the standard with the team: change the rule, provide a tool that makes it achievable, or confirm it and fund the fix with a deadline.</details>

---

## 7. Checklist

- [ ] I can place any security document at the right level of the hierarchy.
- [ ] I traced the authentication chain from POL-IAM-01 to PRC-IAM-01.
- [ ] I rewrote POL-DATA-02 so that it passes the lint.
- [ ] I wrote a `security.txt` and a one-page VDP for a fictional company.

---

## 8. References

- NIST CSF 2.0, GV.PO (Policy): https://www.nist.gov/cyberframework
- ISO/IEC 29147:2018 and ISO/IEC 30111:2019 (vulnerability disclosure and handling)
- RFC 9116, A File Format to Aid in Security Vulnerability Disclosure: https://www.rfc-editor.org/rfc/rfc9116
- CISA Vulnerability Disclosure Policy template: https://www.cisa.gov/vulnerability-disclosure-policy-template
- EU Cyber Resilience Act (Regulation (EU) 2024/2847): https://eur-lex.europa.eu/
- US federal plain language guidelines: https://www.plainlanguage.gov/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos, Pearson, 2025), chapter 1 (policy life cycle) and chapter 2 (hierarchy, plain language, policy components), chapter 5 (vulnerability disclosure policies, change drivers).
