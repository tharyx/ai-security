# Module 14. Defending Against AI-Driven Attacks

> **Weeks:** 16 to 17 (after modules 05 to 10) · **Time:** ~24 hours · **Level:** SOC analyst moving towards incident lead / security engineer
> **You will:** explain what AI really changes for attackers, prepare the leadership decisions that let responders act in minutes, revoke every trust path of a stolen identity and prove it, contain and recover at AI speed with bounded defensive AI, and report readiness to a board.

## Why this module

Attackers now use AI to do recon, write lures, sort stolen data and chain steps faster. The kill chain is the same, but the time between "first alert" and "real damage" is shorter. Most organisations lose that race not because they lack tools, but because **decisions were not made in advance** and **revocation was incomplete**. This module fixes both, using what you learned in the SOC, SIEM, EDR, vulnerability and cloud modules.

It links rather than repeats: [05 SOC](../05-soc-fundamentals/) (IR lifecycle), [06 SIEM](../06-siem-sentinel-splunk/), [07 EDR](../07-edr-xdr-mdr/) (response actions), [08 vulnerability management](../08-vulnerability-management/) (CVSS + EPSS + KEV prioritizer), [10 cloud incident response](../10-cloud-security/06-cloud-incident-response.md), [12 soft skills](../12-soft-skills/), the [Brightix AI SOAR playbooks lab](../../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/) and [guardrails 09: roles, RACI and operating model](../../guardrails/09-roles-raci-and-operating-model.md).

## Learning path

| # | Lesson | Week | Certification objective |
|---|---|---|---|
| 01 | [What AI changes for attackers, and what it does not](01-what-ai-changes-for-attackers.md) | 16 | Security+ threats; CySA+ threat intel; ATT&CK |
| 02 | [Leadership decisions before the incident](02-leadership-decisions-before-the-incident.md) | 16 | NIST CSF 2.0 GV/RS; ISO 27001 A.5.24–A.5.30; change enablement |
| 03 | [Exposure and identity: revocation that actually works (+ lab)](03-exposure-and-identity-revocation.md) | 16–17 | SC-300/SC-200 (sessions, CAE); AWS Security (STS); RFC 7009 |
| 04 | [Containment and recovery at AI speed (+ lab)](04-containment-and-recovery-at-ai-speed.md) | 17 | NIST SP 800-61 Rev. 3; SC-200 automated response; CySA+ |
| 05 | [Board oversight of AI-driven cyber risk](05-board-oversight-of-ai-driven-cyber-risk.md) | 17 | NIST CSF 2.0 GV; ISO 27001 clauses 5 and 9.3 |

Check the official CompTIA, ISC2, Microsoft and AWS pages before booking any exam.

![Revocation across trust paths](../../images/cyb-14-revocation-trust-paths.svg)

## Lab

[`lab/`](lab/) is offline, deterministic, standard library + `aisec_lab` only. Every identity, host, IP and CVE is fake (`.example` names, TEST-NET IPs, AWS documentation account `111122223333`, CVE year 2099).

```bash
.venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider     # 29 tests
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/demo.py
```

| File | Purpose |
|---|---|
| `revocation_sim.py` | (a) Fake identity estate; attacker holds 10 credentials on 10 trust paths; naive vs complete response; replay proves which still work; residual window |
| `containment_engine.py` | (b) Pre-approved action classes with limits (max targets, max downtime, excluded services and account types), attacker step every 5 minutes, approval-for-everything vs pre-approved, escalation, audit log |
| `exposure_first.py` | (c) Small local exposure-first prioritiser: internet-facing, KEV, reachable privilege, then CVSS; exposed credentials are P1 |
| `demo.py` | Prints all three parts |
| `test_ai_attack_defense.py` | 29 tests, one per claim in the lessons |

Real output (summary lines from `demo.py`):

```text
--- naive response: reset_password, delete_iam_access_key
  ticket says: 100% of steps done | replay proves: 20% of credentials dead
  residual window: never closes
--- complete response: ...
  ticket says: 100% of steps done | replay proves: 90% of credentials dead
  residual window: 45 min
--- mode: approval_for_everything
  first alert minute 7, contained minute 74, time to contain 67 min
--- mode: pre_approved
  first alert minute 7, contained minute 23, time to contain 16 min
  ESCALATED: disable_account svc-backup: service_account accounts are excluded from disable_account
```

Full output and explanations are in lessons [03](03-exposure-and-identity-revocation.md#4-hands-on-the-revocation-simulator-and-exposure-first-prioritiser) and [04](04-containment-and-recovery-at-ai-speed.md#4-hands-on-approval-for-everything-vs-pre-approved).

## Key terms

| Term | Meaning |
|---|---|
| **Trust path** | Any route a credential gives into a system: a token, a session, a key, a grant |
| **Revocation coverage** | Share of attacker-held credentials proven dead after the response |
| **Residual window** | Time a credential can still work after a complete response, because it can only expire |
| **CAE** | Continuous Access Evaluation (Microsoft Entra): supporting resources reject tokens soon after critical events |
| **`aws:TokenIssueTime`** | IAM condition key used to deny role sessions issued before a cutoff |
| **RFC 7009** | OAuth 2.0 token revocation endpoint standard |
| **Pre-approved action class** | A containment action approved in advance, with limits, that responders can run at once |
| **Acceptable disruption** | How much harm the *response* may cause without asking |
| **Minimum operating capability (MOC)** | What must keep running during an incident; restored first |
| **Exposure-first** | Ranking by reachability, known exploitation and privilege before severity |

## How this connects to your job

- **SOC shift:** you run pre-approved playbook steps and know when to escalate.
- **Identity incidents:** you revoke every trust path and write the residual window in the case.
- **Cloud:** you apply the STS session deny, not only key deletion.
- **Reporting:** your case metrics become the CISO's board slide.

## Mini-project (about 6 hours)

**"AI-speed readiness pack for one service."**

1. Choose a fictional service. Write the service map (lesson 02, section 2.1) with every identity and integration.
2. Write the containment authority matrix for it and encode it in a copy of `POLICY`. Add two tests of your own (one inside limits, one outside).
3. Add two credentials to `revocation_sim.py` that match your service (for example a database wallet password used by an integration). Update `KILLED_BY` and add tests.
4. Run a 30-minute tabletop with a real clock (lesson 04, section 2.6). Record decision times.
5. Write the one-page board update (lesson 05, section 2.4). Put everything in your portfolio ([module 13](../13-profile-and-portfolio/)).

## Practice on TryHackMe / HTB

- TryHackMe: **SOC Level 1 / 2** incident-handling and phishing rooms; search for "Entra", "Azure AD" and "AWS IAM" rooms.
- HTB: **Sherlocks** with identity or cloud logs; HTB Academy **SOC Analyst** path.
- Own sandbox only: Entra test tenant (revoke sessions), AWS sandbox (revoke role sessions).

## Interview questions (module level)

<details><summary><b>Q1. What changes when attackers use AI?</b></summary>Speed and scale at every stage: recon, exploit development, phishing, deepfakes, chaining steps. The paths stay the same, so identity, exposure and fast containment still decide the outcome.</details>

<details><summary><b>Q2. Why is a password reset not enough after account compromise?</b></summary>Refresh tokens, app-issued sessions, OAuth grants, STS sessions, API keys, CI tokens and attacker-added service-principal secrets can all survive it. Each needs its own off-switch, and you prove the result by replay.</details>

<details><summary><b>Q3. How do you contain fast without breaking the business?</b></summary>Pre-approved action classes with limits and exclusions agreed with service owners, a minimum operating capability per service, and quick escalation to named approvers for anything outside the box.</details>

<details><summary><b>Q4. How should the SOC use AI?</b></summary>For triage, enrichment and summaries, in staged workflows. It may trigger only pre-approved bounded actions; policy and permissions are outside its control and there is a tested stop switch.</details>

<details><summary><b>Q5. What would you show a board?</b></summary>Time to contain, revocation coverage, residual token window, internet-facing KEV exposure, exercise findings closed and AI-in-SOC quality, each with a trend, target and any decision needed.</details>

<details><summary><b>Q6. How do you revoke AWS role sessions?</b></summary>Attach a deny-all policy on the role with a condition on `aws:TokenIssueTime` before the cutoff (the console "Revoke active sessions" does this). Deleting the access key that assumed the role does not end existing sessions.</details>

## References

- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final · NIST CSF 2.0: https://www.nist.gov/cyberframework
- Microsoft Learn (Entra revoke sessions, Continuous Access Evaluation): https://learn.microsoft.com/entra/
- AWS IAM User Guide (revoking role session credentials): https://docs.aws.amazon.com/IAM/latest/UserGuide/
- RFC 7009 OAuth 2.0 Token Revocation: https://www.rfc-editor.org/rfc/rfc7009
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Anthropic report on GTG-1002 (November 2025), verify at source: https://www.anthropic.com/news
- **Further reading from your library:** *Enterprise Defense Against AI-Driven Cyberattacks: A CIO and CISO Action Guide* (TedShark Labs); *AI in Cybersecurity*, special supplement to the NACD–ISA *Director's Handbook on Cyber-Risk Oversight*.
