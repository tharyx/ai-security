# Module 14. Defending Against AI-Driven Attacks

> **Weeks:** 16 to 17 (after modules 05 to 10) · **Time:** ~37 hours · **Level:** SOC analyst moving towards incident lead / security engineer
> **You will:** explain what AI really changes for attackers, prepare the leadership decisions that let responders act in minutes, revoke every trust path of a stolen identity and prove it, contain and recover at AI speed with bounded defensive AI, report readiness to a board, defend video KYC and payments against deepfakes with layers and process controls, watch for look-alike domains of your brand without leaking anything but public brand data, use content credentials and watermarks as one fraud signal, detect malware that calls an LLM at runtime without drowning in developer and copilot traffic, and plan the recovery of an AI service (dependency map, critical path vs RTO and MTD, fallback parity, vector-store restore-and-verify).
> **Exam link:** CompTIA Security+ SY0-801 Domain 2 has an objective on the security risks of AI. Lessons 01, 06 and 08 cover it; see the [certification map](../03-security-foundations/06-cert-map.md).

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
| 06 | [Deepfakes, liveness and KYC fraud (+ lab)](06-deepfakes-liveness-and-kyc-fraud.md) | 17 | Security+ impersonation and biometrics; ISO/IEC 30107-3 (APCER, BPCER); CEN/TS 18099; RBI V-CIP |
| 07 | [Brand and look-alike domain watch (+ lab)](07-brand-and-lookalike-domain-watch.md) | 17 | Security+ typosquatting and threat intel; CySA+; certificate transparency (RFC 6962/9162); RDAP (RFC 9083); IDN / punycode |
| 08 | [Malware that calls LLMs at runtime (+ lab)](08-malware-that-calls-llms.md) | 17 | Security+ malware indicators; CySA+ detection and hunting; SC-200 advanced hunting (KQL); MITRE ATLAS AML.T0102, AML.CS0044 |
| 09 | [AI continuity and recovery (+ lab)](09-ai-continuity-and-recovery.md) | 17 | NIST SP 800-34 (BIA, MTD, RTO, RPO); ISO/IEC 27001:2022 A.5.29–A.5.30; ISO 22301; NIST CSF 2.0 RC; Security+ / CySA+ BC/DR |

Check the official CompTIA, ISC2, Microsoft and AWS pages before booking any exam.

![Revocation across trust paths](../../images/cyb-14-revocation-trust-paths.svg)

![Layered defence against deepfakes](../../images/cyb-14-deepfake-defence.svg)

## Lab

[`lab/`](lab/) is offline, deterministic, standard library + `aisec_lab` only. Every identity, host, IP and CVE is fake (`.example` names, TEST-NET IPs, AWS documentation account `111122223333`, CVE year 2099).

```bash
.venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider     # 138 tests
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/demo.py
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/demo.py deepfake   # parts (d) to (f) only
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/brand_watch_demo.py   # part (g)
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/llm_malware_demo.py   # part (h)
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/content_provenance.py  # part (i)
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/ai_dependency_map.py   # part (j)
```

| File | Purpose |
|---|---|
| `revocation_sim.py` | (a) Fake identity estate; attacker holds 10 credentials on 10 trust paths; naive vs complete response; replay proves which still work; residual window |
| `containment_engine.py` | (b) Pre-approved action classes with limits (max targets, max downtime, excluded services and account types), attacker step every 5 minutes, approval-for-everything vs pre-approved, escalation, audit log |
| `exposure_first.py` | (c) Small local exposure-first prioritiser: internet-facing, KEV, reachable privilege, then CVSS; exposed credentials are P1 |
| `deepfake_kyc_sessions.py` | (d) Twelve FAKE video-KYC sessions (signals only, no media): detector-only vs layered policy (device integrity, camera source, replay, live challenge, detector to review); one-layer-off ablation |
| `deepfake_pad_metrics.py` | (e) Toy PAD scores from fixed seeds: APCER per attack type, worst-case vs average, BPCER, trade-off curve, BPCER at a fixed APCER |
| `deepfake_payment_controls.py` | (f) Voice-clone "CFO" request: trust-the-voice vs callback to the directory number, dual approval and new-payee hold |
| `brand_lookalikes.py` | (g) Look-alike generator: omission, repetition, transposition, ASCII and IDN homoglyphs (punycode via `encodings.idna`), hyphenation, added lure words, TLD swap; similarity after undoing homoglyphs |
| `brand_watch.py` | (g) Pipeline over FAKE feeds: CT keyword search + exact lookups, RDAP age, reputation, infostealer exposure counts; score and rank; `PrivacyGate` (only public brand values leave); env-only `ApiKey` and `RedactingFilter` |
| `brand_watch_fixtures.py` | (g) FAKE CT, RDAP, reputation and exposure responses for the brand `examplebank.example` |
| `brand_watch_demo.py` | Prints part (g) |
| `demo.py` | Prints parts (a) to (f) (`demo.py deepfake` prints (d) to (f)) |
| `test_ai_attack_defense.py` | 29 tests for parts (a) to (c), one per claim in lessons 03 and 04 |
| `test_cyb14_deepfake_kyc_defence.py` | 23 tests for parts (d) to (f), one per claim in lesson 06 |
| `test_cyb14_brand_watch.py` | 29 tests for part (g), one per claim in lesson 07 |
| `llm_malware_events.py` | (h) FAKE EDR day: process, network and file events for four LLM-calling malware scenarios (LAMEHUG-, PROMPTFLUX-, s1ngularity- and PromptLock-style), six benign look-alikes and one shadow-AI app; the approved-tools inventory |
| `llm_malware_detect.py` | (h) Naive rules vs tuned LLM-001...005 (non-approved AI egress and local-model ports, embedded keys and prompts, recon after a model call, AI CLIs from install hooks or with prompts off, persistence after a model call); scoring |
| `llm_malware_demo.py` | Prints part (h) |
| `test_cyb14_llm_malware_detect.py` | 24 tests for part (h), one per claim in lesson 08 (including: every rule has KQL and SPL in the lesson) |
| `content_provenance.py` | (i) Toy C2PA-style manifest verifier (hash binding, signature, trust list, ingredient chain) and a watermark signal, turned into a fraud weight; `python content_provenance.py` prints the demo |
| `test_cyb14_content_provenance.py` | 12 tests for part (i), one per claim in lesson 06, section 2.8 |
| `ai_dependency_map.py` | (j) FAKE AI service dependency map (hosted model, embedding model, vector store, GPUs, IdP, guardrails, tools, reviewers): owner/route/RTO/RPO/test-date review, critical path vs RTO and MTD, fallback parity, vector-store restore-and-verify against the source list and tombstones; `python ai_dependency_map.py` prints the demo |
| `test_cyb14_ai_dependency_map.py` | 21 tests for part (j), one per claim in lesson 09 |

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
--- (d) KYC sessions
detector-only: attacks accepted ['D2', 'D3', 'D4', 'R1'] | genuine rejected ['G3'] | genuine to review none
layered      : attacks accepted none | genuine rejected none | genuine to review ['G3', 'G4']
--- (f) voice-clone CFO, Rs 4,80,00,000 to a new payee
  naive policy      -> PAID    (voice sounds like cfo (0.97))
  controlled policy -> BLOCKED incident=True
```

Full output and explanations are in lessons [03](03-exposure-and-identity-revocation.md#4-hands-on-the-revocation-simulator-and-exposure-first-prioritiser), [04](04-containment-and-recovery-at-ai-speed.md#4-hands-on-approval-for-everything-vs-pre-approved), [06](06-deepfakes-liveness-and-kyc-fraud.md#4-hands-on), [07](07-brand-and-lookalike-domain-watch.md#4-hands-on), [08](08-malware-that-calls-llms.md#4-hands-on) and [09](09-ai-continuity-and-recovery.md#4-hands-on).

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
| **Presentation attack** | Showing a photo, screen or mask to the real camera |
| **Injection attack** | Feeding media into the app behind the camera: virtual camera, emulator, hooked camera API, replayed upload |
| **PAD / liveness** | Presentation attack detection: checks that a live person is in front of the camera (passive or challenge-response) |
| **APCER / BPCER** | Share of attacks of one type wrongly accepted / share of genuine users wrongly rejected (ISO/IEC 30107-3) |
| **V-CIP** | RBI's Video-based Customer Identification Process (video KYC) in India |
| **Look-alike domain** | A name registered to imitate the brand: typo, homoglyph, IDN, added word, other TLD |
| **Punycode / IDN** | ASCII form (`xn--...`) of an internationalised domain name; what DNS, RDAP and CT logs store |
| **Certificate transparency (CT)** | Public, append-only logs of issued TLS certificates; a new certificate for a look-alike is an early warning |
| **RDAP** | Registration Data Access Protocol: JSON successor to WHOIS (registration date, registrar, abuse contact) |
| **Scoped privacy exception** | A written, code-enforced allow-list of the only public values a tool may send outside |
| **Content credential (C2PA)** | A signed manifest bound to a file by a hash: who made it, with which tool, whether AI generated it. Proves origin and integrity, not truth; a missing one means "unknown" |
| **AI watermark** | A hidden signal a generator puts in its output (for example SynthID); only that vendor's detector finds it, and "not detected" proves nothing |
| **LLM-calling malware** | Malware that queries a model while it runs to get its commands or code (LAMEHUG / PROMPTSTEAL, PROMPTFLUX), or drives AI tools already on the host (s1ngularity) |
| **Approved-AI-tools inventory** | The register-backed list of AI tools, signers, device roles and service accounts allowed to call AI APIs; the source of every detection exception |
| **MTD / RTO / RPO** | Maximum tolerable downtime of the business process / recovery time objective of a system (shorter than the MTD) / how much data, in time, may be lost |
| **Critical path (recovery)** | The longest chain of dependent recoveries; the service is back only when it is back |
| **Fallback parity** | A fallback model route counts only with the same guardrails, a passing eval run, an allowed region and a drill record |

## How this connects to your job

- **SOC shift:** you run pre-approved playbook steps and know when to escalate.
- **Identity incidents:** you revoke every trust path and write the residual window in the case.
- **Cloud:** you apply the STS session deny, not only key deletion.
- **Reporting:** your case metrics become the CISO's board slide.
- **Fraud and BFSI:** you know which layer should have stopped a fake KYC session, and you push callback and dual-approval rules into finance playbooks.
- **Brand protection:** you find look-alike domains while they are still new, block them, and draft the takedown, without sending internal names or user data to outside feeds.
- **Detection engineering:** you write and tune the hunts for malware that calls an LLM (non-approved AI egress, embedded keys and prompts, recon right after a model call, AI CLIs started by install hooks), with exceptions taken from the approved-AI-tools inventory.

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

<details><summary><b>Q7. How do you defend video KYC against deepfakes?</b></summary>Layers, not one detector: device integrity, virtual-camera and emulator detection (injection), one-time challenge nonces and stream hashes (replay), a random live challenge, and the deepfake score as a signal that routes doubtful sessions to a human. For payments, callback on the directory number and dual approval stop even a perfect fake.</details>

<details><summary><b>Q8. How do you watch for look-alike domains of your brand safely?</b></summary>Generate candidates (typos, homoglyphs including IDN/punycode, added words, TLD swaps), check certificate transparency, RDAP age and reputation, and rank new + certified + similar + bad reputation first. Block high ones, hunt for clicks and draft a takedown for a person to approve. Only the public brand domains and look-alike names may leave the organisation, through an allow-list gate, and API keys come only from environment variables.</details>

<details><summary><b>Q9. How would you detect malware that asks an LLM for its commands?</b></summary>Join process, network and file telemetry: a non-browser, non-approved process (unsigned, from Downloads or Temp, or a script host) talking to an LLM API host or a local-model port; an API key and prompt text inside the binary or script; recon commands started seconds after the model call; AI coding CLIs started by an install hook or with permission prompts off; persistence written right after a call. Take every exception from the approved-AI-tools inventory, and keep the behaviour rules on for developer devices, because s1ngularity used approved CLIs.</details>

## References

- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final · NIST CSF 2.0: https://www.nist.gov/cyberframework
- Microsoft Learn (Entra revoke sessions, Continuous Access Evaluation): https://learn.microsoft.com/entra/
- AWS IAM User Guide (revoking role session credentials): https://docs.aws.amazon.com/IAM/latest/UserGuide/
- RFC 7009 OAuth 2.0 Token Revocation: https://www.rfc-editor.org/rfc/rfc7009
- ISO/IEC 30107-3 (PAD testing) and CEN/TS 18099:2024 (injection attack detection); RBI KYC directions on V-CIP: https://www.rbi.org.in/ (verify current text)
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- RFC 6962 / RFC 9162 (certificate transparency) and RFC 9083 (RDAP): https://www.rfc-editor.org/ · Unicode TR39 (confusables): https://www.unicode.org/reports/tr39/
- Anthropic report on GTG-1002 (November 2025), verify at source: https://www.anthropic.com/news
- LLM-calling malware: CERT-UA on LAMEHUG (https://cert.gov.ua/article/6284730), Google GTIG AI Threat Tracker (https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools), ESET on PromptLock (https://eset.com/blog/en/research/first-known-ai-powered-ransomware-uncovered-eset-research/), Nx advisory GHSA-cxm3-wv7p-598c (https://github.com/nrwl/nx/security/advisories/GHSA-cxm3-wv7p-598c); full list in [lesson 08](08-malware-that-calls-llms.md#10-references)
- C2PA content credentials: https://spec.c2pa.org/ · EU AI Act Article 50: https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-50
- **Further reading from your library:** *Enterprise Defense Against AI-Driven Cyberattacks: A CIO and CISO Action Guide* (TedShark Labs); *AI in Cybersecurity*, special supplement to the NACD–ISA *Director's Handbook on Cyber-Risk Oversight*.
