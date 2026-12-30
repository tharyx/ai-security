# 06 · Certification map: Security+, CySA+ and ISC2 CC against these lessons

> Check the official CompTIA and ISC2 pages before you book. Exam codes, prices, domain weights and rules change. Status checked on the official pages on 30 Dec 2026:
>
> - **Security+ SY0-801 (V8)** launched on 17 Nov 2026 and is the version CompTIA recommends. **SY0-701 (V7)** retires on 11 Jun 2027 in English (13 Aug 2027 for the translated exams).
> - **CySA+ CS0-004 (V4)** is current. The English **CS0-003 (V3)** exam retired on 22 Dec 2026; translated V3 exams stay available until 23 Mar 2027.
> - **ISC2 CC** uses a new exam outline from 1 Sep 2026, with five new domains (table below).

## Security+ SY0-801 (V8) domains, current

| Domain | Weight (801) | Main lessons here | Other modules |
|---|---|---|---|
| 1. General Security Concepts | 16% | [01 Core concepts](01-core-concepts.md), [03 Cryptography](03-cryptography-and-pki.md), [07 Defense in depth](07-defense-in-depth-and-control-testing.md) | |
| 2. Threats, Vulnerabilities, and Attacks | 24% | [02 Threats](02-threats-vulnerabilities-attacks.md) | [08 Vulnerability management](../08-vulnerability-management/README.md), [09 Pentesting](../09-pentesting-fundamentals/README.md), [14 AI-driven attacks](../14-defending-against-ai-driven-attacks/README.md) |
| 3. Security Architecture | 19% | [05 Architecture and operations](05-security-architecture-and-operations.md), [03 PKI](03-cryptography-and-pki.md) | [02 Networking](../02-networking/README.md), [10 Cloud security](../10-cloud-security/README.md) |
| 4. Security Operations | 27% | [04 IAM](04-identity-and-access-management.md), [05 Operations](05-security-architecture-and-operations.md) | [05 SOC](../05-soc-fundamentals/README.md), [06 SIEM](../06-siem-sentinel-splunk/README.md), [07 EDR](../07-edr-xdr-mdr/README.md), [15 AI for SecOps](../15-ai-for-security-operations/README.md) |
| 5. Security Program Management and Oversight | 14% | (covered in module 04) | [04 Risk management and ISO 27001](../04-risk-management-and-iso27001/README.md), [17 Security program](../17-security-program-and-policy/README.md), [19 GRC and audit](../19-grc-and-audit/README.md) |

**New in SY0-801: AI.** Domain 2 has an objective on explaining the security risks of artificial intelligence, and the Security Operations objective on automation mentions AI-assisted workflows. Study these lessons for it:

| SY0-801 AI topic | Lessons |
|---|---|
| Security risks of AI (Domain 2) | [14.01 What AI changes for attackers](../14-defending-against-ai-driven-attacks/01-what-ai-changes-for-attackers.md), [14.06 Deepfakes and KYC fraud](../14-defending-against-ai-driven-attacks/06-deepfakes-liveness-and-kyc-fraud.md), [14.08 Malware that calls LLMs](../14-defending-against-ai-driven-attacks/08-malware-that-calls-llms.md), and the main repo's [LLM security module](../../02-llm-security/README.md) |
| AI-assisted workflows in security operations (Domain 4) | [15.01 GenAI for the SOC](../15-ai-for-security-operations/01-genai-for-the-soc.md), [15.05 SOC copilot and threat hunting](../15-ai-for-security-operations/05-soc-copilot-and-threat-hunting.md), [15.07 Building a guarded SOC agent](../15-ai-for-security-operations/07-building-a-guarded-soc-agent.md) |

Read the full SY0-801 objectives PDF on the CompTIA site for the sub-objectives.

### If you are still sitting SY0-701 (until 11 Jun 2027)

SY0-701 uses the same five domain areas with different weights: General Security Concepts 12%, Threats, Vulnerabilities and Mitigations 22%, Security Architecture 18%, Security Operations 28%, Security Program Management and Oversight 20%. The lesson mapping above works for both. SY0-701 has no separate AI objective.

## CompTIA CySA+ CS0-004 (V4) domains, current

CySA+ is the analyst-level step after Security+, and it matches the SOC work in modules 05–08.

| Domain | Weight | Main lessons |
|---|---|---|
| 1. Security Operations | 34% | [05 SOC fundamentals](../05-soc-fundamentals/README.md), [06 SIEM](../06-siem-sentinel-splunk/README.md), [07 EDR/XDR/MDR](../07-edr-xdr-mdr/README.md), [10.03 Cloud logging and detection](../10-cloud-security/03-cloud-logging-and-detection.md), [15 AI for SecOps](../15-ai-for-security-operations/README.md) |
| 2. Vulnerability Management | 26% | [08 Vulnerability management](../08-vulnerability-management/README.md), [09 Pentesting](../09-pentesting-fundamentals/README.md), [10.05 CSPM/CNAPP](../10-cloud-security/05-cspm-cnapp-iac-scanning.md) |
| 3. Incident Response and Management | 24% | [05.05 Incident response (NIST 800-61)](../05-soc-fundamentals/05-incident-response-nist-800-61.md), [10.06 Cloud incident response](../10-cloud-security/06-cloud-incident-response.md), [18 Incident forensics](../18-incident-forensics-and-regulatory-compliance/README.md) |
| 4. Reporting and Communication | 16% | [12.01 Communication and executive summaries](../12-soft-skills/01-communication-and-executive-summaries.md), [12.02 Incident reports](../12-soft-skills/02-incident-reports-and-case-notes.md), [08.03 Scoring and prioritization](../08-vulnerability-management/03-scoring-and-prioritization.md), [08.05 Reporting, metrics and post-incident review](../08-vulnerability-management/05-reporting-metrics-and-post-incident-review.md) |

## ISC2 CC (Certified in Cybersecurity) domains, outline from 1 Sep 2026

| Domain | Average weight | Main lessons |
|---|---|---|
| 1. Security Principles | 24% | [01 Core concepts](01-core-concepts.md), [04.01 §2.6 ISC2 Code of Ethics, due care vs due diligence](../04-risk-management-and-iso27001/01-risk-concepts.md), [03 Cryptography](03-cryptography-and-pki.md), [07 Defense in depth](07-defense-in-depth-and-control-testing.md) |
| 2. Security Governance | 17.3% | [04.01 Risk concepts](../04-risk-management-and-iso27001/01-risk-concepts.md), [04.02 NIST CSF 2.0](../04-risk-management-and-iso27001/02-nist-csf-2.md), [17 Security program and policy](../17-security-program-and-policy/README.md) |
| 3. Identity and Access Management (IAM) Concepts | 20% | [04 IAM](04-identity-and-access-management.md), [10.02 Cloud identity](../10-cloud-security/02-cloud-identity.md) |
| 4. Networking and Cloud Security Concepts | 21.3% | [05 Architecture and operations](05-security-architecture-and-operations.md), [02 Networking](../02-networking/README.md), [10.01 Cloud security fundamentals](../10-cloud-security/01-cloud-security-fundamentals.md), [02.07 §2.5 Bluetooth](../02-networking/07-wireless-basics.md), [05 §2.7 ICS/OT/IoT](05-security-architecture-and-operations.md) |
| 5. Security Operations and Incident Response | 17.3% | [02 Threats](02-threats-vulnerabilities-attacks.md), [05 Operations](05-security-architecture-and-operations.md), [05.05 Incident response](../05-soc-fundamentals/05-incident-response-nist-800-61.md), [04.04 BIA and BC/DR](../04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md), [17.03 §2.7 Media sanitisation (SP 800-88 Rev. 2)](../17-security-program-and-policy/03-assets-classification-and-dlp.md) |

The old outline (before Sep 2026) had a separate Business Continuity, Disaster Recovery and Incident Response domain and a separate Network Security domain. The new outline adds governance and cloud as named domains. If your study material lists the old five domains, it is out of date; the concepts are the same, so the lessons above still apply.

CC is an entry-level exam. The free "One Million" program closed to new participants on 20 May 2026; the exam is now paid (about US$199 plus an annual fee; verify on the ISC2 site).

## Topic to lesson quick finder

| Exam topic | Lesson |
|---|---|
| CIA, AAA, non-repudiation | 01 |
| Control categories and types, gap analysis | 01 |
| Zero trust | 01, 04 |
| Malware, social engineering, password attacks, web and network attacks | 02 |
| Threat actors, insiders | 02 |
| Hashing, symmetric, asymmetric, signatures | 03 |
| PKI, certificates, TLS, key management | 03 |
| MFA, SSO, SAML, OIDC, RBAC, ABAC, PAM | 04 |
| Segmentation, hardening, secure design | 05 |
| Logging, SIEM basics | 05 |
| Backups, BC/DR, incident response | 05 |
| Service accounts, gMSAs, privilege creep | 04 (section 2.7) |
| Technical implications of change, architecture models (serverless, microservices, air gap, embedded) | 05 (sections 2.8, 2.9) |
| Zones, attack surface, inline vs tap, fail-open vs fail-closed | 05 (section 2.10), lab `fail_modes.py` |
| SCAP (XCCDF, OVAL, CPE, CCE, CVE, CVSS) | 05 (section 2.11) |
| Data types, data roles, tokenisation, masking, geofencing | module 17, lesson 03 (sections 2.8 to 2.11) |
| Resilience design, vendor selection documents | module 04, lesson 04 (sections 2.6, 2.7) |
| AML/CTF and anti-bribery compliance | module 17, lesson 01 (section 2.10) |
| Risk, compliance, frameworks | module 04 |

## A simple study plan (weeks 4–7)

1. Read one lesson, do the exercises and lab, answer the interview questions without looking.
2. At the end of each week, do 30–50 practice questions from a reputable source and write down every wrong answer.
3. In week 7, take full-length practice exams. Study the domains where you score under 80%.
4. Book the exam only when you pass practice tests comfortably. Read the official page for current price and format (performance-based questions are part of it).

Tip: the library's old Security+ SY0-601 notes are useful for concepts. Their numbering is from the older exam, so use them as a reading aid, not as the objective list.
