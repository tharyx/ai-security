# Module 18. Incident Forensics and Regulatory Compliance

> **Time:** ~37 hours (after modules 05 to 10 and 14) · **Level:** SOC analyst moving towards incident lead, cloud security or GRC-facing engineer
> **You will:** build the incident response program around the lifecycle you already know, run a PSIRT from report to advisory, collect evidence that survives a challenge, compute every breach-notification deadline for one incident across India, the EU, the UK, the US and Canada, explain sector rules for finance, healthcare and payments, compare five privacy laws from data, and run an OT/ICS incident in a plant with a safety officer and a verified recovery.

> **Educational, not legal advice.** Laws and regulator circulars change. Every rule here is simplified and marked "verify" where it is new or phased. Record the source and the date you checked it.

## Why this module

Earlier modules taught you to detect and contain ([05 SOC](../05-soc-fundamentals/), [06 SIEM](../06-siem-sentinel-splunk/), [07 EDR](../07-edr-xdr-mdr/), [10 cloud incident response](../10-cloud-security/06-cloud-incident-response.md), [14 AI-driven attacks](../14-defending-against-ai-driven-attacks/)). This module covers what happens **around and after** containment, which is where incident leads and regulated employers judge you:

- Is there a **program** (definitions, channels, teams, sharing, exercises), and a **PSIRT** for the products you ship?
- Was the **evidence** collected in the right order, hashed and kept in a chain of custody?
- Were the **regulators and people told on time**: CERT-In in 6 hours, GDPR in 72, the SEC in 4 business days?
- Do you know the **sector rules** (RBI, SEBI, NYDFS, HIPAA, PCI DSS) and the **privacy laws** that apply?

It links rather than repeats: the IR lifecycle and playbooks are in [05 lesson 05](../05-soc-fundamentals/05-incident-response-nist-800-61.md); risk, ISO 27001 and NIST CSF 2.0 in [04](../04-risk-management-and-iso27001/); GDPR and DPDP in depth, AI Act clocks and evidence checking in [08-ai-compliance](../../08-ai-compliance/); AI incident management in [07-ai-governance lesson 06](../../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md); PCI DSS requirements as code in the [appsec course](../../appsec-course/05-agile-threat-modeling-as-code/04-compliance-and-audit-as-code-pci-dss.md); coordinated disclosure for AI findings in [AI vulnerability scoring and disclosure](../../02-llm-security/ai-vuln-scoring-and-disclosure/README.md); database audit and backup evidence in [11](../11-database-security/).

## Learning path

| # | Lesson | Time | Certification objective |
|---|---|---|---|
| 01 | [The incident response program: CSIRT, PSIRT, sharing and exercises (+ lab c)](01-incident-response-program-csirt-psirt.md) | 6 h | NIST SP 800-61 Rev. 3; ISO/IEC 27035, 29147, 30111; CySA+ / GCIH |
| 02 | [Digital forensics and evidence handling (+ lab b)](02-digital-forensics-and-evidence-handling.md) | 7 h | NIST SP 800-86; RFC 3227; ISO/IEC 27037; ISO 27001 A.5.28 |
| 03 | [Breach notification across jurisdictions (+ lab a)](03-breach-notification-across-jurisdictions.md) | 6 h | CERT-In Directions; DPDP Rules; GDPR Art 33/34; NYDFS; SEC 8-K; HIPAA; GLBA |
| 04 | [Sector regulation: finance, healthcare and payments (+ lab e)](04-sector-regulation-finance-health-payments.md) | 7 h | GLBA, Interagency Guidelines, NYDFS 500, RBI/SEBI/IRDAI; HIPAA Security Rule; PCI DSS v4.0.1 |
| 05 | [Privacy laws compared (+ lab d)](05-privacy-laws-compared.md) | 5 h | CIPP basics; GDPR, UK GDPR, CCPA/CPRA, PIPEDA, DPDP |
| 06 | [OT/ICS incident response and recovery (+ lab f)](06-ot-ics-incident-response-and-recovery.md) | 6 h | NIST SP 1800-41 (Dec 2026), NIST IR 8428; CSF 2.0 RC.RP; ATT&CK for ICS; GICSP/GRID-style OT incident handling |

![Breach notification clocks](../../images/cyb-18-breach-clocks.svg)

## Lab

[`lab/`](lab/) is offline, deterministic, standard library + `aisec_lab` only. Every organisation, person, product, card number and CVE is fake (`.example` names, CVE year 2099, published test card numbers only).

```bash
.venv/Scripts/python -m pytest cybersecurity-track/18-incident-forensics-and-regulatory-compliance -p no:cacheprovider     # 71 tests
.venv/Scripts/python cybersecurity-track/18-incident-forensics-and-regulatory-compliance/lab/demo.py
```

| File | Purpose |
|---|---|
| `breach_clock.py` | (a) Every notification deadline and recipient for an incident: CERT-In, DPDP (with commencement check), GDPR, UK GDPR, NIS2, NYDFS (incl. 24 h ransom), SEC 8-K (business days and federal holidays), HIPAA, GLBA FTC, four example US states, PIPEDA; statuses MET, LATE, MISSED, OPEN, ASAP; a sorted checklist |
| `custody.py` | (b) SHA-256 evidence intake, append-only hash-chained custody log, transfers, re-verification, tamper and gap detection; order-of-volatility planner that promotes short-retention sources and puts destructive actions last |
| `psirt_intake.py` | (c) Product vulnerability reports: scope, duplicates, CVSS v3.1 (reused from the AI disclosure lab), fix targets, 90-day disclosure date, advisory with affected and fixed versions |
| `privacy_compare.py` | (d) Data-driven comparison of GDPR, UK GDPR, CCPA/CPRA, PIPEDA and DPDP; answers questions from `fixtures/privacy_laws.json` |
| `pan_tools.py` | (e) Luhn check, PAN masking, Luhn-filtered PAN discovery, simplified SAQ picker |
| `ot_ir_tabletop.py` | (f) Lesson 06: three OT incident tabletops (USB stick and HMI loss of view, historian data theft, off-shift PLC change) scored two ways: points only (naive) vs a safety gate (never touch the SIS, safety officer before any process change, verified backup before restore, pre-restart check, PLC logic check); plan readiness gaps, restore-point picker (dwell time, immutability, hash), staged reconnection check. Run it on its own: `lab/ot_ir_tabletop.py` |
| `fixtures/` | `incidents.json` (6 incidents), `vuln_reports.json` (5 reports), `privacy_laws.json` (5 laws), `ot_ir_scenarios.json` (plan, zones, 3 OT scenarios) |
| `test_incident_forensics_compliance.py` | 44 tests; every deadline checked by hand against a calendar |
| `test_ot_ir_tabletop.py` | 27 tests for the OT tabletop: each safety gate, warnings, readiness, restore point, reconnection order |

Real output (summary lines from `demo.py`):

```text
--- INC-2026-1204: Fintech ledger API abused; customer KYC records copied (ransomware crew, data-theft extortion)
  first hard deadline: CERT-In:initial at 2026-12-05 04:00
  MISSED or LATE: ['GDPR:authority', 'UK GDPR:authority', 'NYDFS:ransom-24h']
  verify_chain (intact): OK, no problems
  EV-002 re-hash after someone 'tidied' the export: MISMATCH
  R-105 ACCEPTED     exploited in the wild: emergency fix target. CVSS 7.8 High, fix by 2026-11-27, disclose by 2027-02-18
Which laws give a right to data portability?
  yes: CCPA, GDPR, UK_GDPR
  found Visa       411111******1111
```

Full output and explanations are in each lesson's hands-on section.

## Key terms

| Term | Meaning |
|---|---|
| **CSIRT / PSIRT** | Team that handles incidents in your own systems / vulnerabilities in the products you ship |
| **TLP 2.0** | FIRST's sharing labels: RED, AMBER, AMBER+STRICT, GREEN, CLEAR |
| **Order of volatility** | Collect what disappears first (memory before disk before archives), adjusted for log retention |
| **Chain of custody** | Record of who held evidence, when and why, with hashes proving it did not change |
| **Legal hold** | Instruction to suspend normal deletion of relevant information |
| **Reporting clock** | A legal deadline with its own trigger (aware, discovered, determined), threshold and recipient |
| **Materiality** | SEC test: would a reasonable investor consider it important? Starts the 8-K clock |
| **Encryption safe harbour** | Most notice duties do not apply to strongly encrypted data whose key was not taken |
| **Addressable (HIPAA)** | Implement, use an equivalent alternative, or document why neither is reasonable; not optional |
| **CDE / SAQ** | PCI cardholder data environment / self-assessment questionnaire type |
| **Significant Data Fiduciary** | DPDP category with extra duties (DPO in India, audits, DPIAs) |

## How this connects to your job

- **SOC shift:** record the awareness time and the data types precisely; they start legal clocks.
- **Incident lead:** run `breach_clock.py`-style checklists from minute one and assign an owner per notice.
- **Cloud security:** snapshot to a forensic account, export logs before retention expires, keep 180 days of logs in India.
- **DBA background:** your audit trail, archived redo logs and backups are evidence; put them under legal hold.
- **GRC-facing roles:** one control set mapped to RBI, SEBI, NYDFS, HIPAA and PCI, with fresh evidence.

## Mini-project (about 6 hours)

**"Regulatory readiness pack for one incident type."**

1. Pick a fictional company (your choice of sector and countries). Write its incident definitions and reporting channels (lesson 01).
2. Add the company's own incident to `fixtures/incidents.json` and two tests with dates you checked on a calendar. Add one US state or one more regime to `breach_clock.py`.
3. Write the evidence plan for that incident: order of volatility, custody log, legal hold actions (lesson 02).
4. Draft the regulator and individual notice templates (lesson 03, section 2.5).
5. Map ten of the company's controls to its sector rules (lesson 04) and its privacy laws (lesson 05).
6. Run a 45-minute tabletop with a clock inject at 5 h 30 min ("CERT-In deadline in 30 minutes") and record the decisions. Put it all in your portfolio ([module 13](../13-profile-and-portfolio/)).

## Interview questions (module level)

<details><summary><b>Q1. Walk me through the first six hours of a personal data breach at an Indian company with EU customers.</b></summary>Record when we became aware; contain; preserve volatile evidence and logs (and suspend deletion); scope data types and countries; file an initial CERT-In report within 6 hours; start GDPR (72 h, if risk) and DPDP work (Board and people without delay, detailed report within 72 h once in force) and any sector regulator; brief leadership and legal; plan updates.</details>

<details><summary><b>Q2. What makes evidence usable later?</b></summary>Collected in order of volatility, with a documented method, hashed at intake and at every hand-off, a complete chain of custody, analysis on verified copies, consistent time zones and clocks, and retention suspended under legal hold.</details>

<details><summary><b>Q3. How would you set up a PSIRT in a company that has never had one?</b></summary>Publish security.txt and a disclosure policy with safe harbour; route reports to a monitored queue with acknowledgement SLAs; triage with CVSS plus exploitation; agree fix targets with engineering; publish advisories with CVEs through a CNA; measure time to acknowledge, fix and disclose; feed root causes into secure development.</details>

<details><summary><b>Q4. Which sector rules would you check for a fintech lending app in India and New York?</b></summary>India: RBI directions (digital lending, IT governance, outsourcing), CERT-In 6 hours, DPDP. New York: NYDFS Part 500 if licensed, GLBA Safeguards Rule (FTC for non-banks), state breach law, PCI DSS if it takes cards.</details>

<details><summary><b>Q5. Why keep regulatory rules as data in code?</b></summary>Rules change. With rules as data and tests with hand-checked dates, a change is a reviewed one-line edit, the tests show which outcomes moved, and the runbook stays in sync with the law.</details>

<details><summary><b>Q6. What is the most common notification failure?</b></summary>Tracking only the first deadline. Teams meet the earliest clock, then miss the 72-hour regulator notice or a 24-hour ransom-payment notice because nobody owned it.</details>

## References

- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final · NIST SP 800-86: https://csrc.nist.gov/pubs/sp/800/86/final
- RFC 3227: https://www.rfc-editor.org/rfc/rfc3227 · ISO/IEC 27037: https://www.iso.org/standard/44381.html
- CERT-In: https://www.cert-in.org.in/ · MeitY (DPDP): https://www.meity.gov.in/
- EDPB: https://www.edpb.europa.eu/ · ICO: https://ico.org.uk/
- NYDFS Part 500: https://www.dfs.ny.gov/industry_guidance/cybersecurity · SEC: https://www.sec.gov/ · HHS HIPAA: https://www.hhs.gov/hipaa/ · FTC: https://www.ftc.gov/
- RBI: https://www.rbi.org.in/ · SEBI: https://www.sebi.gov.in/ · IRDAI: https://irdai.gov.in/
- PCI SSC: https://www.pcisecuritystandards.org/
- FIRST (TLP, PSIRT framework): https://www.first.org/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World* (Omar Santos, 4th ed., Pearson), chapters 9 (incident response, forensics, breach notification), 13 (financial institutions), 14 (healthcare), 15 (PCI) and 16 (privacy). Where the book is older than a rule (SP 800-61 Rev. 3, DPDP, the SEC 8-K rule, the GLBA FTC notice), follow this module.
