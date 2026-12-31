# Cheat Sheet: Standards and Regulations Directory (One Line Each, by Region and Sector)

[← 10 SOC analyst bookmarks](10-soc-analyst-bookmarks.md) · [Cheat sheets home](README.md)

> **You will:** recognise the security and privacy standards, laws and schemes that turn up in job descriptions, customer questionnaires, contracts and audit requests; say in one line what each is, who it applies to and why a SOC, cloud-security or GRC person meets it; know which ones this repo teaches in depth; and keep an obligations register so none of them is forgotten.
> **Maps to:** Security+ SY0-801 5.1–5.4 (governance, regulations, compliance, third parties) · ISC2 CC domain 1 · CySA+ CS0-004 (compliance and reporting) · ISO/IEC 27001:2022 A.5.31 (legal, statutory, regulatory and contractual requirements)

**Status checked 31 December 2026.** Versions and dates change often: every row says "verify" for a reason. Where a regulator's site is not linked, it is named in plain text: search for it and check you are on the official site. Facts marked *(reported; verify)* came from reputable secondary sources because the official page could not be read.

## In one minute

- **Law vs standard vs scheme.** A *law or regulation* binds you if you are in scope (DPDP, GDPR, NIS2). A *standard* binds you only if a law, a regulator or a contract points at it (ISO 27001, PCI DSS through the card brands). A *scheme* is a programme that certifies or authorises against a standard (FedRAMP, Cyber Essentials, EUCC).
- **Applicability first.** For every item ask: does it apply to us, to this system, through which route (law, regulator, contract, customer, our own choice)? Write the answer down: that is the obligations register.
- **Certification words matter.** You can be *certified* to ISO 27001, *authorised* under FedRAMP, *attested* under SOC 2, *assessed* against CIS IG1, and *compliant* with a law. Using the wrong word in a questionnaire is a misstatement.
- **Your daily work is evidence for many of these at once.** Logs, access reviews, backups, incident records and vulnerability scans map to nearly every row below. Map once, reuse many times (lesson [08-ai-compliance 03](../08-ai-compliance/03-control-mapping-and-evidence.md)).

---

## 1. Already taught in this repo (pointers)

| Name | One line | Where it is taught |
|---|---|---|
| NIST CSF 2.0 and CIS Controls v8.1 | Outcome framework (6 functions, 106 subcategories); prioritised safeguards with IG1–IG3 | [04.02](../cybersecurity-track/04-risk-management-and-iso27001/02-nist-csf-2.md) |
| NIST RMF, SP 800-53 Rev. 5, 800-53B | US federal system authorization and the 20-family control catalogue | [04.05](../cybersecurity-track/04-risk-management-and-iso27001/05-nist-rmf-and-800-53.md) |
| ISO/IEC 27001:2022 | Certifiable ISMS with 93 Annex A controls | [04.03](../cybersecurity-track/04-risk-management-and-iso27001/03-iso-27001-2022.md) |
| ISO/IEC 42001:2023 | Certifiable AI management system | [07-ai-governance 04](../07-ai-governance/04-iso-42001-ai-management-system.md) |
| SOC 2 (AICPA Trust Services Criteria) | Attestation report (Type 1 / Type 2), not a certification | [19.06](../cybersecurity-track/19-grc-and-audit/06-coso-sox-404-and-soc-2.md) |
| GDPR, UK GDPR, CCPA/CPRA, PIPEDA, India DPDP Act 2023 + Rules 2025 | Privacy laws compared, rights, transfers, penalties | [18.05](../cybersecurity-track/18-incident-forensics-and-regulatory-compliance/05-privacy-laws-compared.md) · [08-ai-compliance 02](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md) |
| NIS2, DORA, CERT-In, GDPR breach clocks | Incident and breach reporting deadlines | [18.03 §2.2](../cybersecurity-track/18-incident-forensics-and-regulatory-compliance/03-breach-notification-across-jurisdictions.md#22-the-regimes-at-a-glance) |
| PCI DSS v4.0.1, HIPAA Security Rule, RBI / SEBI / IRDAI | Payments, US health, Indian financial regulators | [18.04](../cybersecurity-track/18-incident-forensics-and-regulatory-compliance/04-sector-regulation-finance-health-payments.md) |
| EU AI Act | Risk-based AI regulation | [08-ai-compliance 01](../08-ai-compliance/01-eu-ai-act.md) |
| EU Cyber Resilience Act (Regulation (EU) 2024/2847) | Security of products with digital elements; reporting from 11 Sep 2026, main duties from 11 Dec 2027 | [csse ch6 lesson 07](../csse-course/ch6-common-defenses-against-supply-chain-attacks/07-compliance-and-governance-of-supply-chain-risk.md) |

---

## 2. The directory

### 2.1 United States: federal, defence and critical infrastructure

| Name | What it is | Who it applies to | Why a SOC / cloud / GRC person meets it | Status / version (verify) |
|---|---|---|---|---|
| **FedRAMP** | US government programme that authorises cloud services for federal use; Rev. 5 baselines are built on NIST SP 800-53 Rev. 5 | Cloud and SaaS providers selling to US federal agencies | Continuous-monitoring deliverables (monthly scans, POA&M), inherited controls for customers' workloads | Rev. 5 in use; the "FedRAMP 20x" modernisation (announced March 2025) opened new pathways during 2026, and FedRAMP has said new Rev. 5 applications stop on 11 Jun 2027 (official site: FedRAMP; verify) |
| **CMMC 2.0 + NIST SP 800-171** | US Department of Defense certification of contractors that handle federal contract information or controlled unclassified information (CUI); Level 2 = the 110 requirements of SP 800-171 **Rev. 2** | Defence suppliers and their subcontractors, including offshore delivery centres | SSPs, POA&Ms, evidence for access control, logging and incident reporting on CUI systems | 32 CFR Part 170 in effect since 16 Dec 2024; the DFARS acquisition rule took effect 10 Nov 2025 (Phase 1). DoD keeps Rev. 2 by class deviation, although SP 800-171 Rev. 3 (May 2024, 97 requirements in 17 families) exists. Phase 2 was reported paused in 2026 *(reported; verify)*. Rev. 3: https://csrc.nist.gov/pubs/sp/800/171/r3/final |
| **HITRUST CSF** | Certifiable US-origin framework that harmonises many standards (HIPAA, NIST, ISO, PCI) into one control set, with e1, i1 and r2 assessments | Healthcare and other organisations whose customers ask for HITRUST | Evidence requests across the whole control set; scoping cloud services; inheritance from cloud providers | v11.x (v11.9.0 released September 2026; official site: HITRUST Alliance; verify) |
| **NERC CIP** | Mandatory reliability standards (CIP-002 to CIP-014, plus CIP-015 internal network security monitoring) for the North American bulk electric system | Electric utilities and grid operators in the US, Canada and parts of Mexico | OT monitoring, access control, patch and log evidence; heavy penalties for violations | FERC approved CIP-015-1 in June 2025 (enforceable from October 2028); official sites: NERC, FERC; verify |
| **C2M2** | US Department of Energy's Cybersecurity Capability Maturity Model: 10 domains, maturity indicator levels MIL1–MIL3, self-evaluation | Energy and other critical-infrastructure organisations (free) | Programme maturity self-assessments, especially in OT-heavy companies | v2.1 (June 2022); official site: US Department of Energy; verify |
| **FIPS 140-3** | US/Canada standard and validation programme (CMVP) for cryptographic modules | Anyone selling crypto to US federal customers; many regulated buyers ask for it | "FIPS mode" in cloud KMS/HSM and OS settings; procurement questions | FIPS 140-3 (2019); FIPS 140-2 certificates moved to the historical list after 21 Sep 2026 (existing systems only): https://csrc.nist.gov/projects/cryptographic-module-validation-program |
| **HIPAA** (pointer) | US health privacy and security rules | Covered entities and business associates | Taught in [18.04 §2.4](../cybersecurity-track/18-incident-forensics-and-regulatory-compliance/04-sector-regulation-finance-health-payments.md#24-healthcare-the-hipaa-security-rule) | https://www.hhs.gov/hipaa/ |

### 2.2 United Kingdom and Australia

| Name | What it is | Who it applies to | Why a SOC / cloud / GRC person meets it | Status / version (verify) |
|---|---|---|---|---|
| **UK Cyber Essentials** | Government-backed certification of five basic technical controls (firewalls, secure configuration, user access control, malware protection, security update management); Cyber Essentials Plus adds hands-on testing | UK organisations, and suppliers to UK government contracts that require it | Scoping (all cloud services in scope), MFA on cloud services, patch timelines | Requirements v3.3 for assessments started after 27 Apr 2026 (MFA on cloud services mandatory). Delivery partner IASME: https://www.ncsc.gov.uk/cyberessentials/overview |
| **NCSC Cyber Assessment Framework (CAF)** | Outcome-based framework with four objectives (A managing security risk, B protecting against cyber attack, C detecting cyber security events, D minimising the impact of incidents) | UK essential services and regulators (NIS), increasingly used more widely | Objective C is the SOC's: monitoring coverage, detection, threat hunting | CAF v4.0 (August 2025): https://www.ncsc.gov.uk/collection/cyber-assessment-framework |
| **Essential Eight** | Australian Signals Directorate's eight mitigation strategies (application control, patch applications, Office macro settings, user application hardening, restrict admin privileges, patch OS, MFA, regular backups) with maturity levels **zero to three** | Australian government entities (mandated) and many Australian companies | Patch-age metrics, application control, MFA and backup evidence | Maturity model last updated November 2023. ASD launched a successor "ASD Essentials" series in late 2026 *(reported; verify)*: https://www.cyber.gov.au/ |
| **SOCI Act 2018 + Cyber Security Act 2024** | Australia's critical-infrastructure law (risk management programme, incident reporting, government assistance) and the 2024 Act (ransomware payment reporting and more) | Owners and operators of Australian critical-infrastructure assets; businesses above the turnover threshold for ransomware reporting | Incident reporting clocks; reporting a ransomware payment within 72 hours (from 30 May 2025) | Amended 2021, 2022 and 2024: https://www.homeaffairs.gov.au/ (verify) |

### 2.3 Asia-Pacific and the Gulf

| Name | What it is | Who it applies to | Why a SOC / cloud / GRC person meets it | Status / version (verify) |
|---|---|---|---|---|
| **Singapore PDPA** | Personal Data Protection Act 2012 (amended 2020), regulator PDPC | Organisations collecting personal data in Singapore | Breach assessment (up to 30 days) and notice to PDPC **within 3 calendar days** once notifiable (significant harm, or 500+ people) | In force; official site: PDPC Singapore; verify |
| **MAS TRM Guidelines + Cyber Hygiene Notice** | Monetary Authority of Singapore's Technology Risk Management Guidelines (January 2021) and legally binding cyber-hygiene notices | Banks, insurers and other MAS-regulated financial institutions, and their tech suppliers | Admin account control, patching, MFA, malware and network perimeter controls that are audited | TRM 2021; Notice on Cyber Hygiene in force since August 2020; official site: MAS; verify |
| **China PIPL + MLPS 2.0** | Personal Information Protection Law (from 1 Nov 2021) and the Multi-Level Protection Scheme for network security (standard GB/T 22239-2019) under the Cybersecurity Law | Processing of personal information of people in China; network operators in China | Cross-border transfer mechanisms, data localisation, graded protection testing; group SOCs that cover China entities | Cybersecurity Law amended October 2025, in force 1 Jan 2026 (verify on official Chinese sources) |
| **Saudi NCA ECC + PDPL** | National Cybersecurity Authority's Essential Cybersecurity Controls (ECC-2:2024) and the Personal Data Protection Law (regulator SDAIA) | Government and critical national infrastructure in Saudi Arabia and their suppliers (ECC); anyone processing personal data in the Kingdom (PDPL) | ECC compliance assessments for customers in the Kingdom; PDPL breach notice and transfer rules | ECC-2:2024; PDPL in force 14 Sep 2023, compliance from September 2024 (official sites: NCA, SDAIA; verify) |
| **UAE PDPL** | Federal Decree-Law No. 45 of 2021 on Personal Data Protection (in force 2 Jan 2022) | Processing in the UAE outside the free zones that have their own laws (DIFC, ADGM) | Consent, breach notice to the regulator, transfers; executive regulations still awaited | Executive regulations not published as of late 2026; a new federal AI and data authority is reported to replace the UAE Data Office *(reported; verify)* |

### 2.4 Latin America and Africa

| Name | What it is | Who it applies to | Why a SOC / cloud / GRC person meets it | Status / version (verify) |
|---|---|---|---|---|
| **Brazil LGPD** | Lei Geral de Proteção de Dados (Law No. 13.709/2018), regulator ANPD, ten legal bases including legitimate interest | Processing in Brazil or of people in Brazil | Breach notice to ANPD and data subjects within **3 working days** (ANPD Resolution 15/2024) | In force; official site: ANPD (Brazil government portal); verify |
| **South Africa POPIA** | Protection of Personal Information Act 4 of 2013, regulator: the Information Regulator; eight conditions for lawful processing | Processing in South Africa | Security compromise notice to the Regulator and the person as soon as reasonably possible | Fully enforceable since 1 Jul 2021; official site: Information Regulator (South Africa); verify |

### 2.5 Sector and product schemes

| Name | What it is | Who it applies to | Why a SOC / cloud / GRC person meets it | Status / version (verify) |
|---|---|---|---|---|
| **SWIFT CSP / CSCF** | SWIFT's Customer Security Programme and its Customer Security Controls Framework: mandatory and advisory controls, yearly attestation in the KYC-SA tool with independent assessment | Every SWIFT user (banks, some corporates and service bureaus) | Segmentation of the payment zone, MFA, logging and monitoring of the SWIFT environment | A new CSCF each year (v2026 in force; reported 26 mandatory and 6 advisory controls *(reported; verify)*); official site: SWIFT |
| **ETSI EN 303 645** | European baseline for consumer IoT security (no universal default passwords, vulnerability disclosure, software updates, and more) | Makers of consumer IoT devices; basis for several national schemes | Assessing devices brought into the office or sold by your company | V3.1.3 (September 2024); official site: ETSI; verify |
| **ISO/SAE 21434 + UN R155** | Road-vehicle cybersecurity engineering standard (2021) and the UNECE regulation requiring a certified cybersecurity management system for vehicle type approval | Vehicle makers and their suppliers | Vehicle SOCs (VSOC), supplier evidence, vulnerability handling over the vehicle's life | R155 mandatory in the EU for new types from July 2022 and all new vehicles from July 2024: https://eur-lex.europa.eu/eli/reg/2025/5/oj (EU text; verify) |
| **IEC 81001-5-1 + FDA section 524B** | Security activities across the health-software life cycle (IEC 81001-5-1:2021); US law requiring cybersecurity in premarket submissions for "cyber devices" (FD&C Act s.524B, from 29 Mar 2023), with an SBOM and a vulnerability plan | Medical-device and health-software makers | SBOMs, coordinated vulnerability disclosure, post-market monitoring | FDA premarket cybersecurity guidance updated February 2026; official sites: US FDA, IEC; verify |
| **Common Criteria (ISO/IEC 15408) + EUCC** | International product security evaluation (CC:2022, mutual recognition under the CCRA); the EU's EUCC certification scheme under the Cybersecurity Act | Vendors of security products sold to governments; EU buyers asking for EUCC | Procurement requirements ("EAL4+", protection profiles); evaluated configurations | EUCC (Implementing Regulation (EU) 2024/482) applies from 27 Feb 2025: https://eur-lex.europa.eu/eli/reg_impl/2024/482/oj |
| **PCI DSS** (pointer) | Card-data security standard | Anyone storing, processing or transmitting card data | Taught in [18.04 §2.5](../cybersecurity-track/18-incident-forensics-and-regulatory-compliance/04-sector-regulation-finance-health-payments.md#25-payments-pci-dss-v401-basics) | v4.0.1: https://www.pcisecuritystandards.org/ |

### 2.6 Cross-industry ISO standards you will see cited

| Name | What it is | Who uses it | Why a SOC / cloud / GRC person meets it | Status / version (verify) |
|---|---|---|---|---|
| **ISO/IEC 27036** (series) | Information security for supplier relationships (part 1 overview, part 2 requirements, part 3 hardware/software/services supply chain, part 4 cloud) | Procurement, third-party risk and cloud teams | Vendor questionnaires and contract clauses (lesson [04.04](../cybersecurity-track/04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md)) | Part 1:2021 (edition 2); verify the other parts on iso.org |
| **ISO/IEC 27031** | ICT readiness for business continuity | IT operations and BC/DR owners | DR tests, recovery objectives for IT services | 2025 edition (edition 2) replaced the 2011 edition: https://www.iso.org/ (verify) |
| **ISO 37301** | Compliance management systems: requirements with guidance (certifiable) | Compliance and legal functions | How the obligations register below is run as a system | 2021, amended 2024 (climate-action amendment); verify |
| **ISO/IEC 38500** | Governance of IT for the organisation (principles for boards) | Boards and IT governance | Why "who decides" sits above security management | 2024 edition (edition 3) replaced 2015; verify |

> **From DBA to security.** A directory like this is your **license and support matrix**: for each product you knew which version you ran, which support level you paid for and when it ended. Here, for each obligation, you know which version applies, why, who owns it and when you last checked it.

---

## 3. The obligations register (template and how to use it)

Template: [`00-program/templates/obligations-register.csv`](../00-program/templates/obligations-register.csv) (seven fake example rows for a fictional Indian company).

| Column | What to put in it |
|---|---|
| Obligation ID, Source type, Source, Version or date checked | One row per obligation, not per law. "CERT-In 6-hour report" and "CERT-In 180-day logs" are two rows. Source type: law, regulation, standard, contract or internal policy. Record the version and the date **you** checked it |
| Jurisdiction or party, Applies to, Why it applies | The route: law (you are in scope), regulator, contract clause, customer, or own choice. Name the systems in scope |
| Requirement (own words) | One sentence you can test. Never paste the legal text; link to it |
| Owner, Internal controls, Framework refs | One accountable person; your control IDs; the matching IDs in CSF 2.0, ISO 27001:2022 Annex A, CIS v8.1 (so one piece of evidence serves many rows) |
| Evidence, Review frequency, Last reviewed, Next review, Status, Notes | What proves it, how often you check, and the honest status (compliant, partial, gap, not applicable with a reason) |

How to run it:

1. **Build it from four sources:** laws and regulators for where you operate and whose data you hold; contracts (customer MSAs, DPAs, card-acquirer agreements); certifications you hold or promised; your own policies.
2. **Sort by the shortest clock.** Incident and breach rows (CERT-In 6 hours, a contract's 48 hours, GDPR and DPDP 72 hours) feed one incident runbook that always uses the shortest applicable clock (lesson [18.03](../cybersecurity-track/18-incident-forensics-and-regulatory-compliance/03-breach-notification-across-jurisdictions.md)).
3. **Review on triggers, not only dates:** a new country, a new data type, a new contract, a regulator's update, a new product version.
4. **Feed the risk register** with every "gap" row, and the SoA or CSF profile with every control reference.
5. **Check it like code:** the policy linter's CSF check ([04.02 §2.8](../cybersecurity-track/04-risk-management-and-iso27001/02-nist-csf-2.md#28-csf-20-at-subcategory-level-ids-mappings-and-tracing-a-policy)) and the evidence red-flag lab in module 19 catch invalid IDs, missing owners and deprecated versions.

---

## 4. Check the work: a directory entry, a questionnaire answer, or an AI's list

- **Is the version current?** Old versions survive in templates: CSF 1.1, ISO/IEC 27001:2013, PCI DSS 3.2.1, FIPS 140-2 for new purchases, Cyber Essentials before v3.3, ISO/IEC 27031:2011, ISO/IEC 38500:2015.
- **Is the applicability route stated?** "We comply with HIPAA" means nothing unless you are a covered entity or business associate for that data.
- **Is the right verb used?** Certified (ISO 27001, Cyber Essentials, HITRUST), authorised (FedRAMP), attested (SOC 2), self-assessed (CIS IG, C2M2), compliant (laws).
- **CMMC Level 2 is SP 800-171 Rev. 2,** not Rev. 3, until DoD says otherwise. Check before you answer a defence customer.
- **Dates for laws in transition** (DPDP phases, CRA, AI Act, UAE executive regulations) must come from the official text, not from a blog or an AI summary. Ask the AI for the source and open it.
- **One row, one owner.** A list with no owners is a reading list, not a register.

---

## 5. Interview questions

<details><summary><b>Q1. What is the difference between a law, a standard and a certification scheme?</b></summary>
A law binds you if you are in scope. A standard binds you only if a law, regulator or contract points at it, or you choose it. A scheme certifies or authorises against a standard (FedRAMP, Cyber Essentials, EUCC).
</details>

<details><summary><b>Q2. A US defence customer asks if your India delivery centre is CMMC ready. What do you check first?</b></summary>
Whether we handle FCI or CUI for them, which CMMC level the contract needs, and our status against the 110 requirements of NIST SP 800-171 Rev. 2 (the version CMMC Level 2 uses), with an SSP and POA&M for the systems in scope.
</details>

<details><summary><b>Q3. What is FedRAMP and how does it relate to SP 800-53?</b></summary>
The US government's authorization programme for cloud services; its Rev. 5 baselines are built on SP 800-53 Rev. 5 controls, with continuous monitoring after authorization.
</details>

<details><summary><b>Q4. Name the four objectives of the UK NCSC CAF.</b></summary>
A managing security risk, B protecting against cyber attack, C detecting cyber security events, D minimising the impact of incidents.
</details>

<details><summary><b>Q5. What are the Essential Eight maturity levels?</b></summary>
Zero to three, assessed per strategy. (ASD has announced a successor series in 2026; check which one a customer means.)
</details>

<details><summary><b>Q6. How fast must a notifiable breach reach Singapore's PDPC, and Brazil's ANPD?</b></summary>
PDPC: within 3 calendar days after the organisation determines it is notifiable. ANPD: within 3 working days under Resolution 15/2024.
</details>

<details><summary><b>Q7. Why would a SOC analyst care about UN R155 or ETSI EN 303 645?</b></summary>
Vehicle makers must run a cybersecurity management system that monitors and responds across the vehicle life (vehicle SOCs), and IoT baselines decide what devices are allowed and how their vulnerabilities are handled.
</details>

<details><summary><b>Q8. What is an obligations register and why keep one?</b></summary>
A list of every legal, regulatory, contractual and internal security obligation with source, version, applicability, owner, controls, evidence and status. It stops obligations being forgotten, gives the shortest incident clock, and lets one control serve many obligations.
</details>

<details><summary><b>Q9. An AI assistant gives you a list of "standards that apply to us". How do you check it?</b></summary>
For each item: is the version current, what is the applicability route, is the verb right (certified, attested, compliant), and can it cite the official source? Anything it cannot source goes back as a draft.
</details>

---

## Checklist

- [ ] For my current job I can list which rows apply and through which route (law, regulator, contract, choice).
- [ ] I know which of these the repo teaches in depth and where.
- [ ] I filled at least five rows of the obligations register for a company I know, each with an owner and evidence.
- [ ] I can spot an outdated version in a template or questionnaire answer.

## References

- NIST SP 800-171 Rev. 3: https://csrc.nist.gov/pubs/sp/800/171/r3/final · NIST CMVP: https://csrc.nist.gov/projects/cryptographic-module-validation-program
- UK NCSC Cyber Essentials and CAF: https://www.ncsc.gov.uk/cyberessentials/overview · https://www.ncsc.gov.uk/collection/cyber-assessment-framework
- Australian Signals Directorate, Essential Eight: https://www.cyber.gov.au/ · Australian Department of Home Affairs (SOCI, Cyber Security Act 2024): https://www.homeaffairs.gov.au/
- EUR-Lex: Regulation (EU) 2025/5 (UN R155 in EU law): https://eur-lex.europa.eu/eli/reg/2025/5/oj · EUCC Implementing Regulation (EU) 2024/482: https://eur-lex.europa.eu/eli/reg_impl/2024/482/oj · CRA Regulation (EU) 2024/2847: https://eur-lex.europa.eu/eli/reg/2024/2847/oj
- US HHS, HIPAA: https://www.hhs.gov/hipaa/ · PCI Security Standards Council: https://www.pcisecuritystandards.org/ · ISO: https://www.iso.org/
- Named without links (search for the official site): FedRAMP (US GSA programme site); US DoD CIO CMMC pages and the Federal Register (32 CFR Part 170, 48 CFR DFARS rule); HITRUST Alliance; NERC and FERC (Order No. 907, CIP-015-1); US Department of Energy (C2M2); IASME; Singapore PDPC and MAS; Saudi NCA and SDAIA; UAE government portal; Brazil ANPD; South Africa Information Regulator; SWIFT Customer Security Programme; ETSI; UNECE; US FDA (premarket cybersecurity guidance); IEC webstore; Common Criteria portal; Chinese government sources for PIPL, the Cybersecurity Law and GB/T 22239-2019.

[← 10 SOC analyst bookmarks](10-soc-analyst-bookmarks.md) · [Cheat sheets home](README.md)
