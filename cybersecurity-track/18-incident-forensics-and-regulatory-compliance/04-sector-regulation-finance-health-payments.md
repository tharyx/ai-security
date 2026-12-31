# 04. Sector regulation: finance, healthcare and payments

> **Module:** 18 · Incident Forensics and Regulatory Compliance · **Time:** ~7 hours
> **You will:** explain what banks, insurers, market intermediaries, hospitals and merchants must do for security in the US and India, prepare for a regulatory examination, map the HIPAA Security Rule to NIST CSF 2.0, check whether health data used for AI training is really de-identified under HIPAA (Safe Harbor vs Expert Determination), and handle the PCI DSS basics this repo had not covered yet (PAN, Luhn, SAQ types, scoping).
> **Certification map:** CISSP Domain 1; CISA and CRISC (regulatory compliance); HCISPP; PCI Professional (PCIP) basics; NIST CSF 2.0 GV.OC.
> **Lab:** [`lab/pan_tools.py`](lab/pan_tools.py) (part e of [`lab/demo.py`](lab/demo.py)).

> **Educational, not legal advice.** Regulations are summarised in our own words. Check the regulator's current text and circulars, and note the date you checked.

---

## In one minute

- Regulated sectors do not ask for *different* security; they ask for **written, board-owned, tested and evidenced** security, and they inspect it.
- **US finance:** GLBA (privacy and the Safeguards Rule), the banking agencies' Interagency Guidelines, FFIEC examinations, and NYDFS Part 500 for New York licensees, which since its 2023 amendment demands a CISO, MFA everywhere, an asset inventory and annual certification.
- **India finance:** RBI (cyber security framework 2016, IT governance master direction 2023, IT outsourcing 2023, FREE-AI report 2025, model risk management and responsible-AI guidance Dec 2026), SEBI's CSCRF (2024) and its AI responsibility rule (reg. 16C, 2025), and IRDAI's 2023 guidelines, all on top of CERT-In.
- **Healthcare (US):** the HIPAA Security Rule's administrative, physical and technical safeguards; HITECH and the Omnibus Rule made business associates directly liable; a 2025 proposal would make MFA and encryption mandatory (status: verify). For AI training data, the Privacy Rule's two **de-identification** methods (Safe Harbor's 18 identifiers, or an Expert Determination) decide whether data is still PHI.
- **Payments:** PCI DSS v4.0.1. The repo already teaches the requirements as code; this lesson adds the PAN, the Luhn check, SAQ types and scoping.

---

## 1. Why it matters in a SOC / cloud-security job

If you work for a bank, an NBFC, a broker, an insurer, a hospital or any business that takes cards, regulators and auditors will ask for **your** logs, **your** incident records and **your** control evidence. Knowing which rule a control comes from lets you answer "why do we do this?" and prioritise when two requests collide. The evidence techniques (control mapping, freshness, hashes) are in [08-ai-compliance lesson 03](../../08-ai-compliance/03-control-mapping-and-evidence.md); the frameworks are in [module 04](../04-risk-management-and-iso27001/).

---

## 2. Understand it

### 2.1 US financial institutions

| Instrument | Who | What it asks for (simplified) |
|---|---|---|
| **GLBA** (1999) | "Financial institutions": broad, from banks to lenders, tax preparers and some fintechs | Privacy notices and opt-out (Privacy Rule); an information security program (Safeguards Rule) |
| **Interagency Guidelines Establishing Information Security Standards** | Banks (OCC, Fed, FDIC) | Board-approved program; risk assessment; controls (access, encryption, monitoring, testing); oversight of service providers; annual report to the board |
| **Supplement A** to the guidelines | Banks | Response program for unauthorised access to customer information: assess, notify regulator, contain, notify customers when misuse is likely |
| **FTC Safeguards Rule** (amended 2021, notice duty from May 2024) | Non-bank financial institutions | A qualified individual in charge, written risk assessment, MFA, encryption, monitoring or annual pen tests, vendor oversight, a written IR plan, FTC notice for 500+ consumers (lesson 03) |
| **FFIEC** | Interagency council | IT Examination Handbook booklets; authentication guidance (2021). Its Cybersecurity Assessment Tool was retired in August 2025 in favour of frameworks such as NIST CSF 2.0 and the CRI Profile (verify) |
| **NYDFS 23 NYCRR 500** (amended Nov 2023, phased to Nov 2025) | New York-licensed banks, insurers, money transmitters | CISO reporting to the board; risk-based program; MFA for all remote and privileged access and then all users; asset inventory; annual certification by 15 April signed by the CEO and CISO; extra duties for larger "Class A" companies (independent audit, privileged access management, EDR); 72-hour and ransom notices |
| **Identity theft Red Flags Rule** | Creditors and financial institutions with covered accounts | A written program to detect warning signs of identity theft |
| **Bank regulators' 36-hour rule** (2021) | Banks and their service providers | Notify the regulator of significant computer-security incidents within 36 hours |

**Regulatory examinations.** Examiners review documents, interview staff and test controls. Bank IT is rated (in the US, the URSIT scale from 1, strong, to 5, critically deficient), and findings feed into the overall supervisory rating. Prepare the way you would for an audit: an evidence pack per control, owners ready to explain, open findings with dated action plans.

### 2.2 Indian financial regulators

| Regulator | Key instruments (verify current versions) | What to remember |
|---|---|---|
| **RBI** (banks, NBFCs, payment operators) | Cyber Security Framework in Banks (June 2016); Master Direction on IT Governance, Risk, Controls and Assurance Practices (Nov 2023, from April 2024); Master Direction on Outsourcing of IT Services (April 2023); Digital Payment Security Controls (2021); payment data storage in India (2018); FREE-AI framework report on responsible AI in finance (Aug 2025) | Board-approved cyber policy separate from IT policy, a security operations centre, incident reporting to RBI on top of CERT-In, IT strategy and risk committees, outsourcing that keeps accountability with the regulated entity |
| **SEBI** (brokers, depositories, exchanges, mutual funds, intermediaries) | Cybersecurity and Cyber Resilience Framework (CSCRF), Aug 2024, phased by entity category | Graded requirements by category, cyber audits, a SOC (own or market SOC), incident reporting, alignment with CERT-In |
| **IRDAI** (insurers) | Information and Cyber Security Guidelines, 2023 | Policy, CISO, audits, incident reporting, log retention aligned with CERT-In |

Everything in this table sits **on top of** CERT-In's 6-hour rule and, from 2027, the DPDP Act's breach duties.

#### AI-specific rules in Indian finance (2025–2026, checked 30 December 2026)

When a bank or broker puts an AI chatbot, fraud model or agent into production, the SOC and cloud teams now get AI-specific evidence requests on top of the table above:

| Instrument | Status | What the security team must be able to show |
|---|---|---|
| **SEBI (Intermediaries) Regulations, reg. 16C** (in force 10 Feb 2025) | Regulation | Any SEBI-regulated person using AI/ML tools, built or bought, is **solely responsible** for investor data privacy, security and integrity, for the output it relies on, and for legal compliance. Evidence: AI inventory, testing, human review of client-facing output, vendor contracts |
| **SEBI AI/ML reporting circulars** (Jan and May 2019) | In force (folded into master circulars) | Quarterly reporting of AI/ML systems used by intermediaries, market infrastructure institutions and mutual funds: your inventory must match what is reported |
| **SEBI consultation on responsible AI/ML guidelines** (20 Jun 2025) | Proposal; no final circular found on sebi.gov.in as of 30 Dec 2026 | Proposed principles: model governance, investor disclosure, testing, fairness, data privacy and cybersecurity; a lighter tier for internal uses such as surveillance and cyber tools |
| **RBI Guidance on Regulatory Principles for Model Risk Management, 2026** (final 3 Dec 2026; draft 24 Jun 2026) | Supervisory guidance for banks, NBFCs, AIFIs, ARCs, CICs | Model inventory (no model in use unless inventoried), risk tiers, independent validation, AI-model controls (bias, drift, red teaming, kill-switch tests), generative-AI controls against prompt injection and leakage, third-party model due diligence with audit rights for the RE and RBI |
| **RBI Guidance on Responsible Adoption of AI in the Financial Sector, 2026** (10 Dec 2026) | Voluntary, principle-based | Board-approved AI strategy and policy, AI inventory, limits on agentic AI, customer disclosure and human channel, adversarial testing, tested kill switch, internal audit |
| **RBI FREE-AI Committee report** (13 Aug 2025) | Committee report (26 recommendations) | The blueprint for the two guidance documents: board AI policy, cybersecurity, red teaming, AI business continuity, AI incident reporting, AI inventory, AI audit, disclosures |

For a SOC this means three concrete things: AI incidents still go through the CERT-In 6-hour and RBI or SEBI reporting routes; the AI inventory is now a regulated record (keep it in sync with the CMDB, as you would a database inventory); and a vendor's model update is a change you must detect and re-validate. Full detail, with the CERT-In AIBOM guideline and a lab: [08-ai-compliance lesson 08](../../08-ai-compliance/08-india-ai-governance-and-sector-rules.md).

### 2.3 Fintech and digital assets (brief)

Fintechs often fall under several regulators at once (payments, lending, securities), and digital assets are still being regulated as this is written:

- **EU:** MiCA (crypto-asset markets) fully applicable since 30 December 2024; DORA (ICT risk for financial entities, including incident reporting and third-party oversight) since 17 January 2025.
- **US:** jurisdiction is split between the SEC, CFTC, banking agencies and states (for example New York's BitLicense); a federal stablecoin law (the GENIUS Act, July 2025) was enacted; check implementing rules.
- **India:** virtual digital asset service providers must register with FIU-IND under anti-money-laundering rules (since March 2023), and gains are taxed; there is no full licensing regime yet (verify).

For security teams, the shared themes are custody of keys (wallet security is key management), third-party and cloud concentration risk, and fast incident reporting.

### 2.4 Healthcare: the HIPAA Security Rule

The rule protects **electronic protected health information (ePHI)** held by **covered entities** (providers, plans, clearinghouses) and their **business associates**. It is risk-based and technology-neutral. Specifications are **required** or **addressable** (addressable means: implement it, or document why an equivalent alternative is reasonable; it does not mean optional).

| Safeguard group | Main standards (simplified) |
|---|---|
| **Administrative** | Security management process (risk analysis, risk management, sanctions, activity review); assigned security official; workforce security; information access management; awareness and training; security incident procedures; contingency plan (backup, DR, emergency mode); evaluation; business associate contracts |
| **Physical** | Facility access controls; workstation use and security; device and media controls (disposal, re-use, accountability, backup) |
| **Technical** | Access control (unique user IDs, emergency access, automatic logoff, encryption); audit controls; integrity; person or entity authentication; transmission security |
| **Organizational, policies and documentation** | Business associate agreements; written policies; keep documentation six years; review and update |

**Mapping to NIST CSF 2.0.** HHS publishes a crosswalk, and NIST SP 800-66 Rev. 2 (2024) is the implementation guide. Roughly: risk analysis and management map to **Identify** and **Govern**; access control, training and media controls to **Protect**; audit controls and activity review to **Detect**; incident procedures to **Respond**; contingency planning to **Recover**. One control set, two frameworks: the same idea as the unified control set in [08-ai-compliance lesson 03](../../08-ai-compliance/03-control-mapping-and-evidence.md).

**HITECH and the Omnibus Rule (2013).** Business associates (and their subcontractors) became **directly liable** for Security Rule compliance and some Privacy Rule duties, must sign BAAs down the chain, and must report breaches to the covered entity. Breach notification rules are in lesson 03. Enforcement is by HHS OCR (tiered civil penalties by culpability, adjusted for inflation each year) and state attorneys general.

**The 2025 proposal.** In January 2025 HHS proposed the first major update to the Security Rule: removing the required/addressable distinction, requiring MFA and encryption with limited exceptions, an asset inventory and network map, vulnerability scans and pen tests, restoring critical systems within 72 hours, and annual compliance audits. **Check whether it has been finalised and when it applies.**

India has no HIPAA equivalent: health data is personal data under the DPDP Act, and the Ayushman Bharat Digital Mission has its own health data management policy for participants.

#### De-identification: Safe Harbor vs Expert Determination, and why AI training data cares

The HIPAA **Privacy Rule** (45 CFR 164.514(a)–(c)) says health information that has been properly **de-identified is no longer PHI**, so the Privacy Rule stops applying to it. That is why every "we trained our clinical model on de-identified data" claim rests on this section. There are exactly two methods:

| | **Safe Harbor**, 164.514(b)(2) | **Expert Determination**, 164.514(b)(1) |
|---|---|---|
| How | Remove **18 kinds of identifiers** of the patient *and of their relatives, employers and household members*, **and** have no actual knowledge that what is left could identify the person | A person with appropriate statistical and scientific knowledge applies accepted methods, concludes the re-identification risk is **very small** (alone or combined with other reasonably available information) and **documents the methods and results** |
| Strength | Mechanical, easy to audit | Keeps more useful detail (dates, finer geography) when the risk analysis supports it |
| Weakness | Loses data that models need (exact dates, locations); still fails on free text and rare cases | Depends on the expert, the assumptions and the recipient; the report is evidence you must keep and re-check when things change |

**The 18 Safe Harbor identifiers** (164.514(b)(2)(i)(A)–(R), in our short words): (A) names; (B) geography smaller than a state, except the first three ZIP digits when the area those digits cover has **more than 20,000 people** (otherwise use `000`); (C) all **date elements except the year** directly related to the person (birth, admission, discharge, death) and **ages over 89** (group them as 90 or older); (D) phone numbers; (E) fax numbers; (F) email addresses; (G) Social Security numbers; (H) medical record numbers; (I) health plan beneficiary numbers; (J) account numbers; (K) certificate and licence numbers; (L) vehicle identifiers and serial numbers, including plates; (M) device identifiers and serial numbers; (N) web URLs; (O) IP addresses; (P) biometric identifiers such as finger and voice prints; (Q) full-face photographs and comparable images; (R) **any other unique identifying number, characteristic or code**.

**Re-identification codes (164.514(c)).** A covered entity may keep a code that lets *it* re-link the records, but only if the code is **not derived from information about the person** and cannot be translated to identify them, and the entity does not use or disclose it for other purposes or reveal how it works. A hash of the medical record number is derived from it, so it does not meet this condition. Use a random token with the lookup table kept elsewhere.

**Not the same as a limited data set.** A *limited data set* (164.514(e)) removes direct identifiers but can keep dates, city, state and ZIP code; it is **still PHI** and can be shared only under a data use agreement. Vendors and AI assistants mix these up often.

**Why it matters for AI training data:**

- **Free text defeats mechanical removal.** Clinical notes mention names, relatives' jobs, "the only liver transplant in this town last March". Item (R) and the actual-knowledge condition catch these, and pattern-based scrubbers miss many of them. Sample and review scrubbed notes by hand before training.
- **Images carry identifiers** in DICOM headers and burned-in text, and head CT or MRI scans can be rendered into a recognisable face (item (Q) territory).
- **Rare conditions and small populations** are unique even without the 18 items, which is where an expert determination is the honest route.
- **Models memorise.** A model trained on records that were *not* properly de-identified can regurgitate PHI later; once you know it does, the "no actual knowledge" condition is in trouble. Canary and extraction tests ([08-ai-compliance lesson 07](../../08-ai-compliance/07-privacy-preserving-ai-and-explainability.md#28-machine-unlearning-deleting-from-a-trained-model)) are the evidence.
- **Derived data inherits the problem.** Embeddings, fine-tuning sets, prompt logs and evaluation sets built from PHI are PHI unless they themselves meet one of the two methods. An AI vendor receiving PHI to train or host a model needs a **BAA**, whatever it calls the data.

**The India angle.** Indian medical-coding, revenue-cycle, transcription and AI data-labelling companies process US PHI every day as business associates or their subcontractors, so HIPAA reaches them through the BAA chain. The DPDP Act has no Safe Harbor list: whether data is still personal data depends on whether a person can be identified from it, so a HIPAA-de-identified US dataset is not automatically "outside DPDP" for Indian patients' data, and the reverse holds too.

**How to check a "de-identified" dataset** (from a vendor, a data-science colleague or an AI pipeline):

1. Which method: Safe Harbor or Expert Determination? "Anonymised" or "masked" is neither.
2. Safe Harbor: scan structured fields *and* free text for all 18 kinds, including (R); check ZIP3 values against the 20,000-population list; check that no full dates or ages over 89 remain; check the re-identification code is random, not a hash of an identifier.
3. Expert Determination: ask for the report (who, which methods, which risk threshold, which assumptions about recipients and other available data, which conditions and limits, and the date) and check that the data you received matches what the expert assessed.
4. Is it really a limited data set (dates and ZIPs kept)? Then it is still PHI and needs a data use agreement.
5. For AI use: was it scrubbed before tokenisation and embedding, were images' headers and burned-in text handled, and is there a test showing the trained model does not emit identifiers?

For the SOC: label training buckets that hold PHI, alert on PHI-pattern DLP hits flowing into AI tools or unapproved training storage, and treat a "de-identified" bucket that DLP keeps firing on as an incident to investigate, not as noise.

### 2.5 Payments: PCI DSS v4.0.1 basics

The requirements, compliance-as-code and evidence are already taught in [appsec-course: compliance and audit as code (PCI DSS v4.0.1)](../../appsec-course/05-agile-threat-modeling-as-code/04-compliance-and-audit-as-code-pci-dss.md) and the [DevSecOps compliance-as-code chapter](../../devsecops-course/08-iac-configuration-and-compliance-as-code/README.md). This section adds only what was missing.

**Account data.** *Cardholder data* = the **PAN** (primary account number), plus cardholder name, expiry date and service code. *Sensitive authentication data* = full track data, card verification code (CVV2/CVC2), PINs and PIN blocks. SAD must **never be stored after authorisation**, even encrypted. The PAN may be stored only if rendered unreadable (strong hashing, truncation, tokens, strong encryption).

**The PAN and the Luhn check.** A PAN is 13 to 19 digits: an issuer identification number (the first 6 or 8 digits), an account number and a final **check digit** computed by the Luhn algorithm (double every second digit from the right, subtract 9 when the result is over 9, the total must be divisible by 10). Luhn catches typos; it says nothing about whether a card exists. For a DLP or log-scanning rule, requiring a valid brand prefix **and** a valid Luhn digit removes most false positives from order numbers and IDs.

**Who must comply, and how they prove it.**

| Concept | Meaning |
|---|---|
| **Merchant levels** | Set by each card brand by yearly transaction volume. Level 1 (the largest) usually needs a Report on Compliance (ROC) by a QSA; smaller merchants usually self-assess |
| **ROC / AOC** | Report on Compliance (detailed assessment) / Attestation of Compliance (the signed summary sent to the acquirer) |
| **SAQ** | Self-Assessment Questionnaire; the type depends on how you take cards (table below) |
| **ASV scan** | Quarterly external vulnerability scan by an Approved Scanning Vendor |
| **Penalties** | Contractual, through the acquirer and brands: fines, higher fees, loss of the ability to take cards; plus breach costs |

| SAQ | Fits when (simplified) |
|---|---|
| **A** | Card-not-present; all payment pages fully outsourced (redirect or iframe) to a compliant provider; no electronic storage (v4.0.1 added an eligibility condition about protecting your site from script attacks; read the current SAQ) |
| **A-EP** | E-commerce where your site does not receive card data but **can affect** the payment page (for example direct post or JavaScript forms) |
| **B** | Imprint machines or standalone dial-out terminals only |
| **B-IP** | Standalone PTS-approved terminals with an IP connection to the processor |
| **C-VT** | Manual entry into a processor's web-based virtual terminal on an isolated device |
| **C** | Payment application systems connected to the internet, no electronic storage |
| **P2PE** | Only validated PCI P2PE hardware terminals |
| **D** | Everything else, including any merchant that stores card data electronically; service providers use SAQ D for service providers |

**Scoping in three sentences.** The **CDE** is every system that stores, processes or transmits account data, **plus** systems connected to it or that can affect its security (AD, jump hosts, logging, patch servers). Segmentation can reduce scope but must be **tested** (at least yearly for merchants; every six months for service providers). Tokenisation and outsourcing (for example RBI's card-on-file tokenisation, in force since October 2022) are the most effective scope reducers.

---

## 3. From DBA to security

| DBA practice | Sector-regulation equivalent |
|---|---|
| Auditors' "PBC list" before a SOX review | Examination evidence requests (FFIEC, RBI inspection) |
| Masking PAN columns in non-production copies | PCI DSS: protect stored PAN, never copy SAD |
| TDE and wallet management | HIPAA encryption (addressable today, proposed required), PCI requirement 3 |
| DB vault / privileged user controls | NYDFS privileged access management, RBI user access controls |
| A data dictionary that says where Aadhaar and PAN live | Scoping the CDE and DPDP data mapping |

---

## 4. Hands-on: Luhn-filtered PAN discovery and SAQ choice

```bash
.venv/Scripts/python cybersecurity-track/18-incident-forensics-and-regulatory-compliance/lab/demo.py
```

Real output, part (e):

```text
=== (e) PCI: Luhn-filtered PAN discovery and SAQ choice ===
  found Visa       411111******1111
  found Amex       378282*****0005
  (16-digit order id and the 4111...1112 typo fail Luhn or brand checks: not flagged)
  shop with hosted payment page (iframe)     -> SAQ A     (card-not-present, all payment processing outsourced (iframe or redirect))
  shop with JavaScript direct post           -> SAQ A-EP  (e-commerce site does not take card data but can affect the payment page)
  kirana store with P2PE terminal            -> SAQ P2PE  (only validated PCI P2PE hardware terminals)
  call centre typing into virtual terminal   -> SAQ C-VT  (manual entry into a processor's web-based virtual terminal, one isolated device)
  app that stores PANs for refunds           -> SAQ D     (electronic storage of cardholder data: only SAQ D (or a full ROC) fits)
```

### How to read this

- The text contained four 16-digit-ish numbers; only the two **published test cards** were flagged. The order ID has no card-brand prefix, and the typo fails Luhn. The finds are **masked** before printing: a scanner that prints full PANs into its own log has just created a new PCI problem.
- The SAQ picker shows the business decision behind scope: the iframe shop and the P2PE kirana store have small assessments; the app that "keeps PANs for refunds" chose SAQ D. Tokenise instead.
- `test_luhn_and_brand_filter_false_positives` and `test_saq_picker` pin these outcomes.

### Break it yourself

1. Add a RuPay test PAN from your acquirer's documentation (not a real card). Does the brand regex recognise it? Fix `BRANDS` if not.
2. Write a function that scans a log file line by line with `find_pans` and outputs only line numbers and masked values. Why must it never print the raw line?
3. Add an SAQ rule for a mobile app using a payment SDK that tokenises on the device. Which SAQ would you argue for, and what would you ask the acquirer?

---

## 5. Three realistic scenarios

1. **NYDFS annual certification is due on 15 April; MFA is missing on one legacy system.** *Response:* do not certify compliance falsely. The amended rule allows acknowledging non-compliance with a remediation plan; document compensating controls and the timeline.
2. **A hospital's cloud vendor refuses to sign a BAA.** *Response:* without a BAA the vendor cannot hold ePHI for the hospital. Choose another vendor or service tier that offers a BAA.
3. **An RBI inspection asks for evidence that the outsourced SOC's alerts are reviewed.** *Response:* show the contract's oversight clauses, monthly service reviews, sampled alert-to-case records and your own escalation records. Accountability stays with the bank.

---

## 6. Common mistakes

- Treating "addressable" as "optional" under HIPAA.
- Assuming a SOC 2 report from a vendor satisfies a sector regulator's outsourcing rules.
- Storing CVV "temporarily" for retries, or printing full PANs in application logs.
- Picking SAQ A while your page loads third-party scripts that can change the payment iframe.
- Forgetting that Indian sector reporting comes on top of CERT-In, not instead of it.

---

## 7. Interview questions

<details><summary><b>Q1. What does the GLBA Safeguards Rule require from a non-bank lender?</b></summary>A written information security program run by a qualified individual: risk assessment, access controls, MFA, encryption, monitoring or yearly pen tests with scans, staff training, vendor oversight, an incident response plan, reports to the board, and FTC notification within 30 days for events affecting 500 or more consumers' unencrypted data.</details>

<details><summary><b>Q2. What changed in NYDFS Part 500 in 2023?</b></summary>Stronger governance (CISO reporting, board oversight), MFA for remote and privileged access and later all users, an asset inventory, annual certification signed by the CEO and CISO, extra controls for large "Class A" companies, 24-hour notice of extortion payments, and higher expectations for testing and business continuity. The duties came in phases up to November 2025.</details>

<details><summary><b>Q3. Name the three HIPAA safeguard groups with two examples each.</b></summary>Administrative: risk analysis, workforce training. Physical: facility access controls, device and media disposal. Technical: unique user IDs with automatic logoff, audit controls.</details>

<details><summary><b>Q4. What does "addressable" mean in HIPAA?</b></summary>Assess whether the specification is reasonable and appropriate; implement it, or implement an equivalent alternative, or document why neither is reasonable. It is not optional. The 2025 proposal would remove the distinction.</details>

<details><summary><b>Q5. How does the Luhn algorithm help a DLP rule?</b></summary>It validates the PAN check digit. Matching a brand prefix and length plus a valid Luhn digit removes most random 16-digit strings, so far fewer false positives reach analysts. It does not prove the card exists.</details>

<details><summary><b>Q6. SAQ A vs SAQ A-EP?</b></summary>Both are for e-commerce merchants that do not receive card data. SAQ A fits when the payment page is entirely provided by a compliant third party (redirect or iframe). SAQ A-EP fits when your site can affect the payment page, for example direct post or JavaScript that builds the form, so more of your web environment is in scope.</details>

<details><summary><b>Q7. Which Indian regulators set cyber rules for a stockbroker that is also a bank's subsidiary?</b></summary>SEBI through the CSCRF for its broking activities, CERT-In for incident reporting, possibly RBI expectations through the group, and the DPDP Act for personal data. Map them into one control set and track each reporting route.</details>

<details><summary><b>Q8. A broker's bought-in AI tool gives a client wrong advice. Who is responsible under SEBI's rules, and what evidence do you want?</b></summary>Under reg. 16C of the SEBI Intermediaries Regulations (in force since February 2025) the broker is solely responsible for the output of AI tools it relies on, whether built or bought. Evidence: the tool in the AI inventory (and the quarterly AI/ML report), pre-release and periodic test results, human review records for client-facing output, AI-use disclosure, and the vendor contract's audit and incident clauses.</details>

<details><summary><b>Q9. A US hospital client sends your team in India "de-identified" notes to fine-tune a summarisation model. What do you check before training?</b></summary>Which HIPAA method was used. For Safe Harbor: all 18 identifier kinds removed for the patient and their relatives, employers and household members, including in free text and item (R) unique characteristics; ZIP3 only where the area has more than 20,000 people; no date elements except the year and no ages over 89; any re-identification code random, not derived from an identifier; and no actual knowledge that the rest identifies someone. For Expert Determination: the expert's documented methods, results, assumptions and conditions, and that our use matches them. If dates and ZIPs are still there, it is a limited data set, still PHI, and needs a data use agreement (and we would need a BAA anyway as the party handling PHI). Before training I would sample notes by hand, and after training run extraction tests for identifiers.</details>

<details><summary><b>Q10. Safe Harbor vs Expert Determination in one sentence each?</b></summary>Safe Harbor: remove a fixed list of 18 identifier kinds and have no actual knowledge the rest can identify anyone. Expert Determination: a qualified expert applies accepted statistical methods, documents them, and concludes that the risk of re-identification by the anticipated recipient is very small.</details>

---

## 8. Checklist

- [ ] I can list the main security rules for a US bank, a US non-bank lender and a NY licensee.
- [ ] I can name the RBI, SEBI and IRDAI instruments and what they add to CERT-In.
- [ ] I can explain SEBI reg. 16C and RBI's 2026 model risk management guidance for an AI system.
- [ ] I can map five HIPAA standards to CSF 2.0 functions.
- [ ] I can name the two HIPAA de-identification methods, list the 18 Safe Harbor identifier kinds, and explain why free-text notes and model memorisation make AI training data the hard case.
- [ ] I can compute a Luhn check by hand for 4111 1111 1111 1111.
- [ ] I can choose an SAQ for three merchant setups and explain why.

---

## 9. References

- FTC Safeguards Rule: https://www.ftc.gov/business-guidance/privacy-security/gramm-leach-bliley-act
- FFIEC IT Examination Handbook: https://ithandbook.ffiec.gov/
- NYDFS Part 500: https://www.dfs.ny.gov/industry_guidance/cybersecurity
- RBI notifications and master directions: https://www.rbi.org.in/
- SEBI circulars (CSCRF): https://www.sebi.gov.in/
- SEBI (Intermediaries) Regulations, 2008, consolidated text with reg. 16C: https://www.sebi.gov.in/sebi_data/attachdocs/oct-2026/1792753250139.pdf
- RBI, Guidance on Regulatory Principles for Model Risk Management, 2026: https://www.rbi.org.in/scripts/bs_viewcontent.aspx?Id=5240 · Guidance on Responsible Adoption of AI in the Financial Sector, 2026: https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=13782&Mode=0 · FREE-AI report: https://www.rbi.org.in/Scripts/PublicationReportDetails.aspx?ID=1306
- IRDAI guidelines: https://irdai.gov.in/
- HHS HIPAA Security Rule and NPRM: https://www.hhs.gov/hipaa/for-professionals/security/
- 45 CFR 164.514 (de-identification, re-identification codes, limited data sets): read it in the Electronic Code of Federal Regulations (eCFR), Title 45, Part 164, Subpart E, section 164.514
- HHS OCR, *Guidance Regarding Methods for De-identification of PHI* (Expert Determination and Safe Harbor): https://www.hhs.gov/hipaa/for-professionals/privacy/special-topics/de-identification/index.html
- NIST SP 800-66 Rev. 2: https://csrc.nist.gov/pubs/sp/800/66/r2/final
- PCI SSC document library (PCI DSS v4.0.1, SAQs): https://www.pcisecuritystandards.org/document_library/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World* (Omar Santos, 4th ed., Pearson), chapters 13 (financial institutions, examinations, fintech and digital assets), 14 (HIPAA Security Rule, HITECH and Omnibus) and 15 (PCI compliance, PAN and Luhn, SAQs). Check its PCI details against v4.0.1 and its HIPAA section against the 2025 proposal.
