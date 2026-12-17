# 03. Breach notification across jurisdictions

> **Module:** 18 · Incident Forensics and Regulatory Compliance · **Time:** ~6 hours
> **You will:** work out, from the facts of one incident, which regulators and people must be told, by when, and what must be in the notice; compute every deadline including business-day rules; and spot the clock you are about to miss.
> **Certification map:** CISSP Domain 1 (legal and regulatory), CIPP/E and CIPP/US basics, ISO/IEC 27001:2022 A.5.24–A.5.26 and A.5.31 (legal requirements); NIST CSF 2.0 GV.OC-03 and RS.CO.
> **Lab:** [`lab/breach_clock.py`](lab/breach_clock.py) (part a of [`lab/demo.py`](lab/demo.py)).

> **Educational, not legal advice.** Every rule here is simplified. Laws have definitions, thresholds, exceptions and content requirements that change. Use this lesson to ask the right questions quickly; let legal counsel answer them, and record the date you checked each source.

---

## In one minute

- One incident can start **many clocks at once**, each with its own **trigger** (aware, discovery, determination of materiality), **threshold** (risk to people, number of people, unencrypted data) and **recipient** (regulator, people, media, market).
- The shortest is usually first in your runbook: **CERT-In, 6 hours** for Indian organisations. Then 24 hours (NIS2 early warning, NYDFS ransom payment), then **72 hours** (GDPR, UK GDPR, NYDFS, the DPDP detailed report, NIS2).
- US rules are a patchwork: **SEC 8-K** within 4 business days of deciding an incident is material; **HIPAA** 60 days; the **GLBA Safeguards Rule** 30 days to the FTC for 500+ consumers; **state laws** in every state, often 30 to 60 days.
- **Encryption is the best notification control**: most laws do not require notice when the data was strongly encrypted and the key was not taken.
- An initial notice with what you know, followed by updates, is almost always better than a late perfect notice.

![Breach notification clocks](../../images/cyb-18-breach-clocks.svg)

---

## 1. Why it matters in a SOC / cloud-security job

Legal decides whether to notify, but the **facts and the start time come from you**: when the SOC became aware, which data types were touched, where the affected people live, whether the data was encrypted. A sloppy triage note ("maybe customer data?") at 22:00 can mean a missed 6-hour clock by 04:00. AI incidents add their own clocks (EU AI Act Article 73): see [08-ai-compliance lesson 04](../../08-ai-compliance/04-audit-readiness-and-ai-incidents.md) and its [`incident_clock.py`](../../08-ai-compliance/lab/incident_clock.py).

---

## 2. Understand it

### 2.1 Three questions decide every clock

| Question | Why it matters | Examples |
|---|---|---|
| **When did the clock start?** | "Aware", "discovered" and "determined" are different moments | GDPR: aware of a personal data breach. SEC: when the company determines the incident is material. HIPAA: discovery (or when it should have been known) |
| **Is the threshold met?** | Many duties apply only above a risk level or a number of people | GDPR to the authority only if there is risk; to people only if high risk. FTC (GLBA) only for 500+ consumers |
| **Who must hear it?** | Different recipients, different content, sometimes different clocks | Regulator, affected people, media, state AG, credit bureaus, the market (8-K), business customers (as processor) |

### 2.2 The regimes at a glance

| Regime | Who it applies to | Clock | Recipient | Notes (verify each) |
|---|---|---|---|---|
| **CERT-In Directions** (India, Apr 2022) | Service providers, intermediaries, data centres, body corporates, government | **6 h** from noticing | CERT-In | Listed incident types; 180-day log retention in India; NTP sync; a named point of contact |
| **DPDP Act + Rules 2025** (India) | Data Fiduciaries | Without delay; **detailed report within 72 h** | Data Protection Board **and** each affected Data Principal | Breach duties commence on the phased date (about May 2027); no threshold: every personal data breach |
| **GDPR** Art 33/34 | Controllers (processors tell controllers without undue delay) | **72 h** from awareness | Lead supervisory authority; people if **high** risk | Document every breach (Art 33(5)), even when not notifiable |
| **UK GDPR** | Same, for the UK | 72 h | ICO; people if high risk | |
| **NIS2** | Essential and important entities in the EU | **24 h** early warning, **72 h** notification, **1 month** final report | National CSIRT or competent authority | For significant incidents, not only personal data |
| **DORA** | EU financial entities | Initial notice within 4 h of classifying as major (and no later than 24 h from awareness); then 72 h and 1 month | Financial supervisor | Not in the lab; check the RTS timelines |
| **NYDFS 23 NYCRR 500.17** (as amended Nov 2023) | DFS-licensed entities | **72 h** from determining an incident; **24 h** after an extortion payment, with reasons **within 30 days** | DFS Superintendent | Annual compliance certification by 15 April |
| **SEC Form 8-K Item 1.05** | US-listed companies | **4 business days** after determining materiality | Investors (EDGAR) | Materiality decided "without unreasonable delay"; limited national-security delay |
| **US bank regulators' notification rule** (2021) | US banking organisations | **36 h** after determining a notification incident | Primary federal regulator | Not in the lab |
| **HIPAA Breach Notification Rule** | Covered entities and business associates | Individuals within **60 days** of discovery; HHS at the same time if 500+, else within 60 days after year end; media if >500 in a state | People, HHS OCR, media | Unsecured PHI only; a risk assessment can show low probability of compromise |
| **GLBA Safeguards Rule** (FTC, from May 2024) | Non-bank financial institutions under FTC jurisdiction | **30 days** from discovery | FTC | 500+ consumers, unencrypted information |
| **US state breach laws** (all 50 states) | Anyone holding residents' personal information | Often "without unreasonable delay"; many now **30, 45 or 60 days** | Residents; often the AG above a count; credit bureaus above larger counts | Definitions of personal information and encryption safe harbours differ |
| **PIPEDA** (Canada) | Private-sector organisations | **As soon as feasible** | OPC and people, if real risk of significant harm | Keep a record of every breach for 24 months |

Two more you should know exist: **CIRCIA** in the US (72 h for covered cyber incidents, 24 h for ransom payments, to CISA) is not yet in force while CISA finalises the rule (verify status), and **sector rules in India** (RBI, SEBI's CSCRF, IRDAI) have their own reporting routes and timelines on top of CERT-In; see lesson 04.

### 2.3 India in more detail

- **CERT-In first.** Six hours is short. The report can be initial and incomplete; prepare the format, the portal access and the person in advance. The Directions also require keeping ICT logs for 180 days **within India** and syncing clocks to NIC or NPL time servers (or traceable to them). Without those logs and clocks, the report and the investigation both suffer.
- **DPDP: everyone, not only the regulator.** Unlike GDPR, the DPDP Rules require telling **each affected Data Principal** about any personal data breach, in plain language (what happened, likely consequences, what you are doing, what they can do, a contact), and the Board without delay, followed by a detailed report within 72 hours. There is no "low risk, no notice" exception. The breach duties commence on the phased date (about 13 May 2027 per this repo's labs; verify the official notification). Details of the Act are in [08-ai-compliance lesson 02](../../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md).
- **Sector regulators on top.** A bank reports to RBI, a SEBI-regulated entity under the CSCRF, an insurer to IRDAI, each with its own form and timeline. One incident can mean CERT-In, a sector regulator and the DPDP Board within the same 72 hours.

### 2.4 The United States: no single federal law

There is no general federal breach notification law for the private sector. Instead:

- **Sector laws**: HIPAA/HITECH (health), GLBA (financial: banking agencies for banks, the FTC for non-banks), the bank regulators' 36-hour rule, NYDFS for New York-licensed financial firms.
- **Market disclosure**: the SEC's 2023 rule. The 8-K is about **investors**, not victims; it describes the nature, scope, timing and material impact. Annual 10-K disclosure covers cyber risk management and governance.
- **State laws**: every state has one. They differ on what "personal information" means, on deadlines, on AG notice thresholds and on whether a HIPAA or GLBA-compliant notice counts. The lab encodes four as examples (California 30 days from 2026; Florida 30 days; New York 30 days; Texas 60 days with AG notice for 250+ residents within 30 days). Verify each against the statute.

### 2.5 What goes into a notice

Most regimes ask for the same core facts. Draft templates in advance:

| Element | Regulator notice | Notice to people |
|---|---|---|
| What happened and when (incident, discovery) | Yes | Yes, in plain language |
| Data types and number of people affected | Yes | Their own data types |
| Likely consequences | Yes | Yes |
| What you have done and will do | Yes | Yes |
| What they should do (reset password, watch accounts, freeze credit) | Sometimes | Yes |
| Contact point (DPO, helpline) | Yes | Yes |
| Reasons for any delay | GDPR and others if late | No |

### 2.6 Ransom payments

Paying is a business and legal decision, not a SOC decision. It adds duties: NYDFS wants notice within 24 hours and written reasons within 30 days; CIRCIA proposes 24 hours to CISA. Payments to sanctioned parties can be illegal (US OFAC guidance). Paying for deletion of stolen data does not remove the breach notification duty: the data was still accessed.

### 2.7 Does notification work?

Notices are criticised for fatigue ("another letter") and for arriving after the harm. They still matter: they let people protect themselves, they give regulators data to spot patterns, and the cost of notifying pushes organisations to encrypt and minimise. For you, the practical lesson is the safe harbour: **data you did not keep, or kept strongly encrypted with the key safe, usually needs no notice at all**.

---

## 3. From DBA to security

| DBA practice | Breach-notification practice |
|---|---|
| Transparent Data Encryption and wallet separation | The encryption safe harbour; prove the key was not taken |
| Knowing exactly which tables hold PAN, Aadhaar, PHI | Answering "which data types" in the first hour |
| SLA clocks in the incident tool | Legal clocks with different start triggers |
| Business-day logic in batch schedules | SEC's four business days, skipping weekends and federal holidays |

---

## 4. Hands-on: one incident, many deadlines

```bash
.venv/Scripts/python cybersecurity-track/18-incident-forensics-and-regulatory-compliance/lab/demo.py
```

The main fixture: a fintech with an Indian parent, US listing and a New York licence. Its ledger API was abused and KYC records copied; customers live in India, the EU, the UK, Canada and four US states. A ransom was paid on 6 December. Real output, part (a), first incident:

```text
--- INC-2026-1204: Fintech ledger API abused; customer KYC records copied (ransomware crew, data-theft extortion)
    detected 2026-12-04T22:00:00 UTC | status as of 2026-12-08T09:00:00
  [NOT_YET_IN_FORCE] without delay     DPDP:board-intimation      -> Data Protection Board of India
  [NOT_YET_IN_FORCE] without delay     DPDP:principals            -> each affected Data Principal
  [ASAP            ] without delay     GDPR:individuals           -> affected individuals
  [ASAP            ] without delay     PIPEDA:OPC                 -> Office of the Privacy Commissioner
  [ASAP            ] without delay     PIPEDA:individuals         -> affected individuals
  [RECORD          ] without delay     PIPEDA:record              -> internal breach record (keep 24 months)
  [ASAP            ] without delay     UK GDPR:individuals        -> affected individuals
  [MET             ] 2026-12-05 04:00  CERT-In:initial            -> CERT-In (incident@cert-in.org.in / portal)
  [LATE            ] 2026-12-07 10:00  NYDFS:ransom-24h           -> NY DFS Superintendent
  [NOT_YET_IN_FORCE] 2026-12-07 22:00  DPDP:board-report-72h      -> Data Protection Board of India
  [MISSED          ] 2026-12-07 22:00  GDPR:authority             -> lead supervisory authority
  [MET             ] 2026-12-07 22:00  NYDFS:incident             -> NY DFS Superintendent (portal)
  [MISSED          ] 2026-12-07 22:00  UK GDPR:authority          -> ICO
  [OPEN            ] 2026-12-16 23:59  SEC:8-K                    -> SEC EDGAR, Form 8-K Item 1.05 (+207 h)
  [OPEN            ] 2027-01-03 22:00  STATE:US-CA:residents      -> 650 residents of US-CA (+637 h)
  [OPEN            ] 2027-01-03 22:00  STATE:US-FL:residents      -> 120 residents of US-FL (+637 h)
  [OPEN            ] 2027-01-03 22:00  STATE:US-NY:regulator      -> NY Attorney General, Department of State, State Police (+637 h)
  [OPEN            ] 2027-01-03 22:00  STATE:US-NY:residents      -> 800 residents of US-NY (+637 h)
  [OPEN            ] 2027-01-03 22:00  STATE:US-TX:regulator      -> Texas Attorney General (+637 h)
  [OPEN            ] 2027-01-05 10:00  NYDFS:ransom-30d           -> NY DFS Superintendent (+673 h)
  [OPEN            ] 2027-01-18 22:00  STATE:US-CA:regulator      -> California Attorney General (sample notice) (+997 h)
  [OPEN            ] 2027-02-02 22:00  STATE:US-TX:residents      -> 260 residents of US-TX (+1357 h)
  first hard deadline: CERT-In:initial at 2026-12-05 04:00
  MISSED or LATE: ['GDPR:authority', 'UK GDPR:authority', 'NYDFS:ransom-24h']
```

And three shorter cases from the same run:

```text
--- INC-2026-1215: Small clinic: misdirected email with patient lab results
  [OPEN            ] 2027-01-14 08:00  STATE:US-TX:regulator      -> Texas Attorney General (+719 h)
  [OPEN            ] 2027-02-13 08:00  HIPAA:individuals          -> affected individuals (+1439 h)
  [OPEN            ] 2027-02-13 08:00  STATE:US-TX:residents      -> 430 residents of US-TX (+1439 h)
  [OPEN            ] 2027-03-01 23:59  HIPAA:HHS-annual           -> HHS OCR breach portal (annual log) (+1839 h)
  first hard deadline: STATE:US-TX:regulator at 2027-01-14 08:00

--- INC-2026-1222: Listed retailer: encrypted laptop stolen; separately, ransomware on warehouse systems judged material
  [OPEN            ] 2026-12-29 23:59  SEC:8-K                    -> SEC EDGAR, Form 8-K Item 1.05 (+175 h)

--- INC-2027-0601: Indian e-commerce marketplace: credential-stuffing exposes buyer accounts; EU operator under NIS2 shares the platform
  [ASAP            ] without delay     DPDP:board-intimation      -> Data Protection Board of India
  [ASAP            ] without delay     DPDP:principals            -> each affected Data Principal
  [OPEN            ] 2027-06-01 16:00  CERT-In:initial            -> CERT-In (incident@cert-in.org.in / portal) (+4 h)
  [OPEN            ] 2027-06-02 10:00  NIS2:early-warning         -> national CSIRT / competent authority (+22 h)
  [OPEN            ] 2027-06-04 10:00  DPDP:board-report-72h      -> Data Protection Board of India (+70 h)
  [OPEN            ] 2027-06-04 10:00  GDPR:authority             -> lead supervisory authority (+70 h)
  [OPEN            ] 2027-06-04 10:00  NIS2:notification          -> national CSIRT / competent authority (+70 h)
  [OPEN            ] 2027-07-04 10:00  NIS2:final                 -> national CSIRT / competent authority (+790 h)
```

### How to read this

- **Twenty-two obligations from one incident.** The team met CERT-In (03:30 for a 04:00 deadline) and the NYDFS 72-hour notice, then lost track: the GDPR and ICO notices were never sent, and the ransom-payment notice went two hours late. That is the classic failure: the first clock gets attention, the later ones get lost. `test_status_met_late_missed_open` pins all four statuses.
- **The SEC clock starts at the decision, not the detection.** Materiality was determined on Thursday 10 December, so the 8-K is due on Wednesday 16 December (Fri, Mon, Tue, Wed). For the retailer, the decision on Tuesday 22 December pushes the 8-K to Tuesday 29 December because 25 December is a federal holiday (`test_sec_8k_skips_christmas`).
- **DPDP is shown but marked `NOT_YET_IN_FORCE`** for December 2026: the runbook should be ready before the duties start. In the June 2027 case it is live, and it adds a duty GDPR does not have: telling *every* affected person.
- **The small clinic's first deadline is not HIPAA.** 430 Texans is above Texas's 250 threshold, so the AG notice (30 days) comes before the HIPAA 60-day individual notice. HHS gets the breach in the annual log by 1 March, because it is under 500.
- **Encryption removes clocks.** The retailer's stolen laptop was encrypted and risk is `none`: no state notices at all. Only the separate, material ransomware incident remains, for investors.
- **Hand-checked dates.** Every deadline in the tests was worked out on a calendar first, then coded.

### Break it yourself

1. In `INC-2026-1204`, set `encrypted` to `true`. Which obligations disappear? Which remain, and why (hint: GDPR's risk test does not depend only on encryption; the lab is simpler than the law)?
2. Move `materiality_determined_at` to Friday 2026-12-18. Predict the 8-K date before running it (remember 25 December).
3. Add a `US-WA` count. The lab emits a `check` item instead of a deadline. Look up Washington's rule and add it to `STATE_RULES` with a test.
4. Delete `"sent"` entirely and set `now` to `2026-12-05T05:00:00`. How many deadlines are already missed?

---

## 5. Three realistic scenarios

1. **Friday 22:00 IST: an analyst finds a public storage bucket with customer exports.** *Response:* record the awareness time; contain; within 6 hours file an initial CERT-In report with known facts; start the 72-hour work for GDPR and DPDP; do not wait for full scoping.
2. **A SaaS vendor (your processor) tells you, 10 days after their incident, that your customers' data was in scope.** *Response:* your clock as controller starts when *you* become aware; check the contract's notification clause (it was probably breached), and use the vendor's facts to notify on time.
3. **The board asks whether the ransomware is "material" while the investigation is ongoing.** *Response:* materiality is a disclosure-committee decision with counsel, based on quantitative and qualitative impact; it must be made without unreasonable delay. Bring facts: affected systems, downtime, data taken, cost estimates.

---

## 6. Common mistakes

- Starting the clock at "confirmed breach" when the law says "aware" or "discovered".
- Tracking only the first deadline and missing the second and third.
- Treating "we paid for deletion" as "no breach".
- Forgetting processors' duty to tell controllers, and controllers' duty not to wait for perfect vendor reports.
- Assuming GDPR thinking (risk-based) applies under DPDP (every breach).
- No templates, no portal access, no named filer for CERT-In before the incident.

---

## 7. Interview questions

<details><summary><b>Q1. An Indian company with EU customers has a personal data breach. Which clocks run?</b></summary>CERT-In within 6 hours (if it is a listed incident type, which data breaches are). DPDP: the Board and each affected person without delay, detailed report within 72 hours, once the breach duties are in force. GDPR: lead supervisory authority within 72 hours if there is risk, and the people without undue delay if high risk. Plus any sector regulator and contracts.</details>

<details><summary><b>Q2. When does the SEC's four-business-day clock start?</b></summary>When the company determines the incident is material, which it must do without unreasonable delay after discovery. Count four business days after that date, skipping weekends and federal holidays.</details>

<details><summary><b>Q3. What changed for non-bank financial institutions under the GLBA Safeguards Rule?</b></summary>Since May 2024 they must notify the FTC within 30 days of discovering a notification event involving unencrypted information of at least 500 consumers.</details>

<details><summary><b>Q4. What does NYDFS require after a ransom payment?</b></summary>Notice to DFS within 24 hours of the payment, and within 30 days a written description of why payment was necessary, the alternatives considered and the sanctions diligence done.</details>

<details><summary><b>Q5. How does encryption affect notification?</b></summary>Most US state laws and HIPAA's "unsecured PHI" concept exclude data encrypted to an accepted standard when the key was not also compromised. GDPR still asks whether there is risk; strong encryption usually means people need not be told. Prove the key was safe.</details>

<details><summary><b>Q6. What is the difference between GDPR and DPDP breach notification?</b></summary>GDPR is risk-based: authority within 72 hours if risk, people only if high risk. DPDP requires informing both the Board and every affected Data Principal for any personal data breach, with a detailed report to the Board within 72 hours.</details>

<details><summary><b>Q7. What would you put in a first notice when facts are incomplete?</b></summary>What is known: time of awareness, nature of the incident, systems and data types possibly involved, rough counts, containment so far, contact point, and when the next update will come. Say clearly what is still under investigation.</details>

<details><summary><b>Q8. What does HIPAA require for a breach affecting 300 patients?</b></summary>Notice to each individual without unreasonable delay and within 60 days of discovery; a log entry to HHS within 60 days after the end of the calendar year; no media notice (that is for more than 500 residents of a state). State laws may add their own deadlines.</details>

---

## 8. Checklist

- [ ] I can name the trigger, threshold and recipient for six regimes.
- [ ] I ran part (a) and explained every MISSED and LATE status.
- [ ] I can compute an SEC 8-K date by hand across a holiday.
- [ ] I drafted a notice template (regulator and people versions).
- [ ] I know who in my organisation files with CERT-In, and they have portal access.

---

## 9. References

- CERT-In Directions under section 70B(6) of the IT Act, 28 April 2022, and FAQs: https://www.cert-in.org.in/
- India DPDP Act 2023 and DPDP Rules 2025 (MeitY): https://www.meity.gov.in/
- GDPR Articles 33 and 34; EDPB Guidelines 9/2022 on personal data breach notification: https://www.edpb.europa.eu/
- ICO personal data breaches: https://ico.org.uk/
- NIS2 Directive (EU) 2022/2555, Article 23: https://eur-lex.europa.eu/eli/dir/2022/2555/oj
- NYDFS 23 NYCRR Part 500: https://www.dfs.ny.gov/industry_guidance/cybersecurity
- SEC cybersecurity disclosure rule (2023) and Form 8-K Item 1.05: https://www.sec.gov/
- HHS HIPAA Breach Notification Rule: https://www.hhs.gov/hipaa/for-professionals/breach-notification/
- FTC Safeguards Rule: https://www.ftc.gov/business-guidance/privacy-security/gramm-leach-bliley-act
- Office of the Privacy Commissioner of Canada, breach reporting: https://www.priv.gc.ca/
- State breach law summaries (check against statutes): https://www.ncsl.org/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World* (Omar Santos, 4th ed., Pearson), chapter 9, "Data Breach Notification Requirements" and "Does Notification Work?". The book does not cover the GLBA FTC notice (May 2024), the SEC Form 8-K rule, CERT-In's 6-hour rule or India's DPDP Act and Rules; use the facts above for those.
