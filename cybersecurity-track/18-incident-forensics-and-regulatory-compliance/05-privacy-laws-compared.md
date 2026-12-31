# 05. Privacy laws compared: GDPR, UK GDPR, CCPA/CPRA, PIPEDA and India's DPDP

> **Module:** 18 · Incident Forensics and Regulatory Compliance · **Time:** ~5 hours
> **You will:** compare five privacy laws on principles, roles, individual rights, accountability, cross-border transfers and penalties; answer "which laws give right X?" from data rather than memory; and know what changed since most textbooks were written.
> **Certification map:** CIPP/E, CIPP/US and CIPP/C basics; CISSP Domain 1 (privacy); ISO/IEC 27701; NIST Privacy Framework.
> **Lab:** [`lab/privacy_compare.py`](lab/privacy_compare.py) and [`lab/fixtures/privacy_laws.json`](lab/fixtures/privacy_laws.json) (part d of [`lab/demo.py`](lab/demo.py)).

> **Educational, not legal advice.** The comparison is simplified and written in our own words. GDPR and DPDP are covered in depth in [08-ai-compliance lesson 02](../../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md); this lesson places them next to three other laws and does not repeat that detail.

---

## In one minute

- All five laws share the same roots (fair information practice principles): **collect little, say why, use it only for that, keep it safe, let people see and fix it, be accountable**.
- They differ in **model**: GDPR and UK GDPR need a **lawful basis** for every use; DPDP is **consent or listed legitimate uses**; PIPEDA is **meaningful consent** with exceptions; CCPA/CPRA is **notice plus opt-out** of sale and sharing.
- They differ in **rights**: portability exists in GDPR, UK GDPR and CCPA, but not PIPEDA or DPDP; only DPDP has a right to **nominate** someone; rights about **automated decisions** are strongest in GDPR and UK GDPR.
- They differ in **teeth**: GDPR and UK GDPR fines reach 4% of worldwide turnover; DPDP up to INR 250 crore per breach (the Schedule to s.33); CCPA per violation; PIPEDA fines are small and limited to specific offences.
- Keep the comparison as **data** (the lab's fixture), so a change in law is a one-cell edit with tests, not a rewrite.

---

## 1. Why it matters in a SOC / cloud-security job

A cloud or SOC engineer touches privacy every day: log retention, which fields go to the SIEM, which region holds backups, how fast an erasure request reaches the data lake, who gets told after a breach (lesson 03). Global companies run one program that satisfies several laws; knowing where they differ tells you where one control set is not enough.

---

## 2. Understand it

### 2.1 Shared principles

| Principle | Plain meaning | Security team's part |
|---|---|---|
| Lawfulness and transparency | Have a valid reason and tell people | Accurate data maps feed the privacy notice |
| Purpose limitation | Use data only for the stated purpose | Access control by purpose; no "just in case" copies |
| Minimisation | Collect and keep the least needed | Log field filtering, masking in SIEM and non-production |
| Accuracy | Keep it correct; let people fix it | Change control on master data |
| Storage limitation | Delete when no longer needed | Retention jobs, backup expiry, legal-hold exceptions |
| Security | Protect it appropriately | Your whole job |
| Accountability | Be able to prove it | Records, evidence, DPIAs, audit logs |

### 2.2 The five laws at a glance

| | **GDPR** | **UK GDPR + DPA 2018** | **CCPA / CPRA** | **PIPEDA** | **DPDP Act 2023 + Rules** |
|---|---|---|---|---|---|
| Where | EU / EEA | United Kingdom | California | Canada (federal, private sector) | India |
| Person | Data subject | Data subject | Consumer (resident) | Individual | Data Principal |
| Duty holder | Controller / processor | Controller / processor | Business / service provider | Organization | Data Fiduciary / processor |
| Basis model | Six lawful bases | Six bases (+ recognised legitimate interests under the 2025 Act; verify) | Notice + opt-out of sale and sharing | Meaningful consent, with exceptions | Consent or listed legitimate uses |
| Regulator | National authorities, EDPB | ICO | CPPA and Attorney General | OPC | Data Protection Board |
| Status | In force since 2018 | Since 2021; Data (Use and Access) Act 2025 changes phased | CPRA amendments since 2023; CPPA regulations on risk assessments, cyber audits and automated decisions phased in from 2026 (verify) | In force; the proposed replacement (Bill C-27) lapsed in January 2025 | Rules notified Nov 2025, duties phased to about May 2027 |

#### Six more laws you will meet: Asia-Pacific, the Gulf, Latin America and Africa

Indian delivery centres and group SOCs often serve customers under these laws. Same questions, one row per law (simplified, checked 31 December 2026; verify each on the regulator's site before you rely on it). They are not in the lab fixture; the one-line directory entries are in [cheat sheet 11](../../cheat-sheets/11-standards-and-regulations-directory.md#23-asia-pacific-and-the-gulf).

| Law | Where | Person / duty holder | Basis model | Regulator | Breach notice | Transfers abroad | Status |
|---|---|---|---|---|---|---|---|
| **Singapore PDPA 2012** (amended 2020) | Singapore | Individual / organisation | Consent (including deemed consent) with exceptions, including legitimate interests since the 2020 amendments | PDPC | Assess within 30 days; notify PDPC **within 3 calendar days** once notifiable (significant harm or 500+ people); tell people if significant harm | Allowed if the recipient gives a comparable standard of protection (transfer limitation obligation) | In force |
| **China PIPL** | China (and processing abroad aimed at people in China) | Individual / personal information handler | Consent or other listed bases (contract, HR management, legal duty, emergencies, news, public information); no general legitimate-interest basis | CAC and other departments | Take remedial steps and notify the authorities and individuals (Art 57; verify timing in current rules) | Security assessment, standard contract or certification, with 2024 easing for some flows (verify) | In force since 1 Nov 2021 |
| **Saudi PDPL** | Saudi Arabia | Data subject / controller | Consent plus other listed bases, including legitimate interest after the 2023 amendments (verify) | SDAIA | To SDAIA within 72 hours under the implementing regulations (verify) | Under the Transfer Regulations: adequacy or appropriate safeguards (verify) | In force 14 Sep 2023; compliance from September 2024 |
| **UAE PDPL** (Federal Decree-Law 45/2021) | UAE outside DIFC and ADGM (they have their own laws) | Data subject / controller, processor | Consent with listed exceptions | UAE Data Office (a new federal authority is reported to replace it; verify) | Notify the regulator, and the person in some cases; details await the executive regulations | Adequate countries or listed exceptions (verify) | In force since 2 Jan 2022; executive regulations not published as of late 2026 |
| **Brazil LGPD** (Law 13.709/2018) | Brazil (and people in Brazil) | Titular (data subject) / controller, operator | Ten legal bases, including legitimate interest and credit protection | ANPD | To ANPD and the people affected **within 3 working days** (ANPD Resolution 15/2024) | Adequacy, standard contractual clauses (ANPD regulation, 2024; verify) and other listed routes | In force; sanctions since August 2021 |
| **South Africa POPIA** (Act 4 of 2013) | South Africa | Data subject / responsible party, operator | Eight conditions for lawful processing; justification grounds include consent, contract, legal duty and legitimate interest | Information Regulator | To the Regulator and the person **as soon as reasonably possible** (s.22) | Allowed to countries with adequate law, under binding rules or agreements, with consent, or for a contract (s.72) | Enforceable since 1 Jul 2021 |

### 2.3 Rights compared

The lab's fixture drives this table (output in section 4). In words:

- **Access and correction:** all five.
- **Erasure:** GDPR, UK GDPR, CCPA (right to delete) and DPDP. PIPEDA has no general erasure right; people can withdraw consent and organisations must not keep data longer than needed.
- **Portability:** GDPR, UK GDPR and CCPA (data delivered in a portable format). Not PIPEDA or DPDP.
- **Object / opt out:** GDPR and UK GDPR (object, including to direct marketing), CCPA (opt out of sale and sharing, limit use of sensitive data); PIPEDA and DPDP mainly through withdrawing consent.
- **Automated decisions:** GDPR Article 22 and its UK version (relaxed by the 2025 Act for non-sensitive data; verify); CCPA through the CPPA's new automated decision-making regulations (phased); not explicit in PIPEDA or DPDP.
- **Nominate:** only DPDP lets a person name someone to exercise their rights after death or incapacity.
- **Grievance first:** DPDP requires using the fiduciary's grievance process before going to the Board.
- **Consent through an intermediary:** only DPDP has Board-registered **consent managers** (s.2(g), s.6(7)-(9), DPDP Rules rule 4), through which a person gives, reviews and withdraws consent across companies; registration opened on 13 November 2026.
- **Duties on the person:** only DPDP puts duties on individuals (s.15: no impersonation, no false or frivolous complaints, authentic information for corrections), with a penalty of up to INR 10,000 (Schedule item 5).

For the section, rule and article number behind every DPDP vs GDPR difference (consent managers, Significant Data Fiduciaries, nomination, guardians, transfers, lawful grounds, minimisation vs one-year log retention, remedies) and what each means for an AI system, see [08-ai-compliance lesson 02, section 2.7](../../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md#27-dpdp-vs-gdpr-provision-by-provision) and its lab `dpdp_gdpr_compare.py`.

### 2.4 Accountability roles

| Law | Officer | When |
|---|---|---|
| GDPR / UK GDPR | Data Protection Officer | Public bodies, large-scale monitoring, large-scale special-category data |
| CCPA | No DPO duty | Risk assessments and cybersecurity audits for higher-risk processing under CPPA regulations (phased; verify) |
| PIPEDA | An individual accountable for compliance | Always (Principle 1) |
| DPDP | DPO **based in India** | Significant Data Fiduciaries, notified by the government (s.10): also an independent data auditor and a DPIA and audit every 12 months with a report to the Board (DPDP Rules rule 13); others publish a contact person (s.8(9), rule 9) |

### 2.5 Cross-border transfers

| Law | Model |
|---|---|
| GDPR | Chapter V (Art 44-50): allowed to adequate countries (Art 45), or with safeguards (standard contractual clauses, Art 46; binding corporate rules, Art 47), or narrow derogations (Art 49); transfer impact assessments |
| UK GDPR | UK adequacy regulations, the UK IDTA or the UK Addendum to EU SCCs |
| CCPA | No transfer restriction; contracts with service providers and third parties |
| PIPEDA | Allowed; the organisation stays accountable, uses contracts for comparable protection and tells people their data may be processed abroad |
| DPDP | Allowed except to countries the Government restricts by notification (s.16(1), a "negative list"); stricter Indian laws still apply (s.16(2)): for example RBI's payment data localisation and CERT-In log retention in India; Rule 15 lets the government set requirements for data made available to foreign States; Significant Data Fiduciaries may have to keep data the government specifies in India (rule 13(4)) |

### 2.6 Penalties and enforcement

| Law | Maximum (simplified; verify) | Individuals can sue? |
|---|---|---|
| GDPR | EUR 20 million or 4% of worldwide annual turnover | Yes (compensation) |
| UK GDPR | GBP 17.5 million or 4% of worldwide annual turnover | Yes |
| CCPA / CPRA | Per violation, about USD 2,500, or 7,500 if intentional or involving minors (inflation-adjusted) | Only for certain data breaches, with statutory damages |
| PIPEDA | Up to CAD 100,000 for specific offences (for example knowingly not reporting a breach) | Federal Court application after an OPC complaint |
| DPDP | Schedule to s.33: up to INR 250 crore (security safeguards, s.8(5)); 200 crore (breach notice, s.8(6); children, s.9); 150 crore (SDF duties, s.10); 50 crore (any other breach); up to INR 10,000 on an individual for breaching the s.15 duties | No compensation route in the Act: complaints to the Board, penalties credited to the Consolidated Fund of India (s.34), civil courts barred on matters the Board decides (s.39) |

### 2.7 What changed since most textbooks

- **India:** the DPDP Act (2023) and Rules (November 2025) now exist; most textbooks written before 2024 do not cover them.
- **UK:** the Data (Use and Access) Act 2025 amends UK GDPR (recognised legitimate interests, automated decisions, cookies); commencement is phased.
- **California:** CPRA amendments in force; the CPPA adopted regulations on automated decision-making technology, risk assessments and cybersecurity audits in 2025, with phased dates.
- **Canada:** Bill C-27 (which would have replaced PIPEDA) lapsed when Parliament was prorogued in January 2025. PIPEDA remains the law; Quebec's Law 25 is stricter for Quebec.
- **US states:** around twenty states now have comprehensive privacy laws modelled loosely on CCPA or on the Virginia model; check the current count.

### 2.8 Privacy and AI

Privacy law applies to training data, prompts, logs, retrieval indexes and model outputs. For erasure across a RAG system, automated decisions (Article 22) and DPIAs, use [08-ai-compliance lesson 02](../../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md). For privacy-preserving techniques (differential privacy, federated learning) and explanations of automated decisions, see [08-ai-compliance lesson 07](../../08-ai-compliance/07-privacy-preserving-ai-and-explainability.md).

---

## 3. From DBA to security

| DBA practice | Privacy-law equivalent |
|---|---|
| Data dictionary and data lineage | Records of processing, data maps for notices and DSARs |
| `DELETE` with cascading foreign keys | Erasure that reaches every copy: replicas, backups (on expiry), extracts, the data lake |
| Data Redaction / masking for non-production | Minimisation and purpose limitation |
| Data Guard standby in another region | A cross-border transfer that needs a legal basis |
| Fine-grained auditing on sensitive columns | Accountability and evidence of access |

---

## 4. Hands-on: answer the questions from data

```bash
.venv/Scripts/python cybersecurity-track/18-incident-forensics-and-regulatory-compliance/lab/demo.py
```

Real output, part (d):

```text
=== (d) PRIVACY LAWS COMPARED (from the fixture) ===
Which laws give a right to erasure / deletion?
  yes: CCPA, DPDP, GDPR, UK_GDPR | limited: PIPEDA
Which laws give a right to data portability?
  yes: CCPA, GDPR, UK_GDPR
Which laws give a right to correction?
  yes: CCPA, DPDP, GDPR, PIPEDA, UK_GDPR
Which laws give rights about solely automated decisions?
  yes: GDPR, UK_GDPR | limited: CCPA
Which laws let a person nominate someone to act after death or incapacity?
  yes: DPDP
Which laws require a DPO or named accountable officer?
  yes: PIPEDA | limited: DPDP, GDPR, UK_GDPR
Which laws reach organizations outside their territory?
  yes: CCPA, DPDP, GDPR, UK_GDPR | limited: PIPEDA
Which laws set a 72-hour clock to the regulator?
  yes: DPDP, GDPR, UK_GDPR
Which laws let individuals sue directly?
  yes: GDPR, UK_GDPR | limited: CCPA, PIPEDA
Which laws define a special / sensitive data category?
  yes: CCPA, GDPR, UK_GDPR

                        GDPR        UK_GDPR     CCPA        PIPEDA      DPDP
access                  yes         yes         yes         yes         yes
correction              yes         yes         yes         yes         yes
erasure                 yes         yes         yes         limited     yes
portability             yes         yes         yes         no          no
object_or_opt_out       yes         yes         yes         limited     limited
automated_decisions     yes         yes         limited     no          no
nominate                no          no          no          no          yes
dpo                     conditional conditional no          always      conditional
breach_regulator_hours  72 h        72 h        ASAP/none   ASAP/none   72 h
extraterritorial        yes         yes         yes         limited     yes
private_right_of_action yes         yes         limited     limited     no
sensitive_category      yes         yes         yes         no          no
children_age            16          13          16          -           18

  highest age for children's consent: DPDP (18)
```

### How to read this

- **"Requires a DPO" has three answers, not two.** PIPEDA always requires an accountable individual; GDPR, UK GDPR and DPDP require a DPO only in some cases (`limited` in the output, `conditional` in the table); CCPA does not. A yes/no table would hide this.
- **"72 hours" means different things.** GDPR's 72 hours is the notice itself; DPDP's 72 hours is the *detailed report* after an immediate intimation (lesson 03). The fixture's notes say so; the answer list alone does not.
- **CCPA has no regulator clock** because breach notice in California comes from a different statute (Civil Code 1798.82), which `breach_clock.py` models.
- **Children:** DPDP treats everyone under 18 as a child, the strictest of the five; the UK uses 13 for online services.
- **Data, not code.** `test_answers_follow_the_fixture_not_the_code` edits one cell (gives PIPEDA portability in a temporary copy) and checks the answer changes. When Canada passes a new law, you change the fixture and the tests tell you which answers moved.

### Break it yourself

1. Add a sixth law to the fixture, for example Quebec's Law 25 or Virginia's VCDPA, using official sources. Which answers change? Add a test.
2. Add a question `"right_to_object_to_direct_marketing"`. Which field do you need to add to every law?
3. The table says GDPR's children's age is 16. Change the fixture to record "13 to 16 (member state choice)" as a range and adjust `strictest_child_age`.

---

## 5. Three realistic scenarios

1. **An Indian SaaS company signs its first Canadian and Californian customers.** *Response:* extend the data map, add CCPA opt-out of sale/sharing if any data is "shared" for advertising, check PIPEDA consent wording and cross-border notices, and keep one erasure process that satisfies the strictest timelines.
2. **Security wants to keep full VPN logs for two years; privacy objects.** *Response:* agree retention by purpose: CERT-In requires 180 days of logs in India; keep that, minimise fields, restrict access, document the decision, and extend only under legal hold.
3. **A data subject request asks for "everything", including SIEM logs.** *Response:* SIEM data about a person can be personal data. Search, review for other people's data and security-sensitive content, and respond within the law's deadline with documented exemptions.

---

## 6. Common mistakes

- Treating GDPR as "the world's privacy law" and assuming others follow it (CCPA is opt-out; DPDP has no sensitive category; PIPEDA has no portability).
- Answering "do we need a DPO?" with a yes/no instead of "under which law, and which test?".
- Forgetting extraterritorial reach: an Indian company serving EU or Californian users is in scope.
- Keeping security logs forever "for investigations" with no documented purpose.
- Copying a comparison table from a book and never updating it.

---

## 7. Interview questions

<details><summary><b>Q1. Compare GDPR and CCPA in three sentences.</b></summary>GDPR needs a lawful basis for every processing activity and gives broad rights, with fines up to 4% of worldwide turnover. CCPA/CPRA is a notice and opt-out law focused on selling and sharing, with rights to know, delete, correct and limit sensitive data. CCPA's private lawsuits are limited to certain data breaches.</details>

<details><summary><b>Q2. Which of these laws give a right to data portability?</b></summary>GDPR, UK GDPR and CCPA (data provided in a portable, readily usable format). PIPEDA and the DPDP Act do not have a portability right.</details>

<details><summary><b>Q3. When must an organisation appoint a DPO?</b></summary>Under GDPR and UK GDPR: public authorities, organisations whose core activities involve large-scale regular monitoring or large-scale special-category data. Under DPDP: Significant Data Fiduciaries, with the DPO based in India. PIPEDA always requires a designated accountable individual. CCPA has no DPO requirement.</details>

<details><summary><b>Q4. How do cross-border transfer rules differ between GDPR and DPDP?</b></summary>GDPR restricts transfers by default and allows them with adequacy or safeguards like SCCs. DPDP allows transfers by default except to countries the Government restricts, though sector rules (for example RBI payment data) can require local storage.</details>

<details><summary><b>Q5. What is special about the DPDP Act compared with the others?</b></summary>No separate sensitive-data category, notification of every personal data breach to both the Board and each person, a right to nominate, a children's age of 18, Significant Data Fiduciaries with extra duties, and duties phased in through the 2025 Rules.</details>

<details><summary><b>Q6. What changed for Canadian privacy law recently?</b></summary>Bill C-27, which would have replaced PIPEDA with a new act and tribunal, lapsed in January 2025 when Parliament was prorogued. PIPEDA still applies; Quebec's Law 25 adds stricter rules in Quebec.</details>

<details><summary><b>Q7. Your Indian SOC handles a breach affecting customers in Singapore and Brazil. Which extra clocks start?</b></summary>Singapore: once the breach is assessed as notifiable (within 30 days of suspecting it), notify the PDPC within 3 calendar days. Brazil: notify the ANPD and the people affected within 3 working days under ANPD Resolution 15/2024. Both run alongside CERT-In's 6 hours and any contract clocks; the runbook uses the shortest that applies, and legal confirms applicability.</details>

---

## 8. Checklist

- [ ] I can state the basis model of each of the five laws.
- [ ] I ran part (d) and can explain why "requires a DPO" has three answers.
- [ ] I added one law or question to the fixture with a test.
- [ ] I can explain cross-border rules for an Indian company with EU customers.
- [ ] I can name the regulator and breach-notice rule for Singapore, China, Saudi Arabia, the UAE, Brazil and South Africa (section 2.2, second table).

---

## 9. References

- GDPR (EUR-Lex): https://eur-lex.europa.eu/eli/reg/2016/679/oj
- ICO guide to UK GDPR and the Data (Use and Access) Act 2025: https://ico.org.uk/
- California Privacy Protection Agency (CCPA, regulations): https://cppa.ca.gov/
- Office of the Privacy Commissioner of Canada (PIPEDA): https://www.priv.gc.ca/
- MeitY (DPDP Act and Rules): https://www.meity.gov.in/
- OECD Privacy Guidelines: https://www.oecd.org/digital/privacy/
- NIST Privacy Framework: https://www.nist.gov/privacy-framework
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World* (Omar Santos, 4th ed., Pearson), chapter 16: its sections on GDPR, CCPA, PIPEDA and the UK Data Protection Act 2018, and its comparison of the four. It does not cover India's DPDP Act, the UK's 2025 amendments or Bill C-27's lapse.

---

**Next:** [06. OT/ICS incident response and recovery](06-ot-ics-incident-response-and-recovery.md) · **Back to:** [Module 18 overview](README.md)
