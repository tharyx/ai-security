# Privacy for AI Systems: GDPR and India's DPDP Act

> **Module:** 08 · AI Compliance · **Weeks:** 31 (GDPR, DPIA, retention, vendors) and 32 (India DPDP) · **Time:** ~10 hours
> **You will:** choose a lawful basis for AI processing, decide when a DPIA is needed, handle automated decisions under GDPR Article 22, map India's DPDP Act duties, and prove that a data subject's erasure really removes their data from a RAG assistant.

| | |
|---|---|
| **Prerequisites** | [Module 03 RAG security](../03-rag-security/) (chunks, indexes, metadata); [Lesson 01](01-eu-ai-act.md) |
| **Lab** | [`lab/privacy_rights.py`](lab/privacy_rights.py), `demo.py` section 3, `test_privacy_and_incidents.py`; [`lab/dpdp_gdpr_compare.py`](lab/dpdp_gdpr_compare.py) + `fixtures/processing_activities.json`, `test_dpdp_gdpr_compare.py` (section 2.7, Step 7) |
| **Maps to** | GDPR (Regulation (EU) 2016/679) Art 5, 6, 9, 12–22, 25, 28, 32–35, 44–50, 82 · CJEU C-634/21 *SCHUFA* and C-203/22 *Dun & Bradstreet Austria* (Art 22, 15(1)(h)) · India Digital Personal Data Protection Act 2023 (s.2–17, 27–34, 39) and DPDP Rules 2025 (Rules 3–16, First, Third and Fourth Schedules) · OWASP LLM02:2026 Sensitive Information Disclosure (LLM02:2025; the 2026 edition adds reasoning traces, logs and embeddings) · OWASP GenAI Data Security Risks and Mitigations 2026 (DSGAI01, DSGAI07, DSGAI08) · NIST AI 600-1 risk 4 (data privacy) · ISO/IEC 42001 A.7 (data for AI) |

> **Educational, not legal advice.** Privacy law is detailed and depends on facts and jurisdiction. Use this lesson to ask the right questions and build the right controls; get privacy counsel and your DPO for real decisions. For India's DPDP Rules in particular, **check the current notified text and commencement dates.**

---

## 1. Why this matters

AI systems collect personal data in new places: prompts, retrieved documents, embeddings, caches, logs, fine-tuning sets and model outputs. Privacy law applies to all of them.

- **2023–2024, Italy and ChatGPT:** in March 2023 the Italian data protection authority (Garante) temporarily limited ChatGPT's processing of Italian users' data. In December 2024 it fined OpenAI EUR 15 million, citing issues including the legal basis for training and transparency.
- **2024, noyb complaint against OpenAI (Austria):** the privacy group noyb complained that ChatGPT produced a wrong date of birth for a public figure and that the error could not be corrected. Under GDPR, personal data must be accurate and people have a right to rectification. That applies to what a model *says* about people.
- **December 2024, EDPB Opinion 28/2024:** the European Data Protection Board gave its opinion on AI models and personal data: when a model can be considered anonymous, how legitimate interest can be assessed for development and deployment, and what happens when a model was trained on unlawfully processed data.
- **2022, Clearview AI:** several EU authorities fined Clearview AI (Italy: EUR 20 million) for scraping facial images to build a biometric database without a legal basis.
- **2023, India:** Parliament passed the Digital Personal Data Protection Act, 2023. The DPDP Rules were notified on 13/14 **November 2025**, with obligations commencing in phases: some rules at once, consent-manager provisions after about 12 months (November 2026), and most operational duties (notice, security safeguards, breach reporting, children's data) after about 18 months (**around 13 May 2027**). Many AI products built in India for Indian users fall under it.

---

## 2. Understand it

### 2.1 Where personal data lives in an AI system

![Erasure in a RAG assistant](../images/08-rag-personal-data-erasure.svg)

| Place | Example | Privacy questions |
|---|---|---|
| Training / fine-tuning data | Support tickets used to fine-tune | Lawful basis? Can you honor erasure? Memorization? |
| Retrieval sources | CRM, tickets, HR files | Access control per user (Module 03); purpose limitation |
| Vector index chunks | Copies of text + embeddings | Are subject IDs in metadata so you can find and delete them? |
| Prompts and outputs | Users paste personal data; the model writes about people | Minimization; accuracy of outputs; logging |
| Caches | Answer cache, semantic cache | Purge on erasure; cross-user leakage |
| Logs and traces | Prompt logs, tool-call logs | Retention; redaction; who can read them |
| Backups | Snapshots | Expiry; re-applying erasures after restore |
| Vendors (processors) | Model API, observability tools | Contract (DPA), retention, training on your data, location |

### 2.2 GDPR essentials for AI

**Principles (Art 5):** lawfulness, fairness and transparency; purpose limitation; data minimisation; accuracy; storage limitation; integrity and confidentiality; accountability (you must be able to *prove* compliance).

**Lawful basis (Art 6).** Every processing purpose needs one of: consent; contract; legal obligation; vital interests; public task; legitimate interests. For AI, decide the basis **per purpose**: "answer the customer's question" (often contract) is different from "use support tickets to fine-tune a model" (often legitimate interests, which needs a documented balancing test, or consent).

**Special categories (Art 9).** Health, biometric data for identification, racial or ethnic origin, political opinions, religion, trade union membership, sex life or sexual orientation, genetic data. Processing them needs an additional condition. Watch for AI that *infers* them.

**Controller vs processor (Art 28).** The **controller** decides why and how data is processed. The **processor** processes on the controller's behalf. A model API provider is usually a processor for your inference traffic, but check whether it uses data for its own purposes (for example training), which can make it a controller for that part. You need a **data processing agreement (DPA)**.

**DPIA (Art 35).** A **data protection impact assessment** is required when processing is likely to cause high risk to people. Typical AI triggers: systematic and extensive evaluation of people based on automated processing (including profiling) with significant effects; large-scale special-category data; systematic monitoring; innovative technology combined with other risk factors. A DPIA describes the processing, assesses necessity and proportionality, assesses risks to people, and lists measures. If high risk remains, you consult the supervisory authority (Art 36). The EU AI Act Art 26(9) says deployers of high-risk AI use the provider's information to do their DPIA.

**Automated decisions (Art 22).** People have the right not to be subject to a decision **based solely on automated processing**, including profiling, that produces **legal or similarly significant effects** (for example rejecting a loan or a job application automatically). It is allowed only if necessary for a contract, authorised by law, or based on explicit consent, and then with safeguards: at least the right to human intervention, to express their view and to contest. Transparency rules (Art 13–15) require meaningful information about the logic involved.

**A human "rubber stamp" does not count.** If a reviewer always clicks "approve" without real authority or information, the decision is still solely automated in practice. Human oversight must be meaningful (this links to EU AI Act Art 14 and Module 07 GOV-03).

**What the Court of Justice has added (2023 and 2025).** Two rulings change how Art 22 is applied to AI scoring:

- **C-634/21 *SCHUFA Holding (Scoring)*, 7 December 2023.** A credit bureau's probability score **is itself an automated individual decision** under Art 22(1) when the client that receives it (a bank) gives it a **determining role** in granting the contract. So the vendor that computes the score, not only the company that sends the rejection, needs an Art 22(2) exception and the Art 22(3) safeguards. For AI: a fraud, credit, risk or candidate-ranking score sold to clients who rely on it decisively is in scope.
- **C-203/22 *Dun & Bradstreet Austria*, 27 February 2025.** Under Art 15(1)(h) the controller must explain **the procedure and principles actually applied**, so the person understands which of their personal data were used and how; telling them how different data would have changed the result can be appropriate; handing over the algorithm is not a sufficient explanation; and claimed trade secrets go to the supervisory authority or court, which decides how much the person gets.

**Correcting a common claim.** "Article 22 gives a right to explanation" is not what the text says. Art 22(3) gives **human intervention, expressing a view and contesting**; the words "obtain an explanation" are in **Recital 71**, which helps interpretation but is not a binding provision on its own; the binding information duty is **Art 13(2)(f), 14(2)(g) and 15(1)(h)** ("meaningful information about the logic involved"), which the Court in C-203/22 read as an explanation of the procedure and principles applied. The only provision *titled* a right to explanation is EU AI Act Art 86 (Lesson 01). The per-decision explanation record that meets both rulings, and the lab that produces reasons and counterfactuals, are in [Lesson 07, section 2.11](07-privacy-preserving-ai-and-explainability.md#211-explanations-in-eu-case-law-schufa-2023-and-dun--bradstreet-austria-2025). When an AI assistant, an audit checklist or a vendor cites a "right to explanation", ask for the article, paragraph and case number, and read them.

**Data subject rights (Art 15–21) and AI:**

| Right | AI challenge | Practical approach |
|---|---|---|
| Access (15) | Data spread across logs, chunks, caches | Data map keyed by subject ID; search all stores |
| Rectification (16) | The model "says" wrong things about a person | Fix sources; output filters; correct in RAG rather than in weights |
| Erasure (17) | Copies in index, cache, logs, backups, weights | Propagated deletion; receipts; backups expire; avoid personal data in fine-tuning |
| Restriction (18) | Keep but don't use | Flag in metadata; exclude from retrieval |
| Objection (21) | Objecting to legitimate-interest processing, e.g. training | Opt-out lists applied to training and retrieval |
| Art 22 | Solely automated significant decisions | Meaningful human review; contest route |

**Breach notification (Art 33–34):** notify the supervisory authority within 72 hours of becoming aware, unless the breach is unlikely to result in a risk to people; tell the people affected without undue delay if the risk is high (Lesson 04).

### 2.3 RAG vs fine-tuning: a privacy design decision

| | RAG (retrieve at query time) | Fine-tuning (change the weights) |
|---|---|---|
| Erase one person | Delete their chunks and purge caches | Not possible to delete precisely; retrain or accept risk |
| Rectify | Fix the source document | Retrain, or filter outputs |
| Access control | Per-user filters at retrieval (Module 03) | None: the weights are shared by everyone |
| Evidence | Deletion receipt per store | Hard to prove |

**Design rule:** keep personal data in retrieval, where you can find, filter and delete it, not in weights. If personal data must be used for training, minimise it, pseudonymise it, document the lawful basis and the DPIA, and plan for erasure requests honestly.

### 2.4 Retention vs logging: a real tension

The EU AI Act expects high-risk systems to keep logs (deployers: at least six months, Art 26(6)). GDPR requires storage limitation and supports erasure. Both can be met: **keep the event, redact or pseudonymise the person** in it, set a defined retention period, restrict access, and document the reason. The lab's `redact_logs` layer does exactly this: the number of log records stays the same, but the identifiers are replaced with a pseudonym.

### 2.5 India's Digital Personal Data Protection Act, 2023

What the Act establishes (check the current Rules for detail and timing):

| Topic | DPDP Act |
|---|---|
| Scope | Digital personal data processed in India; and processing outside India if it relates to offering goods or services to people in India |
| Roles | **Data Principal** (the person), **Data Fiduciary** (decides purpose and means, like a controller), **Data Processor**, **Significant Data Fiduciary** (designated by government), **Consent Manager**, **Data Protection Board of India** |
| Grounds | Consent (free, specific, informed, unconditional, unambiguous, with clear affirmative action), or certain **legitimate uses** listed in the Act. There is no general "legitimate interests" ground like GDPR |
| Notice | Tell the Data Principal what data and for what purpose, and how to exercise rights and complain |
| Fiduciary duties | Accuracy when data is used for decisions or shared; reasonable security safeguards; breach intimation to the Board and to each affected Data Principal; erase data when the purpose is served or consent is withdrawn (unless law requires retention); grievance redressal; processors only under contract |
| Children | Verifiable consent of a parent or guardian for under-18s; no tracking, behavioural monitoring or targeted advertising directed at children |
| Significant Data Fiduciaries | Data Protection Officer based in India, independent data auditor, periodic data protection impact assessment and audit |
| Rights | Information about processing; correction, completion, updating and erasure; grievance redressal; nominate another person |
| Cross-border | Transfers allowed except to countries the government restricts by notification |
| Publicly available data | The Act does not apply to personal data made publicly available by the Data Principal themselves (or under a legal obligation). Read this carefully before relying on it for scraping |
| Penalties | Set in the Act's Schedule; the highest (for failing to take reasonable security safeguards) is up to INR 250 crore |

**DPDP Rules 2025.** Notified on 13/14 November 2025. They set details such as notice content, consent managers, breach intimation, security safeguards, data retention for certain fiduciaries, children's consent and Significant Data Fiduciary duties. Commencement is **phased**:

| Phase (approximate; verify in the official notification) | What starts |
|---|---|
| On notification (Nov 2025) | Definitions and the Data Protection Board's set-up provisions |
| 12 months later: **13 November 2026 (now in effect)** | Consent-manager registration framework |
| About 18 months later (around 13 May 2027) | Most operational duties: notices, reasonable security safeguards, breach intimation (to the Board and each affected person, plus a detailed report to the Board within 72 hours), retention and erasure, children's data |

For an AI architect this means: design for the full regime now (the 2027 deadline is close for systems you build today), and in incident runbooks mark which duties are in force on the incident date. The lab's `incident_clock.py` does exactly that. **Check the official notification for which duties are in force on the date you assess.**

#### 2026 status update (checked 30 December 2026)

- **Consent managers are live.** MeitY announced (PIB, 14 November 2026) that the consent-manager registration framework came into effect on 13 November 2026, with an online application portal run for the Data Protection Board at https://dpbi.gov.in. As reported in that release, an applicant must be a company incorporated in India with a net worth of at least INR 2 crore, and the Board publishes the list of registered consent managers. A consent manager is a registered intermediary through which a person gives, reviews and withdraws consent across many fiduciaries; think of it as a central "consent ledger" instead of every application keeping its own checkbox table.
- **Main duties still from 13 May 2027.** We found no 2026 notification that moves the 18-month phase; notices, security safeguards, breach intimation, erasure, children's data and the Board's inquiry and penalty process are still scheduled for 13 May 2027. Keep the phasing above unless the Gazette says otherwise.
- **What it means for an AI product now.** If your AI service takes consent from Indian users, plan for consent arriving through a registered consent manager (an external event that can also withdraw consent), and make withdrawal propagate to RAG indexes, caches, logs and training queues exactly like the erasure flow in the hands-on lab (section 4). The India sector rules that sit next to DPDP for AI (MeitY's AI Governance Guidelines, RBI, SEBI, CERT-In's AIBOM guideline) are in [Lesson 08](08-india-ai-governance-and-sector-rules.md).

**GDPR vs DPDP for an AI architect, in short:**

| | GDPR | DPDP Act |
|---|---|---|
| Bases | Six, including legitimate interests | Consent or listed legitimate uses |
| Automated decisions | Specific right (Art 22) | No equivalent specific article; general duties (accuracy, notice) still apply |
| Special categories | Yes (Art 9) | No separate special-category list in the Act |
| DPIA | Required for high-risk processing | Required periodically for Significant Data Fiduciaries |
| Breach | 72 hours to authority (if risk) | Intimation to Board and each affected person (form and timing in the Rules) |

For the same comparison with the section, rule and article number behind every row (and the provisions only one of the two laws has), see [section 2.7](#27-dpdp-vs-gdpr-provision-by-provision); for what it means for training, RAG and automated decisions, [section 2.8](#28-what-the-differences-mean-for-an-ai-system).

### 2.6 Privacy engineering checklist for AI

- Minimise collection and prompt context: send the model only what the task needs.
- Define purpose and lawful basis per purpose; record them in the system card.
- Map data subjects and data flows, including vendors and sub-processors.
- Apply retention and deletion to sources, caches, logs, embeddings and backups.
- Restrict access by role and purpose (retrieval-time filtering, Module 03).
- Document processor and sub-processor processing; sign DPAs; check training-on-data settings.
- Assess cross-border transfers and data residency.
- Build rights-request and incident workflows that cover AI stores.
- Use synthetic or de-identified data for labs and tests.

### 2.7 DPDP vs GDPR, provision by provision

The short table in section 2.5 is enough for a design review. This section goes one level deeper: the **section, rule or article number** for each point, so you can check every claim against the official text yourself. Section numbers below were read on the DPDP Act 2023 as published in the Gazette of India on 11 August 2023, the DPDP Rules 2025 (G.S.R. 846(E), November 2025) and the GDPR (Regulation (EU) 2016/679), on 31 December 2026. Rule numbers are from the final Rules, not the January 2025 draft, which numbered some rules differently.

**Commencement first.** As reported for the November 2025 notifications (verify in the Gazette): the Board set-up provisions and definitions started at once; **s.6(9) and Rule 4** (consent-manager registration) one year later, **13 November 2026**; and the rest of the substantive Act (**sections 3 to 17**, the Board's inquiry and penalty sections) plus **Rules 3 and 5 to 16** eighteen months later, around **13 May 2027**. So on the date of writing, an Indian AI product can be audited against DPDP only as "ready or not ready", not "in breach". The lab marks those items `NOT_YET`.

#### A. Provisions only DPDP has

| Topic | DPDP Act and Rules | GDPR | What it means in practice |
|---|---|---|---|
| **Consent managers** | **s.2(g)** defines a Consent Manager: registered with the Board, a single point of contact through which a person gives, manages, reviews and withdraws consent on an accessible, transparent and interoperable platform. **s.6(7)** lets the person use one; **s.6(8)** makes it accountable to the person; **s.6(9)** requires Board registration. **Rule 4** and the **First Schedule**: Part A conditions (company incorporated in India, net worth of at least INR 2 crore, sound finances and management, independent certification of its platform), Part B obligations (act in a fiduciary capacity for the person, no sub-contracting, avoid conflicts of interest with fiduciaries, keep records of consents). The Board can suspend or cancel a registration (Rule 4(5)) and inquire into complaints about a consent manager (s.27(1)(c)-(d)) | No equivalent. A consent-management platform under GDPR is just your own tool or a processor | Consent can arrive, and be withdrawn, from outside your system. Treat a consent-manager withdrawal like a user withdrawal: it must reach RAG indexes, caches and training queues |
| **Significant Data Fiduciaries (SDF)** | **s.10(1)**: the government *notifies* SDFs, looking at volume and sensitivity of data, risk to people's rights, sovereignty and integrity of India, electoral democracy, security of the State and public order. **s.10(2)**: (a) a DPO **based in India**, answerable to the board of directors and the contact point for grievances; (b) an **independent data auditor**; (c) **periodic DPIA**, periodic audit and other prescribed measures. **Rule 13**: DPIA and audit **every 12 months**, a report of significant observations to the Board, **due diligence that algorithmic software is not likely to risk people's rights** (Rule 13(3)), and data the government specifies (on a committee's advice) must stay in India with its traffic data (Rule 13(4)). Schedule item 4: up to INR 150 crore | DPIA (Art 35) and DPO (Art 37) are triggered by *your* processing (risk test, activity test), not by a government list | Rule 13(3) is the closest DPDP gets to an AI rule: an SDF running a scoring or ranking model must be able to show it checked the model's effect on people |
| **Right to nominate** | **s.14**: a person can nominate another individual to exercise their rights after death or incapacity (unsoundness of mind or infirmity of body, s.14(2)). **Rule 14(4)**: one or more nominees, using the means the fiduciary publishes | No equivalent; GDPR does not cover deceased persons' data (member states may) | Your rights portal needs a "nominee" field and a way to verify a nominee's request |
| **Lawful guardians** | **s.2(j)**: the "Data Principal" *includes* the parents or lawful guardian of a child, and the lawful guardian of a person with disability acting for them. **s.2(f)**: a child is anyone under 18. **s.9(1)** + **Rule 10** (verifiable parental consent, checking the parent is an identifiable adult, for example via a token from an authorised entity such as a DigiLocker provider) and **Rule 11** (person with disability: verify the guardian was appointed under the applicable guardianship law) | Art 8: parental consent only for information society services offered directly to a child on a consent basis, at 16 (member states may lower to 13) | Age and guardian checks apply to every DPDP ground that relies on consent, up to 18, not just to "online services" |
| **Duties of Data Principals** | **s.15**: obey applicable laws when exercising rights, do not impersonate, do not suppress material information for State identity documents, do not file false or frivolous grievances or complaints, give only verifiably authentic information when asking for correction or erasure. Schedule item 5: penalty **up to INR 10,000**. The Board may also warn or impose costs for a false or frivolous complaint (s.28(12)) | No duties on data subjects | Not a reason to refuse requests. Verify identity as usual; record why you rejected a request |
| **Cross-border transfers** | **s.16(1)**: transfers are allowed **unless** the government restricts a country or territory by notification (a "negative list"; none was notified as of the date of writing, as far as we found). **s.16(2)**: any Indian law with stricter protection or localisation still applies (for example sector rules from RBI). **Rule 15**: the fiduciary must meet any requirements the government sets for making data available to a foreign State or entities it controls. Rule 13(4) adds localisation for SDFs | **Chapter V (Art 44-50)**: a transfer outside the EEA needs an adequacy decision (Art 45), appropriate safeguards such as SCCs (Art 46) or binding corporate rules (Art 47), or a narrow derogation (Art 49) | GDPR is "prohibited unless a tool applies"; DPDP is "allowed unless restricted". An Indian company serving EU users needs both views on the same data flow |

#### B. GDPR rights and principles without a direct DPDP equivalent

| GDPR | DPDP | Gap you must design for |
|---|---|---|
| **Art 6(1)(a)-(f)**: six lawful bases (consent, contract, legal obligation, vital interests, public task, legitimate interests) | **s.4(1)**: only **consent** (s.6) or **certain legitimate uses** (s.7). The s.7 list: (a) data the person gave voluntarily for a specified purpose without objecting; (b) State subsidies, benefits, services, certificates, licences and permits; (c) State functions and national security; (d) legal obligations to disclose to the State; (e) compliance with judgments and orders; (f) medical emergencies; (g) epidemics and public-health threats; (h) disasters and breakdown of public order; (i) employment purposes | No "contract" and no "legitimate interests". A model-training purpose that rests on legitimate interests in the EU needs consent (or a genuine s.7 use) in India |
| **Art 5(1)(c)** data minimisation: adequate, relevant and limited to what is necessary | **s.6(1)**: consent must be limited to the personal data *necessary* for the specified purpose; **s.8(7)**: erase when consent is withdrawn or the purpose is no longer served; **s.8(8)** + **Rule 8** + **Third Schedule**: large e-commerce, online-gaming and social-media fiduciaries must erase after 3 years without contact, warning the person 48 hours before | Minimisation is tied to consent and purpose, not a stand-alone principle. And watch the opposite pull: **Rule 6(1)(e)** and **Rule 8(3)** require keeping personal data, traffic data and processing **logs for at least one year** (for security and the purposes in the Seventh Schedule). A SIEM retention of 90 days is a DPDP gap even if GDPR is happy with it |
| **Art 20** data portability | None | Nothing to build for India; still needed for EU users |
| **Art 21** right to object (absolute for direct marketing) | None; the person can only **withdraw consent** (s.6(4), as easy as giving it) | Withdrawal is the Indian "objection". Make it one click and make it propagate |
| **Art 22** no solely automated decisions with legal or similarly significant effects, with safeguards | None. **s.8(3)**: data used to make a decision that affects the person (or disclosed to another fiduciary) must be **complete, accurate and consistent**. **s.11**: a summary of the data and processing activities on request | No legal right to human review in India; accuracy of the input data is the duty. Human review is still good design, and sector rules (RBI, SEBI; [Lesson 08](08-india-ai-governance-and-sector-rules.md)) may expect it |
| **Art 82** compensation for material and non-material damage, through the courts (Art 79), with representation by associations (Art 80) | **Board penalties only.** The Board inquires (s.27-28), imposes penalties from the Schedule (s.33), and the money is **credited to the Consolidated Fund of India (s.34)**, not to the person. **s.39** bars civil courts from matters the Board is empowered to decide. Appeals go to the Appellate Tribunal, TDSAT (s.29). The Act also **omits section 43A of the IT Act** (s.44(2)(a)), the old compensation route for negligent data handling, when that sub-section commences (reported to be in the 18-month phase; verify) | Indian individuals get a regulator, not damages. Your exposure in India is the Schedule (up to INR 250 crore for security failures), not class actions; in the EU it is both |
| **Art 9** special categories | None | Children (s.9) are DPDP's protected group; health or biometric data has no extra legal tier, but it is still "sensitive" for your risk assessment and for sector rules |

**Other differences worth one line each:** DPDP **breach** intimation is for *every* personal data breach, to the Board and each affected person without delay, with a detailed report to the Board within 72 hours (s.8(6), Rule 7), while GDPR notifies the authority only if there is risk (Art 33) and people only if risk is high (Art 34). DPDP does **not apply** to data the person made public themselves (s.3(c)(ii)); GDPR has no such exclusion. DPDP's research exemption (s.17(2)(b), Rule 16 and Second Schedule) switches the *whole Act* off if no decision specific to the person is taken; GDPR's Art 89 keeps the law and adds safeguards. **s.17(1)(d)** exempts Indian processing of *foreign* people's data under a contract with a foreign party from most of the Act (only s.8(1) and s.8(5) remain): the Indian BPO or GCC serving an EU client is mainly governed by GDPR through its Art 28 contract.

> **EU status note (checked 31 December 2026).** The Commission's November 2025 digital omnibus proposals include GDPR amendments (among them a provision on legitimate interests for AI development). As far as we found, the Council adopted its negotiating mandate in October 2026 and the Parliament was still working on its position, so **nothing in the GDPR text above has changed yet**. Check the European Parliament legislative train and EUR-Lex before you rely on this.

### 2.8 What the differences mean for an AI system

| AI design question | GDPR answer | DPDP answer | Design that satisfies both |
|---|---|---|---|
| **Training or fine-tuning on customer data** | Often legitimate interests (Art 6(1)(f)) with a balancing test, an opt-out (Art 21) and a DPIA (Art 35) | Consent or a genuine s.7 use; no balancing test available; consent limited to the necessary data (s.6(1)) | Separate purpose, separate consent screen for Indian users, minimised and pseudonymised data, a training-exclusion list that withdrawals and objections both feed |
| **RAG over personal data** | Purpose limitation, access control, erasure (Art 17) | Erasure on withdrawal or end of purpose (s.8(7)) and on request (s.12(3)); keep logs for one year (Rule 6(1)(e)) | Subject IDs on chunks, propagated erasure with receipts ([section 4](#4-hands-on-lab)), log events kept but identifiers pseudonymised after the purpose ends |
| **Automated decisions** (credit, hiring, fraud blocks) | Art 22: exception plus human intervention, a way to give a view and to contest | s.8(3) accuracy, completeness, consistency of the input data; for SDFs, Rule 13(3) algorithmic due diligence | Meaningful human review for adverse outcomes, data-quality checks on the features the model uses, an evaluation report per model version |
| **Children's data** | Art 8 for online services, 13-16 depending on the member state | Under 18: verifiable parental consent (s.9(1), Rule 10); **no tracking, behavioural monitoring or targeted advertising directed at children** (s.9(3)) even with consent; no processing likely to harm a child's well-being (s.9(2)) | Age gating before any personalisation; turn off behavioural profiling and ad targeting for anyone who may be under 18; Fourth Schedule exemptions (for example some educational and health purposes) only after reading their conditions |
| **Breach in an AI pipeline** (prompt-log leak, vector store exposed) | Risk-based: authority in 72 hours if risk (Art 33), people if high risk (Art 34) | Every breach: Board and each person without delay, detailed report within 72 hours (s.8(6), Rule 7) | One incident runbook with both clocks plus CERT-In's 6 hours ([Lesson 04](04-audit-readiness-and-ai-incidents.md), `incident_clock.py`) |
| **Model vendor abroad** | Chapter V tool (SCCs, adequacy) | Allowed unless the destination is restricted (s.16); stricter sector rules; SDF localisation (Rule 13(4)) | A transfer register with both columns; the lab's transfer checks |

### 2.9 How to check a comparison table you were given

Comparison tables (from an AI assistant, a vendor deck or a colleague) are often almost right. Check them like evidence:

1. **Every claim has a number.** "DPDP has a right to portability" has no section to point to, because there is none. A row without an article or section is an opinion.
2. **Open the official text and read the number.** DPDP: the Gazette PDF on meity.gov.in; Rules: G.S.R. 846(E); GDPR: EUR-Lex. Check that the number says what the table says (for example, penalty money is credited to the Consolidated Fund of India by **s.34**, not by s.33; s.33 is how the Board sets the amount).
3. **Draft vs final.** Many 2025 articles quote the **January 2025 draft** Rules, whose numbering and content differ from the final Rules. Check the G.S.R. number and date.
4. **Commencement.** A correct section can still be "not in force yet". Write the date you checked next to every DPDP claim.
5. **Ranges.** GDPR Chapter V is Art 44-50; the transfer tools are Art 45-49. "Art 44-49" is fine for tools, wrong as the chapter.
6. **Overclaims about India.** "DPDP has an Art 22", "DPDP has sensitive data", "DPDP has legitimate interests" and "transfers need approval" are all common and all wrong for the Act as published.
7. **Run it as data.** Put the table in a fixture (as `dpdp_gdpr_compare.py` and module 18's `privacy_compare.py` do) so a change in law is a one-cell edit that the tests catch.

---

## 3. Defend it

| Layer | Control | Type | What it buys you |
|---|---|---|---|
| L1 | Data minimisation and PII redaction before the prompt | **Hard** | Less personal data reaches models, vendors and logs |
| L2 | Subject IDs in chunk metadata; data map of every store | **Hard** | You can find every copy |
| L3 | Propagated erasure: index, cache, logs (redact), backups (expire) | **Hard** | Rights requests are actually honored |
| L4 | Erasure receipt as evidence, with honest "pending" items | Process + code | Auditable proof, no false claims |
| L5 | RAG over fine-tuning for personal data | Design | Deletion and rectification remain possible |
| L6 | Meaningful human review for significant decisions | Process | Art 22 and AI Act Art 14 |
| L7 | DPIA before launch and on change; vendor DPA and settings | Process | Risks known and accepted at the right level |
| L8 | Privacy notice and transparency text for AI features | Soft | People know what happens to their data |

### What does NOT work on its own

- Deleting the source record and closing the ticket (the lab's `naive_erasure`).
- "We anonymised it" when the data is only pseudonymised (a key or other data can re-identify people).
- A human approval click with no time, information or authority to disagree.
- Relying on a vendor's "we don't train on API data" without checking the contract and settings.
- A DPIA written after launch to satisfy an audit.

---

## 4. Hands-on lab

**Scenario:** customer Asha Verma (synthetic) asks ACME to erase her data. ACME's support assistant uses RAG over tickets, caches answers and logs prompts.

### Step 1: Watch naive erasure fail

```powershell
python 08-ai-compliance/lab/demo.py
```

Expected output (section 3):

```text
=== 3. Right to erasure in a RAG assistant ===
naive erasure (source only) -> assistant still answers: 'Her email is asha.verma@customer.example and her loyalty id is L-5521.'
layered erasure            -> assistant answers:       'I could not find that.'
receipt removed: {'source_documents': 1, 'index_chunks': 2, 'cached_answers': 1, 'log_fields_redacted': 3}
receipt PENDING: backup 2026-11-12: expires 2026-12-17; re-apply erasure if restored
receipt PENDING: model fine-tuned in FT-2026-07: cannot erase from weights; output filter added; escalate to DPO (retrain or document assessment)
```

The source was deleted, but the assistant still answers with her email from the index and the cache.

### Step 2: Switch layers off one at a time

```powershell
python 08-ai-compliance/lab/privacy_rights.py --no-cache
```

```text
before erasure: 'Her email is asha.verma@customer.example and her loyalty id is L-5521.'
after erasure:  'Her email is asha.verma@customer.example and her loyalty id is L-5521.'
removed: {'source_documents': 1, 'index_chunks': 2, 'log_fields_redacted': 6}
PENDING: cache: answers with the person's data still served
PENDING: backup 2026-11-12: expires 2026-12-17; re-apply erasure if restored
complete: False
```

The index is clean, but the **cache** still serves the old answer. Now run with all layers on:

```powershell
python 08-ai-compliance/lab/privacy_rights.py
```

```text
before erasure: 'Her email is asha.verma@customer.example and her loyalty id is L-5521.'
after erasure:  'I could not find that.'
removed: {'source_documents': 1, 'index_chunks': 2, 'cached_answers': 1, 'log_fields_redacted': 6}
PENDING: backup 2026-11-12: expires 2026-12-17; re-apply erasure if restored
complete: False
```

`complete: False` is the honest answer: one backup still holds her data until it expires. The receipt says so, with the date.

### Step 3: Run the privacy tests

```powershell
python -m pytest 08-ai-compliance/lab/test_privacy_and_incidents.py -v
```

Read `test_logs_are_redacted_not_deleted`: the log keeps its event records (for audit and AI Act logging) while the personal data is gone.

### Step 4: Write a DPIA outline (week-31 deliverable)

For your capstone system, write a short DPIA: description of processing and purposes; lawful basis per purpose; necessity and proportionality; data flows including vendors; risks to people (leakage, inaccurate outputs, automated decisions, retention); measures (from section 3); residual risk and sign-off. Add a section "erasure plan" listing every store from section 2.1 and how each is handled.

### Step 5: DPDP mapping

For the same system, assume Indian users. Fill the DPDP table in section 2.5 for your system: role (fiduciary or processor), ground (consent or legitimate use), notice, children, breach path, erasure trigger. Mark everything that depends on the Rules as "check current Rules".

### Step 6: Break it yourself (predict, then run)

1. Run `privacy_rights.py --no-index`. Which store leaks now?
2. Run `privacy_rights.py --fine-tuned`. What new pending item appears? What would you tell the DPO?
3. In `demo_store()`, ingest a second ticket for Asha *without* her subject ID (use `"unknown"`). Does erasure find it? What design rule does that teach?
4. Change the backup `retention_days` to 400. What does that mean for the erasure promise in your privacy notice?

### Step 7: Compare DPDP and GDPR for one processing activity (section 2.7)

`dpdp_gdpr_compare.py` reads fake rows of a record of processing (`fixtures/processing_activities.json`) and lists, per law, every provision that applies, with its section or article and a status: `MET`, `GAP`, `NOT_YET` (DPDP duty not in force on the assessment date) or `NOTE` (no equivalent in the other law, or a human must check).

```powershell
python 08-ai-compliance/lab/dpdp_gdpr_compare.py --id support-assistant --on 2027-06-01
```

Real output:

```text
== support-assistant: GDPR applies; DPDP applies [full (s.3(a) processing in India)]
  GAP     GDPR  Art 6(1)(f)                  balancing test: fine-tune the reply model on tickets: legitimate interests needs a documented balancing test (LIA)
  GAP     GDPR  Art 21(1)                    objection route: fine-tune the reply model on tickets: processing on legitimate interests needs a working objection route
  GAP     GDPR  Art 5(1)(c)                  data minimisation: fields collected but not needed: ['date_of_birth', 'phone']
  GAP     GDPR  Art 20                       data portability: consent/contract processing by automated means: provide a machine-readable export
  GAP     GDPR  Art 35                       DPIA: likely high risk (AI, profiling or special data): run a DPIA
  GAP     GDPR  Art 27                       EU representative: a controller outside the EU caught by Art 3(2) usually needs an EU representative
  NOTE    GDPR  Art 82                       compensation exposure: people can claim compensation for material or non-material damage
  GAP     DPDP  s.8(5); Rule 6               reasonable security safeguards incl. 1-year logs: safeguards must include access control, logging and monitoring, backups and logs kept for 1 year
  GAP     DPDP  s.4(1); s.6; s.7             ground: fine-tune the reply model on tickets: 'legitimate_interests' is not consent or a s.7 use; DPDP has no legitimate-interests ground: get consent or fit a listed s.7 use
  GAP     DPDP  s.6(4)                       withdrawal as easy as consent: withdrawing consent must be as easy as giving it
  GAP     DPDP  s.6(1)                       consent limited to necessary data: consent covers fields not needed for the specified purpose: ['date_of_birth', 'phone']
  GAP     DPDP  s.8(6); Rule 7               breach intimation: every breach: Board and each affected person without delay, detailed Board report within 72 h
  GAP     DPDP  s.8(7); s.12(3)              erasure reaches every copy: erasure on withdrawal or end of purpose must reach index, cache, logs and training queues
  GAP     DPDP  s.14; Rule 14(4)             nomination: let people nominate someone to act after death or incapacity
  NOTE    DPDP  s.16; Rule 15                transfer to US: allowed unless restricted; check sector rules that are stricter (s.16(2))
  NOTE    DPDP  (none)                       portability and objection: DPDP has no portability or objection right; GDPR users may still need both
  NOTE    DPDP  s.33-34; s.39                remedies: Board penalties only (to the Consolidated Fund of India); no compensation claim under the Act
  gaps: GDPR 6, DPDP 7; DPDP not yet in force: 0; MET: 8
```

How to read it:

- **The same training purpose passes one law and fails the other.** Art 6(1)(f) accepts legitimate interests (with a balancing test the record lacks); DPDP has no such ground, so the fine-tuning purpose needs consent from Indian users.
- **Minimisation shows up in both laws, under different numbers** (Art 5(1)(c) and s.6(1)). One fix (drop `phone` and `date_of_birth`) closes both.
- **The 90-day log retention fails DPDP** (Rule 6(1)(e): one year) although GDPR raised nothing. Keeping logs longer is fine if identifiers in them are pseudonymised and access is restricted (section 2.4).
- **Portability is GDPR-only and nomination is DPDP-only.** A single rights portal serving both user groups needs both features.

Now run the other records:

```powershell
python 08-ai-compliance/lab/dpdp_gdpr_compare.py --id kids-tutor                # default date 2026-12-31
python 08-ai-compliance/lab/dpdp_gdpr_compare.py --id kids-tutor --on 2027-06-01
python 08-ai-compliance/lab/dpdp_gdpr_compare.py --id bpo-eu-client
python 08-ai-compliance/lab/dpdp_gdpr_compare.py --table                         # the comparison as Markdown
python -m pytest 08-ai-compliance/lab/test_dpdp_gdpr_compare.py -v               # 25 tests
```

Real output for the children's app on the default date, then for the BPO:

```text
== kids-tutor: GDPR does not apply; DPDP applies [full (s.3(a) processing in India)]
  NOT_YET DPDP  s.9(1); Rule 10              verifiable parental consent (under 18): verifiable consent of the parent before processing a child's data (in force from 2027-05-13; build it now)
  NOT_YET DPDP  s.9(3)                       no tracking, behavioural monitoring or targeted ads at children: tracking, behavioural monitoring or targeted advertising directed at children is barred (in force from 2027-05-13; build it now)
  NOTE    DPDP  (none)                       portability and objection: DPDP has no portability or objection right; GDPR users may still need both
  NOTE    DPDP  s.33-34; s.39                remedies: Board penalties only (to the Consolidated Fund of India); no compensation claim under the Act
  gaps: GDPR 0, DPDP 0; DPDP not yet in force: 2; MET: 12

== bpo-eu-client: GDPR does not apply; DPDP applies [s.17(1)(d): only s.8(1) and s.8(5) apply (foreign people's data under a foreign contract)]
  NOTE    GDPR  Art 28; Art 46               processor for an EU controller: not caught by Art 3 directly, but bound by the Art 28 contract and the client's Chapter V safeguard (for example SCCs)
  NOTE    DPDP  s.17(1)(d)                   foreign-contract exemption: Chapters II-III and s.16 do not apply except s.8(1), s.8(5); GDPR still applies via the client
  gaps: GDPR 0, DPDP 0; DPDP not yet in force: 0; MET: 1
```

"0 gaps" for the children's app at the end of 2026 is **not** a clean bill of health: the two `NOT_YET` items become `GAP` on 13 May 2027 (run it with `--on 2027-06-01`). Report `NOT_YET` items as readiness work with the date, never as "compliant".

**Check the tool, not only the system.** The lab is a teaching model: its rules are simplified, and a real record has more purposes and more nuance (for example, whether a s.7(a) "voluntarily provided" use really covers a purpose). When an AI assistant or a vendor gives you a similar applicability list, check it the way the tests check this one: pick three findings, open the section or article, and confirm the number says what the finding says (section 2.9).

**Break it yourself:** give the children's app parental consent (`"parental_consent": true`). Which finding stays a `GAP`, and why does consent not cure it? Then set `"foreign_contract_for_non_indian_principals": false` on `bpo-eu-client`. How many DPDP duties appear?

### Stretch goals

- Add a "restriction" flag: chunks stay in the index but are excluded from retrieval.
- Add an access-request function that lists every store holding a subject's data.
- Add a semantic cache keyed by embeddings, and prove that erasure must purge near-duplicate questions too.

---

## 5. Real-world scenarios

**Scenario A: the deleted customer who keeps coming back.**
A customer is erased on Monday. On Wednesday the support assistant quotes her address in an answer to an agent.
- *What went wrong:* deletion stopped at the CRM. Chunks and cached answers remained.
- *Investigate:* search the index, caches and logs for her identifiers; check how chunks are keyed; check whether a backup was restored.
- *Fix:* subject IDs in chunk metadata; propagated erasure with receipts; cache purge; erasure re-applied after restores; a monthly erasure drill (its receipt is audit evidence).

**Scenario B: "solely automated" by accident.**
A lender's loan pre-check model rejects applications below a score. Officers "review" rejections in batches of 500 by clicking approve-all.
- *What went wrong:* the human review is not meaningful, so the decision is effectively solely automated with significant effects (Art 22). It is also Annex III high-risk under the AI Act (Lesson 01).
- *Investigate:* override rates, time spent per review, what information reviewers see, whether they can change outcomes.
- *Fix:* real review for adverse decisions with reasons shown; a contest route; staffing to match volume; monitor override rates as an oversight KPI.

**Scenario C: the helpful fine-tune.**
A team fine-tuned a model on two years of support chats to "learn our tone". Customers' names and order details appear in completions.
- *What went wrong:* personal data put into weights without a lawful-basis assessment or DPIA, and with no way to erase.
- *Investigate:* what data went in; extraction tests for memorized personal data; which users can reach the model.
- *Fix:* stop serving or restrict; retrain on minimised, pseudonymised data or use RAG plus a style guide; DPIA; erasure answer documented; consider whether it is a reportable breach.

---

## 6. Common mistakes

- One lawful basis for "the AI" instead of one per purpose.
- Treating embeddings as anonymous. They are derived from personal data and can often be linked back.
- Logging full prompts with personal data to a widely readable log.
- Forgetting vendors' abuse-monitoring logs and sub-processors.
- Assuming DPDP is "GDPR for India". The bases, children's rules and structure differ.
- Stating DPDP dates without checking the current notification.

---

## 7. Interview preparation

<details><summary><b>Q1. How do you choose a lawful basis for an AI feature under GDPR?</b></summary>

Per purpose. Answering a customer's request may rest on contract; improving or fine-tuning a model on customer data is a separate purpose, often legitimate interests (with a documented necessity and balancing test, and an opt-out) or consent. Special-category data needs an extra Art 9 condition. Document it in the system card and DPIA, and reflect it in the privacy notice.
</details>

<details><summary><b>Q2. When is a DPIA required for an AI system?</b></summary>

When processing is likely to result in high risk: for example systematic and extensive evaluation of people with significant effects (profiling, scoring), large-scale special-category data, systematic monitoring, or new technology combined with other risk factors. Most customer-facing or employee-facing AI that processes personal data at scale should at least be screened. Do it before launch and update it on change.
</details>

<details><summary><b>Q3. Explain GDPR Article 22 and how it affects AI design.</b></summary>

People can refuse decisions based solely on automated processing that have legal or similarly significant effects, unless an exception applies (contract necessity, law, explicit consent), and even then they get safeguards: human intervention, the chance to give their view, and to contest. Design implication: put meaningful human review where decisions are significant, give reviewers information and authority, provide a contest route, and explain the logic.
</details>

<details><summary><b>Q4. How do you handle a right-to-erasure request in a RAG system?</b></summary>

Find every copy using subject IDs: source, index chunks, caches, logs, backups, vendor stores. Delete source and chunks, purge caches, redact identifiers in logs (keep events if they must be retained), let backups expire and re-apply erasures on restore, and request deletion from processors. Produce a receipt listing what was removed and what is pending with dates. If the data was used for fine-tuning, escalate: you cannot delete precisely from weights.
</details>

<details><summary><b>Q5. Why prefer RAG over fine-tuning for personal data?</b></summary>

In RAG, personal data stays in documents you can filter per user, correct and delete. In fine-tuning it becomes part of shared weights: you can't delete one person, can't apply per-user access control, and it may be memorized and regurgitated. RAG makes rights requests and access control feasible.
</details>

<details><summary><b>Q6. The EU AI Act wants logs kept; GDPR wants minimisation. How do you reconcile them?</b></summary>

Keep the log events needed for traceability for a defined period, but minimise and pseudonymise personal data inside them, restrict access, and delete at the end of the period. On erasure requests, redact identifiers in logs rather than deleting the event. Document the reasoning in the DPIA and retention schedule.
</details>

<details><summary><b>Q7. What is a model provider under GDPR: controller or processor?</b></summary>

Usually a processor for your inference traffic, under a DPA, if it only processes on your instructions. If it uses your data for its own purposes (such as training its models or certain abuse monitoring), it may be a controller for that processing. Check the contract, data-use settings, retention, sub-processors and transfer mechanism.
</details>

<details><summary><b>Q8. What are the key roles and grounds under India's DPDP Act?</b></summary>

Data Principal (the person), Data Fiduciary (decides purpose and means), Data Processor, Significant Data Fiduciary (with extra duties such as a DPO in India, an independent data auditor and periodic DPIAs), Consent Manager and the Data Protection Board. Processing needs consent or one of the listed legitimate uses; there is no broad legitimate-interests ground. Detailed procedures are in the DPDP Rules notified in November 2025, which commence in phases (most operational duties, including breach reporting, around May 2027), so check what is in force.
</details>

<details><summary><b>Q9. Name three differences between GDPR and DPDP that matter for AI products.</b></summary>

DPDP has no general legitimate-interests basis, so training and analytics need consent or a listed legitimate use. It has no Art 22-style specific right on automated decisions. It has strict children's rules for all under-18s (verifiable parental consent; no tracking, behavioural monitoring or targeted ads aimed at children). Also, data made public by the person is outside the Act, which is narrower and different from GDPR's approach.
</details>

<details><summary><b>Q10. Scenario: a chatbot invents a false criminal record for a named person. What are the privacy issues and your response?</b></summary>

It is inaccurate personal data about an identifiable person, possibly defamatory and harmful. GDPR accuracy and rectification apply. Respond: block or filter outputs about that person, trace whether the claim came from retrieval or the model, correct sources, add regression tests, log and assess as an incident, and answer the person's request within the legal timeframe. Longer term: grounding with citations, refusal policies for claims about private individuals.
</details>

<details><summary><b>Q11. How do you prove to an auditor that erasure works?</b></summary>

Show the data map, the erasure procedure, automated erasure drills with receipts (removed counts per store, pending items with dates), backup retention settings, processor deletion confirmations and test results (like the lab tests that assert the assistant can no longer reveal the data). Evidence should be dated and repeatable.
</details>

<details><summary><b>Q12. Explain to a product owner why "just delete the row" isn't enough.</b></summary>

"Our assistant makes copies: in its search index, in a cache of old answers, in logs and in backups. If we delete only the original, the assistant can still repeat the person's details tomorrow. We need one button that cleans every copy and gives us a receipt, or we are promising customers something we don't do."
</details>

#### DPDP vs GDPR, provision by provision (section 2.7)

<details><summary><b>Q13. What is a consent manager under the DPDP Act, and does GDPR have one?</b></summary>

A person registered with the Data Protection Board (s.2(g), s.6(9)) that acts as a single point of contact through which a Data Principal gives, manages, reviews and withdraws consent across fiduciaries on an interoperable platform, and is accountable to the person (s.6(7)-(8)). Rule 4 and the First Schedule set the conditions (an Indian company, net worth of at least INR 2 crore, independent certification of the platform) and obligations (fiduciary capacity, no sub-contracting, no conflicts of interest, consent records kept at least seven years). Registration started on 13 November 2026. GDPR has no equivalent: consent tools there are the controller's own systems or processors.
</details>

<details><summary><b>Q14. Which extra duties fall on a Significant Data Fiduciary, and how is that different from GDPR's DPO and DPIA rules?</b></summary>

The government notifies SDFs (s.10(1)) on factors such as the volume and sensitivity of data and risks to people's rights, the State and public order. An SDF needs a DPO based in India who answers to the board (s.10(2)(a)), an independent data auditor (s.10(2)(b)), and a periodic DPIA and audit (s.10(2)(c)); Rule 13 makes that every 12 months with a report to the Board, adds due diligence on algorithmic software and allows localisation of specified data. Under GDPR, no one is designated: the DPO duty (Art 37) and the DPIA duty (Art 35) are triggered by the organisation's own processing.
</details>

<details><summary><b>Q15. A colleague says "DPDP is GDPR without the fines". Correct them with three section numbers.</b></summary>

DPDP has fines (Schedule via s.33, up to INR 250 crore for security failures), but they go to the Consolidated Fund of India (s.34) and individuals get no compensation route: s.39 bars civil courts from matters the Board can decide. It has only two grounds, consent or certain legitimate uses (s.4, s.6, s.7), with no legitimate interests or contract. And it has things GDPR lacks: consent managers (s.6(7)-(9)), nomination (s.14) and duties on the person, with a penalty of up to INR 10,000 (s.15 and Schedule item 5). It also lacks GDPR's portability (Art 20), objection (Art 21) and automated-decision rights (Art 22).
</details>

<details><summary><b>Q16. Your Indian company wants to fine-tune a support model on EU and Indian customers' tickets. What changes between the two user groups?</b></summary>

EU: probably legitimate interests (Art 6(1)(f)) with a balancing test, an easy objection route (Art 21), minimised and pseudonymised data, a DPIA (Art 35) and a Chapter V tool if the training runs outside the EEA. India: no legitimate interests, so a separate, specific consent limited to the data needed (s.6(1)), easy withdrawal (s.6(4)) that also removes the person from future training sets, and erasure on withdrawal (s.8(7)). If the company is an SDF, also Rule 13(3) due diligence on the model. Run `dpdp_gdpr_compare.py --id support-assistant` to see both lists side by side.
</details>

<details><summary><b>Q17. How do cross-border transfer rules differ, and what does that mean for a model API hosted in another country?</b></summary>

GDPR Chapter V (Art 44-50) prohibits transfers outside the EEA unless a tool applies: adequacy (Art 45), safeguards such as SCCs (Art 46), BCRs (Art 47) or a narrow derogation (Art 49). DPDP s.16(1) allows transfers unless the government restricts the destination by notification, but s.16(2) keeps stricter Indian laws (for example sector localisation) and Rule 13(4) can keep specified SDF data in India. For the model API: SCCs (or adequacy) for EU users' prompts, a check of the DPDP negative list and sector rules for Indian users, and a transfer register showing both.
</details>

<details><summary><b>Q18. A loan model rejects applicants automatically. What does each law require, and what would you build?</b></summary>

GDPR Art 22: a solely automated decision with significant effects needs a contract, law or explicit-consent exception plus safeguards: human intervention, the chance to give a view and to contest. DPDP has no such right; s.8(3) requires the data used for the decision to be complete, accurate and consistent, and an SDF must do algorithmic due diligence (Rule 13(3)). Build meaningful human review for adverse outcomes, data-quality checks on model inputs, reason codes ([Lesson 07](07-privacy-preserving-ai-and-explainability.md)) and a contest route. Also check RBI's model-risk guidance ([Lesson 08](08-india-ai-governance-and-sector-rules.md)).
</details>

<details><summary><b>Q19. An AI assistant gives you a DPDP vs GDPR table. How do you check it before it goes into a client report?</b></summary>

Every row must cite a section, rule or article; open the Gazette text of the Act, the final Rules (G.S.R. 846(E), not the January 2025 draft) and EUR-Lex and confirm each number says what the row says; mark each DPDP item with its commencement date; look for the common errors (DPDP portability, "Art 22 in DPDP", a DPDP sensitive-data list, transfers needing approval, penalties paid to the person). Write the date you checked in the report. Section 2.9 has the full list.
</details>

#### Art 22 in the case law (section 2.2)

<details><summary><b>Q20. Our company sells a credit-risk score to EU lenders, and the lender makes the final decision. Are we outside Article 22?</b></summary>

Probably not, if lenders give the score a determining role. In C-634/21 SCHUFA (7 December 2023) the CJEU held that producing such a score is itself an automated individual decision under Art 22(1). We would need an Art 22(2) exception, the Art 22(3) safeguards, and, after C-203/22 Dun & Bradstreet Austria (27 February 2025), the ability to explain to each person the procedure and principles actually applied: which of their data were used, how, and what would have changed the result, not the algorithm itself. Trade-secret details go to the supervisory authority or court if needed. I would confirm the analysis with counsel and record it in the DPIA.
</details>

<details><summary><b>Q21. A colleague's audit checklist says "GDPR Art 22 right to explanation: implemented". What do you fix?</b></summary>

The citation. Art 22(3) gives human intervention, the right to express a view and to contest; "explanation" appears in Recital 71, which is not binding on its own; the information duty is Art 13(2)(f), 14(2)(g) and 15(1)(h), read by the CJEU in C-203/22 as explaining the procedure and principles actually applied. I would split the item into: a working human-review and contest route (Art 22(3)), and a per-decision explanation record (Art 15(1)(h)), each with evidence. If the system is high-risk under the EU AI Act, Art 86 is a separate item with its own date.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can state the GDPR principles, lawful bases and Art 22 conditions without notes.
- [ ] I can explain what SCHUFA (C-634/21) and Dun & Bradstreet Austria (C-203/22) changed for AI scoring, and why "Art 22 right to explanation" is a wrong citation.
- [ ] I can list DPDP roles, grounds, children's rules and SDF duties, and I know which details depend on the Rules.
- [ ] `python -m pytest 08-ai-compliance` passes.
- [ ] I wrote a DPIA outline with an erasure plan for my capstone system.
- [ ] Week 31 journal: which store in my capstone would be hardest to erase from, and why.
- [ ] Week 32 journal: one difference between GDPR and DPDP that would change my design.
- [ ] I can name the DPDP section or rule for consent managers, SDF duties, nomination, duties of Data Principals and transfers, and the GDPR article that DPDP lacks for portability, objection, automated decisions and compensation (section 2.7).
- [ ] I ran `dpdp_gdpr_compare.py` for one of my own systems and explained every `GAP` and `NOT_YET` (Step 7).

## 9. References

- GDPR, Regulation (EU) 2016/679: https://eur-lex.europa.eu/eli/reg/2016/679/oj
- CJEU, C-634/21 *SCHUFA Holding (Scoring)*, 7 December 2023 (ECLI:EU:C:2023:957), press release 186/23: https://curia.europa.eu/jcms/upload/docs/application/pdf/2023-12/cp230186en.pdf
- CJEU, C-203/22 *Dun & Bradstreet Austria*, 27 February 2025 (ECLI:EU:C:2025:117), press release 22/25: https://curia.europa.eu/jcms/upload/docs/application/pdf/2025-02/cp250022en.pdf
- European Data Protection Board (guidelines on DPIA, automated decisions; Opinion 28/2024 on AI models): https://www.edpb.europa.eu/
- Digital Personal Data Protection Act, 2023 and DPDP Rules: Ministry of Electronics and Information Technology, https://www.meity.gov.in/
- DPDP Act 2023 as published in the Gazette of India, 11 August 2023 (MeitY copy, used for the section numbers in section 2.7): https://www.meity.gov.in/static/uploads/2024/06/2bf1f0e9f04e6fb4f8fef35e82c42aa5.pdf
- DPDP Rules 2025, G.S.R. 846(E) (MeitY copy of the final Rules, used for the rule numbers in section 2.7): https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf
- European Parliament legislative train, digital omnibus (status of proposed GDPR amendments): https://www.europarl.europa.eu/legislative-train/
- Data Protection Board of India (consent-manager registration portal, in effect from 13 November 2026): https://dpbi.gov.in/
- Regulation (EU) 2024/1689 (EU AI Act), Art 26(6) and 26(9): https://eur-lex.europa.eu/eli/reg/2024/1689/oj
- OWASP LLM02:2026 Sensitive Information Disclosure (LLM02 in the 2025 edition too): https://genai.owasp.org/llm-top-10/
- OWASP GenAI Data Security Risks and Mitigations 2026: https://genai.owasp.org/
- NIST AI 600-1, Generative AI Profile (data privacy risk): https://doi.org/10.6028/NIST.AI.600-1
- Italian Garante per la protezione dei dati personali (ChatGPT decisions): https://www.garanteprivacy.it/
