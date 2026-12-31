# AI Literacy and Role-Based Training

> **Module:** 07 · AI Governance · **Weeks:** 29–30 · **Time:** ~5 hours
> **You will:** read what the EU AI Act's AI-literacy duty asks for today, design training by role (executives, all staff, reviewers, builders, responders, procurement, finance approvers, contractors), measure skills gaps as required minus assessed level, fix the gaps of the people with the most authority first, prove that training changed behaviour (Kirkpatrick levels 3 and 4, leading and lagging measures), run deepfake call-back drills, and hand an auditor evidence that stands up.

| | |
|---|---|
| **Prerequisites** | [Lesson 02](02-roles-policies-and-operating-model.md) (roles, AUP, reporting concerns); awareness vs training vs education in [cybersecurity track 17, lesson 04](../cybersecurity-track/17-security-program-and-policy/04-people-security-and-workforce.md#23-awareness-vs-training-vs-education) |
| **Lab** | [`lab/skills_gap.py`](lab/skills_gap.py), fixture [`ai_literacy_programme.json`](lab/fixtures/ai_literacy_programme.json), tests [`test_skills_gap.py`](lab/test_skills_gap.py) |
| **Maps to** | EU AI Act Art 4 (AI literacy; wording replaced by the Digital Omnibus, Regulation (EU) 2026/1744) and Art 26(2) (deployers assign oversight to people with the necessary competence, training and authority) · ISO/IEC 42001 clause 7.2 (competence), 7.3 (awareness), Annex A.4 (resources, including human resources) · NIST AI RMF GOVERN 2.2 (AI risk training), GOVERN 3.2 (human-AI roles), MAP 3.4 (operator proficiency) · OWASP LLM AI Cybersecurity & Governance Checklist area 3.4 (training) |

---

## In one minute

- **The law asks for measures, not certificates.** Since 2 February 2025 the EU AI Act has required providers and deployers to act on AI literacy. The Digital Omnibus (in force 27 July 2026) rewrote Art 4: they must now take measures to **support** the AI literacy of their staff and others operating or using AI on their behalf, without having to guarantee a level for every person ([Module 08 Lesson 01, section 2.7](../08-ai-compliance/01-eu-ai-act.md#27-what-the-digital-omnibus-changed-verified-on-eur-lex)). Softened, not removed.
- **One course for everyone is the wrong design.** An executive approving AI spend, a recruiter reviewing AI summaries, an engineer building an agent and a finance clerk taking a "CFO" video call need different skills. Define required levels per role.
- **Gap = required level minus assessed level.** Assess with a quiz, a practical task or a drill, not with "attended". Something never assessed counts as zero.
- **Fix the people with authority first.** A reviewer who rubber-stamps AI output (automation bias) or an executive who skips the call-back costs more than an intern who misses a module.
- **Completion is not evidence that training worked.** Kirkpatrick's four levels are reaction, learning, behaviour, results. Auditors and boards care about levels 3 and 4: planted-error catch rates, drill pass rates, fewer misuse incidents.

---

## 1. Why this matters

- **2024, a multinational engineering firm's Hong Kong office (reported by Hong Kong police and widely in the press):** an employee joined a video call in which the "CFO" and colleagues were deepfakes, and made transfers of about HK$200 million. Detection tools were not the missing control; a trained habit of **calling back on a known number** was ([cybersecurity track 14, lesson 06](../cybersecurity-track/14-defending-against-ai-driven-attacks/06-deepfakes-liveness-and-kyc-fraud.md#25-process-controls-that-work-whatever-the-detector-says)).
- **2023, *Mata v. Avianca*:** lawyers filed AI-invented citations ([Lesson 01](01-ai-inventory-and-system-register.md#1-why-this-matters)). They knew how to use the tool; they did not know it confabulates. That is a literacy gap with a court sanction attached.
- **2023, source code pasted into a public chatbot (Samsung, reported):** staff did not know which data may go into which tool. The acceptable-use policy only works if people know it.
- **Every human-oversight control in this module assumes a competent human.** The EU AI Act asks deployers of high-risk systems to give oversight to people with the necessary competence, training and authority (Art 26(2)); ISO/IEC 42001 asks you to determine and evidence competence (clause 7.2). If your reviewers approve 99.8 % of AI suggestions in four seconds each, you have a rubber stamp, not oversight ([SOC track 15, lesson 08](../cybersecurity-track/15-ai-for-security-operations/08-the-human-in-an-ai-run-security-team.md#23-the-one-click-approval-failure-mode)).
- **In your job:** your SOC's AI triage skill writes the KQL and the verdict. The reviewer role in this lesson is you. If you cannot spot a wrong table or a too-narrow filter, the "human in the loop" box on the audit form is ticked by someone who cannot check.

---

## 2. Understand it

### 2.1 What the AI-literacy duty says now, and what it does not

| Question | Answer (checked against the repo's EU AI Act lesson, which was verified on EUR-Lex on 30 December 2026) |
|---|---|
| Who must act? | **Providers and deployers** of AI systems, whatever the risk class (minimal-risk systems included) |
| For whom? | Their **staff** and **other persons dealing with the operation and use of AI systems on their behalf**: contractors, outsourced service desks, agency staff |
| What, after the Omnibus? | Take **measures to support** AI literacy, taking into account people's technical knowledge, experience, education and training and the context of use and the people affected. No duty to guarantee a level for each person; the Commission publishes practical examples and the AI Board issues recommendations |
| Since when? | 2 February 2025; new wording since 27 July 2026 |
| Certificate needed? | No certificate or exam is required by the Act. You need a programme you can describe and records you can show |
| What "AI literacy" means | The Act defines it (Art 3(56)) as the skills, knowledge and understanding that let providers, deployers and affected persons make an informed deployment of AI systems and be aware of the opportunities, risks and possible harm (our summary) |

**Other sources that ask for the same thing.** ISO/IEC 42001 clause 7.2 (determine competence, make people competent, keep documented evidence) and 7.3 (awareness of the AI policy and of their contribution); NIST AI RMF GOVERN 2.2 (personnel and partners receive AI risk management training); the OWASP governance checklist area 3.4 ([Lesson 02, section 2.7](02-roles-policies-and-operating-model.md#27-walking-the-owasp-llm-ai-cybersecurity--governance-checklist)). India has no general AI-literacy law at the end of 2026, but sector expectations (for example RBI and SEBI on model risk and on the competence of staff who run outsourced or automated processes) and CERT-In's AI audit guidelines all assume trained people; check your sector's current text.

**What the duty does not say.** It does not say "everyone watches the same video". It does not require a test. It does not stop applying because a system is low risk. And "we bought the vendor's AI training" is not, on its own, a measure fitted to *your* context and *your* users.

### 2.2 Training by role

Competencies used in the lab (`AIL-1` to `AIL-9`) and the minimum levels per role (0 none, 1 aware, 2 practitioner, 3 proficient):

| Role | Why they need it | Key competencies (required level) | Format that works | Evidence |
|---|---|---|---|---|
| **Executives and board** | They set appetite, approve spend and are the deepfake targets | AI limits (2), automation bias (2), deepfake call-back (3), accountability and law (3) | 60-minute briefing on your own systems and incidents; a live call-back drill | Attendance plus drill result; board minutes showing an AI decision |
| **All staff** | They paste data, read AI output, take calls | AI limits (1), acceptable use (2), deepfake awareness (1) | 20-minute module with your approved-tools list, then short refreshers | Quiz score; AUP acknowledgement |
| **Reviewers** (anyone who approves or signs off AI output: recruiters, claims handlers, SOC analysts reviewing AI triage, PR reviewers of AI code) | Human oversight only works if they can catch errors | AI limits (2), acceptable use (2), **automation bias and effective review (3)** | Practice on real-looking outputs with **planted errors**; calibration sessions | Planted-error catch rate; time-per-review distribution; override rate |
| **Builders** (engineers, data scientists, low-code agent builders) | They create the risk | AI limits (3), acceptable use (2), AI threats (3), secure building and evaluation (3) | Hands-on labs (this repo's Modules 02–06), secure design reviews | Lab completion with passing tests; review findings trend |
| **Responders** (SOC, IR, help desk) | They must recognise and contain AI incidents | AI threats (3), AI incident response (3), deepfake call-back (2) | Tabletop exercises with AI injects; [AI incident triage](06-model-approval-lifecycle-and-ai-incidents.md) | Tabletop report; time to contain in exercises |
| **Procurement and vendor management** | AI arrives inside SaaS and contracts | AI limits (2), buying AI (3), accountability and law (2) | Walk-through of the [third-party questionnaire](policies/05-ai-third-party-risk-assessment.md) on a real contract | Questionnaires completed with AI sections; contracts with AI clauses |
| **Finance approvers** | Payments are the money end of a deepfake | Acceptable use (2), **deepfake call-back and payment rules (3)** | Drills: a fake "urgent CFO" request through the real channel | Drill pass rate; no payment released without call-back |
| **Contractors and outsourced staff** | Art 4 covers "other persons" acting for you | AI limits (1), acceptable use (2) | Same all-staff module in onboarding; contract clause | Completion records from the supplier |

**Automation bias, in one paragraph.** People trust a machine's suggestion more than they should, especially when it is usually right, they are busy, and disagreeing takes effort. Training that only explains this does little; what works is **practice with feedback** (review sets with planted errors, showing each reviewer their own miss rate), **design** (show evidence before the AI's conclusion, require a reason for agreeing on high-risk items, cap reviews per hour) and **measurement** (blind replay of a sample, as in [SOC track 15, lesson 08, section 2.8](../cybersecurity-track/15-ai-for-security-operations/08-the-human-in-an-ai-run-security-team.md#28-measuring-the-ai-instead-of-trusting-it)).

### 2.3 Skills gap: required minus assessed, ranked by authority

```text
gap(person, competency) = max(0, required_level(role, competency) - assessed_level(person, competency))
                          (never assessed -> assessed level 0, and reported as "not assessed")
priority order          = role authority (high first) -> size of gap -> person
```

- **Assess, do not assume.** A level comes from something the person did: a scenario quiz (level 1–2), a practical task such as reviewing ten AI outputs (2–3), observation in real work, or a drill (3). "Completed the e-learning" sets no level.
- **High-authority roles first.** The lab gives each role an authority weight: executives 3; reviewers, procurement and finance approvers 2; builders and responders 1; all staff and contractors 0. Two people with the same gap are not the same risk.
- **Gaps change rights.** If someone who approves AI output or AI spend has an automation-bias gap, restrict their sign-off (a second approver, or no high-risk approvals) until it is closed. The lab raises `LIT-04` for this.
- **Unknown roles are a finding.** An intern or a new team with no role in the programme has no defined requirement, so the dashboard cannot show their gap at all.

### 2.4 Proving training worked: Kirkpatrick levels and leading vs lagging measures

The **Kirkpatrick model** (Donald Kirkpatrick, first published in 1959; now maintained by Kirkpatrick Partners) evaluates training at four levels:

| Level | Question | AI-literacy example measure | Kind |
|---|---|---|---|
| (not a level) | Did they finish? | Course completion rate | Lagging, delivery only |
| 1 Reaction | Did they find it relevant and useful? | Post-course survey | Leading |
| 2 Learning | Do they know or can they do it now? | Scenario quiz score by role | Leading |
| 3 Behaviour | Do they do it at work? | Planted-error catch rate in real review queues; deepfake call-back drill pass rate; AI use through approved tools (egress coaching ratio, [README](README.md#approved-ai-tools-allow-redirect-or-block)) | Leading |
| 4 Results | Did the organization get the outcome? | AI incidents caused by misuse or unreviewed output per quarter; data-to-unapproved-AI DLP events | Lagging |

**Leading measures** move before the outcome and let you act early (quiz scores, drill pass rates, catch rates). **Lagging measures** confirm the outcome after the fact (incidents, losses, audit findings). A programme that reports only completion and survey scores has shown delivery and reaction, nothing more; the lab raises `LIT-07` when no level-3 or level-4 measure exists.

### 2.5 Deepfake call-back drills

A drill tests behaviour (level 3) where it matters most:

1. **Scope and permission.** Agree the drill with HR, legal and the executive sponsor in writing; never use a real person's cloned voice or face without their consent; target roles, not named individuals, in the report.
2. **Scenario.** An "urgent" request through a realistic channel (call, video meeting invite from an external tenant, chat) asking for a payment, a payee change, an MFA reset or a data export.
3. **Pass criteria.** The person stops, calls back on the number from the directory (not one given in the request), and follows the payment or reset rule; reporting it to the SOC is a bonus.
4. **Debrief at once**, without blame (the [reporting-concerns rules](02-roles-policies-and-operating-model.md#28-reporting-concerns-the-speak-up-channel-isoiec-42001-a33) apply: nobody is punished for being fooled in a drill).
5. **Record** date, role, pass or fail, and time to call back. Repeat at least yearly for executives, finance approvers and the help desk; the lab treats a passed drill older than 12 months as missing (`LIT-05`).

The controls being drilled are in [cybersecurity track 14, lesson 06, section 2.5](../cybersecurity-track/14-defending-against-ai-driven-attacks/06-deepfakes-liveness-and-kyc-fraud.md#25-process-controls-that-work-whatever-the-detector-says).

### 2.6 Evidence an auditor will accept

| Auditor's question | Evidence |
|---|---|
| What do people in each role need to know? | The role-to-competency matrix with required levels, approved and dated (ISO/IEC 42001 clause 7.2 asks you to determine competence) |
| How do you know they have it? | Assessment records per person: method, date, level, assessor; not only LMS completion |
| What about contractors and outsourced staff? | Contract clause and supplier's completion records (EU AI Act Art 4 "other persons") |
| What happens when someone has a gap? | Ranked gap list with owners and dates; restricted rights for approvers with gaps |
| Did it work? | Level-3 and level-4 measures with trends; drill results; incident trends |
| Is it kept up to date? | Review of the programme after incidents, new tools and law changes; refresher cycle |

**DBA analogy:** a DBA team did not prove readiness by "everyone read the backup runbook". It proved it with a **restore drill**: a timed restore of a real backup to a test server, with the result recorded. The deepfake drill and the planted-error review are restore drills for people.

### 2.7 Checking the work: a training vendor's, an AI-drafted course, a colleague's dashboard

- **A vendor's AI course.** Does it use *your* approved tools, data classes and escalation routes, or generic ones? Does it assess (scenarios, practical tasks) or only play videos? Can it export per-person assessment results with dates?
- **A course an AI assistant drafted for you.** Check every legal statement against the source (for example the Art 4 wording changed in July 2026, and a model trained earlier will quote the old "ensure, to their best extent, a sufficient level" text); check that the examples are your systems; check that it does not invent statistics or case law.
- **A colleague's literacy dashboard.** Re-run the numbers from the raw records: are "not assessed" competencies counted as gaps or silently dropped? Are people with unknown roles excluded? Is "95 % complete" the only measure? Are executives and approvers in the population, or exempt?
- **An AI triage tool's reviewers (your own team).** Sample a week of AI verdicts that humans approved, and replay them blind. The disagreement rate is your team's level-3 measure.

---

## 3. Defend it

| Layer | Control | Type | What it buys you |
|---|---|---|---|
| L1 | Role-to-competency matrix with required levels, including contractors | Process | Everyone's requirement is defined |
| L2 | Assessment by doing (quiz, practical, drill), not attendance | Process | Levels mean something |
| L3 | Ranked gap list, high-authority roles first, with owners and dates | Process + code | Effort goes where the damage would be |
| L4 | Approver rights tied to competence (no high-risk sign-off with an automation-bias gap) | **Hard** (IAM / workflow) | Gaps cannot turn into rubber stamps |
| L5 | Drills for deepfake and payment fraud, yearly at least | Process | Behaviour, not knowledge, is tested |
| L6 | Level-3 and level-4 measures on the board report | Process | Training is judged on results |

### What does NOT work on its own

- One annual e-learning for everyone, reported as "98 % complete".
- Training executives by email instead of a drill.
- Explaining automation bias without letting reviewers see their own miss rate.
- Leaving contractors to "their own employer's training".

---

## 4. Hands-on lab

**Scenario:** ACME runs a role-based programme. Thirteen people are in the snapshot, from two executives to an intern. Find the gaps that matter first.

### Step 1: Read the fixture and predict

Open [`lab/fixtures/ai_literacy_programme.json`](lab/fixtures/ai_literacy_programme.json). Before running anything, write down: whose gap would you fix first? Which person has no requirement at all? Which measure is not a Kirkpatrick level?

### Step 2: Run the gap report

```powershell
python 07-ai-governance/lab/skills_gap.py
```

Real output:

```text
=== Ranked gaps (highest authority first) ===
person  role              competency required assessed gap
EX-01   executive         AIL-8             3        1   2
EX-01   executive         AIL-3             2        1   1
EX-01   executive         AIL-9             3        2   1
PR-01   procurement       AIL-7             3        1   2
PR-01   procurement       AIL-9             2        0   2  (not assessed)
RV-01   reviewer          AIL-3             3        1   2
FN-01   finance_approver  AIL-8             3        2   1
PR-01   procurement       AIL-1             2        1   1
BD-01   builder           AIL-4             3        2   1
BD-01   builder           AIL-5             3        2   1
... 15 open gaps in total
=== Roles ===
executive         people=2 meet_all=1 open_gaps=3
reviewer          people=2 meet_all=1 open_gaps=1
procurement       people=1 meet_all=0 open_gaps=3
finance_approver  people=2 meet_all=1 open_gaps=1
builder           people=1 meet_all=0 open_gaps=2
responder         people=1 meet_all=0 open_gaps=1
all_staff         people=2 meet_all=1 open_gaps=2
contractor        people=1 meet_all=0 open_gaps=2
=== Measures by Kirkpatrick level ===
0 completion (not a Kirkpatrick level)   Course completion rate
1 reaction                               Post-course satisfaction survey
2 learning                               Scenario quiz score by role
3 behaviour                              Planted-error catch rate in AI output reviews; Deepfake call-back drill pass rate
4 results                                AI incidents caused by misuse or unreviewed output, per quarter
=== Findings ===
high   LIT-04 EX-01     approves AI output or spend with an automation-bias gap (1/2): restrict sign-off until closed
high   LIT-05 EX-01     failed the last call-back drill (executive)
high   LIT-04 RV-01     approves AI output or spend with an automation-bias gap (1/3): restrict sign-off until closed
medium LIT-02 PR-01     AIL-9 never assessed (counted as level 0)
medium LIT-03 PR-01     last trained 2025-10-01 (over 12 months)
high   LIT-05 FN-02     no call-back drill in 12 months (finance_approver)
medium LIT-02 ST-02     AIL-8 never assessed (counted as level 0)
medium LIT-03 ST-02     last trained 2025-09-30 (over 12 months)
medium LIT-02 CT-01     AIL-1 never assessed (counted as level 0)
medium LIT-02 CT-01     AIL-2 never assessed (counted as level 0)
medium LIT-03 CT-01     never trained
medium LIT-01 IN-01     role 'intern' is not in the programme; required levels unknown
```

### Step 3: Read it

- **EX-01 tops the list** although `ST-02`'s gaps look similar on paper: an executive who failed the call-back drill and approves AI with an automation-bias gap is the most expensive person to leave untrained. The fix is a drill this month and a second approver until then.
- **PR-01's "not assessed" AIL-9 counts as zero.** A dashboard that drops unassessed competencies would show procurement at two gaps instead of three.
- **FN-02 has no gap on paper** (assessed 3 on AIL-8) but never did a drill: knowledge is not behaviour, so `LIT-05` still fires.
- **IN-01 is invisible** to the gap list because the intern role is not in the programme. That is a finding, not a pass.
- The measures reach level 3 and 4, so `LIT-07` does not fire. Delete the last three measures and it will.

### Step 4: Run the tests

```powershell
python -m pytest 07-ai-governance/lab/test_skills_gap.py -v    # 13 tests
```

### By hand (about 30 minutes, no code)

1. Pick five people in your own team (or invent them). Write their role, the required level for three competencies, and the level you could actually demonstrate today with evidence.
2. Compute the gaps, rank by authority, and write one action per top gap with an owner and a date.
3. For the reviewer role (you, reviewing your AI triage skill), design a ten-item planted-error set: three wrong tables, two narrow time windows, two wrong conclusions from "no results", three correct. Time yourself.

### Break it yourself (predict, then run)

1. Set `RV-01`'s `AIL-3` to 3. Which finding disappears and which gaps remain for reviewers?
2. Move `EX-02`'s drill date to 2025-06-01. What appears, and why does an old pass not count?
3. Remove the `contractor` role and the contractor. Which finding appears, and which EU AI Act wording does it protect?
4. Change the ranking in `rank()` to sort by gap size only. Who moves to the top, and what would you tell the CISO about that list?
5. Give `IN-01` the role `all_staff`. How many open gaps now?

---

## 5. Real-world scenarios

**Scenario A: "everyone completed it".** The quarterly report shows 98 % completion of the AI module. A month later a team pastes customer records into a free chatbot. *What went wrong:* completion was the only measure, and the module never showed the approved alternative. *Fix:* add role-specific scenario quizzes, the egress coaching ratio as a level-3 measure, and the approved-tools list in the module.

**Scenario B: the rubber-stamp reviewers.** An insurer's claims handlers approve 99 % of AI recommendations; a fraud ring learns which wording the model likes. *What went wrong:* automation bias, no planted errors, no blind replay. *Fix:* weekly planted-error sets with personal feedback, reasons required for high-value approvals, sign-off rights tied to the reviewer's catch rate.

**Scenario C: the CFO who skipped the drill.** The finance team passes every call-back drill; the CFO is "too busy". A deepfake of the CEO asks the CFO directly for an urgent transfer. *What went wrong:* the highest-authority role was exempt. *Fix:* executives are drilled first; the board sees drill results by role.

---

## 6. Common mistakes

- Treating Art 4 as gone after the Omnibus. The duty to take measures remains and still covers minimal-risk systems.
- Quoting the old Art 4 wording ("ensure, to their best extent, a sufficient level") in 2027 training material.
- Reporting completion as success.
- Dropping "not assessed" from the gap calculation.
- Exempting executives, approvers or contractors.
- Using a real employee's cloned voice in a drill without consent.

---

## 7. Interview preparation

<details><summary><b>Q1. What does EU AI Act Article 4 require today?</b></summary>

Providers and deployers must take measures to support the AI literacy of their staff and other people operating or using AI on their behalf, considering their knowledge, experience and training and the context and people affected. Since the Digital Omnibus (in force 27 July 2026) it no longer asks them to ensure a sufficient level for every person. It applies regardless of risk class, has applied since 2 February 2025, and needs no certificate. I keep a role-based programme and records.
</details>

<details><summary><b>Q2. How would you design AI training for a 3,000-person company?</b></summary>

Roles first: executives, all staff, reviewers of AI output, builders, responders, procurement, finance approvers, contractors. Required levels per competency per role. Short all-staff module built on our approved tools and data rules; practice with planted errors for reviewers; labs for builders; tabletops for responders; call-back drills for executives and finance. Assess by doing, rank gaps by authority, tie approval rights to competence, and report level-3 and level-4 measures to the board.
</details>

<details><summary><b>Q3. What is automation bias and how do you train against it?</b></summary>

The tendency to accept a machine's suggestion too readily, especially when it is usually right. Explaining it is not enough. Reviewers practise on sets with planted errors and see their own miss rate; the interface shows evidence before the AI's conclusion and asks for a reason on high-risk approvals; we cap review volume; and we measure with blind replay. Approvers with a gap lose high-risk sign-off until it is closed.
</details>

<details><summary><b>Q4. Name the Kirkpatrick levels and give an AI-literacy measure for each.</b></summary>

Reaction (survey), learning (scenario quiz), behaviour (planted-error catch rate, call-back drill pass rate, use of approved tools), results (misuse incidents, DLP events to unapproved AI). Completion is not a level. Levels 3 and 4 are what show the training worked.
</details>

<details><summary><b>Q5. Leading vs lagging measures?</b></summary>

Leading measures move first and let you act: quiz scores, drill pass rates, catch rates. Lagging measures confirm the outcome later: incidents, losses, audit findings. Use both: leading ones to steer, lagging ones to prove.
</details>

<details><summary><b>Q6. Why rank skills gaps by authority?</b></summary>

Because the impact of a gap depends on what the person can approve or move. An executive who skips the call-back or a reviewer who rubber-stamps AI output can cause a large loss in one decision. Ranking by gap size alone sends trainers to the people with the most modules missing, not the most risk.
</details>

<details><summary><b>Q7. What evidence shows an auditor that your AI literacy programme meets ISO/IEC 42001 clause 7.2?</b></summary>

The approved role-to-competency matrix, per-person assessment records with method, date and level, the gap list with actions, contractor records, drill results, level-3 and level-4 measures with trends, and the programme review after incidents and law changes. LMS completion alone shows delivery, not competence.
</details>

<details><summary><b>Q8. How do you run a deepfake drill ethically?</b></summary>

Written approval from HR, legal and the sponsor; no use of a real person's likeness without consent; realistic channel and request; clear pass criteria (stop, call back on the directory number, follow the payment rule); immediate blameless debrief; results by role, not by name, in the report; yearly at least for executives, finance and the help desk.
</details>

<details><summary><b>Q9. An AI assistant wrote your training course. What do you check?</b></summary>

Every legal claim against the source and its date (Art 4 changed in July 2026), every statistic and case for invention, that examples use our tools, data classes and escalation routes, and that it assesses by scenarios. Then pilot it with a few people from each role and look at the quiz results before rollout.
</details>

<details><summary><b>Q10. Do contractors fall under AI literacy?</b></summary>

Yes. Art 4 covers other persons dealing with the operation and use of AI systems on the organization's behalf, so outsourced service desks, agency staff and consultants operating our AI need the same measures. Put it in the contract and collect completion and assessment records from the supplier.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can state the current Art 4 wording, who it covers, and what changed with the Digital Omnibus.
- [ ] I wrote a role-to-competency matrix for my capstone organization, including contractors.
- [ ] I ran `skills_gap.py`, explained why EX-01 is first, and predicted the result of each "break it" change before running it.
- [ ] I can name the four Kirkpatrick levels and one AI-literacy measure for each, and say which are leading and which lagging.
- [ ] I designed a deepfake call-back drill with pass criteria and an ethics check.
- [ ] I built a ten-item planted-error set for my own review of AI triage output and recorded my catch rate.
- [ ] `python -m pytest 07-ai-governance` passes.

## 9. References

- Regulation (EU) 2024/1689 (EU AI Act), Art 3(56), Art 4, Art 26(2): https://eur-lex.europa.eu/eli/reg/2024/1689/oj
- Digital Omnibus on AI, Regulation (EU) 2026/1744 (Art 4 replaced; in force 27 July 2026): https://eur-lex.europa.eu/eli/reg/2026/1744/oj (details in [Module 08 Lesson 01, section 2.7](../08-ai-compliance/01-eu-ai-act.md#27-what-the-digital-omnibus-changed-verified-on-eur-lex))
- European Commission, AI literacy questions and answers and the living repository of AI literacy practices (AI Act Service Desk and digital-strategy pages; check the current version): https://ai-act-service-desk.ec.europa.eu/
- ISO/IEC 42001:2023, clauses 7.2 and 7.3, Annex A.4: https://www.iso.org/standard/42001
- NIST AI RMF 1.0 and Playbook (GOVERN 2.2, GOVERN 3.2, MAP 3.4): https://airc.nist.gov/
- OWASP *LLM AI Cybersecurity & Governance Checklist* v1.1, area 3.4: https://genai.owasp.org/
- Kirkpatrick Partners, *The Kirkpatrick Model* (four levels: reaction, learning, behaviour, results): published on the Kirkpatrick Partners website (search "Kirkpatrick Model four levels")
- Hong Kong deepfake video-conference fraud (February 2024): Hong Kong Police Force statements and press reports; the company confirmed the incident in May 2024 (verify in current reporting)
- Related in this repo: [cybersecurity track 14, lesson 06 (deepfakes)](../cybersecurity-track/14-defending-against-ai-driven-attacks/06-deepfakes-liveness-and-kyc-fraud.md), [SOC track 15, lesson 08 (the human in an AI-run team)](../cybersecurity-track/15-ai-for-security-operations/08-the-human-in-an-ai-run-security-team.md), [cybersecurity track 17, lesson 04 (awareness and measurement)](../cybersecurity-track/17-security-program-and-policy/04-people-security-and-workforce.md), [Lesson 02 (AUP, reporting concerns)](02-roles-policies-and-operating-model.md)

---

**Previous:** [Lesson 09, Auditing AI systems](09-auditing-ai-systems.md) · **Next:** [Module 08, AI compliance](../08-ai-compliance/README.md)
