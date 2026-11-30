# 05. Board oversight of AI-driven cyber risk

> **Module:** 14 · Defending Against AI-Driven Attacks · **Week:** 17 · **Time:** ~3 hours
> **You will:** explain what a board of directors should ask about AI-driven cyber risk, which evidence and metrics answer those questions, and how to turn the module's lab outputs into a one-page board update.
> **Certification map:** Security+ (governance, reporting); CISM-style governance topics (later); NIST CSF 2.0 GV (Govern); ISO/IEC 27001:2022 clause 5 (leadership) and 9.3 (management review).

---

## 1. Why it matters in a SOC / cloud-security job

You will not present to the board as an analyst. But your numbers will. The CISO's board slide on "AI and cyber risk" is built from SOC metrics: time to contain, revocation results, exposure trends, exercise outcomes. If those numbers are vague, the board hears opinions. If they are measured, the board can make decisions.

This lesson covers **AI-driven cyber risk** (attackers using AI, and AI in the security function). For the board's wider duties over the company's *own* AI systems (strategy, structure, risk appetite), read [AI governance 02, section 2.4b](../../07-ai-governance/02-roles-policies-and-operating-model.md#24b-the-boards-role-what-directors-must-see-and-decide) and do not repeat it here.

---

## 2. Understand it

### 2.1 Five themes directors should cover

The NACD–ISA supplement on AI in cybersecurity frames AI as both a risk and a force multiplier, and gives directors sample questions. In our own words, they group into five themes:

| Theme | What directors want to know | Evidence management should bring |
|---|---|---|
| **1. The AI-enabled threat** | How does AI change *our* exposure? Which attacks matter for our sector? | Two or three scenarios tied to our services (deepfake payment fraud, fast exploitation of an internet-facing system, stolen-token intrusion), with current controls and gaps |
| **2. AI in the security function** | Where does the SOC use AI? What can it decide on its own? Who is accountable? | The stage of each AI workflow (offline, shadow, recommend, bounded), its limits, and its error rate on our own cases |
| **3. Readiness** | Can we contain and recover at the speed these attacks move? How do we know? | Exercise results with real clocks, the containment authority matrix, named approvers and alternates, MOC per critical service |
| **4. Metrics and trends** | Are we getting better? Where are we above appetite? | The metric set in section 2.2, quarter on quarter, with targets |
| **5. Accountability and resources** | Who owns this? Is it funded? Do directors need more education? | RACI, budget for testing and exercises, director briefing plan |

### 2.2 Metrics that answer board questions

| Metric | How it is measured | Why the board cares |
|---|---|---|
| **Median time to contain** (by severity) | First alert to verified containment, from case records | The core "AI-speed" readiness number |
| **Revocation coverage** | Share of attacker-held credentials proven dead by replay or log check, per identity incident | Shows whether "contained" is true. The lab shows a ticket at 100% with real coverage at 20% |
| **Residual token window** | Longest time a credential can still work after a complete response | Drives token-lifetime and CAE decisions |
| **Pre-approved action coverage** | Share of containment steps in top playbooks that can run without waiting | Shows decisions were made in advance |
| **Escalation time** | Time from out-of-limit request to decision | Tests that named approvers are reachable |
| **Internet-facing KEV exposure** | Open count and age of internet-facing KEV findings and exposed credentials | Exposure reduction over time |
| **Exercise findings closed** | Share of tabletop findings closed by due date | Evidence of learning, not only testing |
| **AI-in-SOC quality** | For AI-assisted triage: missed true positives, wrong recommendations, analyst override rate | Shows defensive AI is controlled |

Good metrics have a definition, a source, an owner and a target. A number without a trend is a snapshot; a trend without a target is decoration.

### 2.3 Regulation and disclosure (keep it short, verify at source)

- **United States:** public companies must disclose material cybersecurity incidents (SEC Form 8-K Item 1.05) and describe board oversight of cyber risk in annual reports. Check current SEC guidance.
- **European Union:** NIS2 makes management bodies of in-scope entities approve and oversee cyber risk measures and take training. National laws differ.
- **AI-specific rules** (EU AI Act and others) mainly cover the company's own AI systems; see [AI governance](../../07-ai-governance/) and [AI compliance](../../08-ai-compliance/).

You do not give legal advice. You make sure the facts (timelines, impact, actions) are available fast and accurate.

### 2.4 A one-page board update, built from the lab

```text
AI-driven cyber risk, Q4 2026 (example, fictional numbers)

1. Threat: AI-assisted phishing and fast exploitation are rising in our sector.
   Our top scenario: stolen integration key -> data export from the invoice service.
2. Readiness: in the November exercise, time to contain fell from 67 to 16 minutes
   after pre-approved actions were enabled. Service-account disable still needs
   escalation (15-minute target met).
3. Identity: revocation coverage in identity incidents rose from 20% to 90% at
   +5 minutes; the remaining window (45 min) is non-CAE access tokens. Decision
   needed: shorten token lifetime for the reporting API.
4. Exposure: internet-facing KEV items open: 1 (target 0); exposed credentials: 1, rotated.
5. AI in the SOC: triage assistant in "recommend" stage; no execution rights.
Decisions requested: approve token-lifetime change; fund two more exercises.
```

Each line comes from a lab output in this module, which is the point: board reporting should be the *summary of measured things*, not a separate story. Writing tips are in [module 12, lesson 01](../12-soft-skills/01-communication-and-executive-summaries.md).

> **From DBA to security**
> You have done this with capacity and availability reporting: "uptime 99.95%, two P1 incidents, root causes fixed, storage growth needs budget by Q2." Same structure, same discipline: measured facts, trend, one decision requested.

---

## 3. From DBA to security

| DBA reporting | Board cyber reporting |
|---|---|
| Uptime and RTO tested | Time to contain and recovery tested |
| Backup restore test results | Exercise results with real clocks |
| Patch compliance per quarter | Internet-facing KEV exposure trend |
| Capacity request with a date | Decision requested with a date |

---

## 4. Hands-on

1. Run the demo and the tests:

   ```bash
   .venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/demo.py
   .venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider
   ```

2. Write your own one-page update (section 2.4) using the numbers you get after one "break it yourself" change from lessons 03 or 04.
3. For each of the five themes in 2.1, write one question a director might ask and the evidence you would bring.
4. Pick three metrics from 2.2 and write, for each: definition, data source, owner, target.

---

## 5. Practice platforms

- Read your employer's public annual report or a peer's: find the cybersecurity governance section and note which metrics, if any, are disclosed.
- The NACD and ISA publish director handbooks on cyber-risk oversight; read the summary pages to learn the language directors use.

---

## 6. Three realistic scenarios

1. **A director asks: "Are we safe from AI hackers?"** *Response:* do not say yes or no. Give the top scenario, the measured time to contain, the main gap and the decision you need.
2. **The board wants "AI-powered security".** *Response:* explain the staged approach (lesson 04), the current stage, and what evidence would justify the next stage.
3. **A peer company suffers a deepfake payment fraud.** *Response:* the board asks if it could happen here. Bring the finance payment controls (call-back, dual approval) and the result of a test of them.

---

## 7. Common mistakes

- Reporting activity ("we blocked 2 million emails") instead of outcomes and readiness.
- Metrics without targets or owners.
- Treating "AI risk" as only the company's own AI systems, and forgetting attackers using AI (or the reverse).
- Over-promising defensive AI.
- Asking the board for nothing. Every update should state whether a decision is needed.

---

## 8. Interview questions

<details><summary><b>Q1. What should a board know about AI-driven cyber threats?</b></summary>How AI changes the company's exposure in two or three concrete scenarios, whether the company can contain and recover at that speed (with evidence), how AI is used in the security function and under what limits, and which decisions or funding are needed.</details>

<details><summary><b>Q2. Which metric best shows readiness for AI-speed attacks?</b></summary>Median time from first alert to verified containment, by severity, measured in real incidents and exercises. Pair it with revocation coverage so "contained" is proven.</details>

<details><summary><b>Q3. What is revocation coverage?</b></summary>The share of credentials an attacker held that are proven unusable after the response, by replay or log checks, across all trust paths. It catches "password reset only" responses.</details>

<details><summary><b>Q4. How would you report AI use in the SOC to the board?</b></summary>By workflow: what it does, its stage (shadow, recommend, bounded execution), its limits, its measured quality on our cases, who owns it and how it can be stopped.</details>

<details><summary><b>Q5. How is board oversight of AI-driven cyber risk different from AI governance?</b></summary>AI governance covers the company's own AI systems: strategy, risk appetite, inventory, approval. AI-driven cyber risk covers attackers using AI and AI inside the security function. They overlap in data, identity and vendor risk, and should be reported together.</details>

<details><summary><b>Q6. What makes a good board metric?</b></summary>A clear definition, a reliable source, an owner, a target and a trend, and a link to a decision.</details>

---

## 9. Checklist

- [ ] I can name the five themes and the evidence for each.
- [ ] I can define three metrics with source, owner and target.
- [ ] I wrote a one-page board update from my lab results.
- [ ] I know where AI governance board duties are covered (07-ai-governance/02, section 2.4b).

---

## 10. References

- NACD and Internet Security Alliance, *Director's Handbook on Cyber-Risk Oversight* and its AI in Cybersecurity supplement: https://www.nacdonline.org/
- NIST CSF 2.0, Govern function: https://www.nist.gov/cyberframework
- SEC cybersecurity disclosure rules (2023): https://www.sec.gov/ (verify current guidance)
- EU NIS2 Directive (Directive (EU) 2022/2555): https://eur-lex.europa.eu/
- **Further reading from your library:** *AI in Cybersecurity*, special supplement to the NACD–ISA *Director's Handbook on Cyber-Risk Oversight* (sections 3.1, 3.3 and the boardroom questions in section 4); *Enterprise Defense Against AI-Driven Cyberattacks: A CIO and CISO Action Guide* (TedShark Labs), sections "Ownership and readiness measures" and "The questions to take into the next review".
