# 01. GenAI for the SOC: what it is good at, where it fails, and who decides

> **Module:** 15 · AI for Security Operations · **Week:** 18 · **Time:** ~4 hours
> **You will:** explain to a security audience what an LLM can and cannot do for SOC work, size a task against tokens and context, decide which data may go into which AI tool, and mark the points where a human must validate.
> **Certification map:** SC-200 (Microsoft Security Copilot and Sentinel); CySA+ (security operations, automation); NIST CSF 2.0 GV (Govern) and DE (Detect); India DPDP Act 2023 and CERT-In Directions (data handling).
> **Lab:** [`lab/`](lab/) (run `demo.py` once to see all four parts; each later lesson goes deep on one).

---

## In one minute

- An LLM is a **fast, fluent reader and writer**. It is not a source of truth, a calculator, or an accountable decision-maker.
- Good SOC uses: summarising long text, explaining command lines, drafting queries and rules, extracting candidate IOCs, mapping text to ATT&CK candidates, answering from your own playbooks.
- Bad SOC uses: exact IDs and hashes from memory, counting over big logs, knowing your environment, and anything where attacker-written text can steer the output.
- **Data rule:** no secrets, personal data or customer data in consumer chatbots. Use an enterprise tenant with a contract, redact first, and log prompts and outputs.
- **Decision rule:** the model drafts, code validates, a named human decides. Closing alerts, containment, publishing intel and deploying rules are human decisions.

---

## 1. Why it matters in a SOC / cloud-security job

Your SOC has more alerts than people. Vendors now sell "AI copilots" for the SIEM, the EDR and the ticketing tool, and your manager wants to know which parts to trust. You will be asked:

- "Can the AI close the noisy alerts for us?" (Not on its own. See section 2.4.)
- "Can we paste this incident into ChatGPT to write the report?" (Not into a consumer tool. See section 2.3.)
- "Why did the AI say this is T1566.099?" (Because it made it up. See [lesson 03](03-threat-intel-with-ai.md).)

The [IIT Jammu brochure's](#10-references) defensive module frames this as using GenAI across log analysis, triage, hunting, intel and response, *and knowing where humans must validate*. This module builds that skill with labs you can run offline.

> **From DBA to security**
> An LLM is like a very fast junior DBA who has read every Oracle manual but has never seen your database. It writes a plausible query in seconds. You still check the table names, run it on test first, and never let it run `DROP` in production without a change ticket.

---

## 2. Understand it

![GenAI in the SOC workflow](../../images/cyb-15-ai-soc-workflow.svg)

*Read the picture left to right: untrusted inputs, AI drafts, code checks, human decides. Every lab in this module follows it.*

### 2.1 What LLMs are good and bad at in security work

| Task | Fit | Why | Guard you need |
|---|---|---|---|
| Summarise a long phishing email, ticket thread or log excerpt | Good | Reading and compressing text is the core skill | Treat the input as untrusted (injection), keep the source attached |
| Explain an unfamiliar command line or script | Good | Pattern knowledge from public docs | Decode or run anything in a sandbox, never on the host |
| Draft KQL, SPL, Sigma, YARA from a description | Good first draft | Knows syntax and common patterns | Schema check + labelled-data test ([lesson 04](04-detection-engineering-with-ai.md)) |
| Extract candidate IOCs from messy text | Useful | Finds things a regex misses | Deterministic extraction and validation ([lesson 03](03-threat-intel-with-ai.md)) |
| Map an incident to ATT&CK | Useful | Knows the vocabulary | Validate IDs against the official data, require evidence |
| Answer "what does our playbook say?" | Good with RAG | Retrieval gives it your text | Citations, refuse when no source ([lesson 05](05-soc-copilot-and-threat-hunting.md)) |
| Recall exact technique IDs, CVE IDs, hashes from memory | **Bad** | Generates plausible strings, not facts | Look up, never trust recall |
| Count or aggregate over thousands of events | **Bad** | Not a database | Let the SIEM count; give the model the result |
| Know your network, owners, change windows | **Bad** | It has never seen them | Feed context explicitly (CMDB, asset criticality) |
| Ignore instructions hidden in data | **Bad** | It reads instructions and data as one stream | Architecture: data stays data, outputs validated |
| Make the final call (close, contain, notify a regulator) | **Not its job** | No accountability, no full context | Named human approver |

### 2.2 Tokens, context windows and RAG for a security team

You learned how an LLM works in [AI fundamentals lesson 01](../../01-ai-security-fundamentals/01-ai-ml-llm-basics-for-security.md) and [01b](../../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md). Here is what matters at a SOC desk:

| Concept | SOC consequence |
|---|---|
| **Tokens** (roughly word pieces) | Base64 blobs, hashes and IPs eat many tokens. Cost and limits are per token. |
| **Context window** | You cannot paste a day of firewall logs. Filter with the SIEM first, then give the model the 200 lines that matter. |
| **Long context is not perfect recall** | Facts in the middle of a huge paste get missed. Shorter, focused input beats "everything". |
| **Non-determinism / temperature** | The same alert can get two different summaries. Use low temperature for triage, and log every prompt and output for the case file. |
| **Knowledge cutoff** | The model may not know last week's campaign. Give it the advisory text (RAG), do not ask it to remember. |
| **Embeddings and RAG** | Search your playbooks, wiki and past cases, then answer from what was found. Retrieval quality and access control matter more than the model ([RAG security](../../03-rag-security/README.md)). |
| **Tool calling / agents** | The moment a model can *act* (isolate, block, close), its errors and injections become actions. Keep tools read-only until [module 14's staged path](../14-defending-against-ai-driven-attacks/04-containment-and-recovery-at-ai-speed.md#25-defensive-ai-inside-a-bounded-workflow) says otherwise. |

### 2.3 Data handling: what may go into which AI tool

The fastest way to create an incident is to paste one into the wrong chatbot.

| Data class (example) | Consumer chatbot (personal account) | Enterprise AI tenant (contract, no training on your data, retention set) | Self-hosted model inside your network |
|---|---|---|---|
| Public (published advisory, ATT&CK page) | OK | OK | OK |
| Internal (playbook text, sanitised alert) | No | OK | OK |
| Confidential (incident timeline, hostnames, internal IPs) | No | OK if approved and logged | OK |
| Restricted (credentials, keys, customer personal data, health or financial records) | **Never** | Only after redaction, or not at all | Only with access control and logging |

Rules that hold everywhere:

- **Never paste secrets** (passwords, API keys, tokens, private keys, session cookies). Rotate anything that was pasted by mistake, and treat it as an incident.
- **Redact or pseudonymise personal data first.** India's DPDP Act 2023 and the DPDP Rules (notified November 2025, phased in to about May 2027; verify current dates) apply to personal data you process, including in AI tools. See [privacy, GDPR and India DPDP](../../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md).
- **Enterprise tenancy is a contract, not a feeling.** Check: no training on your prompts, data residency, retention period, who at the vendor can see data, audit logs, and the data processing agreement.
- **The AI tool is now part of your logging scope.** CERT-In Directions (28 April 2022) require ICT logs to be kept for 180 days within India and specified incidents to be reported within 6 hours; your prompts and outputs about an incident are evidence. Verify the current text at cert-in.org.in.
- **Public sandboxes are public.** Do not upload internal files to public multi-engine scanners ([module 05, lesson 04](../05-soc-fundamentals/04-threat-intelligence-basics.md#25-do-not-leak-data-to-public-sandboxes)).

### 2.4 Where humans must validate

| Decision | Why a human | What AI may do before it |
|---|---|---|
| Close an alert as false positive | Closing hides a possible attack; someone must own it | Suggest "likely benign" with evidence |
| Containment that disrupts (isolate, disable, block, purge) | Business impact, legal exposure | Prepare the exact action and target for approval |
| Publish a threat brief or share IOCs outside the team | Wrong attribution or bad IOCs cause harm | Draft, with every claim tied to evidence |
| Deploy a detection to production | Over-broad rules flood the SOC; broken ones hide attacks | Draft, test, convert; human peer review |
| Regulatory notification (CERT-In 6 h, DPDP Board, RBI/SEBI/IRDAI) | Legal duty, named officer | Draft the timeline and facts |
| Attribution to a named actor | High-stakes, usually low confidence | List observed TTPs only |

Watch for **automation bias**: people approve whatever the tool suggests. Counter it by showing evidence next to each suggestion, sampling approved items for review, and tracking how often analysts disagree with the AI.

### 2.5 Measuring an AI assistant in the SOC

| Metric | How to measure | Good sign |
|---|---|---|
| Analyst agreement | % of AI severities/verdicts the analyst keeps | High, but not 100% (100% can mean rubber-stamping) |
| Hallucination rate | Run a gold set of past cases; count invented IDs, IOCs, facts | Falling, and caught by validators when it happens |
| Injection resistance | Replay alerts with injected text; does triage change? | Never changes (lab test `test_hardened_triage_is_not_changed_by_the_injection`) |
| Citation rate | % of copilot answers with valid citations | Near 100%; "no source" answers are allowed |
| Time saved | Median time to triage before vs after, same alert types | Lower, with the same miss rate |
| Cost | Tokens per alert x price | Inside budget at peak volume |

---

## 3. From DBA to security

| DBA practice | SOC + AI practice |
|---|---|
| Do not run a query from a forum in production | Do not deploy an AI-written rule without a test |
| Check the data dictionary before trusting a column name | Check the log schema before trusting a field name |
| Mask production data before copying to dev | Redact before sending data to an AI tool |
| `EXPLAIN PLAN` before you run it | Precision and recall on labelled logs before you enable it |
| Audit trail of who ran what | Log every prompt, output and approval in the case |

---

## 4. Hands-on

```bash
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/demo.py
```

Look at the first lines of part (a). Real output:

```text
=== (a) SECTOR THREAT BRIEF: sector=bfsi ===

model draft: 12 mappings, self-reported confidence 'high'
validator rejected:
  REJECT T1566.099  'Spearphishing via QR Code': unknown technique ID (not in catalog)
  REJECT T1078      'Drive-by Compromise': name mismatch: catalog says 'Valid Accounts'
  REJECT T1027      'Obfuscated Files or Information': evidence not found: BFSI-99-999
```

Three of twelve "facts" were wrong, and the model said it was highly confident. That is the whole module in three lines.

**Exercise: write your SOC's one-page AI usage rule.** Use these headings: approved tools and tenancy; data classes allowed per tool (copy the table in 2.3); what the AI may do alone, what it may suggest, what is human-only (copy 2.4); logging and retention; how to report a mistake (pasted secret, wrong closure). Keep it to one page.

---

## 5. Practice platforms

- TryHackMe **SOC Level 1**: after each room, ask an enterprise AI tool (or a local model with `AISEC_LLM_BACKEND=ollama`) to summarise your notes, then check every fact it wrote.
- Microsoft Learn: SC-200 learning path modules on **Microsoft Security Copilot** (check the current exam outline).
- Your own lab only: run a local model with Ollama so no data leaves your machine.

---

## 6. Three realistic scenarios

1. **An analyst pasted a full incident export, including a service-account password, into a public chatbot.** *Response:* rotate the credential now, record it as a security incident, check the tool's data controls, and remind the team of the data table. Fix the process: give them an approved enterprise tool.
2. **The AI copilot closed 300 "duplicate" alerts overnight.** *Response:* reopen and sample them. Closing is a human decision; the copilot's permission to close is removed and replaced by "suggest closure with evidence".
3. **A manager wants the AI to send the CERT-In report directly.** *Response:* the AI can draft the timeline from the case; the named officer reviews and submits within the 6-hour window. Practise the drafting step in a tabletop.

---

## 7. Common mistakes

- Asking the model for facts it cannot know (your hostnames, today's IOCs, exact technique IDs) instead of giving it the data.
- Pasting secrets or personal data into consumer tools.
- Treating the model's stated confidence as evidence.
- Letting the summariser also decide, so attacker text in the alert steers the decision.
- No logs of prompts and outputs, so nobody can review a bad decision later.
- Measuring only speed, not misses.

---

## 8. Interview questions

<details><summary><b>Q1. Where does an LLM help a SOC most, and where should it not be used?</b></summary>Most help: reading and writing (summaries, command-line explanations, query and rule drafts, report drafts, answering from playbooks with citations). Not alone: exact IDs and hashes from memory, counting over large data, and final decisions such as closing alerts, containment or regulatory notification.</details>

<details><summary><b>Q2. How do you explain a context window to a SOC manager?</b></summary>It is the model's working memory for one request, measured in tokens. A day of logs does not fit, and very long inputs get partly ignored. So the SIEM filters and counts first, and the model gets a small, focused slice.</details>

<details><summary><b>Q3. What data would you never put into an AI tool?</b></summary>Secrets of any kind in any tool, and restricted data (customer personal data, health or financial records) in anything other than an approved, contracted, logged environment after redaction. Consumer chatbots get public data only.</details>

<details><summary><b>Q4. What is enterprise tenancy and what do you check?</b></summary>A contracted service where your data is isolated and not used for training. Check training use, retention, residency, vendor access, audit logs and the data processing agreement, and whether it meets DPDP and sector rules.</details>

<details><summary><b>Q5. Name four decisions that must stay with a human.</b></summary>Closing an alert as benign, disruptive containment, publishing intel or IOCs externally, deploying a detection rule. Regulatory notification and attribution too.</details>

<details><summary><b>Q6. How would you measure whether an AI triage assistant is helping?</b></summary>Analyst agreement rate, hallucination rate on a gold set of past cases, injection test results, citation rate, time to triage, and the miss rate on known-bad cases. Speed without misses tracked is not a measure.</details>

<details><summary><b>Q7. What is automation bias and how do you reduce it?</b></summary>People accept tool output without checking. Show the evidence next to every suggestion, sample approved items for review, and track disagreement. If analysts never disagree, investigate.</details>

---

## 9. Checklist

- [ ] I can fill the good/bad task table from memory for five SOC tasks.
- [ ] I can say which data class may go into which AI tool, and why.
- [ ] I can list four human-only decisions.
- [ ] I ran `demo.py` and can explain the three rejected claims.
- [ ] I wrote a one-page AI usage rule for a SOC.

---

## 10. References

- IIT Jammu (I3C), PG Certificate in Cybersecurity and Generative AI, programme brochure, modules 1 and 5 (topic orientation only; check the current brochure).
- NIST CSF 2.0: https://www.nist.gov/cyberframework
- CERT-In Directions under section 70B(6) of the IT Act, 28 April 2022: https://www.cert-in.org.in (verify current text and FAQs)
- Digital Personal Data Protection Act 2023 and DPDP Rules 2025: https://www.meity.gov.in (verify current text and phase-in dates)
- UK NCSC, CISA and partners, *Guidelines for Secure AI System Development* (November 2023): https://www.ncsc.gov.uk/collection/guidelines-secure-ai-system-development
- OWASP Top 10 for LLM Applications: https://genai.owasp.org/ (this repo uses the 2026 list; see [2023 vs 2026](../../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md))
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos, Pearson, 2025), chapters 16 (privacy) and 17 (AI governance). Note when reading: the book's US policy references include Executive Order 14110, which was revoked on 20 January 2025, and it uses the 2023 OWASP LLM Top 10 names.
