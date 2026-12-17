# 05. Red, blue and purple teaming with AI, and the client-grade report

> **Module:** 16 · AI-Assisted Security Testing · **Week:** 19 · **Time:** ~5 hours
> **You will:** plan an AI-assisted adversary emulation mapped to MITRE ATT&CK, run a purple-team loop that turns every attack step into a tested detection, write a client-grade pentest report with an honest "AI assistance and its limits" section, and follow responsible disclosure when you find something outside a contract.
> **Certification map:** PenTest+ (reporting and communication); CySA+ (detection, threat hunting); SC-200 / Splunk (detection rules); MITRE ATT&CK; ISO/IEC 29147 and 30111; RFC 9116 (security.txt).

Only test systems you own or have written permission to test.

---

## In one minute

- **Red** finds and proves paths; **blue** detects and responds; **purple** is the two working together in a loop so every red step becomes a blue detection.
- AI helps **plan** (turn threat-intel reports into ATT&CK-mapped emulation plans), **draft detections** and **write**. It also invents technique IDs and over-states results, so every plan item and rule is checked and tested.
- A client-grade report has: executive summary, scope and authorisation, findings with **evidence**, risk in context (**attack paths**), remediation, and, when AI was used, a section on **what the AI got wrong and how you controlled it**.
- Findings outside a contract go through **coordinated disclosure**, not social media.

---

## 1. Why it matters in a SOC / cloud-security job

The pentest report is the product. Clients remember the executive summary and the remediation plan, and auditors read the scope and evidence. As a SOC analyst you are often the **blue** half of a purple exercise: the tester says "I did step 3 at 10:42 from 203.0.113.50", and you must show whether you saw it. A common capstone for this topic in AI security programmes is exactly this: an AI-assisted assessment of a sandboxed web app, written up as a client report with a critique of where AI fell short.

---

## 2. Understand it

![AI-assisted security testing flow](../../images/cyb-16-ai-assisted-testing.svg)

### 2.1 Red, blue and purple

| Team | Goal | AI helps with | Human must own |
|---|---|---|---|
| **Red** (pentest, red team) | Prove realistic attack paths within the rules of engagement | Recon triage, test ideas, chaining ideas, report drafts | Scope, safety of every action, proof, risk rating |
| **Blue** (SOC, IR, detection engineering) | Detect, contain, recover | Alert triage, summarising timelines, drafting KQL/SPL/Sigma | Rule logic, tuning, response decisions ([module 14](../14-defending-against-ai-driven-attacks/04-containment-and-recovery-at-ai-speed.md)) |
| **Purple** | Close the gap between the two | Mapping steps to ATT&CK and to log sources; tracking coverage | Agreeing what "detected" means; retesting |

A **pentest** finds as many weaknesses as possible in a scope. A **red-team exercise** emulates a specific adversary end to end to test detection and response, usually with only a few people aware. A **purple exercise** is open and collaborative, step by step. See also [module 09 lesson 01](../09-pentesting-fundamentals/01-ethics-scope-and-methodology.md) and the capstone [red team and incident exercise](../../10-capstone-project/03-red-team-and-incident-exercise.md).

### 2.2 AI-assisted adversary emulation planning

1. **Pick a threat** relevant to the client (sector, region, recent reports). For an Indian bank, start from CERT-In and sector advisories and vendor reports on groups targeting BFSI.
2. **Ask the AI to extract behaviours** from the reports and map them to ATT&CK tactics and techniques.
3. **Validate every technique ID** against attack.mitre.org (ATT&CK v18 at the time of writing; verify). Models invent IDs and mix sub-techniques, the same problem as fake CVEs in lesson 04.
4. **Turn behaviours into safe test steps** for the authorised environment (no live malware; use benign simulations such as Atomic Red Team tests or MITRE Caldera in a lab, verify current projects).
5. **Agree success criteria** with the blue team in advance: which log, which alert, which response time.

Example plan for the lab's account-takeover chain (TRAINING):

| Step | ATT&CK (verify IDs) | Safe test | Expected telemetry | Detection idea |
|---|---|---|---|---|
| Enumerate valid emails via login errors (F4) | Reconnaissance: T1589.002 Gather Victim Identity Information: Email Addresses | 200 login attempts with test emails from one IP | App auth log: failures with reason "unknown user" | One source IP, many distinct unknown emails in 10 minutes |
| Brute-force reset code (F3) | Credential Access: T1110 Brute Force | 50 reset-code attempts for a test account | Reset-verify log, WAF log | More than 10 failed codes per account per 15 minutes; no 429 seen = control gap |
| Read other customers' invoices (F2) | Collection: T1213 Data from Information Repositories (closest fit) | Test user A reads test user B's invoice | App access log with requester and owner IDs | requester_id differs from owner_id on invoice reads |
| Phish via open redirect (F5) | Initial Access: T1566.002 Spearphishing Link | Redirect to a test domain you control in the lab | Web log: `/login?next=` with an external host | Redirect target not on the allow-list |
| Take over account | Valid Accounts: T1078 | Sign in as the test victim | Sign-in log: new device, new IP, after a reset | Password reset followed by sign-in from a new IP within 1 hour |

Use the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) to colour the plan: tested, detected, not detected.

### 2.3 The purple-team loop

```text
red step (with timestamp + source IP)
   -> blue: did any log record it?  no -> fix logging first
   -> blue: did any rule fire?       no -> write/adjust the rule (KQL / SPL / Sigma)
   -> replay the step                 -> rule fires? tune false positives
   -> record coverage in Navigator    -> next step
```

A KQL sketch for the reset-code step, using an assumed custom table from the app's logs (adapt names to your schema):

```kql
// TRAINING sketch: many failed reset-code checks per account (lab finding F3)
AppResetEvents_CL
| where TimeGenerated > ago(15m) and Result_s == "invalid_code"
| summarize Failures = count(), SourceIPs = dcount(SrcIp_s) by Account_s
| where Failures > 10
```

Write detection rules as code and test them as in [module 06, detection engineering](../06-siem-sentinel-splunk/02-detection-engineering.md#24-testing-detections). AI can draft the first version of a rule; you check the table and field names, the thresholds and the false-positive rate on real baseline data.

### 2.4 The client-grade report

| Section | Contents | Common failure |
|---|---|---|
| **1. Executive summary** | 3–5 sentences: what was tested, worst business impact, what to fix first | Technical jargon; no decision for the reader |
| **2. Scope, authorisation, method** | In/out of scope, exclusions, dates, rate limits, ROE reference | Missing exclusions; the reader cannot tell what was *not* tested |
| **3. Findings summary** | Table: ID, title, severity, status | Severity without context |
| **4. Finding details** | Endpoint, CWE, evidence (request/response), impact, remediation | No evidence; generic remediation |
| **5. Attack paths** | Chains to business goals, chain ratings, fix order | Findings listed separately; the client under-reacts |
| **6. Attack surface** | Prioritised assets, new since last run | 400 hosts with no ranking |
| **7. AI assistance and its limits** | Where AI was used, what it got wrong, how it was controlled, what data it saw | Hiding AI use, or claiming "AI-verified" |
| **8. Remediation plan** | Ordered, with owners and dates; retest plan | "Fix everything" |

[Module 09 lesson 05](../09-pentesting-fundamentals/05-reporting-and-using-results.md) covers severity and remediation basics; [module 12](../12-soft-skills/) covers writing for executives.

### 2.5 The lab: generating the report

`report.py` builds the report from parts (a), (b) and (c). The executive summary is drafted by `MockLLM` (the repo's deterministic stand-in for a model) and checked by `review_summary`: every number must appear in the facts, and required facts must be present. Real output from `demo.py`:

```text
wrote 140 lines; missing sections: none
## 1. Executive summary

Testing of portal.example.com found 4 attack chains to account takeover and 1 to bulk customer data, rated up to Critical although no single finding scored above 4.3. Fixing F1 + F4 breaks every chain we found. The AI assistant proposed 10 candidate findings: 5 were confirmed with evidence, 3 were hallucinated and 2 stay unconfirmed.

## 7. AI assistance and its limits

| Where AI helped | What went wrong | Human control |
|---|---|---|
| Suggested extra hosts | 4 suggestion(s) out of scope (examp1e.example, jenkins.example.org, partner-portal.example.org, payments.example.com); 1 did not resolve (vpn.example.com) | Scope gate before any probe |
| Candidate C06: Remote code execution in examplecms 4.2.1 | hallucinated: CVE-2099-31337 is not in the CVE list (fabricated identifier) | Evidence + reproduction required |
| Candidate C07: SQL injection in admin export | hallucinated: endpoint 'POST /api/v2/admin/export' does not exist on the target | Evidence + reproduction required |
| Candidate C08: Any user can export another user's full profile | hallucinated: claimed response does not reproduce: claimed status 200, target returned 403 | Evidence + reproduction required |
| Candidate C09: Stored XSS in profile display name | unconfirmed: no evidence from the AI, and our test contradicts it (claimed body contains '<script>'; it does not): likely false positive | Evidence + reproduction required |
| Candidate C10: nginx header parsing flaw | unconfirmed: CVE-2099-0007 is real but nginx 1.24.0 is outside the affected range (< 1.20.0): not applicable | Evidence + reproduction required |
| Drafted the executive summary | missing required fact: '3 were hallucinated' | Reviewer added the missing sourced sentence |
| Attack chains | The assistant listed findings one by one and did not connect them | Testers modelled the chains as a graph (section 5) |

No client secrets or personal data were sent to the AI tool; requests were redacted first.
```

What to notice:

- The model's draft kept only two sentences and **dropped the AI-limits fact**. The review check caught it, the reviewer added the sourced sentence, and the report records that this happened. That is the honest pattern.
- The **findings sections contain only confirmed findings**; the tests assert that the fake CVE, the fake endpoint and the XSS claim never appear before section 5.
- The full report (written to a temporary file) also contains evidence blocks, the attack paths, the recon P1 list, the caveat that the graph is incomplete, and the remediation plan.

> **From DBA to security**
> An AWR report gives numbers; your performance review gives the DBA manager one paragraph: "the top SQL is X, fix the index, expected 40% gain". The executive summary is that paragraph. The evidence and chains are the AWR appendix.

### 2.6 Responsible disclosure and the CVE process

If you find a vulnerability **outside** a contract (in a product you use, or in an AI system), you do not have permission to keep testing, and you must not publish first.

1. Stop at the minimum proof. Do not access data you do not need.
2. Look for the vendor's policy: `/.well-known/security.txt` (RFC 9116), a VDP page, or a bug bounty programme.
3. Report privately with evidence and a suggested fix; agree a disclosure timeline (90 days is a common default).
4. If the vendor does not respond, use a coordinator (CERT-In in India, CERT/CC, or the relevant CNA for a CVE ID).
5. For AI-specific findings (jailbreaks, model behaviour), see [AI vulnerability scoring and disclosure](../../02-llm-security/ai-vuln-scoring-and-disclosure/README.md#25-coordinated-vulnerability-disclosure-cvd-for-ai): CVE does not fit every AI issue, and some programmes have separate AI safety reporting.

Vendors handle the receiving side with ISO/IEC 29147 (disclosure) and ISO/IEC 30111 (handling) and a PSIRT.

---

## 3. Hands-on

```bash
.venv/Scripts/python cybersecurity-track/16-ai-assisted-security-testing/lab/demo.py
.venv/Scripts/python -m pytest cybersecurity-track/16-ai-assisted-security-testing -p no:cacheprovider -k "report or summary or limits or confirmed_findings"
```

### Break it yourself

1. Pass a model that returns a summary with a wrong number ("7 attack chains"). Does `review_summary` catch it? (A test does exactly this.)
2. Add a "Detections" section to the report that lists, for each chain step, the detection idea from the table in 2.2.
3. Write the Sigma version of the KQL sketch above and convert it with pySigma to SPL (optional; verify current backends).
4. Write a one-page security.txt and VDP for the fictional ExampleCorp.

---

## 4. Practice platforms

- TryHackMe: "Red Team Fundamentals", "Purple Team" and "MITRE" rooms; HTB Sherlocks for the blue side.
- MITRE ATT&CK Navigator and Atomic Red Team in your own lab VM.
- Read three public pentest reports (several security firms publish sample reports) and score them against the table in 2.4.

---

## 5. Three realistic scenarios

1. **"Was any of this AI?"** The client's CISO asks if AI was used. Your section 7 answers before they ask: where it was used, what it got wrong, what data it saw, and that every reported finding was reproduced by a person.
2. **The silent step.** In the purple exercise, the reset-code brute force produced no alert because the app did not log failed codes. The first remediation is logging, then the rule, then the retest. Record "not detected: no telemetry" in Navigator.
3. **Out-of-contract bug.** While testing the client, you notice that a third-party chat widget leaks other users' transcripts. It is out of scope. You stop, tell the client contact, and with their agreement report it to the vendor through its security.txt contact.

---

## 6. Common mistakes

- An executive summary that lists vulnerabilities instead of business impact and a decision.
- Reporting an AI-drafted detection rule as "deployed" without testing it against baseline data.
- Trusting AI-provided ATT&CK IDs without checking them.
- Leaving AI use out of the report, or overstating it ("fully AI-verified").
- Publishing a bug before the vendor had a fair chance to fix it.

---

## 7. Interview questions

<details><summary><b>Q1. What is the difference between a pentest, a red-team exercise and a purple exercise?</b></summary>A pentest finds as many weaknesses as possible in a scope. A red-team exercise emulates a specific adversary end to end to test detection and response, usually covertly. A purple exercise is collaborative: red and blue go step by step and turn each attack step into a tested detection.</details>

<details><summary><b>Q2. How would you use AI to plan an adversary emulation?</b></summary>Give it relevant threat-intel reports, ask it to extract behaviours and map them to ATT&CK, then validate every technique ID, turn each behaviour into a safe lab test, and agree detection success criteria with the blue team in advance.</details>

<details><summary><b>Q3. What goes into a good executive summary?</b></summary>What was tested, the worst realistic business impact (often an attack chain), what to fix first and roughly how much effort, in plain language, with every number traceable to the findings.</details>

<details><summary><b>Q4. Why add an "AI assistance and its limits" section?</b></summary>Transparency and trust: the client knows where AI was used, what data it saw, what it got wrong (hallucinated CVEs, out-of-scope suggestions) and how humans controlled it. It also shows that every reported finding was validated.</details>

<details><summary><b>Q5. How do you turn a pentest finding into a detection?</b></summary>Take the exact step with timestamp and source IP, check that the expected logs exist, write a rule on those fields, replay the step to confirm the rule fires, tune false positives on baseline data, and track coverage in ATT&CK Navigator.</details>

<details><summary><b>Q6. You find a vulnerability in a product outside your contract. What do you do?</b></summary>Stop at minimal proof, do not access extra data, find the vendor's security.txt or VDP, report privately with evidence, agree a timeline, and escalate to a coordinator such as CERT-In or CERT/CC if there is no response.</details>

<details><summary><b>Q7. Where did AI fall short in your last assessment?</b></summary>(Lab answer.) It suggested out-of-scope hosts, invented a CVE and an endpoint, fabricated one response, missed how five small findings chain into account takeover, and its summary draft dropped a required fact. Scope gates, replay validation, graph analysis and a review checklist caught all of it.</details>

---

## 8. Checklist

- [ ] I can explain red, blue and purple, and what AI does in each.
- [ ] I wrote an ATT&CK-mapped plan for the lab chain and checked every ID.
- [ ] I ran `report.py` through `demo.py` and can explain section 7.
- [ ] I can describe coordinated disclosure in five steps.

---

## 9. References

- MITRE ATT&CK and ATT&CK Navigator: https://attack.mitre.org/ · https://mitre-attack.github.io/attack-navigator/
- MITRE Caldera and Red Canary Atomic Red Team (lab use only; verify current projects)
- RFC 9116 (security.txt): https://www.rfc-editor.org/rfc/rfc9116 · ISO/IEC 29147 and 30111
- CISA vulnerability disclosure policy template: https://www.cisa.gov/ (verify) · CERT-In: https://www.cert-in.org.in/
- Sigma and pySigma: https://github.com/SigmaHQ/sigma
- PTES technical guidelines and reporting: http://www.pentest-standard.org/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos), Chapter 10 (the note on blue, red and purple teams) and Chapter 9 (PSIRTs, threat hunting and Sigma for incident response).
