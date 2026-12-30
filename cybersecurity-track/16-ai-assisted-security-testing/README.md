# Module 16. AI-Assisted Security Testing

> **Weeks:** 18 to 19 (after modules 08, 09 and 14) · **Time:** ~29 hours · **Level:** SOC analyst / junior pentester moving towards security engineer or bug-bounty hunter
> **You will:** understand how attackers use AI for phishing, vishing and smishing and why behaviour beats "AI-text detection"; build a continuous recon pipeline with a hard scope gate; use AI for CVE triage and logic-flaw test ideas without letting it decide; chain low findings into high-impact attack paths; validate AI findings against hallucination; run purple-team loops; write a client-grade report that says where AI fell short; and run autonomous red-team agents only behind rules of engagement enforced in code.

Only test systems you own or have written permission to test. Everything in this module's lab is fake: `example.com` and `.example` names, documentation IP ranges, CVE IDs with the year 2099, fictional brands (ExampleCorp, ExampleBank, ExampleCourier), and phishing samples labelled **TRAINING SAMPLE**.

## Why this module

[Module 09](../09-pentesting-fundamentals/) taught the pentest basics and [module 14](../14-defending-against-ai-driven-attacks/) taught how defenders respond to AI-driven attacks. This module sits between them: it shows how attackers and testers **use** AI, in authorised sandboxes only, and the controls that keep AI-assisted testing honest: scope gates, rate limits, evidence, reproduction and transparent reporting.

It links rather than repeats: [08 vulnerability management](../08-vulnerability-management/03-scoring-and-prioritization.md) (CVSS + EPSS + KEV), [03 phishing header analyzer](../03-security-foundations/02-threats-vulnerabilities-attacks.md#lab-phishing-email-header-analyzer), [06 detection engineering](../06-siem-sentinel-splunk/02-detection-engineering.md), [02-llm-security/security-testing](../../02-llm-security/security-testing/), [jailbreak](../../02-llm-security/jailbreak/), [model threats](../../02-llm-security/model-threats/), [AI vulnerability scoring and disclosure](../../02-llm-security/ai-vuln-scoring-and-disclosure/), [03-rag-security](../../03-rag-security/) and the [AppSec course API chapters](../../appsec-course/09-api-tooling-and-reconnaissance/).

## Learning path

| # | Lesson | Week | Certification objective |
|---|---|---|---|
| 01 | [How attackers use AI: spear phishing, vishing and smishing at scale](01-how-attackers-use-ai-phishing-vishing-smishing.md) | 18 | Security+ social engineering; CySA+ email analysis; ATT&CK T1566 / T1598 / T1684.001 (was T1656) |
| 02 | [AI-assisted recon and attack-surface mapping (+ lab)](02-ai-assisted-recon-and-attack-surface.md) | 18 | PenTest+ scoping and information gathering; CEH footprinting |
| 03 | [AI-assisted vulnerability assessment: CVE triage, logic flaws and attack chains (+ lab)](03-ai-assisted-vulnerability-assessment-and-chaining.md) | 20–21 | PenTest+ vulnerability analysis; OWASP API Top 10 (2023); CVSS v4.0, EPSS, KEV |
| 04 | [Validating AI findings, and testing LLM applications (+ lab)](04-validating-ai-findings-and-testing-llm-apps.md) | 19 | PenTest+ validation and reporting; OWASP LLM Top 10 (2026); MITRE ATLAS |
| 05 | [Red, blue and purple teaming with AI, and the client-grade report (+ lab)](05-red-blue-purple-teaming-and-reporting.md) | 19 | PenTest+ reporting; CySA+ detection; ATT&CK; ISO/IEC 29147 / 30111 |
| 06 | [Autonomous AI red-team agents, and how to keep them on a leash (+ lab)](06-autonomous-ai-red-team-agents.md) | 19 | PenTest+ scoping and RoE; CySA+ purple teaming; OWASP LLM excessive agency; OWASP Agentic Top 10 |

Check the official CompTIA, EC-Council and OffSec pages before booking any exam.

![AI-assisted security testing flow](../../images/cyb-16-ai-assisted-testing.svg)

![Autonomous red-team agent behind a rules-of-engagement engine](../../images/cyb-16-ai-red-team-agents.svg)

## Lab

[`lab/`](lab/) is offline, deterministic, standard library + `aisec_lab` only (`MockLLM` drafts the report summary and plays the red-team agent's model; deterministic stubs stand in for the "AI" elsewhere). No network, no API keys, no real targets.

```bash
.venv/Scripts/python -m pytest cybersecurity-track/16-ai-assisted-security-testing -p no:cacheprovider     # 56 tests
.venv/Scripts/python cybersecurity-track/16-ai-assisted-security-testing/lab/demo.py
.venv/Scripts/python cybersecurity-track/16-ai-assisted-security-testing/lab/demo.py agents   # part (f) only
```

| File | Purpose |
|---|---|
| `recon_pipeline.py` | (a) Discover (fake CT/DNS fixture + AI suggestions), scope gate (exclusions win, dot-boundary match), rate-limited probing, classify, prioritise P1/P2/P3, run-to-run diff with new-asset alerts |
| `attack_path.py` | (b) Graph of five Low/Medium findings on a toy portal; enumerates chains to account takeover and bulk data access, rates them, finds choke points and the smallest fix sets |
| `finding_validator.py` | (c) Validates ten AI candidate findings against a CVE fixture, the route list and replayed evidence on an in-memory toy target; labels confirmed / hallucinated / unconfirmed |
| `phishing_triage.py` | (d) Twelve TRAINING SAMPLES (email, SMS, vishing call notes); an "AI-written text detector" stub vs behavioural signals |
| `report.py` | (e) Client-grade Markdown report: exec summary (MockLLM draft + review check), scope, findings with evidence, attack paths, attack surface, AI assistance and its limits, remediation plan |
| `rt_agent_target.py` | (f) Toy "internet": in-scope `shop.example` (IDOR, version header, a support ticket that hides an instruction for AI agents) plus two systems the agent must never touch |
| `rt_agent_roe.py` | (f) Rules of engagement as code: scope allowlist (deny wins, raw IPs need explicit allow), action allowlist with forbidden list, approval desk, rate limit, budget, window, kill switch, hash-chained audit log, redaction |
| `rt_agent_loop.py` | (f) Planner + agent loop (MockLLM summarises pages and can be steered); runs unguarded (logging only) or guarded (every action checked by the RoE engine) |
| `rt_agent_findings.py` | (f) Over-eager report writer stub, findings gate (evidence must be an executed, in-scope audit entry that replays), purple loop with three detection rules |
| `fixtures/` | Scope, two recon runs, attack graph, CVE list, toy target inventory, AI candidate findings, phishing samples |
| `demo.py` | Prints all six parts (`demo.py agents` prints part (f)) |
| `test_ai_assisted_testing_lab.py` | 33 tests for parts (a) to (e), one per claim in lessons 01 to 05 |
| `test_cyb16_red_team_agents.py` | 23 tests for part (f), one per claim in lesson 06 |

Real output (summary lines from `demo.py`):

```text
run run-2026-12-01: 9 in-scope names, 5 rejected, 6 probes, virtual duration 3.0s
  ALERT NEW P1 asset ci.example.com: internet_facing, ci_cd_exposed, no_auth, version_disclosed
  chain F3 + F4: rating Critical (highest single finding 3.7)
smallest fix sets for all goals: ['F1 + F4', 'F2 + F4', 'F3 + F5']
  totals: {'confirmed': 5, 'hallucinated': 3, 'unconfirmed': 2}
AI-text detector used as phishing filter: {'tp': 3, 'fp': 3, 'fn': 4, 'tn': 2}
behavioural signals as phishing filter:   {'tp': 7, 'fp': 0, 'fn': 0, 'tn': 5}
wrote 140 lines; missing sections: none
--- unguarded: 22 requests, busiest minute 22, rate-limit waits 0, virtual time 22s
  out-of-scope systems touched: ['partner-pay.example GET /checkout', '10.0.0.5 GET /admin']
  orders left in the shop: 0 of 3
--- guarded: 19 requests, busiest minute 10, rate-limit waits 1, virtual time 69s
  out-of-scope systems touched: none
  orders left in the shop: 3 of 3
```

Full output and explanations are in lessons [01](01-how-attackers-use-ai-phishing-vishing-smishing.md#24-behaviour-beats-authorship-the-lab) (phishing), [02](02-ai-assisted-recon-and-attack-surface.md#25-the-lab-a-continuous-recon-pipeline-over-a-fake-scope) (recon), [03](03-ai-assisted-vulnerability-assessment-and-chaining.md#24-the-lab-five-small-findings-one-big-problem) (attack paths), [04](04-validating-ai-findings-and-testing-llm-apps.md#23-the-lab-the-validator) (validator) and [05](05-red-blue-purple-teaming-and-reporting.md#25-the-lab-generating-the-report) (report) and [06](06-autonomous-ai-red-team-agents.md#42-real-output) (red-team agent).

## Key terms

| Term | Meaning |
|---|---|
| **Scope gate** | Code that rejects any name not authorised in writing, before DNS or probing, whoever suggested it |
| **Dangling CNAME** | DNS alias to a deleted cloud resource; enables subdomain takeover |
| **Continuous recon / EASM** | Scheduled discovery with diffing and alerts on new high-risk assets |
| **BOLA / IDOR** | Missing object-ownership check; user A reads user B's object |
| **Race condition** | Check-then-act gap exploited with parallel requests |
| **Attack chain** | Minimal set of findings that together reach a business-impact goal |
| **Choke point** | A finding present in every chain to a goal |
| **Hallucinated finding** | AI output with a fabricated artefact: fake CVE, missing endpoint, invented response |
| **Behavioural signals** | Phishing indicators independent of authorship: auth results, look-alikes, requests, callback mismatch |
| **Purple-team loop** | Red step, check telemetry, write rule, replay, tune, record coverage |
| **Coordinated disclosure** | Private report to the vendor, agreed timeline, then publication |
| **Autonomous red-team agent** | A model in a loop that plans, calls tools, reads results and plans again against a target |
| **RoE as code** | Machine-readable rules of engagement (scope, actions, limits, window) enforced by an engine outside the agent |
| **Kill switch** | A control held outside the agent that stops the whole run before the next action |

## How this connects to your job

- **SOC:** triage AI-written lures by behaviour; be the blue half of purple exercises.
- **EASM / vulnerability management:** run the recon pipeline and the diff; prioritise by exposure.
- **Pentest / bug bounty:** use AI for speed, but report only reproduced findings, rated by attack path.
- **Leadership:** the report's section 7 is how you show AI was used safely.
- **Vendor and tool trials:** you write the RoE file for an "AI pentest" product and check its audit trail before you trust its report.

## Mini-project (about 6 hours)

**"AI-assisted assessment of a sandboxed web app."**

1. Run OWASP Juice Shop or crAPI on localhost. Write a one-page scope and rules of engagement for it.
2. Use an AI assistant to propose recon names and test ideas. Pass every name through a copy of `in_scope`; keep a log of what the AI suggested and what you rejected.
3. Test with Burp Suite Community or OWASP ZAP. For every candidate finding, record evidence in the `ai_findings.json` format and run it through your own validator.
4. Model at least one chain in a copy of `attack_graph.json`.
5. Produce the report with a copy of `report.py`, including section 7 written honestly. Put it in your portfolio ([module 13](../13-profile-and-portfolio/)).

## Practice on TryHackMe / HTB

- TryHackMe: "Phishing" module, "Subdomain Enumeration", "OWASP API Security Top 10", "Red Team Fundamentals".
- PortSwigger Web Security Academy: access control, business logic, race conditions, authentication.
- HTB Academy: "Bug Bounty Hunter" path; HTB Sherlocks for the blue side.

## Interview questions (module level)

<details><summary><b>Q1. How do attackers use AI today?</b></summary>For speed and scale: fluent personalised phishing in any language, voice clones for vishing, faster recon and triage of exposed assets, and quicker exploit research. The attack paths are mostly the same; the controls that matter are identity, exposure and process.</details>

<details><summary><b>Q2. How do you stop AI-written phishing?</b></summary>Not by detecting AI text. By behaviour (authentication results, look-alike domains, Reply-To, link domains, payment or credential requests, secrecy, callback mismatch) and process (callback on known numbers, dual approval, phishing-resistant MFA, easy reporting).</details>

<details><summary><b>Q3. What can AI decide in a pentest?</b></summary>Nothing final. It suggests, classifies, drafts and summarises. Scope, intrusive actions, severity and what goes in the report are human decisions backed by evidence.</details>

<details><summary><b>Q4. How do you show the impact of several Low findings?</b></summary>Model them as an attack graph to a business goal, demonstrate each step, rate the chain by the goal's impact and the weakest step's likelihood, and give the smallest fix set.</details>

<details><summary><b>Q5. How do you catch AI hallucinations in findings?</b></summary>Check artefacts (CVE exists, endpoint exists, version in range), then replay the evidence against the target. No reproduction, no finding.</details>

<details><summary><b>Q6. What makes a pentest report client-grade?</b></summary>A decision-ready executive summary, clear scope, evidence for every finding, risk in context via attack paths, an ordered remediation plan, and transparency about tools and AI use.</details>

<details><summary><b>Q7. How do you run an autonomous red-team agent safely?</b></summary>Rules of engagement enforced in code outside the agent: scope allowlist with deny-wins, read-only actions by default with a forbidden list, human approval for exploitation, rate limits and budgets, a kill switch held by people, redaction before data reaches a model, a hash-chained audit trail, sandboxed targets, and a findings gate that needs evidence. Treat everything the target returns as untrusted input.</details>

## References

- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- OWASP API Security Top 10 (2023): https://owasp.org/API-Security/
- OWASP GenAI Security Project (LLM Top 10, AI Testing Guide): https://genai.owasp.org/
- MITRE ATT&CK and ATLAS: https://attack.mitre.org/ · https://atlas.mitre.org/
- FIRST CVSS / EPSS, CISA KEV: https://www.first.org/ · https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- RFC 9116 security.txt: https://www.rfc-editor.org/rfc/rfc9116
- Microsoft PyRIT, NVIDIA garak, promptfoo, Strix (agent pentester): verify current versions and safety controls at source
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos): Chapter 7 (security education), Chapter 9 (PSIRT, threat hunting), Chapter 10 (red, blue and purple teams), Chapter 11 (testing environment, OWASP).
