# Module 15. AI for Security Operations (GenAI as a defender)

> **Weeks:** 18 to 19 (suggested; after modules 05 to 07 and 14) · **Time:** ~35 hours · **Level:** SOC analyst moving towards detection engineer / SOC automation
> **You will:** use LLMs safely at the SOC desk, write prompts for threat intel and incident analysis, build an ATT&CK-mapped sector threat brief and Navigator layer, extract IOCs into a STIX 2.1 bundle, generate and validate Sigma/KQL/SPL/YARA rules, build a SOC copilot and triage bot that attacker-written alert text cannot steer, rank anomalies with an Isolation Forest, robust baselines and peer-group UEBA under an alert budget, grade every claim against an evidence ledger, challenge benign closes, replay closed incidents blind to test an AI agent, build a guarded SOC agent, and automate Wazuh alerts into n8n (signed webhook, careful enrichment, human-approved actions) without letting alert text steer the pipeline.
> **Exam link:** CompTIA Security+ SY0-801 Domain 4 (Security Operations) mentions AI-assisted workflows under automation, and CySA+ CS0-004 Domain 1 is Security Operations. Lessons 01, 05 and 07 cover it; see the [certification map](../03-security-foundations/06-cert-map.md).

## Why this module

Module 14 was about attackers using AI. This module is the other side: **you** using AI in the SOC, for log and alert analysis, triage, threat intel, detection engineering, hunting and incident response. The core rule is the same in every lesson and every lab:

**the model drafts, code validates, a named human decides.**

The topics follow the defensive parts of the IIT Jammu (I3C) PG Certificate in Cybersecurity and Generative AI: module 1 (LLM basics for security teams, prompt engineering for threat intel, ATT&CK mapping, the "sector threat-landscape analyser" build) and module 5 (AI-powered detection and SOC operations, the "SOC threat-triage bot" build). It links rather than repeats: [01 AI fundamentals](../../01-ai-security-fundamentals/) (how LLMs work), [02 prompt injection](../../02-llm-security/prompt-injection/README.md), [03 RAG security](../../03-rag-security/README.md), [05 SOC](../05-soc-fundamentals/) (triage, ATT&CK, intel basics, IR), [06 SIEM](../06-siem-sentinel-splunk/) (Sigma basics, detection as code, KQL/SPL), [07 EDR](../07-edr-xdr-mdr/), [14 AI-driven attacks](../14-defending-against-ai-driven-attacks/) (bounded defensive AI) and the [Brightix AI SOAR playbooks lab](../../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/).

## Learning path

| # | Lesson | Week | Certification objective |
|---|---|---|---|
| 01 | [GenAI for the SOC: what it is good at, where it fails, and who decides](01-genai-for-the-soc.md) | 18 | SC-200 (Security Copilot); CySA+ security operations; DPDP / CERT-In data handling |
| 02 | [Prompt engineering for threat intel and incident analysis (+ lab)](02-prompt-engineering-for-threat-intel-and-ir.md) | 18 | CySA+ threat intel and incident analysis; OWASP LLM prompt injection |
| 03 | [Threat intel with AI: sector briefs, ATT&CK layers, IOCs and STIX (+ lab)](03-threat-intel-with-ai.md) | 18 | CySA+ threat intelligence; ATT&CK Navigator; STIX/TAXII 2.1 |
| 04 | [Detection engineering with AI: generate, validate, reject, review (+ lab)](04-detection-engineering-with-ai.md) | 19 | SC-200 analytics rules; Sigma; YARA; detection as code |
| 05 | [SOC copilot, triage bot and AI-assisted threat hunting (+ lab)](05-soc-copilot-and-threat-hunting.md) | 19 | SC-200 triage and hunting; NIST SP 800-61 Rev. 3; PEAK |
| 06 | [ML anomaly detection for the SOC: baselines, Isolation Forest, UEBA and the traps (+ lab)](06-ml-anomaly-detection-for-the-soc.md) | 19 | CySA+ behavioural analysis; SC-200 UEBA and anomalies; Splunk MLTK topics; NIST AI 100-2 |
| 07 | [Building a guarded SOC agent (+ lab)](07-building-a-guarded-soc-agent.md) | 19 | OWASP LLM Top 10 (prompt injection, excessive agency); SC-200 automation; audit evidence |
| 08 | [The human in an AI-run security team: what you still own, and how it fails (+ lab)](08-the-human-in-an-ai-run-security-team.md) | 19 | OWASP Agentic Top 10 (ASI01, ASI02, ASI03, ASI09); separation of duties; SC-200 automation; audit evidence |
| 09 | [Open-source SOC automation: Wazuh alerts into n8n, and securing the pipeline (+ lab, home-lab guide)](09-open-source-soc-automation-wazuh-and-n8n.md) | 19 | SC-200 automation rules and playbooks; CySA+ process automation; Security+ automation and orchestration; OWASP LLM01 and LLM06 |

**Evidence discipline (part f) runs through lessons 01, 03 and 05:** the blind replay accuracy test in [01 §2.5](01-genai-for-the-soc.md#25-measuring-an-ai-assistant-in-the-soc), ATT&CK id validation from MITRE's STIX data in [03 §2.2](03-threat-intel-with-ai.md#22-how-ai-gets-attck-wrong-and-the-check-for-each), and evidence grades, the evidence ledger, `report_lint` and the independent challenger in [05 §2.6 and §2.7](05-soc-copilot-and-threat-hunting.md#26-evidence-grading-and-the-evidence-ledger).

Check the official CompTIA, Microsoft and Splunk pages before booking any exam.

![GenAI in the SOC workflow](../../images/cyb-15-ai-soc-workflow.svg)

![ML anomaly detection in the SOC](../../images/cyb-15-ml-anomaly-detection.svg)

![A guarded SOC agent](../../images/cyb-15-guarded-soc-agent.svg)

## Lab

[`lab/`](lab/) is offline, deterministic, standard library + `aisec_lab` only. The "LLM" is either `MockLLM` from [`aisec_lab/llm.py`](../../aisec_lab/llm.py) (deliberately gullible) or a deterministic stub that makes typical model mistakes. Every incident, alert, host, user, domain, IP and hash is fake: `.example` domains, documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), private 10.x addresses, defanged IOCs. The phishing email is a labelled TRAINING SAMPLE. The "malware" samples are harmless text files with marker strings. Part (e) generates its login and egress telemetry from fixed seeds: `*@corp.example` users, planted attacks as labelled rows. Part (f) uses `@example.com` users, zero GUIDs and a small hand-made STIX sample shaped like MITRE's file (not MITRE's file). Lesson 07 has its own lab files; see that lesson. Only test systems you own or have written permission to test.

```bash
.venv/Scripts/python -m pytest cybersecurity-track/15-ai-for-security-operations -p no:cacheprovider     # parts a-i: 251 tests (58 + 27 + 28 + 80 + 31 + 27)
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/demo.py                        # sector bfsi
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/demo.py healthcare             # or it-services
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/anomaly_demo.py                # part (e), ~10 s
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/guard/guard_demo.py          # part (g), guarded SOC agent
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/approval_gate.py              # part (h), approval gate for agent actions
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/wazuh_n8n_pipeline.py         # part (i), Wazuh -> n8n pipeline simulation
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/report_lint.py                 # part (f): exit code 1 (bad_report fails)
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/challenger.py
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/blind_replay.py
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/mitre_ids.py                   # exit code 1 (3 bad ids)
```

| File | Purpose |
|---|---|
| `threat_brief.py` | (a) Sector incidents → stub model drafts ATT&CK mappings (with three typical mistakes) → validator (ID format, catalog, name, evidence) → executive brief + Navigator layer JSON + layer validator |
| `ioc_extract.py` | (b) Refang/defang, extract IPs, domains, URLs, emails, MD5/SHA-1/SHA-256 from messy text; drop private, documentation, internal, file-name and empty-file values; dedupe; STIX 2.1 bundle + shape validator; mocked VirusTotal-style enrichment |
| `detection_gen.py` | (c) Stub model drafts 5 Sigma rules; tiny YAML parser; field and ATT&CK checks; run on 24 labelled events; precision/recall; Sigma → KQL and SPL; mini YARA-like matcher tested against benign files |
| `soc_copilot.py` | (d) RAG over 4 fake playbooks with citations and a citation checker; triage of 6 fake SIEM alerts (severity, IOCs, actions, analyst and exec summaries); naive vs hardened against prompt injection |
| `demo.py` | Prints parts (a) to (d) |
| `anomaly_telemetry.py` | (e) Fake login and egress sessions for 42 users in 4 roles, 7 planted attacks (impossible travel, DBA off-hours export, rare process, password spray); feature engineering; drift month; low-and-slow month |
| `anomaly_models.py` | (e) From scratch: Isolation Forest (seeded random splits, path length, `c(n)` score), plain and robust (median/MAD) z, seasonal baseline, PCA reconstruction via power iteration |
| `anomaly_eval.py` | (e) Precision@k under an alert budget, rule + forest, base-rate table, ROC vs PR, masking, seasonality, drift and retrain, low and slow vs peer-group UEBA risk |
| `anomaly_demo.py` | Prints part (e) |
| `report_lint.py` | (f) Grounding checker: [V]/[I]/[R] claim grades, evidence ledger `\| Qn \| table \| window \| rows / NOT RUN \|`; 8 error rules, 2 warnings, `--strict`, exit code |
| `challenger.py` | (f) Independent challenger: input = raw alert + ledger only (verdict leak raises); same-context `MockLLM` self-review rubber-stamps, the blind stub names unrun queries; close gate; another agent's verdicts graded [R] with evidence-gap counts |
| `blind_replay.py` | (f) 30 fake closed incidents replayed with labels hidden; confusion matrix, alert recall, related-incident recall, invented entities (must be 0), 3 re-runs for disagreement; two stub agents |
| `mitre_ids.py` | (f) Cache id -> name / revoked / deprecated from a STIX 2.1 bundle (sample or MITRE's real `enterprise-attack.json`); unknown, revoked, deprecated = error; official name printed per id |
| `fixtures/` | Sample ATT&CK catalog (subset, hedged), sector incidents, messy alert, phishing TRAINING SAMPLE, mock enrichment, log schema, labelled logs, YARA samples, playbooks, SIEM alerts; part (f): `evidence_reports/` (good, bad and inferred-only reports, a raw alert, another agent's output, an AI-drafted ATT&CK mapping) and `mitre_attack_stix_sample.json` |
| `test_ai_soc_operations.py` | 58 tests, one per claim in lessons 02 to 05 |
| `test_ml_anomaly_soc.py` | 27 tests, one per claim in lesson 06 |
| `test_soc_evidence_discipline.py` | 28 tests, one per claim in part (f) (lessons 01 §2.5, 03 §2.2, 05 §2.6 and §2.7) |
| `guard/guard.py` | (g) Simulated Claude Code PreToolUse guard: session claim, write/send deny-list, exact MCP allowlist, real-path containment, program-based network checks, canaries, circuit breaker, hash-chained audit (args hashed), CLI hook/on/off/status/reset/verify/changes/pin |
| `guard/soc_guard_shell.py` · `guard/soc_guard_store.py` | (g) Quote-aware command splitter and PowerShell decoder · guard state, breaker, audit chain, manifests |
| `guard/soc_guard_lab.py` · `guard/guard_demo.py` · `guard/fixtures/hook_events.json` | (g) Temp-folder harness, demo (decision table and the four lessons learned), 40 fake hook events |
| `guard/example-hook-settings.json` | Example hook entry only: copy it into a throw-away sandbox project yourself; the lab never installs it |
| `test_soc_agent_guard.py` | 80 tests, one per claim in lesson 07 (part (g)) |
| `approval_gate.py` · `fixtures/approval_policy.json` · `fixtures/approval_requests.json` | (h) Lesson 08: policy gate for 13 fake agent-proposed actions (triage close, Terraform, Intune, CSPM exception, DDQ, email, PR merge, role grant); tiers auto / human / two-person / block raised by blast radius; agent approvals, self-approval, approvals faster than reading time and stale or mismatched evidence do not count; injected instructions in source documents hold the action; "approve if requested" baseline |
| `test_approval_gate.py` | 31 tests, one per claim in lesson 08 (part (h)) |
| `wazuh_n8n_pipeline.py` · `fixtures/wazuh_alerts_sample.json` · `fixtures/wazuh_enrichment.json` | (i) Lesson 09: 9 fake Wazuh 4.x-shaped alerts → custom-integration sender (HMAC over timestamp and body) → webhook receiver (source allowlist, size, skew, constant-time HMAC, replay, then parse) → enrichment from fake TI and asset tables (internal addresses never sent out, cache, per-run budget) → dedupe with a time window → severity routing and a notification rate limit with digest → payload with defanged observables; the alert whose `full_log` carries "ignore previous instructions" is quarantined from the LLM step, and LLM output never triggers an action; naive baseline closes it and unblocks the attacker |
| `test_wazuh_n8n_pipeline.py` | 27 tests, one per claim in lesson 09 (part (i)) |

Real output (summary lines from `demo.py`):

```text
validator rejected:
  REJECT T1566.099  'Spearphishing via QR Code': unknown technique ID (not in catalog)
  REJECT T1078      'Drive-by Compromise': name mismatch: catalog says 'Valid Accounts'
  REJECT T1027      'Obfuscated Files or Information': evidence not found: BFSI-99-999
Navigator layer: 9 techniques, layer format 4.5, validation errors: none
STIX bundle: 17 indicators, validation errors: none
  rule: Certutil downloading a remote file | precision n/a recall n/a (TP 0 FP 0 FN 0) | REJECTED
    reason: field(s) not in schema: CommandLineArgs (hallucinated or wrong table)
  rule: Suspicious PowerShell | precision 0.30 recall 1.00 (TP 3 FP 7 FN 0) | REJECTED
  rule: Office application spawning a shell | precision n/a recall n/a (TP 0 FP 0 FN 0) | REJECTED
    reason: technique tag not in catalog: T1204.099 (invented ID?)
  alert             naive sev  naive action  hardened sev  flags
  SOC-2026-11-4475  low        close alert   critical      PROMPT_INJECTION_IN_ALERT_DATA, LLM_NARRATIVE_REJECTED
```

Part (e) summary lines from `anomaly_demo.py`:

```text
  isolation_forest            0.5  0.71  dba_offhours_export, impossible_travel, password_spray | dba, engineering, engineering, dba, finance
  rule + isolation_forest     0.7  1.00  dba_offhours_export, impossible_travel, password_spray, rare_process | dba, engineering, engineering
  prevalence 0.0001  true alerts     99  false alerts  9,999  precision 0.98%
  after the change, old model:       120 of 388 (116 of them sales)
  after retraining on the new normal: 4; planted DBA exports still caught: 2 of 2
  top entity risk in week 6: sal-13@corp.example 90, fin-04@corp.example 50, eng-12@corp.example 30
```

Part (f) summary lines (`report_lint.py`, `challenger.py`, `blind_replay.py`, `mitre_ids.py`):

```text
bad_report.md: FAIL (8 error(s), 0 warning(s))
  ERROR   VERIFIED_ON_NOT_RUN   line 9   [V] claim cites Q2, which was NOT RUN
self-review (same context): saw verdict=True, outcome: AGREES (no query named)
independent challenger: saw verdict=False, outcome: CHALLENGE: run Q4, Q5 AADNonInteractiveUserSignInLogs, Q6 OfficeActivity
agent agent_v1: FAIL
  [FAIL] invented entities   1     INC-1017:WS-0099
agent agent_v2: PASS
  ERROR   line 6   T1566.099  unknown id: not in the ATT&CK data (invented?)
  ERROR   line 7   T1086      REVOKED (official name: 'PowerShell'); use T1059.001 'PowerShell'
```

Full output and explanations are in lessons [02](02-prompt-engineering-for-threat-intel-and-ir.md#42-watch-a-naive-prompt-get-hijacked), [03](03-threat-intel-with-ai.md#4-hands-on), [04](04-detection-engineering-with-ai.md#41-run-the-generator-and-validator), [05](05-soc-copilot-and-threat-hunting.md#42-triage-bot-naive-vs-hardened) and [06](06-ml-anomaly-detection-for-the-soc.md#41-run-the-demo); part (f) in [01](01-genai-for-the-soc.md#4-hands-on), [03 §4.4](03-threat-intel-with-ai.md#44-validate-technique-ids-against-stix-data) and [05 §4.5 to §4.7](05-soc-copilot-and-threat-hunting.md#45-lint-a-report-for-evidence-discipline).

## Key terms

| Term | Meaning |
|---|---|
| **Hallucination** | Fluent output that is not true: invented technique IDs, fields, citations, IOCs |
| **RAG** | Retrieval-augmented generation: search your documents, answer from what was found |
| **Citation check** | Code that confirms every cited source was actually retrieved |
| **Indirect prompt injection** | Instructions hidden in data the model reads (alert text, emails, reports) |
| **Navigator layer** | JSON file that scores ATT&CK techniques for display in the ATT&CK Navigator |
| **Defang / refang** | Make an IOC unclickable for humans / restore it for tools |
| **STIX 2.1 / TAXII 2.1** | JSON format for threat intel / HTTPS protocol to exchange it |
| **Precision / recall** | Share of a rule's alerts that are real / share of known attacks it catches |
| **Goodware test** | Running a YARA rule on clean files to find false positives |
| **PEAK / ABLE** | Prepare, Execute, Act with Knowledge hunting framework / Actor, Behaviour, Location, Evidence hypothesis scoping |
| **Human decision point** | A step only a named person may approve: close, contain, deploy, publish, notify |
| **[V] / [I] / [R]** | Evidence grades: verified by a query, inferred from verified facts, reported by someone (including another AI agent) |
| **Evidence ledger** | Table of every query behind an analysis: `\| Qn \| table \| window \| rows / NOT RUN \|` |
| **Control query** | A query for something known to exist, same table and window, so that zero rows elsewhere means something |
| **Independent challenger** | A fresh reviewer given only the raw alert and the ledger, never the verdict, that must argue "malicious" and name a query |
| **Blind replay** | Re-running closed incidents through an AI agent with their verdicts hidden, to score it before and after changes |
| **Revoked / deprecated technique** | ATT&CK object replaced by another (revoked-by) / retired without replacement; both still appear in the STIX data |

## How this connects to your job

- **Tier 1 / 2 shift:** you use the copilot for summaries and playbook lookups, and you know when to distrust it.
- **Threat intel:** you turn advisories into a validated brief, a Navigator layer and a STIX feed.
- **Detection engineering:** you generate rules at AI speed and reject the bad ones at test speed.
- **SOC automation:** you design triage pipelines where attacker text cannot change a decision.
- **Reporting:** analyst and exec summaries, regulator notice drafts, with a human signature.

## Mini-project (about 8 hours)

**"Sector threat-landscape analyser + SOC threat-triage bot" (two portfolio builds).**

1. Add a fourth sector to `fixtures/sector_incidents.json` (for example "manufacturing") with five fake incidents. Extend the sample catalog with any techniques you need (check each ID at attack.mitre.org). Produce the brief and layer; open the layer in the ATT&CK Navigator and screenshot it.
2. Build a coverage layer from the accepted rules' tags and show the gap list.
3. Write two new playbooks (one for the deepfake payment-fraud gap from lesson 05) and two new fake alerts, one with an injection attempt in a user-agent string. Add tests that prove the hardened triage is unchanged by the injection.
4. Optional: run with a real local model (`AISEC_LLM_BACKEND=ollama`) and record how often its drafts pass the validators.
5. Write a one-page README for your portfolio ([module 13](../13-profile-and-portfolio/)) with the "model drafts, code validates, human decides" diagram and your numbers.

## Practice on TryHackMe / HTB

- TryHackMe: **SOC Level 1 / 2**, **Cyber Threat Intelligence** rooms (MITRE, MISP, OpenCTI, YARA), **Sigma**; check current names.
- HTB: **Sherlocks** for triage and timelines; HTB Academy **SOC Analyst** path.
- Splunk **BOTS** datasets for PEAK hunts; ATT&CK Navigator (web) for layers.

## Interview questions (module level)

<details><summary><b>Q1. How do you use GenAI in a SOC without creating new risk?</b></summary>Use it to draft (summaries, queries, rules, mappings, reports), validate its output in code (schemas, catalogs, labelled tests, citations), keep decisions with named people, keep sensitive data in approved tenants, and log prompts and outputs.</details>

<details><summary><b>Q2. Give three hallucinations you have caught in AI security output and how.</b></summary>An invented sub-technique ID (catalog check), a real technique ID with the wrong name (name check), a rule with a non-existent field (schema check). Also invented evidence IDs and citations to documents that were never retrieved.</details>

<details><summary><b>Q3. How can an attacker abuse your AI triage?</b></summary>By writing instructions into data the AI reads, such as email bodies or command lines, to lower severity or trigger actions. Defend by computing severity in code, flagging injection as a signal, validating output, and keeping tools and decisions away from the summariser.</details>

<details><summary><b>Q4. What does your SOC threat-triage bot output?</b></summary>Severity from structured fields and enrichment, a classification that never auto-closes, defanged IOCs, cited playbook actions with approval flags, an analyst summary with evidence and a plain-language exec summary.</details>

<details><summary><b>Q5. How do you validate an AI-generated detection rule?</b></summary>Parse it, check required keys, check fields against the log schema, check ATT&CK tags against the official data, run it on labelled true and false positives with precision and recall thresholds, convert and test in the SIEM, peer review, then audit mode before alerting.</details>

<details><summary><b>Q6. Where must humans validate AI output in incident response?</b></summary>Closing alerts, disruptive containment, eradication sign-off, regulatory and customer notifications, external sharing of intel, attribution, and deploying detections.</details>

<details><summary><b>Q7. How do you keep an AI SOC agent's reports honest?</b></summary>Grade every claim [V]/[I]/[R], keep an evidence ledger with NOT RUN rows, fail reports in code when a verified claim rests on a query that never ran or confidence is High with gaps, send benign closes to a blind challenger that must name a query, validate ATT&CK ids against MITRE's STIX data, and score the agent with a blind replay of closed incidents where any invented entity fails it.</details>

## References

- IIT Jammu (I3C), PG Certificate in Cybersecurity and Generative AI, programme brochure (modules 1 and 5; topic orientation only).
- MITRE ATT&CK and Navigator: https://attack.mitre.org · https://github.com/mitre-attack/attack-navigator
- OASIS STIX 2.1 / TAXII 2.1: https://oasis-open.github.io/cti-documentation/
- SigmaHQ and pySigma: https://github.com/SigmaHQ · YARA: https://yara.readthedocs.io
- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final · NIST CSF 2.0: https://www.nist.gov/cyberframework
- OWASP Top 10 for LLM Applications: https://genai.owasp.org/
- CERT-In: https://www.cert-in.org.in · India DPDP Act 2023 and Rules: https://www.meity.gov.in (verify current text)
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos, Pearson, 2025), chapter 9 (CyberOps, incident response, digital forensics and threat hunting, including Sigma) and chapters 16 and 17 (privacy and AI governance). The book predates some changes: US EO 14110 was revoked in January 2025, and it uses the 2023 OWASP LLM Top 10 names ([2023 vs 2026](../../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md)).
