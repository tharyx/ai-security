# Cheat Sheets

One-page revision maps for interviews and quick recall. Each sheet starts from a popular infographic, is re-checked against current sources, and links every item to the lesson and the lab in this repo where it is taught. Where the repo had no hands-on practice for an item, a **NEW** lab was added here.

| Sheet | What it covers | New labs |
|---|---|---|
| [01 The six types of AI security](01-types-of-ai-security.md) | Data, model, LLM app, agent, supply chain and runtime security: what each protects, main attacks, controls, OWASP and ATLAS mapping, tools | [training-data-hygiene](labs/training-data-hygiene/), [evasion-and-adversarial-training](labs/evasion-and-adversarial-training/) |
| [02 LLM red teaming quick guide](02-llm-red-teaming-quick-guide.md) | What to test, methods, scoring (benchmarks, severity, ASR, coverage, false refusals), fixes, framework mapping | [red-team-scorecard](labs/red-team-scorecard/) |
| [03 Attacks and detection signals](03-attacks-and-detection-signals.md) | 32 attacks (identity, endpoint, network, cloud/web/API, AI-era threats such as deepfake impersonation, malicious agents and model theft, and other high-impact threats), each with the signal to watch for, the log source, ATT&CK/ATLAS, KQL/SPL sketches, false positives, the first triage step and a short protection. It ends with a taxonomy of 25 attack types (device-code phishing, quishing, infostealers, wipers, floods and more). | [detection-signals](labs/detection-signals/) |
| [04 Agent threat matrix](04-agent-threat-matrix.md) | 42 agent threats in 7 groups, each with its defence, OWASP ASI and LLM IDs, guardrail rules and the repo lab that covers it. Companion page: [agent autonomy levels](../guardrails/11-agent-autonomy-levels.md). | [agent-threat-gaps](labs/agent-threat-gaps/) |
| [05 Enterprise AI controls ecosystem](05-enterprise-ai-controls-ecosystem.md) | The 14 enterprise AI controls (build → gate → guard → assure → govern) with Azure, AWS, GCP, open-source and vendor options; the Azure AI governance map; guardrails vs evals vs observability; a minimum viable stack | [ai-controls-coverage](labs/ai-controls-coverage/) |
| [06 DevOps production issues](06-devops-production-issues.md) | 21 recurring outages: CI/CD, Kubernetes (CrashLoopBackOff, OOMKilled, ImagePullBackOff, Pending), cloud and infrastructure, and Oracle errors. Each has its symptom, causes, first checks, fix, prevention and the security angle, plus dangerous "fixes" to avoid, a postmortem template and a STAR answer for "ever had an outage?" | [production-troubleshooting](labs/production-troubleshooting/) |
| [07 AI security decision tree by asset](07-ai-security-decision-tree-by-asset.md) | Start from what you protect (data, models, agents, users and access), answer one question per asset, get the case, its risk and 3 starter controls: 24 in all, each with the failure it prevents, the evidence that proves it is enforced and tested, its common fake, OWASP and NIST AI RMF mapping, and repo links. How it combines with guardrails 07 (risk tier) and sheet 05 (tool coverage). | [ai-security-decision-tree](labs/ai-security-decision-tree/) |

**Run the labs:** `python -m pytest cheat-sheets`. They run offline, using only the Python standard library and the repo's `MockLLM`.

> **Safety.** The labs attack only their own toy models and apps, and harmful-content tests use placeholder prompts only. Only test systems you own or have written permission to test.

**Add your own.** When you find a useful infographic, add a sheet here in the same format: one table, every item linked to a repo lesson and lab, and a "Corrections" section for anything outdated.
