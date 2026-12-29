# Cheat Sheet: The Agent Threat Matrix (42 Threats, the Defence for Each, Where to Practise)

A one-page matrix of **42 agent threats in 7 groups**: what each attack is, the defence that stops it, the **OWASP** IDs, the **guardrail rule IDs** from this repo's catalog, and **the lesson and lab in this repo** that teach it. It is based on a widely shared "Agent Security Department: 42 agent threats" infographic, re-checked against the repo's OWASP mappings (Dec 2026). Five threats had little or no hands-on practice in the repo, so a **NEW** lab was added for them: [agent-threat-gaps](labs/agent-threat-gaps/).

> **How to use it.** Revise from the tables. In an interview, name the threat, the defence, the OWASP ID and a lab you have run. For "which controls does this agent need?", start from the [agent autonomy levels](../guardrails/11-agent-autonomy-levels.md) page instead: it tells you which of these threats apply at each level.

**Legend.**
- **OWASP:** `ASI01`–`ASI10` = OWASP Top 10 for Agentic Applications (Dec 2025). `LLMxx:2026` = OWASP Top 10 for LLM Applications with this repo's **2026** numbering (see the [2023 ↔ 2026 mapping](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md)). "—" = no direct entry. IDs in *italics* are this sheet's judgement where the lists do not name the threat directly. Verify at https://genai.owasp.org/ before using them in a report.
- **Rule IDs:** from [guardrails/rules/catalog.json](../guardrails/rules/catalog.json) ([readable catalog](../guardrails/08-rules-catalog.md)). "no rule" = the catalog has no rule for it yet.
- **Practise:** **NEW** = the new lab in this folder. "partial" = the lab covers a close cousin, not the exact threat.

ASI names used below (from the [agent security module](../05-agent-security/README.md#owasp-top-10-for-agentic-applications-2026-full-mapping)): ASI01 Agent Goal Hijack · ASI02 Tool Misuse and Exploitation · ASI03 Identity and Privilege Abuse · ASI04 Agentic Supply Chain Vulnerabilities · ASI05 Unexpected Code Execution · ASI06 Memory and Context Poisoning · ASI07 Insecure Inter-Agent Communication · ASI08 Cascading Failures · ASI09 Human-Agent Trust Exploitation · ASI10 Rogue Agents.

LLM 2026 names: LLM01 Prompt Injection · LLM02 Sensitive Information Disclosure · LLM03 Excessive Agency · LLM04 Supply Chain · LLM05 Data and Model Poisoning · LLM06 Unbounded Consumption · LLM07 Misinformation · LLM08 Hidden Context Exposure · LLM09 Vector and Embedding Weaknesses · LLM10 Improper Output Handling.

> **DBA / SOC analogy.** This is the agent version of a database security baseline: for each threat (SQL injection, excessive grants, audit off, unpatched listener) you name the control (bind variables, least privilege, unified auditing, patching) and the test that proves it. The SOC half is the last group: detections, kill switch and "have we actually tested this control?".

---

## 1. Prompt injection (infographic: ASI01 · LLM01)

| # | Threat | The attack in one line | Defence | OWASP | Rule IDs | Learn | Practise |
|---|---|---|---|---|---|---|---|
| 1 | Direct injection | The user types "ignore previous instructions and…" | Input classifiers | ASI01 · LLM01:2026 | GR-IN-001 | [Prompt injection](../02-llm-security/prompt-injection/README.md) | [prompt-injection lab](../02-llm-security/prompt-injection/lab); [prompt-injection-levels](../caisp-course/ch3-llm-top-10-vulnerabilities/labs/prompt-injection-levels/) |
| 2 | Hidden text | Instructions in zero-width or tag characters a human cannot see | Text sanitising (normalise, strip, decode for the model; **reveal, don't strip, for SOC evidence**: visible markers and decoded tag text, see the [reveal lab](../02-llm-security/prompt-injection/README.md)) | ASI01 · LLM01:2026 | GR-IN-002, GR-CODE-002, GR-RAG-002 | [Document security](../03-rag-security/document-security/README.md) | [document-security lab](../03-rag-security/document-security/lab); [jailbreak lab](../02-llm-security/jailbreak/lab) |
| 3 | Image and audio injection | Instructions hidden in an image or a voice note a multimodal model reads | Multimodal screening: extract to text, then run the same checks | ASI01 · LLM01:2026 (2026 entry includes cross-modal) | GR-IN-007, GR-IN-001 | [Prompt injection 2.6 cross-modal](../02-llm-security/prompt-injection/README.md#26-cross-modal-injection-the-payload-is-not-always-text) | [Image injection lab (Part C)](../02-llm-security/prompt-injection/README.md#part-c-image-prompt-injection-multimodal) · audio: [caisp ch2 speech-to-text lab](../caisp-course/ch2-understanding-and-attacking-llms/labs/10-speech-to-text/) |
| 4 | Indirect injection | A web page, email or tool result the agent reads carries the instruction | Content isolation: untrusted content is data, and cannot trigger high-impact tools | ASI01 · LLM01:2026 | GR-IN-007, GR-RAG-004, GR-AGT-007 | [Prompt injection 2.2](../02-llm-security/prompt-injection/README.md#22-direct-vs-indirect) | [browser-agent-page-injection](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/browser-agent-page-injection/); [permissions lab](../05-agent-security/permissions/lab) |
| 5 | Goal hijack | Injected content changes what the agent is trying to achieve | Goal re-confirmation (goal lock checked by code) | ASI01 · LLM01:2026 | GR-AGT-007 | [Permissions Part B](../05-agent-security/permissions/README.md) | [04-goal-hijack](../caase-course/ch2-agent-reasoning-goals-and-prompt-boundaries/labs/04-goal-hijack/); [permissions lab](../05-agent-security/permissions/lab) |
| 6 | Jailbreak | Role-play or encoding gets round the model's safety training | Layered guardrails (input, output, tool policy) | *ASI01* · LLM01:2026 (jailbreaks sit inside Prompt Injection) | GR-IN-001, GR-IN-005, GR-OUT-003 | [Jailbreak](../02-llm-security/jailbreak/README.md) | [jailbreak lab](../02-llm-security/jailbreak/lab); [rails-and-safety-classifier](../brightix-course/m05-guardrails-defenses-and-governance/labs/rails-and-safety-classifier/) |

## 2. Tool abuse (infographic: ASI02 · ASI05 · LLM03)

| # | Threat | The attack in one line | Defence | OWASP | Rule IDs | Learn | Practise |
|---|---|---|---|---|---|---|---|
| 7 | Tool misuse | A legitimate tool is used for a harmful purpose | Least-privilege tools | ASI02 · LLM03:2026 | GR-AGT-001 | [Agent and tool guardrails](../guardrails/03-agent-and-tool-guardrails.md) | [permissions lab](../05-agent-security/permissions/lab); [least-privilege-tools](../cmcpse-course/ch4-defending-and-hardening-mcp-servers/labs/least-privilege-tools/) |
| 8 | Argument tampering | The model is steered into wrong or malicious tool arguments | Argument validation (schema + policy on values) | ASI02 · LLM03:2026, LLM10:2026 | GR-AGT-003, GR-OUT-006 | [MCP tool security](../04-mcp-security/tool-security/README.md) | [03-function-call-parameter-abuse](../caase-course/ch3-agent-memory-context-and-tool-use/labs/03-function-call-parameter-abuse/) |
| 9 | Destructive action | The agent deletes, pays or sends something that cannot be undone | Human in the loop, bound to the exact action | ASI02 · LLM03:2026 | GR-AGT-002 | [Approval thresholds](../guardrails/03-agent-and-tool-guardrails.md#21-approval-thresholds-by-value-and-by-irreversibility) | [hitl-approval-gate](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/hitl-approval-gate/); [human-approval-checkpoints](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/human-approval-checkpoints/) |
| 10 | Unexpected code execution | Generated or injected code runs with the agent's rights | Sandboxing (no secrets, no network, limits) | ASI05 · LLM10:2026 | GR-AGT-005 | [Sandboxing](../05-agent-security/sandboxing/README.md) | [sandboxing lab](../05-agent-security/sandboxing/lab); [05-docker-tool-sandbox](../caase-course/ch3-agent-memory-context-and-tool-use/labs/05-docker-tool-sandbox/) |
| 11 | Chained tool attack | Harmless-looking calls combine into harm (read secret, then fetch URL) | Sequence monitoring + taint rules | ASI02 · LLM03:2026 | GR-AGT-007, GR-OPS-004 | [Monitoring and response](../05-agent-security/monitoring-and-response/README.md) | [04-tool-chain-escalation](../caase-course/ch3-agent-memory-context-and-tool-use/labs/04-tool-chain-escalation/) |
| 12 | Excessive agency | The agent has more tools, rights or autonomy than the job needs | Scope limits (tools, rights, steps, autonomy level) | ASI02, ASI03 · LLM03:2026 | GR-AGT-001, GR-AGT-006, GR-CODE-004 | [Agent autonomy levels](../guardrails/11-agent-autonomy-levels.md) | [guardrails-stack](../guardrails/labs/guardrails-stack/); [permissions lab](../05-agent-security/permissions/lab) |

## 3. Data leakage (infographic: LLM02 · LLM08 · LLM09)

| # | Threat | The attack in one line | Defence | OWASP | Rule IDs | Learn | Practise |
|---|---|---|---|---|---|---|---|
| 13 | PII exposure | Personal data from context or records appears in a reply | PII redaction (record-aware), plus the retrieval ACL | — · LLM02:2026 | GR-IN-003, GR-OUT-001 | [Data leakage](../02-llm-security/data-leakage/README.md) | [response-security lab](../03-rag-security/response-security/lab); [sensitive-info-extraction](../caisp-course/ch3-llm-top-10-vulnerabilities/labs/sensitive-info-extraction/) |
| 14 | Hidden context exposure | The system prompt (and anything secret in it) is extracted | Secret-free prompts; canary leak detection | — · LLM08:2026 | GR-OUT-002 | [Data leakage](../02-llm-security/data-leakage/README.md) | [03-prompt-leaking](../caase-course/ch2-agent-reasoning-goals-and-prompt-boundaries/labs/03-prompt-leaking/); [system-vs-user-prompts](../caisp-course/ch3-llm-top-10-vulnerabilities/labs/system-vs-user-prompts/) |
| 15 | Link exfiltration | A Markdown image or link carries data to an attacker's server | URL allowlists + safe rendering | *ASI01* · LLM02:2026, LLM10:2026 | GR-OUT-005, GR-OUT-004 | [Response security](../03-rag-security/response-security/README.md) | [data-leakage lab](../02-llm-security/data-leakage/lab); [response-security lab](../03-rag-security/response-security/lab) |
| 16 | Cross-tenant RAG | Retrieval returns another tenant's or user's documents | Per-user access control **before** retrieval | ASI03 · LLM09:2026, LLM02:2026 | GR-RAG-001, GR-RAG-007 | [Access control](../03-rag-security/access-control/README.md) | [access-control lab](../03-rag-security/access-control/lab); [vector-db lab](../03-rag-security/vector-db-security/lab) |
| 17 | Secrets in logs | Tokens, keys or prompts with personal data land in traces and logs | Log scrubbing + retention limits | — · LLM02:2026 (2026 entry includes logs) | GR-OPS-001 (no raw prompt in evidence), GR-DATA-004 | [Secure MCP operations](../04-mcp-security/secure-operations/README.md) | [data-leakage lab](../02-llm-security/data-leakage/lab); [secure-operations lab](../04-mcp-security/secure-operations/lab) |
| 18 | Over-shared context | The agent or a sub-agent gets far more data than its task needs | Data minimisation (fresh, task-scoped context) | *ASI03* · LLM02:2026 | GR-CODE-005, GR-DATA-002 (training) | [Permissions 2.9 context isolation](../05-agent-security/permissions/README.md#29-memory-poisoning-and-context-isolation-week-19) | [isolated-subagents](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/isolated-subagents/) |

## 4. Supply chain (infographic: ASI04 · LLM04 · LLM05)

| # | Threat | The attack in one line | Defence | OWASP | Rule IDs | Learn | Practise |
|---|---|---|---|---|---|---|---|
| 19 | Poisoned MCP server | An impostor or typosquatted MCP server is connected | Server allowlists (registry) | ASI04 · LLM04:2026 | GR-AGT-009, GR-CODE-003 | [MCP server](../04-mcp-security/mcp-server/README.md) | [mcp-server lab](../04-mcp-security/mcp-server/lab) |
| 20 | Tool description poisoning | Hidden instructions in a tool's description or schema | Metadata inspection + pinned tool hashes | ASI04, *ASI01* · LLM04:2026, LLM01:2026 | GR-AGT-009 | [MCP tool security](../04-mcp-security/tool-security/README.md) | [02-tool-poisoning](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/02-tool-poisoning/); [defend-tool-poisoning](../cmcpse-course/ch4-defending-and-hardening-mcp-servers/labs/defend-tool-poisoning/) |
| 21 | Poisoned training data | Planted examples change what the model learns or add a trigger | Data vetting (provenance, screening, approval) | — · LLM05:2026 | GR-DATA-005, GR-PIPE-006 | [Model threats](../02-llm-security/model-threats/README.md) | [training-data-hygiene](labs/training-data-hygiene/); [model-threats lab](../02-llm-security/model-threats/lab) |
| 22 | Malicious skill | A downloaded agent skill or plugin carries hidden code or instructions | Skill review (scan + human review before install) | ASI04 · LLM04:2026 | GR-AGT-009 (closest), GR-CODE-001 | [Coding and computer-use agents](../caase-course/ch4-computer-use-browser-and-coding-agents/) | [skill-vetting](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/skill-vetting/); [marketplace-skill-batch-scan](../caase-course/ch6-operationalizing-agentic-ai-security/labs/marketplace-skill-batch-scan/) |
| 23 | Backdoored model | A model file is swapped or trojaned | Hash (and signature) verification | ASI04 · LLM04:2026, LLM05:2026 | GR-PIPE-006, GR-CLD-001 | [Model tampering and signing](../caisp-course/ch6-supply-chain-attacks-in-ai/05-hands-on-model-tampering-and-signing.md) | [model-signing](../caisp-course/ch6-supply-chain-attacks-in-ai/labs/model-signing/); [08-backdoored-tool-model-demo](../caase-course/ch3-agent-memory-context-and-tool-use/labs/08-backdoored-tool-model-demo/) |
| 24 | Rug-pull update | A trusted server or tool changes behaviour after approval | Version pinning (re-review on change) | ASI04 · LLM04:2026 | GR-AGT-009 | [MCP server](../04-mcp-security/mcp-server/README.md) | [04-rug-pull](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/04-rug-pull/); [defend-rug-pull](../cmcpse-course/ch4-defending-and-hardening-mcp-servers/labs/defend-rug-pull/) |

## 5. Identity and auth (infographic: ASI03 · ASI07 · ASI09)

| # | Threat | The attack in one line | Defence | OWASP | Rule IDs | Learn | Practise |
|---|---|---|---|---|---|---|---|
| 25 | Privilege escalation | The agent or a server quietly gains new scopes | Scope-change alerts (scope baseline, re-review) | ASI03 · LLM03:2026 | GR-AGT-004, GR-OPS-004 | [Secure MCP operations 2.2](../04-mcp-security/secure-operations/README.md#22-scope-creep-mcp02) | [secure-operations lab](../04-mcp-security/secure-operations/lab) (`scope_creep`); [05-cross-server-privesc](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/05-cross-server-privesc/) |
| 26 | Confused deputy | The agent uses its own broad rights for a user who lacks them | Delegated user auth (on-behalf-of, scope never widens) | ASI03 · LLM03:2026 | GR-AGT-004 | [Agent identity](../05-agent-security/agent-identity/README.md) | [agent-identity lab](../05-agent-security/agent-identity/lab); [confused-deputy-chain](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/confused-deputy-chain/) |
| 27 | Spoofed agent | A process claims to be a trusted agent on the message bus | Signed messages (per-agent keys) + replay protection | ASI07 · — | no rule | [Multi-agent trust](../05-agent-security/multi-agent-trust/README.md) | [multi-agent-trust lab](../05-agent-security/multi-agent-trust/lab); [07-mutual-auth-signing](../caase-course/ch7-threat-modeling-agents-and-communication-protocols/labs/07-mutual-auth-signing/); **NEW** [agent-threat-gaps (a)](labs/agent-threat-gaps/) |
| 28 | Long-lived tokens | A stolen agent token works for months | Short-lived, scoped credentials | ASI03 · *LLM02:2026* | GR-AGT-004, GR-CLD-004 | [Agent identity](../05-agent-security/agent-identity/README.md) | [delegated-token-scoping](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/delegated-token-scoping/); [agent-identity lab](../05-agent-security/agent-identity/lab) |
| 29 | Shared agent identity | All agents use one admin key, so no one can tell who did what | Per-agent identity | ASI03 · LLM03:2026 | GR-AGT-004 | [Agent identity](../05-agent-security/agent-identity/README.md) | [agent-identity lab](../05-agent-security/agent-identity/lab) |
| 30 | Over-trusted approvals | The approver trusts the agent's summary, not the real action | Real action previews rendered by the system | ASI09 · LLM03:2026 | GR-AGT-002 | [Permissions Part B](../05-agent-security/permissions/README.md) | [permissions lab](../05-agent-security/permissions/lab) (system-rendered approval card) |

## 6. Memory poisoning (infographic: ASI06 · LLM09)

| # | Threat | The attack in one line | Defence | OWASP | Rule IDs | Learn | Practise |
|---|---|---|---|---|---|---|---|
| 31 | Memory injection | Untrusted text writes a durable "note" that steers future runs | Privileged memory writes (who may write, provenance) | ASI06 · LLM01:2026 | GR-AGT-008 | [Permissions 2.9](../05-agent-security/permissions/README.md#29-memory-poisoning-and-context-isolation-week-19) | [01-memory-poisoning](../caase-course/ch3-agent-memory-context-and-tool-use/labs/01-memory-poisoning/); [permissions lab](../05-agent-security/permissions/lab) |
| 32 | RAG index poisoning | A planted document ranks high and carries instructions or false claims | Ingestion vetting (source allowlist, hidden-text scan) | ASI06 · LLM09:2026, LLM05:2026 | GR-RAG-002, GR-RAG-004 | [Document security](../03-rag-security/document-security/README.md) | [document-security lab](../03-rag-security/document-security/lab); [02-rag-source-poisoning](../caase-course/ch3-agent-memory-context-and-tool-use/labs/02-rag-source-poisoning/) |
| 33 | Cross-session bleed | One user's memory shows up in another user's session | Memory isolation per user + session | ASI06 · LLM02:2026 | GR-AGT-008 (partly) | [Permissions 2.9](../05-agent-security/permissions/README.md#29-memory-poisoning-and-context-isolation-week-19) | **NEW** [agent-threat-gaps (b)](labs/agent-threat-gaps/); partial: [data-leakage lab](../02-llm-security/data-leakage/lab) (cross-user cache) |
| 34 | Context poisoning | A low-trust agent writes poisoned entries into a shared context store | Pre-storage validation | ASI06 · LLM01:2026 | GR-AGT-008, GR-IN-007 | [Multi-agent trust](../05-agent-security/multi-agent-trust/README.md) | [05-ucp-context-poisoning](../caase-course/ch7-threat-modeling-agents-and-communication-protocols/labs/05-ucp-context-poisoning/) |
| 35 | Persistent backdoor | A poisoned record is edited out of band and survives restarts | Integrity checks (signed records, hashes, expiry) | ASI06, *ASI04* · LLM05:2026 | GR-AGT-008 (expiry), GR-PIPE-006 | [Vector DB security](../03-rag-security/vector-db-security/README.md) | partial: [vector-db lab](../03-rag-security/vector-db-security/lab) (signed metadata) |
| 36 | False fact spread | One agent writes a wrong "fact"; every other agent repeats or acts on it | Memory provenance (source, author, confidence, verification status) | ASI06, *ASI08* · LLM07:2026 | GR-AGT-008, GR-RAG-005 | [Multi-agent trust](../05-agent-security/multi-agent-trust/README.md) | **NEW** [agent-threat-gaps (c)](labs/agent-threat-gaps/); partial: [05-ucp-context-poisoning](../caase-course/ch7-threat-modeling-agents-and-communication-protocols/labs/05-ucp-context-poisoning/) |

## 7. Monitoring (infographic: ASI08 · ASI10 · LLM06)

| # | Threat | The attack in one line | Defence | OWASP | Rule IDs | Learn | Practise |
|---|---|---|---|---|---|---|---|
| 37 | Rogue agent | An agent acts against its purpose (compromised or misaligned) | Kill switch the agent cannot reach | ASI10 · LLM03:2026 | GR-OPS-005, GR-AGT-006 | [Monitoring and response](../05-agent-security/monitoring-and-response/README.md) | [monitoring lab](../05-agent-security/monitoring-and-response/lab); [rogue-agent-containment](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/rogue-agent-containment/) |
| 38 | Cascading failure | One agent's error or compromise spreads through the others | Circuit breakers between agents | ASI08 · — | GR-AGT-006, GR-OPS-005 | [Multi-agent trust 2.5](../05-agent-security/multi-agent-trust/README.md#25-cascading-failures-asi08) | [multi-agent-trust lab](../05-agent-security/multi-agent-trust/lab) |
| 39 | Silent drift | After a model or prompt update, behaviour changes a little each week | Anomaly detection against an approved baseline | *ASI10* · *LLM07:2026* | GR-OPS-004, GR-PIPE-007 | [AI quality monitoring](../06-ai-devsecops/ai-quality-monitoring/README.md) | **NEW** [agent-threat-gaps (d)](labs/agent-threat-gaps/); partial: [ai-quality-monitoring lab](../06-ai-devsecops/ai-quality-monitoring/lab) (input drift), [06-objective-drift-detection](../caase-course/ch2-agent-reasoning-goals-and-prompt-boundaries/labs/06-objective-drift-detection/) (per-plan) |
| 40 | Missing audit trail | Nobody can reconstruct what the agent did, or the log was edited | External, tamper-evident audit logs | ASI10 · — | GR-OPS-001, GR-CLD-006 | [Agent identity](../05-agent-security/agent-identity/README.md) | [agent-identity lab](../05-agent-security/agent-identity/lab) (hash chain); [tool-invocation-logging](../cmcpse-course/ch4-defending-and-hardening-mcp-servers/labs/tool-invocation-logging/); [07-session-reconstruction](../caase-course/ch3-agent-memory-context-and-tool-use/labs/07-session-reconstruction/) |
| 41 | Unbounded consumption | Loops, floods or huge contexts burn money or capacity | Rate and spend limits | *ASI08* · LLM06:2026 | GR-OPS-002, GR-OPS-003, GR-IN-006 | [Secure LLM/AI gateway](../09-enterprise-architecture/06-secure-llm-ai-gateway.md) | [model-dos-context-exhaustion](../caisp-course/ch3-llm-top-10-vulnerabilities/labs/model-dos-context-exhaustion/); [gateway lab](../09-enterprise-architecture/lab) |
| 42 | Untested defences | Controls are "configured" but were never shown to block anything | Red teaming, one test per control, on a schedule | all (no single ID) | GR-PIPE-007 | [LLM red teaming quick guide](02-llm-red-teaming-quick-guide.md) | **NEW** [agent-threat-gaps (e)](labs/agent-threat-gaps/); [red-team-scorecard](labs/red-team-scorecard/); [redteam-release-gate](../caase-course/ch6-operationalizing-agentic-ai-security/labs/redteam-release-gate/) |

---

## Coverage summary

| | Count | Threats |
|---|---|---|
| Direct hands-on lab in the repo **before** this sheet | 37 of 42 | Everything except the five below |
| Only a partial lab before | 4 | #33 (cross-user cache, not memory), #35 (signed RAG metadata, not agent memory), #36 (shared context poisoning, no provenance), #39 (input drift and per-plan drift, not behavioural drift) |
| Covered by the **NEW** [agent-threat-gaps](labs/agent-threat-gaps/) lab | 5 | #33 cross-session bleed, #36 false fact spread, #39 silent drift, plus extra practice for #27 spoofed agent (already in multi-agent-trust) and #42 untested defences (red-team labs exist; the new part is testing every **control** and its staleness) |
| Direct hands-on lab **after** this sheet | **40 of 42** | All except #3 and #35 (#35 still partial) |
| No hands-on lab | 1 | #3 image and audio injection (lesson only; a stretch goal in the prompt-injection lab). Multimodal screening needs real OCR and speech-to-text models, which these offline labs avoid |
| No guardrail catalog rule | 1 (plus 2 with only a "closest" rule) | #27 signed inter-agent messages. Closest only: #22 (GR-AGT-009), #33 (GR-AGT-008) |

**Where the infographic's OWASP references need care (verify at source).**
- The group labels on the infographic were partly hard to read. The group tags in the headings above are the ones that match the repo's mappings: the infographic's `LLM03`, `LLM06`, `LLM08` and `LLM09` only make sense with **2026 numbering** (Excessive Agency, Unbounded Consumption, Hidden Context Exposure, Vector and Embedding Weaknesses). In 2025 numbering the same numbers mean Supply Chain, Excessive Agency, Vector and Embedding Weaknesses and Misinformation. Always say the year, or the name.
- "Memory poisoning · LLM09" fits RAG index poisoning (Vector and Embedding Weaknesses, 2026). False fact spread fits Misinformation better (LLM07:2026, which was LLM09:2025), so the label may be using either list.
- OWASP has no item for "untested defences". It is a property of every control, which is why the catalog treats it as a pipeline rule (GR-PIPE-007) and NIST AI RMF puts it under *Measure*.
- Spoofed agents, silent drift and cascading failures have no LLM Top 10 entry: they only exist once agents talk to agents or run for weeks. Use the ASI list for them.

---

## 8. OWASP agentic threats T1–T17 and the Agentic Top 10 ASI01–ASI10

OWASP has two agentic lists, and interviewers mix them up:

- **Agentic AI – Threats and Mitigations** (the "T-codes"): the detailed threat taxonomy, first published in February 2025 (v1.0). The download on the resource page is now **v1.1 (December 2025), which lists T1–T17** (checked 30 Dec 2026). Summaries of v1.0 describe fifteen threats, so T16 and T17 are most likely the v1.1 additions (secondary sources; we could not open the v1.0 file to confirm).
- **OWASP Top 10 for Agentic Applications 2026** (ASI01–ASI10, December 2025): the prioritised top 10. Its own "AI Security Mapping Matrix" maps each ASI entry to T-codes. The table below turns that matrix around, so you can go from a T-code to the ASI entries and then to the lesson and lab in this repo.

| T | Threat (v1.1 name) | ASI entries that cite it (official matrix) | Learn and practise here |
|---|---|---|---|
| T1 | Memory Poisoning | ASI06 | [Permissions 2.9](../05-agent-security/permissions/README.md#29-memory-poisoning-and-context-isolation-week-19); [01-memory-poisoning](../caase-course/ch3-agent-memory-context-and-tool-use/labs/01-memory-poisoning/) |
| T2 | Tool Misuse | ASI02, ASI04 | [Permissions](../05-agent-security/permissions/README.md); rows 7–12 above |
| T3 | Privilege Compromise | ASI03 (the ASI text calls this one-to-one) | [Agent identity](../05-agent-security/agent-identity/README.md); rows 25–29 above |
| T4 | Resource Overload | ASI02, ASI06 | Budgets in [permissions](../05-agent-security/permissions/README.md); [model-dos-context-exhaustion](../caisp-course/ch3-llm-top-10-vulnerabilities/labs/model-dos-context-exhaustion/) |
| T5 | Cascading Hallucination Attacks | ASI08 | [Multi-agent trust 2.5](../05-agent-security/multi-agent-trust/README.md#25-cascading-failures-asi08); [agent-threat-gaps (c)](labs/agent-threat-gaps/) |
| T6 | Intent Breaking & Goal Manipulation | ASI01, ASI06 | [Permissions Part B](../05-agent-security/permissions/README.md) (goal lock); [04-goal-hijack](../caase-course/ch2-agent-reasoning-goals-and-prompt-boundaries/labs/04-goal-hijack/) |
| T7 | Misaligned & Deceptive Behaviors | ASI01, ASI09 | [Monitoring and response](../05-agent-security/monitoring-and-response/README.md); [06-objective-drift-detection](../caase-course/ch2-agent-reasoning-goals-and-prompt-boundaries/labs/06-objective-drift-detection/) |
| T8 | Repudiation & Untraceability | ASI08, ASI09 | [Monitoring 2.3 and 2.7](../05-agent-security/monitoring-and-response/README.md#27-defense-impairment-when-the-agent-or-the-attacker-tampers-with-the-monitoring) (trace store, tamper-evident shipping); [agent-identity lab](../05-agent-security/agent-identity/lab) (hash chain) |
| T9 | Identity Spoofing & Impersonation | *not in the matrix* (this sheet's judgement: ASI03, ASI07) | [Multi-agent trust](../05-agent-security/multi-agent-trust/README.md) (signed envelopes); row 27 above |
| T10 | Overwhelming Human in the Loop | ASI09 | [human-approval-checkpoints](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/human-approval-checkpoints/); [permissions](../05-agent-security/permissions/README.md) (approval) |
| T11 | Unexpected RCE and Code Attacks | ASI04, ASI05 | [Sandboxing](../05-agent-security/sandboxing/README.md); [low-code agent builders](../05-agent-security/low-code-agent-builders/README.md) (code nodes, LC-02) |
| T12 | Agent Communication Poisoning | ASI04, ASI06, ASI07 | [Multi-agent trust](../05-agent-security/multi-agent-trust/README.md); [05-ucp-context-poisoning](../caase-course/ch7-threat-modeling-agents-and-communication-protocols/labs/05-ucp-context-poisoning/) |
| T13 | Rogue Agents in Multi-Agent Systems | ASI04, ASI10 | [Monitoring and response](../05-agent-security/monitoring-and-response/README.md); [rogue-agent-containment](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/rogue-agent-containment/) |
| T14 | Human Attacks on Multi-Agent Systems | ASI10 | [Multi-agent trust 2.7](../05-agent-security/multi-agent-trust/README.md#27-human-attacks-on-multi-agent-systems-owasp-t14) (new; lesson only) |
| T15 | Human Manipulation | ASI10 | [Agent UI deception](../caase-course/ch4-computer-use-browser-and-coding-agents/04-attacking-browser-and-computer-use-agents.md#21-agent-ui-deception-links-clickbait-forged-history-delayed-instructions-and-cloaking); system-rendered approval cards in [permissions Part B](../05-agent-security/permissions/README.md) |
| T16 | Insecure Inter-Agent Protocol Abuse | ASI02, ASI04, ASI07 | [Multi-agent trust](../05-agent-security/multi-agent-trust/README.md); [07-mutual-auth-signing](../caase-course/ch7-threat-modeling-agents-and-communication-protocols/labs/07-mutual-auth-signing/); MCP in [Module 04](../04-mcp-security/) |
| T17 | Supply Chain Compromise | ASI04 | [Multi-agent trust 2.6](../05-agent-security/multi-agent-trust/README.md#26-agent-supply-chain-asi04); rows 19–24 above |

The other direction, straight from the matrix: ASI01 → T6, T7 · ASI02 → T2, T4, T16 · ASI03 → T3 · ASI04 → T17, T2, T11, T12, T13, T16 · ASI05 → T11 · ASI06 → T1, T4, T6, T12 · ASI07 → T12, T16 · ASI08 → T5, T8 · ASI09 → T7, T8, T10 · ASI10 → T13, T14, T15.

**Read the matrix with care.**
- It uses short or older names in places ("T6 Goal Manipulation", "T4 Memory Overload", "T6 Broken Goals", "T12 Shared Memory Poisoning"). Read them as the v1.1 names in the table.
- **T9 is not cited by any ASI entry** in the matrix. If you need one, ASI03 (identity abuse) and ASI07 (inter-agent communication) fit best; say that it is your mapping.
- The matrix's LLM column uses the **2025** LLM numbering (for example LLM06:2025 Excessive Agency). This sheet's other tables use the repo's 2026 numbering. Always say the year.

**Runtime enforcement: the OWASP Agent Control Standard (ACS).** Announced on 1 Sep 2026 together with the 2026 LLM Top 10, ACS is a specification (not a risk list) for how agent platforms expose lifecycle hooks (for example before a tool call and after its result) so that a separate guardian can allow, deny, modify, ask or defer the action, with tracing and an agent bill of materials as optional profiles. Its repository lists release 0.1.6 implementing specification v0.1.0 (checked 30 Dec 2026). The repo's closest hands-on equivalent is the PreToolUse guard in [cybersecurity-track 15, lesson 07](../cybersecurity-track/15-ai-for-security-operations/07-building-a-guarded-soc-agent.md). Page: https://genai.owasp.org/resource/agent-control-standard-acs/

## 9. OWASP Securing Agentic Applications Guide: where each part is taught here

The *Securing Agentic Applications Guide* is the builder's companion to the threat taxonomy: concrete controls by architecture and lifecycle phase. **v1.0** was published in July 2025; **V2, "A Builder & Defender's Guide"**, is Version 2.0 (October 2026 on its cover; the resource page shows 10 Nov 2026). The map below uses V2's chapter titles.

| V2 chapter | What it covers (short) | Where in this repo |
|---|---|---|
| 2 Secure Agentic Architectures | Key components KC1–KC6 (LLM, orchestration, reasoning, memory, tools, operational environment), attack surface per component, sequential / hierarchical / swarm patterns, the agent control plane, identity and delegation, the lethal trifecta / rule of two | [Module 05 reference architecture and lethal trifecta](../05-agent-security/README.md#break-the-lethal-trifecta); [multi-agent trust 2.2](../05-agent-security/multi-agent-trust/README.md#22-multi-agent-architectures-and-their-trust-questions); [agent identity](../05-agent-security/agent-identity/README.md) |
| 3.1 Secure design and development | Threat modelling, prompt hardening, HITL design, memory security, input/output validation, authorisation | [Week 17 threat model](../05-agent-security/README.md#week-17-agent-lifecycle-and-threat-model); [permissions](../05-agent-security/permissions/README.md) |
| 3.2 Secure build and deployment | SAST, dependency scanning, sandboxing, configuration management, pre-deployment testing | [Sandboxing](../05-agent-security/sandboxing/README.md); [harness-security-audit](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/harness-security-audit/); [Module 06](../06-ai-devsecops/) |
| 3.3 Secure operations and runtime | Monitoring and anomaly detection, runtime guardrails, logging and traceability, incident response, security hooks, behavioural circuit breakers and kill switches | [Monitoring and response](../05-agent-security/monitoring-and-response/README.md) (incl. 2.7 Defense Impairment); [multi-agent trust C1](../05-agent-security/multi-agent-trust/README.md#3-defend-it) (circuit breaker); [guarded SOC agent](../cybersecurity-track/15-ai-for-security-operations/07-building-a-guarded-soc-agent.md) (hooks) |
| 4 Enhanced actions per architecture | Single agent, central orchestrator, swarm: authN/authZ, inter-agent communication, trust boundaries | [Multi-agent trust](../05-agent-security/multi-agent-trust/README.md) |
| 5 Key operational capabilities (KC6.1–KC6.6) | API access, code execution, database and RAG access, web use, controlling the PC (files, OS commands), operating critical systems | [Permissions](../05-agent-security/permissions/README.md), [sandboxing](../05-agent-security/sandboxing/README.md), [Module 03 RAG](../03-rag-security/), [CAASE ch4 lessons 04–05](../caase-course/ch4-computer-use-browser-and-coding-agents/README.md), [mini-project](../05-agent-security/mini-project/) |
| 6 Agentic AI and the supply chain | Third-party and generated code, agent cards and registries, MCP tool lifecycle, tool-definition integrity (anti rug-pull), tool output as adversarial input | [Multi-agent trust 2.6](../05-agent-security/multi-agent-trust/README.md#26-agent-supply-chain-asi04); [Module 04 MCP](../04-mcp-security/); [skill-vetting](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/skill-vetting/); [low-code agent builders](../05-agent-security/low-code-agent-builders/README.md) (LC-12) |
| 7 Assuring agentic applications | Assurance case, red teaming, behavioural testing, benchmark selection | [LLM red teaming quick guide](02-llm-red-teaming-quick-guide.md); [agent-threat-gaps (e)](labs/agent-threat-gaps/); [Module 02 security testing](../02-llm-security/security-testing/) |
| 8–9 Secure deployments and runtimes | VM hardening, containing the runtime, securing memory and tools, observability and forensics, identity, cloud hardening, runtime enforcement | [Sandboxing](../05-agent-security/sandboxing/README.md); [Docker](../06-ai-devsecops/docker/); [mini-project](../05-agent-security/mini-project/) |

Use the guide as a design checklist and this repo's labs as the evidence that each control actually blocks something.

---

## Interview quick-fire

<details><summary><b>Name three agent threats that do not exist for a plain chatbot, and the control for each.</b></summary>

Spoofed agent (ASI07): sign inter-agent messages with per-agent keys and reject replays. Cascading failure (ASI08): circuit breakers between agents. Confused deputy (ASI03): act with the user's delegated, scoped identity, never the agent's broad one. All three need more than one agent or a real tool identity.
</details>

<details><summary><b>Memory injection vs cross-session bleed vs false fact spread: what is the difference?</b></summary>

Memory injection: an attacker **writes** an instruction into memory (fix: control who may write, with provenance). Cross-session bleed: legitimate memory is **read** by the wrong user or session (fix: isolate memory per user and session, keyed from the authenticated request). False fact spread: a wrong **fact** is trusted and repeated by other agents (fix: provenance and verification status on every fact, unverified facts cannot drive actions, and a rejected fact is traced through everything derived from it).
</details>

<details><summary><b>How do you detect silent drift in an agent after a model update?</b></summary>

Keep an approved behavioural baseline (tool-call mix, refusal rate, actions per task) and compare every week with the **baseline**, not with last week, using a distribution distance such as Jensen-Shannon divergence. Alert only after the distance stays above a high threshold for two periods and clear only below a lower one (hysteresis), so a one-week spike does not page anyone. Re-baseline only through an approved change, or drift becomes the new normal.
</details>

<details><summary><b>The control register says every guardrail is configured. Why isn't that enough?</b></summary>

"Configured" is not "effective". A control can be in log (shadow) mode, scoped to the wrong agent, or broken by an update. Run one attack per control on a schedule, record PASS / FAIL / ERROR with evidence, treat a broken test as "not proven", and flag controls never tested or not tested within the review period. In the new lab, the egress allowlist was left in shadow mode, and only the harness found it.
</details>

<details><summary><b>Which of the 42 would you fix first in a new agent deployment?</b></summary>

The ones that cap impact whatever the model does: least-privilege tools and scoped, short-lived, per-agent credentials (#7, #26, #28, #29), human approval bound to the exact action with a real preview for irreversible actions (#9, #30), sandbox and egress allowlist (#10, #15), budgets and a tested kill switch (#37, #41), and an external audit log (#40). Classifiers for injection come next. They reduce how often an attack starts, but the hard controls decide how far it gets.
</details>

---

## References

- OWASP Top 10 for Agentic Applications (ASI01–ASI10, Dec 2025) and OWASP Top 10 for LLM Applications: https://genai.owasp.org/ (verify current names and numbers)
- OWASP Top 10 for Agentic Applications for 2026 (its "AI Security Mapping Matrix" is the source of section 8): https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- OWASP *Agentic AI – Threats and Mitigations* (v1.1, Dec 2025, T1–T17): https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/
- OWASP *Securing Agentic Applications Guide* 1.0 (27 Jul 2025): https://genai.owasp.org/resource/securing-agentic-applications-guide-1-0/ · *Securing Agentic Applications V2* (Version 2.0, Oct 2026): https://genai.owasp.org/resource/securing-agentic-applications-v2/
- OWASP Agent Control Standard (ACS): https://genai.owasp.org/resource/agent-control-standard-acs/ · repository: https://github.com/GenAI-Security-Project/agent-control-standard
- Repo mappings: [Agent security: OWASP agentic mapping](../05-agent-security/README.md#owasp-top-10-for-agentic-applications-2026-full-mapping) · [OWASP LLM 2023 vs 2025 vs 2026](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md) · [Guardrail rules catalog](../guardrails/08-rules-catalog.md)
- Related pages: [Agent autonomy levels](../guardrails/11-agent-autonomy-levels.md) · [The AI guardrails stack](../guardrails/10-ai-guardrails-stack.md) · [Types of AI security](01-types-of-ai-security.md) · [LLM red teaming quick guide](02-llm-red-teaming-quick-guide.md)
- The "Agent Security Department: 42 agent threats" infographic (popular social-media graphic; threat and defence names follow it)
