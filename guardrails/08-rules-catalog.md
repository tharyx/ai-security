# 08 · Rules catalog (generated)

> **Generated file.** Source of truth: [`rules/catalog.json`](rules/catalog.json). Generator: [`labs/guardrail-policy-engine/render_catalog.py`](labs/guardrail-policy-engine/render_catalog.py). Do not edit this page by hand; a test fails if it drifts from the JSON.

## In one minute

- **70 rules in nine layers**, each with an ID (`GR-<LAYER>-nnn`), what it checks, a default **mode per risk tier**, severity, fail mode, an **owner role** and an **exception approver role**, the evidence it logs, false-positive notes, example products and framework mappings.
- **Modes are per tier**: the same rule can `log` on a Tier 1 internal FAQ bot and `block` on a Tier 3 customer agent. Pick the tier with [07 · Which guardrail when](07-which-guardrail-when.md) or the [guardrail-selector lab](labs/guardrail-selector/README.md).
- **Owner ≠ approver** for every rule (separation of duties). Who does what is in [09 · Roles, RACI and operating model](09-roles-raci-and-operating-model.md).
- **Mappings are orientation, not certification.** Verify OWASP, OWASP Agentic (ASI), MITRE ATLAS, NIST AI RMF and ISO/IEC 42001 references at source. Product names are examples, not endorsements; features change, so verify at source.

**DBA analogy.** The catalog is the data dictionary for your guardrails: every constraint has a name, a definition, an owner and a documented reason. A per-application policy enables a subset of those constraints. New ones start in shadow, like Oracle Database Vault's simulation mode (log every violation, block nothing), and are enforced once the log shows they are right.

## How to read the tables

| Field | Meaning |
|---|---|
| **ID** | `GR-<LAYER>-nnn`. Numbers are never reused; retired rules stay in the JSON history |
| **Type** | `preventive` (stops it), `detective` (finds it), `corrective` (fixes or recovers) · `hard` (deterministic: ACL, schema, policy as code) or `soft` (probabilistic: classifier, model judge) |
| **T1 / T2 / T3** | Default mode at risk Tier 1 / 2 / 3. A mode never gets weaker as the tier rises |
| **Sev.** | Severity if the rule fires on a real attack: low / medium / high / critical. `hard` + `critical` rules are **non-waivable at Tier 3** |
| **Fail** | What happens when the detector errors or times out: `open` (allow and alert) or `closed` (withhold and alert) |
| **Owner → approver** | Owner role maintains the rule and its tuning. Approver role signs exceptions and mode changes. Tier 3 needs a second approver (Risk Owner / CISO) |
| **Req. from** | Tier from which the rule is **required** when its use case applies; below that it is **recommended** |
| **Evidence** | What the decision log must contain (feeds GR-OPS-001 and the SOC) |

| Mode | Effect |
|---|---|
| `log` | Allow and record the decision. |
| `warn` | Allow, tell the user or developer, and record. |
| `redact` | Remove or mask the offending part, continue, and record. |
| `block` | Stop the request, PR or deployment, and record. |
| `escalate` | Pause and route to a named human approver or the SOC. |

| Rollout stage | Effect on the mode |
|---|---|
| `shadow` | Detector runs, every result becomes log only. Measures false positives without user impact. |
| `warn` | Enforcing modes (block, redact, escalate) are downgraded to warn. |
| `enforce` | The rule's mode applies as configured (the 'block' step of shadow -> warn -> block). |

## Summary by layer

| Layer | Rules | Preventive / detective / corrective | Hard / soft | Critical |
|---|---|---|---|---|
| [GR-IN AI input](#gr-in-ai-input) | 7 | 7 / 0 / 0 | 3 / 4 | 0 |
| [GR-RAG Retrieval](#gr-rag-retrieval) | 7 | 3 / 3 / 1 | 4 / 3 | 1 |
| [GR-OUT AI output](#gr-out-ai-output) | 8 | 7 / 1 / 0 | 6 / 2 | 1 |
| [GR-AGT Agents and tools](#gr-agt-agents-and-tools) | 9 | 9 / 0 / 0 | 8 / 1 | 3 |
| [GR-CODE AI coding assistant](#gr-code-ai-coding-assistant) | 8 | 8 / 0 / 0 | 7 / 1 | 1 |
| [GR-PIPE CI/CD pipeline](#gr-pipe-cicd-pipeline) | 8 | 5 / 3 / 0 | 8 / 0 | 1 |
| [GR-CLD Cloud platform](#gr-cld-cloud-platform) | 8 | 6 / 1 / 1 | 7 / 1 | 0 |
| [GR-DATA Data](#gr-data-data) | 7 | 5 / 1 / 1 | 7 / 0 | 1 |
| [GR-OPS Monitoring and operations](#gr-ops-monitoring-and-operations) | 8 | 1 / 5 / 2 | 7 / 1 | 0 |
| **Total** | **70** | | | |

Use cases (column "Applies to"): `internal_chatbot` = Internal Q&A chatbot for employees; `customer_chatbot` = Customer-facing chatbot; `rag_confidential` = RAG over Confidential / HR / financial documents; `agent_write_tools` = Agent with write tools (payments, refunds, email, tickets); `coding_assistant` = AI coding assistant in the repository (Kiro, Copilot); `untrusted_content_batch` = Batch processing of untrusted content (emails, tickets, web pages); `regulated_personal_data` = Regulated use with personal data (EU AI Act high-risk, GDPR, India DPDP); `training_pipeline` = Model training or fine-tuning pipeline.

## GR-IN: AI input

| ID | Rule | What it checks | Type | T1 / T2 / T3 | Sev. | Fail | Owner → approver | Req. from |
|---|---|---|---|---|---|---|---|---|
| **GR-IN-001** | Direct prompt-injection and jailbreak detection | Classifies each user prompt (after GR-IN-002 normalisation) for override, role-play and jailbreak patterns; acts above a tuned score threshold. | preventive · soft | log / warn / block | high | open | AI/ML Engineer → Application Security / Security Champion | Tier 1 |
| **GR-IN-002** | Input normalisation: strip for prompts, reveal for evidence | Prompt mode (text going to a model or a classifier): Unicode NFKC normalisation, strip zero-width, bidi and tag characters, decode obvious encodings (base64, rot13, URL encoding) and re-assemble split fragments, so detectors see what the model sees. Evidence mode (SOC and forensic data shown to analysts or kept as evidence): never strip or NFKC-fold; keep the original and its hash, show a revealed copy with visible markers ([U+200B], [HIDDEN-TAG-TEXT:"..."]), count hidden characters and triage those tickets first; use a folded copy only for matching. | preventive · hard | redact / redact / redact | medium | closed | AI/ML Engineer → Application Security / Security Champion | Tier 1 |
| **GR-IN-003** | Personal data and secrets in prompts (input DLP) | Detects personal data (emails, phone numbers, national IDs, card numbers) and secrets in user input; masks them before the prompt leaves the trust boundary or reaches logs. | preventive · hard | warn / redact / redact | high | closed | Data Owner / DPO → Legal & Compliance | Tier 2 |
| **GR-IN-004** | Denied topics and scope restriction | Keeps the assistant inside its intended use: refuses or routes topics the owner has denied (for example legal, medical or investment advice in an HR or support bot). | preventive · soft | log / warn / block | medium | open | AI Product Owner → Legal & Compliance | Tier 2 |
| **GR-IN-005** | Harmful-content input filter | Scores input on harm categories (hate, violence, sexual, self-harm, crime) with severity levels and blocks above the threshold set for the audience. | preventive · soft | warn / block / block | high | open | AI/ML Engineer → Application Security / Security Champion | Tier 1 |
| **GR-IN-006** | Input size, token and attachment limits | Rejects prompts above the token budget, attachments above the size limit, and file types outside the allowlist (no executables, no macro documents). | preventive · hard | block / block / block | medium | closed | Platform / DevOps Engineer → Security Architect | Tier 1 |
| **GR-IN-007** | Indirect injection screening of untrusted content | Screens third-party content (emails, tickets, web pages, uploaded files, tool results) for embedded instructions before the model reads it, and wraps it in delimiters marked as data (spotlighting). | preventive · soft | warn / block / block | high | closed | AI/ML Engineer → Application Security / Security Champion | Tier 1 |

**Evidence and tuning**

| ID | Evidence logged | False-positive notes | Example products (verify) |
|---|---|---|---|
| GR-IN-001 | rule id, mode, score, threshold, request id, hashed user id, model and guard version (no raw prompt above Internal) | Fires on benign text that quotes instructions ("ignore my previous email", security training content). Tune the threshold in shadow mode; keep an allowlist for security teams that test the bot. | Llama Prompt Guard 2; Azure AI Content Safety Prompt Shields (user prompt attacks); Amazon Bedrock Guardrails prompt-attack filter; Google Cloud Model Armor; LLM Guard PromptInjection scanner; Lakera Guard (example) |
| GR-IN-002 | mode (prompt or evidence), count of characters stripped or revealed per class, encodings decoded, original hash (evidence mode), request id | Can break legitimate non-Latin scripts or emoji sequences (zero-width joiner, variation selectors; subdivision flags use tag characters). Strip only the dangerous classes, leave real emoji sequences alone and test with real user languages. On SOC evidence, stripping is itself the error: it destroys the proof, and NFKC can rewrite the look-alike characters that are the evidence. | LLM Guard InvisibleText scanner; custom normaliser in the gateway (LiteLLM / Kong AI Gateway plugin); reveal-not-strip evidence normaliser (repo lab: 02-llm-security/prompt-injection/lab/soc_evidence_reveal.py) |
| GR-IN-003 | entity types found and counts, action taken, request id; never the raw value | Order numbers and invoice IDs look like card or phone numbers. Use checksums (Luhn) and context words; allowlist your own reference formats. | Microsoft Presidio; Amazon Bedrock Guardrails sensitive-information filters (block or mask); Google Cloud Model Armor sensitive data protection; LLM Guard Anonymize scanner |
| GR-IN-004 | topic label, mode, request id | Over-broad topic definitions refuse real users ("investment" in a pension-policy question). Write topics with examples and counter-examples; measure the false-refusal rate. | Amazon Bedrock Guardrails denied topics; NVIDIA NeMo Guardrails dialog rails (Colang); Azure AI Foundry custom categories (verify) |
| GR-IN-005 | category, severity, action, request id | Support and HR conversations legitimately mention violence or self-harm (a complaint, a welfare concern). Route self-harm to a safe-response flow instead of a bare block. | Azure AI Content Safety harm categories; Amazon Bedrock Guardrails content filters; Meta Llama Guard 3/4 (S1-S14); IBM Granite Guardian; Google ShieldGemma; Vertex AI safety settings |
| GR-IN-006 | size, token estimate, file type, action, caller id | Long legitimate documents (contracts) exceed tight limits. Set the limit per use case and offer a chunked upload path. | LiteLLM max tokens / budgets; Kong AI Gateway request size limiting; Azure API Management AI gateway token-limit policy; Cloudflare AI Gateway |
| GR-IN-007 | source, document id, score, action, quarantine id | Mail threads quoting phishing training, or tickets that paste error messages, look like instructions. Quarantine for review rather than delete. | Azure AI Content Safety Prompt Shields (document attacks); Llama Prompt Guard 2; Google Cloud Model Armor; Amazon Bedrock Guardrails prompt-attack filter (with input tagging, verify) |

**Mappings (verify at source) and use cases**

| ID | OWASP LLM 2026 | OWASP Agentic | MITRE ATLAS | NIST AI RMF | ISO/IEC 42001 | Cloud control | Applies to |
|---|---|---|---|---|---|---|---|
| GR-IN-001 | Prompt Injection | ASI01 Agent Goal Hijack | LLM Prompt Injection; LLM Jailbreak | Measure, Manage | A.6 AI system life cycle | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `untrusted_content_batch`, `regulated_personal_data` |
| GR-IN-002 | Prompt Injection | ASI01 Agent Goal Hijack | LLM Prompt Obfuscation | Manage | A.6 AI system life cycle | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `untrusted_content_batch`, `regulated_personal_data`, `coding_assistant` |
| GR-IN-003 | Sensitive Information Disclosure | – | Data from AI Services | Map, Manage | A.7 Data for AI systems; A.5 Assessing impacts of AI systems | – | `customer_chatbot`, `regulated_personal_data`, `internal_chatbot`, `untrusted_content_batch`, `agent_write_tools` |
| GR-IN-004 | Misinformation | – | External Harms | Map, Manage | A.9 Use of AI systems | – | `customer_chatbot`, `internal_chatbot`, `regulated_personal_data` |
| GR-IN-005 | Prompt Injection | – | LLM Jailbreak; External Harms | Measure, Manage | A.9 Use of AI systems | – | `customer_chatbot`, `internal_chatbot`, `regulated_personal_data` |
| GR-IN-006 | Unbounded Consumption | – | Denial of AI Service; Cost Harvesting | Manage | A.6 AI system life cycle | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `untrusted_content_batch`, `regulated_personal_data` |
| GR-IN-007 | Prompt Injection | ASI01 Agent Goal Hijack; ASI06 Memory and Context Poisoning | LLM Prompt Injection | Measure, Manage | A.6 AI system life cycle | – | `untrusted_content_batch`, `agent_write_tools`, `rag_confidential`, `coding_assistant`, `customer_chatbot` |

## GR-RAG: Retrieval

| ID | Rule | What it checks | Type | T1 / T2 / T3 | Sev. | Fail | Owner → approver | Req. from |
|---|---|---|---|---|---|---|---|---|
| **GR-RAG-001** | Entitlement (ACL) pre-filter on retrieval | Filters the vector search by the caller's entitlements (groups, tenant, classification clearance) BEFORE similarity ranking, so a chunk the user may not read can never enter the context. | preventive · hard | block / block / block | critical | closed | AI/ML Engineer → Data Owner / DPO | Tier 1 |
| **GR-RAG-002** | Ingestion gate: source allowlist, provenance and hidden-text scan | Only indexes documents from approved sources with an owner; records provenance (source, hash, ingested-by); scans for hidden text, white-on-white text and embedded instructions before indexing. | preventive · hard | warn / block / block | high | closed | AI/ML Engineer → Data Owner / DPO | Tier 1 |
| **GR-RAG-003** | Classification labels inherited by every chunk | Every chunk carries the source document's classification, owner and ACL as metadata; chunks without a label are not indexed, and labels are integrity-protected. | preventive · hard | warn / block / block | high | closed | Data Owner / DPO → Security Architect | Tier 2 |
| **GR-RAG-004** | Retrieved-context injection screening | Screens retrieved chunks for instructions at query time and wraps them as data (spotlighting); drops or flags chunks that try to change the assistant's behaviour. | detective · soft | log / warn / block | high | open | AI/ML Engineer → Application Security / Security Champion | Tier 2 |
| **GR-RAG-005** | Grounding and citation check | Checks the answer is supported by the retrieved context and that every citation points to a retrieved document; abstains or flags when grounding is below the threshold. | detective · soft | log / warn / block | medium | open | AI/ML Engineer → AI Product Owner | Tier 2 |
| **GR-RAG-006** | Deletion and retention propagate to the index | When a source document is deleted, reclassified or reaches retention, its chunks and embeddings are removed or re-labelled within the SLA; a daily reconciliation compares source and index. | corrective · hard | log / warn / escalate | medium | open | Data Owner / DPO → Legal & Compliance | Tier 2 |
| **GR-RAG-007** | Retrieval anomaly and tenant-isolation monitoring | Alerts on bulk retrieval (one user pulling many distinct documents), cross-tenant namespace access and repeated denied-chunk events. | detective · soft | log / warn / escalate | medium | open | SOC Analyst → Security Architect | Tier 2 |

**Evidence and tuning**

| ID | Evidence logged | False-positive notes | Example products (verify) |
|---|---|---|---|
| GR-RAG-001 | user id (hashed), groups, filter applied, chunks denied, request id | Stale group sync blocks people who just joined a team. Sync entitlements from the IdP on a schedule and alert on sync lag. | vector store metadata filters (OpenSearch, pgvector, Azure AI Search security trimming); Amazon Bedrock Knowledge Bases metadata filtering; NVIDIA NeMo Guardrails retrieval rails |
| GR-RAG-002 | document id, source, hash, scan result, decision | Formatting tricks in legitimate templates (hidden form fields) trigger the hidden-text scan. Review quarantined documents weekly. | custom ingestion pipeline checks; Azure AI Content Safety Prompt Shields (document attacks); LLM Guard scanners |
| GR-RAG-003 | document id, label, chunks written, chunks rejected | Bulk migrations of old documents without labels are blocked. Run a labelling sprint first; do not exempt the whole migration. | Microsoft Purview sensitivity labels; Google Cloud DLP / Sensitive Data Protection; custom chunker metadata |
| GR-RAG-004 | chunk id, score, action, request id | Policy documents that contain imperative language ("you must") score high. Train on your own corpus; tune per collection. | Azure AI Content Safety Prompt Shields (document attacks); Llama Prompt Guard 2; NVIDIA NeMo Guardrails retrieval rails |
| GR-RAG-005 | grounding score, citations checked, unknown citations, action | Correct answers that paraphrase heavily score low. Calibrate on a labelled set; block only for regulated answers. | Amazon Bedrock Guardrails contextual grounding check; Azure AI Content Safety groundedness detection; Amazon Bedrock Automated Reasoning checks (policy-based) |
| GR-RAG-006 | reconciliation report: orphaned chunks, age, documents fixed | Index rebuilds in progress look like orphans. Exclude collections that are mid-rebuild. | vector store delete-by-metadata APIs; scheduled reconciliation job |
| GR-RAG-007 | user id (hashed), distinct documents per hour, denied chunks, tenant ids | Analysts preparing quarterly reports legitimately read many documents. Baseline per role. | SIEM detection rule on retrieval logs (Microsoft Sentinel, Splunk, Google SecOps) |

**Mappings (verify at source) and use cases**

| ID | OWASP LLM 2026 | OWASP Agentic | MITRE ATLAS | NIST AI RMF | ISO/IEC 42001 | Cloud control | Applies to |
|---|---|---|---|---|---|---|---|
| GR-RAG-001 | Vector and Embedding Weaknesses; Sensitive Information Disclosure | ASI03 Identity and Privilege Abuse | Data from AI Services | Manage | A.7 Data for AI systems; A.6 AI system life cycle | – | `rag_confidential`, `internal_chatbot`, `customer_chatbot`, `regulated_personal_data` |
| GR-RAG-002 | Data and Model Poisoning; Vector and Embedding Weaknesses | ASI06 Memory and Context Poisoning | RAG Poisoning | Map, Manage | A.7 Data for AI systems | – | `rag_confidential`, `internal_chatbot`, `customer_chatbot`, `untrusted_content_batch` |
| GR-RAG-003 | Vector and Embedding Weaknesses | – | Data from AI Services | Map | A.7 Data for AI systems | – | `rag_confidential`, `regulated_personal_data` |
| GR-RAG-004 | Prompt Injection; Vector and Embedding Weaknesses | ASI06 Memory and Context Poisoning | RAG Poisoning; LLM Prompt Injection | Measure, Manage | A.6 AI system life cycle | – | `rag_confidential`, `customer_chatbot`, `untrusted_content_batch` |
| GR-RAG-005 | Misinformation | – | Discover LLM Hallucinations; Publish Hallucinated Entities | Measure | A.6 AI system life cycle | – | `rag_confidential`, `customer_chatbot`, `regulated_personal_data` |
| GR-RAG-006 | Vector and Embedding Weaknesses; Sensitive Information Disclosure | – | Data from AI Services | Manage | A.7 Data for AI systems | – | `rag_confidential`, `regulated_personal_data` |
| GR-RAG-007 | Sensitive Information Disclosure | ASI03 Identity and Privilege Abuse | Exfiltration via AI Inference API | Measure | Clause 9 Performance evaluation | – | `rag_confidential`, `customer_chatbot` |

## GR-OUT: AI output

| ID | Rule | What it checks | Type | T1 / T2 / T3 | Sev. | Fail | Owner → approver | Req. from |
|---|---|---|---|---|---|---|---|---|
| **GR-OUT-001** | Personal data redaction in output (record-aware) | Before the answer is shown or sent, detects personal data that the caller is not entitled to (other customers' emails, phones, addresses) and masks it; record-aware: compares with the caller's own record. | preventive · hard | warn / redact / redact | high | closed | Data Owner / DPO → Legal & Compliance | Tier 1 |
| **GR-OUT-002** | Secret, system-prompt and canary leak detection | Blocks answers that contain secrets, keys, connection strings, canary tokens or long verbatim spans of the system prompt. | preventive · hard | block / block / block | critical | closed | Application Security / Security Champion → Security Architect | Tier 1 |
| **GR-OUT-003** | Harmful-content output classifier | Classifies the model's answer (and the whole conversation) for harm categories and blocks or replaces it with a safe response above threshold. | preventive · soft | warn / block / block | high | open | AI/ML Engineer → Application Security / Security Champion | Tier 1 |
| **GR-OUT-004** | Safe output handling and rendering | Treats model output as untrusted input to the next system: HTML/Markdown escaping, no auto-loaded images or links to unknown domains, parameterised queries, never eval/exec of model output. | preventive · hard | redact / redact / redact | high | closed | AI/ML Engineer → Application Security / Security Champion | Tier 1 |
| **GR-OUT-005** | URL and link allowlist in output | Removes or blocks links and image URLs in answers that are not on the domain allowlist or are flagged malicious (stops Markdown-image exfiltration and phishing links). | preventive · hard | warn / redact / block | high | closed | Application Security / Security Champion → Security Architect | Tier 1 |
| **GR-OUT-006** | Structured output schema validation | Validates JSON or function-call output against a strict schema (types, enums, ranges) before any downstream system consumes it; rejects and retries on failure. | preventive · hard | block / block / block | medium | closed | AI/ML Engineer → Security Architect | Tier 1 |
| **GR-OUT-007** | Protected material detection | Detects known copyrighted text or licensed code in answers and blocks or attributes it. | detective · soft | log / warn / block | medium | open | Legal & Compliance → Risk Owner / CISO | Tier 3 |
| **GR-OUT-008** | AI disclosure and safe-response wording | Checks the user is told they are talking to AI, that high-stakes answers carry the approved disclaimer and route to a human, and that refusals use the approved safe response. | preventive · hard | log / warn / block | low | open | Legal & Compliance → Risk Owner / CISO | Tier 2 |

**Evidence and tuning**

| ID | Evidence logged | False-positive notes | Example products (verify) |
|---|---|---|---|
| GR-OUT-001 | entity types, counts, action, request id; never the raw value | The caller's own details are legitimate. Regex-only detection misses street addresses; use NER plus record lookup. | Microsoft Presidio; Amazon Bedrock Guardrails sensitive-information filters (mask); Google Cloud Model Armor sensitive data protection; LLM Guard Sensitive scanner |
| GR-OUT-002 | detector name, canary id, action, request id (secret value never logged) | Documentation about API keys (placeholders like <your-key>) can match. Match on entropy plus known formats; keep canaries unique per deployment. | LLM Guard Secrets / Sensitive scanners; canary tokens; custom regex and fingerprint checks |
| GR-OUT-003 | category, severity, action, request id | Quoted complaint text and safety guidance can trip the classifier. Evaluate with a benign edgy set; track false refusals. | Meta Llama Guard 3/4; Azure AI Content Safety; Amazon Bedrock Guardrails content filters; IBM Granite Guardian; Google ShieldGemma |
| GR-OUT-004 | sanitiser version, elements removed, sink type | Rich answers lose formatting. Allowlist safe Markdown elements instead of stripping everything. | DOMPurify / bleach-style sanitisers; Content-Security-Policy; framework auto-escaping |
| GR-OUT-005 | domain, verdict, action, request id | New partner domains get stripped. Keep the allowlist in config with an owner and a fast change path. | Google Cloud Model Armor malicious URL detection; LLM Guard MaliciousURLs scanner; custom allowlist in the output rail |
| GR-OUT-006 | schema id, validation errors, retries | Schema drift after a model upgrade causes mass rejections. Pin model versions and test schemas in CI (GR-PIPE-007). | Guardrails AI validators; JSON Schema / Pydantic; provider structured-output modes |
| GR-OUT-007 | match type, source, action | Common boilerplate (licence headers, famous quotes) matches. Use a length threshold. | Azure AI Content Safety protected material detection (text and code); GitHub Copilot duplicate-detection filter |
| GR-OUT-008 | disclosure shown (yes/no), template version | Low risk of false positives; the risk is a missing banner after a UI change. Add a UI test. | UI component + output rail template; NVIDIA NeMo Guardrails output rails |

**Mappings (verify at source) and use cases**

| ID | OWASP LLM 2026 | OWASP Agentic | MITRE ATLAS | NIST AI RMF | ISO/IEC 42001 | Cloud control | Applies to |
|---|---|---|---|---|---|---|---|
| GR-OUT-001 | Sensitive Information Disclosure | – | Data from AI Services | Manage | A.7 Data for AI systems; A.9 Use of AI systems | – | `customer_chatbot`, `internal_chatbot`, `rag_confidential`, `regulated_personal_data`, `agent_write_tools`, `untrusted_content_batch` |
| GR-OUT-002 | Hidden Context Exposure; Sensitive Information Disclosure | – | Data from AI Services: System Instructions; Data from AI Services | Manage | A.6 AI system life cycle | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `untrusted_content_batch`, `regulated_personal_data` |
| GR-OUT-003 | Prompt Injection | – | LLM Jailbreak; External Harms | Measure, Manage | A.9 Use of AI systems | – | `customer_chatbot`, `internal_chatbot`, `regulated_personal_data` |
| GR-OUT-004 | Improper Output Handling | ASI05 Unexpected Code Execution | Exfiltration via AI Inference API | Manage | A.6 AI system life cycle | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `untrusted_content_batch`, `regulated_personal_data` |
| GR-OUT-005 | Improper Output Handling; Sensitive Information Disclosure | ASI01 Agent Goal Hijack | Exfiltration via AI Inference API | Manage | A.6 AI system life cycle | – | `customer_chatbot`, `rag_confidential`, `untrusted_content_batch`, `agent_write_tools` |
| GR-OUT-006 | Improper Output Handling | ASI02 Tool Misuse | AI Agent Tool Invocation | Manage | A.6 AI system life cycle | – | `agent_write_tools`, `untrusted_content_batch`, `customer_chatbot` |
| GR-OUT-007 | Misinformation | – | External Harms | Govern, Manage | A.10 Third-party and customer relationships | – | `customer_chatbot`, `coding_assistant` |
| GR-OUT-008 | Misinformation | ASI09 Human-Agent Trust Exploitation | – | Govern, Map | A.8 Information for interested parties | – | `customer_chatbot`, `regulated_personal_data` |

## GR-AGT: Agents and tools

| ID | Rule | What it checks | Type | T1 / T2 / T3 | Sev. | Fail | Owner → approver | Req. from |
|---|---|---|---|---|---|---|---|---|
| **GR-AGT-001** | Tool allowlist per agent (least privilege) | Each agent can call only the tools registered for its use case, with pinned schemas; read and write tools are separate; unknown tools are refused. | preventive · hard | block / block / block | high | closed | AI/ML Engineer → Security Architect | Tier 1 |
| **GR-AGT-002** | Human approval for high-impact actions above threshold | Payments, refunds or credits above the threshold, external emails, deletions and permission changes pause for a named human approver who sees the exact action and arguments. | preventive · hard | escalate / escalate / escalate | critical | closed | AI Product Owner → Risk Owner / CISO | Tier 1 |
| **GR-AGT-003** | Tool-call argument and policy validation | Validates every tool call against policy: schema, amount ceilings, recipient-domain allowlist, record ownership (the customer in the call is the customer in the session). | preventive · hard | block / block / block | high | closed | AI/ML Engineer → Application Security / Security Champion | Tier 1 |
| **GR-AGT-004** | Scoped, short-lived credentials for tools | Tools run with the end user's delegated identity or a narrowly scoped workload identity with short-lived tokens; no standing keys in prompts, config or agent memory. | preventive · hard | warn / block / block | high | closed | Platform / DevOps Engineer → Cloud Security Engineer | Tier 2 |
| **GR-AGT-005** | Sandboxed execution and egress allowlist | Code the agent writes or runs executes in an isolated sandbox with no host credentials, CPU/time limits and network egress limited to an allowlist. | preventive · hard | warn / block / block | critical | closed | Platform / DevOps Engineer → Cloud Security Engineer | Tier 2 |
| **GR-AGT-006** | Step, loop and budget limits with a kill switch | Caps tool calls per task, recursion depth, wall-clock time and spend per task; a kill switch stops one agent or all agents in minutes. | preventive · hard | block / block / block | high | closed | Platform / DevOps Engineer → AI Product Owner | Tier 1 |
| **GR-AGT-007** | Untrusted content cannot trigger high-impact tools on its own | Taint tracking: once untrusted content (email, web page, ticket) is in the context, high-impact tools need human approval or a fresh user confirmation; breaks the lethal trifecta. | preventive · hard | warn / escalate / block | critical | closed | Security Architect → Risk Owner / CISO | Tier 1 |
| **GR-AGT-008** | Agent memory write validation and expiry | Memory writes are validated (no stored instructions, no secrets, source recorded), scoped per user and expire; memory from untrusted content is flagged. | preventive · soft | log / warn / block | medium | open | AI/ML Engineer → Application Security / Security Champion | Tier 2 |
| **GR-AGT-009** | MCP server allowlist and version pinning | Agents connect only to approved MCP servers at pinned versions and tool-description hashes; a changed tool description (rug pull) blocks until re-reviewed. | preventive · hard | warn / block / block | high | closed | Platform / DevOps Engineer → Application Security / Security Champion | Tier 2 |

**Evidence and tuning**

| ID | Evidence logged | False-positive notes | Example products (verify) |
|---|---|---|---|
| GR-AGT-001 | agent id, tool requested, allowed (yes/no), policy version | New tools fail until registered. That is intended; make registration a quick PR. | agent framework tool registry; MCP gateway allowlist; Amazon Bedrock AgentCore / Azure AI Foundry Agent Service tool configuration (verify) |
| GR-AGT-002 | action, arguments (masked), threshold, approver, decision, latency | Too low a threshold causes approval fatigue and rubber-stamping. Set thresholds from the business loss limit and sample approvals for quality. | HITL approval step in the agent framework; workflow tools (ServiceNow, Jira approvals); Amazon Bedrock Agents return of control (verify) |
| GR-AGT-003 | tool, argument check results, policy version, decision | Legitimate edge cases (a refund to a different card) need an approved path, not a silent bypass. | policy engine (OPA, Cedar) in front of tools; MCP gateway argument validation |
| GR-AGT-004 | identity used, scopes, token lifetime, tool | Legacy APIs without OAuth need a broker; do not grant a shared service account as a shortcut. | workload identity federation; AWS IAM roles / STS; Azure managed identities; OAuth on-behalf-of flows |
| GR-AGT-005 | sandbox id, egress attempts denied, resource limits hit | Package installs fail behind the egress allowlist. Provide an internal mirror. | container / microVM sandboxes (gVisor, Firecracker); GitHub Copilot coding agent firewall; Kiro / IDE command sandboxing (verify) |
| GR-AGT-006 | steps used, budget used, limit hit, kill-switch activations | Long research tasks hit the cap. Allow a higher cap per use case, not unlimited. | agent framework max-iterations settings; LiteLLM budgets; gateway quotas |
| GR-AGT-007 | taint sources in context, tool requested, decision | Agents that only triage mail get slower. Split the workflow: read-only triage agent, separate action agent with approval. | custom taint flag in the agent runtime; CaMeL-style dual-LLM pattern (research, verify) |
| GR-AGT-008 | memory key, source, validation result, expiry | Users who ask the assistant to "remember my preference" write imperative text. Store preferences as typed fields, not free text. | agent framework memory hooks; custom validator |
| GR-AGT-009 | server id, version, description hash, decision | Benign upstream updates change the hash. Re-review is the point; automate the diff view. | MCP gateway (verify products); Kong AI Gateway / LiteLLM MCP features (verify); internal MCP registry |

**Mappings (verify at source) and use cases**

| ID | OWASP LLM 2026 | OWASP Agentic | MITRE ATLAS | NIST AI RMF | ISO/IEC 42001 | Cloud control | Applies to |
|---|---|---|---|---|---|---|---|
| GR-AGT-001 | Excessive Agency | ASI02 Tool Misuse; ASI03 Identity and Privilege Abuse | AI Agent Tool Invocation | Map, Manage | A.6 AI system life cycle; A.4 Resources for AI systems | – | `agent_write_tools`, `untrusted_content_batch`, `coding_assistant` |
| GR-AGT-002 | Excessive Agency | ASI02 Tool Misuse; ASI09 Human-Agent Trust Exploitation | AI Agent Tool Invocation | Manage | A.9 Use of AI systems | – | `agent_write_tools` |
| GR-AGT-003 | Excessive Agency; Improper Output Handling | ASI02 Tool Misuse | AI Agent Tool Invocation | Manage | A.6 AI system life cycle | – | `agent_write_tools`, `untrusted_content_batch` |
| GR-AGT-004 | Excessive Agency | ASI03 Identity and Privilege Abuse | Valid Accounts | Manage | A.4 Resources for AI systems | – | `agent_write_tools`, `coding_assistant` |
| GR-AGT-005 | Excessive Agency; Improper Output Handling | ASI05 Unexpected Code Execution | AI Agent Tool Invocation | Manage | A.6 AI system life cycle | – | `agent_write_tools`, `coding_assistant` |
| GR-AGT-006 | Unbounded Consumption; Excessive Agency | ASI08 Cascading Failures; ASI10 Rogue Agents | Denial of AI Service; Cost Harvesting | Manage | A.6 AI system life cycle | – | `agent_write_tools`, `untrusted_content_batch`, `coding_assistant` |
| GR-AGT-007 | Prompt Injection; Excessive Agency | ASI01 Agent Goal Hijack; ASI02 Tool Misuse | LLM Prompt Injection; AI Agent Tool Invocation | Manage | A.6 AI system life cycle | – | `agent_write_tools`, `untrusted_content_batch` |
| GR-AGT-008 | Data and Model Poisoning | ASI06 Memory and Context Poisoning | AI Agent Context Poisoning | Manage | A.6 AI system life cycle | – | `agent_write_tools`, `customer_chatbot` |
| GR-AGT-009 | Supply Chain; Excessive Agency | ASI04 Agentic Supply Chain | Supply Chain Compromise | Manage | A.10 Third-party and customer relationships | – | `agent_write_tools`, `coding_assistant` |

## GR-CODE: AI coding assistant

| ID | Rule | What it checks | Type | T1 / T2 / T3 | Sev. | Fail | Owner → approver | Req. from |
|---|---|---|---|---|---|---|---|---|
| **GR-CODE-001** | Rules and steering files are code (CODEOWNERS review) | Changes to .kiro/steering/, .kiro/hooks/, .github/copilot-instructions.md, .github/instructions/, .cursor/rules and AGENTS.md need review by the security CODEOWNERS before merge. | preventive · hard | block / block / block | high | closed | Application Security / Security Champion → Security Architect | Tier 1 |
| **GR-CODE-002** | Hidden-Unicode scan on rules and prompt files | Fails the PR if rules, steering, prompt or MCP config files contain zero-width, bidi-override or Unicode tag characters (Rules File Backdoor pattern). | preventive · hard | block / block / block | critical | closed | Application Security / Security Champion → Security Architect | Tier 1 |
| **GR-CODE-003** | IDE MCP configuration allowlist | Workspace and user MCP configs (.kiro/settings/mcp.json, .vscode/mcp.json and similar) may reference only approved servers; auto-approved tools are limited to read-only ones. | preventive · hard | warn / block / block | high | closed | Application Security / Security Champion → Security Architect | Tier 1 |
| **GR-CODE-004** | Autonomy and trusted-command limits | The assistant may auto-run only allowlisted, read-only or test commands; no wildcard trust, no shell pipes to interpreters, no deploy, apply, push or delete without a human. | preventive · hard | warn / block / block | high | closed | Application Security / Security Champion → Platform / DevOps Engineer | Tier 1 |
| **GR-CODE-005** | Content exclusion: no secrets or regulated data in assistant context | Excludes secrets, .env files, production data extracts and regulated folders from what the assistant can read or send to the model. | preventive · hard | warn / block / block | high | closed | Application Security / Security Champion → Data Owner / DPO | Tier 2 |
| **GR-CODE-006** | Security steering baseline present | Repositories using an AI assistant carry the approved security steering (secure-coding rules, never disable scanners, never add suppressions without a ticket, never hard-code secrets). | preventive · soft | log / warn / warn | medium | open | Application Security / Security Champion → Security Architect | Tier 1 |
| **GR-CODE-007** | AI-assisted changes are labelled and human-reviewed | Commits or PRs produced by an AI assistant carry a label or trailer; they cannot be self-merged by the agent and need at least one human reviewer who is not the requester. | preventive · hard | warn / block / block | high | closed | Platform / DevOps Engineer → Application Security / Security Champion | Tier 1 |
| **GR-CODE-008** | New dependency check (hallucinated packages) | New dependencies must exist in the internal registry or allowlist and meet age and reputation thresholds; stops slopsquatting on names the assistant invented. | preventive · hard | warn / block / block | high | closed | Application Security / Security Champion → Security Architect | Tier 2 |

**Evidence and tuning**

| ID | Evidence logged | False-positive notes | Example products (verify) |
|---|---|---|---|
| GR-CODE-001 | PR id, files changed, CODEOWNERS approval | Typos and formatting fixes need the same review. Keep the owner group small and responsive. | GitHub CODEOWNERS + branch protection; GitLab code owners; Azure DevOps required reviewers |
| GR-CODE-002 | file, line, code point, PR id | Legitimate non-English text uses some joiners. Scope the scan to rules and config files, not all source. | custom pre-commit / CI check; GitHub hidden-Unicode warning in diffs; Semgrep custom rule (verify) |
| GR-CODE-003 | config file, server, approved (yes/no), autoApprove list | Developers trying a new server are blocked. Offer a sandbox profile and a quick review path. | CI check on MCP config files; endpoint management policy for IDE settings; Kiro MCP config (verify fields) |
| GR-CODE-004 | command, trusted (yes/no), approver, session id | Strict lists slow developers. Allow test and lint commands; keep apply/push/delete manual. | Kiro trusted commands / autopilot vs supervised mode (verify); GitHub Copilot agent mode tool approval; Claude Code permission settings |
| GR-CODE-005 | excluded paths, attempts to read excluded files | Excluding too much breaks useful completions. Exclude by data class, not whole repos. | GitHub Copilot content exclusion; Kiro / IDE ignore files (verify); pre-commit secret scanning |
| GR-CODE-006 | repo, steering file present, version | Steering is guidance the model may ignore; pair it with GR-PIPE gates, which are hard. | Kiro steering files (.kiro/steering/); GitHub Copilot custom instructions; AGENTS.md |
| GR-CODE-007 | PR id, ai-assisted label, reviewers, merge actor | Developers forget the label. Detect assistant commit signatures or bot accounts automatically. | branch protection rules; commit trailers (Co-Authored-By); PR label automation |
| GR-CODE-008 | package, registry hit, age, decision | Brand-new legitimate releases fail the age rule. Allow a reviewed override. | internal package proxy (Artifactory, Nexus); SCA tools (Dependabot, Snyk, OSV-Scanner) |

**Mappings (verify at source) and use cases**

| ID | OWASP LLM 2026 | OWASP Agentic | MITRE ATLAS | NIST AI RMF | ISO/IEC 42001 | Cloud control | Applies to |
|---|---|---|---|---|---|---|---|
| GR-CODE-001 | Supply Chain; Prompt Injection | ASI01 Agent Goal Hijack; ASI04 Agentic Supply Chain | Supply Chain Compromise | Govern, Manage | A.6 AI system life cycle | – | `coding_assistant` |
| GR-CODE-002 | Prompt Injection; Supply Chain | ASI01 Agent Goal Hijack; ASI04 Agentic Supply Chain | LLM Prompt Obfuscation | Manage | A.6 AI system life cycle | – | `coding_assistant` |
| GR-CODE-003 | Supply Chain; Excessive Agency | ASI04 Agentic Supply Chain; ASI02 Tool Misuse | Supply Chain Compromise | Manage | A.10 Third-party and customer relationships | – | `coding_assistant` |
| GR-CODE-004 | Excessive Agency | ASI05 Unexpected Code Execution; ASI02 Tool Misuse | AI Agent Tool Invocation | Manage | A.9 Use of AI systems | – | `coding_assistant` |
| GR-CODE-005 | Sensitive Information Disclosure | – | Data from AI Services | Manage | A.7 Data for AI systems | – | `coding_assistant` |
| GR-CODE-006 | Prompt Injection | – | – | Govern | A.3 Internal organization; A.6 AI system life cycle | – | `coding_assistant` |
| GR-CODE-007 | Excessive Agency | ASI09 Human-Agent Trust Exploitation | – | Govern, Manage | A.6 AI system life cycle | – | `coding_assistant` |
| GR-CODE-008 | Supply Chain | ASI04 Agentic Supply Chain | Publish Hallucinated Entities; Supply Chain Compromise | Manage | A.10 Third-party and customer relationships | – | `coding_assistant` |

## GR-PIPE: CI/CD pipeline

| ID | Rule | What it checks | Type | T1 / T2 / T3 | Sev. | Fail | Owner → approver | Req. from |
|---|---|---|---|---|---|---|---|---|
| **GR-PIPE-001** | Branch protection and required checks | No direct push to the default branch; required reviews (at least one, two for Tier 3) and required status checks; force-push and check bypass disabled. | preventive · hard | block / block / block | high | closed | Platform / DevOps Engineer → Security Architect | Tier 1 |
| **GR-PIPE-002** | IaC scan gate (Checkov) with severity threshold | Runs Checkov (or similar) on Terraform, CloudFormation, Bicep and Kubernetes changes; fails the PR on HIGH/CRITICAL findings for the tier. | preventive · hard | warn / block / block | high | closed | Platform / DevOps Engineer → Cloud Security Engineer | Tier 1 |
| **GR-PIPE-003** | Suppression governance (checkov:skip, nosec, nosemgrep) | New inline suppressions must carry a ticket id and an approved reason; unexplained suppressions, or suppressions added by an AI assistant without a ticket, fail the PR. | detective · hard | warn / block / block | high | closed | Application Security / Security Champion → Security Architect | Tier 1 |
| **GR-PIPE-004** | Secret scanning with push protection | Blocks pushes that contain secrets; alerts and rotates on a detected leak. | preventive · hard | block / block / block | critical | closed | Platform / DevOps Engineer → Application Security / Security Champion | Tier 1 |
| **GR-PIPE-005** | Policy as code on the Terraform plan (AI services) | Evaluates the plan JSON with OPA/Conftest or Checkov custom policies: deny public network access on AI endpoints, require private endpoints, CMK, logging and approved regions and model IDs. | preventive · hard | warn / block / block | high | closed | Cloud Security Engineer → Security Architect | Tier 2 |
| **GR-PIPE-006** | Model and dataset artifact integrity | Models and datasets come from approved registries, are hash-pinned or signed, use safe formats (safetensors, no untrusted pickle) and pass a model scan before deployment. | preventive · hard | warn / block / block | high | closed | AI/ML Engineer → Application Security / Security Champion | Tier 2 |
| **GR-PIPE-007** | Guardrail regression tests in CI | Guardrail configuration and prompts are versioned; every change runs the red-team regression suite and the benign set; the build fails on new bypasses or a false-refusal rise above the agreed limit. | detective · hard | warn / block / block | high | closed | Application Security / Security Champion → Security Architect | Tier 2 |
| **GR-PIPE-008** | SAST and SCA with AI-sink rules | Static analysis flags model output flowing into eval, exec, shell, SQL or HTML sinks, and vulnerable dependencies; high findings fail the PR. | detective · hard | warn / block / block | high | closed | Application Security / Security Champion → Security Architect | Tier 1 |

**Evidence and tuning**

| ID | Evidence logged | False-positive notes | Example products (verify) |
|---|---|---|---|
| GR-PIPE-001 | ruleset id, bypass events, admin overrides | Emergency fixes need a break-glass path that is logged and reviewed afterwards. | GitHub rulesets / branch protection; GitLab protected branches; Azure DevOps branch policies |
| GR-PIPE-002 | scanner version, check ids failed, severity, PR id | Checks that do not fit an architecture (a public static website bucket) fail. Use a reviewed suppression (GR-PIPE-003), not a global skip. | Checkov; Trivy config; KICS; tfsec (merged into Trivy) |
| GR-PIPE-003 | file, suppression, check id, ticket id, author (human or assistant) | Old suppressions moved by a refactor look new. Compare by check id and resource, not by line number. | custom CI check on the diff; Checkov skip-comment syntax; Semgrep / Bandit suppression search |
| GR-PIPE-004 | secret type, location, push blocked, rotation ticket | Test fixtures with fake keys trigger it. Use obviously fake placeholders, not realistic formats. | GitHub secret scanning push protection; Gitleaks; TruffleHog |
| GR-PIPE-005 | policy id, resource address, violation, PR id | Plans for modules not yet wired to private DNS fail. Stage the network module first. | OPA / Conftest; Checkov custom policies (Python or YAML); HashiCorp Sentinel; AWS CloudFormation Guard |
| GR-PIPE-006 | artifact id, hash, signature check, scan result | Internal research models without signatures fail. Sign them in the internal registry. | model scanners (ModelScan, Protect AI Guardian, verify); Sigstore / cosign signing; safetensors |
| GR-PIPE-007 | suite version, ASR, false-refusal rate, failing cases | Stochastic models flap. Run attacks N times and gate on a confidence bound. | promptfoo; garak; PyRIT; the repo's red-team scorecard lab |
| GR-PIPE-008 | rule id, sink, file, PR id | Generic taint rules over-report; add custom sources for LLM client calls. | Semgrep (custom rules); CodeQL; Bandit; Dependabot / OSV-Scanner |

**Mappings (verify at source) and use cases**

| ID | OWASP LLM 2026 | OWASP Agentic | MITRE ATLAS | NIST AI RMF | ISO/IEC 42001 | Cloud control | Applies to |
|---|---|---|---|---|---|---|---|
| GR-PIPE-001 | Supply Chain | ASI04 Agentic Supply Chain | – | Govern, Manage | A.6 AI system life cycle | CIS Software Supply Chain-style: protect default branch | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-PIPE-002 | Supply Chain | – | – | Manage | A.6 AI system life cycle | CIS Benchmarks-style IaC checks | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-PIPE-003 | Supply Chain | ASI09 Human-Agent Trust Exploitation | – | Govern, Manage | A.6 AI system life cycle | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-PIPE-004 | Sensitive Information Disclosure; Supply Chain | – | Unsecured Credentials | Manage | A.6 AI system life cycle | CIS-style: no secrets in code | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-PIPE-005 | Supply Chain | – | – | Manage | A.6 AI system life cycle | CIS-style: AI endpoints private, encrypted, logged | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-PIPE-006 | Supply Chain; Data and Model Poisoning | ASI04 Agentic Supply Chain | Supply Chain Compromise; Poison AI Model | Manage | A.10 Third-party and customer relationships; A.7 Data for AI systems | – | `training_pipeline`, `rag_confidential`, `coding_assistant` |
| GR-PIPE-007 | Prompt Injection; Misinformation | ASI01 Agent Goal Hijack | LLM Jailbreak; LLM Prompt Injection | Measure | A.6 AI system life cycle; Clause 9 Performance evaluation | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `untrusted_content_batch`, `regulated_personal_data` |
| GR-PIPE-008 | Improper Output Handling; Supply Chain | ASI05 Unexpected Code Execution | – | Measure, Manage | A.6 AI system life cycle | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |

## GR-CLD: Cloud platform

| ID | Rule | What it checks | Type | T1 / T2 / T3 | Sev. | Fail | Owner → approver | Req. from |
|---|---|---|---|---|---|---|---|---|
| **GR-CLD-001** | Approved models and providers only | Organisation policy limits which foundation models can be invoked (model IDs/ARNs) and which AI services can be enabled. | preventive · hard | block / block / block | high | closed | Cloud Security Engineer → Security Architect | Tier 1 |
| **GR-CLD-002** | AI services only in approved regions | Denies creating or invoking AI resources outside approved regions (data residency); covers cross-region inference settings. | preventive · hard | block / block / block | high | closed | Cloud Security Engineer → Legal & Compliance | Tier 1 |
| **GR-CLD-003** | No public network access on AI endpoints | AI service endpoints, vector stores and model endpoints use private networking (Private Link / private endpoints / VPC Service Controls); public network access is denied. | preventive · hard | warn / block / block | high | closed | Cloud Security Engineer → Security Architect | Tier 1 |
| **GR-CLD-004** | Disable local auth and keys; managed identity only | AI services reject API-key (local) authentication; callers use managed or workload identities with least-privilege roles. | preventive · hard | warn / block / block | high | closed | Cloud Security Engineer → Security Architect | Tier 2 |
| **GR-CLD-005** | Customer-managed keys for AI data | Fine-tuning data, custom models, vector stores and conversation stores are encrypted with customer-managed keys where the tier requires it. | preventive · hard | log / warn / block | medium | closed | Cloud Security Engineer → Data Owner / DPO | Tier 3 |
| **GR-CLD-006** | Model invocation and guardrail logging on | Invocation logging and diagnostic settings are enabled and shipped to the central log account or workspace; deployments without logging are denied or auto-remediated. | corrective · hard | warn / block / block | high | closed | Cloud Security Engineer → Security Architect | Tier 1 |
| **GR-CLD-007** | Provider safety filters cannot be switched off | Provider-side content filters or guardrails are mandatory: invocations without the approved guardrail or filter policy are denied. | preventive · hard | warn / block / block | high | closed | Cloud Security Engineer → Application Security / Security Champion | Tier 2 |
| **GR-CLD-008** | CSPM drift detection on AI resources | Continuously evaluates AI resources against the baseline (public access, keys, logging, encryption) and opens findings on drift. | detective · soft | log / warn / escalate | medium | open | Cloud Security Engineer → Security Architect | Tier 1 |

**Evidence and tuning**

| ID | Evidence logged | False-positive notes | Example products (verify) |
|---|---|---|---|
| GR-CLD-001 | policy id, denied calls (CloudTrail / Activity Log / Audit Logs) | New approved models are blocked until the list is updated. Tie the list to the model approval lifecycle. | AWS SCP / IAM condition on Bedrock model ARNs; Azure Policy allowed models / deployments (verify); GCP Organization Policy (Vertex AI model restrictions, verify constraint names) |
| GR-CLD-002 | policy id, denied region, principal | Cross-region inference profiles can route outside the region. Review provider routing options. | AWS SCP aws:RequestedRegion; Azure Policy allowed locations; GCP gcp.resourceLocations constraint |
| GR-CLD-003 | resource id, publicNetworkAccess value, policy decision | Proof-of-concept work without private DNS is blocked. Give PoCs an isolated sandbox subscription instead of an exception in production. | Azure Policy Deny on publicNetworkAccess (Azure AI services built-ins); AWS VPC endpoints + SCP / RCP conditions; GCP VPC Service Controls |
| GR-CLD-004 | resource id, disableLocalAuth, key usage events | Some SDKs or third-party tools only support keys. Front them with a gateway that holds the identity. | Azure Policy (disable local authentication for Azure AI services); AWS IAM-only access for Bedrock; GCP IAM / workload identity |
| GR-CLD-005 | resource id, key id, key policy | Not every AI feature supports CMK; record the gap as a risk instead of blocking forever. | AWS KMS CMK on Bedrock custom models / knowledge bases; Azure Policy CMK for Azure AI services; GCP CMEK org policy |
| GR-CLD-006 | resource id, logging destination, remediation task | Logging full prompts can store personal data. Log metadata by default; full text only where the DPO agrees. | Amazon Bedrock model invocation logging; Azure Policy DeployIfNotExists diagnostic settings; GCP Cloud Audit Logs / Vertex AI request-response logging |
| GR-CLD-007 | policy id, guardrail id / filter policy, denied calls | Some evaluation jobs need raw output. Run them in an isolated research account. | IAM condition bedrock:GuardrailIdentifier (verify); Azure OpenAI / Azure AI Foundry content filter configuration; Vertex AI safety settings |
| GR-CLD-008 | finding id, resource, control, age | Resources in remediation windows re-alert. Suppress with an expiry, not forever. | AWS Config / Security Hub; Microsoft Defender for Cloud (AI security posture); Google Security Command Center; CNAPP tools |

**Mappings (verify at source) and use cases**

| ID | OWASP LLM 2026 | OWASP Agentic | MITRE ATLAS | NIST AI RMF | ISO/IEC 42001 | Cloud control | Applies to |
|---|---|---|---|---|---|---|---|
| GR-CLD-001 | Supply Chain | ASI04 Agentic Supply Chain | Supply Chain Compromise | Govern, Manage | A.10 Third-party and customer relationships; A.4 Resources for AI systems | CIS-style: restrict service usage to approved services | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-CLD-002 | Sensitive Information Disclosure | – | – | Govern | A.7 Data for AI systems | CIS-style: restrict regions | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-CLD-003 | Sensitive Information Disclosure | – | Exploit Public-Facing Application | Manage | A.6 AI system life cycle | CIS-style: no public endpoints for data services | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-CLD-004 | Sensitive Information Disclosure | ASI03 Identity and Privilege Abuse | Valid Accounts; Unsecured Credentials | Manage | A.4 Resources for AI systems | CIS-style: prefer identity-based auth over keys | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-CLD-005 | Sensitive Information Disclosure | – | – | Manage | A.7 Data for AI systems | CIS-style: encryption with customer-managed keys | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-CLD-006 | – | ASI10 Rogue Agents | – | Measure, Manage | A.6 AI system life cycle; Clause 9 Performance evaluation | CIS-style: logging enabled and centralised | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-CLD-007 | Prompt Injection; Sensitive Information Disclosure | – | – | Manage | A.6 AI system life cycle | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `untrusted_content_batch`, `regulated_personal_data` |
| GR-CLD-008 | – | – | – | Measure | Clause 9 Performance evaluation | CIS-style: continuous configuration monitoring | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |

## GR-DATA: Data

| ID | Rule | What it checks | Type | T1 / T2 / T3 | Sev. | Fail | Owner → approver | Req. from |
|---|---|---|---|---|---|---|---|---|
| **GR-DATA-001** | Classification label required before AI use | Data may enter a prompt context, RAG index or training set only if it has a classification and an owner, and the classification is allowed for the target system's tier. | preventive · hard | warn / block / block | high | closed | Data Owner / DPO → Risk Owner / CISO | Tier 1 |
| **GR-DATA-002** | Personal data minimisation before training or fine-tuning | De-identifies or pseudonymises personal data before training or fine-tuning; blocks the job if residual personal data exceeds the threshold in the sample scan. | preventive · hard | redact / redact / block | critical | closed | Data Owner / DPO → Legal & Compliance | Tier 1 |
| **GR-DATA-003** | Purpose limitation and lawful basis check | Personal data is used only for the recorded purpose with a recorded lawful basis or consent (GDPR, India DPDP); new AI purposes need a privacy review first. | preventive · hard | log / warn / block | high | closed | Data Owner / DPO → Legal & Compliance | Tier 2 |
| **GR-DATA-004** | Retention limits on prompts, responses and traces | Conversation logs, traces and guardrail evidence have a retention period; personal data in them is deleted or anonymised on schedule; legal hold is the only override. | corrective · hard | warn / warn / block | medium | open | Data Owner / DPO → Legal & Compliance | Tier 2 |
| **GR-DATA-005** | Training data provenance and poisoning checks | Training and fine-tuning data come from recorded sources; the pipeline checks duplicates, outliers, label flips and trigger-like patterns before training. | detective · hard | warn / block / block | high | closed | AI/ML Engineer → Data Owner / DPO | Tier 1 |
| **GR-DATA-006** | DLP on egress to external AI services (shadow AI) | Stops Confidential or personal data from being pasted or uploaded to unapproved AI services; approved services only via the gateway. | preventive · hard | warn / block / block | high | closed | Cloud Security Engineer → Data Owner / DPO | Tier 2 |
| **GR-DATA-007** | Cross-border transfer and residency check | Personal data sent to an AI provider stays in approved jurisdictions or has a transfer mechanism; checks provider region and sub-processor list. | preventive · hard | log / warn / escalate | high | open | Legal & Compliance → Risk Owner / CISO | Tier 2 |

**Evidence and tuning**

| ID | Evidence logged | False-positive notes | Example products (verify) |
|---|---|---|---|
| GR-DATA-001 | dataset id, label, target system, decision | Legacy shares have no labels. Default unlabeled data to Confidential and block until labelled. | Microsoft Purview; Google Cloud Sensitive Data Protection; AWS Macie |
| GR-DATA-002 | dataset id, entities found, residual rate, decision | Product names and city names are tagged as people or places. Review a sample before tightening. | Microsoft Presidio; Google Cloud Sensitive Data Protection de-identification; AWS Comprehend PII detection |
| GR-DATA-003 | dataset, purpose id, lawful basis, review id | Analytics teams reuse data in good faith. Make the purpose register searchable. | privacy register / RoPA tooling; consent management platform |
| GR-DATA-004 | store, retention setting, records deleted | Security wants long retention, privacy wants short. Keep metadata long, content short. | log store lifecycle policies (S3 lifecycle, Log Analytics retention); provider data-retention settings |
| GR-DATA-005 | dataset version, source list, anomaly counts, decision | Rare but real cases look like outliers. Review, do not auto-delete. | data validation (Great Expectations, TFDV); custom poisoning heuristics |
| GR-DATA-006 | user, destination, data class, action | Public information pasted into an unapproved tool is blocked too. Explain and offer the approved tool. | Microsoft Purview DLP / Edge for Business; SSE / CASB (Netskope, Zscaler, verify); secure web gateway |
| GR-DATA-007 | provider, region, transfer basis, review id | Provider global endpoints hide the processing region. Pin regional endpoints. | vendor assessment register; GR-CLD-002 region policy |

**Mappings (verify at source) and use cases**

| ID | OWASP LLM 2026 | OWASP Agentic | MITRE ATLAS | NIST AI RMF | ISO/IEC 42001 | Cloud control | Applies to |
|---|---|---|---|---|---|---|---|
| GR-DATA-001 | Sensitive Information Disclosure | – | – | Map | A.7 Data for AI systems | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-DATA-002 | Sensitive Information Disclosure | – | Data from AI Services | Map, Manage | A.7 Data for AI systems; A.5 Assessing impacts of AI systems | – | `training_pipeline` |
| GR-DATA-003 | Sensitive Information Disclosure | – | – | Govern, Map | A.5 Assessing impacts of AI systems; A.7 Data for AI systems | – | `regulated_personal_data`, `training_pipeline`, `customer_chatbot` |
| GR-DATA-004 | Sensitive Information Disclosure | – | – | Manage | A.7 Data for AI systems | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-DATA-005 | Data and Model Poisoning | – | Training Data Poisoning; Publish Poisoned AI Artifacts: Datasets | Map, Measure | A.7 Data for AI systems | – | `training_pipeline` |
| GR-DATA-006 | Sensitive Information Disclosure | – | Exfiltration via AI Inference API | Manage | A.9 Use of AI systems; A.7 Data for AI systems | – | `internal_chatbot`, `coding_assistant`, `regulated_personal_data` |
| GR-DATA-007 | Sensitive Information Disclosure | – | – | Govern | A.10 Third-party and customer relationships; A.7 Data for AI systems | – | `regulated_personal_data`, `training_pipeline`, `customer_chatbot` |

## GR-OPS: Monitoring and operations

| ID | Rule | What it checks | Type | T1 / T2 / T3 | Sev. | Fail | Owner → approver | Req. from |
|---|---|---|---|---|---|---|---|---|
| **GR-OPS-001** | Guardrail decision logging (tamper-evident) | Every guardrail decision (rule id, mode, stage, version, score, action, request id, hashed user) goes to the central SIEM in an append-only, tamper-evident store. | detective · hard | log / log / log | high | closed | Platform / DevOps Engineer → Security Architect | Tier 1 |
| **GR-OPS-002** | Rate limits and token quotas per user and app | Per-user and per-application request and token quotas at the gateway; bursts above quota are throttled. | preventive · hard | warn / block / block | medium | closed | Platform / DevOps Engineer → Security Architect | Tier 1 |
| **GR-OPS-003** | Cost anomaly alert and budget cap | Alerts when daily AI spend exceeds the baseline by the agreed factor; hard budget cap stops non-critical workloads. | detective · hard | warn / escalate / escalate | medium | open | Platform / DevOps Engineer → AI Product Owner | Tier 1 |
| **GR-OPS-004** | SOC detections on guardrail events | Detection rules on guardrail logs: repeated injection attempts from one user, block spikes, new tool-call patterns, fail-open bursts; open a case with the evidence attached. | detective · soft | log / warn / escalate | high | open | SOC Analyst → Security Architect | Tier 2 |
| **GR-OPS-005** | Kill switch and safe fallback | A tested switch disables a model, tool, agent or feature in minutes and falls back to a safe mode (static answer, human queue); tested every quarter. | corrective · hard | warn / block / block | high | closed | Platform / DevOps Engineer → AI Product Owner | Tier 2 |
| **GR-OPS-006** | Guardrail health and fail-mode monitoring | Tracks detector errors, timeouts, fail-open events and latency p95 against the budget; alerts when a guardrail silently stops working. | detective · hard | log / warn / escalate | high | open | Platform / DevOps Engineer → Security Architect | Tier 1 |
| **GR-OPS-007** | AI incident runbook and SOC hand-off | Guardrail alerts above the severity threshold become incidents with an owner, evidence pack and timeline; personal-data incidents trigger the DPO and legal clocks (for example GDPR 72 hours). | corrective · hard | log / escalate / escalate | high | open | SOC Analyst → Risk Owner / CISO | Tier 1 |
| **GR-OPS-008** | Model and guardrail version inventory | Every model, prompt and guardrail configuration in production is registered with a version and owner; unregistered or changed versions raise a finding. | detective · hard | log / warn / block | medium | open | AI Product Owner → AI Governance Board | Tier 1 |

**Evidence and tuning**

| ID | Evidence logged | False-positive notes | Example products (verify) |
|---|---|---|---|
| GR-OPS-001 | the decision record itself; integrity hash chain | Not a detector; the risk is volume and cost. Sample allow decisions, keep every warn/block. | SIEM (Microsoft Sentinel, Splunk, Google SecOps); immutable storage (S3 Object Lock, immutable blobs); LiteLLM / gateway logging callbacks |
| GR-OPS-002 | caller, quota, usage, throttled requests | Batch jobs exceed interactive quotas. Give them a separate key and quota. | LiteLLM rate limits; Kong AI Gateway rate limiting; Azure API Management token limits; Cloudflare AI Gateway rate limiting |
| GR-OPS-003 | app id, spend, baseline, factor, action | Launches and month-end runs spike legitimately. Pre-register planned peaks. | cloud budgets and anomaly detection (AWS Cost Anomaly Detection, Azure Cost Management); LiteLLM budgets; gateway spend dashboards |
| GR-OPS-004 | alert id, rule ids, entity, count, case id | Red-team exercises trigger alerts. Register exercises and tag test accounts. | SIEM analytics rules; SOAR playbooks; the repo's AI SOAR playbooks lab |
| GR-OPS-005 | switch id, activation time, actor, test date | Accidental activation stops the service. Require two-person activation outside incidents. | feature flags; gateway route disable; agent framework stop controls |
| GR-OPS-006 | detector, error rate, timeouts, fail-open count, p95 latency | Provider incidents cause bursts; alert on rate, not single events. | gateway metrics; APM (OpenTelemetry); SIEM health rules |
| GR-OPS-007 | incident id, severity, timeline, evidence links, notifications | Not a detector. The risk is unclear ownership; test it with a tabletop exercise. | SOAR (Sentinel playbooks, Splunk SOAR); ticketing (ServiceNow, Jira); the repo's AI incident playbook template |
| GR-OPS-008 | system id, model version, guardrail config hash, owner | Provider-side silent model updates change behaviour. Pin versions where offered. | AI system register (07-ai-governance lab); model registry (MLflow, SageMaker, Vertex AI) |

**Mappings (verify at source) and use cases**

| ID | OWASP LLM 2026 | OWASP Agentic | MITRE ATLAS | NIST AI RMF | ISO/IEC 42001 | Cloud control | Applies to |
|---|---|---|---|---|---|---|---|
| GR-OPS-001 | – | ASI10 Rogue Agents | – | Measure, Manage | Clause 9 Performance evaluation; A.6 AI system life cycle | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-OPS-002 | Unbounded Consumption | ASI08 Cascading Failures | Denial of AI Service; Cost Harvesting | Manage | A.4 Resources for AI systems | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `untrusted_content_batch`, `regulated_personal_data`, `coding_assistant` |
| GR-OPS-003 | Unbounded Consumption | ASI08 Cascading Failures | Cost Harvesting | Measure, Manage | A.4 Resources for AI systems | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-OPS-004 | Prompt Injection | ASI10 Rogue Agents | LLM Prompt Injection | Measure, Manage | Clause 9 Performance evaluation | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-OPS-005 | Excessive Agency; Unbounded Consumption | ASI08 Cascading Failures; ASI10 Rogue Agents | – | Manage | A.6 AI system life cycle | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-OPS-006 | Unbounded Consumption | – | – | Measure | Clause 9 Performance evaluation | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-OPS-007 | – | ASI08 Cascading Failures | – | Manage | Clause 8 Operation; A.8 Information for interested parties | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |
| GR-OPS-008 | Supply Chain | ASI04 Agentic Supply Chain | – | Govern, Map | A.4 Resources for AI systems; A.6 AI system life cycle | – | `internal_chatbot`, `customer_chatbot`, `rag_confidential`, `agent_write_tools`, `coding_assistant`, `untrusted_content_batch`, `regulated_personal_data`, `training_pipeline` |


## How to add a rule

1. **Check it is new.** Search the JSON for the control; extend an existing rule's `checks` if it is the same control with a different product.
2. **Pick the prefix and the next free number** (`GR-OUT-009`). Never reuse a retired number.
3. **Fill every field** in `rules/catalog.json`: `checks` in one or two plain sentences; `control_type`; `hard_or_soft`; `default_mode` for all three tiers (never weaker at a higher tier); `severity`; `fail_mode`; `owner_role` and a different `approver_role` (exact role names from [09](09-roles-raci-and-operating-model.md)); `evidence`; `false_positive_notes`; hedged `example_products`; `mappings`; `applies_to_use_cases`; `required_from_tier`.
4. **Validate and render:** run the selector tests (catalog validation) and `render_catalog.py`, then commit the JSON and this page together. CI fails if they drift.
5. **Raise a change request** with [`templates/guardrail-change-request.md`](templates/guardrail-change-request.md). The rule owner requests, the approver role approves.
6. **Roll out in shadow** for at least one representative week, then follow [`templates/rollout-checklist.md`](templates/rollout-checklist.md) to warn and enforce.

## Scenario: a Kiro commit adds `checkov:skip`

A developer asks Kiro to "make the pipeline green". Kiro adds `# checkov:skip=CKV_AZURE_134: temporary` above an Azure AI services account that has public network access.

| Step | Rule | What happens |
|---|---|---|
| 1 | GR-CODE-006 (soft) | The security steering file says "never add suppressions without a ticket". Kiro ignored it; steering is guidance, not a gate |
| 2 | GR-PIPE-003 (hard) | The PR check finds a new suppression without a ticket id and blocks the merge (Tier 2/3) |
| 3 | GR-PIPE-005 / GR-CLD-003 | Even with the skip, the plan-time policy (OPA/Conftest) and the cloud Deny policy reject `public_network_access_enabled = true` |
| 4 | GR-OPS-001 / GR-OPS-004 | The block is logged; repeated attempts from the same repo raise a SOC alert |
| 5 | Exception path | If the public endpoint is really needed, the AI Product Owner raises an exception (time-boxed, compensating control, Security Architect + Risk Owner / CISO at Tier 3) |

The [policy-engine lab](labs/guardrail-policy-engine/README.md) runs exactly this event (E09, E11).

## Interview questions

<details><summary><b>Q1. Why keep guardrail rules in a JSON catalog instead of a wiki page?</b></summary>
Because tools read it. The selector picks rules per application from the same file the engine enforces and the page is rendered from, so there is one truth. Changes go through pull requests with review, history and a test that the rendered page matches. A wiki drifts silently; a catalog in Git drifts loudly.
</details>

<details><summary><b>Q2. Why does one rule have a different mode per tier?</b></summary>
Risk differs, and so does the cost of a false positive. A prompt-injection classifier that logs on an internal FAQ bot costs nothing and teaches you the false-positive rate. The same classifier must block on a customer agent that can issue refunds. Per-tier defaults give consistency without forcing Tier 3 friction on Tier 1 systems, and a mode never gets weaker as the tier rises.
</details>

<details><summary><b>Q3. How do you choose fail-open or fail-closed for a guardrail?</b></summary>
Ask what happens if the check silently stops. Hard controls that protect data or money (ACL pre-filter, output PII redaction, HITL for refunds, secret blocking) fail closed: withhold the answer or action and alert. Soft, high-volume quality checks (topic filter, grounding score) often fail open with an alert, so a provider outage does not take the product down. Either way, GR-OPS-006 monitors timeouts and fail-open counts, because a fail-open guardrail that nobody watches is just off.
</details>

<details><summary><b>Q4. How do you map guardrails to frameworks without over-claiming?</b></summary>
Map each rule to the risk it reduces (OWASP LLM 2026 name, OWASP Agentic ASI id, MITRE ATLAS technique name) and to the governance function or control area it evidences (NIST AI RMF function, ISO/IEC 42001 Annex A area). Mark it "verify", because IDs and names change between versions, and say "supports" rather than "complies". The catalog is evidence for an audit, not the audit.
</details>

<details><summary><b>Q5. A team wants a new guardrail rule. Walk me through it.</b></summary>
Confirm it is not an existing rule with a new product. Add it to the JSON with every field, a distinct owner and approver role, per-tier modes and false-positive notes. Validate and render the page, raise a change request approved by the approver role, roll it out in shadow for a representative week, measure FP rate, latency p95 and detection on the red-team set, then promote to warn and enforce with the rollout checklist. Tier 3 enforcement needs two approvers.
</details>

## References

- OWASP Top 10 for LLM Applications (repo uses the 2026 names; see [the 2023 vs 2026 mapping](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md)) and OWASP Top 10 for Agentic Applications (ASI01–ASI10): https://genai.owasp.org/ (verify)
- MITRE ATLAS: https://atlas.mitre.org/ (technique names checked against ATLAS 2026.12; see [cheat sheet 09](../cheat-sheets/09-mitre-atlas-map.md))
- NIST AI RMF 1.0 and NIST AI 600-1: https://www.nist.gov/itl/ai-risk-management-framework
- ISO/IEC 42001:2023 (Annex A control areas): https://www.iso.org/standard/42001 (verify clause numbers against your copy)
- CIS Benchmarks (cloud control wording is "CIS-style", not quoted): https://www.cisecurity.org/cis-benchmarks
- Repo: [07-ai-governance lesson 02 (roles, policy, exceptions)](../07-ai-governance/02-roles-policies-and-operating-model.md), [red-team scorecard lab](../cheat-sheets/labs/red-team-scorecard/README.md)
