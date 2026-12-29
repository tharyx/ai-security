# OWASP AISVS Map: the AI Security Verification Standard, chapter by chapter

> **Standard:** OWASP Artificial Intelligence Security Verification Standard (AISVS) · **Current stable version:** **1.01** (October 2026; tags v1.0 and v1.01 published on GitHub 16 October 2026; 1.02 is in development)
> **You will:** know what AISVS is, how its three levels work with ASVS, which repo module and lab prepares you for each of its 12 chapters, and how to use it as an acceptance checklist before an AI feature goes live.
> **Maps to:** AISVS 1.01, chapters C1–C12 and their sections, as listed in `1.01/en` of the [OWASP/AISVS repository](https://github.com/OWASP/AISVS) on 30 December 2026.

---

## In one minute

- **AISVS is a list of testable requirements**, each starting "Verify that…", grouped in **12 chapters** (C1 training data … C12 monitoring). It is modelled on the [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/), the web-app standard you met in the [AppSec course](../appsec-course/02-secure-code-review-and-asvs/03-owasp-asvs.md).
- **It adds the AI layer only.** General app security (login, sessions, transport), general supply chain (dependency pinning, SBOMs), cloud hardening, generic logging and AI governance are deliberately left to ASVS, SLSA/SCVS, CIS, ISO/IEC 42001 and the NIST AI RMF. So you use **ASVS and AISVS together**, never AISVS alone.
- **Three levels, matched to ASVS levels.** Level 1 = the essential baseline for any AI app that takes untrusted input. Level 2 = sensitive or regulated data, or a hostile setting (most production systems). Level 3 = high assurance (life safety, critical infrastructure, very sensitive personal data). Verifying AISVS level N assumes ASVS level N is also verified.
- **Size.** By our count of the 1.01 tables, about 214 requirements; the agent (C9) and MCP (C10) chapters are the largest. Count again when you download your copy; counts change between versions.
- **Three appendices:** A glossary, a controls inventory (every defence cross-referenced to requirement IDs) and controls for AI-assisted secure coding.

**DBA analogy.** ASVS is the general hardening checklist for the database server and the application. AISVS is the extra checklist for one new kind of object (say, a new replication feature): it assumes the base hardening is done and only adds what is new.

## How to use AISVS as an acceptance checklist

1. **Pick the level** from the system's risk tier (the [AI system register](../07-ai-governance/01-ai-inventory-and-system-register.md#24-classification-why-rules-beat-opinions) gives you the tier). Write it in the system card.
2. **Copy the requirement IDs** for that level and the chapters that apply (no agent? skip C9; no MCP? skip C10) into a spreadsheet: ID, status (pass, fail, not applicable), evidence link, owner.
3. **Attach evidence, not opinions.** For each "Verify that…", point to a test result, a config export or a scan report. The repo labs below are exactly that kind of evidence: they pass or fail.
4. **Run it next to ASVS** at the same level, and keep "not applicable" decisions with a reason (an auditor will ask).
5. **Re-verify on material change**: new model or provider version, new tools or MCP servers, new RAG corpus, new agent permissions (the same triggers as the [security-testing re-test list](../02-llm-security/security-testing/README.md#29-what-auditors-expect-cert-in-ai-security-auditing-guidelines)).
6. **Feed failures into the vulnerability process** ([scoring and disclosure](../02-llm-security/ai-vuln-scoring-and-disclosure/README.md)), and map them to OWASP LLM / ATLAS IDs for the report.

---

## Chapter → repo map

Status words: **Covered** = lesson and lab; **Partial** = taught but thin, or lesson without lab; **GAP** = not yet in the repo.

### C1 Training Data Integrity and Traceability

| ID | Section (short) | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| C1.1 | Training data origin and data security | [Data and model poisoning](../02-llm-security/model-threats/README.md#22-data-and-model-poisoning-llm052026); [AI-BOM and provenance](../06-ai-devsecops/cicd/README.md#24-ai-bom-sbom-provenance-and-signatures) | [training-data-hygiene](../cheat-sheets/labs/training-data-hygiene/); [model-threats lab](../02-llm-security/model-threats/lab/) | Covered | [ ] |
| C1.2 | Data labelling and annotation security | [Label flipping and the training signal](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#21-the-ai-family-tree-and-the-ways-machines-learn); [Day 14 data poisoning](../01-ai-security-fundamentals/00b-machine-learning-from-zero/day14-data-poisoning.md) | [training-data-hygiene (label issues)](../cheat-sheets/labs/training-data-hygiene/) | Partial: annotator access control and labelling-tool security are not taught | [ ] |
| C1.3 | Training data quality and security assurance | [Training-data hygiene in the six types of AI security](../cheat-sheets/01-types-of-ai-security.md); [data documentation](../07-ai-governance/05-model-cards-data-documentation-and-transparency.md) | [training-data-hygiene](../cheat-sheets/labs/training-data-hygiene/) | Covered | [ ] |

### C2 Input Validation

| ID | Section (short) | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| C2.1 | Prompt injection defences | [Prompt injection: defend it](../02-llm-security/prompt-injection/README.md#3-defend-it); [cross-modal injection](../02-llm-security/prompt-injection/README.md#26-cross-modal-injection-the-payload-is-not-always-text) | [prompt-injection lab](../02-llm-security/prompt-injection/lab/) | Covered | [ ] |
| C2.2 | Content and policy screening | [AI/LLM guardrails: input, retrieval and output](../guardrails/02-ai-llm-guardrails.md); [AI firewalls at the gateway](../cmcpse-course/ch5-devsecops-for-mcp-security/07-ai-firewalls-at-the-gateway.md) | [guardrails-stack](../guardrails/labs/guardrails-stack/); [rails-and-safety-classifier](../brightix-course/m05-guardrails-defenses-and-governance/labs/rails-and-safety-classifier/) | Covered | [ ] |

### C3 Model Lifecycle Management and Change Control

| ID | Section (short) | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| C3.1 | Model authorisation and integrity | [Approve versions, not names](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#22-model-governance-approve-versions-not-names); [model files: pickle is a program](../06-ai-devsecops/docker/README.md#23-model-files-pickle-is-a-program) | [governance lab (`model_approval.py`)](../07-ai-governance/lab/); [model-signing](../caisp-course/ch6-supply-chain-attacks-in-ai/labs/model-signing/) | Covered | [ ] |
| C3.2 | Model validation and testing | [The AI release gate](../06-ai-devsecops/cicd/README.md#26-the-ai-release-gate); [security testing](../02-llm-security/security-testing/README.md) | [cicd lab (`release_gate.py`)](../06-ai-devsecops/cicd/lab/); [security-testing lab](../02-llm-security/security-testing/lab/) | Covered | [ ] |
| C3.3 | Controlled deployment and rollback | [Lane 1: model deployment](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md#22-lane-1-model-deployment); [deployment approvals](../06-ai-devsecops/cicd/README.md#27-deployment-approvals-and-environment-protection) | [AI infra lab (`rollout_gate.py`)](../06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/) | Covered | [ ] |
| C3.4 | Secure development practices | [Secure AI SDLC gates](../06-ai-devsecops/cicd/README.md#21-the-secure-ai-sdlc-gates); [AI coding assistant guardrails](../guardrails/04-ai-coding-assistant-guardrails.md) | [cicd lab (`workflow_lint.py`)](../06-ai-devsecops/cicd/lab/) | Covered | [ ] |
| C3.5 | Pipeline fine-tuning | [Your fine-tune: LoRA, adapters, safety erosion](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#27-training-fine-tuning-and-deployment-with-the-risks-of-each) | [fine-tuning-backdoor](../caisp-course/ch7-emerging-threats-governance-compliance/labs/fine-tuning-backdoor/) | Covered | [ ] |

### C4 Infrastructure, Configuration and Deployment Security

| ID | Section (short) | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| C4.1 | AI workload sandboxing and validation | [Sandboxing agent code execution](../05-agent-security/sandboxing/README.md#24-isolation-levels-and-trade-offs); [hardened model serving on Kubernetes](../06-ai-devsecops/kubernetes/README.md) | [sandboxing lab](../05-agent-security/sandboxing/lab/); [kubernetes lab](../06-ai-devsecops/kubernetes/lab/) | Covered | [ ] |
| C4.2 | AI hardware security | [The hardware under the model](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#210-the-hardware-under-the-model); [Lane 4: GPU and AI cluster](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md#25-lane-4-gpu-and-ai-cluster) | [AI infra lab (`gpu_cost_guard.py`)](../06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/) | Covered | [ ] |
| C4.3 | Edge and distributed AI security | [Small language models on devices](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#211-model-types-as-security-topics-slms-gans-pruning-distillation-and-quantization); [federated learning risks](../08-ai-compliance/07-privacy-preserving-ai-and-explainability.md#23-federated-learning-and-its-own-risks) | [compliance lab (`fedavg_poisoning.py`)](../08-ai-compliance/lab/) | Partial: no lab for on-device model integrity | [ ] |

### C5 Access Control and Identity for AI Components and Users

| ID | Section (short) | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| C5.1 | Authentication | [Principals in an AI platform](../09-enterprise-architecture/07-centralized-ai-iam-and-zero-trust.md#21-who-are-the-principals-in-an-ai-platform); [identities at the gateway](../09-enterprise-architecture/06-secure-llm-ai-gateway.md#23-identities-at-the-gateway) | [gateway lab](../09-enterprise-architecture/lab/) | Covered | [ ] |
| C5.2 | AI resource authorisation and classification | [Model access control](../06-ai-devsecops/runtime-security/README.md#23-model-access-control); [routing by data class](../09-enterprise-architecture/06-secure-llm-ai-gateway.md#24-routing-data-classes-and-failover) | [runtime-security lab](../06-ai-devsecops/runtime-security/lab/) | Covered | [ ] |
| C5.3 | Multi-tenant isolation | [Pre-filter vs post-filter](../03-rag-security/access-control/README.md#24-pre-filter-vs-post-filter); [where one document lives](../03-rag-security/vector-db-security/README.md#24-where-does-one-document-live) | [access-control lab (tenant tests)](../03-rag-security/access-control/lab/); [vector-db lab](../03-rag-security/vector-db-security/lab/) | Covered | [ ] |

### C6 Supply Chain Security for Models

| ID | Section (short) | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| C6.1 | Model artefact integrity | [Supply chain (LLM04:2026)](../02-llm-security/model-threats/README.md#26-supply-chain-llm042026); [model tampering and signing](../caisp-course/ch6-supply-chain-attacks-in-ai/05-hands-on-model-tampering-and-signing.md) | [docker lab (`pickle_scan.py`)](../06-ai-devsecops/docker/lab/); [model-signing](../caisp-course/ch6-supply-chain-attacks-in-ai/labs/model-signing/) | Covered | [ ] |
| C6.2 | AI BOM and supply chain monitoring | [AI-BOM, SBOM, provenance](../06-ai-devsecops/cicd/README.md#24-ai-bom-sbom-provenance-and-signatures); [AI/agent BOM and signing](../caase-course/ch6-operationalizing-agentic-ai-security/05-aibom-provenance-and-signing.md#21-aiagent-bill-of-materials-aibom) | [aibom-harness](../caase-course/ch6-operationalizing-agentic-ai-security/labs/aibom-harness/); [sbom-and-mlbom](../caisp-course/ch6-supply-chain-attacks-in-ai/labs/sbom-and-mlbom/) | Covered | [ ] |

### C7 Model Behaviour, Output Control and Safety Assurance

| ID | Section (short) | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| C7.1 | Output format enforcement | [Structured output enforcement](../caase-course/ch2-agent-reasoning-goals-and-prompt-boundaries/04-defending-goals-and-reasoning.md#23-structured-output-enforcement) | [06-objective-drift-detection](../caase-course/ch2-agent-reasoning-goals-and-prompt-boundaries/labs/06-objective-drift-detection/) | Covered | [ ] |
| C7.2 | Hallucination detection and mitigation | [Hallucination in production](../06-ai-devsecops/ai-quality-monitoring/README.md#22-hallucination-in-production) | [ai-quality-monitoring lab (`hallucination.py`)](../06-ai-devsecops/ai-quality-monitoring/lab/); [hallucination-lab](../caisp-course/ch3-llm-top-10-vulnerabilities/labs/hallucination-lab/) | Covered | [ ] |
| C7.3 | Output safety | [Improper output handling](../02-llm-security/data-leakage/README.md#25-improper-output-handling-llm102026-was-llm052025-the-models-output-is-untrusted-input); [zero-click image exfiltration](../02-llm-security/data-leakage/README.md#24-exfiltration-through-output-the-zero-click-image) | [data-leakage lab](../02-llm-security/data-leakage/lab/) | Covered | [ ] |
| C7.4 | Source attribution and citation integrity | [What citation validation really checks](../03-rag-security/response-security/README.md#23-what-citation-validation-really-checks) | [response-security lab](../03-rag-security/response-security/lab/) | Covered | [ ] |

### C8 Memory, Embeddings and Vector Database Security

| ID | Section (short) | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| C8.1 | Access controls on memory and RAG indices | [Authorization-aware retrieval](../03-rag-security/access-control/README.md#22-naive-rag-vs-permission-aware-rag); [memory poisoning and context isolation](../05-agent-security/permissions/README.md#29-memory-poisoning-and-context-isolation-week-19) | [access-control lab](../03-rag-security/access-control/lab/); [permissions lab (`memory_change_gate.py`)](../05-agent-security/permissions/lab/) | Covered | [ ] |
| C8.2 | Embedding sanitisation and validation | [How attacker text gets in](../03-rag-security/document-security/README.md#23-how-attacker-text-gets-in); [who can write the ACL metadata](../03-rag-security/vector-db-security/README.md#25-who-can-write-the-acl-metadata) | [document-security lab](../03-rag-security/document-security/lab/) | Covered | [ ] |
| C8.3 | Memory expiry and revocation | [Cross-session and cross-user context bleed](../caase-course/ch3-agent-memory-context-and-tool-use/02-attacking-memory-and-context.md#22-cross-session-and-cross-user-context-bleed); [ACL propagation and drift](../03-rag-security/access-control/README.md#25-acl-propagation-and-drift) | [data-leakage lab (`retention_policy.py`)](../02-llm-security/data-leakage/lab/); [agent-threat-gaps (cross-session bleed)](../cheat-sheets/labs/agent-threat-gaps/) | Covered | [ ] |

### C9 Orchestration and Agentic Security

| ID | Section (short) | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| C9.1 | Execution budgets, loop control, circuit breakers | [Budgets and loop detection](../05-agent-security/permissions/README.md#28-budgets-and-loop-detection) | [permissions lab](../05-agent-security/permissions/lab/) | Covered | [ ] |
| C9.2 | High-impact action approval and irreversibility | [Human-in-the-loop that works](../05-agent-security/permissions/README.md#27-human-in-the-loop-that-actually-works); [approval integrity](../05-agent-security/permissions/README.md#210-goal-hijack-unauthorized-transactions-and-approval-integrity-part-b) | [hitl-approval-gate](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/hitl-approval-gate/); [permissions lab (`secure_refund_agent.py`)](../05-agent-security/permissions/lab/) | Covered | [ ] |
| C9.3 | Component isolation and tool authorisation | [Least-privilege tool design](../05-agent-security/permissions/README.md#25-least-privilege-tool-design); [a policy engine](../05-agent-security/permissions/README.md#26-a-policy-engine-allow-deny-require-approval) | [permissions lab](../05-agent-security/permissions/lab/); [isolated-subagents](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/isolated-subagents/) | Covered | [ ] |
| C9.4 | Agent and orchestrator identity | [Non-human identities](../05-agent-security/agent-identity/README.md#22-non-human-identities-nhi); [per-agent identity](../05-agent-security/agent-identity/README.md#25-per-agent-and-per-session-identity-vs-shared-service-accounts) | [agent-identity lab](../05-agent-security/agent-identity/lab/) | Covered | [ ] |
| C9.5 | Agent authorisation, delegation, continuous enforcement | [Acting on behalf of a user](../05-agent-security/agent-identity/README.md#24-acting-on-behalf-of-a-user-delegation); [delegation at the gateway](../09-enterprise-architecture/07-centralized-ai-iam-and-zero-trust.md#23-delegation-the-agent-acts-for-someone) | [delegated-token-scoping](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/delegated-token-scoping/); [confused-deputy-chain](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/confused-deputy-chain/) | Covered | [ ] |
| C9.6 | Shutdown and graceful degradation | [Kill switch and rollback](../05-agent-security/sandboxing/README.md#26-kill-switch-and-rollback); [response matched to risk](../05-agent-security/monitoring-and-response/README.md#25-response-match-the-response-to-risk-and-confidence) | [rogue-agent-containment](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/rogue-agent-containment/); [monitoring lab](../05-agent-security/monitoring-and-response/lab/) | Covered | [ ] |

### C10 Model Context Protocol (MCP) Security

| ID | Section (short) | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| C10.1 | Component integrity | [Server trust attacks](../04-mcp-security/mcp-server/README.md#25-server-trust-attacks); [tool poisoning and shadowing](../04-mcp-security/tool-security/README.md#22-tool-poisoning-and-shadowing) | [mcp-server lab](../04-mcp-security/mcp-server/lab/); [04-rug-pull](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/04-rug-pull/) | Covered | [ ] |
| C10.2 | Authentication and authorisation | [The MCP authorization model](../04-mcp-security/authentication/README.md#22-the-mcp-authorization-model); [token passthrough anti-pattern](../04-mcp-security/authentication/README.md#24-the-token-passthrough-anti-pattern) | [authentication lab](../04-mcp-security/authentication/lab/); [defend-oauth-scopes](../cmcpse-course/ch4-defending-and-hardening-mcp-servers/labs/defend-oauth-scopes/) | Covered | [ ] |
| C10.3 | Secure transport | [Transports: local vs remote](../04-mcp-security/mcp-server/README.md#23-transports-local-vs-remote); [DNS rebinding and localhost](../04-mcp-security/mcp-server/README.md#24-dns-rebinding-and-binding-to-localhost) | [mcp-server lab](../04-mcp-security/mcp-server/lab/) | Covered | [ ] |
| C10.4 | Schema, message and input validation | [Command and argument injection](../04-mcp-security/tool-security/README.md#23-command-and-argument-injection); [tool results are untrusted](../04-mcp-security/tool-security/README.md#26-tool-results-are-untrusted) | [tool-security lab](../04-mcp-security/tool-security/lab/) | Covered | [ ] |

### C11 Adversarial Robustness

| ID | Section (short) | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| C11.1 | Alignment, safety and robustness testing and training | [Why safety training fails](../02-llm-security/jailbreak/README.md#22-why-safety-training-fails-the-root-cause); [defences with an honest verdict](../02-llm-security/adversarial-ml-defenses/README.md#31-the-defences-with-an-honest-verdict) | [jailbreak lab](../02-llm-security/jailbreak/lab/); [adversarial-ml-defenses lab](../02-llm-security/adversarial-ml-defenses/lab/) | Covered | [ ] |
| C11.2 | Membership inference and model inversion mitigation | [Training data memorisation](../02-llm-security/data-leakage/README.md#26-training-data-memorization-concept-only); [differential privacy](../08-ai-compliance/07-privacy-preserving-ai-and-explainability.md#22-differential-privacy-epsilon-intuition) | [model-inversion-membership-inference](../brightix-course/m03-llm-vulnerabilities-owasp/labs/model-inversion-membership-inference/); [compliance lab (`dp_counting.py`)](../08-ai-compliance/lab/) | Covered | [ ] |
| C11.3 | Model extraction defence | [Model extraction and theft](../02-llm-security/model-threats/README.md#23-model-extraction-and-theft-llm062026) | [model-threats lab](../02-llm-security/model-threats/lab/); [evasion-and-adversarial-training](../cheat-sheets/labs/evasion-and-adversarial-training/) | Covered | [ ] |
| C11.4 | Model runtime anomaly detection | [AI runtime monitoring](../06-ai-devsecops/runtime-security/README.md#25-ai-runtime-monitoring-what-to-collect-and-how-to-detect); [detection: baselines plus rules](../05-agent-security/monitoring-and-response/README.md#24-detection-baselines-plus-rules) | [runtime-security lab](../06-ai-devsecops/runtime-security/lab/) | Covered | [ ] |

### C12 Monitoring, Logging and Anomaly Detection

| ID | Section (short) | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| C12.1 | Request and response logging | [What to log: a trace](../05-agent-security/monitoring-and-response/README.md#23-what-to-log-a-trace-not-a-debug-log); [logging without a new leak](../09-enterprise-architecture/06-secure-llm-ai-gateway.md#26-logging-without-creating-a-new-leak) | [monitoring lab](../05-agent-security/monitoring-and-response/lab/); [tool-invocation-logging](../cmcpse-course/ch4-defending-and-hardening-mcp-servers/labs/tool-invocation-logging/) | Covered | [ ] |
| C12.2 | Detection and alerting | [Attacks and detection signals](../cheat-sheets/03-attacks-and-detection-signals.md); [runtime detection meets IR](../06-ai-devsecops/runtime-security/README.md#27-runtime-detection-meets-incident-response) | [detection-signals](../cheat-sheets/labs/detection-signals/); [ai-soar-playbooks](../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/) | Covered | [ ] |
| C12.3 | Model, data and performance drift detection | [Drift: four kinds](../06-ai-devsecops/ai-quality-monitoring/README.md#26-drift-four-kinds); [detecting drift](../06-ai-devsecops/ai-quality-monitoring/README.md#27-detecting-drift) | [ai-quality-monitoring lab (`drift.py`)](../06-ai-devsecops/ai-quality-monitoring/lab/) | Covered | [ ] |
| C12.4 | Proactive security behaviour monitoring | [What a rogue agent is](../05-agent-security/monitoring-and-response/README.md#22-what-a-rogue-agent-is-asi10); [observability and anomaly detection](../caase-course/ch6-operationalizing-agentic-ai-security/02-observability-and-anomaly-detection.md) | [agent-observability-dashboard](../caase-course/ch6-operationalizing-agentic-ai-security/labs/agent-observability-dashboard/) | Covered | [ ] |
| C12.5 | Training data and model lifecycle audit | [Lifecycle governance gates](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#21-lifecycle-governance-gates-from-idea-to-retirement); [control mapping and evidence](../08-ai-compliance/03-control-mapping-and-evidence.md) | [compliance lab (`evidence_checker.py`)](../08-ai-compliance/lab/); [governance lab](../07-ai-governance/lab/) | Covered | [ ] |

---

## Where AISVS sits next to the other OWASP AI documents

| Document | Question it answers | Repo lesson |
|---|---|---|
| OWASP Top 10 for LLM Applications / for Agentic Applications | What are the biggest risks? | [AI threat modeling](../01-ai-security-fundamentals/03-ai-threat-modeling.md) |
| **AISVS** | What must be true before we accept the system? (requirements) | this page |
| OWASP AI Testing Guide | How do I test each risk? (test cases) | [security testing §2.7](../02-llm-security/security-testing/README.md#27-aligning-with-the-owasp-ai-testing-guide-aitg) |
| OWASP GenAI Red Teaming Guide | How do I organise an adversarial engagement? (phases) | [security testing §2.11](../02-llm-security/security-testing/README.md#211-the-owasp-genai-red-teaming-guide-four-phases) |
| OWASP ASVS | What must be true for the non-AI parts of the app? | [AppSec course: ASVS](../appsec-course/02-secure-code-review-and-asvs/03-owasp-asvs.md) |

## Interview questions

<details><summary><b>Q1. What is AISVS, and how is it different from the OWASP LLM Top 10?</b></summary>
The Top 10 is an awareness list of the biggest risks. AISVS is a verification standard: testable "verify that" requirements, grouped in 12 chapters and three levels, that you use as acceptance criteria and audit evidence. The Top 10 tells you what to worry about; AISVS tells you what must be proven before go-live.
</details>

<details><summary><b>Q2. Can you certify an AI app against AISVS alone?</b></summary>
No. AISVS deliberately covers only the AI-specific layer and assumes the general application, supply chain, infrastructure and governance controls are verified with other standards, mainly ASVS at the same level. An AISVS level 2 claim without ASVS level 2 would skip login, session and transport security entirely.
</details>

<details><summary><b>Q3. How do you choose the AISVS level for a system?</b></summary>
From its risk tier: level 1 for any AI app that takes untrusted input, level 2 for sensitive, regulated or adversarial settings (most production systems), level 3 for high-assurance cases such as safety-critical or critical-infrastructure AI. I record the level and the reason in the system card, with "not applicable" chapters justified.
</details>

## Checklist

- [ ] I can name the 12 AISVS chapters in order and say which repo module covers each.
- [ ] I can explain the three levels and why AISVS level N needs ASVS level N.
- [ ] For one system I own, I built the acceptance spreadsheet (ID, status, evidence, owner) for its level.

## References

- OWASP AISVS repository (1.01 stable, 1.02 in development): https://github.com/OWASP/AISVS
- OWASP AISVS 1.01 PDF: https://github.com/OWASP/AISVS/raw/main/1.01/dist/AISVS-1.01.pdf
- OWASP AISVS project page: https://owasp.org/www-project-artificial-intelligence-security-verification-standard-aisvs-docs/
- OWASP ASVS: https://owasp.org/www-project-application-security-verification-standard/
- OWASP AI Testing Guide: https://owasp.org/www-project-ai-testing-guide/

---

[Certification maps index](README.md) · Previous: [GIAC and SANS AI map](GIAC-SANS-AI-MAP.md)
