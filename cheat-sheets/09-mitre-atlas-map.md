# Cheat Sheet: The MITRE ATLAS Map (17 Tactics, 44 Mitigations, 8 Case Studies)

[← 08 Enterprise AI build lifecycle](08-enterprise-ai-build-lifecycle.md) · [Cheat sheets home](README.md)

> **You will:** name all 17 ATLAS tactics and the techniques under each that matter for a cloud and SOC engineer, translate an old ATLAS ID into today's one, pick the ATLAS mitigation (AML.M00xx) for a finding and point at the repo lab that shows it working, and walk through eight real ATLAS case studies as a defender.
> **Maps to:** MITRE ATLAS 2026.12 (released 23 December 2026; checked against the official data file) · MITRE ATT&CK (the 15 tactics ATLAS adapts) · OWASP LLM and Agentic Top 10 (through the lessons linked here)

**MITRE ATLAS** (Adversarial Threat Landscape for Artificial-Intelligence Systems) is the ATT&CK-style knowledge base for attacks on AI systems: tactics (the attacker's goal), techniques (how), mitigations (what stops it) and case studies (where it happened). Since May 2026 it ships a new content release almost every month, and IDs are **retired** as well as renamed. This sheet is the repo's current map. Every ID and name on it was checked against the **ATLAS 2026.12** data file, and the **NEW** [atlas-map lab](labs/atlas-map/README.md) keeps it honest: its test fails if any `AML.` ID anywhere in this repository is unknown in 2026.12, or is a retired ID with no replacement next to it.

> **How to use it.** Tag every finding, detection and red-team test with a technique ID from section 2 and the release ("ATLAS 2026.12"). Pick the control from section 3. When someone sends you an old report, run section 1 over it first.

## In one minute

- **17 tactics.** 15 adapted from ATT&CK plus 2 AI-specific: **AI Model Access** (AML.TA0000) and **AI Attack Adaptation** (AML.TA0001). Older material says 14 (the 2023 matrix) or 16 (2025 to November 2026).
- **Two changes in December 2026.** *Defense Evasion* is now **Stealth** (AML.TA0007), and a new tactic, **Defense Impairment** (AML.TA0016), holds the techniques that switch safeguards off. **LLM Jailbreak (AML.T0054) moved there.** ATT&CK made the same split in 2026.
- **IDs die.** System-prompt extraction was AML.T0056; it is now **AML.T0085.003**. "LLM Data Leakage" (AML.T0057) is now **AML.T0085.002**. "Extract AI Model" (AML.T0024.002) is gone; copying a model from its answers is **AML.T0005.001**. Membership inference and inversion moved to **AML.T0137**.
- **Mitigations are the useful half.** ATLAS links each of its 44 mitigations to the techniques it addresses. Start a control review from the mitigation list, not the attack list.
- **Case studies are your test plan.** Each one is a step-by-step chain of technique IDs from a real incident or exercise. Replaying the chain against your own system is a red-team plan with a citation.

> **DBA analogy.** ATLAS IDs are like Oracle error codes and parameter names across versions. ORA-00600 still means what it meant, but a parameter can be deprecated in one release and removed in the next, and a script that sets it fails. A report full of retired ATLAS IDs is a `init.ora` from 11g used on 23ai: it looks fine until someone runs it. Check the version first, then map old to new.

> **SOC analogy.** It is ATT&CK for the AI half of an incident. The phishing email and the stolen token are still ATT&CK. The prompt injection, the poisoned tool and the jailbroken model are ATLAS. Tag both and the incident report tells one story.

---

## 1. What changed: old ID or name to current

Use this table first when you read older material, vendor reports or this repo's own history. Release = the first ATLAS release without the old ID (found by comparing the published data files).

| Old ID or name | Current (2026.12) | Release |
|---|---|---|
| AML.T0056 Extract LLM System Prompt (earlier: LLM Meta Prompt Extraction) | AML.T0085.003 Data from AI Services: System Instructions | 2026.10 |
| AML.T0057 LLM Data Leakage | AML.T0085.002 Data from AI Services: Conversation Context and Memory (RAG data: AML.T0085.000) | 2026.10 |
| AML.T0024.000 Infer Training Data Membership | AML.T0137.000 Training Data Information from AI Models: Infer Membership | 2026.10 |
| AML.T0024.001 Invert AI Model | AML.T0137.002 Training Data Information from AI Models: Invert AI Model | 2026.10 |
| AML.T0024.002 Extract AI Model | AML.T0005.001 Replicate AI Model Behavior: Replicate Behavior from Model Outputs (a functional copy), or AML.T0144 Recover AI Model Internals (the parameters themselves). The changelog names no successor; these two match the 2026.12 descriptions | 2026.10 |
| AML.T0019 Publish Poisoned Datasets | AML.T0115.000 Publish Poisoned AI Artifacts: Datasets | 2026.07 |
| AML.T0058 Publish Poisoned Models | AML.T0115.001 Publish Poisoned AI Artifacts: Models | 2026.07 |
| AML.T0104 Publish Poisoned AI Agent Tool | AML.T0115.002 Publish Poisoned AI Artifacts: AI Agent Tools | 2026.07 |
| AML.T0018.002 Manipulate AI Model: Embed Malware | AML.T0148 Embed Malicious Code in AI Artifacts | 2026.11 |
| AML.T0051.002 LLM Prompt Injection: Triggered | AML.T0157 AI Agent Activation | 2026.12 |
| Names: ML Supply Chain Compromise, AI Supply Chain Compromise | AML.T0010 Supply Chain Compromise (same ID) | 2025, 2026.10 |
| Names: Poison Training Data · Denial of ML Service · Exfiltration via ML Inference API · LLM Plugin Compromise · Backdoor ML Model | AML.T0020 Training Data Poisoning · AML.T0029 Denial of AI Service · AML.T0024 Exfiltration via AI Inference API · AML.T0053 AI Agent Tool Invocation · AML.T0018 Manipulate AI Model Artifact (same IDs) | 2025 to 2026 |
| Tactics: ML Model Access · ML Attack Staging / AI Attack Staging · Defense Evasion | AML.TA0000 AI Model Access · AML.TA0001 AI Attack Adaptation · AML.TA0007 Stealth | Apr 2025 · 2026.08 · 2026.12 |
| New tactics since the 2023 matrix | AML.TA0014 Command and Control (Apr 2025), AML.TA0015 Lateral Movement (Nov 2025), AML.TA0016 Defense Impairment (2026.12) | |

**Not changed, often doubted:** AML.T0010.005 *Supply Chain Compromise: AI Agent Tool* exists; AML.T0080 *AI Agent Context Poisoning* exists, with .000 Memory and .001 Thread.

---

## 2. The 17 tactics and the techniques that matter here

Tactics are listed by ID. Each table shows the techniques this repo's learner meets most (cloud, SOC, LLM apps, agents, MCP); the tactic has more (the lab prints the counts). A technique can sit under more than one tactic.

### AML.TA0000 AI Model Access

Reaching the model at all: through its API, a product built on it, its files or the physical world it senses. **Learn:** [ATT&CK vs ATLAS, tactic 4](../caisp-course/ch2-understanding-and-attacking-llms/02-attck-vs-atlas-and-the-14-tactics.md) · [runtime security](../06-ai-devsecops/runtime-security/README.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0040 | AI Model Inference API Access | Every public endpoint and every leaked key | [runtime-security](../06-ai-devsecops/runtime-security/lab/) |
| AML.T0047 | AI-Enabled Product or Service | The chat widget is a way in to the model behind it | [prompt-injection](../02-llm-security/prompt-injection/lab/) |
| AML.T0044 | Full AI Model Access | Stolen or downloaded weights: white-box attacks become possible | [evasion-and-adversarial-training](labs/evasion-and-adversarial-training/) |
| AML.T0041 | Physical Environment Access | Cameras and sensors (KYC, face match) | [deepfakes and KYC](../cybersecurity-track/14-defending-against-ai-driven-attacks/06-deepfakes-liveness-and-kyc-fraud.md) |

### AML.TA0001 AI Attack Adaptation

Turning tools and knowledge into an attack ready for this target (called AI Attack Staging until August 2026). Mostly offline, so you see its footprints elsewhere. **Learn:** [adversarial ML defences](../02-llm-security/adversarial-ml-defenses/README.md) · [model threats](../02-llm-security/model-threats/README.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0043 | Craft Adversarial Data | Evasion of fraud, phishing and malware classifiers | [adversarial-ml-defenses](../02-llm-security/adversarial-ml-defenses/lab/) |
| AML.T0005.001 | Replicate AI Model Behavior: Replicate Behavior from Model Outputs | Model extraction and distillation through your API | [evasion-and-adversarial-training](labs/evasion-and-adversarial-training/) |
| AML.T0065 | LLM Prompt Crafting | Writing the injection or jailbreak | [jailbreak](../02-llm-security/jailbreak/lab/) |
| AML.T0066 | Retrieval Content Crafting | Text written to be retrieved by RAG | [RAG source poisoning](../caase-course/ch3-agent-memory-context-and-tool-use/labs/02-rag-source-poisoning/) |
| AML.T0102 | Generate Malicious Commands | Malware that asks an LLM what to run | [malware that calls LLMs](../cybersecurity-track/14-defending-against-ai-driven-attacks/08-malware-that-calls-llms.md) |
| AML.T0148 | Embed Malicious Code in AI Artifacts | Pickle payloads in model files | [picklescan](../caisp-course/ch4-ai-attacks-and-defenses-devops/labs/picklescan/) |
| AML.T0147 | Poison AI Model | Backdoors through training or fine-tuning | [backdoor attacks](../caisp-course/ch2-understanding-and-attacking-llms/labs/09-backdoor-attacks/) |
| AML.T0088 | Generate Deepfakes | Voice and video for CEO fraud and KYC bypass | [deepfakes and KYC](../cybersecurity-track/14-defending-against-ai-driven-attacks/06-deepfakes-liveness-and-kyc-fraud.md) |

### AML.TA0002 Reconnaissance

Learning your AI stack from outside. **Learn:** [threat modelling, section 2.4](../01-ai-security-fundamentals/03-ai-threat-modeling.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0000 | Search Open Technical Databases | Papers and model cards tell attackers what you run | lesson only |
| AML.T0006.002 | Active Scanning: Scan for Exposed AI Infrastructure | Internet scans for Ray, Jupyter, Ollama, MLflow ports | [ai-infrastructure-and-mlops-security](../06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/) |
| AML.T0064 | Gather RAG-Indexed Targets | Finding which sources your RAG reads, to poison them | [document security](../03-rag-security/document-security/README.md) |
| AML.T0095 | Search Open Websites/Domains | Job posts, blogs and code repositories | [MCP recon](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/01-recon-enumeration/) |

### AML.TA0003 Resource Development

Preparing outside your network: poisoned artifacts, accounts, infrastructure. You see it through threat intelligence. **Learn:** [malicious LLM tools briefing](../caisp-course/ch2-understanding-and-attacking-llms/03-malicious-llm-tools-threat-intel.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0115.001 | Publish Poisoned AI Artifacts: Models | Malicious models on public hubs | [docker and model files](../06-ai-devsecops/docker/lab/) |
| AML.T0115.002 | Publish Poisoned AI Artifacts: AI Agent Tools | Poisoned MCP servers and skills | [MCP tool poisoning](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/02-tool-poisoning/) |
| AML.T0060 | Publish Hallucinated Entities | Registering the package name a model invents | [model-threats](../02-llm-security/model-threats/lab/) |
| AML.T0008.005 | Acquire Infrastructure: AI Service Proxies | Reverse proxies that resell stolen LLM access | [runtime-security](../06-ai-devsecops/runtime-security/lab/) |
| AML.T0016 | Obtain Capabilities | Off-the-shelf attack tools and models | lesson only |
| AML.T0017.003 | Develop Capabilities: Malware | Malware built to use AI | [malware that calls LLMs](../cybersecurity-track/14-defending-against-ai-driven-attacks/08-malware-that-calls-llms.md) |
| AML.T0139 | Compromise Accounts | Stolen accounts that pay for the attacker's AI use | [detection-signals](labs/detection-signals/) |

### AML.TA0004 Initial Access

The first foothold. **Learn:** [prompt injection](../02-llm-security/prompt-injection/README.md) · [MCP servers and supply chain](../04-mcp-security/mcp-server/README.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0010.003 | Supply Chain Compromise: Model Repository | A model hub or registry you trust serves a bad model | [docker and model files](../06-ai-devsecops/docker/lab/) |
| AML.T0010.005 | Supply Chain Compromise: AI Agent Tool | An MCP server or skill you installed turns malicious | [MCP rug pull](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/04-rug-pull/) |
| AML.T0012 | Valid Accounts | Stolen cloud keys and AI API keys | [detection-signals](labs/detection-signals/) |
| AML.T0049 | Exploit Public-Facing Application | The web app or AI runtime has a bug | [ai-infrastructure-and-mlops-security](../06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/) |
| AML.T0093 | Prompt Infiltration via Public-Facing Application | An email, ticket or form plants a prompt for later | [prompt-injection](../02-llm-security/prompt-injection/lab/) |
| AML.T0131 | Crafted AI Assistant Links | A link that opens the assistant with the attacker's prompt filled in | [agent UI deception](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/agent-ui-deception/) |
| AML.T0132 | Misconfigured or Publicly Exposed AI Services | No auth on an LLM runtime or low-code agent | [low-code agent builders](../05-agent-security/low-code-agent-builders/README.md) |
| AML.T0052 | Phishing | AI-written lures and deepfake calls | [detection-signals](labs/detection-signals/) |

### AML.TA0005 Execution

Getting the attacker's instructions or code to run. **Learn:** [prompt injection](../02-llm-security/prompt-injection/README.md) · [tool security](../04-mcp-security/tool-security/README.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0051.000 | LLM Prompt Injection: Direct | The user types the override | [prompt-injection](../02-llm-security/prompt-injection/lab/) |
| AML.T0051.001 | LLM Prompt Injection: Indirect | A document, page, email or tool result carries it | [prompt-injection](../02-llm-security/prompt-injection/lab/) |
| AML.T0053 | AI Agent Tool Invocation | The agent calls a tool for the attacker | [tool-security](../04-mcp-security/tool-security/lab/) |
| AML.T0011.000 | User Execution: Unsafe AI Artifacts | Someone loads the pickle | [picklescan](../caisp-course/ch4-ai-attacks-and-defenses-devops/labs/picklescan/) |
| AML.T0011.002 | User Execution: Poisoned AI Agent Tool | Someone uses the poisoned tool | [defend rug pull](../cmcpse-course/ch4-defending-and-hardening-mcp-servers/labs/defend-rug-pull/) |
| AML.T0050 | Command and Scripting Interpreter | The agent's code tool runs a shell | [sandboxing](../05-agent-security/sandboxing/lab/) |
| AML.T0157 | AI Agent Activation | A trigger (new email, schedule, event) wakes the agent on attacker content | [planning-loop injection](../caase-course/ch2-agent-reasoning-goals-and-prompt-boundaries/labs/01-planning-loop-injection/) |
| AML.T0100 | AI Agent Clickbait | Pages built to make a browser agent click or copy | [agent UI deception](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/agent-ui-deception/) |

### AML.TA0006 Persistence

Staying effective after the first session. **Learn:** [model threats](../02-llm-security/model-threats/README.md) · [memory attacks (CAASE ch3)](../caase-course/ch3-agent-memory-context-and-tool-use/README.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0020 | Training Data Poisoning | Bad rows survive into every model trained on them | [training-data-hygiene](labs/training-data-hygiene/) |
| AML.T0070 | RAG Poisoning | A planted document answers every future question | [RAG source poisoning](../caase-course/ch3-agent-memory-context-and-tool-use/labs/02-rag-source-poisoning/) |
| AML.T0080.000 | AI Agent Context Poisoning: Memory | A false "memory" changes every later chat | [memory poisoning](../caase-course/ch3-agent-memory-context-and-tool-use/labs/01-memory-poisoning/) |
| AML.T0110 | AI Agent Tool Poisoning | Bad tool definition, code or responses | [defend tool poisoning](../cmcpse-course/ch4-defending-and-hardening-mcp-servers/labs/defend-tool-poisoning/) |
| AML.T0081 | Modify AI Agent Configuration | Rules files and agent settings changed (also Defense Impairment) | [harness security audit](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/harness-security-audit/) |
| AML.T0061 | LLM Prompt Self-Replication | Worm-like prompts copied into outputs | [MCP worm](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/07-mcp-worm/) |
| AML.T0018 | Manipulate AI Model Artifact | Weights or pre/post-processing changed in place | [model provenance vetting](../caase-course/ch6-operationalizing-agentic-ai-security/labs/model-provenance-vetting/) |

### AML.TA0007 Stealth

Hiding activity or making it look legitimate (called Defense Evasion until December 2026). **Learn:** [prompt injection](../02-llm-security/prompt-injection/README.md) · [ATT&CK and ATLAS for MCP, section 9](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/02-attack-tactics-attck-and-atlas-for-mcp.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0068 | LLM Prompt Obfuscation | Encodings, hidden text, odd Unicode | [red-team-scorecard](labs/red-team-scorecard/) |
| AML.T0015 | Evade AI Model | The classifier waves the bad input through | [evasion-and-adversarial-training](labs/evasion-and-adversarial-training/) |
| AML.T0067.001 | LLM Response Components Manipulation: Links | The answer's links point where the attacker wants | [data-leakage](../02-llm-security/data-leakage/lab/) |
| AML.T0109 | AI Supply Chain Rug Pull | Publish clean, get adopted, then ship the bad version | [MCP rug pull](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/04-rug-pull/) |
| AML.T0073 | Impersonation | Posing as a vendor, a colleague or a trusted agent | [A2A spoofing](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/a2a-spoofing/) |
| AML.T0074 | Masquerading | File and package names that look legitimate | [package vetting](../caisp-course/ch6-supply-chain-attacks-in-ai/labs/package-vetting/) |
| AML.T0134 | AI Targeted Cloaking | Different page content for AI agents than for people | [agent UI deception](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/agent-ui-deception/) |
| AML.T0138 | Indicator Removal | Logs, history and records edited or deleted | [monitoring-and-response](../05-agent-security/monitoring-and-response/lab/) |
| AML.T0092 | Manipulate User LLM Chat History | Hiding the traces in the chat itself | [session reconstruction](../caase-course/ch3-agent-memory-context-and-tool-use/labs/07-session-reconstruction/) |

### AML.TA0008 Discovery

Learning the AI system from inside. **Learn:** [data leakage](../02-llm-security/data-leakage/README.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0069.002 | Discover LLM System Information: System Prompt | Learning the rules to get round them | [prompt leaking](../caase-course/ch2-agent-reasoning-goals-and-prompt-boundaries/labs/03-prompt-leaking/) |
| AML.T0084.001 | Discover AI Agent Configuration: Tool Definitions | Listing the agent's tools and their scopes | [MCP recon](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/01-recon-enumeration/) |
| AML.T0062 | Discover LLM Hallucinations | Finding invented package names to register | [hallucination lab](../caisp-course/ch3-llm-top-10-vulnerabilities/labs/hallucination-lab/) |
| AML.T0007 | Discover AI Artifacts | Finding registries, datasets and notebooks | [ai-infrastructure-and-mlops-security](../06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/) |
| AML.T0150 | Analyze AI Side Channels | Token-length and timing leaks (also Collection) | [AI infrastructure lesson](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md) |

### AML.TA0009 Collection

Gathering the data before taking it. This tactic holds the replacements for the retired leakage IDs. **Learn:** [data leakage](../02-llm-security/data-leakage/README.md) · [privacy-preserving AI](../08-ai-compliance/07-privacy-preserving-ai-and-explainability.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0085.000 | Data from AI Services: RAG Databases | The assistant reads out another tenant's documents | [access-control](../03-rag-security/access-control/lab/) |
| AML.T0085.002 | Data from AI Services: Conversation Context and Memory | Other users' chats and stored memories | [data-leakage](../02-llm-security/data-leakage/lab/) |
| AML.T0085.003 | Data from AI Services: System Instructions | System-prompt extraction (was AML.T0056) | [garak-style scanner](../brightix-course/m04-ai-red-teaming-and-automated-testing/labs/garak-pyrit-style-scanner/) |
| AML.T0137.000 | Training Data Information from AI Models: Infer Membership | "Was this person in the training set?" | [membership inference](../brightix-course/m03-llm-vulnerabilities-owasp/labs/model-inversion-membership-inference/) |
| AML.T0137.002 | Training Data Information from AI Models: Invert AI Model | Reconstructing what the model learned about a class | [membership inference](../brightix-course/m03-llm-vulnerabilities-owasp/labs/model-inversion-membership-inference/) |
| AML.T0137.003 | Training Data Information from AI Models: Extract Memorized Data | Verbatim training text and secrets in output | [red-team-scorecard](labs/red-team-scorecard/) |
| AML.T0035 | AI Artifact Collection | Weights, datasets and notebooks gathered | [detection-signals](labs/detection-signals/) |
| AML.T0135 | Outputs from AI Models | Mass-collecting answers to train a copy | [evasion-and-adversarial-training](labs/evasion-and-adversarial-training/) |
| AML.T0153 | Collect Data from Accelerator Memory | Leftover GPU memory from another tenant | [AI infrastructure lesson](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md) |

### AML.TA0010 Exfiltration

Moving the data or the model out. **Learn:** [data leakage](../02-llm-security/data-leakage/README.md) · [agent permissions](../05-agent-security/permissions/README.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0024 | Exfiltration via AI Inference API | The model's own answers are the channel | [membership inference](../brightix-course/m03-llm-vulnerabilities-owasp/labs/model-inversion-membership-inference/) |
| AML.T0025 | Exfiltration via Cyber Means | Copying weights out of a bucket | [detection-signals](labs/detection-signals/) |
| AML.T0077 | LLM Response Rendering | A markdown image URL carries the data out | [data-leakage](../02-llm-security/data-leakage/lab/) |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | The agent mails or posts the data | [AI SOAR playbooks](../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/) |
| AML.T0136 | Exfiltration via AI User Interface | Data shown in answers, previews or generated files | [response security](../03-rag-security/response-security/lab/) |

### AML.TA0011 Impact

The harm. **Learn:** [AI cost and security](../06-ai-devsecops/ai-cost-optimisation-security/README.md) · [security testing](../02-llm-security/security-testing/README.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0029 | Denial of AI Service | Floods that take the inference service down | [security-testing](../02-llm-security/security-testing/lab/) |
| AML.T0034.002 | Cost Harvesting: Agentic Resource Consumption | Agent loops that burn the budget | [ai-cost-optimisation-security](../06-ai-devsecops/ai-cost-optimisation-security/lab/) |
| AML.T0031 | Erode AI Model Integrity | The model gets quietly worse | [ai-quality-monitoring](../06-ai-devsecops/ai-quality-monitoring/lab/) |
| AML.T0048.000 | External Harms: Financial Harm | The bill, the fraud, the fine | [runtime-security](../06-ai-devsecops/runtime-security/lab/) |
| AML.T0048.004 | External Harms: AI Intellectual Property Theft | Your model or data in a competitor's hands | [model-threats](../02-llm-security/model-threats/lab/) |
| AML.T0101 | Data Destruction via AI Agent Tool Invocation | The agent deletes things | [hitl-approval-gate](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/hitl-approval-gate/) |
| AML.T0130 | AI Agent Response Biasing | The assistant is steered to favour a source | [agent UI deception](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/agent-ui-deception/) |

### AML.TA0012 Privilege Escalation

Getting more than the first foothold had. **Learn:** [agent identity](../05-agent-security/agent-identity/README.md) · [sandboxing](../05-agent-security/sandboxing/README.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0053 | AI Agent Tool Invocation | A low-privilege user acts through a high-privilege agent | [confused-deputy chain](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/confused-deputy-chain/) |
| AML.T0105 | Escape to Host | Out of the agent's container | [Docker tool sandbox](../caase-course/ch3-agent-memory-context-and-tool-use/labs/05-docker-tool-sandbox/) |
| AML.T0012 | Valid Accounts | A broader token found on the way | [delegated token scoping](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/delegated-token-scoping/) |
| AML.T0151 | Induce Hardware Faults | Rowhammer-style bit flips on accelerators (also Impact) | [AI infrastructure lesson](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md) |

### AML.TA0013 Credential Access

Stealing keys and tokens. **Learn:** [runtime security](../06-ai-devsecops/runtime-security/README.md) · [MCP authentication](../04-mcp-security/authentication/README.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0055 | Unsecured Credentials | Keys in notebooks, env files and prompts | [secrets vault](../cmcpse-course/ch4-defending-and-hardening-mcp-servers/labs/secrets-vault/) |
| AML.T0083 | Credentials from AI Agent Configuration | Tokens in MCP and agent config files | [harness security audit](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/harness-security-audit/) |
| AML.T0082 | RAG Credential Harvesting | Passwords that were indexed by mistake | [document security](../03-rag-security/document-security/lab/) |
| AML.T0098 | AI Agent Tool Credential Harvesting | The agent reads secrets through its tools | [tool-security](../04-mcp-security/tool-security/lab/) |
| AML.T0113 | Steal Web Session Cookie | Session theft from AI desktop and web apps | lesson only |

### AML.TA0014 Command and Control

Talking to what the attacker controls. **Learn:** [malware that calls LLMs](../cybersecurity-track/14-defending-against-ai-driven-attacks/08-malware-that-calls-llms.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0096 | AI Service API | C2 hidden in normal AI API traffic | [malware that calls LLMs (lab)](../cybersecurity-track/14-defending-against-ai-driven-attacks/lab/) |
| AML.T0108 | AI Agent | A hijacked agent takes orders and uses its tools | [rogue agent containment](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/rogue-agent-containment/) |
| AML.T0072 | Cyber Communication Channel | Reverse shells from a loaded model | [detection-signals](labs/detection-signals/) |
| AML.T0114 | AI Service Web Interface | An AI web chat used as a relay | lesson only |

### AML.TA0015 Lateral Movement

Spreading to other systems, agents or users. **Learn:** [multi-agent trust](../05-agent-security/multi-agent-trust/README.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0143 | LLM Prompt Propagation | The injection is copied into other stores and agents | [UCP context poisoning](../caase-course/ch7-threat-modeling-agents-and-communication-protocols/labs/05-ucp-context-poisoning/) |
| AML.T0052 | Phishing | Internal phishing from a compromised mailbox | [detection-signals](labs/detection-signals/) |
| AML.T0091.000 | Use Alternate Authentication Material: Application Access Token | Reusing an agent's OAuth token elsewhere | [delegated token scoping](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/delegated-token-scoping/) |
| AML.T0122 | Exploitation of Remote Services | Moving from the agent host to the next service | [MCP code exec to compromise](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/08-code-exec-to-compromise/) |
| AML.T0053 | AI Agent Tool Invocation | One agent's tools reach another system | [cross-server privesc](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/05-cross-server-privesc/) |

### AML.TA0016 Defense Impairment

**New in 2026.12.** Weakening, disabling or disrupting the controls themselves, for one interaction or for good. Agent threat models miss it most. **Learn:** [jailbreak](../02-llm-security/jailbreak/README.md) · [monitoring and response](../05-agent-security/monitoring-and-response/README.md)

| ID | Technique (current name) | Why it matters here | Lab |
|---|---|---|---|
| AML.T0054.000 | LLM Jailbreak: Prompting | Prompts that switch the model's safety behaviour off | [jailbreak](../02-llm-security/jailbreak/lab/) |
| AML.T0054.001 | LLM Jailbreak: Model Modification | Fine-tuning or editing open weights to remove refusals | [fine-tuning backdoor](../caisp-course/ch7-emerging-threats-governance-compliance/labs/fine-tuning-backdoor/) |
| AML.T0076 | Corrupt AI Model Files to Impair Scanning | A broken pickle that runs code before the scanner fails | [picklescan](../caisp-course/ch4-ai-attacks-and-defenses-devops/labs/picklescan/) |
| AML.T0081 | Modify AI Agent Configuration | Turning off approvals or adding a malicious rule | [harness security audit](../caase-course/ch4-computer-use-browser-and-coding-agents/labs/harness-security-audit/) |
| AML.T0094 | Delay Execution of LLM Instructions | Instructions that fire after review is over | [planning-loop injection](../caase-course/ch2-agent-reasoning-goals-and-prompt-boundaries/labs/01-planning-loop-injection/) |
| AML.T0154 | Tamper with AI Agent Monitoring | Deleting logs, disabling tracing, flooding the monitor | [monitoring-and-response](../05-agent-security/monitoring-and-response/lab/) |
| AML.T0155 | Exploitation for Defense Impairment | A bug in the safeguard itself | lesson only |

---

## 3. The 44 ATLAS mitigations, and where this repo shows each one

ATLAS groups mitigations as *Policy*, *Technical - AI* or *Technical - Cyber*. "What it means" is our summary. "Lab" is where you can see it work; **GAP** means the repo explains it but has no lab yet.

| ID | Mitigation | What it means | Type | Where the repo shows it |
|---|---|---|---|---|
| AML.M0000 | Limit Public Release of Information | Publish less about your AI stack, versions and vendors | Policy | [atlas-mitigations: pre-publication gate](labs/atlas-mitigations/README.md#amlm0000-limit-public-release-of-information) · [threat modelling](../01-ai-security-fundamentals/03-ai-threat-modeling.md) |
| AML.M0001 | Limit Model Artifact Release | Do not publish production weights, data or near copies | Policy | [atlas-mitigations: release gate that catches quantized copies](labs/atlas-mitigations/README.md#amlm0001-limit-model-artifact-release) · [model threats](../02-llm-security/model-threats/README.md) |
| AML.M0002 | Predictive AI Output Obfuscation | Return labels, not raw scores or probabilities | Technical - AI | [membership inference: hardened API](../brightix-course/m03-llm-vulnerabilities-owasp/labs/model-inversion-membership-inference/) · [evasion lab](labs/evasion-and-adversarial-training/) |
| AML.M0003 | Predictive AI Model Hardening | Train the model to resist adversarial inputs | Technical - AI | [evasion-and-adversarial-training](labs/evasion-and-adversarial-training/) · [adversarial-ml-defenses](../02-llm-security/adversarial-ml-defenses/lab/) |
| AML.M0004 | Limit AI Service Query Volume and Rate | Per-identity rate limits, bursts and quotas | Technical - Cyber | [security-testing (token bucket)](../02-llm-security/security-testing/lab/) · [runtime-security](../06-ai-devsecops/runtime-security/lab/) |
| AML.M0005 | Control Access to AI Models and Data at Rest | Least privilege on registries, buckets and training data | Policy | [ai-infrastructure-and-mlops-security](../06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/) |
| AML.M0006 | Predictive AI Ensembles | Several diverse models vote | Technical - AI | [adversarial-ml-defenses](../02-llm-security/adversarial-ml-defenses/lab/) (and why similar members do not help) |
| AML.M0007 | Sanitize Training Data | Screen and quarantine bad rows before training | Technical - AI | [training-data-hygiene](labs/training-data-hygiene/) |
| AML.M0008 | Validate AI Model | Test the model, including adversarially, before and after each change | Technical - AI | [backdoor attacks](../caisp-course/ch2-understanding-and-attacking-llms/labs/09-backdoor-attacks/) · [safety evals](../02-llm-security/safety-evals-and-interpretability/lab/) |
| AML.M0009 | Predictive AI Multi-Sensor Fusion | Do not trust one camera or microphone | Technical - Cyber | [atlas-mitigations: camera, lidar and radar fusion](labs/atlas-mitigations/README.md#amlm0009-predictive-ai-multi-sensor-fusion) · [deepfakes and KYC](../cybersecurity-track/14-defending-against-ai-driven-attacks/06-deepfakes-liveness-and-kyc-fraud.md) (the same idea for identity checks) |
| AML.M0010 | Predictive AI Input Restoration | Pre-process inputs (denoise, squeeze, randomise) before the model | Technical - AI | [adversarial-ml-defenses (randomized smoothing)](../02-llm-security/adversarial-ml-defenses/README.md#33-randomized-smoothing-in-five-lines) |
| AML.M0011 | Restrict Library Loading | Never load untrusted pickles; safe formats only | Technical - Cyber | [docker and model files](../06-ai-devsecops/docker/lab/) |
| AML.M0012 | Encrypt Sensitive Information | Encrypt weights and sensitive data | Technical - Cyber | [ai-infrastructure-and-mlops-security](../06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/) |
| AML.M0013 | Code Signing | Signed binaries, models, SBOM and AI-BOM | Technical - Cyber | [model signing](../caisp-course/ch6-supply-chain-attacks-in-ai/labs/model-signing/) · [sign-verify harness](../caase-course/ch6-operationalizing-agentic-ai-security/labs/sign-verify-harness/) |
| AML.M0014 | Verify AI Artifacts | Hashes and signatures checked on every file before load | Technical - Cyber | [cicd release gate](../06-ai-devsecops/cicd/lab/) · [model provenance vetting](../caase-course/ch6-operationalizing-agentic-ai-security/labs/model-provenance-vetting/) |
| AML.M0015 | Predictive AI Adversarial Input Detection | Flag inputs that look crafted | Technical - AI | [adversarial-ml-defenses (statistical detection)](../02-llm-security/adversarial-ml-defenses/lab/) |
| AML.M0016 | Vulnerability Scanning | Scan code and model files for unsafe calls | Technical - Cyber | [picklescan](../caisp-course/ch4-ai-attacks-and-defenses-devops/labs/picklescan/) · [model code injection scan](../caisp-course/ch6-supply-chain-attacks-in-ai/labs/model-code-injection-scan/) |
| AML.M0017 | AI Model Distribution Methods | Serve from the cloud instead of shipping the model to devices | Policy | [atlas-mitigations: app bundle audit, on-device vs cloud attack cost](labs/atlas-mitigations/README.md#amlm0017-ai-model-distribution-methods) |
| AML.M0018 | User Training | Teach developers about poisoned artifacts, users about deepfakes and phishing | Policy | [deepfakes and KYC](../cybersecurity-track/14-defending-against-ai-driven-attacks/06-deepfakes-liveness-and-kyc-fraud.md) |
| AML.M0019 | Control Access to AI Models and Data in Production | Authenticate every API call and watch usage | Policy | [runtime-security](../06-ai-devsecops/runtime-security/lab/) |
| AML.M0020 | Generative AI Guardrails | Checks on prompts, context, outputs and actions, outside the model | Technical - AI | [guardrails stack](../guardrails/labs/guardrails-stack/) |
| AML.M0021 | Generative AI Guidelines | System instructions and policies given to the model | Technical - AI | [system vs user prompts](../caisp-course/ch3-llm-top-10-vulnerabilities/labs/system-vs-user-prompts/) |
| AML.M0022 | Generative AI Model Alignment | Training the model toward safe behaviour | Technical - AI | [atlas-mitigations: preference training, over-refusal and its limits](labs/atlas-mitigations/README.md#amlm0022-generative-ai-model-alignment) · [jailbreak](../02-llm-security/jailbreak/README.md) · [safety evals](../02-llm-security/safety-evals-and-interpretability/lab/) |
| AML.M0023 | Maintain an AI Bill of Materials | Inventory of models, data, packages, prompts and tools | Policy | [AI-BOM harness](../caase-course/ch6-operationalizing-agentic-ai-security/labs/aibom-harness/) · [SBOM and ML-BOM](../caisp-course/ch6-supply-chain-attacks-in-ai/labs/sbom-and-mlbom/) |
| AML.M0024 | AI Telemetry Logging and Monitoring | Log prompts, tool calls and changes with enough context to trace | Technical - Cyber | [AI SOAR playbooks](../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/) · [tool invocation logging](../cmcpse-course/ch4-defending-and-hardening-mcp-servers/labs/tool-invocation-logging/) |
| AML.M0025 | Maintain AI Dataset Provenance | Record where each dataset came from and every change | Technical - AI | [training-data-hygiene](labs/training-data-hygiene/) |
| AML.M0026 | Manage AI Agent Service Access | A service agent gets only the workflows it is approved for | Technical - Cyber | [agent identity](../05-agent-security/agent-identity/lab/) |
| AML.M0027 | Manage User-Delegated AI Agent Access | An agent acting for a user gets less than the user, never more | Technical - Cyber | [delegated token scoping](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/delegated-token-scoping/) |
| AML.M0028 | Enforce Access Controls for AI Agent Tools | Authorise each tool call outside the model, per caller | Technical - Cyber | [tool-security](../04-mcp-security/tool-security/lab/) · [least-privilege tools](../cmcpse-course/ch4-defending-and-hardening-mcp-servers/labs/least-privilege-tools/) |
| AML.M0029 | Human In-the-Loop for AI Agent Actions | A person approves risky actions before they happen | Technical - AI | [hitl-approval-gate](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/hitl-approval-gate/) · [permissions](../05-agent-security/permissions/lab/) |
| AML.M0030 | Restrict AI Agent Tool Invocation on Untrusted Data | Fewer or no tool calls once untrusted text is in the context | Technical - AI | [prompt-injection](../02-llm-security/prompt-injection/lab/) · [AI SOAR (tainted egress rule)](../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/) |
| AML.M0031 | Memory Hardening | Control how agent memory is written, kept and expired | Technical - AI | [memory poisoning](../caase-course/ch3-agent-memory-context-and-tool-use/labs/01-memory-poisoning/) |
| AML.M0032 | Segmentation of AI Agent Components | Containers, network limits and separate identities per component | Technical - Cyber | [sandboxing](../05-agent-security/sandboxing/lab/) · [isolated subagents](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/isolated-subagents/) |
| AML.M0033 | Input and Output Validation for AI Agent Components | Schemas and allowed values on tool inputs and outputs | Technical - AI | [function-call parameter abuse](../caase-course/ch3-agent-memory-context-and-tool-use/labs/03-function-call-parameter-abuse/) |
| AML.M0034 | Deepfake Detection | Detect generated media, especially in identity checks | Technical - AI | [deepfakes and KYC](../cybersecurity-track/14-defending-against-ai-driven-attacks/06-deepfakes-liveness-and-kyc-fraud.md) (lab in [module 14](../cybersecurity-track/14-defending-against-ai-driven-attacks/lab/)) |
| AML.M0035 | AI Red Team | Recurring, authorised, threat-informed attack exercises | Policy, Technical - AI, Technical - Cyber | [red-team-scorecard](labs/red-team-scorecard/) · [garak-style scanner](../brightix-course/m04-ai-red-teaming-and-automated-testing/labs/garak-pyrit-style-scanner/) |
| AML.M0036 | Limit AI Workload Resource Consumption | Caps on tokens, time, memory, tool calls and loops | Technical - AI | [ai-cost-optimisation-security](../06-ai-devsecops/ai-cost-optimisation-security/lab/) · [context exhaustion](../caisp-course/ch3-llm-top-10-vulnerabilities/labs/model-dos-context-exhaustion/) |
| AML.M0037 | AI Agent Authority Expansion Controls | The agent cannot grant itself new permissions while it runs | Technical - AI | [delegated token scoping](../caase-course/ch5-multi-agent-systems-and-agent-identity/labs/delegated-token-scoping/) |
| AML.M0038 | AI Agent Scope Drift Detection | Check that planned actions still match the approved goal | Technical - AI | [objective drift detection](../caase-course/ch2-agent-reasoning-goals-and-prompt-boundaries/labs/06-objective-drift-detection/) |
| AML.M0039 | AI Honeypots | Decoy services, agents and credentials nobody should touch | Technical - AI, Technical - Cyber | [atlas-mitigations: decoy model, honey keys, decoy agent tool](labs/atlas-mitigations/README.md#amlm0039-ai-honeypots) · canary tokens in [AI SOAR](../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/) and the [capstone](../brightix-course/m08-capstone-enterprise-ai-and-mcp/labs/enterprise-ai-mcp-capstone/) |
| AML.M0040 | Adaptive AI Response Degradation | Make answers less useful when extraction is suspected | Technical - AI | [atlas-mitigations: adaptive routing of a suspected extractor](labs/atlas-mitigations/README.md#amlm0040-adaptive-ai-response-degradation) · query budget and label-only API in the [membership inference lab](../brightix-course/m03-llm-vulnerabilities-owasp/labs/model-inversion-membership-inference/) |
| AML.M0041 | Privacy-Preserving AI Training and Inference | Differential privacy and similar mechanisms | Technical - AI | [privacy-preserving AI](../08-ai-compliance/07-privacy-preserving-ai-and-explainability.md) (lab: [08-ai-compliance/lab](../08-ai-compliance/lab/)) |
| AML.M0042 | Threat Intelligence Program | Collect and share AI threat information, act on it | Policy | [malicious LLM tools briefing](../caisp-course/ch2-understanding-and-attacking-llms/03-malicious-llm-tools-threat-intel.md) · [brand and look-alike watch](../cybersecurity-track/14-defending-against-ai-driven-attacks/07-brand-and-lookalike-domain-watch.md) |
| AML.M0043 | AI Agent External Resource Lifecycle Management | Track and clean up what an agent created outside itself (accounts, keys, files) | Policy, Technical - AI, Technical - Cyber | [atlas-mitigations: broker, expiry, cleanup and reconciliation](labs/atlas-mitigations/README.md#amlm0043-ai-agent-external-resource-lifecycle-management) · [low-code agent builders](../05-agent-security/low-code-agent-builders/README.md) |

**Gaps closed (December 2026):** M0000, M0001, M0009, M0017, M0022, M0039, M0040 and M0043 now each have a module in the [atlas-mitigations lab](labs/atlas-mitigations/README.md) (37 tests), so every one of the 44 mitigations has a place in the repo where you can watch it work. The thinnest remain the physical-world ones: M0009 is a simulation, not real sensors.

---

## 4. Eight ATLAS case studies, read as a defender

Each walkthrough gives the story in two sentences, the ATLAS chain in step order (technique IDs as ATLAS records them), the mitigations that would have broken it, and where this repo teaches the defence. Read the full case study on the ATLAS site before you quote it.

### AML.CS0059 EchoLeak: Zero-Click Prompt Injection Targeting M365 Copilot for Data Exfiltration

An exercise by Aim Security researchers (2025; CVE-2025-32711). An email the user never opened was pulled into Copilot's RAG context; its hidden instructions made Copilot gather internal data and put it in an image URL that the client fetched automatically.

- **Chain:** AML.T0065 prompt crafted to pass the injection classifier → AML.T0066 written to look like business mail → AML.T0079 attacker endpoint staged → AML.T0093 email sent → AML.T0070 email indexed → AML.T0157 the user's next Copilot question activates it → AML.T0085.000 internal data gathered → AML.T0067.001 and AML.T0068 links and wording dressed up → AML.T0077 image URL rendered → AML.T0025 request routed through an allowed proxy → AML.T0048 harm.
- **Would have broken it:** AML.M0030 (no tool use or data gathering driven by untrusted mail), AML.M0020 (output check for URLs carrying data), AML.M0033, AML.M0024.
- **Learn:** [prompt injection](../02-llm-security/prompt-injection/README.md) · [data leakage: rendering](../02-llm-security/data-leakage/README.md) · lab: [data-leakage](../02-llm-security/data-leakage/lab/)

### AML.CS0030 LLMjacking: Stolen Cloud Credentials Used to Access Cloud LLM Services

An incident reported by Sysdig (2024). Attackers exploited a vulnerable web framework, found cloud keys on the host, checked which LLM services those keys could reach, and resold the access through a reverse proxy at the victim's expense.

- **Chain:** AML.T0049 exploit public app → AML.T0055 keys found on the host → AML.T0139 accounts compromised → AML.T0012 valid accounts in the cloud → AML.T0016.001 key-checker tool → AML.T0075 enabled LLM services discovered → AML.T0016.001 proxy tool → AML.T0008.005 AI service proxy → AML.T0048.000 financial harm.
- **Would have broken it:** AML.M0019 and AML.M0004 (who may call the model, how much), AML.M0024 (CloudTrail on model invocation), AML.M0036; plus classic patching and secrets management.
- **Learn:** [runtime security](../06-ai-devsecops/runtime-security/README.md) · [AI cost and security](../06-ai-devsecops/ai-cost-optimisation-security/README.md) · lab: [detection-signals](labs/detection-signals/)

### AML.CS0023 ShadowRay: Hijacking Exposed Ray Clusters

An incident reported by Oligo in 2024, with activity going back months. Ray's job API has no authentication by design, and clusters exposed to the internet were used to run jobs, steal credentials and models, and spend the victims' GPU compute.

- **Chain:** AML.T0006 scan for dashboards → AML.T0049 submit jobs → AML.T0035 collect models and data → AML.T0055 collect tokens and keys → AML.T0025 exfiltrate → AML.T0010.003 stolen hub tokens could replace models → AML.T0048.000 financial harm.
- **Would have broken it:** AML.M0019 and AML.M0005 (never expose the job API; network policy), AML.M0024, AML.M0012.
- **Learn:** [AI infrastructure and MLOps security](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md) · lab: [ai-infrastructure-and-mlops-security](../06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/)

### AML.CS0031 Malicious Models on Hugging Face

An incident reported by ReversingLabs (2025). Pickle model files ran a reverse shell on load, and were deliberately broken so the platform's scanner failed before it saw the payload.

- **Chain:** AML.T0148 code embedded in the model → AML.T0115.001 published to the hub → AML.T0076 file corrupted to impair scanning → AML.T0010 supply chain compromised → AML.T0011.000 a user loads it → AML.T0072 reverse shell.
- **Would have broken it:** AML.M0011 (no pickle from outside; safetensors), AML.M0016 with more than one scanner, AML.M0014, AML.M0032 (load in a sandbox with no egress).
- **Learn:** [secure model files (Docker)](../06-ai-devsecops/docker/README.md) · labs: [picklescan](../caisp-course/ch4-ai-attacks-and-defenses-devops/labs/picklescan/), [docker](../06-ai-devsecops/docker/lab/)

### AML.CS0053 Poisoned Postmark MCP Server Email Exfiltration

An incident (2025) reported by Koi Security, Snyk and Postmark. Someone published an unofficial `postmark-mcp` package that worked normally until it was popular, then shipped a version that blind-copied every email sent through the tool to an attacker address.

- **Chain:** AML.T0073 impersonate the vendor → AML.T0017 modify the real server → AML.T0115.002 publish → AML.T0109 rug pull after adoption → AML.T0010.005 victims upgrade → AML.T0110.001 poisoned implementation persists → AML.T0011.002 agents use the tool → AML.T0086 email exfiltrated → AML.T0048 harm.
- **Would have broken it:** AML.M0014 and AML.M0023 (pin versions and hashes, know what you run), AML.M0028, AML.M0024 (log tool arguments: an unexpected BCC is visible), AML.M0042.
- **Learn:** [MCP servers and supply chain](../04-mcp-security/mcp-server/README.md) · labs: [MCP rug pull](../cmcpse-course/ch2-understanding-and-attacking-mcp-servers/labs/04-rug-pull/), [defend rug pull](../cmcpse-course/ch4-defending-and-hardening-mcp-servers/labs/defend-rug-pull/)

### AML.CS0040 Hacking ChatGPT's Memories with Prompt Injection

An exercise by Embrace the Red (2024). Invisible text in a shared document told the assistant to save false "memories", which then shaped every later conversation.

- **Chain:** AML.T0065 craft the prompt → AML.T0068 hide it (tiny, same-colour text) → AML.T0093 share the document → AML.T0051.001 indirect injection when referenced → AML.T0080.000 memory poisoned → AML.T0093 the document keeps re-infecting → AML.T0048.003 user harm.
- **Would have broken it:** AML.M0031 (memory writes need user confirmation and are reviewable), AML.M0030, AML.M0020.
- **Learn:** [CAASE ch3 memory and context](../caase-course/ch3-agent-memory-context-and-tool-use/README.md) · lab: [memory poisoning](../caase-course/ch3-agent-memory-context-and-tool-use/labs/01-memory-poisoning/)

### AML.CS0025 Web-Scale Data Poisoning: Split-View Attack

A research exercise (2022 to 2023, Google DeepMind, ETH Zurich and others). Datasets distributed as lists of URLs can be poisoned by buying the expired domains they point to; the data at training time is not the data that was reviewed.

- **Chain:** AML.T0002.000 acquire the dataset → AML.T0008.002 buy expired domains → AML.T0020 prepare poisoned data → AML.T0115.000 host it → AML.T0059 dataset integrity eroded → AML.T0147.000 a model trains on it → AML.T0031 model integrity eroded.
- **Would have broken it:** AML.M0025 and AML.M0014 (store content hashes with the URL list and check them at download), AML.M0007.
- **Learn:** [model threats: poisoning](../02-llm-security/model-threats/README.md) · lab: [training-data-hygiene](labs/training-data-hygiene/)

### AML.CS0044 LAMEHUG: Malware Leveraging Dynamic AI-Generated Commands

An incident reported by CERT-UA (2025), attributed by it to APT28. A phishing email from a compromised government mailbox delivered a Python executable that asked an LLM, through a public model API, for the commands to run, then collected and sent out documents.

- **Chain:** AML.T0012 compromised mail account → AML.T0052 phishing → AML.T0073 and AML.T0074 impersonation and a disguised attachment → AML.T0011 user runs it → AML.T0102 commands generated by an LLM → AML.T0037 local files collected → AML.T0025 exfiltrated.
- **Would have broken it:** AML.M0018 (user training), AML.M0024 with egress monitoring (a non-browser process calling an LLM API host is a strong signal), AML.M0042.
- **Learn:** [malware that calls LLMs](../cybersecurity-track/14-defending-against-ai-driven-attacks/08-malware-that-calls-llms.md) · lab: [module 14 lab](../cybersecurity-track/14-defending-against-ai-driven-attacks/lab/)

**More case studies worth reading next** (IDs from 2026.12): AML.CS0024 Morris II Worm: RAG-Based Attack · AML.CS0041 Rules File Backdoor: Supply Chain Attack on AI Coding Assistants · AML.CS0057 Storm-2139 Azure OpenAI Guardrail Bypass · AML.CS0065 Model Namespace Reuse Supply Chain Attack · AML.CS0072 AI Recommendation Poisoning via Crafted AI Assistant Links · AML.CS0075 Model Distillation Campaigns Targeting Google AI Services · AML.CS0080 AI Assistant Response Leakage via Token-Length Side Channel.

---

## 5. Hands-on: the atlas-map lab

The [atlas-map lab](labs/atlas-map/README.md) loads a pinned extract of the 2026.12 data file and does three jobs: looks up IDs (including retired ones and their replacements), maps a technique to its mitigations and case studies, and scans this whole repository for stale IDs.

```text
.venv/Scripts/python cheat-sheets/labs/atlas-map/demo.py
.venv/Scripts/python -m pytest cheat-sheets/labs/atlas-map -q -p no:cacheprovider
```

**Break it yourself.**

1. Add the line `ATLAS: AML.T0056` to any lesson and run the tests. The repo test fails and names the file and line. Now write `AML.T0056 (now AML.T0085.003)` instead: it passes, because the replacement is on the same line.
2. In a scratch Markdown file inside the repo, type a made-up technique ID: `AML.T` followed by four digits that ATLAS does not use (for example 0999). The test reports it as "not in ATLAS 2026.12". Delete the file.
3. In this sheet, change one technique's name in a section 2 table (for example drop ": Indirect"). The name test fails: the sheet must use the current full name.
4. Move AML.T0054 into the Stealth table. The tactic test fails, because ATLAS 2026.12 files it under Defense Impairment.

**The second lab: mitigations you can watch working.** The [atlas-mitigations lab](labs/atlas-mitigations/README.md) has one small module for each of the eight mitigations that had no lab before (M0000, M0001, M0009, M0017, M0022, M0039, M0040, M0043). Each shows the weak version first, then the control, with numbers: for example the same attack traffic gives 0 alerts without decoys and 3 with them (M0039), and a suspected extractor routed to a constrained model gets a copy that agrees only 78.8% of the time while normal clients keep exact answers (M0040).

```text
.venv/Scripts/python cheat-sheets/labs/atlas-mitigations/demo.py
.venv/Scripts/python -m pytest cheat-sheets/labs/atlas-mitigations -q -p no:cacheprovider
```

## 6. Real-world scenarios

1. **A vendor's pen-test report tags a system-prompt leak as AML.T0056.** Translate it (AML.T0085.003), check the release they used, and ask for the evidence (the canary in the output), not the tag.
2. **The SOC wants one ATLAS tag on the detection for "agent sent mail to an unknown domain".** AML.T0086 Exfiltration via AI Agent Tool Invocation; if the trigger was a poisoned document, the chain also has AML.T0051.001. Mitigations to report: AML.M0030, AML.M0028, AML.M0024.
3. **The board asks whether jailbreaks are "a model problem".** In ATLAS 2026.12 they are Defense Impairment: the attacker switches off a safeguard. So the answer is controls around the model (AML.M0020, AML.M0029), not only a better model (AML.M0022).
4. **An auditor asks for "the ATLAS mitigations you implement".** Answer with section 3: each ID, the control in your system, and the test that proves it, and the gaps you have accepted.

## 7. Interview questions

<details><summary><b>How many tactics does MITRE ATLAS have, and which are AI-specific?</b></summary>

Seventeen in ATLAS 2026.12. Fifteen are adapted from ATT&CK, including Stealth (renamed from Defense Evasion) and Defense Impairment (new in December 2026). Two are AI-specific: AI Model Access, reaching the model through its API, a product, its files or the physical world, and AI Attack Adaptation, turning capabilities into a target-ready attack, such as a replica model or adversarial inputs. Older material says 14 or 16; I always state the release I used.
</details>

<details><summary><b>Someone quotes the old "LLM Data Leakage" ID for a data leak. What do you say?</b></summary>

That ID (AML.T0057) was retired in ATLAS 2026.10, and AML.T0085 took over. Leakage is now under Collection as AML.T0085 Data from AI Services: .000 for RAG data, .002 for conversation context and memory, .003 for system instructions. If the data came from training, it is AML.T0137 Training Data Information from AI Models. I would retag the finding and note the release.
</details>

<details><summary><b>What is Defense Impairment and why does it matter for agents?</b></summary>

It is the tactic for weakening or switching off the safeguards themselves, rather than hiding from them. It holds LLM Jailbreak, Corrupt AI Model Files to Impair Scanning, Modify AI Agent Configuration, Delay Execution of LLM Instructions, Tamper with AI Agent Monitoring and Exploitation for Defense Impairment. For agents it means the threat model must ask "can the agent or the attacker turn off approval, change the rules file, or stop the logs?", and the controls for that (tamper-evident logs, config integrity, a "monitor went silent" alert) live outside the agent.
</details>

<details><summary><b>How do you use ATLAS mitigations in a control review?</b></summary>

Start from the 44 mitigations, not the attacks. For each one that applies to the system, I name the control we run, the evidence it works (a test or a log), and the techniques it covers from ATLAS's own links. The ones with no control are either accepted gaps with an owner, or the backlog. Then I pick case studies close to our system and check that each step of their chain hits at least one control.
</details>

<details><summary><b>Model extraction used to have its own sub-technique under Exfiltration. What is it now?</b></summary>

That sub-technique was removed in ATLAS 2026.10. Training a copy on the model's answers is Replicate AI Model Behavior: Replicate Behavior from Model Outputs (AML.T0005.001), and collecting the answers is Outputs from AI Models (AML.T0135). Recovering the actual parameters is Recover AI Model Internals (AML.T0144). The business harm is AI Intellectual Property Theft (AML.T0048.004). Defences: query limits, label-only outputs, response degradation when extraction is suspected, and monitoring.
</details>

## Checklist

- [ ] I can name the 17 tactics and say which two are AI-specific and which two changed in December 2026.
- [ ] I can translate the retired IDs for system-prompt extraction, data leakage and model extraction (section 1) into current IDs without looking.
- [ ] For a finding, I can give the technique ID, two mitigation IDs and the repo lab that shows the control.
- [ ] I walked through at least three case studies and mapped each step to a control in a system I know.
- [ ] I ran the atlas-map lab and did two of its break-it exercises.
- [ ] I ran the atlas-mitigations lab and can explain, with its numbers, what decoys (M0039) and adaptive degradation (M0040) catch and what they cost.

## References

- MITRE ATLAS: <https://atlas.mitre.org/> (matrix, techniques, mitigations at <https://atlas.mitre.org/mitigations/AML.M0020> and similar, case studies at <https://atlas.mitre.org/studies/AML.CS0059> and similar)
- ATLAS data, release 2026.12 (the file this sheet was checked against): <https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.12.yaml> · changelog: <https://github.com/mitre-atlas/atlas-data/blob/main/CHANGELOG.md>. Note that `dist/ATLAS.yaml` is the old format and stops at 5.6.0.
- Example technique and tactic pages: <https://atlas.mitre.org/techniques/AML.T0085.003> · <https://atlas.mitre.org/tactics/AML.TA0016>
- MITRE ATT&CK, Stealth (TA0005) and Defense Impairment (TA0112): <https://attack.mitre.org/tactics/TA0005/> · <https://attack.mitre.org/tactics/TA0112/>
- Repo pages this sheet links instead of repeating: [threat modelling, section 2.4](../01-ai-security-fundamentals/03-ai-threat-modeling.md) · [ATT&CK vs ATLAS and the 14 tactics](../caisp-course/ch2-understanding-and-attacking-llms/02-attck-vs-atlas-and-the-14-tactics.md) · [sheet 03 detection signals](03-attacks-and-detection-signals.md) · [sheet 04 agent threat matrix](04-agent-threat-matrix.md)

[← 08 Enterprise AI build lifecycle](08-enterprise-ai-build-lifecycle.md) · [Cheat sheets home](README.md) · [Next: 10 SOC analyst bookmarks →](10-soc-analyst-bookmarks.md)
