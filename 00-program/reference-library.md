# Reference Library: Your Documents

An index of the PDFs in the local `Documents/` folder, mapped to the modules they support.
**The PDFs are not committed** (`.gitignore` excludes `Documents/`). Many are copyrighted, and together they are about 400 MB. Keep them on your machine; this page tells you what to read when.

The lessons were aligned to these documents in their own words, and each module README ends with a "Further reading from your library" list.

## AI security: read these

| Document | Best for | Module |
|---|---|---|
| OWASP AI Testing Guide | How to test AI systems end to end | 02 · security-testing, 03, 05 |
| OWASP GenAI Data Security Risks and Mitigations 2026 | Data risks across the GenAI lifecycle | 02 · data-leakage, 03, 08 |
| OWASP GenAI Data Security Best Practices v2.0 (Part 1) | Practical data controls | 02 · data-leakage, 03, 07 |
| CERT-In AI Security Auditing Guidelines v1.0 | How auditors in India will assess AI systems | 08, 07, 02 · security-testing |
| NIST AI RMF Playbook | Suggested actions for Govern / Map / Measure / Manage | 07, 08 |
| A Director's Guide to AI Governance (HTI, 2026) | Board-level accountability | 07 |
| ISC2 AI Security Study Guide (2026, six domains) | Checking your coverage against a certification outline | All |
| AI Security Architecture Study Guide (OWASP LLM / Agentic / MCP) | Architecture model, refund-agent example, review checklist | 04, 05, 09 |
| The AI Security Glossary | Terms, one at a time | 01 (glossary) |
| AI Engineering (DailyDoseofDS) | How LLM apps, RAG and agents are built | 01, 03, 05 |
| Building Agentic AI | Agent workflows and design | 05, 01 |
| Building AI Agents, Book 09 | Beginner-level agent building | 05 |
| Guardrails & Security for AI Agents (field note) | "The model proposes, the system enforces" | 05 |
| Guardrails for AI Agents: 30 Production Controls | A control checklist for agents | 05 |
| Securing the Agentic Cloud (2026) | Detection, zero trust and governance for agents | 05, 09 |
| AI Red Team Practical Notes: OWASP Top 10 for LLM | Attack-by-attack notes | 02 |
| Advanced Threat Modeling: Methodologies | STRIDE, PASTA and other methods compared | 01 |
| NIST SP 800-207A (Zero Trust for cloud-native) | Service identity and policy in multi-cloud | 09, 05 |
| AI Cyber Incident Playbook | Triage → investigation → response → recovery | 10, 06, 08 |
| SentriX AI SOC project overview | Portfolio idea: AI-assisted SOC triage | 10, 06 |
| AI Cybersecurity Roadmap 2026–2030 | Where the field is heading | 09, 10 |
| API Security Testing Handbook · End-to-End API Security · OWASP API object-level authorization | AI gateways and APIs are still APIs | 09, 03 |
| IAM & Zero Trust: 30 Interview Scenarios | Identity interview practice | 05, 09 |
| LangChain RAG code walkthrough (Part 2) | What a default RAG pipeline looks like | 03 |
| Mastering AI-Powered DevSecOps | AI in the delivery pipeline | 06 |
| Practical AI Security (Harriet Farlow, No Starch Press, 2026) | A hands-on book covering adversarial ML attacks and defenses, MAESTRO and AIVSS, red teaming and disclosure, AI safety evaluations, interpretability and governance. Buy or borrow a licensed copy. | 01, 02 ([adversarial ML defenses](../02-llm-security/adversarial-ml-defenses/), [safety evals and interpretability](../02-llm-security/safety-evals-and-interpretability/), [AI vuln scoring and disclosure](../02-llm-security/ai-vuln-scoring-and-disclosure/)), 07 ([quantitative AI risk](../07-ai-governance/07-quantitative-ai-risk.md)) |
| The Autonomous AI Agent Control Book | Agent controls with audit evidence, mapped to ISO/IEC 42001, ISO/IEC 27090, NIST AI RMF and the EU AI Act | 07 ([agent controls and audit evidence](../07-ai-governance/08-agent-controls-and-audit-evidence.md)), 05, [guardrails](../guardrails/) |
| Enterprise Defense Against AI-Driven Cyberattacks (CIO/CISO action guide) | Leadership decisions, pre-approved containment, revocation across identity trust paths, recovery at AI speed | [Cybersecurity track 14](../cybersecurity-track/14-defending-against-ai-driven-attacks/), 10 |
| AI in Cybersecurity (NACD–ISA Director's Handbook supplement) | What boards should ask about AI-enabled threats and AI in the security function | [Cybersecurity track 14](../cybersecurity-track/14-defending-against-ai-driven-attacks/), 07 |
| Developing Cybersecurity Programs and Policies in an AI-Driven World, 4th ed. (Omar Santos, Pearson, 2025) | Building a security program: the policy hierarchy and policy writing, governance, assets and classification, people and physical security, incident response and forensics, regulation (finance, healthcare, PCI), privacy, AI governance. Commercial book. Some US policy content (EO 14110) is now outdated. | [Cybersecurity track 17](../cybersecurity-track/17-security-program-and-policy/), [18](../cybersecurity-track/18-incident-forensics-and-regulatory-compliance/), 08, 07 |
| AI in One Page: a visual field guide (128 topics, agents to GPUs) | One picture per concept, for quick revision of LLM basics, RAG, agents, inference and training at scale | 01 ([inference and training at scale](../01-ai-security-fundamentals/01c-inference-and-training-at-scale.md)), 03 ([advanced retrieval](../03-rag-security/advanced-retrieval/)), 05, 06 |
| Digicrome "Cyber Security: Security of AI" programme (brochure) | A 36–40 week syllabus to check your coverage against, including deepfake detection, ML threat detection, AI-powered SOC and automated red teaming | [Track 14 · deepfakes and liveness](../cybersecurity-track/14-defending-against-ai-driven-attacks/06-deepfakes-liveness-and-kyc-fraud.md), [Track 15 · ML anomaly detection](../cybersecurity-track/15-ai-for-security-operations/06-ml-anomaly-detection-for-the-soc.md), [Track 16 · AI red-team agents](../cybersecurity-track/16-ai-assisted-security-testing/06-autonomous-ai-red-team-agents.md) |
| Production issues that keep coming (12 DevOps outages, free notes) | Symptom, first check and fix for the outages DevOps engineers meet most; useful for on-call and for "ever had an outage?" | [Cheat sheet 06 · DevOps production issues](../cheat-sheets/06-devops-production-issues.md) |
| 30 Days of AI Security (from Python zero) | A beginner roadmap from Python basics to AI security foundations | [30-day AI security path](30-day-ai-security-path.md) (all 30 days mapped to lessons, labs and commands; days 1–7 use the [Python for Security course](../python-for-security-course/README.md)) |
| IIT Jammu PG Certificate in Cybersecurity with GenAI & Agentic AI (2026 brochure) | A syllabus to check your coverage against: GenAI for the SOC, AI-assisted pentesting and bug bounty, securing GenAI systems, and an enterprise AI audit capstone | [Cybersecurity track 15](../cybersecurity-track/15-ai-for-security-operations/), [16](../cybersecurity-track/16-ai-assisted-security-testing/), [Capstone 06](../10-capstone-project/06-enterprise-ai-security-audit-and-viva.md) |

## General security (useful, but outside this roadmap)

SOC and incident response (SOC Analyst End-to-End, SOC Investigation Playbook, MITRE ATT&CK SOC playbooks, Linux "First Five Minutes"), pentesting (Kali, PWK, Advanced Penetration Testing, Burp Suite use cases, login-page testing, web hacking 2023), Python for security (Security Automation with Python, Offensive Security Using Python, Hacking with Python), network and cloud (NSA network infrastructure guide, FortiGate lab, Zscaler/Azure identity, Wi-Fi security, TShark, OSI notes), certifications (Security+ SY0-601), OT/ICS workbook, Azure DevOps guide, AWS ECS CI/CD, database audit checklist, ransomware CSF profile, cloud security projects, Forward Deployed Engineer guide.

Use these to strengthen your general security base. They map loosely to modules 06 (DevSecOps), 09 (cloud) and 10 (incident response).
