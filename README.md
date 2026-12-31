# AI Security Engineering Roadmap

**Advanced AI Security Engineer / Architect · 36 weeks · hands-on · multi-cloud**

A practical, lab-first curriculum for securing LLM applications, RAG, MCP integrations and AI agents. It also covers how to run them safely (DevSecOps, cloud architecture) and how to govern them (risk, compliance).
Every topic includes plain-English explanations, diagrams, a **runnable attack-and-defend lab**, real-world scenarios and **interview questions with model answers**.

![AI security engineering roadmap](images/00-roadmap.svg)

## Repository map

```text
ai-security/
├── 00-program/                    plan, rubric, study log, templates, authoring guide
├── 01-ai-security-fundamentals/   how AI systems work · trust boundaries · threat modeling
├── 02-llm-security/
│   ├── prompt-injection/
│   ├── jailbreak/
│   ├── data-leakage/
│   ├── security-testing/
│   └── model-threats/          poisoning · extraction · misinformation · supply chain
├── 03-rag-security/
│   ├── document-security/
│   ├── vector-db-security/
│   ├── access-control/
│   ├── retrieval-reranking/    manipulated relevance · authorize-first ranking
│   ├── response-security/      exfiltration via links/images · DLP · citation support
│   └── secure-hr-assistant/    portfolio project 2: full secure RAG reference build
├── 04-mcp-security/
│   ├── mcp-server/
│   ├── authentication/
│   ├── tool-security/
│   └── secure-operations/      OWASP MCP Top 10 · token hygiene · audit · shadow servers
├── 05-agent-security/
│   ├── agent-identity/
│   ├── permissions/
│   ├── sandboxing/
│   ├── multi-agent-trust/      signed agent messages · replay · circuit breakers
│   ├── monitoring-and-response/ detection · containment · kill switch · IR runbook
│   └── mini-project/           portfolio project 4: secure cloud agent (mock AWS)
├── 06-ai-devsecops/
│   ├── terraform/
│   ├── docker/
│   ├── kubernetes/
│   ├── cicd/
│   └── runtime-security/       secrets · model access · rate limits · monitoring · vuln mgmt
├── 07-ai-governance/           + policies/ (8 policy templates)
├── 08-ai-compliance/
├── 09-enterprise-architecture/
├── 10-capstone-project/
├── devsecops-course/             ONE course merging DevSecOps Professional + DevSecOps Expert + Container Security (14 chapters)
├── appsec-course/                ONE course merging Security Champion + Threat Modeling + API Security (17 chapters)
├── brightix-course/              companion for the Brightix 45-day LLM, AI & MCP Security program (8 modules mapped to the repo + gap labs)
├── cheat-sheets/                 one-page revision maps (AI security types, red teaming, ATLAS, SOC bookmarks) linked to lessons + labs
├── guardrails/                   handbook: which guardrail when, rules catalog, roles/RACI, templates + labs
├── python-for-security-course/   Python from zero to security tools: 21 chapters (ch00–ch20) with exercises, tests and 4 capstone projects
├── csse-course/                  companion for the Software Supply Chain Security course (7 chapters, every syllabus line mapped)
├── caase-course/                 companion for the CAASE AI agent security course (7 chapters, every syllabus line mapped)
├── cmcpse-course/                companion for the Certified MCP Security Expert course (6 chapters, every syllabus line mapped)
├── caisp-course/                 companion for the Certified AI Security Professional course (7 chapters, every syllabus line mapped)
├── cybersecurity-track/          foundations for my Cloud Security + SOC job (A+ → Security+, SIEM, EDR, cloud)
├── aisec_lab/                     shared lab helpers (offline mock LLM, canaries)
├── images/                        all diagrams
├── Documents/                     my reference PDFs (local only, git-ignored)
├── journal/                       my weekly learning notes
└── PROGRESS.md                    week-by-week tracker
```

| # | Module | Weeks | What you build |
|---|---|---|---|
| 01 | [AI Security Fundamentals](01-ai-security-fundamentals/) | 1–4 | Threat-model-as-code analyzer; system map and risk register |
| 02 | [LLM Security](02-llm-security/) | 5–8 | Injection/jailbreak/leakage defenses + a red-team eval harness with a CI gate |
| 03 | [RAG Security](03-rag-security/) | 9–12 | Multi-tenant RAG with authorization-aware retrieval and secure ingestion |
| 04 | [MCP Security](04-mcp-security/) | 13–16 | Server allowlist and rug-pull detection, token audience checks, hardened tools |
| 05 | [Agent Security](05-agent-security/) | 17–20 | Per-agent identity, policy engine with approvals, code sandbox and kill switch |
| 06 | [AI DevSecOps](06-ai-devsecops/) | 21–24 | Policy-as-code for Terraform, Docker, Kubernetes and CI/CD; model scanning |
| 07 | [AI Governance](07-ai-governance/) | 29–30 | AI system register with risk tiering; risk register scoring |
| 08 | [AI Compliance](08-ai-compliance/) | 31–32 | EU AI Act classifier; control-to-evidence gap checker |
| 09 | [Enterprise Architecture](09-enterprise-architecture/) | 25–28 | Architecture-as-code reviewer; AWS/Azure/GCP control matrix |
| 10 | [Capstone Project](10-capstone-project/) | 33–36 | End-to-end secure AI operations assistant and architecture defense |

> Module 09 (cloud architecture) is studied **before** 07–08 (weeks 25–28). Governance makes more sense once you know what you are governing.

## Two tracks in one repo

| Track | For | Start |
|---|---|---|
| **[Cybersecurity track](cybersecurity-track/)** | My current Cloud Security + SOC job: IT/networking/security foundations, SOC, SIEM (Sentinel, Splunk), EDR/MDR, vulnerability management, cloud security, ISO 27001, certifications (A+ → Network+ → ISC2 CC → Security+ → SC-200), TryHackMe/HTB profile | **Start here first** |
| **[CAISP course companion](caisp-course/)** | The Certified AI Security Professional course I'm taking: all 7 chapters, every syllabus line mapped to a lesson + lab ([syllabus map](caisp-course/SYLLABUS-MAP.md)) | Alongside the course |
| **[CMCPSE course companion](cmcpse-course/)** | The Certified MCP Security Expert course: all 6 chapters, every syllabus line mapped to a lesson + lab ([syllabus map](cmcpse-course/SYLLABUS-MAP.md)) | Alongside the course |
| **[CAASE course companion](caase-course/)** | The AI agent security course: all 7 chapters, every syllabus line mapped, with outdated syllabus items corrected ([syllabus map](caase-course/SYLLABUS-MAP.md)) | Alongside the course |
| **[CSSE course companion](csse-course/)** | The Software Supply Chain Security course: all 7 chapters, every syllabus line mapped, with outdated tools and standards corrected ([syllabus map](csse-course/SYLLABUS-MAP.md)) | Alongside the course |
| **[DevSecOps course (merged)](devsecops-course/)** | DevSecOps Professional + Expert + Container Security merged into one 14-chapter course; every line of all three syllabi mapped ([syllabus map](devsecops-course/SYLLABUS-MAP.md)) | Alongside the courses |
| **[AppSec, API Security & Threat Modeling course (merged)](appsec-course/)** | Security Champion + Threat Modeling + API Security merged into one 17-chapter course; every line of all three syllabi mapped ([syllabus map](appsec-course/SYLLABUS-MAP.md)) | Alongside the courses |
| **[Brightix 45-day program companion](brightix-course/)** | LLM, AI & MCP Security: all 47 syllabus topics mapped to existing lessons and labs, a 45-day plan, and new labs for the gaps (model inversion, garak/PyRIT-style scanning, NeMo/Llama-Guard-style rails, AI SOAR playbooks, multi-agent RAG + MCP capstone) ([syllabus map](brightix-course/SYLLABUS-MAP.md)) | Alongside the program |
| **[Cheat sheets](cheat-sheets/)** | One-page revision maps: the six types of AI security and an LLM red-teaming quick guide, every item linked to a lesson and lab, plus new labs for training-data hygiene, evasion/adversarial training and a red-team scorecard. Sheets include the MITRE ATLAS map with mitigation labs and a SOC analyst bookmarks sheet with OPSEC rules; eleven sheets now, including a standards and regulations directory | Revision, before interviews |
| **[Guardrails handbook](guardrails/)** | Which guardrail to use when (AI input/retrieval/output, agents, coding assistants, pipelines, cloud, data), a machine-readable rules catalog, roles and RACI, exception and rollout process, templates and two labs | When designing or reviewing any AI system |
| **[Python for Security course](python-for-security-course/)** | From zero Python (SQL/PL-SQL comparisons) to real security tools: CLI tools, APIs, sockets, log detections, Oracle-style audits, cloud misconfiguration scanners, crypto, LLM security harnesses and secure coding, with exercises, tests and 4 capstone projects | Before or alongside everything else; start here if Python is new |
| **[30-day AI security path](00-program/30-day-ai-security-path.md)** | A first month for beginners: Python basics (days 1–7), how ML works (8–14), LLMs and RAG (15–21), agents, MCP, incidents, risk and a security-controlled AI app (22–30); one lesson, one command and one assignment per day, offline, with two optional Colab notebooks | Start here if Python and AI are both new; then the 36-week plan |
| **[Certification study maps](certification-maps/)** | Objective-by-objective maps for CompTIA SecAI+ (CY0-001), the ISC2 AI security certification (pilot), SANS/GIAC AI certs (GAIPS, GAIPT, GOAA, GASAE), OWASP AISVS 1.01 and ISO/IEC 42001 Lead Implementer / Lead Auditor, plus 42 practice questions for the ISC2 AI exam: every objective linked to the lesson and lab that teach it, gaps marked. For A+, Network+, Security+, CySA+, ISC2 CC, SC-200 and Splunk, see the [cybersecurity-track syllabus map](cybersecurity-track/SYLLABUS-MAP.md) | When you pick an AI security exam, or to check a design against AISVS |
| **AI security roadmap** (modules 01–10) | AI Security Engineer / Architect specialization | After the cybersecurity track's foundations (modules 01–06), or in parallel |

## Get started (10 minutes)

```powershell
git clone https://github.com/tharyx/ai-security.git
cd ai-security
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -m pytest            # every lab's tests: should all pass
python 02-llm-security/prompt-injection/lab/demo.py
```

Labs run **offline with no API key**. They use a deterministic, deliberately gullible mock model (see [`aisec_lab/llm.py`](aisec_lab/llm.py)). To try any lab against a real local model, install [Ollama](https://ollama.com) and set `$env:AISEC_LLM_BACKEND = "ollama"`.

## How each topic is structured

Each topic follows the [authoring guide](00-program/AUTHORING-GUIDE.md):

1. **Why it matters**: real incidents.
2. **Understand it**: root cause, taxonomy, diagrams.
3. **Defend it**: layered controls, each marked *hard* (deterministic code) or *soft* (probabilistic).
4. **Hands-on lab**: a vulnerable app, a secure app, attacks, a scorecard and tests.
5. **Scenarios**: what went wrong, how to investigate, the fix.
6. **Common mistakes.**
7. **Interview preparation**: 12–15 questions with model answers.
8. **Checklist** and **references**.

## Study method

**Understand → Draw → Threat-model → Build → Attack → Defend → Test → Document.**

- Plan: [`00-program/36-week-plan.md`](00-program/36-week-plan.md) · Track: [`PROGRESS.md`](PROGRESS.md) · Log: [`journal/`](journal/)
- Phase gates: [`00-program/assessment-rubric.md`](00-program/assessment-rubric.md) · Interviews: [`00-program/portfolio-and-interview-guide.md`](00-program/portfolio-and-interview-guide.md)
- Templates: [`00-program/templates/`](00-program/templates/) (threat model, risk register, test case, incident playbook)
- Courses: [`00-program/learning-resources.md`](00-program/learning-resources.md) (KodeKloud and Udemy courses mapped to each module)
- Skills checklist: [`00-program/COMPETENCIES.md`](00-program/COMPETENCIES.md) (21 competencies, each linked to the lab that proves it)
- Portfolio: [`10-capstone-project/portfolio-projects.md`](10-capstone-project/portfolio-projects.md) (6 projects to show employers)
- Tools: [`00-program/tools-stack.md`](00-program/tools-stack.md) · My documents: [`00-program/reference-library.md`](00-program/reference-library.md)

## Specialization strategy

The seven domains are related, but they are not equally deep. Don't try to become an expert in all of them at once. Go in this order:

| Priority | Specialize in | Modules | Why |
|---|---|---|---|
| 1. Primary | **LLM + RAG security** | 02, 03 | The foundation of every enterprise GenAI system |
| 2. Second | **MCP + agent security** | 04, 05 | Tool authorization, agent identity, execution boundaries: the fastest-growing risk |
| 3. Engineering base | **AI security + AI DevSecOps** | 01, 06, 09 | Builds directly on your Terraform, cloud, CI/CD and Kubernetes experience |
| 4. Enterprise | **Governance + compliance** | 07, 08 | Turns technical controls into policies, risk decisions and audit evidence |

**Target roles:** AI Security Engineer · GenAI/LLM Security Engineer · AI Red Team Engineer · Agentic AI Security Engineer · AI Security DevSecOps Engineer · AI Security Architect · AI Governance & Risk Consultant.

## Frameworks this repo follows

OWASP Top 10 for LLM Applications **2026** · OWASP Top 10 for Agentic Applications **2026** · OWASP MCP Top 10 (beta) · OWASP AI Testing Guide · OWASP GenAI Data Security · MITRE ATLAS · NIST AI RMF + GenAI Profile · ISO/IEC 42001 / 23894 / 27001 · EU AI Act (with the 2026 Digital Omnibus) · GDPR · India DPDP Act and Rules · CERT-In AI Security Auditing Guidelines. Verify current versions at the source; they change often.

## Core principles (repeated everywhere, on purpose)

- Prompt instructions are **not** an authorization boundary.
- Model output is **untrusted input** until deterministic code validates it.
- Retrieved content, tool descriptions, tool results and memory are untrusted.
- Enforce authorization **outside the model**, as close to the data or action as possible.
- Assume the model will be fooled. Design so that a fooled model can do only a little damage.
- Human approval supports least privilege; it does not replace it.
- One red-team pass proves nothing. Test continuously, and on every model change.

## Safety

Use synthetic data, mock identities and isolated environments. Only test systems you own or are explicitly authorized to test. Never put production secrets or customer data in prompts or in this public repository. Lab code teaches patterns; it is not a drop-in production control. Check current specifications, cloud docs and laws before relying on them: AI moves fast.
