# ISO/IEC 42001: the AI Management System

> **Module:** 07 · AI Governance · **Weeks:** 30 · **Time:** ~10 hours
> **You will:** explain what an AI management system (AIMS) is, walk through ISO/IEC 42001's clauses and all 38 Annex A controls, write a control-level Statement of Applicability and a scope that an auditor can test, list the mandatory documented information, explain how a certification body runs Stage 1, Stage 2, surveillance and recertification, and run a small internal audit plus an SoA linter using the lab as evidence.

| | |
|---|---|
| **Prerequisites** | Lessons [01](01-ai-inventory-and-system-register.md)–[03](03-ai-risk-management.md); basic idea of ISO/IEC 27001 helps |
| **Lab** | [`lab/`](lab/): `demo.py` KPIs (`governance_kpis`, `register_kpis`) as clause-9 metrics; findings as nonconformities; `aims_soa_lint.py` control-level SoA linter, scope ↔ inventory ↔ SoA reconciliation and readiness scorecard |
| **Maps to** | ISO/IEC 42001:2023 clauses 4–10 and Annex A (A.2–A.10, 38 controls) · ISO/IEC 22989 (AI stakeholder roles) · ISO/IEC 17021-1:2015 and ISO/IEC 42006:2025 (how certification bodies audit) · ISO/IEC 42005:2025 and 5338:2023 (companion standards) · ISO/IEC 27001 (same management-system structure) · NIST AI RMF GOVERN · EU AI Act Art 17 and Art 40 · [ISO/IEC 42001 Lead Implementer / Lead Auditor map](../certification-maps/ISO42001-LI-LA-MAP.md) |

> **Note on the standard text.** ISO standards are copyrighted. This lesson paraphrases the structure and ideas. It does not reproduce the standard. Use your organization's licensed copy for exact wording and numbering.

---

## 1. Why this matters

Lessons 01–03 built parts: a register, roles, a risk process. A **management system** is what makes those parts run every year, survive staff changes, and improve. ISO/IEC 42001 is the international standard for that, and it is certifiable.

- **December 2023:** ISO and IEC published ISO/IEC 42001, the first international standard for an AI management system.
- **Since 2024:** several cloud and AI providers (for example AWS and Anthropic) have announced ISO/IEC 42001 certification for defined scopes. Customers now ask for it in procurement, and they need to read the *scope* of each certificate.
- **Long history in security:** ISO/IEC 27001 certification has been common for years, and organizations still have breaches. A management system shows that a process for managing risk exists and works. It does not prove a system is secure. The same is true for AI.
- **EU AI Act Art 17:** providers of high-risk AI systems must run a quality management system. An AIMS built on ISO/IEC 42001 can cover much of the same ground. ISO/IEC 42001 is not a harmonised standard under the Act, so a 42001 certificate gives no presumption of conformity; see [section 2.11](#211-the-certification-bodys-view) for the harmonised QMS standard (EN 18286) and how it relates to 42001.

---

## 2. Understand it

### 2.1 What a management system is

A **management system** is the set of policies, roles, processes and records an organization uses to reach its objectives, and to improve over time. It follows **Plan–Do–Check–Act (PDCA)**:

- **Plan:** decide scope, policy, objectives, risks and controls.
- **Do:** run the controls and processes.
- **Check:** measure, audit and review.
- **Act:** fix problems and improve.

An **AIMS** (AI management system) applies this to the development, provision or use of AI systems. It is about the **organization**, not one product.

### 2.2 The clauses at a high level

![ISO/IEC 42001 AIMS](../images/07-iso-42001-aims.svg)

ISO/IEC 42001 uses the same high-level structure as ISO/IEC 27001 and ISO 9001 (the ISO "harmonized structure"). Clauses 1–3 are scope, references and terms. Clauses 4–10 hold the requirements:

| Clause | Theme (paraphrased) | What you build | In this module |
|---|---|---|---|
| 4 Context | Understand the organization, interested parties and your AI role (developer, provider, user…); define the AIMS scope | Scope statement, list of AI systems in scope | Lesson 01 register |
| 5 Leadership | Top-management commitment; an AI policy; roles and responsibilities | AI policy, RACI, board charter | Lesson 02 |
| 6 Planning | AI risk assessment, AI risk treatment, AI system impact assessment, AI objectives; choose controls (Statement of Applicability) | Risk method, risk register, impact assessments, SoA | Lesson 03 |
| 7 Support | Resources, competence, awareness, communication, documented information | Training records, document control | Lesson 02 (AUP, training) |
| 8 Operation | Run the planned processes; perform risk assessments, treatments and impact assessments as planned and on change | Operating records, change triggers | Lessons 01–03 lab |
| 9 Performance evaluation | Monitoring and measurement, internal audit, management review | KPIs, audit reports, review minutes | This lesson's lab |
| 10 Improvement | Handle nonconformities, corrective action, continual improvement | Corrective action log | This lesson's lab |

Two AI-specific ideas stand out compared with ISO/IEC 27001:
1. **AI system impact assessment:** assess the consequences of AI systems for **individuals, groups and society**, not only for the organization. (The separate guidance standard **ISO/IEC 42005:2025**, *AI system impact assessment*, published in May 2025, explains how to run these assessments across the life cycle and how to plug them into your AI risk process and your 42001 management system.)
2. **Your role matters:** an organization may develop, provide or use AI, and the controls that apply differ.

### 2.3 Annex A: reference controls

Annex A lists control objectives and controls. You select those that address your risks and record the decision in a **Statement of Applicability (SoA)**: for each control, whether it applies, why, and how it is implemented (or why it is excluded).

The control areas (paraphrased names):

| Area | Theme | Example from this repo |
|---|---|---|
| A.2 | Policies related to AI | AI policy, AUP (Lesson 02) |
| A.3 | Internal organization | Roles, reporting of concerns (Lesson 02) |
| A.4 | Resources for AI systems | Inventory of data, tools, compute, people (Lesson 01) |
| A.5 | Assessing impacts of AI systems | Impact assessment (CTL-IA), DPIA (Module 08) |
| A.6 | AI system life cycle | Requirements, design, verification, deployment, monitoring, logs (Modules 02–06) |
| A.7 | Data for AI systems | Data quality, provenance, preparation (Module 03 RAG) |
| A.8 | Information for interested parties | System documentation, incident communication (Module 08) |
| A.9 | Use of AI systems | Intended use, human oversight, responsible use (CTL-HO) |
| A.10 | Third-party and customer relationships | Vendor assessment, supplier responsibilities (Lesson 03) |

Annex B gives implementation guidance for the controls. Annex C lists possible AI objectives and risk sources. Annex D covers use across domains and sectors.

All 38 controls, one by one, with evidence and common failures: [section 2.7](#27-annex-a-at-control-level-all-38-controls).

### 2.4 ISO/IEC 42001 compared with other things you'll hear

| | ISO/IEC 42001 | ISO/IEC 27001 | NIST AI RMF | ISO/IEC 23894 | EU AI Act |
|---|---|---|---|---|---|
| What | AI management system | Information security management system | Voluntary risk framework | AI risk guidance | Law |
| Certifiable? | Yes (organization, scope) | Yes | No | No | No (conformity assessment for high-risk systems is a legal process) |
| Focus | AI governance, impacts, lifecycle | Confidentiality, integrity, availability | Trustworthy-AI outcomes | Risk process | Legal duties by role and category |

**Integrate, don't duplicate.** If you already have ISO/IEC 27001, run one integrated management system: shared document control, internal audit, management review and corrective action. Add the AI-specific parts (impact assessment, AI lifecycle, data for AI, AI use).

#### Companion standards around 42001 (and their status)

| Standard | Status (checked on iso.org listings, Dec 2026) | What it gives you | Where it plugs into 42001 |
|---|---|---|---|
| **ISO/IEC 42005:2025** AI system impact assessment | Published May 2025 (guidance) | How to assess effects on individuals, groups and society, across the life cycle, and keep the assessment current | Clause 6.1.4, Annex A.5 |
| **ISO/IEC 42006:2025** requirements for AIMS audit and certification bodies | Published July 2025 (requirements for auditors, not for you) | Extra rules on top of ISO/IEC 17021-1 for bodies that certify 42001, including auditor competence | Choosing and challenging your certification body (2.5) |
| **ISO/IEC 5338:2023** AI system life cycle processes | Published December 2023 (process standard) | The AI life cycle written as processes, built on the software and systems life-cycle standards ISO/IEC/IEEE 12207 and 15288, with AI-specific processes added (its table of contents lists, among others, knowledge acquisition, AI data engineering and continuous validation) | Annex A.6 (AI system life cycle); your SDLC and model approval gates (Lesson 06) |
| ISO/IEC 23894:2023 AI risk management | Published (guidance) | The AI risk process on ISO 31000 | Clause 6.1, 8.2 (Lesson 03) |
| ISO/IEC 22989 / 23053 | Published | AI vocabulary; ML system framework | Shared terms in policy and audit |

**ISO/IEC 5338 for a DBA.** Think of your change-management and release process for a production database: request, design, build, test, promote, monitor, retire. 5338 does the same for AI systems, but adds the parts a database release never had: the data itself is a build input, the model can **drift** after release, so "verification" is not a one-time gate but a continuous process. If your auditor asks "how do you run A.6?", a life-cycle procedure shaped like 5338, with the Lesson 06 approval gates as its control points, is a strong answer.

### 2.5 The certification journey

| Step | What happens | Typical evidence |
|---|---|---|
| Gap analysis | Compare current practice with the clauses and Annex A; decide scope | Gap report, draft scope and SoA |
| Implement | Build and run the processes for a few months | Register, risk register, impact assessments, training records |
| Internal audit | Independent check against the standard | Audit report, nonconformities |
| Management review | Top management reviews performance and decides actions | Minutes, decisions, resources |
| Stage 1 audit | The certification body reviews design and readiness | Documents, scope, SoA |
| Stage 2 audit | The certification body tests that the system works in practice | Records, interviews, samples |
| Certificate | Usually a three-year cycle | Certificate with scope |
| Surveillance audits | Usually yearly | Ongoing records, corrective actions |

Choose an accredited certification body. (**ISO/IEC 42006:2025**, published in July 2025, sets the extra requirements for bodies that audit and certify AI management systems against 42001. It sits on top of ISO/IEC 17021-1, the general rulebook for management-system certification bodies. When you pick an auditor, ask whether they are accredited for 42001 and how they apply 42006, for example the AI competence of their audit team.) **The scope statement is everything.** "AI-enabled customer support platform, EU operations" is very different from "the whole company".

### 2.6 What a certificate does and does not tell you

| It tells you | It does not tell you |
|---|---|
| A management system exists for the stated scope | That a specific AI product is secure or fair |
| An independent auditor sampled evidence that it operates | That every system in scope was tested |
| Nonconformities are tracked and fixed | That the organization meets the EU AI Act or GDPR |
| Top management is involved | Anything outside the scope |

### 2.7 Annex A at control level: all 38 controls

Section 2.3 gave the nine areas. Auditors work one level down, at the **control**. Annex A of ISO/IEC 42001:2023 has **38 controls** under **ten control objectives** in **nine areas (A.2 to A.10)**. A.6 has two objectives (A.6.1 management guidance for development, A.6.2 the life cycle), which is why there are ten objectives but nine areas. The first number in each area (A.2.1, A.3.1 ...) is the objective, so the controls start at .2. The count and IDs come from the standard's public structure and several independent summaries. The middle column below is **our own paraphrase**, not the standard's text. Check the exact wording in your licensed copy before you write an SoA.

| ID | What it asks (our words) | Evidence that shows it | Common failure | Where this repo teaches it |
|---|---|---|---|---|
| A.2.2 | Have a written AI policy that top management approved | Policy with version, approver, date; where staff find it | Approved by a manager, not top management; nobody can find it | [Lesson 02: policy stack](02-roles-policies-and-operating-model.md#23-the-policy-stack), [AUP](policies/01-ai-acceptable-use-policy.md) |
| A.2.3 | Know where the AI policy touches other policies (security, privacy, data, HR, procurement) and keep them consistent | Cross-reference table of policies | AI policy allows what the data retention policy forbids | [Policy pack](policies/README.md) |
| A.2.4 | Review the AI policy on a schedule and when things change | Review records, change history | "Reviewed yearly" with no record; no review after a new law or a new GenAI rollout | [Lesson 02: policy lifecycle](02-roles-policies-and-operating-model.md#24-the-policy-lifecycle) |
| A.3.2 | Define and assign AI roles and responsibilities | RACI, appointments, owner fields in the register | Owners who left the company are still listed | [Lesson 02: RACI](02-roles-policies-and-operating-model.md#22-raci-who-does-what), [Lesson 01](01-ai-inventory-and-system-register.md) GOV-01 |
| A.3.3 | Give people a way to raise concerns about AI, with protection from retaliation | Reporting channel, case log, non-retaliation statement | The channel is the mailbox of the team being reported | [Lesson 02: speak-up channel](02-roles-policies-and-operating-model.md#28-reporting-concerns-the-speak-up-channel-isoiec-42001-a33) |
| A.4.2 | Record the resources each AI system needs | Register entries that list dependencies | Systems listed, dependencies not | [Lesson 01: system card](01-ai-inventory-and-system-register.md#23-the-system-card-the-facts-about-one-ai-system) |
| A.4.3 | Record the data resources | Dataset list with source, class, owner | A fine-tune job used a dataset nobody registered | [Lesson 05: four documents](05-model-cards-data-documentation-and-transparency.md#21-four-documents-four-questions) |
| A.4.4 | Record the tools: frameworks, libraries, platforms, agent tools | Tool inventory, SBOM / AI-BOM | Agent tools and MCP servers in no inventory | [AI-BOM and provenance](../caase-course/ch6-operationalizing-agentic-ai-security/05-aibom-provenance-and-signing.md) |
| A.4.5 | Record compute and system resources (GPUs, hosting, regions, accounts) | Cloud asset inventory, infrastructure as code | Model served from an unlisted account or region | [AI infrastructure and MLOps](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md) |
| A.4.6 | Record the people and skills the AI systems need | Skills matrix, training records | One ML engineer and no backup | [Lesson 02](02-roles-policies-and-operating-model.md) |
| A.5.2 | Have a process for AI system impact assessment (when, how, who approves) | Procedure with triggers, method, sign-off | Only DPIAs exist; nothing for AI that affects people without personal data | [Impact assessment procedure](policies/08-ai-impact-assessment-procedure.md), [Lesson 03](03-ai-risk-management.md), [DPIA in Module 08](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md) |
| A.5.3 | Keep the results of impact assessments | Dated, signed assessments kept for the retention period | Done in a workshop, never written down | [Lesson 01](01-ai-inventory-and-system-register.md) (CTL-IA) |
| A.5.4 | Assess the impact on individuals and groups, including reasonably foreseeable misuse | Assessment that names affected groups, harms and misuse cases | Only the intended use was assessed | [Lesson 03](03-ai-risk-management.md) |
| A.5.5 | Assess the impact on society | Societal section (access to services, labour, environment, information) | Marked "N/A" for a public chatbot | [Lesson 03](03-ai-risk-management.md) |
| A.6.1.2 | Set goals for responsible development and build them into the life cycle | Goals in design standards and gate criteria | Goals live in slides, not in the gates | [AI security standard](policies/07-ai-security-standard.md), [Lesson 06: gates](06-model-approval-lifecycle-and-ai-incidents.md#21-lifecycle-governance-gates-from-idea-to-retirement) |
| A.6.1.3 | Define the design and development process (stages, gates, approvals) | Life-cycle procedure, gate records | Gates skipped for a "small" model change | [Lesson 06: approve versions](06-model-approval-lifecycle-and-ai-incidents.md#22-model-governance-approve-versions-not-names), [model approval policy](policies/03-ai-model-approval-policy.md) |
| A.6.2.2 | Write requirements for new systems and big changes | Requirements with acceptance criteria | Only functional requirements; no security, safety or fairness ones | [Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md) |
| A.6.2.3 | Record design and development decisions | Design documents, decision records | Decisions only in chat threads | [Lesson 05](05-model-cards-data-documentation-and-transparency.md) |
| A.6.2.4 | Verify and validate before release, against defined criteria | Evaluation reports, red-team results, sign-off | No pass criteria written before testing | [Security testing](../02-llm-security/security-testing/README.md) |
| A.6.2.5 | Plan the deployment and meet the requirements before going live | Deployment approval, change ticket | Pipeline deploys an unapproved model (silent swap) | [Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md) (MA-01..08) |
| A.6.2.6 | Operate and monitor: quality, drift, errors, misuse | Dashboards, alerts, review notes | Monitors uptime, not answer quality | [AI quality monitoring](../06-ai-devsecops/ai-quality-monitoring/README.md) |
| A.6.2.7 | Provide technical documentation to those who need it | Model and system cards, current version | Cards describe last year's model | [Lesson 05](05-model-cards-data-documentation-and-transparency.md) |
| A.6.2.8 | Decide in which life-cycle phases event logs are kept (at least while in use) | Logging standard, sample logs, retention setting | Logs prompts but not model version or tool calls | [Lesson 09: decision trace](09-auditing-ai-systems.md#24-the-decision-trace-and-data-lineage) |
| A.7.2 | Define and run data management for developing and improving AI | Data governance procedure | Production data copied into training without approval | [Data governance policy](policies/04-ai-data-governance-policy.md) |
| A.7.3 | Record how data was acquired (source, rights, licence, consent) | Acquisition records, licences | Scraped data with an unknown licence | [Lesson 03: IP risk](03-ai-risk-management.md#210-intellectual-property-risk-training-data-outputs-and-licences) |
| A.7.4 | Define data quality requirements and check them | Data quality checks and their results | Quality assumed, never measured | [Training-data hygiene lab](../cheat-sheets/labs/training-data-hygiene/) |
| A.7.5 | Record data provenance through the life cycle | Lineage, datasheet, AI-BOM | Nobody can say which data trained version X | [Lesson 05](05-model-cards-data-documentation-and-transparency.md), [AI-BOM](../caase-course/ch6-operationalizing-agentic-ai-security/05-aibom-provenance-and-signing.md) |
| A.7.6 | Define how data is prepared (cleaning, labelling, augmenting) | Preparation scripts in version control, labelling guide | Cleaning done by hand on a laptop | [Training-data hygiene lab](../cheat-sheets/labs/training-data-hygiene/) |
| A.8.2 | Give users the documentation and information they need | User guide, AI disclosure, known limits | Users are not told it is AI or what it cannot do | [Lesson 05: what to disclose](05-model-cards-data-documentation-and-transparency.md#25-what-to-disclose-and-to-whom) |
| A.8.3 | Let interested parties report adverse impacts | External reporting route and its case log | Only an internal channel exists | [Incident response policy](policies/06-ai-incident-response-policy.md) |
| A.8.4 | Plan how incidents are communicated to users and others | Communication plan, templates, past notices | Plan covers security breaches only, not harmful outputs | [Lesson 06: AI incidents](06-model-approval-lifecycle-and-ai-incidents.md#24-ai-incident-management) |
| A.8.5 | Know and meet your duties to inform interested parties (regulators, customers) | Obligations list, records of reports made | Nobody tracks what must be reported to whom | [Audit readiness and AI incidents](../08-ai-compliance/04-audit-readiness-and-ai-incidents.md) |
| A.9.2 | Define how AI systems are used responsibly | Use procedures, AUP, enforcement | AUP written, not enforced | [AUP](policies/01-ai-acceptable-use-policy.md), [approved AI tools at egress](README.md#approved-ai-tools-allow-redirect-or-block) |
| A.9.3 | Set goals for responsible use | Use goals with measures | Goals with no measure | [AUP](policies/01-ai-acceptable-use-policy.md) |
| A.9.4 | Use each system as intended and as its documentation says | Intended-use statements, misuse monitoring | Use creeps beyond the intended use | [Lesson 01](01-ai-inventory-and-system-register.md) (intended use, GOV-02) |
| A.10.2 | Split responsibilities with suppliers, partners and customers | Shared-responsibility matrix, contract clauses | "The vendor handles safety" | [Lesson 03: vendor risk](03-ai-risk-management.md#28-third-party-and-vendor-ai-risk) |
| A.10.3 | Make sure suppliers fit your approach to responsible AI | Supplier assessments, contract terms | Vendor certificate accepted without reading its scope | [Third-party questionnaire](policies/05-ai-third-party-risk-assessment.md) |
| A.10.4 | Take customers' needs and expectations into account when you provide AI | Customer requirements, terms, transparency material | Customer contract promises what the system cannot do | [Lesson 05](05-model-cards-data-documentation-and-transparency.md) |

**For a cloud or SOC engineer.** The controls you evidence most often are A.4.5 (cloud asset inventory and IaC), A.6.2.6 (monitoring and alerts), A.6.2.8 (logging: which events, which phases, how long), A.8.4 (incident communication, which in India sits next to CERT-In reporting; see [Module 08's India lesson](../08-ai-compliance/08-india-ai-governance-and-sector-rules.md)) and A.10.3 (what the model vendor's certificate really covers). **DBA analogy:** Annex A is like a hardening checklist for a database estate. Each line is a control you either apply or justify not applying, and "applied" means you can show the setting and its audit trail, not that the checklist says "yes".

### 2.8 A control-level Statement of Applicability

The SoA is a required output of clause 6.1.3 (AI risk treatment). In our words: it lists the controls you need, says why each one is included or excluded, and says whether it is implemented. Like ISO/IEC 27001, the standard lets you exclude Annex A controls with a justification and add controls of your own. Check the exact clause wording in your copy.

A useful row has more than "Yes / Implemented":

| Field | Why the auditor cares |
|---|---|
| Control ID (Annex A only) | A 27001 ID such as A.5.15 in a 42001 SoA shows the template was copied |
| Applicable (yes / no) | Must follow from your risk treatment, not from a template |
| Justification | Specific to *your* systems: "we only use bought SaaS for AI-003" is a reason; "not relevant" is not |
| Status | implemented / partial / planned / not started: "planned" is honest and fine at Stage 1; it is an open gap by Stage 2 |
| Evidence path | Where the auditor can see it work: a record, log or report, not only the policy |
| Systems it covers, and per-system exclusions with reasons | An organisation can build some AI and only use other AI; one row may apply to some systems only |
| Owner | Who answers the auditor's question |

**Your role changes which controls apply.** ISO/IEC 42001 asks you to work out your role for your AI systems, using the stakeholder roles of ISO/IEC 22989 (AI provider, AI producer, AI customer, AI partner, AI subject, relevant authorities). The same organisation can be a **producer** of one system and a **customer** of another, so record the role per system in the inventory ([Lesson 01 explains the roles and the system-card field](01-ai-inventory-and-system-register.md#26-your-role-for-each-system-isoiec-22989-and-why-it-changes-the-controls)).

| Your ISO/IEC 22989 role for a system | Roughly, in EU AI Act terms (legal definitions differ; see [Module 08 roles](../08-ai-compliance/01-eu-ai-act.md#23-roles-the-same-system-different-duties)) | Controls that weigh most | Controls a use-only organisation often excludes, with a reason |
|---|---|---|---|
| AI producer (designs and builds) | Often the provider | All of A.6 and A.7, A.5 | Few |
| AI provider (offers the AI product or service) | Provider when it places the system on the market under its name | A.6.2.5 to A.6.2.8, A.8, A.10.4 | Few |
| AI customer (uses AI it did not build) | Deployer | A.9, A.10.3, A.6.2.4 to A.6.2.6 (accept, deploy and monitor what you bought), A.8.2 | A.6.1.2, A.6.1.3, A.6.2.2, A.6.2.3, A.6.2.7, A.7.2, A.7.6 (the lab's choice; your certification body may expect some of them anyway) |
| AI partner (integrator, data provider, evaluator) | Depends on the facts | A.10.2, A.7.3 | Depends |

Three consistency rules follow, and the lab checks all three:

1. A control excluded for "we only use AI" is wrong if the inventory shows a system you build or provide.
2. A use-only system may skip development controls, but the SoA still has to say why.
3. Some controls repeat a main clause (A.2.2 and clause 5.2 policy; A.3.2 and 5.3 roles; A.5.2 and 6.1.4 impact assessment). Excluding them makes no sense, because the clause still applies.

**DBA analogy:** a control-level SoA with per-system rows is a grants matrix. "SELECT ANY TABLE to the reporting role" is the lazy template row; the auditor wants each grant, which schema, why, and the audit record that shows it is used as intended.

### 2.9 Scoping method: boundaries, interfaces, exclusions, phases

Clause 4.3 asks you to decide the boundaries and applicability of the AIMS and keep the scope as documented information. A scope you can audit is built in this order:

1. **Start from the context (4.1, 4.2):** who expects what from you (customers, regulators, staff, affected people) and which of your AI roles they care about.
2. **Start from the inventory, not from an org chart.** Every AI system in [the register](01-ai-inventory-and-system-register.md) is either in scope or excluded with a reason. Nothing disappears silently.
3. **Draw the boundary on four axes:** organisational units, locations (offices, cloud tenants, regions), AI systems, and your role for each (producer, provider, customer).
4. **Name the interfaces and dependencies:** what sits outside the scope but is used by it (group IT identity provider, logging platform, model vendors, a parent company's data platform), and how it is controlled (contract, A.10 supplier controls, internal service agreement).
5. **Write the exclusions with reasons.** A retired system with a decommissioning record is a good exclusion. A live high-risk system excluded "for now" is a red flag that customers and auditors will ask about.
6. **Plan the phases.** Phase 1: the systems customers ask about plus the shared processes. Phase 2: the next business unit. Extending a certificate's scope later means another audit by the certification body, so plan it into the audit programme.

| Weak scope statement | Strong scope statement |
|---|---|
| "All AI at ACME." | "Development, provision and use of the AI systems listed in register v12 by the Customer Support, HR and Engineering units, in the Pune and Bengaluru offices and cloud tenant acme-prod, including the shared AI governance processes." |
| No interfaces named | Model vendors, group identity provider and logging platform named as interfaces, with the controls that cover them |
| Exclusions not mentioned | "AI-005 excluded: retired March 2026, decommissioning record DEC-2026-03" |
| Roles not stated | "ACME is producer and provider of AI-001, AI-002, AI-004 and customer of AI-003, AI-006, AI-007" |

**DBA analogy:** the scope is the list of databases in your backup policy. "All production databases" sounds complete until someone asks about the reporting copy that a vendor hosts. The interfaces are the database links into systems you do not own: you list them and say who controls the other end.

### 2.10 Mandatory documented information and measurable AI objectives

"Documented information" is the harmonised-structure term for documents and records. The main clauses require these, as listed by several independent summaries (check your copy, and add what the Annex A controls you selected need):

| Clause | Documented information (our words) | Typical artefact in this module |
|---|---|---|
| 4.3 | AIMS scope | Scope statement + register |
| 5.2 | AI policy | [AUP](policies/01-ai-acceptable-use-policy.md) and AI policy |
| 6.1.2 | AI risk assessment process | [Risk policy](policies/02-ai-risk-management-policy.md) |
| 6.1.3 | AI risk treatment process and the Statement of Applicability | Risk policy, SoA (this lesson's lab) |
| 6.1.4 | AI system impact assessment process | [Impact assessment procedure](policies/08-ai-impact-assessment-procedure.md) |
| 6.2 | AI objectives | Objectives with measures (below) |
| 7.2 | Evidence of competence | Training records, skills matrix |
| 7.5 | The documented information the standard requires plus what you decide you need, under document control | Document register, version control |
| 8.1 | Enough evidence that processes ran as planned | Gate records, pipeline logs |
| 8.2 | Results of AI risk assessments | [Risk register](lab/fixtures/risks_governed.csv) |
| 8.3 | Results of AI risk treatment | Treatment plan, risk register |
| 8.4 | Results of AI system impact assessments (impacts on individuals, groups and society) | Impact assessments per system |
| 9.1 | Monitoring and measurement results | KPI outputs (Step 1 of the lab) |
| 9.2 | Internal audit programme and results | Audit plan and reports |
| 9.3 | Management review results | Minutes with decisions |
| 10.2 | Nonconformities, actions taken and results of corrective action | Corrective action log |

The lab's `DOC-01` check looks for each row except 7.5, which is the rule that governs all the others (version, approval, access, retention).

**Clause 8.4 is about people, not only the organisation.** It is where you *perform* the impact assessments planned in 6.1.4: consequences for individuals, groups and society, including reasonably foreseeable misuse. Clause 8.2 is the AI risk assessment for the organisation. Some summaries mix the two up.

**Measurable AI objectives (6.2).** In our words: objectives must fit the AI policy, be measurable where possible, be monitored, communicated and updated, and you plan what will be done, by whom, by when and how results are checked. Weak: "use AI responsibly". Measurable:

| Objective | Measure | Target and date | Owner | Source of the number |
|---|---|---|---|---|
| Every AI system is registered before use | % of AI egress traffic to hosts that a registered system declares | 98% by June 2027 | AI governance office | Proxy / egress report ([lab](README.md#approved-ai-tools-allow-redirect-or-block)) |
| High-risk systems get human oversight | % of high-tier decisions with a recorded human review | 100%, every month | System owners | Decision log ([Lesson 09](09-auditing-ai-systems.md)) |
| Reviews are on time | Overdue system reviews | 0 at each quarter end | Register owner | `governance_kpis()` `overdue_reviews` |
| AI incidents are handled quickly | Median time from report to containment for SEV1–2 | Under 4 hours | Incident manager | Incident tickets |

### 2.11 The certification body's view

Knowing how the auditor works removes most of the fear. The rules below come from **ISO/IEC 17021-1:2015** (requirements for any body that audits and certifies management systems; we read the 2015 edition, so check whether a newer one applies) plus **ISO/IEC 42006:2025**, which adds AI-specific requirements for bodies certifying 42001, for example on auditor competence.

**The three-year cycle.**

| When | What 17021-1 requires (our words) |
|---|---|
| Initial audit, **Stage 1** | Review your documented information and scope; judge readiness for Stage 2 (including whether internal audits and management reviews are planned and done); agree Stage 2. Concerns found here are reported and can become nonconformities at Stage 2 |
| Initial audit, **Stage 2** | Evaluate implementation and effectiveness at your sites: conformity with all requirements, performance against objectives, legal and contractual requirements, operational control, internal audit and management review, management responsibility |
| Certification decision | Starts the first three-year cycle |
| **Surveillance** audits, years 1 and 2 | At least once per calendar year (not in a recertification year); the first no more than 12 months after the certification decision. They sample, not re-audit everything |
| **Recertification** audit, year 3 | Before the certificate expires; actions for any major nonconformity must be implemented and verified before expiry |

There is **no "Stage 3"**. Some study material calls the surveillance audit "Stage 3"; the standard does not. Surveillance is its own audit type in the cycle.

**Nonconformities.** 17021-1 defines a **major** nonconformity as one that affects the management system's ability to achieve its intended results, and notes that several minor ones on the same requirement can add up to a major (a systemic failure). A **minor** nonconformity does not affect that ability. An **observation** or **opportunity for improvement** is not a nonconformity.

| | Major | Minor |
|---|---|---|
| AI example | No impact assessments at all for high-risk systems; internal audit never done; scope excludes the systems the policy is about | One system's review is a month late; one training record missing |
| Before certification | The certification body must review, accept and **verify** your correction and corrective action | The certification body must review and accept your **plan** |
| Time limit | If a major cannot be verified within **6 months after the last day of Stage 2**, Stage 2 is repeated (17021-1) | Usually checked at the next surveillance audit |
| Typical practice | Many bodies ask for a root-cause analysis and action plan within a few weeks and evidence within about 90 days. **This varies by certification body**: read your contract | Plan within a few weeks; evidence at next visit |

**Checking accreditation.** A certificate is only as good as the body behind it.

- Accreditation bodies that are members of the **IAF** (International Accreditation Forum) accredit certification bodies. The IAF runs **IAF CertSearch**, a database for checking accredited certificates (cited by name; search for it on the IAF site).
- **India:** **NABCB** (National Accreditation Board for Certification Bodies, under the Quality Council of India) publishes accreditation criteria for AI management system certification bodies (NABCB 220, April 2026). They require certification bodies to meet ISO/IEC 17021-1 and ISO/IEC 42006:2025. (Read on the NABCB website; cited by name.)
- Ask the certification body: which accreditation body, is **ISO/IEC 42001 in the accreditation scope** (check on the accreditation body's own site, not the brochure), and how their auditors meet 42006's competence rules. Practitioner write-ups report that some early 42001 certificates were issued before accreditation for 42001 was available. That does not make them fake, but you should know which kind you are reading.

**42001 and the EU AI Act.** ISO/IEC 42001 is an international standard. It is **not** a harmonised standard under the EU AI Act, and a 42001 certificate gives **no presumption of conformity** with the Act. Under Art 40, only harmonised standards whose references are published in the Official Journal give that presumption, and only for the requirements they cover. The European Commission's AI Act standardisation page lists **EN 18286**, the quality management system standard written for AI Act purposes (Art 17), as published in the Official Journal through Commission Implementing Decision (EU) 2026/2274. EN 18286 is designed to sit on top of an existing management system such as 42001, not to replace it. Checked on the Commission page in December 2026; confirm the reference on EUR-Lex before you quote it.

**Audit-day evidence map.** Have these ready, and know who will answer:

| Auditor asks | You show | Who answers | In this module |
|---|---|---|---|
| "What is in scope, and why is X not?" | Scope statement, register, exclusions with reasons | AIMS owner | This lesson's lab (`SCOPE-*`) |
| "Show me your AI policy and who approved it" | Signed policy, review history | AIMS owner | [Policies](policies/README.md) |
| "How do you assess AI risk and impact?" | Method, one completed assessment end to end | Risk owner | [Lesson 03](03-ai-risk-management.md) |
| "Walk me through the SoA for A.6.2.8" | SoA row, logging standard, a real log sample with model version | Platform / cloud engineer | [Lesson 09](09-auditing-ai-systems.md) |
| "Pick one model release: show the gates" | Request, evaluation, approval, deploy record with hash | ML lead | [Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md) |
| "Show an AI incident and how users were told" | Ticket, timeline, notice, lessons learned | Incident manager | [Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md) |
| "What do you measure, and what changed?" | KPI trend, objectives status | AIMS owner | Step 1 KPIs |
| "Show the last internal audit and management review" | Programme, report, minutes with decisions | Internal audit; top management | Steps 2 and 5 |
| "How do you control the model vendor?" | Supplier assessment, contract clauses, vendor certificate scope | Procurement / vendor risk | [Third-party questionnaire](policies/05-ai-third-party-risk-assessment.md) |

**Ten findings that come up often** (our list, drawn from practitioner write-ups and the failure patterns in this module; not an official list from any certification body):

1. AI systems in use that are not in the inventory or the scope (shadow AI).
2. SoA copied from a template: 27001 IDs, exclusions with "not applicable" and no reason.
3. Controls marked implemented with only a policy as evidence, no records.
4. Impact assessments that cover intended use only, not foreseeable misuse, or are missing for some high-risk systems.
5. Risk and impact assessments not repeated after a model or vendor change.
6. AI objectives that cannot be measured, or are not monitored.
7. Internal audit done by the people who run the process, or not covering all clauses in the cycle.
8. Management review minutes with no decisions or resources.
9. Supplier controls that rely on the vendor's certificate without checking its scope.
10. Logging that misses what an investigation needs (model version, retrieved context, tool calls), or retention shorter than the policy says.

### 2.12 Checking an SoA, a scope or a readiness claim someone else wrote

You will often be handed these: an AI assistant drafts the SoA in minutes, a consultant sends a "complete" pack, a vendor says "we are 42001-ready". Check them like this:

1. **Count and IDs.** 38 Annex A rows (or a reason for each missing one); every ID really exists in 42001 Annex A; no 27001 IDs.
2. **Every exclusion has a reason that names your systems,** and no exclusion contradicts your role in the inventory.
3. **Open three evidence paths at random.** Do they exist, are they records (not only policies), and are they inside the period?
4. **Reconcile scope ↔ inventory ↔ SoA.** Every inventory system is in scope or excluded with a reason; the scope and SoA name no system the inventory does not know.
5. **Trace three controls back to the risk treatment.** Why is each control there? Which risk does it treat?
6. **Mandatory documented information** exists for each clause in 2.10.
7. **Readiness claims** come with evidence: a dated internal audit report and management review minutes, not "planned for next month".
8. **Ask the AI to show its sources.** If it quotes the standard's text, check it against your licensed copy; if it gives a control title that does not exist, treat everything else it wrote as unverified.

The lab's `naive_review()` is the version of this that fails: it counts 39 rows, sees a status on each, and says "looks complete". The linter finds 22 problems in the same file.

---

## 3. Defend it

For an AIMS, "defense" means making the management system real rather than a paper exercise.

| Layer | Control | Type | What it buys you |
|---|---|---|---|
| L1 | Clear scope and SoA tied to the system register | Process | Everyone knows what is covered |
| L2 | Automated checks for the AI processes (register, risk, evidence) | **Hard** | Operation is continuous, not once a year |
| L3 | KPIs measured from systems, not surveys | **Hard** | Clause 9 is based on data |
| L4 | Internal audit by people independent of the work | Process | Effective challenge |
| L5 | Management review with decisions and resources | Process | Leadership actually steers |
| L6 | Corrective-action log with owners and dates | Process | Findings get fixed, and the same ones don't come back |

### What does NOT work on its own

- Buying a policy template pack and calling it an AIMS.
- A scope so narrow it excludes every risky system.
- An internal audit run by the team that built the processes.
- Treating the certificate as the goal. The goal is fewer, smaller AI incidents and faster, safer delivery.

---

## 4. Hands-on lab

**Scenario:** ACME wants ISO/IEC 42001 certification next year for "AI systems used in customer support and HR". You run a mini internal audit using the lab as the organization's records.

### Step 1: Collect clause-9 metrics

```powershell
python 07-ai-governance/lab/demo.py
```

From the output, copy the KPI lines. Expected for the **vulnerable** set:

```text
governance KPIs: {'systems_in_scope': 5, 'pct_owned': 80, 'pct_intended_use': 60, 'blocked': 5, 'overdue_reviews': 2, 'missing_controls': 14, 'active_waivers': 0}
risk KPIs: {'risks': 5, 'above_appetite': 3, 'overdue_treatments': 1, 'invalid_acceptances': 2, 'unowned': 1}
```

and for the **governed** set:

```text
governance KPIs: {'systems_in_scope': 5, 'pct_owned': 100, 'pct_intended_use': 100, 'blocked': 0, 'overdue_reviews': 0, 'missing_controls': 1, 'active_waivers': 1}
risk KPIs: {'risks': 7, 'above_appetite': 1, 'overdue_treatments': 0, 'invalid_acceptances': 0, 'unowned': 0}
```

Note `pct_owned: 80` in the vulnerable set. `AI-002` failed the schema, so the KPI counts it as **not** owned. A record you cannot validate cannot prove anything. (Read the comment in `governance_kpis()`.)

### Step 2: Write audit findings as nonconformities

Pick three findings from the vulnerable set (run `demo.py --details`). For each, write:

| Field | Example |
|---|---|
| Requirement | Clause 5/A.3: roles and responsibilities assigned |
| Evidence | Register entry AI-002 has no business owner (GOV-01 after the typo is fixed) |
| Nonconformity grade | Major (a high-risk system with no accountable owner) or minor |
| Root cause | Owner left; no process to reassign owners when people leave |
| Corrective action | Leaver process includes register check; KPI for systems without owner |
| Owner and due date | AI governance office, 30 days |

### Step 3: Draft a Statement of Applicability

In your journal, make a table with the nine Annex A areas (section 2.3). For each: applicable (yes/no), justification, how implemented, evidence location (for example `lab/fixtures/risks_governed.csv`). Mark at least one area where your evidence is weak. Step 7 takes this to control level and lets a linter check it.

### Step 4: Run the module test suite as "operating evidence"

```powershell
python -m pytest 07-ai-governance
```

```text
........................................................................ [ 27%]
........................................................................ [ 54%]
........................................................................ [ 82%]
...............................................                          [100%]
263 passed in 4.51s
```

(Run on 31 December 2026. The time will differ on your machine, and the count grows as lessons add labs.)

In a real AIMS, a scheduled run of checks like these (with stored results) is strong evidence that clause 8 processes operate continuously.

### Step 5: Management review pack

Write one page for "top management": the KPI trend (vulnerable → governed), top three risks, nonconformities and their status, resources needed, and one decision you need from them.

### Step 6: Break it yourself

1. Change the governed `AI-004` `last_review` to `2025-01-01`. Which KPI changes? Is that a nonconformity, an observation, or both?
2. Remove `AI-006` from the governed register. What does the shadow-AI section show? Which clause does that relate to (scope, operation, or both)?
3. Argue for and against putting `AI-005` (retired, prohibited) in the AIMS scope.
4. (After Step 7.) In a copy of `aims_soa_clean.yaml`, change `AI-003`'s roles to `[ai_producer, ai_customer]`. Predict which findings appear before you run the linter. (Answer: `SOA-09` twice, because its per-system exclusions from A.6.1.2 and A.6.2.2 now contradict its role, even though they have reasons.)
5. In the same copy, set `readiness` clause 9 to 2. Why does the verdict drop to "not ready for Stage 1" even though the average is still 2.7?

### Step 7: Lint a control-level SoA and reconcile it with scope and inventory

[`lab/fixtures/aims_soa.yaml`](lab/fixtures/aims_soa.yaml) is ACME's first-draft SoA: scope, inventory (with each system's ISO/IEC 22989 role), 39 SoA rows, the mandatory documented information and a readiness self-score. It "looks complete". First run the quick review that an AI assistant or a hurried consultant would do:

```powershell
python 07-ai-governance/lab/aims_soa_lint.py --naive
```

```text
ACME Example Ltd (fictional) - SoA as of 2026-12-15. FAKE data.
Annex A controls expected: 38 in 9 areas
naive review: {'rows': 39, 'verdict': 'looks complete'}
```

Now the real check (the evidence paths are checked against the files in `07-ai-governance/`):

```powershell
python 07-ai-governance/lab/aims_soa_lint.py --readiness
```

```text
ACME Example Ltd (fictional) - SoA as of 2026-12-15. FAKE data.
Annex A controls expected: 38 in 9 areas
Area  Controls  Applic.  Implem.  Flagged
A.2          3        3        3        0
A.3          2        2        1        1
A.4          5        5        5        1
A.5          4        3        3        1
A.6          9        8        8        4
A.7          5        5        5        1
A.8          4        2        2        2
A.9          3        3        3        1
A.10         3        3        2        1

Code      Sev     Ref              Detail
DOC-01    high    6.2              no documented information for AI objectives
DOC-01    high    9.3              management review results: path not found: records/management-review-2026.pdf
SCOPE-01  high    AI-006           in the inventory but neither in scope nor excluded with a reason
SCOPE-02  high    AI-007           excluded from scope with no reason
SCOPE-03  high    AI-008           scope names AI-008, which is not in the AI system inventory
SOA-01    high    A.8.3            no SoA row for this Annex A control
SOA-04    high    A.8.5            excluded without justification
SOA-05    high    A.6.2.6          implemented, but no evidence path: an auditor will ask for one
SOA-09    high    A.6.1.2          development control excluded, but in-scope system(s) AI-004 have a producer/provider role
SOA-11    high    A.6.2.8/AI-009   names AI-009, which is not in the AI system inventory
SCOPE-04  medium  interfaces       scope 'interfaces' is missing or too vague
SCOPE-04  medium  statement        scope 'statement' is missing or too vague
SCOPE-06  medium  AI-002           high-tier pilot system excluded from scope: customers and auditors will ask why
SOA-02    medium  A.5.15           not an ISO/IEC 42001 Annex A control ID (27001 ID or typo?)
SOA-03    medium  A.4.2            control listed more than once
SOA-06    medium  A.7.4            evidence path not found: lab/fixtures/data_quality_report.csv
SOA-08    medium  A.6.2.3/AI-003   use-only system AI-003 marks a development control N/A without a reason
SOA-10    medium  A.5.2            excluded, but clause 6.1.4 (AI system impact assessment) requires it anyway
SOA-13    medium  A.3.3            status 'done' not recognised
SCOPE-05  low     AI-001           no ISO/IEC 22989 role recorded; applicability cannot be checked
SOA-07    low     A.10.4           applicable, status 'planned'
SOA-12    low     A.9.4/AI-005     names AI-005, which is outside the AIMS scope

summary: {'findings': 22, 'high': 10, 'by_code': {'DOC-01': 2, 'SCOPE-01': 1, 'SCOPE-02': 1, 'SCOPE-03': 1, 'SCOPE-04': 2, 'SCOPE-05': 1, 'SCOPE-06': 1, 'SOA-01': 1, 'SOA-02': 1, 'SOA-03': 1, 'SOA-04': 1, 'SOA-05': 1, 'SOA-06': 1, 'SOA-07': 1, 'SOA-08': 1, 'SOA-09': 1, 'SOA-10': 1, 'SOA-11': 1, 'SOA-12': 1, 'SOA-13': 1}}

Readiness (maturity 0-4 per clause):
  clause  4: 2 defined
  clause  5: 3 operating
  clause  6: 2 defined
  clause  7: 2 defined
  clause  8: 2 defined
  clause  9: 1 ad hoc
  clause 10: 1 ad hoc
  average 1.86, weakest clause 9, verdict: not ready for Stage 1
  Stage 1 blockers: clauses 9, 10
```

The script exits with code 1 when there is a high finding, so it can run in CI next to the register checks. Read the findings in this order:

1. **Scope first** (`SCOPE-*`): until scope and inventory agree, every SoA row is built on sand. `SCOPE-06` is not a rule breach, it is the question a customer will ask: why is the high-risk CV screener outside the certificate?
2. **Role contradictions** (`SOA-09`): the draft says "we only use vendor models" while the inventory says ACME builds and provides the website chatbot.
3. **Evidence** (`SOA-05`, `SOA-06`, `DOC-01`): a path that does not open is no evidence.
4. **Template smells** (`SOA-02` a 27001 ID, `SOA-03` duplicate, `SOA-13` invented status).

The fixed version is [`lab/fixtures/aims_soa_clean.yaml`](lab/fixtures/aims_soa_clean.yaml): zero findings, readiness "ready for Stage 1" (clause 10 is still only "defined", so not yet ready for Stage 2):

```powershell
python 07-ai-governance/lab/aims_soa_lint.py 07-ai-governance/lab/fixtures/aims_soa_clean.yaml --readiness
python -m pytest 07-ai-governance/lab/test_aims_soa_lint.py -v     # 34 tests
```

The readiness rule is this lab's own rule of thumb (maturity 0 absent, 1 ad hoc, 2 defined, 3 operating, 4 measured and improving): every clause at 2 or more and clause 9 at 3 (one internal audit and one management review have really happened) before you book Stage 1; every clause at 3 before Stage 2. Certification bodies do not publish such a score; use it to plan, not to promise a date.

### Step 8: By hand (about 40 minutes, no code)

1. Pick five Annex A controls from section 2.7 for your own workplace. For each write: applicable?, justification that names a real system, one evidence record you could open today, owner.
2. Write your organisation's scope statement using the four axes in section 2.9. Name three interfaces.
3. Take any SoA you can get (a template, an AI-drafted one) and run the eight checks from section 2.12. Count how many you would flag.

### Stretch goals

- Map each GOV-xx check from Lesson 01 to an Annex A control ID and print a coverage table next to the SoA.
- Add a check to `aims_soa_lint.py`: an evidence file older than the review period (use the file's date in a `reviewed:` field) is stale.
- Feed the inventory from [`lab/fixtures/systems_governed.yaml`](lab/fixtures/systems_governed.yaml) instead of the copy in the SoA file, so there is one source of truth.

---

## 5. Real-world scenarios

**Scenario A: the narrow scope.**
A vendor advertises "ISO/IEC 42001 certified". Your procurement team accepts it. The certificate scope covers the vendor's internal research tools, not the API product you buy.
- *What went wrong:* certificate scope not checked.
- *Investigate:* request the certificate and scope statement; check the certification body is accredited; ask how the product is covered.
- *Fix:* vendor assessments record certificate scope, issuer and expiry; products outside scope are assessed directly.

**Scenario B: certification as a project.**
A company passes Stage 2, disbands the project team, and stops internal audits. At the first surveillance audit, risk assessments are a year old and new AI systems are not in the register.
- *What went wrong:* the AIMS was a project, not an operating process.
- *Investigate:* compare register and risk-register dates with the change log; check management review minutes.
- *Fix:* automate the operating checks (register in CI, scheduled discovery, evidence freshness); give the AIMS a permanent owner and budget.

**Scenario C: two management systems that disagree.**
The ISO/IEC 27001 team and the new AI governance team each run their own risk method, document control and internal audit. A prompt-injection risk is scored "Low" in one and "High" in the other.
- *What went wrong:* duplicated management systems.
- *Investigate:* map overlapping processes and records.
- *Fix:* integrate: one risk method with AI-specific additions, one document control, one audit program, one management review covering both.

**Scenario D: the SoA drafted in an afternoon.**
A GRC analyst asks an AI assistant for "a complete ISO/IEC 42001 SoA for our company". The answer has 39 tidy rows. The Stage 1 auditor finds a 27001 control ID, an exclusion of the development controls ("we only use vendor models") although the company builds its own website chatbot, and two evidence paths that open nothing.
- *What went wrong:* nobody reconciled the draft with the inventory, the scope or the evidence store.
- *Investigate:* run the eight checks in section 2.12 (the lab's `aims_soa_lint.py` does most of them); compare every exclusion with the ISO/IEC 22989 role of each in-scope system.
- *Fix:* keep the SoA as data next to the register, lint it in CI, and have the AIMS owner sign it only after the reconciliation passes. Use the AI for the first draft and the wording, not for the decisions.

**Scenario E: the vendor's certificate and the "Stage 3".**
A vendor says their 42001 certification "passed Stage 3 last month, so we comply with the EU AI Act". Procurement forwards it to you.
- *What went wrong:* two myths in one sentence. There is no Stage 3 (that was probably a surveillance audit), and a 42001 certificate gives no presumption of conformity with the AI Act.
- *Investigate:* ask for the certificate and its scope; check the certification body's accreditation for 42001 (IAF CertSearch, or NABCB for an Indian body); ask the vendor which AI Act role they hold for the product and how they meet the provider duties.
- *Fix:* record certificate scope, issuer, accreditation and expiry in the vendor assessment (A.10.3); assess AI Act duties separately ([Module 08](../08-ai-compliance/01-eu-ai-act.md)).

---

## 6. Common mistakes

- Thinking ISO/IEC 42001 certifies a product. It certifies a management system for a scope.
- Copying another company's SoA.
- Skipping the AI system impact assessment because "we already did a DPIA". A DPIA covers personal data; impact assessment is broader.
- No link between the AIMS and engineering pipelines, so evidence is created by hand before audits.
- Treating nonconformities as embarrassing instead of as the improvement engine.
- Calling the first surveillance audit "Stage 3". The initial audit has two stages; surveillance and recertification are separate audits in the three-year cycle.
- Excluding controls by area ("A.6 not applicable, we don't develop AI") without checking the inventory: one system you build or provide makes the development controls applicable.
- Assessing impact only for intended use. The impact assessment also covers reasonably foreseeable misuse.
- Writing a scope with no interfaces. The model vendor, the identity provider and the logging platform are outside your AIMS, but your AI systems depend on them.
- Accepting a certificate without checking that the certification body is accredited for ISO/IEC 42001.

---

## 7. Interview preparation

<details><summary><b>Q1. What is an AI management system?</b></summary>

The policies, roles, processes and records an organization uses to govern AI responsibly and improve over time, structured as Plan–Do–Check–Act. ISO/IEC 42001 specifies requirements for one: context and scope, leadership and policy, AI risk and impact assessment, support, operation, performance evaluation and improvement. It applies to the organization, for a defined scope.
</details>

<details><summary><b>Q2. Name the main clauses of ISO/IEC 42001.</b></summary>

Clauses 4–10: context of the organization; leadership; planning (including AI risk assessment, treatment and impact assessment); support; operation; performance evaluation (monitoring, internal audit, management review); improvement (nonconformity, corrective action, continual improvement). Annex A lists reference controls selected via a Statement of Applicability.
</details>

<details><summary><b>Q3. What is a Statement of Applicability?</b></summary>

A document that lists each Annex A control, says whether it applies to your scope, justifies the decision, and describes how it is implemented. Auditors use it as the map of your control set. It must follow from your risk assessment, not from a template.
</details>

<details><summary><b>Q4. How does ISO/IEC 42001 differ from ISO/IEC 27001?</b></summary>

They share the same management-system structure. 27001 manages information security risk (confidentiality, integrity, availability). 42001 manages AI-specific risk and impacts across the AI lifecycle, including impacts on individuals and society, data for AI, human oversight and the organization's AI role. Most organizations should integrate them into one management system.
</details>

<details><summary><b>Q5. Does ISO/IEC 42001 certification mean you comply with the EU AI Act?</b></summary>

No. It shows a working AI management system for a scope. The EU AI Act sets legal duties by role and risk category, including technical requirements, conformity assessment and registration for high-risk systems. An AIMS supports compliance, for example Art 17's quality management system, but legal compliance must be assessed separately. Check the current list of harmonised standards for the Act.
</details>

<details><summary><b>Q6. What happens in Stage 1 and Stage 2 audits?</b></summary>

Stage 1 reviews documentation and readiness: scope, policy, risk method, SoA, and whether the system is designed to meet the standard. Stage 2 tests that it actually operates: auditors sample records, interview people and check that processes ran as described. Then come yearly surveillance audits and recertification at the end of the cycle (usually three years).
</details>

<details><summary><b>Q7. What evidence would you show for clause 9?</b></summary>

KPIs measured from systems (percentage of AI systems with owners, reviews on time, overdue treatments, exceptions by age, incidents), the internal audit program and reports, and management review minutes with decisions. Automated, dated outputs are stronger than slides.
</details>

<details><summary><b>Q8. What is an AI system impact assessment, and how is it different from a DPIA?</b></summary>

It assesses potential consequences of an AI system for individuals, groups and society: fairness, safety, rights, access to services, as well as misuse. A DPIA (GDPR Art 35) focuses on risks to people from processing personal data. They overlap and can share a template, but an impact assessment also covers systems with no personal data that still affect people.
</details>

<details><summary><b>Q9. Scenario: at internal audit you find three high-risk systems with no human oversight design. What do you do?</b></summary>

Raise a major nonconformity: a requirement of the organization's own AIMS (and Annex A use-of-AI controls) is not met for high-risk systems. Contain first: check whether the systems should be paused or restricted. Then root cause (why did the gate not stop them?), corrective action (fix designs; enforce GOV-03 in the release gate), and verify effectiveness at a follow-up audit.
</details>

<details><summary><b>Q10. How do you avoid "audit theatre"?</b></summary>

Generate evidence from the systems that do the work: register validation in CI, scheduled discovery, risk scoring, evidence freshness checks. Keep scope honest. Use independent internal auditors. Track corrective actions to closure and look for repeat findings. Measure outcomes such as incidents and time to fix, not only documents.
</details>

<details><summary><b>Q11. How would you choose the scope of a first 42001 certification?</b></summary>

Start where risk and customer demand meet: the AI systems customers ask about, plus the shared processes (register, risk, vendor management) they depend on. Make the scope meaningful but achievable. Write it clearly (systems, locations, roles) and plan to expand. Avoid a scope that excludes the riskiest systems; customers and auditors notice.
</details>

<details><summary><b>Q12. Explain ISO/IEC 42001 to a CFO in 30 seconds.</b></summary>

"It's the AI equivalent of the security certification we already have. An independent auditor checks that we have a working system for deciding which AI we use, managing its risks and fixing problems, every year. It helps us win customers who ask for it and prepares us for AI regulation. It doesn't make any single product safe on its own, so we still test the products."
</details>

<details><summary><b>Q13. What are ISO/IEC 42005, 42006 and 5338, and how do they relate to 42001?</b></summary>

All three support 42001 rather than replace it. 42005 (2025) is guidance on AI system impact assessment, the "how" behind clause 6.1.4 and Annex A.5. 42006 (2025) is aimed at certification bodies: the extra requirements, on top of ISO/IEC 17021-1, for anyone who audits and certifies a 42001 system, so it tells you what to expect from your auditor. 5338 (2023) describes the AI system life cycle as processes, built on the software and systems life-cycle standards, and is a good shape for the life-cycle procedure behind Annex A.6. None of them is a certificate you hold yourself.
</details>

<details><summary><b>Q14. How many controls are in ISO/IEC 42001 Annex A, and how are they organised?</b></summary>

38 controls under ten control objectives in nine areas, A.2 to A.10: policies (A.2, 3 controls), internal organisation (A.3, 2), resources (A.4, 5), impact assessment (A.5, 4), life cycle (A.6, 9, in two objectives), data (A.7, 5), information for interested parties (A.8, 4), use (A.9, 3), third parties and customers (A.10, 3). I would still check the IDs against the licensed copy before writing an SoA.
</details>

<details><summary><b>Q15. Your company only uses AI it buys. Which Annex A controls can it exclude?</b></summary>

Possibly the development-specific ones (responsible development goals and process, requirements and design records, technical documentation, data for development and preparation), each with a written reason that names the systems. Not the ones about acceptance testing, deployment, monitoring, logging, use, suppliers and impact assessment: a deployer still does those. And I would check the inventory first: if one system is built or provided in-house, the development controls apply to it. ISO/IEC 22989 roles (producer, provider, customer, partner) per system are the way to make that decision consistent.
</details>

<details><summary><b>Q16. What makes a scope statement strong?</b></summary>

It names the units, locations (including cloud tenants), the AI systems (by register version), your role for each, the interfaces and dependencies outside the scope and how they are controlled, and the exclusions with reasons. It is reconciled with the inventory, so no system disappears silently. "All AI at the company" is weak because nobody can test it.
</details>

<details><summary><b>Q17. Walk me through the certification cycle from the certification body's side.</b></summary>

Stage 1 reviews documented information, scope and readiness, including whether internal audit and management review have been planned and done. Stage 2 tests implementation and effectiveness at the sites. Then the certification decision starts a three-year cycle: surveillance audits at least once each calendar year (the first within 12 months of the decision), and a recertification audit before expiry. That comes from ISO/IEC 17021-1; ISO/IEC 42006 adds AI-specific requirements for bodies certifying 42001. There is no "Stage 3".
</details>

<details><summary><b>Q18. Major versus minor nonconformity: what is the difference and what happens next?</b></summary>

A major nonconformity affects the management system's ability to achieve its intended results, for example no impact assessments for high-risk systems. Several minors on the same requirement can add up to a major. Before certification, the body must verify the correction and corrective action for a major; for a minor it accepts a plan. Under 17021-1, if a major cannot be verified within six months of the last day of Stage 2, Stage 2 is repeated. Exact deadlines for action plans differ by certification body.
</details>

<details><summary><b>Q19. How do you check that a 42001 certificate is worth something?</b></summary>

Read the scope (systems, sites, roles), the issue and expiry dates, and the issuing body. Check that the body is accredited for ISO/IEC 42001 by an IAF member accreditation body, on the accreditation body's own site or IAF CertSearch; in India, NABCB publishes criteria for accrediting AIMS certification bodies. Then ask how the product you buy is covered. A certificate for the vendor's research division says nothing about its API.
</details>

<details><summary><b>Q20. Does ISO/IEC 42001 give presumption of conformity with the EU AI Act?</b></summary>

No. It is not a harmonised standard. Presumption under Art 40 comes only from harmonised standards whose references are published in the Official Journal, and only for the requirements they cover. The QMS standard written for the Act, EN 18286, is listed by the Commission as published in the Official Journal and is designed to sit on top of a management system such as 42001. A 42001 certificate helps you build that, but on its own it does not presume conformity.
</details>

<details><summary><b>Q21. Which documented information does ISO/IEC 42001 make mandatory?</b></summary>

Scope (4.3), AI policy (5.2), the risk assessment, risk treatment and impact assessment processes plus the SoA (6.1.2–6.1.4), AI objectives (6.2), competence evidence (7.2), document control (7.5), evidence that operations ran as planned (8.1), results of risk assessment, risk treatment and impact assessments (8.2–8.4), monitoring results (9.1), internal audit programme and results (9.2), management review results (9.3) and nonconformities with corrective actions (10.2). Plus whatever the selected Annex A controls need.
</details>

<details><summary><b>Q22. An AI assistant gave you an SoA. How do you review it in 15 minutes?</b></summary>

Count the rows against the 38 controls and check every ID is real. Read every exclusion: does the reason name our systems, and does it contradict any system's role in the inventory? Open three evidence paths at random. Reconcile scope, inventory and SoA. Trace three controls to the risk treatment. Check the mandatory documents exist. If the assistant quoted the standard or invented a control title, treat the rest as unverified. Then run a linter such as the lab's `aims_soa_lint.py` so the checks repeat every time.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can explain clauses 4–10 and the Annex A areas in my own words, without the standard's text.
- [ ] I wrote three nonconformities with root cause and corrective action from the lab findings.
- [ ] I drafted an SoA for the nine Annex A areas with evidence locations.
- [ ] I can explain what a certificate does and does not prove.
- [ ] I can name the nine Annex A areas, the control count per area, and give evidence and a common failure for any control in section 2.7.
- [ ] I ran `aims_soa_lint.py` on both fixtures and can explain every finding code, and why `naive_review()` passed the draft.
- [ ] I can explain how my ISO/IEC 22989 role for a system changes which controls apply.
- [ ] I wrote a scope statement with units, locations, systems, roles, interfaces and exclusions.
- [ ] I can list the mandatory documented information by clause and write one measurable AI objective.
- [ ] I can describe Stage 1, Stage 2, surveillance and recertification, major vs minor nonconformities, and how to check a certification body's accreditation (IAF, NABCB).
- [ ] I can explain why a 42001 certificate gives no presumption of conformity with the EU AI Act.
- [ ] Week 30 journal: should my capstone organization integrate 42001 with 27001? Why?

## 9. References

- ISO/IEC 42001:2023, *Information technology — Artificial intelligence — Management system*: https://www.iso.org/standard/42001
- ISO/IEC 27001, *Information security management systems*: https://www.iso.org/standard/27001
- ISO/IEC 23894:2023, *AI — Guidance on risk management*: https://www.iso.org/standard/77304.html
- ISO/IEC 42005:2025, *AI system impact assessment* (published May 2025): https://www.iso.org/standard/42005
- ISO/IEC 42006:2025, requirements for bodies providing audit and certification of AI management systems (published July 2025): https://www.iso.org/standard/42006
- ISO/IEC 5338:2023, *AI system life cycle processes* (published December 2023): https://www.iso.org/standard/81118.html
- NIST AI RMF crosswalks (including to ISO/IEC standards) on the NIST AI Resource Center: https://airc.nist.gov/
- Regulation (EU) 2024/1689 (EU AI Act), Art 17 (quality management system) and Art 40 (harmonised standards): https://eur-lex.europa.eu/eli/reg/2024/1689/oj
- ISO/IEC 17021-1:2015, requirements for bodies providing audit and certification of management systems (two-stage initial audit, surveillance, recertification, major and minor nonconformity): https://www.iso.org/standard/61651.html
- ISO/IEC 22989:2022, AI concepts and terminology (AI stakeholder roles): https://www.iso.org/standard/74296.html
- European Commission, AI Act standardisation (EN 18286 and the other harmonised standards; checked December 2026): https://digital-strategy.ec.europa.eu/en/policies/ai-act-standardisation
- NABCB 220, *Accreditation Criteria for Artificial Intelligence Management System (AIMS)*, April 2026: on the NABCB website (Quality Council of India); cited by name
- IAF CertSearch, the International Accreditation Forum's database of accredited certificates: on the IAF website; cited by name
- Annex A control IDs were cross-checked against several independent public summaries of ISO/IEC 42001:2023 (December 2026); the control descriptions in section 2.7 are this repo's paraphrases
