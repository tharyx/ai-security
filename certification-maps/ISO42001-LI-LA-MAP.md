# ISO/IEC 42001 Lead Implementer and Lead Auditor: Study Map

> **Credentials:** ISO/IEC 42001 **Lead Implementer** (LI) and **Lead Auditor** (LA) style certificates for people, offered by several training and personnel-certification bodies
> **You will:** see the competency domains these credentials test, and open the repo lesson and lab that prepares you for each one.
> **Maps to:** the PECB ISO/IEC 42001 Lead Implementer and Lead Auditor course pages on the PECB website (cited by name), read on 31 December 2026, used as the example outline because it publishes numbered competency domains. Domain titles are the provider's; the descriptions are ours.

**Which providers?** PECB publishes both credentials with numbered exam domains, so this map uses its outlines as the example. Other bodies run comparable courses, for example the BSI Training Academy (an ISO/IEC 42001 lead auditor course and a longer lead auditor "practitioner qualification", per its course pages; cited by name). Outlines, exam formats and prices differ by provider and change: read the current course page before you enrol. Naming a provider here is not a recommendation.

**What the credentials are, and are not.** They certify a **person's** knowledge of implementing or auditing an AI management system. They are not ISO certificates, and ISO does not issue them. They are also different from an **organisation's** ISO/IEC 42001 certificate, which only an accredited certification body can issue (see [lesson 04 §2.11](../07-ai-governance/04-iso-42001-ai-management-system.md#211-the-certification-bodys-view)). To audit for a certification body you also need that body's own qualification process, which ISO/IEC 42006 shapes.

**The two PECB tracks, as published (read 31 December 2026; check before you plan):**

| | Lead Implementer | Lead Auditor |
|---|---|---|
| Course days (agenda as published) | 1 introduction and initiating an AIMS · 2 planning · 3 implementation · 4 monitoring, continual improvement and preparing for the certification audit · 5 exam | 1 the AIMS and ISO/IEC 42001 · 2 audit principles, preparing and starting an audit · 3 on-site audit activities · 4 closing the audit · 5 exam |
| Exam competency domains | 6 | 7 |
| Credential levels | Provisional Implementer, Implementer, Lead Implementer, Senior Lead Implementer | Provisional Auditor, Auditor, Lead Auditor, Senior Lead Auditor |
| "Lead" level asks for (as published) | 5 years' work experience, at least 2 in AI, and at least 300 hours of AIMS project work | 5 years' work experience, at least 2 in AI, and at least 300 hours of audit activity |

Exam length and format are not on the course pages (PECB points to its exam list), so they are not given here.

---

## In one minute

- **Implementer or Auditor?** For a cloud security or SOC engineer who builds and evidences controls, **Lead Implementer** fits first: it is about scope, SoA, risk and impact assessment, controls and monitoring, which you already do. **Lead Auditor** fits if you move into GRC or internal audit, or want to challenge vendors' certificates.
- **This repo covers the content, not the credential.** The lessons teach the standard's structure, Annex A at control level, the certification process and how to audit AI systems, with offline labs. The provider's course adds exam practice and its own case study.
- **The hands-on core** is [lesson 04](../07-ai-governance/04-iso-42001-ai-management-system.md) and its SoA linter, plus [lesson 09](../07-ai-governance/09-auditing-ai-systems.md) for audit technique.

Status words: **Covered** = lesson and lab · **Partial** = taught but thin, or no lab · **GAP** = not in the repo yet.

---

## Lead Implementer (LI)

| ID | Objective area | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| LI-1 | Fundamental principles and concepts of an artificial intelligence management system (AIMS) | [What a management system is](../07-ai-governance/04-iso-42001-ai-management-system.md#21-what-a-management-system-is); [42001 compared with other frameworks](../07-ai-governance/04-iso-42001-ai-management-system.md#24-isoiec-42001-compared-with-other-things-youll-hear); [law vs standard](../08-ai-compliance/05-iso-standards-and-law-vs-standard.md#21-law-vs-standard-vs-framework-the-table-to-remember) | [governance lab (`demo.py`)](../07-ai-governance/lab/) | Covered | [ ] |
| LI-2 | Artificial intelligence management system requirements | [Clauses 4–10](../07-ai-governance/04-iso-42001-ai-management-system.md#22-the-clauses-at-a-high-level); [all 38 Annex A controls](../07-ai-governance/04-iso-42001-ai-management-system.md#27-annex-a-at-control-level-all-38-controls); [mandatory documented information](../07-ai-governance/04-iso-42001-ai-management-system.md#210-mandatory-documented-information-and-measurable-ai-objectives) | [SoA linter (`aims_soa_lint.py`)](../07-ai-governance/lab/aims_soa_lint.py) | Covered | [ ] |
| LI-3 | Planning of an AIMS implementation based on ISO/IEC 42001 | [Scoping method](../07-ai-governance/04-iso-42001-ai-management-system.md#29-scoping-method-boundaries-interfaces-exclusions-phases); [control-level SoA and roles](../07-ai-governance/04-iso-42001-ai-management-system.md#28-a-control-level-statement-of-applicability); [AI risk management](../07-ai-governance/03-ai-risk-management.md#22-the-risk-workflow); [AI inventory](../07-ai-governance/01-ai-inventory-and-system-register.md) | [SoA linter (`aims_soa_lint.py`)](../07-ai-governance/lab/aims_soa_lint.py); [risk register](../07-ai-governance/lab/risk_register.py) | Covered | [ ] |
| LI-4 | Implementation of an AIMS based on ISO/IEC 42001 | [Roles, policies and operating model](../07-ai-governance/02-roles-policies-and-operating-model.md); [policy pack](../07-ai-governance/policies/README.md); [model cards and data documentation](../07-ai-governance/05-model-cards-data-documentation-and-transparency.md); [model approval and AI incidents](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md) | [governed register (`secure_register.py`)](../07-ai-governance/lab/secure_register.py); [model approval gates](../07-ai-governance/lab/model_approval.py) | Covered | [ ] |
| LI-5 | Monitoring and measurement of an AIMS based on ISO/IEC 42001 | [Measurable AI objectives](../07-ai-governance/04-iso-42001-ai-management-system.md#210-mandatory-documented-information-and-measurable-ai-objectives); [clause-9 KPIs](../07-ai-governance/04-iso-42001-ai-management-system.md#step-1-collect-clause-9-metrics); [AI quality monitoring](../06-ai-devsecops/ai-quality-monitoring/README.md) | [governance KPIs (`demo.py`)](../07-ai-governance/lab/demo.py); [AI quality monitoring lab](../06-ai-devsecops/ai-quality-monitoring/lab/) | Covered | [ ] |
| LI-6 | Continual improvement and preparation for an AIMS certification audit | [The certification body's view](../07-ai-governance/04-iso-42001-ai-management-system.md#211-the-certification-bodys-view); [nonconformities and corrective action](../07-ai-governance/04-iso-42001-ai-management-system.md#step-2-write-audit-findings-as-nonconformities); [checking an SoA someone else wrote](../07-ai-governance/04-iso-42001-ai-management-system.md#212-checking-an-soa-a-scope-or-a-readiness-claim-someone-else-wrote) | [readiness scorecard (`aims_soa_lint.py --readiness`)](../07-ai-governance/lab/aims_soa_lint.py) | Covered | [ ] |

## Lead Auditor (LA)

| ID | Objective area | Where the repo teaches it | Lab to run | Status | Done |
|---|---|---|---|---|---|
| LA-1 | Fundamental principles and concepts of an AI management system | [What a management system is](../07-ai-governance/04-iso-42001-ai-management-system.md#21-what-a-management-system-is); [what a certificate does and does not tell you](../07-ai-governance/04-iso-42001-ai-management-system.md#26-what-a-certificate-does-and-does-not-tell-you) | [governance lab (`demo.py`)](../07-ai-governance/lab/) | Covered | [ ] |
| LA-2 | AI management system requirements | [Clauses 4–10](../07-ai-governance/04-iso-42001-ai-management-system.md#22-the-clauses-at-a-high-level); [all 38 Annex A controls](../07-ai-governance/04-iso-42001-ai-management-system.md#27-annex-a-at-control-level-all-38-controls) | [SoA linter (`aims_soa_lint.py`)](../07-ai-governance/lab/aims_soa_lint.py) | Covered | [ ] |
| LA-3 | Fundamental audit concepts and principles | [Test of design vs operating effectiveness](../cybersecurity-track/19-grc-and-audit/04-the-audit-lifecycle.md#22-test-of-design-vs-test-of-operating-effectiveness); [evidence quality](../cybersecurity-track/19-grc-and-audit/04-the-audit-lifecycle.md#24-evidence-quality); [what changes when you audit an AI system](../07-ai-governance/09-auditing-ai-systems.md#21-what-changes-when-the-thing-you-audit-is-an-ai-system) | [evidence grader](../cybersecurity-track/19-grc-and-audit/lab/evidence_grader.py) | Partial: the ISO 19011 principles of auditing are cited, not taught one by one | [ ] |
| LA-4 | Preparing an ISO/IEC 42001 audit | [Audit lifecycle: planning and scoping](../cybersecurity-track/19-grc-and-audit/04-the-audit-lifecycle.md#21-the-lifecycle-at-a-glance); [audit-day evidence map](../07-ai-governance/04-iso-42001-ai-management-system.md#211-the-certification-bodys-view); [the evidence pack for an AI system audit](../07-ai-governance/09-auditing-ai-systems.md#210-the-evidence-pack-for-an-ai-system-audit) | [AI decision audit (audit scope fixture)](../07-ai-governance/lab/ai_decision_audit.py) | Covered | [ ] |
| LA-5 | Conducting an ISO/IEC 42001 audit | [Sampling AI decisions](../07-ai-governance/09-auditing-ai-systems.md#27-random-vs-risk-based-sampling-of-ai-decisions); [reperformance](../07-ai-governance/09-auditing-ai-systems.md#28-reperformance-of-ai-decisions); [agent evidence quality](../07-ai-governance/08-agent-controls-and-audit-evidence.md#25-evidence-quality-what-makes-an-auditor-say-yes) | [AI decision audit](../07-ai-governance/lab/ai_decision_audit.py); [agent evidence collector](../07-ai-governance/lab/agent_controls.py) | Covered | [ ] |
| LA-6 | Closing an ISO/IEC 42001 audit | [Major vs minor nonconformities](../07-ai-governance/04-iso-42001-ai-management-system.md#211-the-certification-bodys-view); [writing a finding](../cybersecurity-track/19-grc-and-audit/04-the-audit-lifecycle.md#25-writing-a-finding-the-five-parts); [findings, retest and closure](../07-ai-governance/09-auditing-ai-systems.md#211-findings-root-cause-severity-action-plan-retest) | [AI decision audit (`--retest`)](../07-ai-governance/lab/ai_decision_audit.py) | Covered | [ ] |
| LA-7 | Managing an ISO/IEC 42001 audit program | [Three-year certification cycle](../07-ai-governance/04-iso-42001-ai-management-system.md#211-the-certification-bodys-view); [the certification journey](../07-ai-governance/04-iso-42001-ai-management-system.md#25-the-certification-journey); [internal audit across 27001 and 42001](../08-ai-compliance/05-iso-standards-and-law-vs-standard.md#24-one-management-system-several-standards) | none | Partial: audit programme records, auditor selection and competence evaluation are only outlined, with no lab | [ ] |

---

## How to use this map

1. Work through the LI rows first if you build controls; the LA rows if you audit.
2. For each row, read the lesson section, run the lab, and tick **Done** only when you can explain the topic without notes and check someone else's work on it (an AI's SoA, a vendor's certificate, a colleague's finding).
3. Before the exam, read the provider's current outline. If it has changed, update the rows and the pinned IDs in `test_certification_maps.py`.

Back to: [Certification maps](README.md)
