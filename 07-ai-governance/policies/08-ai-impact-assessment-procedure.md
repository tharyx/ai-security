# AI System Impact Assessment Procedure

| Field | Value |
|---|---|
| Policy ID | POL-AI-08 |
| Version | 1.0 |
| Owner | Head of AI Governance |
| Approved by | AI Governance Board |
| Effective | 2026-12-01 |
| Next review | 2027-12-01 |
| Status | Template: adapt to your organization before use |

> **What this is.** A procedure and a template for assessing what an AI system does **to people**: individuals, groups and society. It is our own method, written in the style of **ISO/IEC 42005:2025** (*AI system impact assessment*, first edition, May 2025), which is **guidance**, not a certifiable standard. ISO describes 42005 as guidance on when and how to assess the impacts of an AI system and its foreseeable uses on individuals and societies, at which life-cycle stages, what to document, and how to fit the assessment into AI risk management and an AI management system. We have not reproduced its text; if your organization holds a licensed copy, check this template against it. ISO/IEC 42001 requires an AI system impact assessment (clause 6.1.4, carried out in operation under clause 8.4, with Annex A.5 controls); this procedure is one way to meet that.
>
> **Impact assessment vs risk assessment.** The risk assessment ([Lesson 03](../03-ai-risk-management.md)) asks "what can go wrong for the organization and how likely is it?". The impact assessment asks "what happens to the people this system touches, good and bad, including people who never use it?". They share inputs and the impact assessment **feeds** the risk register (requirement AIA-09), but neither replaces the other.

## 1. Purpose

Make sure that, before an AI system is used and whenever it changes materially, the organization knows who is affected by it, which benefits and harms it brings to them, how severe, widespread and reversible each harm is, which safeguards really exist, and who decided to go ahead and on what conditions.

## 2. Scope

Every AI system in the AI system register with a computed tier of medium or above, every system that processes personal data about people who are not its users, and every system in a high-impact domain (employment, credit, insurance, education, health, essential services, law enforcement, migration, justice), whether built, bought, or embedded in SaaS. Low-tier systems complete only the screening questions in Appendix A, part 1.

## 3. Roles

| Role | Responsibility |
|---|---|
| Business owner | Accountable for the assessment and its conditions; describes the use and the people affected |
| Technical owner | Supplies the facts: data, model version, safeguards and their evidence |
| AI Governance Office | Runs the method (2nd line); challenges ratings; checks the assessment with `impact_assessment.py`; keeps the records |
| Privacy / DPO | Links the DPIA; checks that personal-data harms are covered |
| HR, legal, works council or employee representatives | Consulted when employees or applicants are affected |
| Representatives of affected people (where practical) | Consulted on harms and benefits the organization may not see |
| Approver | Signs the decision; authority depends on the highest residual impact (AIA-07) |

## 4. Requirements

| ID | Requirement | How we check (evidence) |
|---|---|---|
| AIA-01 | An impact assessment is completed before first use of an in-scope system and before any material change: new model or model version, new purpose or user group, new affected group, new jurisdiction, higher decision impact (for example from informs-a-human to automatic). | Release gate control CTL-IA; `impact_assessment.py` IA-12 (assessed model differs from the register) is zero |
| AIA-02 | Affected parties include people who are not users (applicants, customers, the public, society) and name vulnerable groups explicitly. | IA-02 and IA-03 findings are zero |
| AIA-03 | Both benefits and harms are recorded, each with the party it affects and how it will be measured. | IA-04 finding is zero; benefit measures present |
| AIA-04 | Harms cover the intended use and reasonably foreseeable misuse (for example a manager using a summary to reject people automatically). | IA-05 finding is zero |
| AIA-05 | Each harm is rated for severity (1-4), reach (1-4) and reversibility (reversible, hard to reverse, irreversible) with the scoring method in Appendix C. | IA-06 finding is zero |
| AIA-06 | Residual ratings take credit only for safeguards that are implemented or tested, with an evidence reference; planned safeguards get no credit. | IA-07 finding is zero; evidence references resolve |
| AIA-07 | The decision is one of proceed, proceed with conditions, redesign, or do not deploy; it fits the highest residual impact (Appendix C); every condition has an owner and a due date; the approver is not the assessor and has the authority the residual impact needs. | IA-08, IA-09 and IA-10 findings are zero; signed record |
| AIA-08 | The assessment records its review triggers and a next review date no more than 12 months away, and is re-done when a trigger fires. | IA-11 finding is zero; change tickets link to re-assessments |
| AIA-09 | Every residual harm rated medium or above is linked to an AI risk register entry for the same system, or is proposed as a new entry; high and critical residual harms cannot proceed without one. | IA-13 finding is zero; proposed rows reviewed by the risk owner |
| AIA-10 | Related assessments are linked: the DPIA when personal data is processed, and the EU AI Act Art 27 fundamental rights impact assessment when the organization is a deployer that must do one. | IA-14 finding is zero; DPIA and FRIA references |
| AIA-11 | Affected people have a way to raise concerns or contest an outcome, and those reports reach the business owner and the AI Governance Office. | Notice text and route described; concerns log (Lesson 02, reporting of concerns) |

## 5. Exceptions

The assessment itself cannot be waived for an in-scope system. A late re-assessment can be time-limited (at most 90 days) by the AI Governance Office, with compensating controls, and is reported to the board. Conditions can be extended once by the approver, with a reason.

## 6. Review cycle

Every year; after any incident or complaint that shows a harm the assessment missed; when ISO publishes a revision of ISO/IEC 42005 or 42001, or a regulator publishes new impact-assessment guidance or a template (for example the EU AI Office's Art 27 template).

## 7. Framework mapping

| Requirement | NIST AI RMF | ISO/IEC 42001 | Other |
|---|---|---|---|
| AIA-01 | MAP 1.1, MAP 5.1, MANAGE 4.1 | Clause 6.1.4, 8.4; Annex A.5.2 | ISO/IEC 42005:2025 (when to assess, life-cycle stages) |
| AIA-02, AIA-03, AIA-04 | MAP 1.1, MAP 3.1, MAP 5.1 | Annex A.5.4 (individuals and groups), A.5.5 (societal impacts) | EU AI Act Art 27(1)(c)-(d) for deployers in scope |
| AIA-05, AIA-06 | MEASURE 1.1, MAP 5.1 | Clause 6.1.4 | ISO/IEC 23894 (risk analysis) |
| AIA-07 | GOVERN 1.4, MANAGE 1.1, MANAGE 1.3 | Clause 6.1.3, 8.3; Annex A.5.3 (documentation) | |
| AIA-08 | GOVERN 1.5, MANAGE 4.1 | Clause 8.4, 9.1 | |
| AIA-09 | MANAGE 1.2 | Clause 6.1.2, 8.2 | Feeds [policy 02](02-ai-risk-management-policy.md) |
| AIA-10 | GOVERN 1.1 | Annex A.5.2 | GDPR Art 35 (DPIA); India DPDP Act 2023 s. 10 (periodic DPIA for Significant Data Fiduciaries); EU AI Act Art 27 |
| AIA-11 | GOVERN 5.1, MEASURE 3.3 | Annex A.3.3 (reporting of concerns), A.8 (information for interested parties) | |

## Appendix A. The template

Fill it in as JSON or YAML so it can be checked (the lab's [`impact_assessment.py`](../lab/impact_assessment.py) reads the JSON form). Field names below are the lab's.

**Part 1: screening (every system).** Does it process personal data about non-users? Is it in a high-impact domain? Does its output decide or shape a decision about a person? Is it public-facing? Could it be misused to harm someone? Any "yes" means the full assessment.

| Part | Field | What to write |
|---|---|---|
| 2. Identity | `assessment_id`, `system_id`, `version`, `assessed_on`, `model_version`, `assessor` | One register ID; the model version you actually assessed |
| 3. Scope | `scope.intended_use`, `deployment_context`, `lifecycle_stage`, `jurisdictions`, `public_body`, `decision_impact` | Copy the intended use from the system card; say how many people and decisions per year |
| 4. Affected parties | `affected_parties[]`: `id`, `group`, `is_user`, `vulnerable` | Users and non-users; vulnerable groups as their own rows; society where effects add up |
| 5. Impacts | `impacts[]`: `type` benefit or harm, `party`, `description`, `measure` (benefits); `category`, `source` intended_use or foreseeable_misuse, `severity`, `reach`, `reversibility` (harms) | One row per party and effect, in plain words |
| 6. Safeguards | `impacts[].safeguards[]`: `control`, `status` planned / implemented / tested, `evidence` | Only implemented or tested ones earn credit |
| 7. Residual | `impacts[].residual`: `severity`, `reach`; `risk_id` | After safeguards; link the risk register entry |
| 8. Decision | `decision.outcome`, `rationale`, `conditions[]` (`id`, `text`, `owner`, `due`) | Proceed / proceed with conditions / redesign / do not deploy |
| 9. Sign-off | `sign_off[]`: assessor, business_owner, approver (`authority`) | Approver is never the assessor |
| 10. Review | `review.next_review`, `review.triggers[]` | At most 12 months; triggers that force a re-assessment |
| 11. Related | `related_assessments.dpia`, `related_assessments.fria` | Reference, or `not_required:` with the reason |

## Appendix B. Worked example: the CV screening assistant (AI-002)

The full filled assessment is [`lab/fixtures/impact_assessment_ai002.json`](../lab/fixtures/impact_assessment_ai002.json). In short:

- **System.** ACME's CV screening assistant (register `AI-002`): it summarizes each application against the published job criteria and a recruiter makes every shortlisting decision. ACME built it on a vendor model, so its ISO/IEC 22989 roles in the register are `ai_producer` and `ai_customer`, which in EU AI Act terms makes ACME both **provider and deployer** of a high-risk system (Annex III, employment), with those duties applying from 2 December 2027 after the Digital Omnibus ([Module 08 Lesson 01](../../08-ai-compliance/01-eu-ai-act.md#24-timeline)).
- **Affected parties.** Job applicants (not users), a vulnerable subgroup (career gaps, disabilities, non-standard CVs), recruiters (users), hiring managers, and society (fair access to jobs).
- **Benefits.** Screening time per application falls from 7 to 3 minutes; every application is read against the same criteria; shortlists arrive sooner. Each has a measure.
- **Harms.** H1 summaries under-state career-gap applicants (severity 3, reach 3, hard to reverse, vulnerable group: inherent **critical**); H2 invented or missed qualifications; H3 CV data kept in vendor logs; H4 **foreseeable misuse**, a hiring manager rejects the bottom half by match level without reading; H5 societal homogenisation when many employers use similar screeners.
- **Safeguards and residual.** H1 drops to **medium** on two *tested* safeguards (recruiter decides and reads borderline CVs; protected attributes and gap dates removed before the prompt). The quarterly impact-ratio check is only planned, so it earns no credit yet and becomes condition C1. H4 drops to low because the UI shows no score and bulk reject is disabled (tested).
- **Decision.** Proceed with conditions: C1 first impact-ratio check before general release, stop if any group falls below 0.8 (the four-fifths rule of thumb); C2 applicant notice and a route to ask for human review. Approved by the AI Governance Board; the assessor did not approve.
- **Risk register feed.** H1 links to `R-003`. H3 and H5 are residual medium with no entry yet, so the checker proposes two new rows; the risk owner scores and accepts or treats them ([Lesson 03](../03-ai-risk-management.md)).
- **FRIA.** Not required: Art 27 applies to deployers that are bodies governed by public law or private entities providing public services, and to Annex III point 5(b) and (c) uses (creditworthiness, life and health insurance). ACME records `not_required:` with that reason, and a DPIA (`DPIA-2026-014`) covers the personal data. If ACME were a public employer, the FRIA (processes, period and frequency of use, affected categories, specific risks, oversight measures, what happens if risks materialise, including complaint routes) would be required before first use and its results notified to the market surveillance authority; a DPIA that already covers those points can be reused.

Check it yourself: `python 07-ai-governance/lab/impact_assessment.py` (clean, two proposed risk rows) and `python 07-ai-governance/lab/impact_assessment.py fixtures/impact_assessment_ai002_tickbox.json` (every section filled, still not acceptable).

## Appendix C. Scoring and decision rules

| Item | Rule (example method: write yours down and keep it stable) |
|---|---|
| Score | severity x reach (each 1-4), +2 if hard to reverse, +4 if irreversible, +2 if the party is vulnerable |
| Level | low below 5; medium 5-8; high 9-12; critical 13 and above |
| Residual credit | Only for safeguards with status implemented or tested and an evidence reference |
| Decision fit | Highest residual **critical**: redesign or do not deploy. **High**: proceed with conditions, redesign or do not deploy. Medium or low: any outcome, with a rationale |
| Approver authority | Residual low: business owner; medium: AI Governance Office; high: CISO; critical: AI Governance Board |
| Feed | Residual medium or above: link a risk register entry or propose one; high or critical without one cannot proceed |
