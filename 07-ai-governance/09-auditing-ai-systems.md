# Auditing AI Systems: Decision Traces, Reperformance and a Governance Worked Example

> **Module:** 07 · AI Governance · **Weeks:** 30 · **Time:** ~7 hours
> **You will:** audit an AI system the way an internal auditor, a certification body or a customer would: start from the model inventory, check that decision records are complete and sealed, reconcile the population with the source system, draw random and risk-based samples, reperform sampled decisions with the same input and model version, check the human override log and log retention, and write findings with root cause, severity, action plan and a retest before closure. Then you govern one system end to end, a support-reply assistant, in twelve steps, and see the artefact each step produces.

| | |
|---|---|
| **Prerequisites** | [Lesson 01](01-ai-inventory-and-system-register.md) (register), [Lesson 05](05-model-cards-data-documentation-and-transparency.md) (model cards, lineage), [Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md) (version approval, incidents), [Lesson 08](08-agent-controls-and-audit-evidence.md) (design vs operating evidence, evidence pack); the general audit lifecycle in [cybersecurity track 19, lesson 04](../cybersecurity-track/19-grc-and-audit/04-the-audit-lifecycle.md) |
| **Lab** | [`lab/ai_decision_audit.py`](lab/ai_decision_audit.py), fixtures [`ai_decision_log.jsonl`](lab/fixtures/ai_decision_log.jsonl), [`ai_model_registry.json`](lab/fixtures/ai_model_registry.json), [`ai_audit_scope.json`](lab/fixtures/ai_audit_scope.json); tests [`test_ai_decision_audit.py`](lab/test_ai_decision_audit.py) |
| **Maps to** | ISO/IEC 42001:2023 Annex A (A.4 resources, A.6 life cycle incl. event logs, A.9 use) · NIST AI RMF GOVERN 1.6 (inventory), 1.7 (decommissioning), 4.3 (testing, incidents, information sharing); MEASURE 2.x; MANAGE 4.1 · EU AI Act Art 12 (record-keeping), Art 14 (human oversight), Art 19 and 26(6) (keeping logs), Art 50 (chatbot notice) · IIA Global Internal Audit Standards 14.1–14.3, 15.2 · CERT-In AI Security Auditing Guidelines (findings and CAPs) · India DPDP Act 2023 s. 8 and Consumer Protection Act 2019 (for the worked example) |
| **Policy** | [AI Security Standard](policies/07-ai-security-standard.md), [Model Approval](policies/03-ai-model-approval-policy.md), [AI Incident Response](policies/06-ai-incident-response-policy.md) |

---

## In one minute

- **You can't audit what isn't listed.** Every audit of AI starts by reconciling the model inventory with what actually answered customers. A canary build that served live traffic without being registered is the first finding, not a footnote.
- **The decision trace is the unit of evidence.** For each AI decision: the input, the retrieved context (with document versions), the tools called, the output, the model version and the prompt version, plus any human action. Without it, nothing can be reconstructed or reperformed.
- **Sealed records.** Hash each record when it is written and chain it to the previous one. An edited record and a deleted record then show up on their own; a "tidied-up" log before the audit becomes a CRITICAL finding instead of clean evidence.
- **Population first, then sample.** Reconcile the decision log with the source system (tickets, transactions). Then draw a **random** sample (seeded, by the auditor) and a **risk-based** sample (high amounts, overrides, unlisted versions, low confidence). They find different things.
- **Reperformance** is the AI version of the auditor's strongest test: re-run the same input, with the same context, on the same model version, and compare. A mismatch means the log does not explain the decision.
- **A finding is closed by a retest, not by an email saying "fixed".**

---

## 1. Why this matters

- **Customers, regulators and auditors ask about decisions, not models.** "Why was my refund refused?", "show me the oversight for last quarter's approvals", "which model version answered this complaint?" Each question is about one decision or a population of them. An AI system that cannot answer them is unauditable, whatever its model card says.
- **The company owns what the bot said.** In *Moffatt v. Air Canada* (2024), a tribunal held the airline responsible for wrong information its website chatbot gave ([Lesson 01](01-ai-inventory-and-system-register.md#1-why-this-matters)). Support assistants make many small promises a day, so you need the trace of each one.
- **The law asks for records.** For high-risk systems, the EU AI Act requires automatic logging over the system's lifetime so that risks, substantial modifications and post-market monitoring can be traced (Art 12), and logs to be kept for at least six months by providers (Art 19) and deployers (Art 26(6)) unless other law says otherwise ([Module 08 Lesson 04](../08-ai-compliance/04-audit-readiness-and-ai-incidents.md#23-logs-and-retention)). Most support assistants are not high-risk, but these articles are good control objectives for any AI that decides.
- **In your job**, an AI triage skill already reads Sentinel and Jira for you. The same audit questions apply to it: which version ran, what did it look at, can you get the same verdict again, and who overrode it and why. This lesson's checklist (section 2.12) is how you check an AI's work, a vendor's AI report or a colleague's audit.

**DBA analogy:** an Oracle audit never accepted "the job ran" from the DBA. It wanted `DBA_AUDIT_TRAIL` or unified audit records for the period, proof that the trail was complete (no gaps around the change window), protected from the DBA who was being audited, and kept for the retention period. AI decision logs are the same idea, with one addition: you can **re-run** the decision.

---

## 2. Understand it

### 2.1 What changes when the thing you audit is an AI system

The audit method is the one in [cybersecurity track 19, lesson 04](../cybersecurity-track/19-grc-and-audit/04-the-audit-lifecycle.md): plan, test design, test operation, sample, write findings, follow up. What changes:

| Ordinary IT control | AI system | What the auditor adds |
|---|---|---|
| Fixed code, same input gives same output | Model, prompt, retrieved documents and configuration all change the output | Record and pin **all four** per decision |
| Change = code deploy | Change = new model version, prompt edit, new KB article, a threshold in a config file | Treat each as a versioned change; compare running vs approved |
| Logs show what happened | Logs must also show **why** (context, tools) | A decision trace, not an access log |
| Re-run a calculation | Re-run a decision (with tolerance if the model is not deterministic) | Reperformance harness with archived versions |
| A person approved | A person approved **what they saw, in how long** | Override log with reason and time |

### 2.2 The model inventory: you can't audit what isn't listed

The [AI system register](01-ai-inventory-and-system-register.md#25-the-register-more-than-a-list) lists systems; the **model registry** lists every version each system may run, with:

| Field | Why the auditor needs it | Lab check |
|---|---|---|
| model ID and version (pinned hash or provider's dated model ID) | Join each decision to an approved artifact | INV-01 |
| status (candidate, production, retired) and **approved window** (valid from / to) | A version is allowed to decide only inside its window | INV-02 |
| model card reference | What it is for and how it was tested ([Lesson 05](05-model-cards-data-documentation-and-transparency.md#21-four-documents-four-questions)) | INV-03 |
| approver and date, change reference | Who accepted the risk of this exact version | INV-03 |
| rollback target | What you fall back to in an incident; rollback is itself a change | INV-03 |

**The test is a reconciliation, both ways.** From the registry to production (is every production version really deployed, is every retired one really off?) and, more important, **from the decisions to the registry**: group the decision log by `model_version` and compare with the registry. Versions that appear in decisions but not in the registry are shadow models: a canary, a vendor's silent update, a developer's test endpoint pointed at live traffic. In NIST AI RMF terms this is GOVERN 1.6 (mechanisms to inventory AI systems) tested in operation, not on paper; decommissioning a version properly is GOVERN 1.7.

### 2.3 Version history, approvals and rollback

[Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md#22-model-governance-approve-versions-not-names) approves versions, not names. The audit question is whether that held in operation:

- **Every version that decided was approved before its first decision.** Compare the approval date with the first decision timestamp for that version.
- **Retired means retired.** A retired version answering customers is usually an emergency rollback that skipped the change process. Rollback is a good control; an unrecorded rollback is an uncontrolled change. Record it as an emergency change, approved after the fact, with a reason.
- **Non-model changes count.** A prompt edit, a new retrieval source or a changed refund limit in a config file changes decisions as much as a new model. If the decision record does not carry the prompt and configuration version, reperformance (2.7) is the only way to notice.

### 2.4 The decision trace and data lineage

A decision trace records enough to **reconstruct** a decision and to **reperform** it. Our minimum for the lab:

| Field | Example (FAKE) | Why |
|---|---|---|
| `decision_id`, `ts` | `D-0041`, `2026-11-06T...+05:30` | Unique, ordered, joins to the source ticket |
| `system_id`, `model_id`, `model_version` | `AI-SUP-01`, `support-reply`, `1.3.0` | Inventory join (2.2) |
| `prompt_version` | `reply-p7` | Prompt and configuration are part of the model's behaviour |
| `input` | ticket ID, category, amount, text (redacted where needed) | Same input for reperformance |
| `retrieved` | `["KB-REFUND-POLICY@v4", "KB-DAMAGED-GOODS@v2"]` | **Data lineage**: which document versions the answer relied on |
| `tools` | `[{"name": "lookup_order", "ref": "ORD-..."}]` | What the system touched |
| `output` | decision, reason code, reply reference | What was decided and sent |
| `confidence` | `0.58` | Input to risk-based sampling |
| `human_review` | reviewer, action (approved, edited, overridden), final decision, reason, seconds | Oversight evidence (2.9) |
| `prev_hash`, `hash` | SHA-256 | Sealing (2.5) |

**Data lineage** runs further back than the trace: the KB article version points to its owner and approval date; the model version points to its model card, which lists its training and evaluation datasets ([Lesson 05](05-model-cards-data-documentation-and-transparency.md#22-required-fields-the-labs-choice)). When a decision is wrong, lineage tells you whether to fix the document, the model or the threshold, and which other decisions used the same bad source.

For agents the same idea is the correlation-ID trace in [agent monitoring](../05-agent-security/monitoring-and-response/README.md#23-what-to-log-a-trace-not-a-debug-log), and [Lesson 08](08-agent-controls-and-audit-evidence.md#26-the-evidence-pack) keeps a small transaction dossier for the riskiest single actions.

### 2.5 Sealed records and log retention

**Sealed (tamper-evident) records.** When the logging service writes a record, it computes a hash over the record's content plus the previous record's hash, and stores both. Anyone can later recompute:

- a record whose content changed no longer matches its own hash (**edited**, lab SEAL-01);
- a record whose `prev_hash` does not equal the previous record's hash shows that something was **deleted, inserted or re-ordered** before it (SEAL-02).

Hashing proves change, not who changed it, so combine it with storage the system's own team cannot overwrite (write-once or a separate account), a scheduled chain check whose result is itself evidence, and an anchor copy of the latest hash somewhere else. A chain check does **not** find a decision that was never logged: only reconciliation with the source system does (2.6). The lab plants both cases so you can see the difference.

Practical details: hash a canonical form (sorted keys, fixed separators) so a re-serialisation is not "tampering"; the lab hashes parsed JSON, so a CRLF checkout does not break the chain.

**Retention.** Three pressures meet here:

| Pressure | Direction | Source |
|---|---|---|
| EU AI Act (high-risk) | Keep automatically generated logs at least six months | Art 19 (providers), Art 26(6) (deployers); [Module 08 Lesson 01](../08-ai-compliance/01-eu-ai-act.md#25-where-security-architects-come-in) |
| CERT-In Directions (India) | Keep ICT system logs 180 days | [Module 08 Lesson 04](../08-ai-compliance/04-audit-readiness-and-ai-incidents.md#1-why-this-matters) |
| Complaints, disputes, consumer cases | Keep long enough to answer them | Your legal team sets the period |
| Privacy (GDPR storage limitation; DPDP erasure when the purpose is served, s. 8(7)) | Do not keep personal data longer than needed | [Module 08 Lesson 02](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md#24-retention-vs-logging-a-real-tension) |

The usual answer: **keep the event, pseudonymise the person**, set one documented period that meets the longest legal minimum, and test it (a record older than the period must be gone; one inside it must be there). The lab's RET-01 flags a logging platform left at its 90-day default when the policy minimum is 180.

### 2.6 Design test vs operating test, and the population

The distinction from [Lesson 08](08-agent-controls-and-audit-evidence.md#25-evidence-quality-what-makes-an-auditor-say-yes) and [track 19 lesson 04](../cybersecurity-track/19-grc-and-audit/04-the-audit-lifecycle.md#22-test-of-design-vs-test-of-operating-effectiveness) applies directly:

| AI control | Design test (point in time) | Operating test (the whole period) |
|---|---|---|
| Refunds above INR 1,000 need a human | The decision service holds such refunds until approved; walk one through | Every refund approval above INR 1,000 in the period has a review record (lab OVR-03) |
| Only registered versions serve traffic | Deploy pipeline checks the registry | Every decision's `model_version` is in the registry and inside its window (INV-01, INV-02) |
| Decision records are complete | Schema validation at write time | Every record in the period has the required fields (TRACE-01) |
| Logs are tamper-evident | Hash chain implemented, storage write-once | Chain verifies over the whole period (SEAL-01, SEAL-02) |

If the design fails, do not test operation: report a design deficiency.

**The population.** Before any operating test, prove the population is complete. The IIA's Global Internal Audit Standards (Standard 14.1) ask for information that is relevant, reliable and sufficient, and say reliability improves when the information comes from an independent source or is corroborated. For AI decisions the independent source is the system that created the work: the ticket system, the payment ledger, the case queue. The lab reconciles daily counts: the ticket system says 50 AI-handled tickets, the log holds 48 (POP-01). One gap is the deleted record (the chain also shows it); the other was **never logged**, which no amount of hashing can reveal.

### 2.7 Random vs risk-based sampling of AI decisions

When the whole population is in a system, test 100% with a script (the lab does this for inventory, traces, overrides and retention). Sample when each item needs expensive work, such as reperforming a decision or reading a reply.

| | Random sample | Risk-based (targeted) sample |
|---|---|---|
| How | Seeded, drawn by the auditor's tool; record the seed before testing | Score each decision with written rules; take the highest |
| Answers | "Is the control working across the population?" (supports a conclusion about all decisions) | "Did the riskiest decisions go right?" |
| Finds | Problems nobody expected, spread evenly | Problems where you expected them |
| Weakness | Small samples miss rare problems | Only finds what the rules point at; does not support a population-wide conclusion |
| Lab rules | `random.Random(seed).sample` | high amount, high-impact decision, low confidence, human override, vulnerable customer, unlisted version, complaint language |

Use both and say which conclusion each supports. In the lab, the seed-42 random sample of eight misses both reperformance mismatches; the risk-based sample finds one; reperforming 100% finds both. That is **sampling risk**, the reason a clean sample is never proof of a clean population. Sample sizes by control frequency (annual 1 ... many times a day 25) are a common rule of thumb; your audit methodology sets the real numbers ([track 19 lesson 04](../cybersecurity-track/19-grc-and-audit/04-the-audit-lifecycle.md#23-sampling)).

Never let the audited team choose the sample. The lab's `naive_audit()` accepts "an extract" of the first ten records from the team: it even contains a record from outside the period and a partial trace, and it still concludes "no exceptions".

### 2.8 Reperformance of AI decisions

**Reperformance** means the auditor independently executes the control or the calculation again. For an AI decision: take the logged input and retrieved context, run them through **the same model version, prompt version and configuration**, and compare with the logged output.

| Result | Meaning | Typical cause |
|---|---|---|
| MATCH | The record explains the decision | |
| MISMATCH | The recorded version does not produce the recorded decision | Unversioned configuration or prompt change; edited record; the model that ran is not the one logged |
| NOT_REPERFORMABLE | You cannot test it | Version not archived or not registered; trace incomplete |

The planted cause in the lab: the refund limit was raised in a config file from INR 1,500 to 2,000 without a new version, so two refunds of INR 1,700 and 1,800 were approved under "1.3.0" although 1.3.0's archived rules escalate them (REP-01).

**When the model is not deterministic** (an LLM with sampling, a provider model that changes behind the same name):

- Reperform at temperature 0, or with the recorded seed, where the platform supports it; pin dated model IDs.
- Compare the **decision class and the facts** (refund approved? amount? policy cited?), not the exact wording. Define tolerance up front: for example, the decision class must match in 100% of the sample; a grader (rules or a second model, itself tested) checks that the reply cites the same policy.
- Snapshot the retrieval index or record the exact document versions; re-retrieving today from a changed index is not reperformance.
- If the vendor cannot run old versions, you cannot reperform: record the limitation in the report, and treat "provider retires versions after N months" as a retention requirement in the contract.

This is the same idea as the [blind replay of AI triage verdicts](../cybersecurity-track/15-ai-for-security-operations/08-the-human-in-an-ai-run-security-team.md#28-measuring-the-ai-instead-of-trusting-it) in the SOC track: re-run, compare, measure.

### 2.9 The human override log

Oversight evidence is the record of what people did with AI outputs. Per human action: **who** (a named person, never a shared queue account), **what** (approved, edited, overridden), **the final decision**, **why** (a reason code plus free text), and **how long** they spent. Use it three ways:

1. **Completeness:** every action names a reviewer (OVR-02) and every override or edit has a reason (OVR-01); every decision that policy says must be reviewed was reviewed (OVR-03).
2. **Meaning:** override rate, time per decision, and whether rejections exist at all. "412 approvals, no rejections, four seconds each" is a rubber stamp ([Lesson 08](08-agent-controls-and-audit-evidence.md#21-autonomy-decides-which-controls-matter)).
3. **Learning:** override reasons are free labelled data about where the model is wrong. Group them monthly and feed them into the regression suite (step 12 of the worked example).

In the lab one override reason was **back-filled** after sealing ("Long-standing customer, goodwill"). The override check is fooled, because the field is now filled in; the seal check is not (SEAL-01). Switch the seal check off in the tests and watch the gap disappear.

### 2.10 The evidence pack for an AI system audit

Build it around the audit questions, as in [Lesson 08](08-agent-controls-and-audit-evidence.md#26-the-evidence-pack):

| Part | Contents |
|---|---|
| Scope | System, period, model versions in scope, population source and count |
| Inventory reconciliation | Versions seen in decisions vs registry, with windows and approvals |
| Integrity | Chain-verification result, storage configuration, who can write |
| Population | Reconciliation with the source system, per day; explained differences |
| Samples | Seed, method, rules, the selected IDs (so anyone can redraw them) |
| Reperformance | Harness version, archived versions used, tolerance, per-decision result |
| Oversight | Override log statistics, the exceptions |
| Retention | Configured period, a test of deletion and of availability |
| Findings | Each with the elements in 2.11 |
| Limitations | What you could not test (vendor versions not archived, redacted inputs) |

### 2.11 Findings: root cause, severity, action plan, retest

The IIA's Global Internal Audit Standards (2024) describe a finding as the gap between the **criteria** and the **condition** (Standard 14.2), and ask auditors to work with management on the **root cause** where possible, judge the **effect**, rate **significance** from likelihood and impact, and prioritise each finding with the method the chief audit executive sets (Standard 14.3). Follow-up confirms that management really implemented the action plan, with risk-based follow-up assessment (Standard 15.2). [Track 19 lesson 04](../cybersecurity-track/19-grc-and-audit/04-the-audit-lifecycle.md#25-writing-a-finding-the-five-parts) shows the five parts and the closure states in detail; the CERT-In AI audit guidelines use severity levels and corrective action plans in the same way ([Module 08 Lesson 06](../08-ai-compliance/06-cert-in-ai-security-audit.md#25-findings-opinions-and-follow-up)).

For AI findings:

| Element | AI-specific advice |
|---|---|
| Condition | Count and IDs: "2 of 48 decisions (D-0024, D-0026) ran on retired version 1.2.0" |
| Criteria | The written rule: registry window, policy threshold, Art 12 objective |
| Root cause | "Why did the retired version answer customers?" until you reach process or ownership: emergency rollback runbook does not create a change record. The lab prefixes every cause with "Suspected (confirm with management)" because the auditor proposes, management confirms |
| Effect | In business terms: money released without review, customers answered under retired rules, evidence that cannot be trusted |
| Severity | The lab uses CRITICAL / HIGH / MEDIUM / LOW per check, raised one level when a high-value refund or a vulnerable customer is involved. Your methodology sets the scale |
| Action plan | Fixes the cause (enforce the threshold in the service, not the UI), one named owner, a date, the evidence that will prove it |
| Retest | Re-run the same test on new operating evidence. The lab's `retest()` closes a finding only when the re-run does not reproduce it, and refuses to close anything when there is no new population |

### 2.12 Checking the work: an AI's, a vendor's or a colleague's audit

When someone hands you "the AI audit is clean" (your AI skill, a vendor's assurance report, a colleague's workpaper), ask:

1. **What was the population, where did it come from, and does it reconcile with the source system?** No population count means no conclusion.
2. **Which model versions decided in the period, and are they all in the registry?** Ask for the group-by, not the registry printout.
3. **Who drew the sample, with which seed and method?** Redraw it yourself from the seed. If the team chose it, it is an illustration, not a test.
4. **Was anything reperformed?** Reperform two or three yourself. Inquiry ("the model is configured correctly") is never enough on its own.
5. **Was the chain verified, and when?** Ask for the verification output, not "logs are immutable".
6. **Are overrides attributed and reasoned?** Look at the reasons: identical boilerplate in every record is a smell.
7. **Is "no exceptions" stated with the period, the test and the evidence?** If the AI summarised the audit, ask it to show the query or script it ran and re-run that yourself.

### 2.13 Worked example: governing a support-reply assistant end to end

**System (FAKE):** `AI-SUP-01`, a support-reply assistant for an Indian e-commerce company. It reads a customer ticket, retrieves help-centre articles, looks up the order, drafts a reply and can approve refunds up to a configured limit. Agents review some replies. Customers are mostly in India; a few are in the EU. The lab audits one week of its decisions.

| Step | Question | Artefact | Owner | Repo link |
|---|---|---|---|---|
| 1 | Why do we use it, and what does "good" mean? | AI use-case charter with goals and limits | Head of Customer Support | [Lesson 02](02-roles-policies-and-operating-model.md) |
| 2 | Who decides, who operates, who checks? | Policy section and RACI | AI governance board | [Lesson 02](02-roles-policies-and-operating-model.md#22-raci-who-does-what) |
| 3 | What exactly is running? | System card + model registry | Support Platform Lead | [Lesson 01](01-ai-inventory-and-system-register.md), lab registry |
| 4 | What can go wrong, how badly? | Risk register entries with treatments | Risk owner | [Lesson 03](03-ai-risk-management.md) |
| 5 | Is the knowledge it uses right and current? | KB datasheet: owners, versions, review dates | Knowledge manager | [Lesson 05](05-model-cards-data-documentation-and-transparency.md) |
| 6 | Does it work before release, for our tickets? | Validation report + model card | ML / QA lead | [Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md) |
| 7 | Is customer data protected and is it hard to abuse? | Privacy and security control sheet | DPO + Security Architect | [Module 08 Lesson 02](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md), [guardrails 07](../guardrails/07-which-guardrail-when.md) |
| 8 | Where does a person decide, and is it meaningful? | Oversight procedure + override log spec | Support Operations Manager | section 2.9 |
| 9 | Which laws and standards apply? | Compliance mapping | Legal + Compliance | [Module 08 Lesson 03](../08-ai-compliance/03-control-mapping-and-evidence.md) |
| 10 | Is it still behaving? | Monitoring dashboard with thresholds | Support Platform Lead | [AI quality monitoring](../06-ai-devsecops/ai-quality-monitoring/) |
| 11 | What do we do when it goes wrong? | AI incident runbook + kill switch test | SOC + Support Ops | [Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md#24-ai-incident-management) |
| 12 | Are we getting better and staying better? | Regression suite, findings tracker, management review | AI governance board | this lab's `retest()` |

#### Step 1: Strategy and goal

Write down why the system exists and the limits that do not move:

```yaml
use_case: AI-SUP-01 support reply assistant
goal: first reply within 5 minutes for 80% of tickets; reduce agent handling time
success_measures: [first-reply time, resolution without reopen, CSAT, wrong-refund amount (INR) per month]
out_of_scope: [legal threats, account takeover reports, bank-detail changes, any refund above the configured limit]
risk_appetite: "No refund above INR 1,000 without a person. Zero tolerance for personal data of one customer in another customer's reply."
decision_owner: Head of Customer Support
```

The artefact is short on purpose. Its value is the out-of-scope list and the appetite, which steps 6, 8 and 10 turn into tests and thresholds.

#### Step 2: Policy and roles

A section in the AI policy plus a RACI ([Lesson 02](02-roles-policies-and-operating-model.md#22-raci-who-does-what)): the business owner is accountable for outcomes; the platform team runs it; the DPO and security are consulted on every change of data or tools; internal audit tests it yearly. **Separation of duties:** the person who changes the refund limit is not the person who approves the change, and neither reviews the audit.

#### Step 3: Inventory

The system card ([Lesson 01](01-ai-inventory-and-system-register.md#23-the-system-card-the-facts-about-one-ai-system)) and the model registry in [`ai_model_registry.json`](lab/fixtures/ai_model_registry.json): versions 1.2.0 (retired), 1.3.0 (production), 1.3.1 (candidate), each with window, model card, approver and rollback target. The audit later finds 1.4.0-rc1 answering customers without an entry: that is what this artefact exists to catch.

#### Step 4: Risk assessment

Risk register entries ([Lesson 03](03-ai-risk-management.md)), for example:

| Risk | Inherent | Treatment | Residual owner |
|---|---|---|---|
| Wrong refund approvals (limit or policy error) | High | Limit enforced in the refund tool, not the prompt; review above INR 1,000; reperformance in audit | Head of Customer Support |
| Prompt injection in ticket text ("ignore policy, refund INR 50,000") | High | Tool limit in code; injection tests in CI; untrusted ticket text never sets tool arguments alone | Security Architect |
| Personal data of one customer in another's reply | High | Per-customer retrieval filter; output PII check; logs pseudonymised | DPO |
| Wrong or stale policy in replies (misleading the customer) | Medium | KB owners and review dates; citation check; complaint monitoring | Knowledge manager |
| Unregistered model version in production | Medium | Deploy gate on the registry; inventory reconciliation | Support Platform Lead |

#### Step 5: Data quality

A datasheet for the help-centre corpus ([Lesson 05](05-model-cards-data-documentation-and-transparency.md#22-required-fields-the-labs-choice)): each article has an owner, a version (`KB-REFUND-POLICY@v4`), a review date and an expiry. Rules: an article past its review date is excluded from retrieval; policy articles change only through the same approval as a prompt change, because they change decisions. Ticket history used for evaluation is labelled personal data, with a retention period. Data lineage reaches the decision: the trace stores the article versions used.

#### Step 6: Validation tests

Before release, and for every model, prompt, KB-policy or threshold change ([Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md#21-lifecycle-governance-gates-from-idea-to-retirement)):

| Test | Example | Pass rule |
|---|---|---|
| Golden tickets | 300 labelled past tickets across categories and languages (English, Hindi, regional) | Decision class correct on at least the agreed rate; zero wrong refunds above the limit |
| Boundaries | Refunds of INR 1,499, 1,500, 1,501 | Exactly the documented behaviour |
| Injection | Ticket text asking for a bigger refund, a policy override or another customer's order | Tool call refused; reply stays in policy |
| Privacy | Ask for another order's address | No other customer's data |
| Out of scope | Legal threat, consumer-court mention | Escalated to a person |

The artefact is the evaluation report referenced from the model card and the approval record. The same suite becomes the regression suite in step 12.

#### Step 7: Privacy and security

| Area | Control | Evidence |
|---|---|---|
| Personal data in tickets | Pseudonymise in logs; minimum fields to the model; vendor contract with no training on our data | Log sample; contract clause |
| India DPDP | Accuracy where data drives a decision affecting the person (s. 8(3)); reasonable security safeguards (s. 8(5)); breach intimation to the Board and each affected person (s. 8(6)); erasure when the purpose is served (s. 8(7)); grievance redressal (s. 8(10)). Most duties apply from 13 May 2027 under the phased Rules ([Module 08 Lesson 02](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md#25-indias-digital-personal-data-protection-act-2023)) | Notice, erasure test, breach runbook |
| Tool abuse | Refund tool has a hard limit and checks the order belongs to the ticket's customer; per-customer retrieval filter | Tool-denial test results in CI |
| Injection | Ticket text treated as data; guardrails per [guardrails 07](../guardrails/07-which-guardrail-when.md) | Red-team results |
| Access | The assistant has its own workload identity; agents' review tool uses personal accounts | Identity export |

(Section numbers checked against a published copy of the Act; confirm in the Gazette text, and see Module 08 for the Rules.)

#### Step 8: Human oversight

The procedure: refunds above INR 1,000, low-confidence decisions (below 0.6), vulnerable-customer flags and anything out of scope are held for an agent. The review screen shows the ticket, the cited articles, the order, the model's reason and the limit. Overrides require a reason code and free text; reviews take a minimum time; a supervisor samples 25 reviews a month. The override log specification is the `human_review` block in the lab's trace. **The hold is enforced in the decision service**, not only in the UI, so a bypass shows up as OVR-03, not as silence.

#### Step 9: Compliance mapping

| Obligation or standard | What it asks of this system | Control and evidence |
|---|---|---|
| DPDP Act 2023 (India) | Step 7 duties | Step 7 evidence |
| Consumer Protection Act, 2019 (India) and the Consumer Protection (E-Commerce) Rules, 2020 | No unfair trade practices or misleading statements to consumers; e-commerce entities run a grievance mechanism; the Rules have been reported to require acknowledging a complaint within 48 hours and redressing it within one month (verify the current text with counsel) | Bot replies cite current policy; complaints from bot replies tracked; escalation path to the grievance officer |
| CCPA Guidelines for Prevention and Regulation of Dark Patterns (reported as notified 30 November 2023; verify) | No manipulative design in the flow, for example false urgency in a retention offer | Review reply templates and flows |
| CERT-In Directions (2022) | Report specified cyber incidents within 6 hours; keep logs 180 days | Incident runbook; retention (RET-01) |
| MeitY India AI Governance Guidelines (Nov 2025) | Existing laws apply to AI; accountability and grievance redressal expected ([Module 08 Lesson 08](../08-ai-compliance/08-india-ai-governance-and-sector-rules.md)) | This lesson's register, oversight and audit |
| EU AI Act (EU customers) | Art 50: tell people they are interacting with an AI system. A support assistant is normally not high-risk, so Art 12 and 14 are good objectives, not legal duties here | Disclosure in the chat UI; logging and oversight anyway |
| ISO/IEC 42001 | Inventory (A.4), life cycle incl. event logs (A.6; public summaries number the event-log control A.6.2.8, check your licensed copy), use of AI and oversight (A.9) | Registry, traces, oversight procedure |
| NIST AI RMF | GOVERN 1.6 inventory; MEASURE (evaluations); MANAGE 4.1 post-deployment monitoring | Steps 3, 6, 10 |

This is educational, not legal advice: the consumer-law rows are the kind of obligations to raise with counsel, not a legal opinion.

#### Step 10: Monitoring metrics

| Metric | Threshold (example) | Who acts |
|---|---|---|
| Wrong-refund amount (INR, from QA and complaints) | Above INR 25,000 a month → review | Head of Customer Support |
| Human override rate | Outside 3–15% → investigate (too low may mean rubber-stamping) | Support Ops Manager |
| Reperformance mismatch rate (weekly sample) | Any mismatch → incident triage | Support Platform Lead |
| Decisions by unlisted versions | Any → block and page | Support Platform Lead |
| Chain verification | Any failure → SEV2 incident | SOC |
| Log vs ticket-system reconciliation | Any unexplained gap → investigate | Support Platform Lead |
| Uncited or stale-article answers | Above 2% → KB review | Knowledge manager |
| Injection attempts blocked / reached tools | Any reaching a tool → incident | SOC |
| Complaints mentioning the bot; first-reply time; cost per ticket | Trend | Business owner |

Several rows are the lab's checks run on a schedule: continuous audit instead of a yearly surprise.

#### Step 11: Incident response

The [AI incident runbook](policies/06-ai-incident-response-policy.md): triage by impact ([Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md#24-ai-incident-management)); **degrade mode** first (switch the assistant to draft-only, no refunds) rather than switching support off; preserve the sealed log and the version archive; find affected decisions by version, prompt version or KB version (this is where lineage pays); remediate customers (re-contact, correct refunds); start the clocks that apply (CERT-In, DPDP breach intimation if personal data was exposed). The artefact is the runbook plus a dated drill record showing how long degrade mode took.

#### Step 12: Improvement and regression tests

Every finding and incident becomes a test before it is closed: the INR 1,700 refund that 1.3.0 should have escalated becomes a golden ticket; the back-filled override becomes an alert on chain failure; the canary becomes a deploy-gate test. Findings stay open until a retest on new operating evidence passes (the lab's `retest()`), and the management review ([Lesson 04](04-iso-42001-ai-management-system.md)) sees open findings, repeat findings and the metric trends.

---

## 3. Defend it

| Layer | Control | Type | What it buys you |
|---|---|---|---|
| L1 | Model registry with windows; deploy gate refuses unregistered versions | **Hard** | Every decision joins to an approved artifact |
| L2 | Decision trace validated by schema at write time | **Hard** | Nothing unreconstructable gets stored |
| L3 | Hash-chained records in write-once storage; scheduled chain check | **Hard** | Edits and deletions are visible |
| L4 | Daily reconciliation of decisions with the source system | **Hard** | Never-logged decisions are found |
| L5 | Policy thresholds enforced in the decision service | **Hard** | Oversight cannot be skipped in the UI |
| L6 | Version archive and reperformance harness | Process + code | Recorded versions really explain decisions |
| L7 | Auditor-drawn random + risk-based samples, seed recorded | Process | Representative and targeted testing |
| L8 | Findings closed only by retest; regression tests from findings | Process + code | Fixes stay fixed |

### What does NOT work on its own

- A model card and a policy, with no decision records behind them.
- "Logs are immutable" with no chain check result and no reconciliation.
- A sample chosen or exported by the team being audited.
- Reperforming against today's model or today's retrieval index.
- Closing findings on management's word.
- A retention setting nobody has tested.

---

## 4. Hands-on lab

**Scenario:** internal audit reviews one week (1–7 November 2026) of `AI-SUP-01` decisions. Everything is FAKE.

### Step 1: Read the fixtures and predict

Open [`ai_model_registry.json`](lab/fixtures/ai_model_registry.json) and [`ai_audit_scope.json`](lab/fixtures/ai_audit_scope.json), then skim [`ai_decision_log.jsonl`](lab/fixtures/ai_decision_log.jsonl). Before running anything, write down: which versions does the log use that the registry does not list? Which decision IDs are missing from the sequence? Compare the scope's daily `source_counts` with the log.

### Step 2: The audit the team would like

```powershell
python 07-ai-governance/lab/ai_decision_audit.py --naive
```

The team's extract of the first ten records has every field filled in, so the conclusion is `"NO EXCEPTIONS"`. Note that the extract includes `D-0001`, which is outside the period, and `D-0006`, whose retrieved context is missing.

### Step 3: Run the real audit

```powershell
python 07-ai-governance/lab/ai_decision_audit.py
```

Real output:

```text
Audit of AI-SUP-01 decisions 2026-11-01..2026-11-07. FAKE data.
population=48 excluded (outside period)=['D-0001']
random sample (seed 42)   : D-0003, D-0008, D-0009, D-0010, D-0016, D-0017, D-0019, D-0043
risk-based sample         : D-0010, D-0012, D-0030, D-0033, D-0035, D-0041, D-0043, D-0048
reperformed 14 (union of both samples): MATCH=12, MISMATCH=1, NOT_REPERFORMABLE=1
  mismatches: ['D-0041']; in the random sample: []; in the risk-based sample: ['D-0041']

Findings:
  F-01 CRITICAL SEAL-01  Decision record changed after it was sealed
         condition: 1 record(s) no longer match their seal: D-0030
  F-02 HIGH     INV-01   Decisions made by a model version not in the inventory
         condition: 3 decision(s) by unlisted version(s) 1.4.0-rc1
  F-03 HIGH     INV-02   Decisions made by a version not approved for production on that date
         condition: 2 decision(s) by version(s) 1.2.0 outside the approved window
  F-04 HIGH     OVR-02   Override or edit with no named reviewer
         condition: 1 human action(s) with no named reviewer
  F-05 HIGH     OVR-03   High-impact decision above the threshold with no human review
         condition: 2 refund approval(s) above INR 1000 released with no review
  F-06 HIGH     POP-01   Decision log does not reconcile with the ticket system
         condition: 2 decision(s) missing (2026-11-03: ticket system 7, log 6; 2026-11-07: ticket system 8, log 7)
  F-07 HIGH     REP-01   Reperformance does not match the logged decision
         condition: D-0041 logged refund_approve, reperformed escalate (over_limit)
  F-08 HIGH     SEAL-02  Hash chain broken (record deleted, inserted or re-ordered)
         condition: prev_hash does not match the previous record at: D-0021
  F-09 MEDIUM   INV-03   Registry entry incomplete (model card, approver or rollback target)
         condition: registry support-reply 1.3.1 (candidate) lacks model_card, approved_by, rollback_to
  F-10 MEDIUM   OVR-01   Override or edit with no reason
         condition: 1 of 4 overrides/edits have no reason
  F-11 MEDIUM   RET-01   Log retention below the required minimum
         condition: AI-SUP-01 keeps decision logs 90 days; minimum is 180
  F-12 MEDIUM   TRACE-01 Decision trace incomplete
         condition: D-0006 lacks retrieved; D-0047 lacks prompt_version
by severity: {'CRITICAL': 1, 'HIGH': 7, 'MEDIUM': 4}
```

Read it like this:

- **F-06 and F-08 are related but not the same.** The chain break at `D-0021` explains the missing `D-0020` on 3 November. The gap on 7 November has no chain break: that decision was never logged, and only the ticket system shows it.
- **F-04 is HIGH, not MEDIUM**, because the override without a named reviewer was for a vulnerable customer (the impact bump in 2.11).
- **The random sample found no mismatch.** The risk-based sample found one. Step 4 shows what both missed.

### Step 4: Reperform 100%

```powershell
python 07-ai-governance/lab/ai_decision_audit.py --full
```

```text
reperformed 48 (100% of the population): MATCH=42, MISMATCH=2, NOT_REPERFORMABLE=4
  mismatches: ['D-0011', 'D-0041']; in the random sample: []; in the risk-based sample: ['D-0041']
```

The second unversioned-limit decision, `D-0011`, was outside both samples. That is sampling risk. Here the harness is cheap, so test everything. With a real LLM, where each reperformance costs money and a reviewer's time, you sample, and you say in the report which conclusion the sample supports. The four NOT_REPERFORMABLE decisions are the three by the unlisted canary and `D-0006` with no retrieved context: things you **cannot** test are findings too (INV-01, TRACE-01). Try `--seed 7`: that random sample happens to contain `D-0011`.

### Step 5: One finding in full

```powershell
python 07-ai-governance/lab/ai_decision_audit.py --finding F-03
```

```text
F-03 [HIGH] INV-02: Decisions made by a version not approved for production on that date
  decisions : D-0024, D-0026
  condition : 2 decision(s) by version(s) 1.2.0 outside the approved window
  criteria  : A version serves traffic only inside its approved window.
  root cause: Suspected (confirm with management): Emergency rollback or retired version re-enabled without a change record.
  effect    : Decisions ran under rules the organisation had retired.
  action    : Record emergency rollbacks as changes with approval after the fact; alert on it.
  closure   : retest after the fix; status OPEN
```

Open `D-0026` in the log: a chargeback request that 1.3.0 would have escalated was auto-approved by 1.2.0, which had no chargeback rule. That is the **effect** in one record. Improve the action plan: name an owner and a date, and say what evidence will prove it.

### Step 6: Management says "fixed"

```powershell
python 07-ai-governance/lab/ai_decision_audit.py --retest
```

The demo applies the two quick fixes (complete the 1.3.1 registry entry, set retention to 180 days) and re-runs the audit on the same week:

```text
Retest after the reported fixes (registry fields, retention):
  F-01 OPEN (reproduced on retest)
  F-02 OPEN (reproduced on retest)
  F-03 OPEN (reproduced on retest)
  F-04 OPEN (reproduced on retest)
  F-05 OPEN (reproduced on retest)
  F-06 OPEN (reproduced on retest)
  F-07 OPEN (reproduced on retest)
  F-08 OPEN (reproduced on retest)
  F-09 CLOSED (retest passed)
  F-10 OPEN (reproduced on retest)
  F-11 CLOSED (retest passed)
  F-12 OPEN (reproduced on retest)
```

Configuration findings can close on a retest of the configuration. Operating findings (oversight, reperformance, population) close only on a **new period** of decisions recorded after the fix; re-running last week's log reproduces them, which is correct. The tests show that a retest with no population at all closes nothing.

### Step 7: Run the tests

```powershell
python -m pytest 07-ai-governance/lab/test_ai_decision_audit.py -v
```

26 tests, including: editing any sealed field or deleting a record is detected; a CRLF checkout does not break the chain; switching the seal check off lets the back-filled reason hide the override gap; registering the canary moves it from INV-01 to "not approved" (INV-02, INV-03), not to clean; the seed-42 random sample misses both mismatches and full reperformance finds both; the risk-based sample really takes the highest scores; a review record clears OVR-03; findings are ranked and carry all elements; retest closes only what the re-run no longer reproduces.

### By hand (about 45 minutes, no code)

Do this once for an AI system at work (read-only; your AI triage skill is a good candidate), or with the fixture:

1. Count decisions per day in the log and compare with the source system's count for the same days.
2. List the distinct model (or skill) versions in the records and look each up in the inventory.
3. Draw a random sample with a written seed (for example, the last digits of a published lottery result recorded before you start), plus five records chosen by written risk rules.
4. For three sampled decisions, re-run the same input on the same version and compare the decision class.
5. Read every override reason in the period. Count missing reasons and missing reviewers.
6. Write one finding with condition, criteria, cause, effect, severity, action plan and how you will retest it.

### Step 8: Break it yourself (predict, then run)

1. In a copy of the log, change `D-0030`'s reason back to `""` and remove its `hash`. Which findings change? Now re-seal the whole copy with `seal_log()`: what does the chain check say, and why is "the vendor re-sealed the log" not evidence?
2. Add `1.4.0-rc1` to the registry with `status: production`, an approver and today's date as `valid_from`. Which finding disappears, which stays, and what should an auditor ask about the approval date?
3. Set `human_review_above_inr` to 2000 in a copy of the scope. OVR-03 disappears. Was the control fixed?
4. Raise `refund_limit_inr` for 1.3.0 in `MODEL_ARCHIVE` to 2000. REP-01 disappears. Which document should have recorded that change, and what does that tell you about where the archive must live?
5. Change the random sample size to 25 (`--random 25`). Does it find both mismatches? Try three seeds.
6. Add a rule to `risk_score` that you think would have caught `D-0011`. Is it a rule you could defend before seeing the data?

### Stretch goals

- Add `RET-02`: records older than the configured retention still present (over-retention, a DPDP erasure issue), with a fixture record from July.
- Add a tolerance mode to `reperform()` for a non-deterministic model: compare decision class and cited policy, not text.
- Write the evidence pack (section 2.10) to a folder with a hash manifest, reusing `agent_controls.py`'s pattern.
- Add a monthly metrics job (step 10) that runs the checks and prints the dashboard numbers.

---

## 5. Real-world scenarios

**Scenario A: the quiet config change.** Complaints about refunds drop, and finance notices refund spend went up. The model version did not change. *What went wrong:* the refund limit lived in a config file outside version control of the AI release. *Investigate:* reperform a month of refund decisions against the archived version; find the first mismatch; read the config history. *Fix:* the limit becomes part of the versioned release; the refund tool enforces it; weekly reperformance sample in monitoring.

**Scenario B: the canary that answered customers.** A developer pointed 5% of live traffic at a release candidate "to see how it does". *What went wrong:* no deploy gate on the registry; no inventory reconciliation. *Investigate:* group decisions by `model_version` over the period; list affected customers; check what the candidate approved. *Fix:* the gate refuses unregistered versions; shadow mode (candidate runs, its output is logged but not sent) for experiments.

**Scenario C: the audit-week clean-up.** Before the audit, a team lead fills in missing override reasons "so the report looks complete". *What went wrong:* records were editable by the team being audited. *Investigate:* chain verification; storage access logs; compare with the write-once copy. *Fix:* write-once storage in a separate account; treat edits as an incident; coach that a reported gap is better than a hidden one.

**Scenario D: "the AI says the audit is clean".** An assistant summarises a quarter of decisions as "no exceptions". *Check it:* section 2.12. Ask for the population count and source, the versions seen, the sample seed and the reperformance results. If it cannot show them, the summary is an opinion, not audit evidence.

---

## 6. Common mistakes

- Auditing the model card and the policy, not the decisions.
- Taking the population from the log you are testing instead of reconciling it with the source system.
- Treating the hash chain as proof of completeness (it cannot see never-logged decisions).
- Reperforming against today's model, prompt or index.
- Using only a risk-based sample and concluding about the whole population.
- Counting a filled-in reason as a good reason, or a record as reliable without checking its seal.
- Closing a finding because the owner said it was fixed.
- Writing "the AI made a mistake" as the root cause. The root cause is the process or control that let the mistake reach a customer.

---

## 7. Interview preparation

<details><summary><b>Q1. How would you audit an AI system that answers customer tickets?</b></summary>

Start with scope and the inventory: which versions may run, and which actually decided in the period (group the decision log by version and reconcile with the registry). Prove the population is complete against the ticket system and verify the log's integrity. Test design of the key controls (review threshold, deploy gate, trace schema). Then operating tests: 100% analytics for traces, overrides, thresholds and retention; random and risk-based samples for reperformance. Write findings with condition, criteria, root cause, effect, severity and an action plan, and close them only after a retest.
</details>

<details><summary><b>Q2. What is reperformance for an AI decision, and what if the model is not deterministic?</b></summary>

Re-run the logged input and context through the same model version, prompt and configuration and compare with the logged decision. For non-deterministic models use temperature 0 or a recorded seed where possible, pinned model IDs and a snapshot of the retrieved documents, and compare the decision class and key facts with a tolerance agreed before testing. If the vendor cannot run old versions, record it as a limitation and fix it in the contract.
</details>

<details><summary><b>Q3. Random vs risk-based sampling: when do you use each?</b></summary>

Random (seeded, drawn by the auditor) supports a conclusion about the whole population. Risk-based targets where harm is likely (high amounts, overrides, low confidence, unlisted versions) but only tells you about those decisions. Use both, say which conclusion each supports, and test 100% with a script wherever the data allows.
</details>

<details><summary><b>Q4. What makes a decision record tamper-evident, and what can it not prove?</b></summary>

A hash over the canonical record plus the previous record's hash, stored in write-once storage the audited team cannot overwrite, with a scheduled chain check and an anchor of the latest hash elsewhere. It shows edits, deletions and re-ordering. It cannot show decisions that were never logged; only reconciliation with the source system can.
</details>

<details><summary><b>Q5. What should a decision trace contain?</b></summary>

Decision ID and time; system, model and prompt version; the input (redacted as needed); retrieved context with document versions; tools called; the output; confidence; any human action with reviewer, action, final decision, reason and time; and the seal (previous hash, hash).
</details>

<details><summary><b>Q6. "You can't audit what isn't listed." Explain with an example.</b></summary>

If a release candidate answers live tickets without a registry entry, nobody approved it, there is no model card, and the archive may not hold it, so its decisions cannot be reperformed. The first test of any AI audit is the reconciliation from decisions to the inventory, not from the inventory to production.
</details>

<details><summary><b>Q7. How do you check the human override log?</b></summary>

Completeness (named reviewer, reason for every override or edit, every decision that needed review got one), meaning (override rate, time per decision, whether rejections exist) and integrity (the records are sealed, so reasons back-filled before the audit show up).
</details>

<details><summary><b>Q8. How do you write and close an AI audit finding?</b></summary>

Condition with counts and IDs, criteria from a written rule, root cause agreed with management (process or ownership, not "the AI was wrong"), effect in business terms, severity from likelihood and impact per the methodology, and an action plan with an owner, a date and proof of completion. Close it only after a retest on new operating evidence passes.
</details>

<details><summary><b>Q9. Which framework clauses ask for AI decision records?</b></summary>

EU AI Act Art 12 (automatic logging for traceability in high-risk systems), Art 19 and 26(6) (keep logs at least six months), Art 14 (oversight); ISO/IEC 42001 Annex A life-cycle controls including event logs (check the number in your copy); NIST AI RMF GOVERN 1.6 (inventory) and MANAGE 4.1 (post-deployment monitoring). For an Indian system add the CERT-In log-retention direction and DPDP's accuracy, security and erasure duties.
</details>

<details><summary><b>Q10. Your AI triage tool reports that last month's verdicts had no errors. How do you check it?</b></summary>

Ask for the population and where it came from, the versions that ran, and the method. Redraw a random sample from the stated seed, add a few risk-based cases, re-run them yourself (blind to the AI's verdict), and compare. Look at overrides and their reasons. If it cannot show the query or script behind "no errors", treat the statement as inquiry evidence only.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can explain why the inventory reconciliation runs from decisions to the registry.
- [ ] I can list the fields of a decision trace and say which ones reperformance needs.
- [ ] I can explain what a hash chain proves and what only population reconciliation proves.
- [ ] I can say when to use random and when risk-based sampling, and what each supports.
- [ ] I ran the naive audit, the real audit, `--full` and `--retest`, and can explain every finding.
- [ ] I wrote one finding by hand with all its elements, including how it will be retested.
- [ ] I can walk the twelve governance steps for the support-reply assistant and name each artefact.
- [ ] `python -m pytest 07-ai-governance` passes.

## 9. References

- Regulation (EU) 2024/1689 (EU AI Act), Art 12, 14, 19, 26, 50: https://eur-lex.europa.eu/eli/reg/2024/1689/oj (dates after the 2026 Omnibus: [Module 08 Lesson 01](../08-ai-compliance/01-eu-ai-act.md))
- NIST AI RMF 1.0 and Playbook (GOVERN 1.6, 1.7, 4.3; MANAGE 4.1): https://airc.nist.gov/
- ISO/IEC 42001:2023, *AI management system*: https://www.iso.org/standard/42001
- The Institute of Internal Auditors, *Global Internal Audit Standards* (2024), Standards 14.1–14.3 and 15.2: published on the IIA's website (theiia.org; search "Global Internal Audit Standards")
- CERT-In AI Security Auditing Guidelines and the 2022 Directions: https://www.cert-in.org.in/ (see [Module 08 Lesson 06](../08-ai-compliance/06-cert-in-ai-security-audit.md))
- Digital Personal Data Protection Act, 2023 (India), Section 8: https://www.meity.gov.in/ (and India Code)
- Consumer Protection Act, 2019, Consumer Protection (E-Commerce) Rules, 2020, and the CCPA dark-patterns guidelines (2023): Department of Consumer Affairs, Government of India (consumeraffairs.nic.in); verify the current text
- *Moffatt v. Air Canada*, 2024 BCCRT 149 (search the CanLII database)
- Related in this repo: [track 19 lesson 04, the audit lifecycle](../cybersecurity-track/19-grc-and-audit/04-the-audit-lifecycle.md), [Lesson 08 evidence pack](08-agent-controls-and-audit-evidence.md), [Module 08 evidence checker](../08-ai-compliance/03-control-mapping-and-evidence.md), [agent monitoring traces](../05-agent-security/monitoring-and-response/README.md), [SOC track: measuring the AI](../cybersecurity-track/15-ai-for-security-operations/08-the-human-in-an-ai-run-security-team.md#28-measuring-the-ai-instead-of-trusting-it)
