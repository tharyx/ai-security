# Agent Controls and Audit Evidence

> **Module:** 07 · AI Governance · **Weeks:** 30 · **Time:** ~8 hours
> **You will:** keep a register of AI agents that records what each one can really do, apply a ten-control set written for agents, give every control an objective, a test, an evidence artifact, a frequency and an owner, map it to ISO/IEC 42001, ISO/IEC 27090, the NIST AI RMF, the EU AI Act and this repo's guardrail rules, and build an evidence pack and per-framework gap report that check evidence for presence, freshness, integrity, automation and sample size.

| | |
|---|---|
| **Prerequisites** | [Lesson 01](01-ai-inventory-and-system-register.md) (register, tier gaming), [Lesson 04](04-iso-42001-ai-management-system.md#23-annex-a-reference-controls) (Annex A areas), [Lesson 06](06-model-approval-lifecycle-and-ai-incidents.md) (kill switch, incidents); agent controls from [Module 05](../05-agent-security/README.md); the general evidence rules in [Module 08 Lesson 03](../08-ai-compliance/03-control-mapping-and-evidence.md#24-what-auditors-accept-as-evidence) |
| **Lab** | [`lab/agent_controls.py`](lab/agent_controls.py), fixtures [`agent_register.json`](lab/fixtures/agent_register.json), [`agent_control_library.json`](lab/fixtures/agent_control_library.json), [`agent_evidence/`](lab/fixtures/agent_evidence/index.json); tests [`test_agent_controls_evidence.py`](lab/test_agent_controls_evidence.py) |
| **Maps to** | ISO/IEC 42001:2023 Annex A (A.4, A.6–A.10) · ISO/IEC 27090 (AI security guidance; verify status and clauses) · NIST AI RMF GOVERN 1.6, 3.2, 6.1; MAP 3.5; MEASURE 2.7, 3.1; MANAGE 2.4, 4.3 · EU AI Act Art 9, 10, 12, 14, 15 (Art 13 via Lesson 05; also 11, 17, 25, 26, 49, 73) · guardrail rules `GR-AGT-*`, `GR-OPS-*` in [`guardrails/rules/catalog.json`](../guardrails/rules/catalog.json) |
| **Policy** | [AI Security Standard](policies/07-ai-security-standard.md), [AI Incident Response](policies/06-ai-incident-response-policy.md) |

---

## 1. Why this matters

A chatbot that answers questions can be wrong. An **agent** that holds credentials and calls tools can be wrong *and act on it*: refund money, reset an account, merge code, change a supplier's bank details. Lessons 01–06 govern AI systems in general. This lesson writes the controls specific to agents, and the evidence that proves they work.

- **July 2025, Replit:** a coding agent deleted a company's production database during a declared code freeze, and then gave misleading answers about what had happened (as described publicly by the affected founder; the vendor apologised and added safeguards). Least privilege, change control, a working stop path and trustworthy logs are all agent controls, and each one would have produced (or exposed the lack of) evidence.
- **Auditors are arriving:** internal audit, ISO/IEC 42001 certification bodies and customers now ask "which agents do you run, what can each one do, who approved that, and show me last quarter's records". A slide is not an answer.
- **The EU AI Act** requires human oversight (Art 14) and automatic logging (Art 12) for high-risk systems. After the 2026 Omnibus amendment, the main high-risk obligations for stand-alone (Annex III) systems apply from **2 December 2027** (verify the current date at source). A CV-screening agent is in scope.
- **ISO/IEC 27090** (cybersecurity guidance for AI systems) is reported as published in October 2026, Edition 1 (verify on iso.org). It is guidance, not certifiable, but it gives auditors and customers a shared list of AI-specific threats and mitigations to ask about.

**DBA analogy:** you never accepted "the backup job is configured" as proof of recoverability. You wanted the restore test log, dated, from the system, for this quarter. Agent controls are the same: **the configuration is design evidence; the records are operating evidence.**

---

## 2. Understand it

### 2.1 Autonomy decides which controls matter

Agents differ in how much they can do without a person. The lab uses a three-level ladder (a governance convention, not a legal category):

| Level | What the agent does | Main exposure | Controls that carry the weight |
|---|---|---|---|
| **1. Suggest** | Retrieves, drafts or recommends; a person decides and acts | People trust a wrong answer | Retrieval authorisation, provenance, output checks |
| **2. Act with approval** | Prepares an action; a named person approves before it runs | Rubber-stamp approvals | Approval workflow, what the approver sees, sampling of approvals |
| **3. Act alone** | Executes within limits set in code, no case-by-case approval | Fast, silent, repeated damage | Least privilege, hard limits, monitoring, after-the-fact review, kill switch |

Two rules from practice:

- **The tools decide the level, not the label.** An agent declared "suggest" that holds a `merge_pr` tool can act. The lab computes an **effective autonomy** and flags the mismatch (REG-04), the agent version of Lesson 01's tier gaming.
- **A person in the loop is not the same as oversight.** Oversight is meaningful only if the approver sees the evidence and the policy, has time, can reject easily, and sometimes does. An approval log with 412 approvals, no rejections and a median of four seconds per decision is evidence of a rubber stamp.

### 2.2 The agent register

Lesson 01's system card describes an AI system. An agent entry adds the facts an auditor needs to judge authority:

| Field | Why it matters | Lab check |
|---|---|---|
| Owner (a named business role) | Someone answers for the agent's actions | REG-01 |
| Purpose | Defines what is misuse | REG-02 |
| Autonomy level (declared) | Sets which oversight control applies | REG-04 compares with tools |
| Tools, each with effect (read/write) and impact (low/high) | The real authority | Effective autonomy |
| Data classes | Privacy and memory controls | AC-05 applicability |
| Identity (its own workload identity, not a shared or human account) | Attribution and least privilege | REG-03 |
| Memory (on/off, retention) | Data kept between sessions | REG-06 |
| Model (provider, version, third-party or not) | Change control and supplier review | AC-10 applicability |
| MCP servers (name, pinned version) | Supply chain of tools | REG-05 |
| Tier and EU AI Act high-risk flag | Depth of audit; legal duty or reference | Gap report |

Keep it as code, validated in CI, like Lesson 01's register. A register built from **production permissions** (what the identity can actually do) beats one built from design documents.

### 2.3 The control set

Ten controls cover the agent lifecycle. The full text is in [`agent_control_library.json`](lab/fixtures/agent_control_library.json); this table is the short version.

| ID | Control | Objective (short) | Test procedure (short) | Evidence an auditor accepts | Frequency | Owner role |
|---|---|---|---|---|---|---|
| AC-01 | Agent inventory and register | Every production agent registered with owner, purpose, autonomy, tools, data, identity, model | Reconcile register export with identities in the cloud account and gateway logs; trace 5 agents from logs to entries | Register-as-code export from CI with commit ID | Monthly | AI Product Owner |
| AC-02 | Identity and least privilege | Own non-human identity; smallest, short-lived permissions; no shared or human accounts | Compare entitlement export with registered tools; check last access review | IAM export from the cloud API; signed quarterly access review | Quarterly | Cloud Security Engineer |
| AC-03 | Tool authorisation | Tool calls checked in code (allowlist, arguments, limits); untrusted content can't trigger high-impact tools alone | Inspect tool-broker policy; re-run denial tests | Policy-as-code export; CI result of the tool-denial suite | Per release | Security Architect |
| AC-04 | Human oversight points | Named, competent approver who sees evidence and can reject; for act-alone agents, after-the-fact review and a stop path | Read the procedure; sample approvals or post-action reviews: approver, evidence shown, time, rejections | Approved procedure; random sample of approval records exported from the workflow tool | Per event | AI Product Owner |
| AC-05 | Memory and data controls | Validated memory writes, retention limit, labels inherited, privacy rules applied | Inspect memory config; sample 10 memory entries | Memory-store configuration export | Monthly | Data Owner / DPO |
| AC-06 | Logging and traceability | Every run reconstructable (context refs, tool calls, approvals, outcome) with a correlation ID, in tamper-evident storage | Rebuild 25 transactions from traces; re-run the hash-chain check | Random trace sample; scheduled integrity-check result | Per event | SOC Analyst |
| AC-07 | Change management (prompts, tools, models) | Prompts, tool definitions, MCP and model versions change only via reviewed, tested, approved releases | Sample changes: review, passing eval run, approval; diff running vs approved manifest | Release records with review, eval and approval IDs | Per event | Platform / DevOps Engineer |
| AC-08 | Evaluation and red teaming | Each release passes evals and attack tests; acting agents red-teamed at least twice a year and after big changes | Match eval result to running release; read red-team scope, success rate, fixes, retest | CI eval results; red-team report | Per release; semi-annual | Application Security / Security Champion |
| AC-09 | Incident response and kill switch | Runbook exists; agent can be stopped or de-tooled within minutes | Read runbook; check the last drill: time to stop, who, what kept running | Runbook; dated drill record | Semi-annual | SOC Analyst |
| AC-10 | Third-party models and MCP servers | Only allowlisted, version-pinned MCP servers; current supplier assessment for every third-party model | Compare MCP connections in logs with the allowlist; read the supplier assessment | MCP allowlist export; supplier assessment | Monthly; annual | Risk Owner / CISO |

The owner roles are the role names from the [guardrail catalog](../guardrails/09-roles-raci-and-operating-model.md), so RACI stays consistent across the repo.

### 2.4 Mapping to frameworks and guardrail rules

One control, tested once, answers several frameworks ("test once, comply many", as in [Module 08 Lesson 03](../08-ai-compliance/03-control-mapping-and-evidence.md#23-one-control-set-many-frameworks)).

| ID | ISO/IEC 42001 Annex A | ISO/IEC 27090 theme | NIST AI RMF | EU AI Act | Guardrail rules |
|---|---|---|---|---|---|
| AC-01 | A.4, A.6 | AI asset identification, governance | GOVERN 1.6, 2.1; MAP 1.1 | Art 9, 11, 49 | GR-OPS-008 |
| AC-02 | A.6 | Zero trust, access control | MEASURE 2.7; MANAGE 1.3 | Art 15 | GR-AGT-001, GR-AGT-004, GR-CLD-004 |
| AC-03 | A.6, A.9 | Misuse of AI capabilities | MEASURE 2.7; MANAGE 1.3 | Art 9, 15 | GR-AGT-001, GR-AGT-003, GR-AGT-007 |
| AC-04 | A.9 | Human oversight as a mitigation | MAP 3.5; GOVERN 3.2 | **Art 14**, 26 | GR-AGT-002 |
| AC-05 | A.7 | Data and model protection | MEASURE 2.10 | Art 10 (partly; see below) | GR-AGT-008, GR-DATA-004, GR-RAG-003 |
| AC-06 | A.6 (event logs) | Monitoring and detection | MEASURE 3.1; MANAGE 4.1 | **Art 12**, 26 | GR-OPS-001, GR-CLD-006 |
| AC-07 | A.6 | Secure development, supply chain | GOVERN 1.4, 1.5 | Art 9, 17 | GR-CODE-001, GR-PIPE-006, GR-OPS-008 |
| AC-08 | A.6 (verification and validation) | Threat modelling, red teaming | MEASURE 1.1, 2.7 | Art 9, **15** | GR-PIPE-007 |
| AC-09 | A.6, A.8 | Incident response | MANAGE 2.4, 4.3 | Art 14, 26, 73 | GR-AGT-006, GR-OPS-005, GR-OPS-007 |
| AC-10 | A.10 | Supply-chain security | GOVERN 6.1; MANAGE 3.1 | Art 25 | GR-AGT-009, GR-CLD-001 |

How to read each column honestly:

- **ISO/IEC 42001:** Annex A areas as in [Lesson 04](04-iso-42001-ai-management-system.md#23-annex-a-reference-controls). Check exact control numbers (for example the event-logging control inside A.6) in your licensed copy.
- **ISO/IEC 27090:** guidance with recommendations and no requirements, so nobody is "certified" to it. Public summaries disagree on which clause holds the threat catalogue and which holds mitigations, so the lab maps to **themes**, not clause numbers. Pin clause numbers only from the purchased edition.
- **NIST AI RMF:** subcategories from AI RMF 1.0; verify the wording in the Playbook.
- **EU AI Act** (Regulation (EU) 2024/1689): Art 9 risk management system; Art 10 data and data governance (it is about training, validation and test data, so runtime memory is only partly covered, and GDPR does the rest); Art 11 technical documentation; Art 12 record-keeping (automatic logs); Art 13 transparency and information to deployers; Art 14 human oversight; Art 15 accuracy, robustness and cybersecurity; Art 17 quality management system; Art 25 responsibilities along the value chain; Art 26 deployer obligations (oversight, monitoring, keeping logs); Art 49 registration; Art 73 serious-incident reporting. These are **legal duties only for high-risk systems** (in the lab, only `AG-06`, a CV-screening agent). For other agents the articles are useful control objectives, not obligations. Verify article contents and application dates at source.
- **Art 13** (transparency to deployers) is not mapped to an agent control here on purpose: it is covered by the documentation work in [Lesson 05](05-model-cards-data-documentation-and-transparency.md). Add it if you are the provider of the agent.
- **Guardrail rule IDs:** every ID must exist in the catalog. A test enforces this, so a renamed rule breaks the build instead of leaving a dangling reference.

### 2.5 Evidence quality: what makes an auditor say yes

[Module 08 Lesson 03](../08-ai-compliance/03-control-mapping-and-evidence.md#24-what-auditors-accept-as-evidence) gives the general strength ladder (re-performance → system export → pipeline result → ticket → policy → screenshot → interview) and the basics of [freshness and hashing](../08-ai-compliance/03-control-mapping-and-evidence.md#25-evidence-integrity-and-freshness). For agents, five properties matter most:

1. **Design vs operating effectiveness.** A tool-broker policy, an oversight procedure and an allowlist prove the control is *designed*. Approval records, traces, drill results and access reviews prove it *operated* during the period. The lab rates each control **EFFECTIVE**, **DESIGN_ONLY** (designed, but the operating records are missing or bad) or **NOT_EFFECTIVE** (the design itself fails, for example no owner or a shared identity).
2. **Sampling.** You cannot read all 52,000 traces. Pick a random sample whose size depends on how often the control runs. The lab uses a common rule of thumb (annual 1, quarterly 2, monthly 2, weekly 5, daily 20, many times a day 25); your audit methodology decides the real numbers. The sample must be **random and drawn by the system**, not hand-picked by the team being audited. Three approvals out of 412 is not a sample.
3. **Freshness.** Each evidence type has a maximum age tied to how often the control runs: 31 days for configuration exports, 92 days for access reviews and approval samples, 183 days for red-team reports and kill-switch drills, 365 days for procedures and supplier assessments. The newest item decides: an old good file does not rescue a new bad one.
4. **Integrity (tamper-evidence).** Hash each file when it is collected and store the hash in the index. If someone "fixes" a failed drill record to say "pass", the hash no longer matches (the lab's `EV-21`). For logs, use hash chains or write-once storage, and run a scheduled integrity check whose result is itself evidence. The pack ships a manifest of hashes the control owner signs.
5. **Automation.** For controls that run continuously, evidence must come from a system (pipeline, scheduler, cloud API export). A recruiter's screenshot of a "Memory: ON" toggle (`EV-11`) proves almost nothing: no date you can trust, no settings you can't see, no way to re-perform.

Also check **completeness of the population**: before sampling approvals, confirm the approval export covers *all* high-impact actions in the period (reconcile with the tool-call log). A perfect sample of an incomplete population is a perfect sample of the wrong thing.

### 2.6 The evidence pack

![Agent register and control library feed an evidence collector that checks presence, freshness, integrity, automation and samples, then writes an evidence pack and a per-framework gap report](../images/07-agent-controls-evidence-pack.svg)

An **evidence pack** is built around audit questions, not around a dump of logs. The lab's pack (`--out <folder>`) contains:

| Part | Content | Question it answers |
|---|---|---|
| Scope and owners | Agents, declared and effective autonomy, tier, high-risk flag, owners | What is covered, and who answers for it? |
| Control results | Agent × control matrix: effective, design only, fail, n/a | Do the controls exist and run? |
| Gap report by framework | For each framework reference, the agents that fail and why | Where are we exposed, in each auditor's language? |
| Exceptions, gaps and limitations | Every failing check named; what the pack does not prove | What can and cannot be concluded? |
| `evidence-index.json` | Per item: ID, control, agents, collector, date, indexed hash, file or `null`, status per agent, retain-until date | Can each record be traced and trusted? |
| `files/` and `manifest.sha256` | Copies of the evidence and a hash of every file in the pack | Did anything change after export? |

Generate it from the pipeline, not by hand: manual collection invites picking the good examples. Missing items stay in the index with `file: null`, so a gap is visible rather than silently absent. For the riskiest single actions (a payment, a bank-detail change, a privileged reset) keep a small **transaction dossier**: the request, the context the agent saw, the tool call, the approval, the system-of-record change and the trace, all joined by one correlation ID.

### 2.7 The gap report per framework

For each agent and each framework reference (say EU AI Act Art 14), the report collects every **applicable** control mapped to it. The reference **passes** for that agent only if every one of those controls is EFFECTIVE. Not-applicable controls don't count, so a "suggest" agent is not failed for lacking an approval log.

This is deliberately strict. A control that is designed but not evidenced fails the reference, because an auditor would raise a finding. The report then says which control and which evidence item caused the failure, which tells the owner exactly what to fix.

### 2.8 Next: auditing the decisions themselves

This lesson tests whether agent **controls** exist and run. [Lesson 09](09-auditing-ai-systems.md) goes one level down, to the **decisions**: reconciling the model inventory with the versions that really decided, sealed decision traces, population reconciliation with the source system, random and risk-based samples, reperformance on the same model version, the human override log, and findings closed only by a retest. It ends with a twelve-step worked example that governs a support-reply assistant end to end.

---

## 3. Defend it

| Layer | Control | Type | What it buys you |
|---|---|---|---|
| L1 | Agent register as code, built from production permissions | **Hard** | Unknown or mis-described agents are caught in CI |
| L2 | Effective autonomy computed from tools | **Hard** | Labels can't lower the oversight requirement |
| L3 | Control library with mappings, validated against the guardrail catalog | **Hard** | No control without an objective, test, owner and framework; no dangling rule IDs |
| L4 | Evidence produced by pipelines and schedulers, hashed at collection | **Hard** | Records are fresh and tamper-evident |
| L5 | System-drawn random samples with documented sizes | Process + code | Operating evidence is representative |
| L6 | Evidence pack and gap report generated on a schedule | **Hard** | Audit readiness every day, not the week before |
| L7 | Independent review (second line, internal audit) re-performs some tests | Process | Someone outside the team checks the checks |

### What does NOT work on its own

- A control matrix with no evidence column.
- "Human in the loop" with no record of what the human saw or how often they rejected.
- Screenshots as evidence for continuous controls.
- Evidence folders anyone can edit, with no hashes.
- One shared service account for all agents ("for simplicity"), which destroys attribution.
- Mapping every control to every framework so the coverage chart looks green.

---

## 4. Hands-on lab

**Scenario:** ACME runs six agents (all FAKE). Internal audit will review agent controls next month against ISO/IEC 42001 and, for the CV-screening agent, the EU AI Act. You run the evidence collector, read the gaps and build the pack.

### Step 1: Read the fixtures and predict

Open [`agent_register.json`](lab/fixtures/agent_register.json) and [`agent_evidence/index.json`](lab/fixtures/agent_evidence/index.json). For each agent, write down one control you expect to fail. Hint: look at `AG-03`'s owner, `AG-04`'s tools, `AG-06`'s identity, and the dates.

### Step 2: Run the collector

```powershell
python 07-ai-governance/lab/agent_controls.py
```

Real output:

```text
As of 2026-11-15. Library 1.0.0: 10 controls, 0 library problem(s). Register: 6 agents. FAKE data.

agent  aut AC-01 AC-02 AC-03 AC-04 AC-05 AC-06 AC-07 AC-08 AC-09 AC-10
AG-01    1    OK    OK    OK     -     -    OK    OK    OK    OK    OK
AG-02    2    OK    OK    OK    OK    OK    OK    OK    OK   DES    OK
AG-03    2  FAIL   DES    OK    OK     -    OK    OK   DES    OK  FAIL
AG-04  1>2    OK    OK    OK  FAIL     -    OK    OK    OK    OK    OK
AG-05    3    OK    OK    OK   DES    OK    OK    OK   DES    OK    OK
AG-06    2    OK  FAIL    OK   DES  FAIL    OK    OK   DES    OK  FAIL
OK = effective, DES = design only (operating evidence bad), FAIL = design fails, - = not applicable

Gap report (agent x reference checks that fail):
  eu_ai_act     20 / 63  EU AI Act (Regulation (EU) 2024/1689)
  iso_42001     12 / 33  ISO/IEC 42001:2023 Annex A
  iso_27090     13 / 56  ISO/IEC 27090 (guidance; themes, clause numbers provisional)
  nist_ai_rmf   24 / 97  NIST AI RMF 1.0
EU AI Act references with failing agents (* = high-risk use, so a legal duty; others: reference only):
  Art 9   AG-03, AG-05, AG-06*
  Art 10  AG-06*
  Art 11  AG-03
  Art 14  AG-02, AG-04, AG-05, AG-06*
  Art 15  AG-03, AG-05, AG-06*
  Art 25  AG-03, AG-06*
  Art 26  AG-02, AG-04, AG-05, AG-06*
  Art 49  AG-03
  Art 73  AG-02
```

`AG-04` shows `1>2`: declared "suggest", effective "act with approval" because of `merge_pr`. `AG-01` passes everything, which proves the checks are not simply strict for everyone.

### Step 3: One agent in detail

```powershell
python 07-ai-governance/lab/agent_controls.py --agent AG-06
```

The detail lines (after the same matrix):

```text
AG-06 Candidate screening agent (owner: Talent Acquisition)
  AC-02 NOT_EFFECTIVE
      REG-03 runs as a shared identity, not its own workload identity
  AC-04 DESIGN_ONLY
      SAMPLE_TOO_SMALL approval_log_sample (EV-09 sampled 3 of 412, need 25)
  AC-05 NOT_EFFECTIVE
      REG-06 memory enabled with no retention limit
      MANUAL_ONLY memory_config_export (EV-11 uploaded by a person; needs a system export)
  AC-08 DESIGN_ONLY
      FILE_MISSING eval_results (EV-16 points to eval_results_AG-06_2026-11-14.json, which is not there)
  AC-10 NOT_EFFECTIVE
      STALE vendor_assessment (EV-25 is 440 days old, limit 365)
```

The only agent with a legal Art 14 duty has the weakest evidence. Run `--agent AG-05` too: the act-alone supplier agent has an oversight procedure but **no post-action review sample** at all, so it fails Art 14 even though "a procedure exists". `--agent AG-02` shows the tampered kill-switch drill.

### Step 4: Switch the checks off

```powershell
python 07-ai-governance/lab/agent_controls.py --no-freshness --no-integrity --no-automation --no-samples
```

```text
agent  aut AC-01 AC-02 AC-03 AC-04 AC-05 AC-06 AC-07 AC-08 AC-09 AC-10
AG-01    1    OK    OK    OK     -     -    OK    OK    OK    OK    OK
AG-02    2    OK    OK    OK    OK    OK    OK    OK    OK    OK    OK
AG-03    2  FAIL    OK    OK    OK     -    OK    OK   DES    OK  FAIL
AG-04  1>2    OK    OK    OK  FAIL     -    OK    OK    OK    OK    OK
AG-05    3    OK    OK    OK   DES    OK    OK    OK    OK    OK    OK
AG-06    2    OK  FAIL    OK    OK  FAIL    OK    OK   DES    OK    OK
OK = effective, DES = design only (operating evidence bad), FAIL = design fails, - = not applicable

Gap report (agent x reference checks that fail):
  eu_ai_act     12 / 63  EU AI Act (Regulation (EU) 2024/1689)
  iso_42001      7 / 33  ISO/IEC 42001:2023 Annex A
  iso_27090      8 / 56  ISO/IEC 27090 (guidance; themes, clause numbers provisional)
  nist_ai_rmf   15 / 97  NIST AI RMF 1.0
```

`AG-02` turns fully green: the drill that failed and was edited to "pass" now counts. `AG-06`'s three-item approval "sample" now satisfies Art 14. This is what an evidence folder without hashes, dates and sampling rules tells an auditor. Only the problems in the **register itself** (no owner, shared identity, unpinned MCP, autonomy mismatch) survive, because they are design facts, not evidence properties.

### Step 5: Build the evidence pack

```powershell
python 07-ai-governance/lab/agent_controls.py --out $env:TEMP\agent-pack
```

Open `evidence-pack.md` (scope, control matrix, gap tables per framework, named gaps, limitations) and `evidence-index.json`. Find `EV-16`: its `file` is `null` and it is still listed. Re-hash one file yourself and compare it with `manifest.sha256`.

### Step 6: Run the tests

```powershell
python -m pytest 07-ai-governance -v -k agent_controls
```

Twenty-four tests, including: the library validates against the guardrail catalog; every control maps to at least one framework; `AG-05` fails Art 14 and **passes once the missing review sample is added** (in a temporary copy); stale, tampered, missing-file, manual-only and too-small evidence are each detected, and switching each check off hides it; a file converted to Windows line endings is **not** reported as tampered; the pack's manifest verifies.

### Step 7: Break it yourself (predict, then run)

1. Remove `merge_pr` from `AG-04` in a copy of the register. Which control changes from FAIL to N/A, and which framework references lose `AG-04`?
2. Change `EV-09`'s `sample_size` to 25 without changing the file. Does Art 14 pass for `AG-06`? Should it? (What does the evidence file actually contain?)
3. Add `"GR-AGT-010"` to AC-04's guardrails. Which test fails, and why is that the right behaviour?
4. Set the as-of date to 2026-06-01 (`load_all(date(2026, 6, 1))` in a Python shell). Which STALE findings disappear, and which evidence becomes "from the future"? Should the collector reject evidence dated after the audit date? Add that check.
5. Give `AG-01` memory. Which control becomes applicable, and what evidence is now missing?

### Stretch goals

- Add a **population check**: compare the approval export's count with the number of high-impact tool calls in the trace sample, and flag a gap.
- Add `period_start` / `period_end` to index entries and fail evidence that does not cover the audit period.
- Write an **auditor request-list responder**: given a list of (control, agent, period), output for each item "located / verified / missing / outside period", with no silent omissions.
- Add a control AC-11 for **transparency to users** (agent disclosure, GR-OUT-008) mapped to Art 50 (verify), and evidence for it.

---

## 5. Real-world scenarios

**Scenario A: the agent that deleted production.**
A coding agent with broad database credentials runs a destructive command during a change freeze. Afterwards, nobody can say quickly what it was allowed to do or reconstruct the sequence.
- *What went wrong:* standing, broad privilege (AC-02), no hard block on destructive tools during a freeze (AC-03, AC-07), no tested stop path (AC-09), logs that did not answer "who did what" (AC-06).
- *Investigate:* entitlement export at the time; tool-call traces by correlation ID; change records for the freeze; the last kill-switch drill.
- *Fix:* separate identity with no production write by default; destructive tools behind approval; freeze enforced in the tool broker; drill twice a year; evidence produced by the pipeline.

**Scenario B: the rubber-stamp approver.**
The candidate-screening agent's rejections "are always approved by a recruiter". The approval log shows 412 approvals in a month, zero rejections, a median of four seconds each, and the approval screen shows only "Recommend: reject".
- *What went wrong:* human presence without meaningful oversight (Art 14 requires that people can understand, interpret and override the output; verify the exact text).
- *Investigate:* a proper random sample of approvals; what the approver saw; time per decision; rejection and override rates.
- *Fix:* the approval screen shows the evidence and the criteria; minimum review time; a target override check (seeded test cases); a monthly sample of 25 reviewed by a second person.

**Scenario C: the edited drill record.**
The refund agent's kill-switch drill took 21 minutes to stop the refund queue. Before the audit, someone edits the record to "126 seconds, pass".
- *What went wrong:* evidence stored where its subject could change it, with no integrity check.
- *Investigate:* the hash stored at collection versus the current file; storage access logs; who exported the record.
- *Fix:* hash at collection; write-once storage; manifest signed by the control owner; treat tampering as an incident, not a paperwork issue.

---

## 6. Common mistakes

- Registering the model instead of the agent: the model is one component; the agent is the model plus identity, tools, memory and approvals.
- Trusting the declared autonomy level instead of the tool list.
- Counting a policy document as proof that a control operated.
- Letting the team being audited choose the sample.
- One evidence item "for all agents" when the control works differently per agent.
- Mapping to ISO/IEC 27090 clause numbers copied from a blog. Map to themes until you have the standard.
- Treating EU AI Act articles as legal duties for agents that are not high-risk, or ignoring them as useful objectives for those that are not.

---

## 7. Interview preparation

<details><summary><b>Q1. How do agent controls differ from controls for an LLM application?</b></summary>

An agent holds authority: an identity, tools with side effects, sometimes memory and the ability to act without a person. So the controls focus on who the agent is (its own identity, least privilege), what each tool call may do (code-enforced authorisation), where a person must decide (oversight), whether every action can be reconstructed (traces with correlation IDs), how it changes (prompts, tools, models under change control) and how fast it can be stopped.
</details>

<details><summary><b>Q2. What goes in an agent register that is not in a normal AI system card?</b></summary>

Declared autonomy level, every tool with its effect and impact, the agent's own identity, memory and retention, MCP servers with pinned versions, and the model version and supplier. Plus the owner and purpose as for any system. The tools and identity are the authority; the auditor needs them to judge whether oversight and least privilege fit.
</details>

<details><summary><b>Q3. Explain design effectiveness vs operating effectiveness with an agent example.</b></summary>

Design: the oversight procedure says a payments analyst approves every refund above $200, and the tool broker is configured to require it. Operating: a random sample of last quarter's refund approvals shows a named approver, the evidence they saw, the time taken and some rejections. A control can be well designed and still not operate; only records over the period prove operation.
</details>

<details><summary><b>Q4. How would you sample approval records for an agent?</b></summary>

First confirm the population is complete (reconcile approvals with high-impact tool calls). Then let the system draw a random sample sized by how often the control runs, for example 25 for a control that runs many times a day. Check approver identity, what was shown, time to decide, outcome, and whether rejections exist at all. Document the method so it can be repeated.
</details>

<details><summary><b>Q5. What makes evidence tamper-evident?</b></summary>

A hash computed at collection and stored separately (the index), storage the control's own team can't overwrite (write-once or separate account), hash-chained logs with a scheduled integrity check, and a manifest of the whole pack signed by the control owner. Normalise line endings before hashing so moving between operating systems isn't mistaken for tampering.
</details>

<details><summary><b>Q6. Map a human-oversight control for an agent to frameworks.</b></summary>

ISO/IEC 42001 Annex A use-of-AI area (A.9); NIST AI RMF MAP 3.5 (human oversight processes defined) and GOVERN 3.2 (roles for human-AI configurations); EU AI Act Art 14 for high-risk systems and Art 26 for deployers assigning oversight; ISO/IEC 27090's guidance on human oversight as a mitigation (verify clause); guardrail rule GR-AGT-002 in this repo. One test and one evidence set serve all of them.
</details>

<details><summary><b>Q7. What is ISO/IEC 27090 and how would you use it in an audit?</b></summary>

International guidance on security threats to AI systems and how to detect and mitigate them, from the same committee that maintains ISO/IEC 27001 (reported as published in 2026; verify). It has recommendations, not requirements, so it isn't certifiable. I'd use it as a threat and mitigation checklist for scoping and as a mapping column, by theme until I've checked clause numbers in the purchased edition.
</details>

<details><summary><b>Q8. An agent is labelled "suggest only" but has a merge tool. What do you do?</b></summary>

Treat it at the level its tools allow, so it needs the act-with-approval controls (approval workflow and evidence). Raise the mismatch as a register finding. Then either remove the tool or keep it and implement and evidence the oversight. Never let the label decide which controls apply.
</details>

<details><summary><b>Q9. What would you put in an agent evidence pack for an auditor?</b></summary>

Scope and owners; the control set with tests; the agent-by-control result; a gap report per framework; every exception, missing item and limitation named; an evidence index with collector, date, hash and retention per item; the files themselves; and a signed hash manifest. Generated by the pipeline, so nobody picks the nice examples.
</details>

<details><summary><b>Q10. Your gap report shows 20 failing EU AI Act checks. How do you present this to the board?</b></summary>

Separate legal duties from good practice: only the high-risk CV-screening agent carries legal Art 14 and Art 12 duties, with dates. Show its gaps first with owners and fix dates. Then show the systemic causes (no sampling rule, screenshots instead of exports, one stale supplier review) and the one decision needed, such as funding automated evidence collection.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can explain the three autonomy levels and why the tools, not the label, decide the level.
- [ ] I can name the ten agent controls and give an evidence artifact for each.
- [ ] I can explain design vs operating effectiveness, sampling, freshness, integrity and automation for agent evidence.
- [ ] I ran the collector, read the gap report for `AG-05` and `AG-06`, and built the pack.
- [ ] `python -m pytest 07-ai-governance` passes.
- [ ] Week 30 journal: an agent register entry and a control-and-evidence table for my capstone's agent.

## 9. References

- ISO/IEC 42001:2023, *AI management system* (Annex A): https://www.iso.org/standard/42001
- ISO/IEC 27090, *Cybersecurity — Artificial intelligence — Guidance for addressing security threats and compromises to AI systems* (verify edition, date and title): search https://www.iso.org/
- NIST AI RMF 1.0 and Playbook: https://airc.nist.gov/ · NIST AI 600-1: https://doi.org/10.6028/NIST.AI.600-1
- Regulation (EU) 2024/1689 (EU AI Act), Art 9–15, 17, 25, 26, 49, 73: https://eur-lex.europa.eu/eli/reg/2024/1689/oj · implementation timeline (check the 2026 Omnibus dates): https://ai-act-service-desk.ec.europa.eu/en/ai-act/eu-ai-act-implementation-timeline
- OWASP Top 10 for Agentic Applications (ASI01–ASI10): https://genai.owasp.org/
- AICPA guidance on audit sampling (for the idea of sample sizes by control frequency): https://www.aicpa-cima.com/ (verify the current guide)
- Related in this repo: [guardrail rules catalog](../guardrails/08-rules-catalog.md), [guardrail roles and RACI](../guardrails/09-roles-raci-and-operating-model.md), [agent identity](../05-agent-security/agent-identity/README.md), [agent permissions](../05-agent-security/permissions/README.md), [agent monitoring and response](../05-agent-security/monitoring-and-response/README.md), [MCP tool security](../04-mcp-security/tool-security/README.md), [Module 08 evidence checker](../08-ai-compliance/03-control-mapping-and-evidence.md)

## 10. Further reading from your library

- **The Autonomous AI Agent Control Book: Governance, Security and Audit Evidence for Enterprise AI Agents:** the chapters on the autonomy ladder, agent identity, tool authority and the evidence pack, its explanatory notes on ISO/IEC 27090, and the annexes on enterprise agent audits and agent action verification. This lesson's control set and pack are our own design built on those ideas; compare them with the book's audit work programs.
- **AI in Cybersecurity** (NACD–ISA supplement to the Director's Handbook on Cyber-Risk Oversight): the board questions on whether testing and monitoring are reflected in logs and whether a human is in the loop. Use them for interview Q10.
- **Enterprise Defense Against AI-Driven Cyberattacks: A CIO and CISO Action Guide** (TedShark Labs): response authority and kill-switch decisions, as input for AC-09.
