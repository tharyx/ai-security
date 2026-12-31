# 09. AI continuity and recovery: when the model, the index or the GPUs go away

> **Module:** 14 · Defending Against AI-Driven Attacks · **Week:** 17 · **Time:** ~4 hours
> **You will:** draw the dependency map of an AI service (hosted model, embedding model, vector store, GPUs, identity provider, guardrails, tools, human reviewers), give every row an owner, failure mode, recovery route, RTO, RPO and fallback; compute the critical-path recovery time and compare it with the RTO and the maximum tolerable downtime (MTD); decide between restoring a vector-store snapshot and a full re-index; refuse to count a fallback model that has not passed the real eval set with the same guardrails; and set a test schedule that proves the plan.
> **Maps to:** NIST SP 800-34 Rev. 1 (contingency planning: BIA, MTD, RTO, RPO) · ISO/IEC 27001:2022 A.5.29 (information security during disruption) and A.5.30 (ICT readiness for business continuity) · ISO 22301 (business continuity management systems) · NIST CSF 2.0 RC (Recover) · EU AI Act Art 15(4) (robustness through redundancy and fail-safe plans for high-risk systems) · NIST AI RMF MANAGE 2.4 · CySA+ / Security+ (BC/DR, RTO/RPO).
> **Lab:** [`lab/ai_dependency_map.py`](lab/ai_dependency_map.py), [`lab/test_cyb14_ai_dependency_map.py`](lab/test_cyb14_ai_dependency_map.py).

The lab is offline and uses one FAKE service, `support-assist`, a customer-support assistant with retrieval. No real provider, tenant or person.

---

## In one minute

- An AI service has **more dependencies than it looks**: the hosted model, the embedding model that wrote the vectors, the vector store, the GPU pool for any self-hosted part, the identity provider, the gateway and guardrail service, every tool it calls, and the **people** who review its high-risk answers. Each one needs an owner, a failure mode, a recovery route, an RTO, an RPO if it holds state, and a fallback.
- The service is back only when the **slowest chain of dependencies** is back. That chain is the **critical path**. Compare it with the service RTO and the MTD, not each component's RTO on its own.
- A **vector-store restore is not finished when the snapshot loads**. Compare it with the authoritative source list: remove planted entries, re-apply deletions (an erased record must not come back), re-embed tampered and new documents. If the embedding model changed, old vectors are useless and you must **re-index everything**.
- A **fallback model counts only if it passes the app's real prompt and eval set and runs the same guardrails** in an allowed region. Otherwise the failover is a security incident waiting to happen ([guardrails 07 §5.2](../../guardrails/07-which-guardrail-when.md#52-fallback-paths-the-backup-route-needs-the-same-guardrails)).
- Some platforms give you **no backup of agent state at all**. Microsoft's Foundry Agent Service documentation says the service does not replicate state, create backups or support point-in-time restore, so recovery is reconstruction from code and threads can be lost (learn.microsoft.com, page updated December 2026). Read your platform's DR page before you promise an RPO.
- In the lab, the map as first written has **14 findings** and a critical path of **290 minutes against an RTO of 180**, because the fallback model is missing two guardrails, fails the eval threshold and runs in a region the data may not go to. After the fixes the critical path is **95 minutes**.

---

## 1. Why it matters in a SOC / cloud-security job

You will meet AI continuity in four places:

1. **An outage that becomes a security incident.** The provider's region goes down, someone points the gateway at "any model that answers", and for six hours customer chats go to a route with no PII redaction. The SOC finds it from the `route` field in the guardrail logs, or not at all.
2. **A poisoning or ransomware incident.** The vector store must be restored. Which snapshot is clean? Were deleted (erased) records brought back? Was the index rebuilt with the same embedding model?
3. **Audit and regulator questions.** ISO/IEC 27001 A.5.30 asks for ICT readiness that is planned, implemented, maintained and **tested**; RBI-regulated entities in India have BCP and DR expectations in the RBI Master Direction on IT governance, risk, controls and assurance (2023; check the current text on rbi.org.in). "We use a cloud AI service" is not a DR plan.
4. **Checking someone else's plan.** A vendor's DR answer in a security questionnaire, a colleague's runbook or an AI-written BCP section: you need to know which questions break it (section 2.8).

As a DBA you have done this for databases for years: RMAN restore plus recovery, Data Guard switchover, the standby that takes 40 minutes to apply logs. This lesson applies the same discipline to the parts of an AI service that most teams forget.

---

## 2. Understand it

### 2.1 The words, and what they mean for an AI service

The terms come from business continuity planning; [module 04, lesson 04 §2.3](../04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md#23-business-impact-analysis-bia) teaches the BIA itself.

| Term | Meaning (NIST SP 800-34 Rev. 1 style) | AI example |
|---|---|---|
| **MTD** (maximum tolerable downtime) | How long the business process can be down before the damage is unacceptable. Owned by the business | Support can survive 8 hours on email and phone only |
| **RTO** (recovery time objective) | How long a system may take to come back. Must be **shorter** than the MTD | The assistant must be back within 3 hours |
| **RPO** (recovery point objective) | How much data, measured in time, you may lose | Losing the last 24 hours of index updates is acceptable; losing conversation threads is not (or is, and users were told) |
| **WRT** (work recovery time) | Time after the system is back to verify it and catch up | Re-run the eval smoke set, replay queued tickets |
| **Critical path** | The longest chain of dependent recoveries | IdP, then gateway, then model route |
| **Fallback** | A different route that can serve while the primary recovers | Second region, second model, or a safe degraded answer |

ISO 22301 vocabulary calls the MTD the maximum tolerable period of disruption (MTPD); the idea is the same (check the wording in your licensed copy).

### 2.2 The dependency map

Write one row per dependency. If a column is empty, that is the finding.

| Dependency | Typical failure mode | Recovery route | RPO question | Fallback |
|---|---|---|---|---|
| **Hosted model** (API) | Provider region outage, quota cut, model version retired, account suspended for a policy or billing reason | Wait for the provider, or switch route at the gateway | Stateless for plain calls; agent platforms may keep threads and files | Same model in a second region, then a different model, then a safe degraded answer |
| **Embedding model** | Deployment removed or version retired | Redeploy the **same version** | The vectors in the store were written by one model version; a different version means a full re-index | None that avoids re-indexing; pin and record the version |
| **Vector store** | Index corrupted, poisoned, deleted, region lost | Restore snapshot, verify against the source list, delta re-index; or full re-index from source | Snapshot age vs RPO; tombstones (deletions) kept outside backups | Keyword search over the source documents, or "no retrieval" mode |
| **GPU pool** (self-hosted model, reranker, fine-tune) | Capacity or quota not available, driver or firmware fault, cooling or power event ([module 17, lesson 05](../17-security-program-and-policy/05-physical-and-environmental-security.md)) | Reserved capacity elsewhere, or degrade (skip the reranker) | Model weights and adapters backed up with hashes | Smaller model on CPU, or skip that stage |
| **Identity provider** | IdP outage, tenant lock-out, conditional-access mistake | Break-glass accounts, IdP vendor status | Directory backups | None: everything waits for identity (recover it first, as in [lesson 04 §2.4](04-containment-and-recovery-at-ai-speed.md#24-evidence-recovery-order-and-communication)) |
| **Gateway and guardrail service** | Region down, classifier slow or failing | Redeploy from IaC in the paired region | Policy and configuration in source control | Defined per guardrail: fail-closed, fail-open with alert, or degrade ([guardrails 01 §6](../../guardrails/01-guardrail-fundamentals.md#6-fail-open-vs-fail-closed)) |
| **Tools** (ticketing, CRM, email) | SaaS outage, token revoked | Queue writes, replay when back | Idempotent replay, no duplicates | Read-only mode, or hand off to a person |
| **Human reviewers** | Holiday, shift gap, review tool down | Call-in roster | Queue of pending reviews | Hold high-risk actions; **never** auto-approve because reviewers are away |
| **Prompts, agent definitions, eval set, secrets** | Deleted, overwritten, key vault unavailable | Redeploy from source control; restore the vault | Versioned in Git; keys with soft delete and purge protection | None: these are the "software" of the service |

Two AI-specific points that most plans miss:

- **Agent state may not be recoverable at all.** The Foundry Agent Service DR overview (learn.microsoft.com, updated December 2026) states that the service has no built-in DR, no replication, no backups and no point-in-time restore; it lists thread deletion and cross-region failover as cases where threads are lost, and advises treating agent definitions as code and automating redeployment. Other platforms differ. Write the platform's own statement into the map row, with the date you read it.
- **The model version is a dependency.** Providers retire model versions on a schedule. A "recovery" onto a newer version is a change: it needs the eval set and the red-team suite before it carries production traffic ([security testing §2.9 re-test triggers](../../02-llm-security/security-testing/README.md#29-what-auditors-expect-cert-in-ai-security-auditing-guidelines)).

### 2.3 Critical path vs RTO and MTD

A dependency cannot start recovering until the things it needs are back. So the service recovery time is not the largest single recovery time; it is the **longest chain**:

```text
finish(component) = max(finish(each dependency)) + recovery time of the component
service back      = max(finish(every component))
critical path     = the chain that produced that maximum
```

Then compare:

| Result | Meaning | Who decides |
|---|---|---|
| Critical path within RTO | Plan meets the objective (if the times were measured, not guessed) | Service owner signs off |
| Critical path above RTO, below MTD | The business survives, but the objective is missed: fix the chain or accept the risk in writing | Service owner and risk owner |
| Critical path above MTD | The business process fails before recovery: this is a top risk | Executive risk owner |
| RTO not shorter than MTD | The objectives are wrong, not the plan | Business owner |

Use **measured** recovery times from drills. A provider's "typically restored within hours" is a guess, and the lab flags it (`DM-08`).

### 2.4 Vector store: snapshot restore vs full re-index

A snapshot is fast to load, but it is a copy of the index at one moment, with whatever was wrong with it at that moment. Verify it against the **authoritative source list** (document IDs and content hashes from the system of record) and the **deletion ledger** (tombstones), both kept outside the backups ([vector DB security, defence L7](../../03-rag-security/vector-db-security/README.md#3-defend-it)).

| What you find in the snapshot | Meaning | Action |
|---|---|---|
| Entry matches the source hash | Good | Keep |
| Entry whose hash differs from the source | Tampered or stale | Delete, re-embed from the source |
| Entry not in the source at all | Planted (possible poisoning) or orphan | Delete; open an incident if unexplained |
| Entry that is in the tombstone list | A deletion (for example an erasure request under DPDP) brought back by the restore | Delete again; record it; this is a privacy issue if it served answers |
| Source document missing from the snapshot | Added after the snapshot | Embed and insert (delta re-index) |

Then decide:

| Condition | Decision |
|---|---|
| Embedding model or its version changed since the snapshot | **Full re-index.** Old vectors and new query vectors are not comparable |
| Bad entries above your threshold (the lab uses 5%) or the snapshot was taken after the compromise began and you cannot verify it | **Full re-index** from the clean source |
| Otherwise | **Restore, then fix**: delete the bad entries, re-embed tampered and missing ones |

Full re-index time is roughly documents ÷ embedding throughput, and it often breaks the RTO. That is why you **measure it in a drill** and why the embedding model version is pinned.

### 2.5 The failover model must pass the real tests

Moving traffic to a fallback model is a change made under pressure. It counts as a recovery route only if, before the outage:

1. it runs **the same guardrails in the same or stricter modes** (diff the configuration of both routes, not the diagram);
2. it passes the **app's real prompt and eval set** within an agreed tolerance (tool-calling format, refusals, grounding and citations all differ between models);
3. it runs in a **region and under terms** allowed for every data class the service sends;
4. it uses the **same identity and access path** (on-behalf-of identity, ACL pre-filter for retrieval);
5. its decisions reach the **same logs**, with a `route` field;
6. it has been **drilled**, with a date and an owner.

This is the parity list from [guardrails 07 §5.2](../../guardrails/07-which-guardrail-when.md#52-fallback-paths-the-backup-route-needs-the-same-guardrails); the [guardrail-budget lab](../../guardrails/labs/guardrail-budget/README.md) has the parity checker for the guardrail side. The chain always ends in a **safe degraded answer** ("your request is queued for a person", tools off, read-only), never "send it to any model that answers". The [AI gateway lesson §2.4](../../09-enterprise-architecture/06-secure-llm-ai-gateway.md#24-routing-data-classes-and-failover) shows how routing by data class enforces this.

### 2.6 Fail-closed, fail-open and fail-soft during an outage

Decide, per component, what happens when it is down. Write it in the map row:

| Component down | Usual choice | Why |
|---|---|---|
| Guardrail on tool calls with side effects | **Fail-closed**: no verdict, no action | An unchecked refund or email cannot be undone |
| Topic classifier on a low-risk internal FAQ | **Fail-open with an alert** (risk accepted in writing) | Availability matters more; the alert stops it becoming permanent |
| Retrieval or reranker | **Fail-soft (degrade)**: answer from a static FAQ, or say retrieval is unavailable | Better than inventing an answer with no sources |
| Human review queue | **Hold** high-risk items | Reviewers' absence must never turn into auto-approval |
| Hosted model | Fallback chain, ending in a safe message | See 2.5 |

Fail-soft means the service keeps running with reduced function and the reduced mode is safe and visible to users. It is a design choice, not something that happens by itself.

### 2.7 Test schedule

A plan that has not been tested is a hope. A common pattern (set your own from the BIA and your regulator's expectations):

| Test | What it proves | How often (example) |
|---|---|---|
| Tabletop on the dependency map | Owners know their row; gaps are found | Quarterly, and after a big change |
| Component restore (vector-store snapshot restore and verify; prompt and agent redeploy from Git) | Measured recovery times; the verify step works | Monthly or quarterly |
| Failover drill to the fallback route with the eval smoke set | Parity holds in practice; logs show the `route` | Twice a year, and after a model or guardrail change |
| Full re-index from source | The worst-case time, and whether it fits the RTO | Yearly, and when the embedding model changes |
| Full service DR (region loss) | The critical path, end to end, with a clock | Yearly |

Record every test: date, scenario, measured times, what failed, the fix and its owner. The lab's `DM-08` flags any row whose last test is older than the service's schedule, or never.

### 2.8 How to check a DR plan for an AI service (a vendor's, a colleague's or an AI's)

- **Ask for the map, not the diagram.** Every dependency in section 2.2 should have a row. Missing embedding model, reviewers or agent state is the usual gap.
- **Ask which recovery times were measured** and when. "Provider SLA" is not a recovery time.
- **Recompute the critical path yourself** from the rows. AI-written BCP text often states an RTO without any chain behind it.
- **Ask for the fallback's eval result and guardrail diff** with a date. If there is none, the fallback does not count.
- **Ask what is lost** on the platform's failover (threads, files, memory) and whether users were told.
- **Ask how a restore is verified** against the source list and tombstones. "We restore the latest snapshot" is the wrong answer after poisoning.
- **Ask for the last test record**, and check its date against the schedule.
- For a vendor questionnaire answer, ask for evidence (test report, ISO 22301 or ISO/IEC 27001 certificate scope that includes the service, SOC 2 availability criteria) rather than a sentence.

---

## 3. From DBA to security

| DBA practice | AI continuity practice |
|---|---|
| RMAN restore + recover to a point in time | Vector-store snapshot restore + delta re-index from source |
| `RMAN VALIDATE` after restore | Verify the snapshot against the source hashes and tombstones |
| Data Guard switchover drill with a stopwatch | Failover drill to the fallback route with the eval smoke set |
| A standby on a different patch level is not a standby | A fallback model with different guardrails is not a fallback |
| Rebuilding an index after a character-set change | Full re-index after an embedding model change |
| Listener, then database, then applications | IdP, then gateway and guardrails, then model route and index, then tools |

---

## 4. Hands-on

```bash
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/ai_dependency_map.py
.venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider -k dependency
```

Real output:

```text
=== (j) AI CONTINUITY: dependency map, critical path, fallback parity, restore-and-verify ===

--- as first written
  DM-02 medium   llm-primary    recovery 240 min > component RTO 60 min
  DM-08 medium   llm-primary    recovery time 240 min is a guess, never measured in a drill
  DM-08 medium   llm-primary    recovery never tested
  DM-08 medium   embed          last test 2026-04-20 is 239 days old (> 180)
  DM-06 high     vector-kb      newest verified backup is 2900 min old > RPO 1440 min
  DM-01 high     gpu-rerank     no recovery route written down
  DM-08 medium   gpu-rerank     last test 2025-11-30 is 380 days old (> 180)
  DM-01 high     ticket-api     no owner: nobody is paged when it fails
  DM-08 medium   reviewers      recovery never tested
  DM-07 high     llm-fallback   missing guardrails vs primary: pii_redaction, tool_allowlist
  DM-07 high     llm-fallback   eval pass rate 0.91 < threshold 0.95
  DM-07 high     llm-fallback   runs where the service's data classes may not go
  DM-07 medium   llm-fallback   failover never drilled
  DM-03 high     support-assist critical path 290 min > RTO 180 min: idp (30) -> ai-gateway (50) -> llm-primary (290)
  critical path: idp -> ai-gateway -> llm-primary = 290 min (RTO 180, MTD 480); fallbacks used: none

--- after the review
  critical path: idp -> ai-gateway -> embed = 95 min (RTO 180, MTD 480); fallbacks used: ['llm-fallback']

--- vector store: restore-and-verify against the source list
  current embedding model embed-v3: restore_then_fix (~22.0 min) - 3 bad entries removed, 4 re-embedded from source
  current embedding model embed-v4: full_reindex (~199.5 min) - snapshot vectors are from embed-v3, queries use embed-v4: not comparable
  tampered ['kb-007'] | unknown ['kb-999'] | resurrected ['kb-013'] | missing ['kb-398', 'kb-399', 'kb-400']
  with max_bad_share 0.5%: full_reindex (~199.5 min) - 3 of 398 snapshot entries are bad (0.8% > 0.5%): do not trust the rest either
```

### How to read this

- **The fallback exists, but it does not count.** `llm-fallback` would bring the model route back in 10 minutes, but it lacks PII redaction and the tool allowlist, scores 0.91 on the eval set against a threshold of 0.95, and runs in a region the data may not go to. So `recovery_plan()` uses the provider's 240-minute guess and the critical path becomes IdP → gateway → model = 290 minutes, above the RTO (`test_critical_path_breaches_rto_when_the_fallback_does_not_count`).
- **After the review** the fallback passes parity and is used; the model's slow provider recovery is no longer a finding because a tested fallback covers the RTO. The critical path moves to the embedding model chain (95 minutes). Something is always on the critical path; the question is whether it fits.
- **The snapshot had four problems**: `kb-007` was changed to carry an instruction, `kb-999` was planted, `kb-013` had been erased for a customer and came back with the restore, and three new articles were missing. With the same embedding model, restore-then-fix takes about 22 minutes. With a new embedding model, nothing in the snapshot is usable and the full re-index takes about 200 minutes, longer than the vector store's own RTO of 120.
- **The threshold is a policy.** At 0.5% the same snapshot is not trusted at all. Pick the threshold before the incident, and say why.

### Break it yourself

1. In `fixture_map()`, set the fallback's `eval_pass_rate` to 0.96 and `region_allowed=True` but leave the guardrails as they are. Does the fallback count now? Which single finding stops it?
2. Give `reviewers` a recovery time of 400 minutes. Is it on the critical path? Should a human-review outage stop the whole service, or only the high-risk replies? Change the map to say so.
3. Set `docs_per_min=0.5` in a call to `restore_and_verify()` with the embedding model changed. How long is the full re-index now, and what would you tell the business owner?
4. Make `idp` depend on `ai-gateway`. What does `recovery_plan()` do, and why is that the right answer?

---

## 5. Practice platforms

- Write the dependency map for one AI feature you use at work (or a home-lab RAG app). Fill every column; count the empty cells.
- In a cloud sandbox, snapshot a small vector index, delete it, restore it and time the restore; then time a full re-index from the source files. Compare both with an RTO you chose.
- Read your AI platform's own BCDR page (for example the Azure OpenAI BCDR guidance and the Foundry Agent Service DR overview on learn.microsoft.com) and write down, with the date, what it says is **not** recoverable.

---

## 6. Three realistic scenarios

1. **Provider region outage on a Friday evening.** The on-call engineer switches the gateway to a second provider that "works fine in the playground". The SOC sees guardrail decisions per request drop to zero on the new route. *Response:* move traffic to the safe degraded answer, open an incident for the unguarded window, list the chats sent on that route, check the data classes involved, and add the second provider to the map only after parity and an eval run.
2. **Poisoned knowledge base.** A planted page steers the assistant to a payment site. The team restores last night's snapshot, but the page was planted three days ago. *Response:* verify the snapshot against the source list (the planted page is "unknown"), remove it, check tombstones, and if more than your threshold is bad, re-index from source. Then find how the page got in (ingestion path, connector permissions).
3. **Embedding model retired.** The provider retires the embedding model version; the new one is a different model. *Response:* this is a planned full re-index, not a configuration change. Schedule it, measure it, run the retrieval eval set before and after, and keep the old index read-only until the new one passes.

---

## 7. Common mistakes

- A DR plan for the application servers that does not mention the model, the embedding model, the index or the reviewers.
- Component RTOs that all look fine while the chain of them breaks the service RTO.
- Recovery times copied from a provider's marketing page instead of measured in a drill.
- Restoring the latest snapshot after a poisoning incident without verifying it.
- Restoring a backup that brings erased personal data back into answers.
- A fallback model with weaker guardrails, no eval run, or in a region the data may not go to.
- Auto-approving high-risk actions because the human reviewers are unavailable.
- Assuming the AI platform backs up agent threads and files.

---

## 8. Interview questions

<details><summary><b>Q1. What goes into a BC/DR dependency map for an AI service?</b></summary>One row per dependency: hosted model, embedding model, vector store, GPU pool, identity provider, gateway and guardrails, tools, human reviewers, prompts and agent definitions, eval set and secrets. Each row has an owner, a failure mode, a recovery route, an RTO, an RPO if it holds state, a fallback, and the date of the last test. Empty cells are the findings.</details>

<details><summary><b>Q2. All components meet their RTOs. Can the service still miss its RTO?</b></summary>Yes. Components recover in dependency order, so the service is back only when the longest chain is back. Identity at 30 minutes, then the gateway at 20, then a model route at 240 gives 290 minutes even if each looked acceptable alone. Compute the critical path and compare it with the service RTO and the MTD.</details>

<details><summary><b>Q3. What is the difference between RTO and MTD?</b></summary>MTD is how long the business process can be down before the harm is unacceptable; the business owns it. RTO is how long the system may take to come back, and it must be shorter than the MTD to leave time for verification and catch-up work. An RTO equal to or longer than the MTD is a planning error.</details>

<details><summary><b>Q4. When do you restore a vector-store snapshot, and when do you re-index?</b></summary>Restore and then fix when the embedding model is unchanged and verification against the source list finds little damage: delete planted, tampered and erased entries, re-embed tampered and new documents. Re-index from the clean source when the embedding model changed (the vectors are not comparable), when too much of the snapshot is bad, or when the snapshot cannot be verified as clean.</details>

<details><summary><b>Q5. When does a fallback model count as a recovery route?</b></summary>When it runs the same guardrails in the same or stricter modes, passes the application's real eval set within tolerance, is allowed for the data classes and region, uses the same identity and access path, logs to the same place with a route field, and has been drilled. Otherwise it is an unguarded route that attackers and outages will both push traffic onto.</details>

<details><summary><b>Q6. What should happen to high-risk actions when human reviewers are unavailable?</b></summary>They wait in a queue, or the service drops to a safe mode without those actions. Reviewer absence must never turn into auto-approval. The reviewer roster is a dependency with its own owner, recovery route and test.</details>

<details><summary><b>Q7. What is fail-soft?</b></summary>Keeping the service running in a reduced but safe mode when a component fails: no retrieval, tools off, read-only answers, or "queued for a person", with the reduced mode visible to users. It sits between fail-open (allow without the check) and fail-closed (stop). It must be designed and tested in advance.</details>

<details><summary><b>Q8. A vendor says "the model is hosted by a major cloud provider, so DR is covered". What do you ask?</b></summary>Which regions the deployment uses and how failover is triggered; what state the platform does not back up (threads, files, memory); what the measured recovery time was in the last test and when; whether the failover route has the same guardrails and passed the eval set; and what evidence (test report, certificate scope, SOC 2 availability) supports the answer.</details>

<details><summary><b>Q9. How do you verify a restore after a poisoning incident?</b></summary>Compare every restored entry with the authoritative source list (IDs and content hashes) and the deletion ledger kept outside the backups. Remove entries that are unknown, tampered or previously deleted, re-embed from the source, run the retrieval eval set, and record the counts in the incident. Then find and close the ingestion path the attacker used.</details>

<details><summary><b>Q10. What does a sensible DR test schedule for an AI service look like?</b></summary>Tabletops on the map quarterly; component restores (snapshot restore and verify, agent and prompt redeploy) monthly or quarterly; failover drills to the fallback with the eval smoke set twice a year and after model or guardrail changes; a full re-index yearly and on every embedding model change; and a full region-loss exercise yearly. Each test records measured times, failures, fixes and owners.</details>

---

## 9. Checklist

- [ ] I wrote a dependency map with every row filled, including the embedding model, the reviewers and agent state.
- [ ] I computed the critical path and compared it with the RTO and the MTD.
- [ ] I can say when I would restore a snapshot and when I would re-index, and I measured both once.
- [ ] I know what my AI platform does not back up, with the date I read it.
- [ ] I can list the six things a fallback must match before it counts.
- [ ] I ran the lab, did "Break it yourself" step 1, and explained the result.

---

## 10. References

- NIST SP 800-34 Rev. 1, *Contingency Planning Guide for Federal Information Systems* (BIA, MTD, RTO, RPO): https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final
- NIST CSF 2.0 (RC Recover function): https://www.nist.gov/cyberframework
- ISO 22301:2019, *Business continuity management systems*: https://www.iso.org/standard/75106.html
- ISO/IEC 27001:2022 Annex A 5.29 and 5.30 (check the control text in your licensed copy)
- Microsoft Learn, *Business Continuity and Disaster Recovery (BCDR) with Azure OpenAI in Microsoft Foundry Models*: https://learn.microsoft.com/azure/cognitive-services/openai/how-to/business-continuity-disaster-recovery
- Microsoft Learn, *Foundry Agent Service disaster recovery* (no built-in replication, backups or point-in-time restore; page updated December 2026): https://learn.microsoft.com/azure/foundry/how-to/agent-service-disaster-recovery
- Microsoft Learn, *High availability and resiliency for Microsoft Foundry projects and Agent Services*: https://learn.microsoft.com/azure/foundry/how-to/high-availability-resiliency
- NIST AI RMF 1.0 (MANAGE 2.4, MEASURE 2.6): https://www.nist.gov/itl/ai-risk-management-framework
- EU AI Act Article 15 (accuracy, robustness and cybersecurity; check the consolidated text after the Digital Omnibus amendments): https://eur-lex.europa.eu/eli/reg/2024/1689/oj
- RBI Master Direction on Information Technology Governance, Risk, Controls and Assurance Practices (2023; BCP and DR): https://www.rbi.org.in/ (check the current text)
- In this repo: [BIA and BC/DR](../04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md) · [fallback parity](../../guardrails/07-which-guardrail-when.md#52-fallback-paths-the-backup-route-needs-the-same-guardrails) · [vector DB security](../../03-rag-security/vector-db-security/README.md) · [load and stress testing with guardrails on](../../02-llm-security/security-testing/README.md#212-load-stress-spike-soak-and-breakpoint-testing-with-guardrails-on) · [AI hardware facilities](../17-security-program-and-policy/05-physical-and-environmental-security.md#27-ai-hardware-facilities-power-cooling-and-leaks)

---

**Previous:** [08. Malware that calls LLMs at runtime](08-malware-that-calls-llms.md) · **Up:** [Module 14 README](README.md) · **Next module:** [15. AI for security operations](../15-ai-for-security-operations/)
