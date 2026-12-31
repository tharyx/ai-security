# Model Approval, Lifecycle Governance and AI Incident Management

> **Module:** 07 · AI Governance · **Weeks:** 30 · **Time:** ~8 hours
> **You will:** govern an AI system from idea to retirement, approve model *versions* through testable gates, block a silently swapped model at deploy time, and triage AI incidents so the right legal clocks start on time.

| | |
|---|---|
| **Prerequisites** | Lessons [01](01-ai-inventory-and-system-register.md)–[05](05-model-cards-data-documentation-and-transparency.md); CI/CD from [Module 06](../06-ai-devsecops/) |
| **Lab** | [`lab/model_approval.py`](lab/model_approval.py), [`lab/incident_triage.py`](lab/incident_triage.py), [`lab/model_retirement.py`](lab/model_retirement.py) (section 2.5), fixtures `model_requests.yaml`, `incidents.yaml`, `retirement_plan_*.json`, `demo.py --part 2` |
| **Policies** | [AI Model Approval Policy](policies/03-ai-model-approval-policy.md), [AI Incident Response Policy](policies/06-ai-incident-response-policy.md), [AI Third-Party Risk Assessment](policies/05-ai-third-party-risk-assessment.md) |
| **Maps to** | NIST AI RMF GOVERN 1.7 (decommissioning), GOVERN 4.3 (incidents and information sharing), MANAGE 2.3, 2.4 (respond, disengage, deactivate), MANAGE 4.1, 4.3 (monitoring, incident communication) · ISO/IEC 42001 Annex A.6 (life cycle), A.8 (communication of incidents), clause 10.2 · EU AI Act Art 9, 15, 26(5), 72–73 · CERT-In AI audit domains 8.3 (model risk management) and 8.6 (security and incident reporting) · OWASP LLM04:2026 Supply Chain (LLM03:2025), OWASP ASI04 Agentic Supply Chain, MCP04 Supply Chain |

---

## 1. Why this matters

- **Banking model risk management (US Federal Reserve SR 11-7, 2011):** banks have long been expected to validate models independently, keep an inventory and control changes. AI governance reuses this idea: a model version is approved, not a model name.
- **2024, ByteDance intern case (widely reported):** the company said an intern interfered with model training. Whatever the details, it shows that training pipelines and artifacts need change control and integrity checks, like production code.
- **2023, "PoisonGPT" demonstration (Mithril Security):** researchers edited an open model to spread a false fact and uploaded it under a name close to a real one. It shows why approval must pin a hash from a trusted source, not a name.
- **AI incident databases (AI Incident Database, OECD AI Incidents Monitor):** thousands of reported incidents show that many AI failures are not attacks at all but drift, bias and over-reliance. Incident management must cover both.

---

## 2. Understand it

### 2.1 Lifecycle governance: gates from idea to retirement

| Stage | Gate question | Artifacts | Lab / policy |
|---|---|---|---|
| 1 Intake | Should we do this at all? Is it prohibited? | Use-case form, owner | Register (Lesson 01), AUP-04/05 |
| 2 Design | What is the tier? What could go wrong? | System card, threat model, impact assessment | `secure_register.py`, risk register |
| 3 Build | Is the data lawful and documented? | Datasheets, lineage | `doc_validator.py` (DS) |
| 4 Validate | Does it work, safely and fairly, for our use? | Model card, eval report (quality, security, fairness) | `doc_validator.py` (DOC), CI evals |
| 5 Approve | Who signs, for which exact artifact? | Approval record with hash and expiry | `model_approval.py` |
| 6 Deploy | Is this the approved artifact? | Deploy log | `can_deploy` |
| 7 Operate | Is it still behaving? | Monitoring, drift alerts, incident log | `incident_triage.py` |
| 8 Change | Is this change material? | Change ticket, re-approval | Re-approval triggers |
| 9 Retire | Is it really gone? | Decommissioning checklist | APR-12, GOVERN 1.7 |

Retirement is often forgotten: disable endpoints and keys, remove the model from the registry, archive the documentation, apply retention to logs and data, and tell users what replaces it. Section 2.5 turns this into a full decommissioning and disposal method.

### 2.2 Model governance: approve versions, not names

![Model approval workflow](../images/07-model-approval-workflow.svg)

Rules that make approval mean something:

1. **Pin the artifact.** Version label plus SHA-256 (or the provider's immutable model ID). "latest" changes under you.
2. **Gates scale with the tier.** Low: quality eval and the technical owner. Medium: plus security eval and security approval. High: plus fairness eval, an accepted risk entry and a tested rollback. Critical: plus the AI governance board.
3. **Separation of duties.** The requester cannot approve their own request in an oversight role.
4. **Approvals expire** (lab: 12 / 6 / 3 months by tier), so models are re-checked against new attacks and new rules.
5. **The pipeline enforces it.** The deploy step asks the registry; a hash mismatch is blocked, even with the same name and version label.

**What counts as a material change?** New weights or fine-tune; a provider model update; a new prompt template or tool for a high-tier system; new training or retrieval data sources; a new user group, purpose or region. Vendor API models are the hard case: pin a dated model ID where the provider offers one, require change notice in the contract (TPR-04), and monitor output drift to catch silent changes.

### 2.3 Third-party AI risk in the lifecycle

Vendor risk enters at three gates: at intake (vendor tier), at approval (assessment not older than 12 months, MA-05) and in operation (change notices, incidents). The [AI Third-Party Risk Assessment](policies/05-ai-third-party-risk-assessment.md) has a 14-question questionnaire and three vendor tiers; Lesson 03 section 2.8 explains the areas.

### 2.4 AI incident management

An **AI incident** is an event where an AI system causes or could cause harm: security attacks, data leaks through AI, harmful or false output, wrong decisions about people, model failure or drift, or data sent to unapproved AI tools. Near misses (blocked attempts) are recorded too: they prove controls work and feed the regression suite.

**Categories (lab catalog) with OWASP 2026 mappings:**

| Category | OWASP LLM 2026 | OWASP Agentic | First containment action |
|---|---|---|---|
| Prompt injection / goal hijack | LLM01 | ASI01 | Kill switch: tools or connector off, model read-only |
| Agent tool misuse / excessive agency | LLM03 (was LLM06:2025) | ASI02, ASI03 | Revoke agent credentials; approval for every action |
| Sensitive information disclosure | LLM02 | – | Block the route; purge caches |
| Knowledge / data poisoning | LLM05 (was LLM04:2025), LLM09 | ASI06 | Quarantine sources; rebuild index from a known-good snapshot |
| Agent memory poisoning | LLM05 | ASI06 | Snapshot, then roll back memory |
| Supply chain | LLM04 (was LLM03:2025) | ASI04 | Roll back to the last approved hash |
| Stolen keys or tokens | LLM02, LLM06 | ASI03 | Rotate and revoke; spend limits |
| Harmful or false output | LLM07 (was LLM09:2025) | ASI09 | Stricter filtering or human check |
| Biased decisions about people | LLM07 | – | Stop automation; re-check affected cases |
| Shadow AI upload | LLM02 | – | Block domain; request deletion |
| Model failure / drift | LLM07 | ASI08 | Roll back or fall back to the manual process |

**Severity follows impact, not technology.** The AI Cyber Incident Playbook in your library makes the same point in every case it walks through: priority comes from data, privilege and actions, and "an AI was involved" is context, not a severity. The lab's scale:

| Severity | When | Example |
|---|---|---|
| SEV1 | Ongoing harm with sensitive data leaving, privileged access or unauthorized actions; many people harmed; critical infrastructure | Injected agent still forwarding customer emails |
| SEV2 | Confirmed exposure, unauthorized actions or privileged access (contained); wrong decisions about people | Biased CV summaries affected 40 applicants |
| SEV3 | Limited impact: internal data, harmful output to a few users, policy breach | Internal design doc pasted into a free chatbot |
| SEV4 | Near miss: blocked by a control | Red-team canary blocked by the tool broker |

**Downgrade only after verified containment.** "We asked the vendor to revoke the key" is not containment; "the key is revoked and no further calls were seen for 24 hours" is.

**The link to Module 08.** Triage must output the facts that start legal clocks: Is it a personal data breach? EU or Indian personal data? A reportable cyber incident in India (CERT-In: 6 hours)? A serious incident of a high-risk system we provide (EU AI Act Art 73)? The lab returns these as `clock_flags`, with the same names that [`08-ai-compliance/lab/incident_clock.py`](../08-ai-compliance/lab/incident_clock.py) reads.

**Evidence to preserve before you change anything:** prompts and outputs, retrieved document IDs, tool-call log, model and index versions with hashes, agent memory snapshot, gateway logs. Recovery means a known-good state: approved hash, clean index, rotated keys.

### 2.5 Decommissioning and disposal: is it really gone?

Stage 9 in section 2.1 has one gate question: *is it really gone?* For a model the honest answer is usually "no", because a model is not one file. It is weights plus every variant, every derived data set and every credential that could still reach it. Retired AI systems come back years later as a laptop copy in a breach, a forgotten API key in an LLMjacking bill, or a DNS name that an attacker takes over.

**Every copy, and every way in.** Build the list from evidence (a hash scan, the registry lineage, the storage inventory), not from memory:

| Group | What to look for | Where it usually hides | Typical disposition |
|---|---|---|---|
| The model | Final weights; adapters (LoRA); quantised variants (for example a 4-bit GGUF for a GPU eval box); training checkpoints; distilled or merged children; container images with weights baked in | Model registry, object storage, eval cluster scratch disks, image registry, notebooks, developer laptops | Delete with purge or crypto-erase |
| Data made for it or from it | Fine-tuning and training sets; eval and red-team sets; vector indexes **and their snapshots**; semantic and response caches; agent memory; feature tables | Vector database, cache cluster, Git LFS, data lake | Delete, or keep under a records schedule or legal hold |
| Records you must keep | Approval records, model card, decision logs, incident records | Registry, log store | Archive with an end date; pseudonymise people where you can |
| Copies outside your account | Vendor-hosted fine-tunes; the provider's own prompt or abuse-monitoring stores; disaster-recovery region; backups; contractor machines | Provider, backup vault, DR subscription | Written vendor deletion confirmation; backups expire or are crypto-erased |
| Ways in | API keys; non-human identities (service principals, managed identities, agent identities); KMS key grants; endpoints and gateway routes; DNS records; firewall and egress rules; MCP or tool registrations; scheduled jobs | IdP, KMS, DNS zone, gateway config | Revoke or remove **first** |

Children count. A fine-tune, adapter or distilled model trained from the retired model, or on the same restricted data, is a copy for disposal purposes unless it was approved separately and its data rights were checked ([Lesson 03](03-ai-risk-management.md) covers data restrictions that travel into derived artefacts). Embeddings count too: inversion research rebuilt most short texts from their vectors alone, so a vector snapshot is a copy of the source text ([vector-db-security 2.3](../03-rag-security/vector-db-security/README.md#23-embeddings-are-sensitive-derived-data)).

**A DBA way to see it.** `DROP USER app CASCADE` removes the schema. It does not touch the RMAN backups, the Data Guard standby, the Data Pump dump file someone left on a shared drive, the archived redo logs, a GoldenGate target, or the copy a developer took "for testing". Turning off the model endpoint is the `DROP`. The retirement work is everything else on that list.

**The order matters:**

1. **Announce and freeze.** Tell users what replaces the model and when. Freeze changes. Check for legal holds and records you are obliged to keep before anything is deleted.
2. **Find every copy.** Search every store for the SHA-256 of the approved artefact and of its variants; walk the registry and AI-BOM lineage for children; ask the EDR tool to search endpoints by hash; list vendor-side copies from the contract and the vendor's console.
3. **Choose a disposition per copy:** delete, archive with an end date, keep under legal hold, or transfer to a new owner.
4. **Close the ways in first.** Revoke keys and grants, delete the non-human identities, remove the endpoint and gateway route. Delete the DNS record **before or together with** its target: a CNAME left pointing at a released cloud hostname is a dangling DNS entry that someone else can claim (subdomain takeover).
5. **Dispose of each copy with a method strong enough for its data class.** NIST SP 800-88 Rev. 2 keeps three methods: clear, purge and destroy. Cryptographic erase counts as purge, and for cloud (logical) storage it is often the only purge you have; physical destroy is not possible there. The method detail, the certificate fields and the provider deletion windows are in [cybersecurity track 17.03 §2.7](../cybersecurity-track/17-security-program-and-policy/03-assets-classification-and-dlp.md#27-asset-end-of-life-and-media-sanitisation).
6. **Verify, then validate, by a second person.** Verification: the step ran without errors. Validation: the result is good enough for this data. The person who did the work does not sign the verification.
7. **Get written confirmation from vendors** for every copy they hold. An email *asking* them to delete is not evidence that they did.
8. **Sign off and close.** System owner, security, and privacy when personal data was involved. Set the inventory status to *retired* (never delete the record), close or transfer the risk entries, and turn the old identifiers into detections (below).

**Crypto-erase works only when:** the key protects this data set and nothing else (a shared backup key cannot be deleted without destroying unrelated data); the data was encrypted with that key from the start (no plaintext copies from before); every copy of the key goes too (HSM backups, escrow, the source material you imported for BYOK); and the key really reaches its deleted state after the provider's waiting period. Record the scheduled date and the final date.

**Retention pulls the other way.** Some records must outlive the model: EU AI Act logs for at least six months (Art 19 for providers, Art 26(6) for deployers) and provider technical documentation for 10 years (Art 18); in India, CERT-In's 180-day ICT log rule and the DPDP Rules' one-year log requirement, while DPDP s.8(7) asks you to erase personal data once the purpose is served. The usual answer is the one in [Module 08 Lesson 02 §2.4](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md#24-retention-vs-logging-a-real-tension): keep the event, pseudonymise the person, set an end date, restrict access.

**How to check a retirement someone else reports as done** (a colleague, a vendor, or an AI agent that "cleaned up the old model"). Ask for the artefacts, not the summary:

| Claim | Evidence that proves it | Weak evidence |
|---|---|---|
| "No copies left" | Hash-scan output with zero hits outside approved archive locations; EDR hash search on endpoints | "We deleted the bucket" |
| "Keys destroyed" | KMS key-state export showing pending deletion or deleted, with dates; list of every store that key protected | A console screenshot without a date |
| "Access removed" | IdP audit log for the deleted service principal; a failed call to the old endpoint from inside and outside; DNS zone export without the record | "The endpoint is disabled" |
| "Vendor deleted it" | Signed deletion certificate or API response showing the fine-tune no longer exists | The request email |
| "Cannot come back" | The registry refuses the hash (`can_deploy` is false in the lab) | "Nobody will redeploy it" |

**The SOC angle.** After retirement, every old identifier becomes a tripwire. Put the retired service principal IDs, API key fingerprints, endpoint hostnames and artefact hashes on a watchlist: a sign-in by the old identity (for example in `AADServicePrincipalSignInLogs` in Sentinel), a gateway call with the old key, the hash seen on an endpoint, or any use of a KMS key that is pending deletion is an alert, not noise. AWS documents a CloudTrail-based alarm for exactly that last case. In NIST AI RMF terms this whole section is GOVERN 1.7 (processes for decommissioning and phasing out AI systems safely); in ISO/IEC 42001 it sits in the Annex A.6 life-cycle controls.

---

## 3. Defend it

| Layer | Control | Type | What it buys you |
|---|---|---|---|
| L1 | Approval request schema with pinned hash (MA-01) | **Hard** | Approval refers to one artifact |
| L2 | Tiered gates: docs, evals, risk, vendor, approvers, separation of duties, rollback (MA-02..08) | **Hard** | Risk-proportionate, testable approval |
| L3 | Deploy check by hash and expiry (`can_deploy`) | **Hard** | Silent swaps and expired approvals cannot run |
| L4 | Kill switch / degrade mode per high-tier system, tested | **Hard** | Containment in minutes |
| L5 | Triage rules with impact-based severity and clock flags | Process (codified) | Right severity, clocks start on time |
| L6 | Post-incident review → new regression tests and risk entries | Process | The same incident does not repeat |
| L7 | Retirement plan audited before closure: every copy from a hash scan, method by data class, ways in revoked first, second-person verification, sign-off (`model_retirement.py`) | Process (codified) | "Retired" means no copy and no way in is left |

### What does NOT work on its own

- An approval ticket with "LGTM" from the requester's teammate.
- Approving "GPT-x" or "our fine-tune" without a version and hash.
- Treating prompt injection as a "model quality bug" for the ML backlog.
- Waiting for legal to decide before starting the clock: the clock starts at awareness.
- Lowering severity because "the vendor is looking into it".

---

## 4. Hands-on lab

### Step 1: Run part 2 of the scorecard

```powershell
python 07-ai-governance/lab/demo.py --part 2
```

Expected output:

```text
Part 2 (as of 2026-11-15): documentation, model approval, incident triage, policy pack

=== Model cards, datasheets and disclosure (doc_validator.py) ===
vulnerable 26 finding(s): DOC-01x5,DOC-02,DOC-03,DOC-04,DOC-05,DOC-06,DOC-07,DOC-08,DS-01x5,DS-02,DS-03,DS-04x2,DS-05x2,TR-01,TR-02,TR-03
governed    0 finding(s): -

=== Model approval gates (model_approval.py) ===
request  model          version  tier    naive     gated     findings
MAR-001  cv-summarizer  2.3.0    high    APPROVED  APPROVED  -
MAR-002  cv-summarizer  latest   high    APPROVED  REJECTED  MA-01,MA-02,MA-03x2,MA-04,MA-05,MA-06,MA-07,MA-08
MAR-003  code-helper    1.8.2    medium  APPROVED  APPROVED  -
deploy check, same model name and version but a swapped artifact:
  naive (name only): True
  gated (by hash):   False - artifact hash differs from every approved artifact (silent swap or unapproved version)

=== AI incident triage (incident_triage.py) ===
incident naive  triage category                                         clock flags for Module 08
INC-01   SEV4   SEV1   Prompt injection / goal hijack                   personal_data_breach,eu_personal_data,india_personal_data,india_reportable_cyber_incident
INC-02   SEV4   SEV2   Biased or wrong decisions about people           eu_high_risk_provider,eu_serious_incident
INC-03   SEV4   SEV3   Data uploaded to an unapproved AI service        -
INC-04   SEV4   SEV4   Prompt injection / goal hijack                   -
INC-05   SEV2   SEV2   Stolen model gateway keys or connector tokens    india_reportable_cyber_incident

=== AI policy pack (policy_lint.py) ===
8 policies, 87 testable requirements, findings: none
```

Read the naive column: the "send it to the ML team" approach calls an ongoing data leak SEV4. That is how clocks are missed.

### Step 2: One request in detail

```powershell
python 07-ai-governance/lab/model_approval.py 07-ai-governance/lab/fixtures/model_requests.yaml
```

```text
MAR-001  cv-summarizer      2.3.0     high     APPROVED
MAR-002  cv-summarizer      latest    high     REJECTED
          MA-01 version 'latest' / hash not pinned to one artifact
          MA-02 model card has 4 open validator finding(s)
          MA-03 fairness evaluation is 'missing' (must be 'pass' for high)
          MA-03 security evaluation is 'missing' (must be 'pass' for high)
          MA-04 no linked risk entry accepted by its owner
          MA-05 vendor assessment from 2025-06-10 is older than 365 days
          MA-07 requester 'a.rao' approved their own request as 'security'
          MA-06 missing approval from: risk_owner, security
          MA-08 no tested rollback to the previous approved version
MAR-003  code-helper        1.8.2     medium   APPROVED
```

### Step 3: Triage the incidents

```powershell
python 07-ai-governance/lab/incident_triage.py 07-ai-governance/lab/fixtures/incidents.yaml
```

```text
INC-01  SEV1 Prompt injection / goal hijack                   LLM01+ASI01
        why: ongoing: sensitive data exposed, unauthorized actions taken
        first action: Disable the affected tools or connector (kill switch); keep the model read-only
        clock flags for 08: personal_data_breach, eu_personal_data, india_personal_data, india_reportable_cyber_incident
...
INC-05  SEV2 Stolen model gateway keys or connector tokens    LLM02+LLM06+ASI03
        why: sensitive data exposed, privileged access; containment verified: severity reflects the contained state
        first action: Rotate and revoke keys/tokens; set spend and rate limits
        clock flags for 08: india_reportable_cyber_incident
```

Now feed INC-01's flags into Module 08: `python 08-ai-compliance/lab/demo.py` section 4 shows the clocks that start (CERT-In 6 hours first).

### Step 4: Run the tests

```powershell
python -m pytest 07-ai-governance/lab/test_model_governance.py -v
```

Read `test_silent_model_swap_cannot_deploy`, `test_ai_involvement_alone_does_not_change_severity` and `test_ongoing_leak_stays_sev1_until_containment_is_verified`.

### Step 5: Break it yourself (predict, then run)

1. In MAR-001, change one approval so `security` is signed by `a.rao`. Which code appears, and does the request still pass?
2. Set MAR-003's tier to `high`. Which gates now fail?
3. In INC-05, set `containment_verified: false`. What severity now, and why is that correct?
4. Remove `india` from INC-01's jurisdictions. Which clocks disappear?

### Step 6: Retire the CV summarizer (section 2.5)

The CV summarizer (`cv-summarizer` 2.3.0 for system AI-002, restricted data with personal data) is being replaced. Two plans for the same retirement: the one many teams actually write, and a governed one.

```powershell
python 07-ai-governance/lab/model_retirement.py 07-ai-governance/lab/fixtures/retirement_plan_vulnerable.json
```

```text
Retirement of cv-summarizer 2.3.0 for AI-002 (restricted data, personal data: True)
naive view (endpoint off = retired): DONE
audit: OPEN - 20 finding(s)
  RET-01  hash-scan  unmanaged copy, not in the plan: nfs://gpu-eval.example/scratch/cv-summarizer-2.3.0-q4.gguf
  RET-01  hash-scan  unmanaged copy, not in the plan: laptop://LT-0042.corp.example/Users/dev/Downloads/cv-summarizer-2.3.0.safetensors
  RET-04  W1         key kms-ai002-models is 'enabled', not scheduled for deletion
  RET-06  W1         'a.rao' verified their own work
  RET-03  A1         'logical_delete' is too weak for restricted data (purge, crypto-erase or destroy)
  RET-06  A1         no verification record (who checked, when, what evidence)
  RET-02  C1         no valid disposition for checkpoint at s3://training.example/cv-summarizer/run-17/
  RET-03  V1         destroy is not possible for logical (cloud) storage; use crypto-erase
  RET-07  P1         archived copy has no retention end date
  RET-07  E1         copy kept for legal hold with no hold reference
  RET-04  B1         key kms-shared-backup is 'enabled', not scheduled for deletion
  RET-04  B1         key kms-shared-backup also protects other data sets: deleting it is not possible
  RET-04  VC1        key kms-ai002-models is 'enabled', not scheduled for deletion
  RET-08  VC1        vendor-side copy has no written deletion confirmation
  RET-05  K1         api_key 'gateway key ai002-prod' is still active
  RET-06  K1         no verification record (who checked, when, what evidence)
  RET-05  N1         non_human_identity 'sp-cv-summarizer-prod' is still active
  RET-06  N1         no verification record (who checked, when, what evidence)
  RET-05  D1         DNS record disabled at the target but the name still points there (dangling DNS)
  RET-09  signoff    missing sign-off from: privacy, security
```

Read the second line: the naive view ("the endpoint is off") already calls it done. The quantised copy on the eval cluster and the laptop copy were found only because the plan includes a **hash scan**; nobody remembered them. Now run the governed plan (`retirement_plan_governed.json`): `audit: CLOSED - 0 finding(s)`. Compare the two JSON files item by item, and note that the governed plan revokes keys, identities, the endpoint and DNS on 2026-12-09, a day before the first copy is deleted.

Then the registry side: `retire_model()` marks every approval of the model for that system as RETIRED (the records stay, as evidence), so the deploy check from Step 1 refuses even the exact approved hash. `audit_retirement(plan, registry)` adds RET-10 while the model is still approved.

```powershell
python -m pytest 07-ai-governance/lab/test_model_retirement.py -v
```

Thirteen tests. Read `test_retire_model_blocks_deployment_of_the_exact_approved_artifact`, `test_copy_found_only_by_the_hash_scan_blocks_closure` and `test_crypto_erase_fails_on_a_shared_key_or_a_key_that_is_still_enabled`. Predict first: in the governed plan, set D1's `status` to `disabled`. Which code appears, and why is a disabled target with a live DNS name worse than a live endpoint?

### Stretch goals

- Add a `change_type` rule: `patch` with the same tier may skip the fairness eval if the eval dataset is unchanged; prove it with a test.
- `retire_model()` now exists (Step 6). Next: add a `derived_from` field to plan items and make the audit fail when a child model (adapter, distilled or merged model) of the retired one is in the registry lineage but not in the plan.
- Write a playbook for one category (for example knowledge poisoning) using the Incident Response Policy structure, then run it as a tabletop (Module 08, Lesson 04).

---

## 5. Real-world scenarios

**Scenario A: the vendor update nobody approved (hypothetical).** Answers from the support assistant change style and start leaking internal ticket notes after the provider updates its default model.
- *What went wrong:* the app used a floating "latest" alias; no change notice; no drift monitor.
- *Investigate:* gateway logs for model ID changes; compare outputs before and after; check the contract's change-notice clause.
- *Fix:* pin a dated model ID; re-approve; add drift alerts; enforce APR-01 and TPR-04.

**Scenario B: the fine-tune that skipped review (hypothetical).** A data scientist pushes a new fine-tune with the same version label "to fix a typo".
- *What went wrong:* the deploy step matched on name and version only.
- *Investigate:* registry vs deployed hash; who pushed; what changed in the training data.
- *Fix:* `can_deploy` by hash; separation of duties; lineage in the model card.

**Scenario C: the injection treated as a bug (hypothetical).** A support agent reports the assistant "behaving strangely" after reading a customer email. Three days later the team finds it forwarded conversation history to an outside address.
- *What went wrong:* triage by technology ("AI quirk") instead of impact; no clock flags; evidence overwritten by redeploys.
- *Fix:* impact-based triage; kill switch; evidence preservation before changes; GDPR and CERT-In clocks started at awareness.

**Scenario D: the retired model that answered again (hypothetical).** Eight months after a CV-screening model was retired, the SOC sees sign-ins by its old service principal from a cloud VM nobody recognises, and a bill for model calls on an API key that "was deleted".
- *What went wrong:* retirement meant "endpoint disabled". The service principal and the key were never removed, a quantised copy stayed on an eval cluster, and nobody watched the old identifiers.
- *Investigate:* sign-in logs for the identity, gateway logs for the key, a hash scan for the artefact, who had access to the eval cluster share.
- *Fix:* treat it as an incident (stolen credential plus restricted data); revoke and delete; dispose of the copy; add the plan audit (L7) and the retired-identifier watchlist to the runbook.

---

## 6. Common mistakes

- Approval with no expiry, so a 2-year-old model runs unchanged against today's attacks.
- Re-using the same model approval across systems with different tiers.
- No rollback plan, so the only containment is a full outage.
- Severity lowered on "containment requested".
- Not recording near misses: you lose proof that controls work.
- Retiring a model by disabling its endpoint, and leaving its keys, identities, DNS name, snapshots and laptop copies behind.
- Deleting the inventory record of a retired system, so nobody can later prove what it was or that it was disposed of.
- Claiming crypto-erase with a key that also protects other data, or one that was never actually deleted.

---

## 7. Interview preparation

<details><summary><b>Q1. Design a model approval process for a company with 40 AI use cases.</b></summary>

A model registry; requests that pin artifact hashes; tiered gates (documentation, evaluations, risk acceptance, vendor assessment, approvers by tier, separation of duties, rollback); expiring approvals; and a deploy step that refuses any artifact without a matching unexpired approval. Low tier is automated; only high and critical go to people.
</details>

<details><summary><b>Q2. Why approve a hash and not a model name?</b></summary>

Names and version labels can point to different files over time (provider updates, retraining, tampering). Only a content hash (or an immutable provider model ID) proves the deployed artifact is the one that was tested and approved.
</details>

<details><summary><b>Q3. How do you govern a vendor API model you cannot hash?</b></summary>

Pin the most specific immutable model ID available; contract for change notice and version support; re-run your evaluation suite on schedule and on any ID change; monitor output drift; treat an unannounced change as an incident.
</details>

<details><summary><b>Q4. What are your AI incident severity criteria?</b></summary>

Impact: data sensitivity and whether it left, privileged access, unauthorized actions, number of people harmed, critical infrastructure, and whether it is ongoing. AI involvement alone is not a criterion. Downgrade only after verified containment.
</details>

<details><summary><b>Q5. What evidence do you preserve in an AI incident?</b></summary>

Prompts and outputs, retrieved document IDs, tool-call logs, model and index versions with hashes, agent memory snapshot, gateway and identity logs, and the timeline. Preserve before you roll back or redeploy.
</details>

<details><summary><b>Q6. How does AI incident triage connect to legal reporting?</b></summary>

Triage sets the facts that start clocks: personal data breach (GDPR 72 hours; DPDP), reportable cyber incident in India (CERT-In 6 hours), serious incident of an EU high-risk system (AI Act Art 73). The clock starts at awareness, so triage must flag these in the first hour.
</details>

<details><summary><b>Q7. Scenario: a red-team canary was blocked by your tool broker. Is it an incident?</b></summary>

It is a near miss (SEV4): record it, confirm the control worked, add the payload to the regression suite, and check whether it came from a real attacker. No containment and no legal clock.
</details>

<details><summary><b>Q8. What does lifecycle governance add beyond a release gate?</b></summary>

Intake (should we build it), design reviews, change control after release, monitoring and incident handling, periodic re-approval, and retirement. Most AI risk appears after launch through change and drift.
</details>

<details><summary><b>Q9. How do you retire an AI system safely?</b></summary>

Tell users and give an alternative; disable endpoints, keys and agent identities; remove approvals; archive documentation and evidence; apply retention to data, logs, indexes and backups; confirm vendor deletion; close risk entries with a note (NIST GOVERN 1.7).
</details>

<details><summary><b>Q10. Explain the kill switch to an executive.</b></summary>

"Every high-risk AI system has a tested off switch for its risky parts, like the tools that send email or move money. If something goes wrong, on-call staff can turn those parts off in minutes while the rest keeps working or falls back to people."
</details>

<details><summary><b>Q11. Which OWASP 2026 entries matter most for model approval?</b></summary>

LLM04 Supply Chain (was LLM03:2025) and LLM05 Data and Model Poisoning (was LLM04:2025), plus OWASP ASI04 Agentic Supply Chain and MCP04 for tools and servers. Approval gates are the supply-chain control at the model layer.
</details>

<details><summary><b>Q12. What does the CERT-In AI audit guideline expect for model risk management?</b></summary>

Among other things: a model registry, model cards, version control, independent validation proportionate to tier (validation separate from the development team at Tier 3), monitoring and decommissioning protocols. The pre-audit request list asks for a model registry export and model cards for all in-scope models.
</details>

<details><summary><b>Q13. List every copy you would look for when retiring a fine-tuned model.</b></summary>

Final weights, adapters, quantised variants, checkpoints, any distilled or merged children, container images with weights inside, registry entries, training and eval sets, vector indexes and their snapshots, caches, prompt logs, agent memory, backups and DR copies, laptops and notebooks, and the vendor-hosted fine-tune. Plus the ways in: API keys, non-human identities, KMS grants, endpoints, gateway routes, DNS records and firewall rules. I find them with a hash scan and the lineage in the registry, not from memory.
</details>

<details><summary><b>Q14. When is crypto-erase a valid disposal method, and when is it not?</b></summary>

It is a purge method under NIST SP 800-88 Rev. 2 and often the only purge available for cloud storage. It works only if the key protects just this data set, the data was encrypted with it from the start, every copy of the key (HSM backups, escrow, BYOK source material) is destroyed, and the key really reaches the deleted state after the waiting period. A shared key, a late-encrypted data set or a key that stays enabled means nothing was erased.
</details>

<details><summary><b>Q15. A colleague's AI agent reports "old model fully decommissioned". What do you check?</b></summary>

The evidence, not the summary: hash-scan output with no hits outside archive locations, KMS key-state export with dates, the IdP audit log for the deleted identity, a failed call to the old endpoint from inside and outside, the DNS zone export, the vendor's deletion certificate, and the registry refusing the hash. Then I check the order: access revoked before copies were deleted, and verification signed by someone other than the person who did the work.
</details>

<details><summary><b>Q16. Retention says keep, privacy says erase. How do you retire an AI system that made decisions about people?</b></summary>

Separate the records from the copies. Decision logs and approval records are kept for the required period (EU AI Act logs at least six months, provider documentation 10 years, CERT-In ICT logs 180 days, DPDP Rules logs one year), with people pseudonymised and an end date set. The model, its data copies and derived artefacts are disposed of, because the purpose is over (DPDP s.8(7)). Legal holds override both and need a reference.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can describe the nine lifecycle stages and their gates.
- [ ] I can explain each approval gate MA-01..08 and why the deploy check uses a hash.
- [ ] I can triage an AI incident by impact and name the clocks it starts.
- [ ] I can list every copy and every way in for a model being retired, and say in which order they are handled.
- [ ] I ran `model_retirement.py` on both plans and can explain each RET code.
- [ ] `python -m pytest 07-ai-governance` passes.
- [ ] Week 30 journal: one model approval request and one incident triage for my capstone.

## 9. References

- US Federal Reserve SR 11-7, Guidance on Model Risk Management: https://www.federalreserve.gov/boarddocs/srletters/2011/sr1107.htm
- NIST AI RMF Playbook (GOVERN 1.7, 4.3; MANAGE 2.3, 2.4, 4.1, 4.3): https://airc.nist.gov/
- OWASP Top 10 for LLM Applications 2026 and Agentic Top 10: https://genai.owasp.org/
- OWASP MCP Top 10: https://owasp.org/www-project-mcp-top-10/
- AI Incident Database: https://incidentdatabase.ai/ · OECD AI Incidents Monitor: https://oecd.ai/en/incidents
- CERT-In (incident reporting Directions, AI audit guidelines): https://www.cert-in.org.in/
- NIST SP 800-88 Rev. 2, *Guidelines for Media Sanitization* (September 2025): https://csrc.nist.gov/pubs/sp/800/88/r2/final
- Microsoft Learn, *Prevent dangling DNS entries and avoid subdomain takeover*: https://learn.microsoft.com/azure/security/fundamentals/subdomain-takeover
- AWS KMS Developer Guide, *Create an alarm that detects use of a KMS key pending deletion*: https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys-creating-cloudwatch-alarm.html
- Morris et al., *Text Embeddings Reveal (Almost) As Much As Text* (2023): https://arxiv.org/abs/2310.06816
