# Multi-Cloud Control Matrix, Shared Responsibility and Architecture Decisions

> **Module:** 09 · Enterprise AI Security Architecture · **Weeks:** 28 · **Time:** ~10 hours
> **You will:** prove that one security outcome is met on AWS, Azure and Google Cloud, explain who is responsible for what in managed AI services, record decisions as ADRs, and run a design review that ends in a clear gate decision.

| | |
|---|---|
| **Prerequisites** | Lessons [01](01-enterprise-ai-reference-architecture.md)–[04](04-gcp-ai-security.md) |
| **Lab** | [`lab/control_matrix.yaml`](lab/control_matrix.yaml), [`lab/reviewer.py`](lab/reviewer.py), [`lab/test_control_matrix.py`](lab/test_control_matrix.py), [`lab/sourcing/ai_sourcing_adr.py`](lab/sourcing/ai_sourcing_adr.py) (build vs buy and key ownership, sections 2.9 and 2.10) |
| **Maps to** | NIST AI RMF (GOVERN, MANAGE) · ISO/IEC 42001 (AI management system) · CIS Controls v8 · CSA AI Controls Matrix v1.1 · Google SAIF / CoSAI Risk Map · Databricks DASF v3.0 · CISA/NSA/FBI joint AI guidance (2024–2026) · NIST SP 800-57 Part 1 Rev. 5 (key management) |

---

## 1. Why this matters

- **2019, Capital One on AWS:** the cloud provider's services worked as designed. The breach came from the customer's side of the shared-responsibility line: a web application bug and an over-permissioned role.
- **2024, Snowflake customer accounts:** attackers (tracked by Mandiant as UNC5537) used stolen credentials to log in to many customers' Snowflake accounts that had no MFA. Investigations reported no breach of Snowflake's own platform. Identity configuration was the customers' job.
- **2024, Moffatt v. Air Canada (British Columbia Civil Resolution Tribunal):** the airline was held responsible for wrong refund advice given by its website chatbot. You cannot hand accountability for an AI's output to the AI, or to its vendor.
- **2023, Microsoft AI research SAS token:** a customer-side token setting, not a flaw in Azure Storage, exposed 38 TB of data.

Every one of these is a **"we thought someone else handled that"** failure. A control matrix and a clear shared-responsibility map stop that thinking.

---

## 2. Understand it

### 2.1 Outcome first, product second

The most common multi-cloud mistake is to compare **product names** ("Bedrock = Azure OpenAI = Vertex AI"). Instead, write the **security outcome** first, then find how each cloud delivers it, then record what is different.

![Module 09 map](../images/09-module-overview.svg)

Example: outcome **NET-01 "model endpoints are reached privately; public access is off"**.

| | AWS | Azure | Google Cloud |
|---|---|---|---|
| Private path | Interface VPC endpoint (PrivateLink) | Private Endpoint (Private Link) | Private Service Connect |
| "Close the public door" | No switch on Bedrock. Deny calls without `aws:SourceVpce` (SCP / identity policy); data-perimeter patterns | `publicNetworkAccess: Disabled` on the resource | VPC Service Controls perimeter (enforced at the API) |
| Anti-exfiltration with stolen credentials | Partial: endpoint and resource policies, SCPs | Partial: network rules; network security perimeter (check status) | Strong: VPC-SC blocks use from outside the perimeter |
| Equivalence | **Partial**: needs extra policy work | **Equivalent** for the path | **Equivalent**, plus stronger exfiltration control |

So the honest statement is **"equivalent outcome, different mechanisms, with these gaps"**, never "the same".

### 2.2 Differences that matter in AI platforms

| Topic | What differs | Why you care |
|---|---|---|
| Key-based auth | Azure AI services accept keys unless `disableLocalAuth` is set. AWS has added API-key options for Bedrock (check current docs). Google has developer API keys outside Vertex AI. | Keys can be stolen and reused anywhere. Find and disable or restrict them on every cloud. |
| Content logging defaults | Bedrock invocation logging is opt-in; Google Data Access logs are off by default; Azure needs diagnostic settings | "We have logs" must be checked per cloud. |
| Provider retention | Abuse-monitoring storage, caching and stateful features differ (check current terms) | Privacy assessments and contracts differ per provider. |
| Guardrails | Bedrock Guardrails, Prompt Shields, Model Armor detect different things with different quality | Measure each with **your own** evaluation set; never assume equal detection. |
| Perimeters | VPC-SC (Google) has no exact equivalent; AWS uses data-perimeter policies; Azure is adding network security perimeter | The same attack (stolen credential from outside) has different outcomes. |
| Agent and tool services | AgentCore, Foundry Agent Service, Agent Engine: young, fast-changing products | Re-review often; keep your own broker and policies. |

### 2.3 The control matrix as code

The lab's [`control_matrix.yaml`](lab/control_matrix.yaml) has 26 controls in eight families (identity, network, data, guardrails, gateway, tools-agents, logging, operations). Each row has:

- `id`, `family`, `title`, `severity`,
- `outcome`: the cloud-neutral statement,
- `responsibility`: `customer`, `shared` or `provider`,
- `check`: the reviewer function that tests an architecture file,
- `owasp_llm` (OWASP Top 10 for LLM Applications **2026** numbering), `owasp_asi` (OWASP Top 10 for Agentic Applications 2026), `owasp_mcp` (OWASP MCP Top 10, beta) and `cis_v8` mappings. A test checks that every id is a valid id of its list,
- `clouds.aws|azure|gcp.services` and `.evidence`: how to deliver it and what proof an auditor wants.

Because it is code, it has **tests** ([`test_control_matrix.py`](lab/test_control_matrix.py)): every control must map to all three clouds, have evidence, have an automated check, and every check must belong to exactly one control. The matrix can never quietly lose a cloud or a check.

### 2.4 Shared responsibility for AI services

![Shared responsibility for AI services](../images/09-shared-responsibility-ai.svg)

All three providers publish shared-responsibility models (AWS shared responsibility model, Microsoft's AI shared responsibility model, Google's "shared fate"). The pattern for AI:

- **Always yours, in every model:** your data and its classification, your users and identities, your configuration, your prompts, RAG data, tools and agents, how people use the AI, and your incident response.
- **Shared:** guardrails (provider builds the feature, you enable and tune it), logging (provider produces logs, you route, keep and watch them), network isolation features.
- **Provider's:** model training and safety tuning (for managed models), hosting infrastructure, physical security. You verify these with their attestations (SOC 2, ISO 27001, ISO/IEC 42001 where offered), not by trust.

The `responsibility` column in the matrix records this per control. In the lab matrix, most AI controls are `customer` or `shared`: **managed AI does not mean managed security.**

### 2.5 Architecture decision records (ADRs)

An ADR is a short document that records **one** significant decision. Michael Nygard's original format has Title, Status, Context, Decision and Consequences. For security architecture, add options, residual risk, owner and review date:

```markdown
# ADR-007: Enforce a VPC Service Controls perimeter around the Vertex AI project

- Status: Accepted (2026-05-04)   Owner: platform-security   Review by: 2026-11-04
- Context: Confidential runbooks and tenant data are embedded in Vector Search. A stolen
  service-account credential must not be usable from outside our network (control NET-01,
  NET-02). Ingestion runs nightly from a CI project.
- Options:
  1. IAM only (simple; does not stop stolen credentials).
  2. PSC only (private path; public API still usable with a credential).
  3. VPC-SC perimeter + PSC (strong; needs ingress rules and a dry-run period).
- Decision: Option 3. Dry-run for 3 weeks, then enforce. Ingress rule only for the
  ingestion service account and the deploy identity.
- Security consequences: exfiltration with stolen credentials blocked; Policy Denied logs
  become a detection source. New integrations need a perimeter change (reviewed).
- Residual risk: an insider with access inside the perimeter; tracked in RISK-031.
- Portability impact: no direct equivalent on AWS/Azure; see matrix NET-01 notes.
```

Write ADRs for decisions that are **hard to reverse** or **change the risk**: provider choice, isolation model per tenant, key ownership, logging of content, exceptions to controls.

### 2.6 Portability without losing controls

- An **AI gateway** gives apps one API and makes switching models easier. Good.
- But an abstraction that hides provider-specific security (for example, it cannot pass a guardrail ID or a private endpoint) **removes** controls. Bad.
- Multi-cloud **adds** attack surface: more identities, more consoles, more logs. Choose it for a reason (regulation, resilience, a model only available on one cloud), and record that reason in an ADR, together with an **exit strategy**.

### 2.7 Ten requirements that do not depend on the cloud

Whatever the provider, the design must show:

1. Central identity and short-lived credentials (human, CI/CD, runtime, ingestion, retrieval, MCP server and agent identities kept separate).
2. Private network paths where feasible, and controlled egress.
3. Encryption in transit and at rest, with a managed key lifecycle (owner, rotation, separation of duties, backup and recovery).
4. Separate environments (dev / test / prod) in separate accounts, subscriptions or projects.
5. Data classification and **residency**: which region holds which data, and no cross-region or cross-provider transfer without a data-flow review.
6. Centralized audit logs with retention and access control.
7. Model and dataset inventory with provenance ([Module 06](../06-ai-devsecops/)).
8. Per-tenant authorization and isolation.
9. Quotas, budgets and abuse monitoring.
10. Backup, recovery, incident response and an **exit strategy** from each provider.

### 2.8 Industry and government AI security frameworks compared

Your control matrix needs an external reference so reviewers trust it. Customers, auditors and vendors will name one of the frameworks below. They overlap heavily; the skill is knowing what each one is *for*. Facts checked on each publisher's own site in December 2026.

#### Industry frameworks: risks and controls

| | **CSA AI Controls Matrix (AICM)** | **Google Secure AI Framework (SAIF)** | **Databricks AI Security Framework (DASF)** |
|---|---|---|---|
| Publisher and type | Cloud Security Alliance; vendor-neutral **control catalogue** (the AI sibling of the CSA Cloud Controls Matrix) | Google; **risk and control map** with a responsibility split | Databricks; **risk-to-control compendium** for the whole AI system, written to be platform-agnostic |
| Current version | **v1.1** (announced July 2026): **247 control objectives in 18 domains** (v1.0 had 243), synchronised with CCM v4.1; one domain is Model Security | **15 risks** and **24 controls** in six groups (Data, Infrastructure, Model, Application, Assurance, Governance). **SAIF 2.0** (October 2025) added an agent risk map and three agent principles: well-defined human controllers, carefully limited powers, observable actions and planning | **v3.0** (20 March 2026): **97 risks, 73 controls, 13 components**. v3.0 added *agentic AI* as component 13 (agent core, MCP server, MCP client) with 35 new risks and 6 new controls |
| Who does what | Controls are tagged by role and stakeholder; CSA publishes implementation and auditing guidelines | Each risk names who mitigates it: **model creator**, **model consumer** or both | Controls are mapped to the 13 AI system components, from raw data to agents |
| Assurance route | **AI-CAIQ** questionnaire (320 questions in v1.1) and **STAR for AI** (Level 1 self-assessment, Level 2 third-party audit) | No certification; Google also gave the risk-map data to **CoSAI** (Coalition for Secure AI, an OASIS Open Project) in September 2025, published as the open **CoSAI Risk Map** | No certification; licensed CC BY-SA 4.0, distributed as a document and spreadsheet |
| Mappings published | ISO/IEC 42001, EU AI Act, NIST AI RMF / AI 600-1 and others, with gap analysis | Links to its own risk and control pages | Cross-references to MITRE ATLAS, OWASP, NIST and others |
| Best used for | The **rows** of your control matrix and vendor questionnaires; evidence for auditors already using CSA STAR | Explaining **who owns which risk** in a managed AI service (pairs with the shared-responsibility table in 2.4) | A practitioner checklist per component, especially for data platforms and **agents with MCP** |

**How they fit this lesson's matrix:** keep your own control IDs (the matrix in [`lab/control_matrix.yaml`](lab/control_matrix.yaml)) and add a reference column for whichever external framework your customers ask for. AICM is the usual choice for that column, because it is a catalogue of controls; SAIF and DASF are better as checklists during the design review (section 3) to find risks your matrix does not yet cover. CSA reports its own AICM-to-NIST AI RMF mapping as mostly partial or full gaps, so a NIST mapping cannot be derived from AICM alone; keep the NIST mapping from [Module 07 Lesson 03](../07-ai-governance/03-ai-risk-management.md#23-nist-ai-rmf-govern-map-measure-manage) as a separate column.

#### Government joint guidance (CISA, NSA, FBI and international partners)

These are free, short and written for operators. Each "asks you to do" a handful of concrete things; our summary in our own words:

| Guidance (date, lead authors) | What it asks you to do | Where in this repo |
|---|---|---|
| ***Deploying AI Systems Securely*** (April 2024; NSA's AI Security Center with CISA, FBI and Five Eyes partners) | Get a threat model from the developer; validate the system before deployment; least privilege and zero trust around the AI system; protect model weights (limit access, encrypt, hardware-protected keys); sandbox model execution; test for adversarial weakness after changes; keep rollback; log and monitor; inspect imported models before use | This module's lessons 01 and 06; [AI infrastructure and MLOps security](../06-ai-devsecops/ai-infrastructure-and-mlops-security/README.md) |
| ***AI Data Security: Best Practices for Securing Data Used to Train & Operate AI Systems*** (22 May 2025; NSA's AI Security Center, CISA, FBI and partners) | Treat three data risks explicitly: the **data supply chain**, **maliciously modified ("poisoned") data** and **data drift**. Track provenance (ideally a signed, append-only record of changes); verify integrity with hashes and digital signatures; use trusted infrastructure; classify and encrypt data; test data quality to find the source of drift | [Model threats (poisoning)](../02-llm-security/model-threats/README.md), [CI/CD and AI-BOM](../06-ai-devsecops/cicd/README.md), [data governance policy](../07-ai-governance/policies/04-ai-data-governance-policy.md) |
| ***Principles for the Secure Integration of Artificial Intelligence in Operational Technology*** (3 December 2025; CISA and Australia's ASD ACSC, with NSA AISC, FBI, and Canadian, German, Dutch, New Zealand and UK agencies) | Four principles: **understand AI** (train staff on its risks); **assess AI use in OT** (business case, OT data risks); **establish AI governance** (frameworks, continuous testing, compliance); **embed safety and security** (keep a human in control, transparency, put AI in the incident response plan) | [Cybersecurity track 14](../cybersecurity-track/14-defending-against-ai-driven-attacks/) (containment), [agent permissions](../05-agent-security/permissions/README.md) (human approval) |
| ***Careful Adoption of Agentic AI Services*** (1 May 2026; CISA, ASD ACSC and US and international partners) | Start with low-risk, non-sensitive agent use cases; avoid broad or unrestricted permissions, especially to sensitive data and critical systems; fold agent security into the existing security model and risk posture | [05-agent-security](../05-agent-security/), [Lesson 07 (AI IAM and zero trust)](07-centralized-ai-iam-and-zero-trust.md) |

**A practical pattern:** in a design review, open the matching government guide as a checklist (deployment, data, OT or agents) next to the reviewer's findings. Any item you cannot show evidence for becomes either a matrix row or a dated exception in an ADR.

The full map of NIST documents (AI RMF, AI 600-1, AI 800-1, the Cyber AI Profile and the SP 800-53 overlays) is in [Module 07 Lesson 03, section 2.9](../07-ai-governance/03-ai-risk-management.md#29-the-wider-nist-and-partner-map-where-each-document-lives-in-this-repo).

### 2.9 Build vs buy for a whole AI system: an ADR that rules out before it scores

"Which model?" is the small question. The big one is how you source the **whole system**: buy a finished product, call a hosted model, run open weights yourself, or fine-tune. Each moves a different set of jobs to the vendor, and none moves the accountability.

| Option | What you get | What stays yours (always) | Security questions that decide it |
|---|---|---|---|
| **SaaS AI product** (a copilot inside an app you subscribe to) | A finished feature | The data you put in, who has access, tenant settings, how outputs are used in decisions | Where are prompts, logs, abuse-monitoring copies and support access located? Is your data used for training? Tenant isolation, admin controls, log export, sub-processors, exit |
| **Hosted model API** (a managed foundation model) | A model as a service | Prompts, retrieval, tools, guardrails, identity, logging, the app | Region pinning, retention and caching terms, private networking, customer-managed keys for stored artefacts, version pinning |
| **Self-hosted open-weight model** | Weights you run on your GPUs | Everything above, plus patching, GPU isolation, weight protection, licence terms, evaluation | Every copy of the weights inventoried and protected, model file scanning (pickle and friends), licence restrictions, the skills to run it |
| **Fine-tune** (vendor-hosted or your own) | A model adapted to your data | The training data rights, the tuned weights (a new restricted asset), re-approval of every new tune | Where the tuned weights live and who can call them, deletion on exit ([Module 07 Lesson 06 §2.5](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#25-decommissioning-and-disposal-is-it-really-gone)), whether the vendor may reuse your data |

**The method, in order:**

1. **Write the hard limits first.** Legal and residency (which regions may hold or process the data, including abuse-monitoring and support copies), the data class the option must be approved for, contract terms (no training on your data, breach notice, sub-processor list, audit rights), the key control you need (section 2.10) and an exit plan (export of logs, eval sets and tuned artefacts; deletion on exit). In India, DPDP s.16 allows transfers unless the government restricts a country, but stricter sector rules still apply ([Module 08 Lesson 02 §2.7](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md#27-dpdp-vs-gdpr-provision-by-provision)). One example: RBI's *Storage of Payment System Data* direction (6 April 2018) requires payment system providers to store the entire payment data only in India (check the current RBI text before relying on details).
2. **Rule out every option that breaks a hard limit, before any scoring.** A weighted score averages things out; a legal limit does not average. A brilliant SaaS product that processes data in a region you may not use is not "a 3.8 out of 5"; it is out.
3. **Agree the weights before anyone sees the scores** (otherwise people tune the weights to the answer they wanted), then score the survivors: security, quality on **your own** evaluation set (not the vendor's benchmark), time to value, total cost (GPUs, people and run cost, not only licence), and lock-in or exit cost.
4. **Record it as an ADR** (section 2.5 format): the ruled-out options with the limit each broke, the scores, the decision, residual risk, owner, review date and exit plan.
5. **Write down who stays accountable.** The buyer. The tribunal in *Moffatt v. Air Canada* (section 1) did not accept "the chatbot said it". Under DPDP the data fiduciary remains responsible for processing done on its behalf by a processor (s.8(1)); under the EU AI Act a deployer keeps deployer duties whoever built the system. A vendor clause that says "we are accountable" does not move that.

**A DBA way to see it.** Moving from Oracle on your own VMs to a managed database service hands over patching, backups and the hardware. It does not hand over the schema, the users and their grants, the data, or what the application does with it. Buying AI is the same deal.

**How to check a build-vs-buy recommendation** (from a vendor, a consultant or an AI assistant): does it list the options it ruled out and the limit each broke? Were weights fixed before scores? Is quality measured on your data? Does cost include people and exit? Is "the vendor is ISO/IEC 42001 or SOC 2 certified" being used in place of checking the certificate's scope? If the top-scoring option breaks a hard limit and still wins, the method is wrong, whatever the numbers say. The lab's `naive_best_score()` shows exactly that mistake.

### 2.10 Key ownership: who can decrypt your AI data, and who can lose it

Encryption at rest is on by default almost everywhere. The question for an AI system is **who controls the key** that protects the prompt logs, vector index, fine-tuned weights, uploaded files and agent memory, because the key holder decides who can read them, and whether you can destroy them.

| Model | Key material created and held by | What you can do | What it costs you | AWS | Azure | Google Cloud |
|---|---|---|---|---|---|---|
| **Provider-managed** | The provider | Nothing per key; you trust the provider's process | Least effort; no crypto-erase per data set, little audit visibility | AWS owned keys; AWS managed keys (legacy: AWS says no new services create them since 2021) | Microsoft-managed keys | Google default encryption |
| **Customer-managed (CMK)** | The provider's KMS or HSM, under **your** key policy | Grant and revoke use, disable, rotate, schedule deletion (crypto-erase), audit every use | Key policy, rotation and deletion are now your job | Customer managed keys in AWS KMS (optionally in a CloudHSM key store) | Customer-managed keys in Key Vault (Premium recommended minimum) or Managed HSM | CMEK in Cloud KMS (software or Cloud HSM keys) |
| **BYOK** (a CMK whose material you create and import) | You create it in your own HSM; a copy is imported into the provider's KMS | All of CMK, plus you hold the original material and can prove where it was generated | You must protect and back up that original yourself | KMS keys with imported key material | Import HSM-protected keys into Key Vault or Managed HSM | Imported key versions in Cloud KMS |
| **HYOK / external key manager** | You, outside the provider; the provider must call your key manager for each operation | Cut off the provider's access to your data by disconnecting | Your key manager's uptime becomes the AI system's uptime; latency; much more operations work | External key store (XKS): AWS itself calls this "hold your own keys" and warns the availability and latency risk exceeds the benefit for most workloads | Managed HSM external key management through a customer-run EKM proxy (wrap and unwrap only; not covered by the Managed HSM SLA) | Cloud EKM: the external key material never leaves your key manager; Key Access Justifications add a reason code to each request |

Names checked on docs.aws.amazon.com, learn.microsoft.com and docs.cloud.google.com in December 2026; these products change, so check the current pages. Two things are easy to confuse: Google's **CSEK** (you send the key with each request to Cloud Storage or Compute Engine) is not CMEK, and Microsoft 365's Double Key Encryption is a separate, document-level scheme. Which AI artefacts accept a CMK differs per service and per feature (fine-tuned models, files, indexes, agent threads): check each one, and record the ones that do not in the ADR.

**Choosing.** Match the key model to the data class and the threat. Provider-managed is fine for public and internal data. Confidential and restricted stores should be on CMK at least, **one key per data set** so you can crypto-erase one without destroying others. Pick BYOK when you must prove where the key was generated; pick HYOK only when a regulator or contract demands that the provider must never hold the key, and only with a highly available key manager and a tested outage runbook. Separate duties: the people and identities that administer a key should not be the ones that use it to decrypt.

**Key states (NIST SP 800-57 Part 1 Rev. 5, section 7).** A key moves through pre-activation, active, suspended, deactivated, compromised and destroyed, and every transition should be recorded. Two rules matter most: a compromised key is revoked and may only be used to process (decrypt or verify) data protected before the compromise, never to protect new data; and a key that is no longer needed goes to destroyed. Cloud KMS states map roughly: enabled ≈ active, disabled ≈ suspended, rotated-out versions still used to decrypt old data ≈ deactivated, and "pending deletion" (AWS) / soft-deleted (Azure) / "destroy scheduled" (Google) before destroyed. There is no cloud state called *compromised*: that one is your process. (NIST published an initial public draft of Rev. 6 for comment; check whether it has replaced Rev. 5 before you quote section numbers.)

**Rotation is not recovery.** Rotation gives the key new material for **new** encryptions. The old material is kept so old data still decrypts (AWS's KMS documentation describes exactly that), so rotation alone neither re-encrypts what already exists nor locks out someone who already has decrypt permission or old data keys. And rotation cannot save you when the key is lost: Google's Cloud EKM documentation warns that rotating to a new version does not recover data when the current version is unavailable, and AWS warns that a lost external key makes its ciphertext unrecoverable. Recovery is a separate control: deletion protection (waiting period, soft delete and purge protection), backups of any key material you hold (the BYOK original, HSM backups), and a restore drill you have actually run.

**A key leaks. The order:**

1. **Contain:** remove the path that leaked. Revoke the grant or role that let the attacker call decrypt, disable the key if you can afford the outage, block the identity, stop using exposed key material.
2. **Scope from the logs:** which principals used the key, for which resources, from where and when (CloudTrail for AWS KMS, Key Vault diagnostic logs on Azure, Cloud Audit Logs on Google, where Data Access logs for Cloud KMS must have been enabled beforehand). This tells you which data is exposed and who must be told.
3. **Re-encrypt and rotate:** create a new key, re-encrypt the data (re-wrapping the data keys is enough only if the data keys themselves did not leak), then deactivate the old key and destroy it once nothing needs it.
4. **Verify and record:** alarm on any further use of the old key, record each state transition, and add the case to the incident timeline.

Rotating first feels like action but changes nothing for data already encrypted and leaves the leaked path open; the lab flags that runbook (KEY-04).

**A DBA way to see it.** Oracle TDE keeps a master encryption key in a keystore (wallet or HSM). Rekeying the master key re-wraps the table and tablespace keys; it does not re-encrypt the data. Lose the keystore and its backups and the data is gone. That is CMK, rotation and "rotation is not recovery" in one product you already know.

**What the SOC watches:** key policy and grant changes, keys disabled or scheduled for deletion, decrypt calls from new principals or unusual volume, use of a key that is pending deletion (AWS documents a CloudTrail-based alarm for it), and any encryption of your data with a key you do not own.

---

## 3. Defend it

| Layer | Control | Type | What it buys you |
|---|---|---|---|
| L1 | Outcome-based control matrix with per-cloud mapping and evidence | Process | No "same name, different control" mistakes |
| L2 | Automated architecture review in CI against the matrix; fail on critical/high | **Hard** (for the pipeline) | Gaps blocked before production |
| L3 | Matrix tests: every control maps to all clouds and has a check | **Hard** (for the matrix) | The matrix cannot silently decay |
| L4 | Cloud-native preventive policy: SCPs, Azure Policy (deny), Org Policy | **Hard** | Settings cannot drift in production |
| L5 | Time-bound exceptions with owner and expiry; no exceptions for critical | Process | Accepted risk is visible and temporary |
| L6 | ADRs for significant decisions, with review dates | Process | Decisions are explainable and revisited |
| L7 | Evidence collection per control (screenshots are not enough: exports, queries, test results) | Process | Audits are fast and honest |

### The design-review checklist

Use it in every AI design review. Each line maps to a control id so findings land in the same matrix.

| Area | Question | Control |
|---|---|---|
| Identity | Do users sign in with enterprise SSO, and is the tenant taken from the token? | IAM-04 |
| Identity | Are there any static keys (cloud keys, model API keys, SA keys)? | IAM-01 |
| Identity | Does each component have its own least-privilege identity? | IAM-02, IAM-03 |
| Identity | Does every non-human identity (agent, MCP server, pipeline) have a named owner? | IAM-05 |
| Identity | Do agents and tool gateways use their own identity or token exchange, never the user's token? | IAM-06 |
| Network | Can anything reach the model, index, agent or tools without the gateway? | NET-04 |
| Network | Are model endpoints and data stores private, with the public door closed? | NET-01, NET-02 |
| Network | Can agents and tools reach only allowlisted destinations? | NET-03 |
| Data | Is retrieval filtered server-side by tenant and groups before ranking? | DATA-03 |
| Data | Are confidential stores on customer-managed keys with rotation? | DATA-01, DATA-02 |
| Data | Have we recorded the provider's retention, caching and training terms? | DATA-04 |
| Guardrails | Are input and output screened, and are the results logged? | GR-01, GR-02 |
| Gateway | Does the gateway route only to approved models per data class, also during failover? | GW-01 |
| Gateway | Are response and semantic caches keyed by tenant? | GW-02 |
| Tools/agents | Is there one tool gateway with a registry, schemas and tenant checks? | TOOL-01 |
| Tools/agents | Do writes need a human who sees the exact action? | AGT-01 |
| Tools/agents | Are there step and cost limits and a tested kill switch? | AGT-02 |
| Logging | Do control-plane and model logs reach the SIEM? | LOG-01 |
| Logging | Are logs redacted, immutable and kept at least a year? | LOG-02 |
| Operations | Are there per-user/tenant quotas and budget alerts? | OPS-01 |
| Operations | Are remaining secrets in a secrets manager and rotated? | SEC-01 |
| Operations | Does the red-team suite run on every change and on a schedule, and is drift detected? | OPS-02 |
| Governance | Is the use case in the AI inventory, with a risk owner? | Module 07 |
| Governance | Are exceptions dated, owned and below critical? | reviewer exceptions |
| Decisions | Is there an ADR for the provider choice, isolation model and logging of content? | ADRs |

#### The architect's questions (add them to every AI design review)

The checklist above is about **controls**. These twelve questions are about **design reasoning**. They are adapted, in our own words, from the architect review checklist in the *AI Security Architecture Study Guide* (see "Further reading" in the module README). A reviewer should be able to answer each one from the design pack, not from memory.

| # | Question | Good answer looks like | Links to |
|---|---|---|---|
| 1 | Trifecta: does any single agent session have private data, untrusted input **and** an outbound channel? | One leg is removed, or a human gate sits on the outbound action | NET-03, AGT-01 |
| 2 | Where is every authorization decision made? | In code (PDP / broker), with the **end user's** identity, never by the model | DATA-03, TOOL-01 |
| 3 | Can you list every source that enters the context and its trust level? | A context trust map: system, user, internal-verified, external-untrusted | GR-01 |
| 4 | For each tool: narrowest scope, who approves it, is its definition pinned? | Registry entry with owner, scope, side-effect class, hash of the description | TOOL-01 ([Module 04](../04-mcp-security/)) |
| 5 | Does each agent have its own identity, and do downstream systems see the delegated user? | Agent identity + token exchange; audience-bound tokens | IAM-03, IAM-06 |
| 6 | Blast radius: if this agent is fully compromised, what is the worst outcome? | A short, written answer, and a design change that makes it smaller | AGT-01, AGT-02 |
| 7 | Do approvers see the real action (not the model's summary), and is approval fatigue managed? | Exact tool, arguments and untrusted sources shown; two people for high risk | AGT-01 |
| 8 | Is generated code or tool execution sandboxed, with no ambient secrets and restricted egress? | Sandbox per run, no network by default | NET-03 ([Module 05](../05-agent-security/)) |
| 9 | Are memory and RAG writes validated, scoped per tenant and user, and reversible? | Provenance, TTL, rollback; deletion propagates to embeddings | DATA-03 ([Module 03](../03-rag-security/)) |
| 10 | Can you trace any action end to end and stop an agent in under a minute? | Correlation IDs across components; a tested kill switch with a drill record | LOG-01, AGT-02 |
| 11 | Are models, prompts, MCP servers and dependencies inventoried, pinned and verified? | AI-BOM; approved-model routing; signed artifacts | GW-01 ([Module 06](../06-ai-devsecops/)) |
| 12 | Do automated red-team and regression evaluations gate every model, prompt or tool change? | The suite runs in CI on those changes and on a schedule | OPS-02 |

**Gate decision:** *pass* (no open critical/high), *pass with conditions* (open mediums with dated tickets), or *fail*. Write it down with the reviewer's name and date.

### What does NOT work on its own

- A matrix that lists product names without outcomes or evidence.
- A provider's compliance report as proof that **your** configuration meets a control.
- A one-time review without continuous enforcement (policy) and re-review on change.
- ADRs written after the fact to justify a decision nobody questioned.

---

## 4. Hands-on lab

### Step 1: Export the matrix for people who use spreadsheets

```powershell
python 09-enterprise-architecture/lab/reviewer.py --csv
```

Expected output (first lines):

```text
id,family,severity,responsibility,title,aws,azure,gcp
IAM-01,identity,high,customer,"Workloads use short-lived credentials, never static keys",IAM roles with STS temporary credentials; EKS Pod Identity or IRSA; IAM OIDC federation for CI,Managed identities; Entra workload identity federation; disableLocalAuth on Azure AI services,Attached service accounts; Workload Identity Federation (also for GKE); org policy iam.disableServiceAccountKeyCreation
IAM-02,identity,high,customer,"Runtime identities have least privilege (no wildcards, no admin)",Scoped IAM policies (e.g. bedrock:InvokeModel on named model ARNs); IAM Access Analyzer; SCPs,Azure RBAC with narrow built-in roles (e.g. Cognitive Services OpenAI User); PIM for humans,Narrow IAM roles (e.g. roles/aiplatform.user) at resource level; IAM recommender; deny policies
IAM-03,identity,medium,customer,One identity per component (no shared service identity),One IAM role per service or pod (EKS Pod Identity); separate roles per agent,One user-assigned managed identity per component; Entra Agent ID for agents (check current status),One service account per workload; Workload Identity Federation for GKE per namespace or KSA
```

Redirect it to a file (`> matrix.csv`) and open it in a spreadsheet. The YAML stays the source of truth.

### Step 2: Run all the module's tests

```powershell
python -m pytest 09-enterprise-architecture
```

Expected last line: `346 passed` (the time differs per machine; the count includes the gateway and posture labs from lessons 06 and 08 and the sourcing lab from Step 6 below). Read [`test_control_matrix.py`](lab/test_control_matrix.py) and [`test_reviewer.py`](lab/test_reviewer.py). Which test would fail if someone deleted the `gcp` mapping of `LOG-01`? Which would fail if someone wrote a new check but forgot to link it to a control?

### Step 3: Break the matrix (predict first)

1. In `control_matrix.yaml`, delete the `azure:` block of `GR-02`. Run the tests. Which tests fail?
2. Change `check: key_rotation` of `DATA-02` to `check: key_rotations`. Which test fails, with what message?
3. Add a typo field `sevrity: low` to any control. What happens, and why is "fail closed" the right behavior for a matrix too?

Undo your changes afterwards (or use a copy).

### Step 4: Write two ADRs

Pick two decisions from your AWS, Azure and GCP designs (weeks 25–27), for example "index per tenant vs shared index with filters" and "log prompt content or metadata only". Use the ADR format above. Each must name the options, the security consequences, the residual risk, an owner and a review date.

### Step 5: Run a design review

Use the checklist on one of your three designs (or on `vulnerable_aws.yaml` as a practice target). Record a gate decision: pass, pass with conditions, or fail.

### Step 6: Build vs buy and key ownership (sections 2.9 and 2.10)

The fixture [`lab/sourcing/ai_sourcing_options.json`](lab/sourcing/ai_sourcing_options.json) is a fake sourcing decision for an HR policy assistant at an Indian company: four options (SaaS, hosted API, self-hosted open weights, vendor fine-tune) and a key plan for its data stores.

```powershell
python 09-enterprise-architecture/lab/sourcing/ai_sourcing_adr.py
```

```text
naive (highest score wins): OPT-1
# ADR: sourcing for HR policy assistant (AI-007)
- Status: Proposed   Owner: platform-security   Review by: 2027-06-30
- Hard limits: regions ['india-central', 'india-south'], data class confidential, key control >= customer_managed, no-training clause, exit plan
- Ruled out first:
  - OPT-1 SaaS HR copilot: SRC-01 data leaves the allowed regions: eu-west, us-east; SRC-04 key control 'provider_managed' below required 'customer_managed'
  - OPT-4 Vendor-hosted fine-tune of a frontier model: SRC-03 no contractual commitment that our data is not used for training; SRC-04 key control 'provider_managed' below required 'customer_managed'; SRC-05 no exit plan (export and deletion on exit)
- Scored (weights security 0.3, quality 0.2, time_to_value 0.2, cost 0.15, lock_in 0.15):
  - OPT-2 Hosted model API in an India region: 3.7
  - OPT-3 Self-hosted open-weight model in our subscription: 3.55
- Decision: OPT-2 (Hosted model API in an India region)
- Note: OPT-1: the vendor's claim of accountability does not move it; the buyer stays accountable for the AI system's outcomes

Key plan findings:
  KEY-01  vector-index       confidential data on a 'provider_managed' key (needs customer_managed or stronger)
  KEY-05  k-shared           one key for confidential, internal data: crypto-erase of one data set destroys the others
  KEY-02  k-weights          external key manager has no high availability: when it is down, the AI system is down
  KEY-03  k-weights          we hold the key material but never tested restoring it; rotation is not recovery
  KEY-06  k-weights          mi-hr-assistant can both manage and use the key
  KEY-04  runbook            key-leak steps ['rotate', 'contain', 'scope'] should be contain -> scope -> re-encrypt/rotate
```

The first line is the spreadsheet answer: OPT-1 has the highest weighted score (3.8) and would have won. It processes data in regions the company may not use, so it is ruled out before scoring. Then run the tests:

```powershell
python -m pytest 09-enterprise-architecture/lab/sourcing -v
```

Sixteen tests. Predict first: give OPT-1 a perfect 5 on every criterion. Does it win now? (`test_hard_limits_are_applied_before_any_score`.) Then fix the key plan until `check_key_plan` returns nothing, and compare with `test_fixed_key_plan_is_clean`. Finally, write the real ADR for one of your own designs with the same sections.

### Stretch goals

- Add an `equivalence: full | partial | gap` field per cloud to the matrix (and to the tests). Fill it honestly for NET-01 using section 2.1.
- Add a fourth column, `onprem`, for a self-hosted Kubernetes deployment. Which tests must change? What does that teach you about designing the schema?
- Import the CSV into the risk register template in [`00-program/templates/risk-register.csv`](../00-program/templates/risk-register.csv) (in your own copy) and link each open finding to a risk.

---

## 5. Real-world scenarios

**Scenario A: "it's the same on every cloud".**
A company moves its RAG assistant from Google Cloud to Azure. On Google Cloud, a VPC-SC perimeter blocked use of data from outside. The Azure design copies the private endpoints but nobody closes public network access.
- *What went wrong:* product mapping instead of outcome mapping; the anti-exfiltration outcome was lost in migration.
- *Investigate:* compare the matrix rows before and after the move; test from outside with a valid token.
- *Fix:* `publicNetworkAccess: Disabled`, Azure Policy deny, record the remaining gap (no perimeter equivalent) in an ADR with compensating controls.

**Scenario B: the auditor's question.**
An auditor asks: "Show me that only approved models can be called in production on all three clouds." The team has a slide, not evidence.
- *What went wrong:* the matrix had no evidence column; nothing was automated.
- *Investigate:* for each cloud, what policy enforces it (IAM resource ARNs, Azure deployments + RBAC, Org Policy / IAM) and how to export it.
- *Fix:* add evidence per control; automate exports; link them to the matrix row.

**Scenario C: the forgotten exception.**
A "temporary" exception to allow agent internet egress was granted for a vendor pilot. The pilot ended; the egress stayed for a year.
- *What went wrong:* no expiry date, no owner, no re-review.
- *Fix:* exceptions in the architecture file with expiry (the reviewer ignores expired ones); calendar review; alert 30 days before expiry.

---

## 6. Common mistakes

- Listing services, not outcomes, in the matrix.
- Marking a control as "provider" responsibility because the provider *offers* the feature. If you have to enable it, it is at least *shared*.
- Writing ADRs without options or consequences ("we chose X").
- Treating multi-cloud as resilience without testing failover and without the extra identity and logging work.
- Letting the matrix and the real deployment drift apart. Generate the architecture file from IaC where possible.
- Copying the same secrets into every cloud without one owner for their lifecycle (creation, rotation, revocation).
- Sending prompts or documents across regions or providers (for example to a model only available elsewhere) without a data-flow and residency review.
- Using long-lived static keys in CI/CD on any cloud when federation (OIDC) is available.

---

## 7. Interview preparation

<details><summary><b>Q1. How do you compare security controls across AWS, Azure and Google Cloud?</b></summary>

Start from outcomes, not products. For each outcome I list the mechanism on each cloud, the evidence that proves it, and the differences (equivalent, partial, gap). Example: private model access is PrivateLink plus a `aws:SourceVpce` deny on AWS, Private Endpoint plus `publicNetworkAccess: Disabled` on Azure, and PSC plus a VPC-SC perimeter on Google Cloud, where VPC-SC also adds stronger anti-exfiltration.
</details>

<details><summary><b>Q2. Explain shared responsibility for a managed model API.</b></summary>

The provider secures and runs the model, the hosting infrastructure and the service itself, and offers security features. I own identity and access, network configuration, which data I send, my prompts, RAG data, tools and agents, guardrail configuration, logging and monitoring of my use, and incident response for my application. Guardrails and logging are shared: the provider builds them, I must enable, tune and watch them.
</details>

<details><summary><b>Q3. What is an ADR, and what makes a good security ADR?</b></summary>

A short record of one significant decision: context, options, decision, consequences. A good security ADR names the threat or control it serves, compares real options, states the security consequences and the residual risk, has an owner and a review date, and is written before or at the time of the decision.
</details>

<details><summary><b>Q4. Why put the control matrix in code with tests?</b></summary>

So it is reviewable in pull requests, can drive automation (the reviewer, CSV exports, GRC imports), and cannot decay silently. Tests enforce that each control maps to every cloud with evidence and an automated check. It turns a document into a living part of the platform.
</details>

<details><summary><b>Q5. When is multi-cloud a good idea for AI, and what does it cost in security?</b></summary>

Good reasons: regulatory or data-residency needs, a model only available on one cloud, negotiating leverage, or tested resilience. Costs: more identity systems, more networks, more logs, more policies, more people who need expertise, and more places for drift. I'd require an ADR with the reason and an exit plan, and a matrix that proves equivalent outcomes.
</details>

<details><summary><b>Q6. How do you avoid a portability layer that weakens security?</b></summary>

Make sure the gateway or SDK passes through provider security features: guardrail IDs, private endpoints, managed identities, region pinning, logging context. Test that disabling a provider control is visible. Accept some provider-specific code where it carries security value. Portability is a goal, not a reason to remove controls.
</details>

<details><summary><b>Q7. What evidence would you give an auditor for "only approved models are used"?</b></summary>

Policy exports (IAM policies with model ARNs, Azure deployments and RBAC assignments, Google IAM and org policies), gateway routing config listing approved models, logs showing calls only to those models over a period, and the change history (pull requests) for adding a model with approvals. Plus the AI inventory entry for each model.
</details>

<details><summary><b>Q8. How should risk exceptions work for AI platform controls?</b></summary>

Exceptions are written next to the architecture, with control id, reason, approver, compensating controls and an expiry date. The reviewer honors them only while valid. Critical controls (tenant isolation, gateway bypass, user authentication) cannot be excepted. Expiring exceptions trigger re-review. All exceptions show up in the risk register.
</details>

<details><summary><b>Q9. Scenario: two clouds, two guardrail products. The business asks which is "better". How do you answer?</b></summary>

With data: build an evaluation set from our own traffic patterns (benign and attack, including indirect injections in documents), run both, measure detection and false-positive rates and latency, and look at operational features (logging, tuning). Then say that neither is a security boundary; the hard controls behind them matter more.
</details>

<details><summary><b>Q10. What goes into a design-review gate decision?</b></summary>

The list of findings with severity, the status of each (fixed, open with ticket, accepted with expiry), the decision (pass, pass with conditions, fail), the reviewer and date, and links to ADRs and evidence. Critical or high open findings mean fail unless a policy-allowed, time-bound exception exists.
</details>

<details><summary><b>Q11. How do you keep the architecture file honest (matching reality)?</b></summary>

Generate as much as possible from IaC or cloud APIs (for example from `terraform show -json` or resource inventories), compare declared and observed state regularly, and fail CI when they differ. Hand-written fields (like data classification) get an owner and review.
</details>

<details><summary><b>Q12. Explain to an executive why "we use a big cloud provider, so we are compliant" is wrong.</b></summary>

"The provider proves that *their* part is secure, like their data centers and the AI service itself. We are responsible for how we set it up and use it: who has access, what data we put in, what the AI is allowed to do. Several large breaches happened on secure cloud platforms because the customer's part was set up wrong."
</details>

<details><summary><b>Q13. CSA AICM, Google SAIF or Databricks DASF: which do you use?</b></summary>

They do different jobs. AICM (v1.1: 247 control objectives in 18 domains) is a control catalogue with a questionnaire and STAR for AI assurance, so it becomes the reference column of the control matrix and the basis of vendor questionnaires. SAIF (15 risks, 24 controls, plus the 2025 agent extension, with its risk map now at CoSAI) is best for explaining whether the model creator or the model consumer owns a risk. DASF (v3.0: 97 risks, 73 controls over 13 components including agents and MCP) is a practitioner checklist per component. I keep my own control IDs and map to AICM, and I use SAIF and DASF in design reviews to find risks the matrix misses.
</details>

<details><summary><b>Q14. Name the joint government guidance on AI security and one thing each asks for.</b></summary>

*Deploying AI Systems Securely* (2024): protect model weights and validate the system before deployment. *AI Data Security* (2025): track data provenance and verify integrity with hashes and signatures against poisoning and drift. *Principles for the Secure Integration of AI in OT* (2025): keep a human in control and put AI in the incident response plan. *Careful Adoption of Agentic AI Services* (2026): start with low-risk use cases and avoid broad agent permissions.
</details>

<details><summary><b>Q15. How do you decide between SaaS, a hosted model API, self-hosted open weights and a fine-tune?</b></summary>

I write the hard limits first: residency (including abuse-monitoring and support copies), the data class, contract terms such as no training on our data, the key control we need and an exit plan. Any option that breaks one is ruled out before scoring. The survivors are scored on weights agreed beforehand: security, quality on our own eval set, time to value, total cost including people, and lock-in. The result is an ADR with the ruled-out options and why, the decision, residual risk, owner and review date. Whatever we choose, we stay accountable.
</details>

<details><summary><b>Q16. Explain CMK, BYOK and HYOK, and when you would pick each.</b></summary>

CMK: the provider's KMS holds the key, but under my key policy, so I control use, rotation, disabling and deletion, and I see every use in the logs. BYOK: a CMK whose material I generated in my own HSM and imported, when I must prove where the key came from. HYOK: the key stays in my own key manager outside the provider (AWS XKS, Azure Managed HSM external key management, Google Cloud EKM), so I can cut the provider off, but my key manager's uptime becomes the system's uptime. Most confidential AI data needs CMK with one key per data set; HYOK only when a regulator or contract demands it.
</details>

<details><summary><b>Q17. "We rotate our keys every year, so we can recover." What is wrong with that?</b></summary>

Rotation creates new material for new encryptions and keeps the old material for decrypting old data. It does not re-encrypt existing data, does not remove anyone's decrypt permission, and cannot bring back a key that was lost or deleted. Recovery needs deletion protection, backups of any key material we hold, and a restore drill that was actually run.
</details>

<details><summary><b>Q18. A key for the vector index is exposed. Walk me through the first hours.</b></summary>

Contain: revoke the grant or role that leaked and block the identity; disable the key if the outage is acceptable. Scope: read the KMS audit logs for every decrypt with that key (who, what, where, when) to know which data is exposed and who to notify. Then re-encrypt with a new key, deactivate the old one and destroy it once nothing depends on it. Alarm on any further use of the old key and record every state change. Rotating first would leave the leaked path open.
</details>

<details><summary><b>Q19. Name the key states in NIST SP 800-57 and the rule for a compromised key.</b></summary>

Pre-activation, active, suspended, deactivated, compromised, destroyed (Part 1 Rev. 5, section 7). A compromised key is revoked and used only to process data protected before the compromise, such as decrypting it for re-encryption; it never protects new data. Every transition is recorded. Cloud KMS has no "compromised" state, so that part is our own process.
</details>

---

## 8. Checklist (definition of done: Phase 7 gate)

- [ ] `python -m pytest 09-enterprise-architecture` passes, and I can explain the matrix tests.
- [ ] My AWS, Azure and GCP designs pass the reviewer (or have only dated, non-critical exceptions).
- [ ] I can explain three provider differences that change the security outcome.
- [ ] I wrote at least two ADRs with options, consequences, residual risk, owner and review date.
- [ ] I ran a design review with the checklist **and** the twelve architect's questions, and recorded a gate decision.
- [ ] I can source a whole AI system with an ADR that rules out options on hard limits before scoring, and I ran the sourcing lab (Step 6).
- [ ] I can explain provider-managed, CMK, BYOK and HYOK with each cloud's names, why rotation is not recovery, and the key-leak order.
- [ ] Week 28 journal entry and the Phase 7 gate in [`00-program/assessment-rubric.md`](../00-program/assessment-rubric.md).

## 9. References

- AWS shared responsibility model, https://aws.amazon.com/compliance/shared-responsibility-model/
- Microsoft AI shared responsibility model, https://learn.microsoft.com/azure/security/fundamentals/shared-responsibility-ai
- Google Cloud shared responsibility and shared fate, https://cloud.google.com/architecture/framework/security/shared-responsibility-shared-fate
- AWS Generative AI Security Scoping Matrix, https://aws.amazon.com/ai/generative-ai/security/scoping-matrix/
- Cloud Security Alliance, "AI Controls Matrix v1.1" (blog, 14 July 2026), https://cloudsecurityalliance.org/blog/2026/07/14/ai-controls-matrix-v1-1-strengthening-the-foundation-for-trustworthy-ai
- Google, Secure AI Framework: risks https://saif.google/secure-ai-framework/risks and controls https://saif.google/secure-ai-framework/controls; SAIF 2.0 announcement (6 October 2025), https://blog.google/innovation-and-ai/technology/safety-security/ai-security-frontier-strategy-tools/
- CoSAI, Google donates SAIF data to CoSAI (16 September 2025), https://www.coalitionforsecureai.org/google-donates-secure-ai-framework-saif-data-to-coalition-for-secure-ai/ and the risk map, https://github.com/cosai-oasis/secure-ai-tooling/tree/main/risk-map <!-- leak-scan: ignore (public publisher site, primary source) -->
- Databricks, "Agentic AI Security: New Risks and Controls in the Databricks AI Security Framework (DASF v3.0)" (20 March 2026), https://www.databricks.com/blog/agentic-ai-security-new-risks-and-controls-databricks-ai-security-framework-dasf-v30 <!-- leak-scan: ignore (public publisher site, primary source) -->
- NSA, CISA, FBI and partners, *Deploying AI Systems Securely* (15 April 2024), https://www.cisa.gov/news-events/alerts/2024/04/15/joint-guidance-deploying-ai-systems-securely
- CISA, "New Best Practices Guide for Securing AI Data Released" (22 May 2025), https://www.cisa.gov/news-events/alerts/2025/05/22/new-best-practices-guide-securing-ai-data-released
- CISA, "New Joint Guide Advances Secure Integration of Artificial Intelligence in Operational Technology" (3 December 2025), https://www.cisa.gov/news-events/news/new-joint-guide-advances-secure-integration-artificial-intelligence-operational-technology
- CISA, "CISA, US and International Partners Release Guide to Secure Adoption of Agentic AI" (1 May 2026), https://www.cisa.gov/news-events/news/cisa-us-and-international-partners-release-guide-secure-adoption-agentic-ai
- Michael Nygard, *Documenting Architecture Decisions* (2011), https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions
- ADR community templates and tools, https://adr.github.io/
- NIST AI Risk Management Framework, https://www.nist.gov/itl/ai-risk-management-framework
- ISO/IEC 42001:2023 AI management systems, https://www.iso.org/standard/81230.html
- Moffatt v. Air Canada, 2024 BCCRT 149 (decision of the BC Civil Resolution Tribunal)
- NIST SP 800-57 Part 1 Rev. 5, *Recommendation for Key Management: Part 1 – General* (May 2020), section 7 Key States and Transitions: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- AWS KMS Developer Guide, *AWS KMS keys* (customer managed, AWS managed and AWS owned keys; key hierarchy and rotation): https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html and *External key stores*: https://docs.aws.amazon.com/kms/latest/developerguide/keystore-external.html
- Microsoft Learn, *How to choose the right Azure key management solution*: https://learn.microsoft.com/azure/security/fundamentals/key-management-choose
- Google Cloud, *Cloud External Key Manager*: https://docs.cloud.google.com/kms/docs/ekm
- Reserve Bank of India, *Storage of Payment System Data* (6 April 2018): https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=11244
