# Cheat Sheet: The AI Security Decision Tree by Asset (4 Assets, 8 Cases, 24 Starter Controls)

[← 06 DevOps production issues](06-devops-production-issues.md) · [Cheat sheets home](README.md)

A one-page way to answer "where do we even start with securing this AI system?". You pick **what you need to protect** (data, models, agents, users and access), answer one question for that asset, and the answer gives you a **case**, the **risk** behind it and **three starter controls**. That makes 4 assets, 8 cases and 24 controls. This sheet started from a widely shared "AI Security Decision Tree" infographic. Everything here is rewritten in the repo's own words, and for every control it adds what the control is, the failure it prevents, **how to prove it is real**, the common fake version, an OWASP and NIST AI RMF mapping, and the lesson and lab in this repo that teach it. The **NEW** [ai-security-decision-tree](labs/ai-security-decision-tree/) lab turns the tree into a picker and an evidence-checked maturity scorecard.

> **How to use it.** Revise from the tree in section 1 and the tables in section 2. In an interview, for any system: name the branches it hits (usually more than one), the three starter controls of each, and for one of them, the evidence that would prove it is enforced and tested. Then say what the tree does **not** give you (section 4): the risk tier and its minimum set from [guardrails 07](../guardrails/07-which-guardrail-when.md).

![AI security decision tree by asset: 4 assets, 8 cases, 24 starter controls, and the four proof levels](../images/cs-ai-security-decision-tree.svg)

## In one minute

- **Start from the asset, not the product.** Four questions: *Data, how could it leak?* *Models, who runs them?* *Agents, what can they do?* *Users and access, who is signing in?* Each answer is one of two cases, and each case has a named risk and three starter controls.
- **One system usually hits several branches.** A RAG agent touches DATA (it searches your documents), AGENTS (it reads content it did not write) and USERS (it calls tools as an agent or app), and almost always MODELS too. Collect the starter controls of **every** branch that fires, then remove duplicates.
- **The three starter controls are a floor, not the finish.** They are the first three things to get right for that case. The full set for a system comes from its **risk tier** ([guardrails 07](../guardrails/07-which-guardrail-when.md#3-risk-tiers-and-the-minimum-guardrail-set)) and its **autonomy level** ([guardrails 11](../guardrails/11-agent-autonomy-levels.md)).
- **A control only counts with proof.** Score each one 0 to 3: none, written down, enforced, enforced and monitored and tested. A level needs evidence that matches it. A claim with no evidence counts as "written down" at best. A test record older than 90 days does not prove anything about today.
- **Three different questions, three pages.** This tree: *which controls does this asset need?* [Sheet 05](05-enterprise-ai-controls-ecosystem.md) and its [coverage lab](labs/ai-controls-coverage/): *do we own a tool for each control?* The scorecard in the new lab: *is the practice really in place, with proof?*

> **DBA analogy.** You protected an Oracle estate the same way, by asset. **Data**: who can select which rows (VPD), what gets masked in non-production (Data Redaction), how long the audit trail and exports are kept. **The engine**: which release you run, patched and tested before upgrade, binaries checked against the vendor's checksums. **Jobs and procedures that act**: `DBMS_SCHEDULER` jobs owned by a dedicated schema with only the grants they need, and a way to disable them all at once. **Who connects**: named accounts through the directory, roles instead of direct grants, no shared `SYSTEM` password, and unified auditing for every privileged action. The maturity levels are the difference between "we have a password policy document", "the profile enforces it" and "the profile enforces it, DBSAT checks it monthly, and the last report is on file".

> **SOC analogy.** The maturity score is the honest version of a detection coverage map. "We have a rule for that" is level 1. "The rule is deployed in alert mode" is level 2. "The rule fires, is triaged, and was purple-team tested this quarter" is level 3. A rule that last fired in a test eight months ago is not level 3 any more.

---

## 1. The tree

```text
                         Which asset are you protecting?
       ┌──────────────────────┬──────────────────────┬──────────────────────┐
     DATA                   MODELS                 AGENTS                 USERS AND ACCESS
     How could it leak?     Who runs it?           What can it do?        Who is signing in?

  A  Staff paste it       C  A vendor hosts it   E  It only reads       G  A person
     into prompts
     risk: sensitive        risk: AI supply        risk: prompt           risk: account misuse
     data disclosure        chain                  injection              and shadow AI
     - data redaction       - vendor review        - injection testing    - SSO and MFA
     - approved AI tools    - version pinning      - read-only tools      - role-based access
     - retention limits     - two-way filters      - outbound limits      - shadow AI scans

  B  The AI searches      D  You host or         F  It takes actions    H  An agent or app
     your documents          fine-tune it
     risk: vector and       risk: data and         risk: excessive        risk: identity and
     retrieval weaknesses   model poisoning        agency                 privilege abuse
     - permission check     - signed models        - human approval       - unique agent ID
     - source vetting       - dataset checks       - sandboxing           - short-lived tokens
     - vector encryption    - locked weights       - kill switch          - activity logs
```

### 1.1 How to walk it for a real system

1. Write the system in one line: who uses it, what data it reads, what it can do, where the model runs.
2. For **each** of the four assets, answer its question. "Both" is a valid answer (an agent can read and act; a platform can host one model and call a vendor's).
3. Apply the two rules people forget: **an agent that acts also reads** (tool results and documents are where injected text arrives), and **any agent is a machine identity** (it calls tools with credentials, whoever started it).
4. Collect the three starter controls of every case that fired, and remove duplicates.
5. Score each starter control 0 to 3 **with evidence** (section 3). Fix the weakest first.
6. Add the tier minimum set from [guardrails 07](../guardrails/07-which-guardrail-when.md#2-the-decision-tree). The union of the two lists is your plan.

### 1.2 One system, several branches: four FAKE examples

These are the lab's fixtures. The "why" column is the reason the picker prints for each branch.

| FAKE system | Branches hit | Starter controls | Why it is worth studying |
|---|---|---|---|
| **FAKE-Orbit HR RAG bot**: staff ask HR questions, it searches the HR library, a vendor hosts the model | DATA A + B, MODELS C, AGENTS E, USERS G + H (6 of 8) | 18 | USERS H fires although nobody listed it: the bot reads the library with its own credentials (implied by AGENTS E) |
| **FAKE-Quill coding agent**: reads issues, edits code, runs tests, opens pull requests | DATA A, MODELS C, AGENTS E + F, USERS G + H (6 of 8) | 18 | AGENTS E fires only by implication: "it acts" also means "it reads", and injected text in an issue is how it gets steered |
| **FAKE-Harbor vendor chatbot**: a licensed chat assistant for office staff, no documents, no tools | DATA A, MODELS C, USERS G (3 of 8) | 9 | The team listed only MODELS and USERS. Staff still paste data into it, so DATA A fires and the picker warns |
| **FAKE-Ledger fine-tuned fraud model**: open-weight model, fine-tuned in house, called by the payments service | MODELS D, USERS H (2 of 8) | 6 | No person signs in, but the calling service is an identity. Training data is covered by "dataset checks", not by the DATA branch |

---

## 2. The 24 starter controls

**Legend.**
- **Proof it is real** = the evidence for level 2 (enforced) → level 3 (monitored and tested, dated within 90 days). Level 1 is always "it is written down"; the lab's [controls.json](labs/ai-security-decision-tree/controls.json) has the level 1 example for each control too.
- **Maps to:** `LLMxx:2025` = OWASP Top 10 for LLM Applications **2025** numbering (this repo's other sheets use the 2026 numbering; translate with the [2023 ↔ 2025 ↔ 2026 mapping](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md): LLM02:2025 = 02:2026, LLM03:2025 = 04:2026, LLM04:2025 = 05:2026, LLM05:2025 = 10:2026, LLM06:2025 = 03:2026, LLM08:2025 = 09:2026, LLM10:2025 = 06:2026). `ASIxx` = OWASP Top 10 for Agentic Applications (Dec 2025). NIST = NIST AI RMF 1.0 subcategory. **"(verify)"** marks this sheet's least certain mappings; all of them are judgement, so check https://genai.owasp.org/ and NIST AI 100-1 before you put one in a report.
- SSO, MFA and role-based access are general identity controls. NIST AI RMF does not name them; NIST CSF 2.0 (PR.AA, identity management, authentication and access control) is the honest reference.
- Model theft has no entry of its own in the 2025 LLM list. The closest are Sensitive Information Disclosure and Unbounded Consumption (extraction through the API), so "locked weights" is marked "verify".

### DATA: How could it leak?

**Case A: Staff paste it into prompts** (`staff_prompts`) → risk: **Sensitive data disclosure**

| ID | Control | What it is | Failure it prevents | Proof it is real (level 2 → level 3) | Common fake | Maps to | Learn |
|---|---|---|---|---|---|---|---|
| DT-DATA-01 | **Data redaction before sending** | Find and mask personal, customer and secret data in a prompt or uploaded file before it leaves for the model, and again before it is written to logs. | Customer records, health data or keys reach the model provider, its logs, or another user's answer. | Gateway or proxy config with the redactor in mask/block mode, plus a test run where seeded FAKE records come out masked. → A dashboard or alert on redaction hits and redactor errors, and a dated test of seeded FAKE records passing. | A redactor in log-only mode, or one that only knows card numbers while staff paste names and national IDs. | LLM02:2025 · NIST MEASURE 2.10 | [Data leakage: defend it](../02-llm-security/data-leakage/README.md#3-defend-it); [Input guardrails](../guardrails/02-ai-llm-guardrails.md#2-input-guardrails-gr-in); [training-data-hygiene lab (PII recognizers)](labs/training-data-hygiene/README.md) |
| DT-DATA-02 | **Approved AI tools** | Give staff a sanctioned AI tool (enterprise terms, SSO, logging) and redirect or block unapproved AI sites and apps. | Staff use a free consumer chatbot that may keep or train on what they paste, because the safe option is missing or slow. | A proxy, CASB or SSE rule export showing unapproved AI domains redirected or blocked, and the approved tool behind SSO. → A weekly report of blocked and redirected attempts, and a dated test that an unapproved AI site is redirected. | A policy that says 'use approved tools only' while no approved tool exists and nothing is blocked. | LLM02:2025 · NIST GOVERN 6.1 | [Approved AI tools: allow, redirect or block](../07-ai-governance/README.md#approved-ai-tools-allow-redirect-or-block); [AI acceptable-use policy](../07-ai-governance/policies/01-ai-acceptable-use-policy.md); [Controls ecosystem C09 (AI usage and endpoint)](05-enterprise-ai-controls-ecosystem.md#1-the-14-controls-in-5-stages) |
| DT-DATA-03 | **Retention limits** | Decide how long prompts, uploads, outputs and traces are kept, by you and by the vendor, and delete them on schedule. | Months of prompts full of customer data sit in a vendor log or your own trace store, waiting to be breached or demanded in a lawsuit. | Lifecycle or TTL config on the trace store, and the vendor admin setting or contract clause showing its retention period. → A dated deletion-job report and a spot check showing that records older than the limit are gone. | A retention period in the policy while the trace store has no lifecycle rule and the vendor's default still applies. | LLM02:2025 · NIST MEASURE 2.10 (verify) | [Data leakage Part C: retention limits you can prove](../02-llm-security/data-leakage/README.md#part-c-retention-limits-you-can-prove); [Minimum viable stack (tracing with retention limits)](05-enterprise-ai-controls-ecosystem.md#52-the-minimum-viable-stack-small-company-vs-enterprise) |

**Case B: The AI searches your documents** (`rag`) → risk: **Vector and retrieval weaknesses**

| ID | Control | What it is | Failure it prevents | Proof it is real (level 2 → level 3) | Common fake | Maps to | Learn |
|---|---|---|---|---|---|---|---|
| DT-DATA-04 | **Permission check** | Filter retrieval by the signed-in user's own permissions before the search, so the AI only quotes files that user could open. | An intern asks the HR bot about pay and gets the salary spreadsheet, because the index ignores the source ACLs. | Retriever code or config with the user's identity in the filter, and a test where user A cannot retrieve user B's document. → An ACL drift check against the source system, and a dated cross-user leak test passing. | The system prompt says 'only answer from documents the user may see'; the retriever has no filter. | LLM08:2025, LLM02:2025 · NIST MEASURE 2.7 | [RAG access control: pre-filter vs post-filter](../03-rag-security/access-control/README.md#24-pre-filter-vs-post-filter); [Secure HR assistant (portfolio project)](../03-rag-security/secure-hr-assistant/README.md); [access-control lab](../03-rag-security/access-control/lab) |
| DT-DATA-05 | **Source vetting** | Check documents before they are indexed: approved source, known owner, scanned for hidden text and instructions, classified. | A planted document with hidden instructions or false facts is indexed and steers every answer that retrieves it. | Ingestion pipeline config that rejects unapproved sources, and a scan report that quarantined a seeded hidden-text file. → Quarantine-queue metrics, and a dated re-scan of the whole index passing. | 'Trusted sources only' in the design doc, while anyone can drop files into the indexed share. | LLM08:2025, LLM04:2025, LLM01:2025 · ASI06 · NIST MAP 4.2 (verify) | [Document security: the ingestion pipeline](../03-rag-security/document-security/README.md#22-the-ingestion-pipeline-and-its-risks); [document-security lab](../03-rag-security/document-security/lab) |
| DT-DATA-06 | **Vector encryption** | Encrypt the vector store and its backups, and control who and what can read or write embeddings and their ACL metadata. | Someone with read access to the vector DB rebuilds text from embeddings, or edits ACL metadata to unlock documents. | Encryption-at-rest setting with your own key, and store RBAC showing that only the ingestion identity can write. → Alerts on unusual store access, and a dated test that a non-ingestion identity cannot write. | 'Encrypted at rest', while one read-everything API key is shared by five services. | LLM08:2025 · NIST MEASURE 2.7 | [Vector DB: encryption and access control for embeddings](../03-rag-security/vector-db-security/README.md#26-encryption-and-access-control-for-embeddings); [Embeddings are sensitive derived data](../03-rag-security/vector-db-security/README.md#23-embeddings-are-sensitive-derived-data); [vector-db-security lab](../03-rag-security/vector-db-security/lab) |

### MODELS: Who runs it?

**Case C: A vendor hosts it** (`vendor_model`) → risk: **AI supply chain**

| ID | Control | What it is | Failure it prevents | Proof it is real (level 2 → level 3) | Common fake | Maps to | Learn |
|---|---|---|---|---|---|---|---|
| DT-MODEL-01 | **Vendor review** | Before use and on renewal, review the vendor's data use (do they train on your data?), security, region, sub-processors and contract terms. | Your prompts train someone else's model, or are stored in a region your regulator forbids, and the contract gives you no recourse. | Signed contract or DPA clauses, and the procurement gate that blocks onboarding without the assessment. → A dated re-review after renewal or a major vendor change, and a tracked list of vendor notices. | A questionnaire the vendor filled in about itself, never read, and no contract clause on training use. | LLM03:2025 · ASI04 · NIST GOVERN 6.1, MAP 4.1 | [Third-party AI risk in the lifecycle](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#23-third-party-ai-risk-in-the-lifecycle); [Third-party (vendor) risk](../cybersecurity-track/04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md#21-third-party-vendor-risk) |
| DT-MODEL-02 | **Version pinning** | Call a fixed model version, not 'latest', and run your eval and red-team suite before you move to a new one. | The vendor updates the model; refusals, output format or guardrail behaviour change, and customers notice first. | App or gateway config with an explicit model version, and a CI gate that runs the eval suite when it changes. → A dated eval run on the version in production, and an alert on the vendor's deprecation notices. | A 'pinned' name in the config that is an alias the vendor moves to each new release. | LLM03:2025 · ASI04 · NIST MANAGE 3.1 (verify) | [Model governance: approve versions, not names](../07-ai-governance/06-model-approval-lifecycle-and-ai-incidents.md#22-model-governance-approve-versions-not-names); [The AI release gate](../06-ai-devsecops/cicd/README.md#26-the-ai-release-gate) |
| DT-MODEL-03 | **Two-way filters** | Screen what goes into the model (injection, personal data, secrets) and what comes out (leaks, harmful content, unsafe links or code) on your side. | You rely on the vendor's default safety filter, which knows nothing about your data, your rules or your users. | Gateway config with input and output checks in block mode, and a test run where attack and leak cases are blocked. → A dashboard of block and error rates, and a dated red-team run against the current release. | An input filter only; the output goes straight into a web page or another system. | LLM01:2025, LLM02:2025, LLM05:2025 · NIST MEASURE 2.7 | [Guardrails: the request path](../guardrails/02-ai-llm-guardrails.md#1-the-request-path); [Output guardrails](../guardrails/02-ai-llm-guardrails.md#4-output-guardrails-gr-out); [guardrails-stack lab](../guardrails/labs/guardrails-stack) |

**Case D: You host or fine-tune it** (`self_hosted`) → risk: **Data and model poisoning**

| ID | Control | What it is | Failure it prevents | Proof it is real (level 2 → level 3) | Common fake | Maps to | Learn |
|---|---|---|---|---|---|---|---|
| DT-MODEL-04 | **Signed models** | Verify a signature or pinned digest of every model file before it is loaded, and prefer formats that cannot run code on load. | A swapped or trojanised model file, or a pickle that runs code when opened, is loaded into production. | A loader or admission policy that refuses unknown digests, and a log showing a tampered file rejected. → An alert on verification failures, and a dated tamper test passing. | Checksums published next to the file, on the same server an attacker can write to. | LLM03:2025, LLM04:2025 · ASI04 · NIST MANAGE 3.2 (verify) | [Model tampering and signing (hands-on)](../caisp-course/ch6-supply-chain-attacks-in-ai/05-hands-on-model-tampering-and-signing.md); [model-signing lab](../caisp-course/ch6-supply-chain-attacks-in-ai/labs/model-signing); [cosign container signing lab](../csse-course/ch6-common-defenses-against-supply-chain-attacks/labs/cosign-container-signing/README.md) |
| DT-MODEL-05 | **Dataset checks** | Check training and fine-tuning data for tampering, planted or mislabelled records, and personal data before every training run. | A few hundred planted records teach a fraud model to wave through one attacker's transactions. | A pipeline step that fails on hash mismatch, personal-data findings or outlier labels, with its report. → A dated check report on the latest training set, and backdoor or drift tests on the trained model. | One data review before the first training run; every later fine-tune skips it. | LLM04:2025 · NIST MEASURE 2.7 (verify) | [Data and model poisoning](../02-llm-security/model-threats/README.md#22-data-and-model-poisoning-llm052026); [training-data-hygiene lab](labs/training-data-hygiene/README.md); [model-threats lab](../02-llm-security/model-threats/lab) |
| DT-MODEL-06 | **Locked weights** | Limit who and what can read, copy or export model weights: private storage, writes only by the release pipeline, access logs. | Weights leak from a bucket, a CI job or a laptop, and the model and what it memorised leave with them. | A storage or IAM policy export: only the serving and release identities can read, only the pipeline can write, versioning on. → An alert on bulk reads or new principals, and a dated access review. | Weights in a 'private' bucket that every engineer's role can read and download. | LLM02:2025 (verify), LLM10:2025 (verify) · NIST MEASURE 2.7 | [Model extraction and theft](../02-llm-security/model-threats/README.md#23-model-extraction-and-theft-llm062026); [Model theft detection signals](03-attacks-and-detection-signals.md#66-model-theft--exfiltration) |

### AGENTS: What can it do?

**Case E: It only reads** (`agent_reads`) → risk: **Prompt injection**

| ID | Control | What it is | Failure it prevents | Proof it is real (level 2 → level 3) | Common fake | Maps to | Learn |
|---|---|---|---|---|---|---|---|
| DT-AGENT-01 | **Injection testing** | Test the agent with hidden instructions placed in what it reads (pages, emails, tickets, tool results) on every prompt, model or tool change. | A ticket or web page tells the agent to leak data or change its goal, and attackers try it before you do. | An injection regression pack in CI whose pass/fail output gates the release. → A dated pack run on the current release, and production alerts on injection detections. | One manual test typing 'ignore previous instructions' into the chat box; nothing hidden in documents. | LLM01:2025 · ASI01 · NIST MEASURE 2.7 | [Injection regression pack for a SOC agent](../02-llm-security/prompt-injection/README.md#part-b-injection-regression-pack-for-a-soc-agent-l6); [Direct vs indirect injection](../02-llm-security/prompt-injection/README.md#22-direct-vs-indirect); [red-team-scorecard lab](labs/red-team-scorecard/README.md) |
| DT-AGENT-02 | **Read-only tools** | Give the agent only read tools, each narrowly scoped (one folder, one project), so injected text has nothing to change. | A 'search' agent also holds a delete or send permission, and the injected text uses it. | Tool or IAM config with read-only scopes, and a test where a write call is denied. → An alert on any write attempt by the agent's identity, and a dated permission review. | The tool is called 'read_records', but its key can write. | LLM06:2025 · ASI02 · NIST MEASURE 2.7 (verify) | [Least-privilege tool design](../05-agent-security/permissions/README.md#25-least-privilege-tool-design); [Agent autonomy levels](../guardrails/11-agent-autonomy-levels.md#1-the-ladder-at-a-glance) |
| DT-AGENT-03 | **Outbound limits** | Let the agent, and anything it renders, reach only an allowlist of trusted destinations: no arbitrary URLs, image links or webhooks. | Injected text makes the agent put data into a URL or a markdown image that calls an attacker's server. | Egress proxy or firewall config in block mode and output rendering that drops untrusted links, plus a test where an exfiltration URL is blocked. → An alert on blocked egress, and a dated exfiltration test passing. | An egress allowlist left in log (shadow) mode after a false-positive storm. | LLM02:2025, LLM05:2025 (verify) · ASI02 (verify) · NIST MEASURE 2.7 | [Exfiltration through output: the zero-click image](../02-llm-security/data-leakage/README.md#24-exfiltration-through-output-the-zero-click-image); [Agent and tool guardrails (egress allowlist)](../guardrails/03-agent-and-tool-guardrails.md#2-the-guardrails); [agent-threat-gaps lab (egress left in shadow mode)](labs/agent-threat-gaps/README.md) |

**Case F: It takes actions** (`agent_acts`) → risk: **Excessive agency**

| ID | Control | What it is | Failure it prevents | Proof it is real (level 2 → level 3) | Common fake | Maps to | Learn |
|---|---|---|---|---|---|---|---|
| DT-AGENT-04 | **Human approval for risky steps** | Pause before irreversible or high-value actions, show a person exactly what will happen, and bind the approval to that exact action. | The agent pays, deletes or emails on its own because a document told it to. | Policy engine config that requires approval, and a test where an action changed after approval is refused. → An approval log with the approval rate tracked (rubber-stamping), and a dated bypass test. | A 'confirm?' box showing a summary the agent wrote itself, clicked 200 times a day by the same person. | LLM06:2025 · ASI02, ASI09 · NIST MAP 3.5 (verify) | [Human-in-the-loop that actually works](../05-agent-security/permissions/README.md#27-human-in-the-loop-that-actually-works); [Approval thresholds by value and irreversibility](../guardrails/03-agent-and-tool-guardrails.md#21-approval-thresholds-by-value-and-by-irreversibility) |
| DT-AGENT-05 | **Sandboxing** | Run the agent's code and tools away from live systems: no production credentials, no network by default, resource limits, a throwaway workspace. | Code the agent wrote, or was tricked into running, reaches production data or the host. | Container or VM config (no secrets, no network or an egress proxy, read-only root, limits) and an escape-test log. → Alerts on sandbox policy violations, and a dated escape test passing. | A 'sandbox' that is a folder on a developer laptop with their cloud credentials in the environment. | LLM06:2025 · ASI05 · NIST MEASURE 2.7 | [The controls every sandbox needs](../05-agent-security/sandboxing/README.md#25-the-controls-every-sandbox-needs-whatever-the-level); [sandboxing lab](../05-agent-security/sandboxing/lab) |
| DT-AGENT-06 | **Kill switch** | A way for people, never the agent, to stop one agent or all of them at once, revoke their credentials and drop queued actions. | An agent loops or goes rogue at 03:00 and the only way to stop it is to find whoever deployed it. | The switch lives in a control plane the agent cannot write to, with a test log of it stopping the agent. → A dated drill record with the time to stop, and an alert that pages the on-call. | A flag the agent can read and write; the hijacked agent turns it back off. | LLM06:2025 · ASI10, ASI08 (verify) · NIST MANAGE 2.4 | [Kill switch and rollback](../05-agent-security/sandboxing/README.md#26-kill-switch-and-rollback); [Response: match it to risk and confidence](../05-agent-security/monitoring-and-response/README.md#25-response-match-the-response-to-risk-and-confidence); [Guarded SOC agent: the agent must not hold the key to its own guard](../cybersecurity-track/15-ai-for-security-operations/07-building-a-guarded-soc-agent.md#25-the-control-plane-the-agent-must-not-hold-the-key-to-its-own-guard) |

### USERS AND ACCESS: Who is signing in?

**Case G: A person** (`human_users`) → risk: **Account misuse and shadow AI**

| ID | Control | What it is | Failure it prevents | Proof it is real (level 2 → level 3) | Common fake | Maps to | Learn |
|---|---|---|---|---|---|---|---|
| DT-USER-01 | **SSO and MFA** | People reach AI tools through the company identity provider with MFA, so access ends when they leave and a stolen password is not enough. | A leaver, or someone with a phished password, still opens the AI tool and its chat history. | Identity provider config showing SSO enforced and local logins off, plus the MFA or conditional access policy. → Sign-in alerts (MFA failures, impossible travel), and a dated leaver test. | SSO is on, but local password accounts created before SSO still work. | NIST CSF 2.0 PR.AA (not an AI RMF item) | [Authentication factors and MFA](../cybersecurity-track/03-security-foundations/04-identity-and-access-management.md#22-authentication-factors-and-mfa); [SSO and federation](../cybersecurity-track/03-security-foundations/04-identity-and-access-management.md#23-sso-and-federation) |
| DT-USER-02 | **Role-based access** | What a person can do in the AI tool (data sources, features, agents, admin settings) follows their job role. | Every user can reach every connector and admin setting, so one misused account sees everything. | Role and group assignments exported from the identity provider or app, and a test that a basic role cannot open admin pages or another team's data. → A dated access review, and alerts on role changes. | Roles exist, but everyone is in the 'power users' group. | NIST CSF 2.0 PR.AA (not an AI RMF item) | [Access control models](../cybersecurity-track/03-security-foundations/04-identity-and-access-management.md#24-access-control-models); [Authorization models for AI platforms](../09-enterprise-architecture/07-centralized-ai-iam-and-zero-trust.md#25-authorization-models-you-will-meet) |
| DT-USER-03 | **Shadow AI scans** | Look on a schedule for AI nobody approved: proxy and DNS logs, OAuth grants, browser extensions, expense claims, AI features switched on in existing SaaS. | Teams run AI tools and agents nobody registered, with company data and no controls. | The scan running on a schedule, with its output feeding the AI register. → A dated scan report with every finding triaged, and a seeded FAKE shadow tool that the scan found. | A one-off survey asking teams which AI they use. | LLM02:2025 (verify) · NIST GOVERN 1.6 | [How to find AI you don't know about](../07-ai-governance/01-ai-inventory-and-system-register.md#22-how-to-find-ai-you-dont-know-about-discovery); [secure_register.py (discover_shadow_ai)](../07-ai-governance/lab/secure_register.py) |

**Case H: An agent or app** (`machine_identities`) → risk: **Identity and privilege abuse**

| ID | Control | What it is | Failure it prevents | Proof it is real (level 2 → level 3) | Common fake | Maps to | Learn |
|---|---|---|---|---|---|---|---|
| DT-USER-04 | **Unique agent ID** | Each agent and app gets its own identity, never a shared service account or a person's credentials, so it can be scoped, traced and revoked alone. | Five agents share one admin key; when one is hijacked you cannot tell which, or switch it off alone. | An identity or IAM export showing one identity per agent with its own scopes and no shared secrets. → A dated identity review with no orphaned or shared identities. | Each agent has its own name in the logs, but all of them sign in with the same key. | LLM06:2025 · ASI03 · NIST GOVERN 1.6 (verify) | [Per-agent identity vs shared service accounts](../05-agent-security/agent-identity/README.md#25-per-agent-and-per-session-identity-vs-shared-service-accounts); [The agent register](../07-ai-governance/08-agent-controls-and-audit-evidence.md#22-the-agent-register) |
| DT-USER-05 | **Short-lived tokens** | Agents get credentials that expire in minutes or hours, scoped to the task and issued when needed; no long-lived keys in config. | A key leaked from a log or a prompt keeps working for months. | Token issuer config showing lifetime and scopes, and a test that an expired token is refused. → A dated clean scan for long-lived keys in config and repos, and an alert on use of expired tokens. | Access tokens last one hour, but the agent keeps a refresh token valid for a year. | ASI03 · NIST MEASURE 2.7 (verify) | [Short-lived credentials](../05-agent-security/agent-identity/README.md#26-short-lived-credentials); [Identity lifecycle for non-human identities](../09-enterprise-architecture/07-centralized-ai-iam-and-zero-trust.md#24-the-identity-lifecycle-for-non-human-identities) |
| DT-USER-06 | **Activity logs** | Record every agent action (who it acted for, which tool, which arguments, the result) in a log the agent cannot change, sent to the SOC. | After an incident nobody can say what the agent did, for whom, or whether the log was edited. | Log pipeline config forwarding agent traces to the SIEM with tamper evidence (hash chain or write-once storage). → SIEM detections on agent activity, and a dated test that a sample action shows up end to end. | Logs exist, on the same host the agent runs on, without the user it acted for. | ASI03, ASI10 (verify) · NIST MEASURE 2.4, MANAGE 4.1 (verify) | [Attribution and audit trails](../05-agent-security/agent-identity/README.md#27-attribution-and-audit-trails); [What to log: a trace, not a debug log](../05-agent-security/monitoring-and-response/README.md#23-what-to-log-a-trace-not-a-debug-log); [Building a guarded SOC agent](../cybersecurity-track/15-ai-for-security-operations/07-building-a-guarded-soc-agent.md) |

---

## 3. Proving a control is real: the four levels

| Level | Name | Evidence that counts | Evidence that does **not** count |
|---|---|---|---|
| 0 | None | | |
| 1 | Written down | A document: standard, policy, design note, runbook, register entry. A claim with no evidence at all is also capped here, "taken on trust" | |
| 2 | Enforced | An **enforcement artifact**: a config export, policy as code, or test output showing the control blocking something | A document that says the control is enforced; a screenshot of a settings page with no date or scope |
| 3 | Enforced, monitored and tested | Level 2 evidence **plus** a monitoring record **and** a passing test record, each dated within **90 days** of the review date | A monitoring record without enforcement; a test that failed; a record older than 90 days; a record dated in the future |

**The rules the lab applies** (they are what a sceptical auditor applies too):

1. **Evidence must match the level.** You cannot reach level 3 by attaching three documents.
2. **Claims without proof are capped at level 1** and listed as **"claimed, not proven"**.
3. **Evidence never raises a score above the claim.** The team scores itself; review can only lower it.
4. **Freshness is judged against a date you choose** (the review date), never the clock at run time, so the same evidence pack gives the same score every time.
5. **Only controls the tree says apply are scored.** A vendor-hosted chatbot does not get credit for "signed models", and does not lose points for not having them.
6. **Fix weakest first, and say the next step.** Level 0 → write it down. Level 1 → enforce it and keep the artifact. Level 2 → add monitoring and a dated test. Level 3 → re-test before the oldest record turns 90 days old.

> **Why 90 days?** It is a common review cycle (quarterly control testing) and short enough that a model, prompt or vendor change since the last test is unlikely to have been missed. Pick your own period per risk tier and write it down: a Tier 3 agent that moves money may need monthly tests. The number is a parameter in the lab (`FRESH_DAYS`).

---

## 4. How this fits with the other decision pages

| Page | Starts from | Answers | Use it when |
|---|---|---|---|
| **This sheet** | The **asset** you protect | Which starter controls this system needs, by branch | First design review; "where do we start?"; explaining scope to a non-specialist |
| [Guardrails 07: which guardrail when](../guardrails/07-which-guardrail-when.md) | The **use case** and its **risk tier** | The minimum guardrail set for the tier, with mode (log, warn, block) and owner | Deciding how strong each control must be, and which extra guardrails the tier adds |
| [Guardrails 11: agent autonomy levels](../guardrails/11-agent-autonomy-levels.md) | How much the agent can do on its own | Which agent controls apply at each level | The AGENTS branch fired and you need more than three controls |
| [Sheet 05: enterprise AI controls](05-enterprise-ai-controls-ecosystem.md) + [ai-controls-coverage lab](labs/ai-controls-coverage/) | The **tool inventory** | Do we own a tool for each of 14 controls, rolled out where, in which mode? (tool coverage) | Budget and "are we covered?" questions |
| The [scorecard in the new lab](labs/ai-security-decision-tree/) | The **evidence pack** for one design | Is each starter control really practised, with proof? (practice maturity) | Before go-live, before an audit, after a self-assessment that looks too good |
| [Capstone 06: enterprise AI security audit](../10-capstone-project/06-enterprise-ai-security-audit-and-viva.md) | The whole estate | Findings, risk register, roadmap for a CISO panel | Putting all of the above into one audit |

**Use both trees.** The asset tree and the tier tree overlap but are not the same. The asset tree gives "redaction, approved tools, retention" for any system where people paste data. Guardrails 07 tells you whether, at this system's tier, redaction must **block** or may only **log**, who owns it, and what else the tier needs (gateway authentication, budgets, output sanitisation, release-gate evidence). Take the union. If the two disagree on strength, the higher one wins.

**Tool coverage is not practice maturity.** The coverage lab can show "PII redaction: covered" because the company owns a redaction service in block mode for that app. The scorecard can still score it 1 because nobody can show a test of it from this quarter. Both views are true; the auditor will ask for the second.

---

## 5. Scenarios

### 5.1 "Everything is level 3": the self-assessment that halved

The FAKE-Orbit HR bot team ticks level 3 for all 24 controls before go-live. The lab's scorecard, judged on 2026-12-29:

| Finding | What the evidence showed | Proven level |
|---|---|---|
| 6 of the 24 claims do not apply | The bot has no tools that act and runs no model files of its own | ignored (not scored) |
| Permission check | A cross-user test in CI, but the drift check and the pentest retest are from June, 197 days old | 2 |
| Version pinning | Version pinned in config, but the last eval run on that version **failed** | 2 |
| Read-only tools | The "passing" test record is dated 2027-01-15, after the review date | 2 |
| Approved tools, retention, vector encryption, vendor review, injection testing, role-based access, unique agent ID, activity logs | Documents only (activity logs also have a dashboard, but nothing enforces the logging) | 1 |
| Source vetting, outbound limits, shadow AI scans, short-lived tokens | No evidence at all: "taken on trust" | 1 |
| Redaction, two-way filters, SSO and MFA | Enforcement plus fresh monitoring plus a passing test | 3 |

**Claimed 100%, proven 50%.** 15 of the 18 applicable controls are "claimed, not proven". The gap list starts with the twelve level-1 controls and gives the next step for each, taken from the control's own evidence examples. The useful conversation is not "you lied". It is "here are the 12 enforcement artifacts we need before go-live, and the three records to re-run so the level-2 controls reach level 3".

### 5.2 "It's just a vendor chatbot"

FAKE-Harbor licenses a chat assistant for office staff and describes it with two assets: MODELS and USERS. The picker fires DATA A anyway, because `staff_prompts` is true, and warns "DATA not in assets". In practice the data branch is the one that matters most for a vendor chatbot: what staff paste in, how long the vendor keeps it, and whether staff will use the approved tool or a free one. The answer to the business: "Approved, if we turn on the retention setting, put it behind SSO, and redirect the free alternatives."

### 5.3 "Nobody signs in to the fraud model"

FAKE-Ledger's fine-tuned fraud model has no human users, so the team skipped access controls. But the payments service calls it with a credential, so USERS H fires: unique identity, short-lived tokens, activity logs. MODELS D adds the three controls a self-hosted model needs: signed model files, dataset checks before every fine-tune, locked weights. The DATA question gets "no case" (no prompts, no retrieval), and the picker reminds you that the training data is covered by dataset checks.

---

## 6. Corrections and hedges (read before quoting this sheet)

> - **The tree is a starting point.** Three controls per case is a teaching device. Real systems need the tier set from guardrails 07, and agents need the autonomy-level controls from guardrails 11.
> - **The cases are not exclusive.** The infographic draws "either/or" branches. Real systems often hit both cases of one asset (an agent that reads and acts; a platform with a vendor model and a fine-tuned one). The lab fires both.
> - **"Agent reads" is broader than agents.** Any LLM app that summarises email, web pages or tickets has the injection problem, with or without tools. If it reads content it did not write, set `agent_reads`.
> - **Some risks are missing from the tree.** Improper output handling (the receiving system trusts model output), unbounded consumption (cost and denial of wallet), misinformation, and multi-agent trust have no branch of their own. Take them from the [agent threat matrix](04-agent-threat-matrix.md) and the [OWASP mapping](../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md).
> - **Mappings are judgement.** OWASP and NIST do not publish a mapping for these 24 controls. Marked "(verify)" = least certain. OWASP list numbers change between versions: always say the year.
> - **The 90-day rule is this repo's choice**, not a standard. Choose a period per risk tier.
> - **Evidence kinds are simplified.** A real "config export" can be stale, partial or for the wrong environment. The lab trusts the label on each artifact; a reviewer opens them.

---

## Hands-on

| Lab | What you do |
|---|---|
| **NEW** [ai-security-decision-tree](labs/ai-security-decision-tree/) | `tree.py`: describe a system (assets plus eight flags) and get the branches that fire, why each fired, the deduplicated starter controls with links, and warnings where the description and the flags disagree. `scorecard.py`: score a design's controls 0-3 against its evidence, with the 90-day freshness rule, "claimed, not proven", per-asset and overall scores, and a weakest-first gap list with the next step. Four FAKE systems, two FAKE designs, 55 tests. Offline, deterministic. |
| [ai-controls-coverage](labs/ai-controls-coverage/) | The tool-coverage view of the same estate |
| [guardrail-selector](../guardrails/labs/guardrail-selector/) | Work out the risk tier and its minimum set: the other half of the plan |
| [agent-threat-gaps (e)](labs/agent-threat-gaps/) | Prove a control blocks something by attacking it on a schedule: where level 3 test records come from |

---

## Interview quick-fire

<details><summary><b>We are building an HR assistant that searches our policy library. Where do you start?</b></summary>

By asset. Data: staff paste questions with personal details (redaction, approved tools, retention), and the bot searches documents (permission check before retrieval, source vetting before indexing, encrypted vector store). Models: a vendor hosts it (vendor review of data use and terms, a pinned version tested before upgrade, our own input and output filters). Agents: it reads documents it did not write, so injection testing, read-only connectors and no arbitrary outbound links. Users: people sign in (SSO and MFA, roles, shadow AI scans), and the bot reads the library with its own identity (unique ID, short-lived tokens, logs). That is 18 starter controls, and the risk tier then tells me which ones must block rather than log.
</details>

<details><summary><b>What is the difference between this asset tree and a risk-tier decision tree?</b></summary>

The asset tree tells you **which** controls a system needs, based on what it touches. The tier tree tells you **how strong** they must be and what else the tier adds, based on the use case's impact. A Tier 1 internal bot and a Tier 3 customer-facing one can hit the same branches; the Tier 3 one needs those controls in block mode, with fail-closed behaviour and release-gate evidence. Use both and take the union.
</details>

<details><summary><b>A team says every control is "level 3". How do you check without accusing anyone?</b></summary>

Ask for the evidence per level: an enforcement artifact for level 2 (a config export, policy as code or test output), and for level 3 a monitoring record and a passing test record from the last review period. Score only what the evidence supports, list the rest as "claimed, not proven", and turn each gap into a concrete artifact request. In the lab, a 100% self-assessment drops to 50%: twelve of eighteen controls have nothing beyond a document.
</details>

<details><summary><b>Why does an agent that "only reads" need outbound limits?</b></summary>

Because reading is how it gets instructions it should not follow, and sending is how data leaves. An injected page can tell a read-only agent to put a secret into a URL or a markdown image, and the user's own client fetches it. An egress allowlist and output rendering that drops untrusted links stop the leak even when injection succeeds. That is why the three controls for "it only reads" are test for injection, remove write rights, and limit where it can send.
</details>

<details><summary><b>What makes a kill switch fake?</b></summary>

When the agent can reach it. If the stop flag sits in a file or a config the agent can write, a hijacked agent turns it back on. A real one lives in a control plane only people can change, revokes the agent's credentials and drops queued actions, and has a dated drill record showing how long stopping took.
</details>

<details><summary><b>Which three controls give the most risk reduction for an agent that takes actions?</b></summary>

Human approval bound to the exact action for anything irreversible or high-value, a sandbox with no production credentials and no network by default, and a kill switch people hold. They cap the damage whatever the model does. Then add the identity trio (unique ID, short-lived tokens, activity logs), because every action runs under a credential.
</details>

<details><summary><b>Why not let good evidence raise a team's score above what they claimed?</b></summary>

Because the score is a check on the team's own picture of its controls. If the team says level 1 but the evidence shows level 3, the right outcome is a conversation ("you are doing better than you think; does the owner know?"), not a silent upgrade. Under-claiming often means the control depends on one person who has not written anything down.
</details>

---

## Checklist

- [ ] I can draw the tree from memory: four assets, their questions, eight cases, their risks.
- [ ] For a system I describe in one line, I can name every branch it hits, including the two implied ones (acting implies reading; any agent is a machine identity).
- [ ] For each of the 24 controls I can say the failure it prevents and its common fake version.
- [ ] I can say what evidence proves level 2 and level 3, and why a 6-month-old test does not.
- [ ] I can explain when to use this sheet, guardrails 07 and sheet 05, and why tool coverage is not practice maturity.
- [ ] I ran the lab, did at least two of its break-it exercises, and scored one design of my own.

---

## References

- OWASP Top 10 for LLM Applications 2025 and OWASP Top 10 for Agentic Applications (Dec 2025): https://genai.owasp.org/ (verify current names and numbers)
- NIST AI Risk Management Framework 1.0 (NIST AI 100-1) and its Playbook: https://www.nist.gov/itl/ai-risk-management-framework · NIST Cybersecurity Framework 2.0 (PR.AA): https://www.nist.gov/cyberframework
- Repo pages this sheet links instead of repeating: [Which guardrail when](../guardrails/07-which-guardrail-when.md) · [Agent autonomy levels](../guardrails/11-agent-autonomy-levels.md) · [Enterprise AI controls ecosystem](05-enterprise-ai-controls-ecosystem.md) · [Agent threat matrix](04-agent-threat-matrix.md) · [AI governance module](../07-ai-governance/README.md) · [Agent controls and audit evidence](../07-ai-governance/08-agent-controls-and-audit-evidence.md) · [Enterprise AI security audit](../10-capstone-project/06-enterprise-ai-security-audit-and-viva.md)
- The "AI Security Decision Tree" infographic (a popular social-media graphic). The asset, case and risk structure follows it; the wording, evidence, fakes, mappings and labs are this repo's.

[← 06 DevOps production issues](06-devops-production-issues.md) · [Cheat sheets home](README.md) · Next: [08 Enterprise AI build lifecycle →](08-enterprise-ai-build-lifecycle.md)
