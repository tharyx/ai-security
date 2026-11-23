# 06. Cloud Platform and Data Guardrails

> [Handbook home](README.md) · Previous: [05 Pipeline guardrails](05-pipeline-guardrails.md) · **06 Cloud and data guardrails** · Next: [07 Which guardrail when](07-which-guardrail-when.md)
>
> **You will learn:** how to use the cloud's own policy engines (AWS SCPs, RCPs, Control Tower and Config; Azure Policy; GCP Organization Policy) as guardrails for AI services, with short examples, and the data guardrails (classification, DLP, masking, retention, residency) that every AI system sits on.

## In one minute

- Cloud guardrails (`GR-CLD`) are the **floor**: whatever an app team does, they cannot use an unapproved model, deploy in an unapproved region, expose an AI endpoint to the internet, or turn off logging. They apply to humans, pipelines and agents alike.
- Three kinds: **preventive** (the API call is denied: SCP, RCP, Azure Policy `Deny`, Org Policy constraint), **detective** (it happened and you are told: AWS Config, Azure Policy `Audit`, Security Command Center, CSPM), **proactive** (the template is checked before deployment: Control Tower proactive controls, Checkov / Conftest in the pipeline).
- AI-specific cloud guardrails: **model allowlist**, **region allowlist**, **no public endpoints / private networking**, **customer-managed keys**, **invocation logging on**, **provider content filters / guardrails attached**, **no long-lived keys** (disable local auth).
- Data guardrails (`GR-DATA`): **classify** data, **route** it to models approved for that class, **DLP** in and out, **mask** what models don't need, set **retention** for prompts, logs, vector stores and training sets, and respect **residency** (for example India's DPDP Rules, sector rules such as payment data localisation).
- Every snippet below is a **shape**. Condition keys, aliases and constraint names change. **Verify at source** and test in a sandbox organisation before you attach anything to production.

**DBA analogy.** An SCP is like a database-wide `AFTER LOGON` trigger plus Database Vault: even the schema owner cannot do what the realm forbids. AWS Config / Azure Policy `Audit` is the nightly compliance report. Data classification is your sensitivity column tagging; masking is Data Redaction; retention is the purge job you schedule for audit tables before the tablespace fills.

---

## 1. Preventive, detective, proactive in the three clouds

| Kind | AWS | Azure | GCP | Typical AI use |
|---|---|---|---|---|
| **Preventive** | SCPs (what principals in accounts may do), **RCPs** (what may be done to resources, Nov 2024), declarative policies (service configuration baselines, Dec 2024), Control Tower preventive controls | Azure Policy `Deny`, `DenyAction`; `Modify` / `Append` to correct at create time | Organization Policy constraints (list and boolean), VPC Service Controls perimeters | Deny unapproved models and regions; deny public AI endpoints; require guardrails |
| **Detective** | AWS Config rules and conformance packs, Control Tower detective controls, Security Hub, CloudTrail + GuardDuty | Azure Policy `Audit` / `AuditIfNotExists`, Defender for Cloud (including AI workload posture, verify) | Security Command Center, Cloud Asset Inventory, audit logs | Flag AI resources without CMK, logging or private endpoints |
| **Proactive** | Control Tower proactive controls (CloudFormation hooks), CloudFormation Guard; Checkov / Conftest for Terraform | Azure Policy evaluation of templates, `what-if`; Checkov / Conftest | Terraform validation against a policy library (e.g. `gcloud beta terraform vet`, verify); Checkov / Conftest | Stop the template before deployment |
| **Corrective** | Config remediation (SSM Automation), EventBridge + Lambda | `DeployIfNotExists`, `Modify`, remediation tasks | Cloud Functions on asset changes | Turn logging on, remove public access |

Notes that catch people out:
- **SCPs do not apply to the management account** or to service-linked roles. Keep workloads out of the management account.
- **Control Tower proactive controls only see CloudFormation.** If you deploy with Terraform, your proactive layer is Checkov / Conftest in the pipeline (lesson 05).
- Start new deny policies as **audit** (or in a test OU) for a shadow period, exactly like application guardrails.

---

## 2. The guardrails

### When to use

| Guardrail | What it stops | Use when (triggers) | Not needed / overkill when |
|---|---|---|---|
| **Model allowlist** (by model ID / ARN) | Shadow use of unapproved models; models without a contract, DPA or evaluation | Any account or subscription with AI services enabled | Never overkill at org level; keep the list short and owned |
| **Region / location allowlist** | Data processed outside approved jurisdictions | Residency obligations (DPDP, sector rules, customer contracts); always good hygiene | Global public data with no residency rules (still restrict to regions you monitor) |
| **Require provider guardrails / content filters** | Model calls with no safety layer; teams turning content filters off | Tier 2–3 apps on Bedrock, Azure OpenAI / AI Foundry, Vertex AI | Internal batch over trusted data with app-level guardrails already in place (document the decision) |
| **No public endpoints / private networking** | AI endpoints and vector stores reachable from the internet; data paths outside your network | Every production AI resource | Short-lived sandbox with synthetic data (still log) |
| **Customer-managed keys (CMK)** | Provider-managed keys where policy demands key control, crypto-shredding and separation of duties | Confidential / restricted data; regulated workloads; fine-tuning data and custom models | Public data, Tier 1 (provider-managed encryption may be enough) |
| **Invocation logging on** | No evidence for investigations; no detection of abuse or leakage | Always (with protected, access-controlled log storage) | Never; but design logs so they don't become a new leak |
| **Disable local auth / long-lived keys** | Leaked API keys used from anywhere | Azure AI services (keys), any service with static keys | Never overkill |
| **Data perimeter (RCP / VPC-SC)** | Data in your buckets or keys used by principals outside your org; exfiltration to other accounts | Confidential data stores feeding RAG or training | Small single-account setups (use bucket policies) |

### How to run it

| Guardrail | Mode | Fail default | Latency / cost | Typical products (examples, verify) | Owner | Prefix |
|---|---|---|---|---|---|---|
| Model allowlist | Block (deny) | Closed | ~0 | SCP / IAM conditions on Bedrock model ARNs, Azure Policy on deployments, GCP Org Policy for Vertex AI models, gateway routing | Cloud Security Engineer; list approved by AI Governance Board | `GR-CLD` |
| Region allowlist | Block | Closed | ~0 | SCP with `aws:RequestedRegion`, Azure Policy allowed locations, `constraints/gcp.resourceLocations` | Cloud Security Engineer; regions from Legal & Compliance | `GR-CLD`, `GR-DATA` |
| Require guardrails / filters | Block (or audit first) | Closed | Guardrail call cost per request | Bedrock guardrail enforcement via IAM condition key (verify), Azure content filter policies, Vertex safety settings, Model Armor | Cloud Security Engineer + AI/ML Engineer | `GR-CLD`, `GR-OUT` |
| No public endpoints | Block (deny) + audit | Closed | ~0 | Azure Policy on `publicNetworkAccess`, VPC endpoints / PrivateLink, Private Service Connect, Config rules | Cloud Security Engineer; built by Platform / DevOps Engineer | `GR-CLD` |
| CMK | Block or audit | Closed for Restricted data | Small KMS cost | KMS / Key Vault / Cloud KMS; built-in policies for CMK on AI services | Cloud Security Engineer; key policy with Data Owner / DPO | `GR-CLD`, `GR-DATA` |
| Invocation logging | Audit + auto-enable (`DeployIfNotExists` / remediation) | n/a (detective) | Log storage | Bedrock model invocation logging, Azure diagnostic settings, Vertex AI request-response logging and audit logs, gateway logs | Platform / DevOps Engineer; consumed by SOC Analyst | `GR-OPS`, `GR-CLD` |
| Disable local auth | Modify / deny | Closed | ~0 | Azure Policy `disableLocalAuth`, workload identity / managed identity | Cloud Security Engineer | `GR-CLD` |
| Data perimeter | Block | Closed | ~0 | AWS RCPs (S3, STS, KMS, SQS, Secrets Manager at launch; verify current list), VPC Service Controls | Cloud Security Engineer; Security Architect designs | `GR-CLD`, `GR-DATA` |

---

## 3. AWS examples

### 3.1 SCP: only approved Bedrock models, only approved regions

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyUnapprovedBedrockModels",
      "Effect": "Deny",
      "Action": [
        "bedrock:InvokeModel",
        "bedrock:InvokeModelWithResponseStream"
      ],
      "NotResource": [
        "arn:aws:bedrock:*::foundation-model/<approved-model-id-1>",
        "arn:aws:bedrock:*::foundation-model/<approved-model-id-2>",
        "arn:aws:bedrock:*:111122223333:inference-profile/<approved-profile-id>"
      ]
    },
    {
      "Sid": "DenyBedrockOutsideApprovedRegions",
      "Effect": "Deny",
      "Action": "bedrock:*",
      "Resource": "*",
      "Condition": {
        "StringNotEquals": { "aws:RequestedRegion": ["ap-south-1", "ap-south-2"] }
      }
    }
  ]
}
```

Verify before use:
- The Converse APIs are authorised through the `InvokeModel` actions (verify for your use).
- **Cross-region inference profiles** route requests to other regions. The IAM check can involve both the profile ARN and the foundation-model ARN in the destination region, and a strict region SCP can block it. Test with the profiles you actually use.
- Model IDs, provisioned throughput and custom-model ARNs follow different formats. Keep the allowlist in one place (a Terraform variable reviewed by the AI Governance Board).

### 3.2 SCP / IAM: every model call must use an approved guardrail (verify)

Bedrock documents an IAM condition key for guardrails on inference calls (`bedrock:GuardrailIdentifier`, verify the name and value format). Shape:

```json
{
  "Sid": "RequireApprovedGuardrail",
  "Effect": "Deny",
  "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
  "Resource": "*",
  "Condition": {
    "StringNotLike": {
      "bedrock:GuardrailIdentifier": "arn:aws:bedrock:*:111122223333:guardrail/<guardrail-id>*"
    }
  }
}
```

With a negated operator, a request that carries **no** guardrail also matches the condition and is denied. Apply it first to one test OU; some workloads (batch jobs, embeddings) may need a separate statement.

### 3.3 RCP: keep RAG and training buckets inside the organisation

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EnforceOrgIdentities",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": "*",
      "Condition": {
        "StringNotEqualsIfExists": { "aws:PrincipalOrgID": "<o-exampleorgid>" },
        "BoolIfExists": { "aws:PrincipalIsAWSService": "false" }
      }
    }
  ]
}
```

This is the common "data perimeter" pattern from AWS's examples; check the official RCP examples for the service-principal exceptions you need.

### 3.4 Detective: AWS Config and Control Tower

| Check | How (verify rule names) |
|---|---|
| Bedrock model invocation logging enabled | Custom Config rule or Security Hub control on the account's logging configuration |
| SageMaker endpoints / notebooks: KMS, no direct internet, in a VPC | Managed Config rules exist for several of these (e.g. `sagemaker-notebook-no-direct-internet-access`, `sagemaker-endpoint-configuration-kms-key-configured`) |
| S3 buckets for RAG / training: encrypted, no public access, versioning | Managed Config rules + S3 Block Public Access at account level |
| Control Tower | Enable the relevant preventive (SCP/RCP), detective (Config) and proactive (CloudFormation hooks) controls on the AI OUs |

---

## 4. Azure Policy examples

| Effect | What it does | AI example |
|---|---|---|
| `Deny` | Blocks the create or update | Deny Azure AI services with public network access |
| `Audit` | Allows, marks non-compliant | Audit AI services without CMK during the shadow period |
| `AuditIfNotExists` | Audits when a related resource is missing | Audit AI services without diagnostic settings |
| `Modify` | Adds, replaces or removes properties or tags | Set `disableLocalAuth = true`; add the `data-class` tag |
| `Append` | Adds fields on create / update | Add a network rule set |
| `DeployIfNotExists` | Deploys the missing related resource | Deploy diagnostic settings that send AI logs to the SOC workspace |
| `DenyAction` | Blocks specific actions (e.g. delete) | Block deletion of the Log Analytics workspace that holds AI audit logs |
| `Manual` | Compliance attested by a person | Human review evidence for an AI use case |
| `Disabled` | Off | Temporarily disable a policy (with a ticket) |

Deny (or audit) public network access on Azure AI services (Azure OpenAI and AI Foundry resources are `Microsoft.CognitiveServices/accounts`; verify the alias):

```json
{
  "mode": "Indexed",
  "parameters": {
    "effect": {
      "type": "String",
      "allowedValues": ["Audit", "Deny", "Disabled"],
      "defaultValue": "Audit"
    }
  },
  "policyRule": {
    "if": {
      "allOf": [
        { "field": "type", "equals": "Microsoft.CognitiveServices/accounts" },
        { "field": "Microsoft.CognitiveServices/accounts/publicNetworkAccess", "notEquals": "Disabled" }
      ]
    },
    "then": { "effect": "[parameters('effect')]" }
  }
}
```

Before writing your own, look for **built-in** policies and initiatives for Azure AI services (restrict network access, disable key / local authentication, CMK encryption, diagnostic logs; names vary, search the built-in list). Assign at management-group level with `Audit` first, then switch the parameter to `Deny`. Content filter configuration on Azure OpenAI deployments is also a guardrail: changing or turning off default filters should need an approved request (verify the current process).

---

## 5. GCP Organization Policy examples

```yaml
# Allowed locations for all resources (including Vertex AI) under a folder
name: folders/FOLDER_ID/policies/gcp.resourceLocations
spec:
  rules:
  - values:
      allowedValues:
      - in:asia-south1-locations
```

```yaml
# Only approved Vertex AI / Model Garden models (constraint name and value format: verify)
name: organizations/ORG_ID/policies/vertexai.allowedModels
spec:
  rules:
  - values:
      allowedValues:
      - publishers/google/models/<approved-model>
```

Other useful controls (verify names): `constraints/gcp.restrictServiceUsage` (which APIs may be used in a folder), `constraints/iam.disableServiceAccountKeyCreation` (no long-lived keys), and a **VPC Service Controls** perimeter around `aiplatform.googleapis.com` and the storage holding RAG and training data.

---

## 6. Data guardrails (`GR-DATA`)

### When to use

| Guardrail | What it stops | Use when (triggers) | Not needed / overkill when |
|---|---|---|---|
| **Classification labels** (Public / Internal / Confidential / Restricted) | Sensitive data indexed into general RAG, sent to unapproved models, used for training | Always; it drives every other data guardrail | Never overkill; start with four levels |
| **Routing by data class** | Restricted data sent to an external or unapproved model | More than one model or provider; gateway in place | One approved in-tenancy model for everything |
| **DLP** (at rest and in motion) | Personal data and secrets in prompts, outputs, logs, vector stores, training sets | Personal or confidential data in scope | Public-only data |
| **Masking / tokenisation** | Models and logs seeing data they don't need (full Aadhaar, PAN, account numbers) | The task works with masked values (most support and analytics tasks) | The task genuinely needs the value and the model is approved for that class |
| **Retention and deletion** | Prompt logs, chat history, embeddings and fine-tune sets kept forever; data that should have been erased still answerable through RAG | Always: decide per store | Never; but the period varies |
| **Residency** | Processing or storage outside approved jurisdictions | DPDP personal data, sector rules (e.g. payment data localisation), customer contracts, EU data | No residency obligation (still document it) |
| **Training-use controls** | Customer data used to train or fine-tune without a lawful basis; provider training on your prompts | Fine-tuning; providers whose terms allow training on inputs | Providers contractually barred from training on your data, and no fine-tuning |

### How to run it

| Guardrail | Mode | Fail default | Latency / cost | Typical products (examples, verify) | Owner | Prefix |
|---|---|---|---|---|---|---|
| Classification labels | Block unlabelled data from AI indexes (after a shadow period) | Closed: no label = not indexed | Labelling effort | Microsoft Purview sensitivity labels, Macie / DSPM discovery, Google Sensitive Data Protection, tags | Data Owner / DPO | `GR-DATA` |
| Routing by class | Block | Closed | ~0 | AI gateway routing rules, model allowlists per data class | Platform / DevOps Engineer; rules from Data Owner / DPO | `GR-DATA`, `GR-OPS` |
| DLP | Redact / block / alert | Closed for Restricted | ~ms per message; scan cost at rest | Purview DLP, Macie, Sensitive Data Protection, Presidio, gateway DLP | Data Owner / DPO defines; AI/ML Engineer implements | `GR-DATA`, `GR-IN`, `GR-OUT` |
| Masking / tokenisation | Redact (transform) | Closed | ~ms | Database masking / redaction, tokenisation services, Presidio anonymisers | Data Owner / DPO; AI/ML Engineer | `GR-DATA` |
| Retention and deletion | Automatic expiry; deletion propagated to vector stores and caches | n/a | Storage savings | S3 lifecycle / Azure lifecycle management / GCS lifecycle, log retention settings, vector DB delete-by-document-ID | Data Owner / DPO sets periods; Platform / DevOps Engineer implements | `GR-DATA` |
| Residency | Block (region allowlist) | Closed | ~0 | SCP / Azure Policy / Org Policy location rules, provider data-zone options | Legal & Compliance; Cloud Security Engineer implements | `GR-DATA`, `GR-CLD` |
| Training-use controls | Block (no training dataset without approval record) | Closed | ~0 | Dataset register, provider opt-outs / contract terms, release gate check | AI Governance Board approves; Data Owner / DPO | `GR-DATA`, `GR-PIPE` |

### 6.1 Residency and privacy: India DPDP in practice (verify at source)

The Digital Personal Data Protection Act 2023 and the DPDP Rules (notified November 2025, phased in to about May 2027) affect AI systems that process personal data of people in India. Guardrail-relevant points to confirm with Legal & Compliance:

| Obligation (summary) | Guardrail |
|---|---|
| Notice and consent for a specified purpose | Purpose recorded per AI use case; no reuse of chat data for training without a lawful basis (`GR-DATA`) |
| Data minimisation and erasure when the purpose ends or consent is withdrawn | Retention periods on prompt logs, chat history, vector stores; deletion propagates to embeddings and caches (`GR-DATA`) |
| Reasonable security safeguards; breach notification | Encryption, access control, logging, incident hand-off to the SOC (`GR-CLD`, `GR-OPS`) |
| Cross-border transfer allowed except to countries the government restricts; sector rules may be stricter | Region allowlist, provider data-zone settings, routing by data class (`GR-CLD`, `GR-DATA`) |
| Extra duties for Significant Data Fiduciaries (e.g. impact assessments, audits) | DPIA as a release-gate item for Tier 3 (`GR-PIPE`) |
| Children's data needs verifiable parental consent | Age-aware flows; block profiling of children (`GR-IN`, `GR-DATA`) |

More detail: [Privacy: GDPR and India DPDP](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md) and [EU AI Act](../08-ai-compliance/01-eu-ai-act.md) in this repo.

---

## 7. Scenario: the proof of concept that went to production

**Situation.** A team builds a claims-summary assistant as a proof of concept in a sandbox AWS account: an unapproved model in a US region (it was "available first"), a public S3 bucket for uploads to make the demo easy, no invocation logging. Six months later it is serving real customers, with Indian customers' claim documents.

| Finding | Guardrail that would have stopped or caught it | Kind | Owner | Prefix |
|---|---|---|---|---|
| Unapproved model | SCP model allowlist on all OUs, sandbox included | Preventive | Cloud Security Engineer | `GR-CLD` |
| Wrong region for personal data | Region allowlist for OUs that may hold personal data; routing by data class | Preventive | Cloud Security Engineer, Legal & Compliance | `GR-CLD`, `GR-DATA` |
| Public bucket | S3 Block Public Access at account level; RCP data perimeter; Config rule | Preventive + detective | Cloud Security Engineer | `GR-CLD` |
| No logs | Invocation logging enabled by default with a detective rule; logs to the SOC | Detective | Platform / DevOps Engineer, SOC Analyst | `GR-OPS` |
| Sandbox became production silently | Accounts tagged by environment and data class; production data in a sandbox OU raises a DSPM finding | Detective | Data Owner / DPO | `GR-DATA` |
| Documents kept forever | Lifecycle rule on uploads; deletion propagated to the vector index | Corrective | Platform / DevOps Engineer | `GR-DATA` |

The lesson: put the **cloud floor on every OU, including sandboxes**. Proofs of concept become production without anyone filing a change.

---

## 8. Interview questions

<details><summary><b>Q1. What is the difference between an SCP and an RCP?</b></summary>

An SCP sets the maximum permissions for principals (users and roles) in the accounts it is attached to: it limits what your identities can do. An RCP (introduced in November 2024) sets the maximum permissions on resources in those accounts, whoever the caller is, for supported services such as S3, STS, KMS, SQS and Secrets Manager. SCPs stop your people from doing the wrong thing; RCPs help build a data perimeter so outsiders cannot reach your resources even through a misconfigured resource policy. Neither grants permissions.
</details>

<details><summary><b>Q2. How would you stop teams from using unapproved foundation models in AWS?</b></summary>

Attach an SCP that denies the Bedrock invoke actions on every model ARN except an approved list (including any inference profiles you use), plus a region condition. Route company traffic through an AI gateway that enforces the same list by data class. Detect leftovers with CloudTrail queries for denied calls and Config / Security Hub checks. Test cross-region inference and custom models in a test OU first, and keep the allowlist owned by the AI Governance Board.
</details>

<details><summary><b>Q3. Explain the Azure Policy effects you would use for AI services.</b></summary>

`Audit` first, to measure. `Deny` for things that must never exist, such as public network access on AI services. `Modify` to correct at create time, for example disabling local (key) authentication or adding a data-class tag. `DeployIfNotExists` to add diagnostic settings that send logs to the SOC workspace. `AuditIfNotExists` for missing related resources. `DenyAction` to block deletion of critical resources such as the log workspace. Assign at management-group level and use built-in AI initiatives where they exist.
</details>

<details><summary><b>Q4. What is the difference between preventive, detective and proactive cloud controls in Control Tower?</b></summary>

Preventive controls are SCPs or RCPs that deny API calls. Detective controls are AWS Config rules that report non-compliant resources after they exist. Proactive controls are CloudFormation hooks that check resources before CloudFormation provisions them. The catch: proactive controls only see CloudFormation, so Terraform teams need Checkov or Conftest in the pipeline for the same effect.
</details>

<details><summary><b>Q5. Which data guardrails matter most for a RAG system over personal data?</b></summary>

Classification labels so only approved data is indexed; ACL-aware retrieval; DLP and masking so the model and logs see only what they need; routing so that data class only goes to approved models in approved regions; retention and deletion that propagate to embeddings and caches; encryption with customer-managed keys for restricted data; and logging that records decisions without copying the personal data. Under India's DPDP Rules, add purpose recording, erasure on withdrawal of consent and breach hand-off to the SOC.
</details>

---

## References

- AWS Organizations: SCPs, RCPs, declarative policies: https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies.html (verify)
- AWS Control Tower controls (preventive, detective, proactive): https://docs.aws.amazon.com/controltower/latest/controlreference/ (verify)
- Amazon Bedrock: IAM for model access, guardrail enforcement, model invocation logging: https://docs.aws.amazon.com/bedrock/ (verify condition keys)
- Azure Policy effects and built-in definitions for Azure AI services: https://learn.microsoft.com/azure/governance/policy/ (verify aliases)
- Google Cloud Organization Policy constraints and Vertex AI controls: https://cloud.google.com/resource-manager/docs/organization-policy/org-policy-constraints (verify names)
- India: DPDP Act 2023 and DPDP Rules 2025 (MeitY): https://www.meity.gov.in/ (verify current text)
- CSA AI Controls Matrix (AICM): https://cloudsecurityalliance.org/
- Repo: [Cloud security fundamentals](../cybersecurity-track/10-cloud-security/01-cloud-security-fundamentals.md) · [Cloud identity](../cybersecurity-track/10-cloud-security/02-cloud-identity.md) · [Cloud logging and detection](../cybersecurity-track/10-cloud-security/03-cloud-logging-and-detection.md) · [Network and data protection](../cybersecurity-track/10-cloud-security/04-network-and-data-protection.md) · [CSPM, CNAPP and IaC scanning](../cybersecurity-track/10-cloud-security/05-cspm-cnapp-iac-scanning.md) · [Secure IaC for AI (Terraform)](../06-ai-devsecops/terraform/README.md) · [Privacy: GDPR and India DPDP](../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md)
- Rule details: [08 Rules catalog](08-rules-catalog.md) (GR-CLD, GR-DATA) · roles: [09 Roles, RACI and operating model](09-roles-raci-and-operating-model.md)

---

> [Handbook home](README.md) · Previous: [05 Pipeline guardrails](05-pipeline-guardrails.md) · **06 Cloud and data guardrails** · Next: [07 Which guardrail when](07-which-guardrail-when.md)
