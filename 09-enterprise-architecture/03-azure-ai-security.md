# Azure AI Security: Azure AI Foundry and Azure OpenAI

> **Module:** 09 · Enterprise AI Security Architecture · **Weeks:** 26 · **Time:** ~10 hours
> **You will:** map the reference architecture onto Azure, secure Azure OpenAI and Azure AI Foundry with Entra ID, managed identities, Private Endpoints, customer-managed keys, Azure Monitor and Azure AI Content Safety, and prove it with the reviewer.

| | |
|---|---|
| **Prerequisites** | [01 Reference architecture](01-enterprise-ai-reference-architecture.md); basic Azure (Entra ID, VNets, RBAC) |
| **Lab** | [`lab/`](lab/) with [`architectures/secure_azure.yaml`](lab/architectures/secure_azure.yaml) |
| **Maps to** | OWASP LLM Top 10 2026: LLM01, LLM02, LLM03 Excessive Agency [2025: LLM06], LLM06 Unbounded Consumption [2025: LLM10] · OWASP Agentic ASI03 · CIS Controls v8 (3, 5, 6, 8, 12) · Microsoft AI shared responsibility model · NIST AI RMF MANAGE · **Microsoft SC-500** skill "Implement security for AI" and "Implement Microsoft Security Copilot" ([section 2.8](#28-sc-500-implement-security-for-ai-the-microsoft-ai-security-control-plane)) |

> **Names change often on Azure.** "Azure AI Studio" became "Azure AI Foundry", and Microsoft continues to rename parts of this product family. Policy names, log categories and features also change. Check the current Microsoft Learn documentation before you rely on any detail here.

---

## 1. Why this matters

- **2023, Microsoft AI research (found by Wiz):** an Azure Storage SAS token with full-account scope and a far-future expiry was published in a GitHub repo for AI models. About 38 TB of internal data was exposed. One over-broad, long-lived token was enough.
- **2023, Storm-0558:** a threat actor used a stolen Microsoft signing key to forge authentication tokens and read email at many organizations. The US Cyber Safety Review Board's 2024 report called it preventable. For AI platforms the lesson is the same: **token validation and key protection are the foundation**.
- **2025, Microsoft Digital Crimes Unit legal action (Storm-2139):** Microsoft took legal action against a group that used stolen customer credentials to access Azure OpenAI and generate harmful content. Key-based access that can be stolen and reused is a real attack path; this is why `disableLocalAuth` matters.
- **2025, "EchoLeak" in Microsoft 365 Copilot (CVE-2025-32711):** a crafted email could make Copilot exfiltrate data with no user click. Microsoft fixed it on the server side. Even a SaaS copilot has a data-flow architecture you must understand.

---

## 2. Understand it

### 2.1 The Azure AI services you will meet

| Service | What it is | You control |
|---|---|---|
| **Azure OpenAI** (in Azure AI Foundry) | OpenAI models hosted by Microsoft in your Azure resource and region | Identity, network, keys, content filter config, logging, data you send, deployments |
| **Azure AI Foundry** | Portal and resources (hubs/projects) to build AI apps and agents, with a model catalog and agent service | Workspace network isolation, connections, identities, who can deploy |
| **Azure AI Search** | Search and vector index used for RAG | Network, keys, security filters (document-level trimming), index per tenant |
| **Azure AI Content Safety** | Classifiers: content categories, **Prompt Shields** (user prompt attacks and document attacks), groundedness detection, protected material | Thresholds, where you call it, what you do with results |
| **Azure Machine Learning** | Train and host your own models | Almost everything, like IaaS |
| **Azure API Management (APIM)** | API gateway with AI-specific features (token limits, token metrics, load balancing, semantic caching, content safety policy) | The AI gateway itself |

![Azure reference deployment](../images/09-azure-ai-reference-deployment.svg)

### 2.2 Identity: Entra ID everywhere, no keys

- **Users** sign in with **Microsoft Entra ID** (SSO, MFA, **Conditional Access**). The gateway (APIM `validate-jwt` policy) checks the token and passes user, tenant and group claims on.
- **Workloads** use **managed identities** (system- or user-assigned). Prefer one **user-assigned** managed identity per component, so the identity survives redeployment and is easy to audit.
- **Turn off key auth.** Azure AI services accept API keys by default. Set **`disableLocalAuth: true`** so only Entra ID tokens work. A stolen key then becomes useless. (Azure Policy has built-in definitions for this; check the current names.)
- **RBAC with narrow roles:** for example *Cognitive Services OpenAI User* to call deployments, not *Contributor* or *Owner*. Scope assignments to the resource, not the subscription.
- **Humans who administer** use **Privileged Identity Management (PIM)** for just-in-time elevation.
- **CI/CD** uses **workload identity federation** (for example GitHub Actions OIDC to a federated credential) instead of client secrets.
- **Agents** should have their own identities. **Microsoft Entra Agent ID** gives each agent an *agent identity* (created from an *agent identity blueprint*), optionally an *agent user* account, plus owners and sponsors. Microsoft Learn says Agent ID itself is available to all Entra customers, while Conditional Access and ID Protection for agents need extra licences (checked 2026-12-30). Section 2.8 covers what to configure.

### 2.3 Private networking

- Create **Private Endpoints** (Azure Private Link) for Azure OpenAI / AI services, AI Search, Storage and Key Vault, with **private DNS zones** so names resolve to private IPs.
- Set **`publicNetworkAccess: Disabled`** on each resource. Check the "trusted Azure services" exception settings: they can open paths you did not expect.
- Put **APIM in a VNet** (internal mode) as the AI gateway. Backends accept traffic only from it.
- For Foundry hubs and Azure ML workspaces, use **managed virtual network isolation** with the **allow only approved outbound** mode, so compute can reach only the destinations you list.
- Control egress from your own compute with **Azure Firewall** FQDN rules and NSGs (network security groups).
- Microsoft is adding a **network security perimeter** feature for PaaS services; check which services it supports today.

### 2.4 Encryption with customer-managed keys

- Use **customer-managed keys** in **Azure Key Vault** (or **Managed HSM**) for Azure OpenAI / AI services, AI Search and Storage.
- Key Vault needs **soft delete and purge protection** for CMK scenarios. Use a **key rotation policy**.
- The resource's managed identity needs only *wrap/unwrap* rights on that key. Different data zones get different keys.

### 2.5 Logging and detection

| What | Azure feature | Note |
|---|---|---|
| Control-plane changes (who created a deployment, changed network rules) | **Activity Log** | Export it to a Log Analytics workspace and keep it longer than the default |
| Data-plane requests | **Diagnostic settings** on the AI resource (resource logs) to Log Analytics | Choose the log categories you need; check the current list |
| Prompts and completions, token usage | **APIM** logging and token-metric policies | This stores content: restrict, retain, redact |
| SIEM and detections | **Microsoft Sentinel** | Correlate APIM, AI resource, Entra sign-in and Activity logs |
| Posture and AI threat alerts | **Microsoft Defender for Cloud** (including the **Defender for AI services** plan, GA; see section 2.8) | Alerts can use Prompt Shields signals |
| Evidence that cannot be changed | **Immutable blob storage** for archives | WORM retention |
| Configuration drift | **Azure Policy** (audit/deny effects) | Built-ins exist for private link, local auth, CMK on AI services |

### 2.6 Guardrails: Azure AI Content Safety

- **Content filters** are applied to Azure OpenAI deployments by default (hate, sexual, violence, self-harm, with severity thresholds). You can adjust them within the limits Microsoft allows.
- **Prompt Shields** detect **user prompt attacks** (jailbreaks) and **document attacks** (indirect injection hidden in documents you pass in). Send retrieved documents as documents, not as part of the user prompt, so the right detector runs.
- **Groundedness detection** checks whether an answer is supported by the sources. **Protected material detection** flags known copyrighted text and code.
- All of these are **soft** layers. Log their results to Sentinel and keep hard controls behind them.

### 2.7 Data retention and use

According to Microsoft's documentation at the time of writing: prompts and completions sent to Azure OpenAI are not used to train models and are not available to OpenAI; Microsoft may store data for **abuse monitoring** for a limited period (documented as up to 30 days) unless your organization is approved for **modified abuse monitoring**; stateful features (for example stored files for fine-tuning, batch jobs or agent threads) keep data in your resource. Verify the current terms and record your decision (`DATA-04`).

### 2.8 SC-500 Implement security for AI: the Microsoft AI security control plane

Sections 2.1 to 2.7 secure **your own AI app** on Azure (the model endpoint, network, keys). The SC-500 exam ("Implementing End-to-End Security Controls for Cloud and AI Workloads", certification "Microsoft Certified: Cloud and AI Security Engineer Associate") goes further. Under *Secure compute* it has a skill group **"Implement security for AI"**, and under *Manage and monitor security posture* a group **"Implement Microsoft Security Copilot"**. Those skills are about the **tenant-wide AI estate**: Microsoft 365 Copilot reading SharePoint, citizen-built Copilot Studio agents, agent identities in Entra, Foundry agents, and Security Copilot itself.

> **From DBA to security.** Sections 2.1 to 2.7 are like hardening one Oracle instance (listener, TDE, auditing). Section 2.8 is like running the whole database estate: who owns each schema, which service accounts exist, which DB links reach production, and a central audit vault that watches all of them. Agents are the new "service accounts that can think".

The official skill list (study guide checked on learn.microsoft.com on 2026-12-30; the guide says most questions cover GA features, with some commonly used preview features) and what each one means in practice:

| # | SC-500 skill (study guide wording) | What you configure | Evidence that proves it | Lab check |
|---|---|---|---|---|
| 1 | Identify overexposure of data in SharePoint | SharePoint Advanced Management **data access governance (DAG) reports**; start **site access reviews** for overshared sites; **Restricted Content Discovery** (keeps a site out of Copilot and org-wide search) or **Restricted Access Control** while the review runs | Recent DAG report export; list of overshared sites with an action each | `AZAI-01` |
| 2 | Identify risks related to Microsoft Copilot and AI apps by using Purview DSPM | **Purview Audit** on; DSPM for AI one-click policies (detect sensitive data sent to AI apps, risky AI usage); DLP policy that stops Copilot and agents from processing items with chosen **sensitivity labels**; review the weekly **default data risk assessment** (top 100 SharePoint sites by usage) | DSPM reports and Activity explorer; policy list; assessment export | `AZAI-02` |
| 3 | Enable and configure real-time protection for Copilot Studio agents | Defender portal: **Settings > Security for AI**, Microsoft 365 app connector, then **Policies & rules > Real-time protection** rules that **block** (the built-in *Default* rule only audits) | Rule list with action = block, scope and detection types; `BehaviorInfo` block events | `AZAI-03` |
| 4 | Implement Conditional Access for Microsoft Entra Agent ID | CA policies with assignment **Agents**: target agent identities or a **blueprint** (covers all its identities), and separately **agent users**; block on **agent risk** | Policy JSON, state *enabled* (not report-only); sign-in logs for agents | `AZAI-04` |
| 5 | Analyze blast radius for security risks related to Entra Agent ID by using Defender XDR | Defender **Assets > AI agents**, incident graph, and Entra ID Protection **Risky agents** (Dynamic agent risk = exposure + blast radius + runtime risk) | Agent list with permissions, reachable data and tools, risk level | `AZAI-05` |
| 6 | Manage Entra Agent ID access | **Owners and sponsors** for every agent, access packages, the default **inactivity policy**, least-privilege permissions | Agent inventory with sponsor, auth method, last sign-in | `AZAI-06` |
| 7 | Configure and deploy AI Gateway in Azure API Management for Microsoft Foundry | APIM (or the newer **Azure AI Gateway** resource) as a hub; Foundry projects consume models as **connected models**; token-limit policy | Gateway policy XML; proof that apps cannot reach deployments directly | `AZAI-07` |
| 8 | Enable Defender for AI Service in Cloud Workload Protection in Defender for Cloud | Defender plan **AI services** on each subscription with AI resources; decide on **prompt evidence** in alerts | Plan status per subscription | `AZAI-08` |
| 9 | Configure guardrails for agent security in Foundry | Foundry **guardrails** (named sets of controls): risk + intervention point + action; for agents use *User prompt attacks* at user input and *Indirect attacks* at **tool response** with **Annotate and block** | Guardrail assigned to each agent; control list | `AZAI-09` |
| 10 | Monitor AI security by using the Data and AI security dashboard in Defender for Cloud | Turn on what the dashboard needs (Defender CSPM + sensitive data discovery, Defender for Storage, Defender for Databases, AI threat protection); review *AI closer look* | Weekly review note; count of internet-exposed grounding resources | `AZAI-10` |
| 11 | Manage agents in Microsoft 365 admin center | **Agents** workload: Overview, Registry, Requests (approve publishing), Settings (agent management rules); assign owners to ownerless agents; block risky agents | Registry export; pending-request age; ownerless count | `AZAI-11` |
| SC1 | Configure workspaces for Security Copilot | Workspaces with their own capacity and settings; separate production and sandbox | Workspace list and capacity assignment | (lesson only) |
| SC2 | Manage permissions and roles in Security Copilot | **Copilot owner / Copilot contributor** roles (not Entra roles); replace the *Everyone* group with *Recommended Microsoft Security roles* or a role-assignable group | Role assignment list | `AZAI-12` |
| SC3 | Enable and configure plugins | **Owner > Plugin settings**: who may add custom plugins for themselves and who may publish them for everyone; restrict preinstalled plugins if needed | Plugin settings screenshot/export | `AZAI-13` |
| SC4 | Enable and configure Microsoft agents and Security Store agents | Agent setup picks an **identity** (a new agent identity via Entra Agent ID for Microsoft-built agents, or an existing user account) and its permissions | Agent identity and its roles | `AZAI-14` |

What each area means, in plain words, with the trap to avoid:

- **SharePoint oversharing (skill 1).** Copilot does not break permissions: it uses the permissions the user already has. The problem is that many sites are shared with "Everyone except external users" or org-wide links, and Copilot makes that content *easy to find*. Fix the permissions; Restricted Content Discovery is a stop-gap, not a fix (it hides the site from Copilot and org-wide search, but everyone who already has access can still open it). Repo link: the RAG permission lessons in [Module 03](../03-rag-security/) teach the same idea for your own RAG apps.
- **Purview DSPM for AI (skill 2).** Microsoft Learn now labels the original page "DSPM for AI (classic)" and points to a newer unified **Data Security Posture Management** experience that covers AI apps and agents. Use whichever your tenant shows; the skills are the same: audit on, see who sends what sensitive data to which AI app, and block Copilot from summarising your most sensitive labels. Third-party AI sites need the Purview browser extension and device onboarding.
- **Real-time protection for agents (skill 3).** Before each tool, topic or knowledge action, the agent platform calls Defender and Defender can block it. Microsoft Learn lists four threat scenarios for blocking rules: **secret exfiltration, malicious content propagation, evasion techniques, unsafe email domain**. Coverage today: Agent 365 tooling servers GA; Foundry agents and Copilot Studio agents preview (Copilot Studio: tool invocations only, standard agent harness only). **Date to know:** the old Copilot Studio onboarding (Defender as a threat detection provider in the Power Platform admin center) retired on **23 December 2026**; existing blocking settings did not migrate, and agents not covered by an enabled blocking rule run in audit mode. If your tenant used the old flow, recreate the rules.
- **Conditional Access for agents (skill 4).** An agent can call resources three ways, and each needs its own policy: *on behalf of a user* (user policies apply), *as itself* (target the agent identity or its blueprint), or *as its own agent user* (target **Agent users**; policies scoped to "Users" do **not** apply to agent user accounts). CA never sees an agent that calls a resource with an **API key**, because no Entra token is issued. Licensing on the page (2026-12-30): Microsoft 365 E7, or Agent 365 plus Entra ID P1 / Microsoft 365 E3. Start new policies in report-only, then enforce.
- **Blast radius (skill 5).** Microsoft's *Dynamic agent risk* (preview) combines **exposure** (how the agent is configured), **blast radius** (identities, tools, data, connected agents it can reach) and **runtime risk** (alerts). Exposure and blast radius alone cap an agent at *medium*; *high* needs runtime evidence or an admin confirming compromise. In Defender XDR, AI agent detection and investigation is in public preview; the advanced hunting tables include `AgentsInfo`, `CloudAppEvents`, `BehaviorInfo` and `AlertEvidence`. Containment from Entra ID Protection: **Confirm compromise**, **Disable** the agent.
- **Agent ID access (skill 6).** Treat agents like privileged service accounts: an owner who runs it, a sponsor who is accountable, the smallest Graph permissions, access packages with expiry, and the inactivity policy so idle agents stop. The repo's NHI material in [lesson 07](07-centralized-ai-iam-and-zero-trust.md) is the design side of this.
- **AI gateway (skill 7).** Microsoft Learn now describes two gateway options for Foundry: **Azure API Management** and a separate **Azure AI Gateway** resource (rolling out). In both, Foundry projects use **connected models**, and only requests that use the gateway-backed model pass through it. A direct call to the deployment bypasses every gateway policy, so close that path. Lesson [06](06-secure-llm-ai-gateway.md) builds a gateway from scratch.
- **Defender for AI services (skill 8).** GA threat protection for Azure OpenAI and Azure AI model inference models; works with Prompt Shields and Microsoft threat intelligence; alerts flow to Defender XDR; text tokens only (image and audio are not scanned). Enabling needs subscription Owner (or equivalent data actions). Prompt evidence in alerts helps investigation but is sensitive data: decide who can read it.
- **Foundry guardrails (skill 9).** A guardrail is a named set of controls; each control = risk + intervention point (**user input, tool call, tool response, output**; tool call and tool response are agent-only and preview) + action (agents support only **Annotate and block**). Traps from Microsoft Learn: for prompt agents the agent's guardrail fully overrides the model's; *Spotlighting* and *Groundedness* do not take effect for agents; guardrails do not apply to bring-your-own models reached through an AI gateway connection.
- **Data and AI security dashboard (skill 10).** Enabled per subscription; it shows the estate overview, top issues (alerts, recommendations, attack paths), *Data closer look* and *AI closer look* (AI discovery, prompts scanned and alerts, internet-exposed resources used for grounding). Without the prerequisite plans it is only partly filled, which looks like "all good" when it is really "no data".
- **Microsoft 365 admin center agents (skill 11).** The **Agents** workload shows every agent (Copilot Studio, Agent Builder, SharePoint, Foundry, Agents Toolkit and connected third-party platforms), who published and owns it, and pending publish requests. Approving requests and assigning owners needs **AI Administrator** or **Global Administrator**. Ownerless agents are the AI version of orphaned schemas.
- **Security Copilot (SC1 to SC4).** Security Copilot uses **on-behalf-of** authentication: a contributor still needs the product role (for example Microsoft Sentinel Reader) to see that product's data through a plugin. Two owners are always kept. Custom plugins are code from outside: vet them at user scope before anyone publishes them tenant-wide. Agents run on their own identity: give each a dedicated identity with the smallest roles, never a human admin account.

Evidence pack, the auditor's view: for each row of the table keep **one export or screenshot with a date**, the owner, and the next review date. The lab below turns that evidence pack into an automatic gate.

---

## 3. Defend it

| Layer | Azure control | Type | What it buys you |
|---|---|---|---|
| L1 | Entra ID SSO + Conditional Access for people; managed identities for workloads; federation for CI; `disableLocalAuth` | **Hard** | No keys to steal; tokens bound to identity and policy |
| L2 | Narrow RBAC roles at resource scope; PIM for admins | **Hard** | A compromised app cannot manage deployments |
| L3 | Private Endpoints + `publicNetworkAccess: Disabled`; APIM internal; managed VNet approved-outbound; Azure Firewall | **Hard** | No public path; no exfiltration path |
| L4 | CMK in Key Vault / Managed HSM with purge protection and rotation | **Hard** | Auditable, revocable data at rest |
| L5 | AI Search security filters from Entra group claims, or index per tenant | **Hard** | No cross-tenant retrieval |
| L6 | Content filters, Prompt Shields, groundedness detection | Soft | Lower attack success; detection signals |
| L7 | Activity Log + diagnostic settings + APIM logs to Sentinel; Defender for Cloud; immutable archive | Process | Detection, investigation, evidence |
| L8 | Azure Policy deny/audit for private link, local auth, CMK; architecture review in CI | Process | Drift and gaps are caught automatically |

### Design patterns worth knowing

- **APIM as the AI gateway.** Token-based rate limits per subscription or per user, token metrics, load balancing across deployments, managed identity to the backend (no keys in APIM), and a content safety policy. Check current policy names: they have been renamed as features grew.
- **Hub-and-spoke with a landing zone.** AI workloads in spoke VNets; Azure Firewall and shared private DNS in the hub; subscriptions per environment under management groups with Azure Policy assignments.
- **Security trimming in AI Search.** Store allowed group IDs on each document; build the filter from the verified token's group claims on every query. For strong isolation, use one index (or one search service) per tenant.
- **Policy-driven guardrails.** Assign Azure Policy initiatives that *deny* public network access and key auth on AI resources in production subscriptions.

### What does NOT work on its own

- Keeping API keys "secret" in Key Vault while key auth stays enabled. Turn key auth off.
- A private endpoint while `publicNetworkAccess` is still `Enabled`. You added a door; you did not close the old one.
- Relying on default content filters as your injection defense.
- Logging prompts in APIM to a workspace that every developer can query.

---

## 4. Hands-on lab

**Scenario:** the Azure team presents its design of the ops assistant. You review it, then try two common mistakes to see how the reviewer reacts.

### Step 1: Review the secure Azure design

```powershell
python 09-enterprise-architecture/lab/reviewer.py 09-enterprise-architecture/lab/architectures/secure_azure.yaml
```

Expected: every control `PASS` and `GATE: PASS` (same format as the AWS run in lesson 02). Open [`secure_azure.yaml`](lab/architectures/secure_azure.yaml) and write the real Azure setting behind each value, for example: `identities.*.credential: short_lived` → "managed identity + `disableLocalAuth: true`".

### Step 2: Break it: re-open public access

Copy `secure_azure.yaml` to `architectures/my_azure.yaml`. In the `model` component change `public_network_access: false` to `true`. Predict, then run:

```powershell
python 09-enterprise-architecture/lab/reviewer.py 09-enterprise-architecture/lab/architectures/my_azure.yaml
```

Expected output (`PASS` lines not shown):

```text
Architecture review: ops-assistant-azure (azure)
------------------------------------------------------------------------------
FAIL     high     NET-01   Model endpoints are reached privately; public network access is off
                          why: model public network access is on
                          fix: On azure: Private Endpoints (Azure Private Link) for Azure OpenAI / AI services; publicNetworkAccess Disabled
------------------------------------------------------------------------------
open: 0 critical, 1 high, 0 medium, 0 low | accepted: 0
GATE: FAIL (open critical/high findings)
```

The private endpoint still exists, but the old public door is open. This is the most common Azure AI misconfiguration.

### Step 3: Break it: a typo

Restore the value, then misspell the key: `public_network_acess: false`. A naive checker would read "setting not present" and might even pass. Run the reviewer again. Expected:

```text
INVALID architecture file 09-enterprise-architecture/lab/architectures/my_azure.yaml:
  components.2.public_network_acess: Extra inputs are not permitted
GATE: FAIL (fix the file first)
```

The exit code is 2. **Fail closed:** a file the reviewer cannot fully understand never passes.

### Step 4: More "predict, then run" exercises

1. Remove the `encryption_key` from `vectors`. Which control fails? Why is it only `medium`?
2. Give `mi-agent` and `mi-rag` the same identity (`identity: mi-agent` on `rag`). Which control fails, and what would you lose in an incident?
3. Set the gateway's `guardrails.input` to `[]`. Is the gate still `PASS`? Discuss: should a missing Prompt Shields integration block a release?

### Step 5: Collect real evidence (optional, needs your own Azure sandbox)

Read-only commands; check the Azure CLI reference for current syntax.

```powershell
az cognitiveservices account show -n <account> -g <rg> --query "{public:properties.publicNetworkAccess, localAuthDisabled:properties.disableLocalAuth}"
az network private-endpoint list -g <rg> -o table
az role assignment list --assignee <managed-identity-principal-id> -o table
az monitor diagnostic-settings list --resource <ai-resource-id>
```

Map each result to a control id in [`control_matrix.yaml`](lab/control_matrix.yaml).

### Step 6: SC-500 AI posture review (offline)

The reviewer above checks **one app's architecture**. The posture review in [`lab/ai_posture/`](lab/ai_posture/) checks the **tenant's AI security settings** from section 2.8: 14 checks (`AZAI-01` to `AZAI-14`), one per SC-500 skill, over a JSON export of a FAKE tenant. Same rules as the reviewer: unknown keys are rejected, a missing section is `NO_EVIDENCE` (never a pass), and critical/high findings fail the gate.

```powershell
python 09-enterprise-architecture/lab/ai_posture/microsoft_ai_posture.py 09-enterprise-architecture/lab/ai_posture/fixtures/hardened_tenant.json
```

Expected:

```text
AI posture review: ops-tenant.example (as of 2026-12-30)
------------------------------------------------------------------------------
------------------------------------------------------------------------------
passed: 14/14 | open: 0 critical, 0 high, 0 medium, 0 low
GATE: PASS
```

Add `--all` to also print the `PASS` lines. Now run the [`vulnerable_tenant.json`](lab/ai_posture/fixtures/vulnerable_tenant.json) fixture. Before you run it, read the file and predict which check is `critical`. The last lines are:

```text
passed: 0/14 | open: 1 critical, 8 high, 5 medium, 0 low
GATE: FAIL (open critical/high findings)
```

The critical one is `AZAI-05`: an agent with `Directory.ReadWrite.All` and no sponsor. If that agent is hijacked by prompt injection, it can change the directory, and nobody is on the hook to notice.

**Break it yourself.** Copy `hardened_tenant.json` to `lab/ai_posture/my_tenant.json` and set `security_copilot.custom_plugins_tenant_scope` to `"owners_and_contributors"`. Expected:

```text
AI posture review: ops-tenant.example (as of 2026-12-30)
------------------------------------------------------------------------------
FAIL         high     AZAI-13  Only owners can publish custom plugins for the whole tenant
                       why: contributors can publish custom plugins for everyone in the tenant
                       evidence: Security Copilot > Owner > Plugin settings
------------------------------------------------------------------------------
passed: 13/14 | open: 0 critical, 1 high, 0 medium, 0 low
GATE: FAIL (open critical/high findings)
```

Then restore the value and add a misspelled key `"direct_deployment_acess": false` inside `foundry.ai_gateway`. Expected (exit code 2):

```text
INVALID export 09-enterprise-architecture/lab/ai_posture/my_tenant.json:
  foundry.ai_gateway.direct_deployment_acess: unknown key (typo?)
GATE: FAIL (fix the export first)
```

More "predict, then run" exercises:

1. Set the first Conditional Access policy's `state` to `"report_only"`. Which check fails, and why is report-only a finding even though the policy "exists"?
2. Change `agent-hr-faq` to `"auth": "api_key"`. Two things are now wrong: the check names one of them. What is the other (hint: skill 4)?
3. Set `as_of` to `"2027-06-30"`. Which checks fail only because time passed? What does that tell you about evidence that has no review date?
4. Remove the whole `security_copilot` section. Why is `NO_EVIDENCE` safer than `PASS` here?

Tests: `python -m pytest 09-enterprise-architecture/lab/ai_posture -v` (32 tests: fixtures, one-setting mutations, fail-closed cases).

### Stretch goals

- Write an Azure Policy assignment plan (which built-in definitions, which effect, which scope) that would make `NET-01`, `IAM-01` and `DATA-01` impossible to break in production subscriptions.
- Extend the reviewer with a `local_auth_disabled` field for Azure model endpoints, and a check that applies only when `cloud == "azure"`. Add a mutation test.
- Add an `AZAI-15` check for Security Copilot **workspaces** (skill SC1): for example "production and sandbox are separate workspaces, and custom plugins are tested in the sandbox first". Extend `SCHEMA`, both fixtures and the tests.
- Write down, for each `AZAI-*` check, which read-only Microsoft Graph, ARM or portal export would fill that part of the JSON in a real tenant (check the current API reference; several agent APIs are still beta).

---

## 5. Real-world scenarios

**Scenario A: the key that outlived the employee.**
A contractor copied an Azure OpenAI key for testing. Months after leaving, the key is used from an unknown country to generate harmful content. Microsoft contacts you about abuse.
- *What went wrong:* key auth enabled; keys never rotated; no alert on unusual usage.
- *Investigate:* resource logs and APIM logs by caller IP; Activity Log for key listing (`listKeys`) operations; when keys were last regenerated.
- *Fix:* regenerate both keys, then set `disableLocalAuth: true`; move all apps to managed identity; Azure Policy to deny key auth; alerts on usage from outside your gateway.

**Scenario B: the Foundry project that could reach the internet.**
A data scientist's compute in a Foundry project downloads a "helpful" package and a model file from the internet. The model file runs code when loaded.
- *What went wrong:* managed network allowed all internet outbound; no artifact scanning; no approved registry.
- *Investigate:* outbound logs; which packages and model files were pulled; scan the artifacts.
- *Fix:* approved-outbound-only mode with a short allowlist; private package and model registries; prefer safe model formats (for example safetensors) and scan artifacts (see [Module 06](../06-ai-devsecops/)).

**Scenario C: search results from another business unit.**
An HR assistant and a finance assistant share one AI Search index. A finance user's question returns HR salary snippets.
- *What went wrong:* no security filter on the query; index shared across data zones.
- *Investigate:* the query the app sends; whether documents carry group fields; reproduce with canary documents.
- *Fix:* security trimming with group IDs from the token on every query; separate indexes for different data classifications; CI tests with canaries.

---

## 6. Common mistakes

- Leaving API key authentication on "just for the batch job".
- Assigning *Contributor* to the app's managed identity because "the SDK needed it".
- Private DNS zones missing or linked to the wrong VNet, so traffic still goes to the public IP.
- Forgetting the Activity Log's default retention and losing control-plane history.
- Sending retrieved documents inside the user prompt, so the document-attack detector never sees them as documents.

---

## 7. Interview preparation

<details><summary><b>Q1. How do you call Azure OpenAI from an app without any secret?</b></summary>

Give the app a managed identity, assign it the *Cognitive Services OpenAI User* role on the specific resource, and use Entra ID token authentication in the SDK. Then set `disableLocalAuth: true` on the resource so keys stop working. CI uses workload identity federation. There is nothing to store, rotate or leak.
</details>

<details><summary><b>Q2. You created a Private Endpoint for Azure OpenAI. Are you done?</b></summary>

No. Also set `publicNetworkAccess` to `Disabled` (or tightly restricted), make sure private DNS resolves to the private IP from the app's VNet, review "trusted services" bypass settings, and restrict who can create new endpoints. Then verify from outside that the public endpoint refuses connections.
</details>

<details><summary><b>Q3. What are Prompt Shields, and how do you use them correctly?</b></summary>

Classifiers in Azure AI Content Safety that detect user prompt attacks (jailbreaks) and document attacks (indirect injection in content you pass in). Use them on both the user input and every retrieved document or tool result, send their verdicts to Sentinel, and tune thresholds. They are a soft layer: authorization, tool policy and egress control must still stop the harmful action if a shield misses.
</details>

<details><summary><b>Q4. How would you build the AI gateway on Azure?</b></summary>

Azure API Management in a VNet: `validate-jwt` against Entra ID, token-based limits per user or tenant, token metrics, backend pool across deployments and regions with circuit breaking, managed identity to Azure OpenAI, a content safety policy or a call to Content Safety, and logging to Log Analytics with redaction. Backends accept traffic only from APIM.
</details>

<details><summary><b>Q5. How do you isolate tenants in Azure AI Search?</b></summary>

Weak-to-strong options: security filters on a shared index using group or tenant fields built from token claims on every query; one index per tenant; one search service per tenant for the strongest isolation and separate keys. Choose by data sensitivity and cost, and test with canaries. Never rely on the prompt.
</details>

<details><summary><b>Q6. What does Azure Policy add that a design review does not?</b></summary>

Continuous enforcement. A design review checks the plan once; Azure Policy with *deny* effects stops anyone from creating a public or key-enabled AI resource later, and *audit* effects show drift. I assign policy initiatives at management-group scope so new subscriptions inherit them.
</details>

<details><summary><b>Q7. What do you need before enabling customer-managed keys for Azure OpenAI?</b></summary>

A Key Vault or Managed HSM with soft delete and purge protection, a key with a rotation policy, the resource's managed identity granted wrap/unwrap on that key only, monitoring of key operations, and a tested plan for key loss (losing the key can make data unrecoverable). Decide key granularity per data zone.
</details>

<details><summary><b>Q8. A team wants to stop Microsoft's abuse monitoring from storing prompts. What do you say?</b></summary>

Microsoft offers modified abuse monitoring for approved customers and use cases; it requires an application and approval. I would check whether the use case qualifies, record the decision and the current terms in our data-flow record, and remind the team that our own logs (APIM, diagnostics) may store prompts too, so retention there matters as much.
</details>

<details><summary><b>Q9. Which logs would you need to investigate a suspected prompt-injection data leak?</b></summary>

APIM logs (request, user, tokens, possibly redacted content) with correlation IDs; Content Safety / Prompt Shields results; AI resource diagnostic logs; tool broker and approval logs; Entra sign-in logs for the user; Activity Log for any config changes; and the RAG retrieval log showing which documents were in context. All in Sentinel, correlated by request ID.
</details>

<details><summary><b>Q10. How do you secure Azure AI Foundry hubs and projects?</b></summary>

Managed VNet with approved-outbound-only mode, private endpoints for the hub and its dependent resources (storage, Key Vault, container registry), identity-based connections instead of keys, least-privilege project roles, CMK where required, and diagnostic logging. Control who can deploy models and who can add connections, because connections carry access to data.
</details>

<details><summary><b>Q11. Scenario: Defender for Cloud raises a jailbreak alert on your Azure OpenAI resource. What next?</b></summary>

Find the request in APIM and resource logs, identify the user and session, check whether any tool call or data access followed, and review the output that was returned. If it was only text with no impact, tune and track. If tools ran or data left, follow the incident playbook: contain (block user, kill switch), assess impact, and add the payload to the regression suite.
</details>

<details><summary><b>Q12. Explain the Microsoft AI shared responsibility model briefly.</b></summary>

It splits AI responsibilities across platform (model, infrastructure), application (prompts, plugins, data connections, safety systems) and usage (users, data, policies) layers, for IaaS, PaaS and SaaS AI. The more managed the service, the more Microsoft runs; but identity, data, configuration and how users use the AI remain the customer's job in every model.
</details>

<details><summary><b>Q13. Explain to an executive why we disable API keys on AI services.</b></summary>

"A key is like a password that anyone holding it can use, from anywhere, and keys get copied into code and chat messages. Attackers have used stolen AI keys to run up bills and produce harmful content in other companies' names. With keys turned off, only our approved applications and people, checked by our identity system, can use the AI."
</details>

<details><summary><b>Q14. (SC-500) You created a Conditional Access policy that blocks high-risk agents, scoped to "All users". A compromised agent user account still signs in. Why?</b></summary>

Policies scoped through the *Users* assignment do not apply to agent user accounts. Agents can get tokens three ways: on behalf of a user (user policies apply), as the agent identity (target the agent identity or its blueprint) and as an agent user (target *Agents > agent users*). I need a policy per token subject. I would also check that the policy is enabled, not report-only, and that the agent does not use an API key, which bypasses Entra token issuance and so bypasses Conditional Access completely.
</details>

<details><summary><b>Q15. (SC-500) Real-time protection is "on" for Copilot Studio, but a test exfiltration through a tool call was not blocked. What do you check?</b></summary>

First, whether any enabled rule has the action *block*: the built-in Default rule only audits. Second, whether the rule's detection types include secret exfiltration and its scope includes this agent (only agents with an Entra agent ID can be scoped). Third, whether the tenant was still on the old Copilot Studio onboarding, which retired on 23 December 2026 without migrating blocking settings. Fourth, that the Microsoft 365 app connector is connected so the alerts reach Defender. Then I re-run the test and look for the block event in `BehaviorInfo`.
</details>

<details><summary><b>Q16. (SC-500) Users ask why Copilot showed them a salary file. Which tools do you use, in order?</b></summary>

Copilot only shows what the user can already open, so this is an oversharing problem. I check the Purview DSPM for AI activity explorer for the interaction and the file, then the SharePoint data access governance reports for the site (org-wide or "Everyone" sharing). Short term: Restricted Content Discovery or Restricted Access Control on the site, and a DLP policy that stops Copilot from processing that sensitivity label. Long term: a site access review by the owner, auto-labelling, and fixing the sharing links.
</details>

<details><summary><b>Q17. (SC-500) A Foundry agent has a guardrail with Spotlighting on tool responses. Is it protected against indirect prompt injection?</b></summary>

Not by that control: Microsoft Learn says Spotlighting (and Groundedness) do not take effect for agents, only for models. For agents I add an *Indirect attacks* control at the **tool response** intervention point with *Annotate and block*, plus *User prompt attacks* at user input. And because guardrails are a soft layer, the tool permissions, approvals and egress limits behind the agent still have to stop a harmful action.
</details>

---

## 8. Checklist (definition of done)

- [ ] I can map every `secure_azure.yaml` value to a real Azure setting.
- [ ] I can explain why `disableLocalAuth` and `publicNetworkAccess: Disabled` are both needed.
- [ ] I ran the two break exercises and saw the reviewer fail closed on the typo.
- [ ] I can design APIM as an AI gateway and name its key policies (checked against current docs).
- [ ] For each of the 11 SC-500 "Implement security for AI" skills and the 4 Security Copilot skills, I can say what to configure and what evidence proves it (section 2.8).
- [ ] I ran the AI posture review (Step 6) on both fixtures, broke one setting, and saw the typo rejected with exit code 2.
- [ ] Week 26 journal entry: Azure reference design, three ADRs, residual risks, and differences from my AWS design.

## 9. References

Always check the current version of these pages.

- Data, privacy and security for Azure OpenAI, https://learn.microsoft.com/legal/cognitive-services/openai/data-privacy
- Configure virtual networks for Azure AI services, https://learn.microsoft.com/azure/ai-services/cognitive-services-virtual-networks
- Azure OpenAI with managed identities, https://learn.microsoft.com/azure/ai-services/openai/how-to/managed-identity
- Prompt Shields, https://learn.microsoft.com/azure/ai-services/content-safety/concepts/jailbreak-detection
- AI gateway capabilities in Azure API Management, https://learn.microsoft.com/azure/api-management/genai-gateway-capabilities
- AI shared responsibility model, https://learn.microsoft.com/azure/security/fundamentals/shared-responsibility-ai
- Azure security baseline for Azure OpenAI, https://learn.microsoft.com/security/benchmark/azure/baselines/azure-openai-security-baseline
- SC-500 study guide (skills measured), https://learn.microsoft.com/en-us/credentials/certifications/resources/study-guides/sc-500
- AI threat protection in Defender for Cloud, https://learn.microsoft.com/en-us/azure/defender-for-cloud/ai-threat-protection
- Data and AI security dashboard, https://learn.microsoft.com/en-us/azure/defender-for-cloud/data-aware-security-dashboard-overview
- Protect AI agents in real time using Microsoft Defender, https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-real-time-protection
- Detect and investigate threats to AI agents (Defender XDR), https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-detection-protection
- What is Microsoft Entra Agent ID?, https://learn.microsoft.com/en-us/entra/agent-id/what-is-microsoft-entra-agent-id
- Conditional Access for agents, https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id
- Risky agents (Entra ID Protection), https://learn.microsoft.com/en-us/entra/id-protection/concept-risky-agents
- Purview DSPM for AI, https://learn.microsoft.com/en-us/purview/dspm-for-ai
- SharePoint data access governance reports, https://learn.microsoft.com/sharepoint/data-access-governance-reports
- Guardrails and controls in Microsoft Foundry, https://learn.microsoft.com/en-us/azure/foundry/guardrails/guardrails-overview
- Configure an AI gateway for Foundry, https://learn.microsoft.com/en-us/azure/foundry/configuration/enable-ai-api-management-gateway-portal
- Agent overview in the Microsoft 365 admin center, https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-365-overview
- Security Copilot authentication and roles, https://learn.microsoft.com/en-us/copilot/security/authentication
- Manage plugins in Security Copilot, https://learn.microsoft.com/en-us/copilot/security/manage-plugins
- Wiz Research, *38TB of data accidentally exposed by Microsoft AI researchers* (2023), https://www.wiz.io/blog/38-terabytes-of-private-data-accidentally-exposed-by-microsoft-ai-researchers
- Cyber Safety Review Board, review of the Summer 2023 Microsoft Exchange Online intrusion (2024), published by CISA: https://www.cisa.gov/
