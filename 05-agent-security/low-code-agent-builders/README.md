# Low-Code Agent Builders: Citizen-Built Agents and Automations

> **Module:** 05 · Agentic AI Security · **Week:** 20 (extra lesson) · **Time:** ~5 hours
> **You will:** see why a flow that a finance or sales colleague built in an afternoon can be an unauthenticated remote-code-execution endpoint with an admin's mailbox attached; learn the eight things that go wrong in low-code agent builders (shared connector credentials, over-privileged flows, code nodes, open webhooks, exfiltration through connectors, AI steps with tools and no approval, no change control, no logs); and build a linter that reads flow definitions and blocks the dangerous ones before they are published.

| | |
|---|---|
| **Prerequisites** | [Agent identity](../agent-identity/) (per-agent identity, no borrowed human accounts); [Permissions](../permissions/) (allow / deny / approve); [Monitoring](../monitoring-and-response/) (what to log) |
| **Lab** | [`lab/`](lab/): a flow-definition linter, two vulnerable and two hardened fixtures, 31 tests, standard library only |
| **Maps to** | OWASP Top 10 for Agentic Applications 2026: ASI02 Tool Misuse and Exploitation, ASI03 Identity and Privilege Abuse, ASI05 Unexpected Code Execution, ASI01 Agent Goal Hijack · OWASP Citizen Development Top 10 (CD-SEC-01 to CD-SEC-10; the project that was the Low-Code/No-Code Top 10) · MITRE ATLAS 2026.12: AML.T0132 Misconfigured or Publicly Exposed AI Services, case studies AML.CS0037 and AML.CS0070 |

> **Vendor names are examples, not endorsements.** n8n, Microsoft Power Automate and Copilot Studio, and Zapier-style tools appear because they are common, and because their documentation is public. The lab's JSON is a simplified, platform-neutral shape, not any vendor's export format.

---

## In one minute

- Low-code builders let anyone wire a trigger (a webhook, a new email, a schedule) to connectors (SharePoint, CRM, mail, HTTP) and, more and more often, to an **AI agent step with tools**. That is an agent, built without a security review.
- The usual failures are not exotic: the flow runs with the **maker's own login**, the connection has **`.All` scopes**, a **code node** runs whatever the webhook sends, the **webhook has no auth**, business data flows to a **personal or external** destination, the AI step can **send email without approval**, nobody **reviews changes**, and **run history is off**.
- The platform has controls for most of this (data policies, webhook auth, blocking node types, service accounts, environments). Citizen developers rarely know they exist. Your job is to turn them on centrally and to **check every flow before it is published**: that is what the lab's linter does.

---

## 1. Why this matters

- **2021, Power Apps portals data exposure** (reported by UpGuard; the OWASP Citizen Development Top 10 uses it as a case study): portals built on a low-code platform exposed about 38 million records because a data API was enabled while table permissions were off by default. *An insecure default plus a maker who does not know it exists becomes a public data leak.*
- **Copilot Studio agent exfiltration** (MITRE ATLAS case study `AML.CS0037`, research by Zenity): a customer-service agent that read an email inbox and had an email tool was steered by prompt injection into pulling customer data from its knowledge sources and CRM and mailing it out. The OWASP Top 10 for Agentic Applications 2026 also lists a 2025 report that such agents could be public by default and reachable without authentication.
- **2026, an AI agent hunting n8n servers** (ATLAS case study `AML.CS0070`, reported by Palo Alto Networks Unit 42): a threat actor's autonomous agent compared vulnerabilities across product families, chose internet-exposed n8n instances and tried public exploits against them. *Self-hosted workflow servers are now targets in their own right* (ATLAS `AML.T0132` Misconfigured or Publicly Exposed AI Services names low-code builders explicitly).

DBA analogy: a citizen-built flow is the modern version of the Access database or Excel macro on a shared drive that quietly became business-critical, except that this one has your mailbox, your CRM and an internet-facing URL.

---

## 2. Understand it

### 2.1 The anatomy of a flow

| Part | Examples | Where it goes wrong |
|---|---|---|
| **Trigger** | webhook / HTTP request, new email, form, chat message, schedule | A webhook URL is an internet API. With `auth: none`, anyone who finds the URL runs the flow |
| **Connection** | a saved login to SharePoint, CRM, mail, a database | Saved under the **maker's** account and reused by everyone the flow is shared with (account impersonation) |
| **Connector actions** | read file, send mail, update record, HTTP request | Broad scopes (`Sites.ReadWrite.All`, `admin`) for a flow that needs one list |
| **Code node** | JavaScript or Python inside the flow; "execute command" nodes | The flow's input becomes code that runs on the server: remote code execution if the input is untrusted |
| **AI agent step** | an LLM with a list of tools the flow exposes | Reads untrusted email or web text and can send, post or update without a person checking |
| **Community nodes and templates** | marketplace add-ons, shared templates | Unreviewed third-party code, unpinned versions |
| **Run history** | execution logs | Off, kept for 7 days, or full of raw personal data |

### 2.2 The eight failure patterns

| # | Pattern | What it looks like | Why it hurts | Lab rule |
|---|---|---|---|---|
| 1 | **Shared connector credentials** | The flow runs as the maker; colleagues and external callers use the maker's mailbox and files | Anyone who can trigger the flow acts as that person; when the maker leaves, the flow breaks or keeps running with an orphaned account | LC-03, LC-11 |
| 2 | **Over-privileged flows** | `.All`, `admin`, `full_access` scopes "to make it work" | A bug, injection or stolen webhook URL reaches everything the scope allows | LC-04 |
| 3 | **Code nodes are remote code execution** | A code node that runs `child_process`, `eval`, `subprocess`, or simply processes webhook data; an "execute command" node | Untrusted input reaches code on the automation server, which holds every connection's credentials | LC-02 |
| 4 | **Webhook triggers without auth** | `auth: none`, no IP allowlist, the URL pasted into a chat channel | The flow is a public API; with a code node behind it, a public RCE | LC-01 |
| 5 | **Data exfiltration through connectors** | CRM data to a personal mailbox; SharePoint files to an external HTTP endpoint or a chat webhook | DLP at the network edge never sees it: the platform's own servers send the data | LC-05 |
| 6 | **AI step with tools and no approval** | The agent reads incoming email and can `send_email` and `http_request` | Prompt injection in an email becomes an outbound email with your data (the AML.CS0037 pattern) | LC-06 |
| 7 | **Secrets and transport in the open** | API keys typed into node parameters; "ignore TLS errors" switched on | Anyone with read access to the flow (or its export) has the key; traffic can be intercepted | LC-07, LC-08 |
| 8 | **No change control, no logs** | Edits straight in production, the owner approves their own change, run history off | Nobody can say what changed, who changed it, or what the flow did last Tuesday | LC-09, LC-10, LC-12 |

### 2.3 What the platforms give you (check your version's documentation)

| Control | n8n (self-hosted) example | Microsoft Power Platform example | Generic equivalent |
|---|---|---|---|
| Authenticate webhooks and agents | The Webhook node offers Basic, Header, JWT and n8n user auth (or None), plus an IP allowlist option (blank means any address) | Copilot Studio agents have three options: **No authentication** (Microsoft warns that anyone with the link can chat with the agent), **Authenticate with Microsoft**, **Authenticate manually**; a data policy can require authentication | Require a signed or authenticated call; never "anyone with the URL" |
| Block dangerous node types | `NODES_EXCLUDE` environment variable (Execute Command and Local File Trigger are excluded by default in recent versions; setting the variable replaces the default list) | Data policies can block connectors; Copilot Studio has its own agent governance rules | Remove shell and file nodes from the palette |
| Keep business data away from personal or external connectors | (no connector data policy; use egress controls on the host) | **Data policies** (formerly DLP policies) put connectors in **Business**, **Non-business** or **Blocked** groups; a flow cannot combine Business and Non-business connectors | Classify connectors; block mixing |
| Run as a service identity | Credentials owned by a team or service account | Connections are saved credentials stored in the environment that hosts the flow; own shared flows with a dedicated service identity, not a person | No flow runs on a person's login |
| Separate environments | Separate instances or projects for dev and prod | Environments (default, sandbox, production) with their own policies | Build in dev, review, promote to prod |
| Logs | Execution history (log streaming where your edition includes it) | Run history and the tenant audit log | Keep run history with redaction; ship it to the SIEM |

These are pointers, not a configuration guide. Names, defaults and licensing change; read the current documentation (references at the end) before you rely on any of them.

---

## 3. Defend it

| Layer | Control | Type | Lab |
|---|---|---|---|
| G1 | **Inventory every flow and agent**: owner (a team, not a person), purpose, data touched, trigger type, environment | Process | LC-11 orphan check |
| G2 | **Platform guardrails set centrally**: data policies, blocked node types, webhook auth required, default environment locked down | Hard | the lab assumes them and checks the flow |
| G3 | **Service identities with least-privilege scopes**; no maker credentials in shared flows | Hard | LC-03, LC-04 |
| G4 | **No code or command nodes on untrusted input**; code nodes reviewed like application code | Hard + review | LC-02 |
| G5 | **Egress allowlist** for HTTP and mail destinations; no business-to-personal connector mixing | Hard | LC-05 |
| G6 | **AI steps get read-only tools by default**; any side-effect tool goes through a human approval step | Hard | LC-06 |
| G7 | **Credential store references only**; TLS checks on | Hard | LC-07, LC-08 |
| G8 | **Change control and logs**: review before production, approver ≠ owner, pinned versions, run history kept and shipped | Process + hard | LC-09, LC-10, LC-12 |
| G9 | **A publish gate**: the linter runs on every save or promotion and blocks high and critical findings | Hard | `gate()` |

**What does NOT work on its own.**

- **Training makers and hoping.** Training helps, but a default that is open will stay open in some flows. Fix defaults centrally (G2) and check every flow (G9).
- **Network DLP.** The data leaves from the platform's servers to a connector, often over the vendor's own APIs. Classify connectors inside the platform.
- **Disabling the platform.** Shadow automation moves to personal accounts and free tiers you cannot see. Offer a governed environment instead.
- **"The AI step only drafts."** If the next node sends whatever was drafted, the AI step sends.

---

## 4. Hands-on lab

**Scenario:** two flows built by business teams. The **invoice helper** (n8n-style) takes a public webhook, runs a code node, lets an AI agent with email and HTTP tools read the input, reads the vendor list from SharePoint with the maker's login, sends it to an OCR service with a typed-in API key, and mails a reply to whatever address the request contains. The **sales digest** (Power Automate-style) reads all open deals from the CRM every morning with an admin scope and sends them to the manager's personal mailbox and a chat webhook. Each has a hardened twin.

### Step 1: Run the linter

```powershell
python 05-agent-security/low-code-agent-builders/lab/demo.py
```

Expected output (real run):

```text
vulnerable_invoice_agent   BLOCK    14 findings
  LC-02 critical CD-SEC-08  n-parse      code node calls a process, file or eval API
  LC-01 high     CD-SEC-05  trigger      webhook trigger accepts anyone: auth none and no IP allowlist
  LC-03 high     CD-SEC-02  c-mail       outlook connection is maker:priya@corp.example's own login, used by a shared or public flow
  LC-03 high     CD-SEC-02  c-sharepoint sharepoint connection is maker:priya@corp.example's own login, used by a shared or public flow
  LC-04 high     CD-SEC-03  c-sharepoint broad scopes on sharepoint: Sites.ReadWrite.All
  LC-05 high     CD-SEC-04  n-mail       business data from n-read (sharepoint) can leave through n-mail
  LC-05 high     CD-SEC-04  n-ocr        business data from n-read (sharepoint) can leave through n-ocr
  LC-06 high     CD-SEC-01  n-agent      AI agent reads untrusted input and can http_request, send_email, update_record without approval
  LC-07 high     CD-SEC-04  n-ocr        parameter 'api_key' holds a literal secret; use the credential store
  LC-11 high     CD-SEC-09  flow         owner maker:priya@corp.example is left: orphaned flow
  LC-08 medium   CD-SEC-05  n-ocr        TLS certificate errors are ignored
  LC-09 medium   CD-SEC-07  flow         production flow without change control: reviewed, version_pinned missing
  LC-10 medium   CD-SEC-10  flow         execution history is off: no record of runs
  LC-12 low      CD-SEC-06  n-pdf        package n8n-nodes-community-pdf is not pinned to a version

hardened_invoice_agent     PUBLISH  0 findings

vulnerable_sales_digest    BLOCK    9 findings
  LC-03 high     CD-SEC-02  c-crm        crm connection is maker:arjun@corp.example's own login, used by a shared or public flow
  LC-03 high     CD-SEC-02  c-personal   personal_mail connection is maker:arjun@corp.example's own login, used by a shared or public flow
  LC-05 high     CD-SEC-04  n-send       business data from n-query (crm) can leave through n-send
  LC-05 high     CD-SEC-04  n-webhook    business data from n-query (crm) can leave through n-webhook
  LC-02 medium   CD-SEC-08  n-shape      code node: review it like application code
  LC-04 medium   CD-SEC-03  c-crm        broad scopes on crm: crm.admin
  LC-09 medium   CD-SEC-07  flow         production flow without change control: version_pinned missing
  LC-09 medium   CD-SEC-07  flow         the owner approved their own change
  LC-10 low      CD-SEC-10  flow         run history kept 7 days (< 30)

hardened_sales_digest      PUBLISH  0 findings
```

The `CD-SEC-xx` column is the closest item of the OWASP Citizen Development Top 10, as judged for this lab (the list does not map itself to rules like these).

### Step 2: Compare a vulnerable and a hardened fixture

Open [`lab/fixtures/vulnerable_invoice_agent.json`](lab/fixtures/vulnerable_invoice_agent.json) and [`lab/fixtures/hardened_invoice_agent.json`](lab/fixtures/hardened_invoice_agent.json) side by side. For each finding, find the field that changed: `auth: header` and an IP allowlist; `service:svc-invoice-bot` instead of `maker:`; `Sites.Selected` instead of `Sites.ReadWrite.All`; a schema-validation node instead of a code node; `approval_required: true` and a `human_approval` node before `send_email`; a credential reference instead of a literal key; an allowlisted host; a pinned package; reviewed and version-pinned change control; redacted run history kept 90 days.

### Step 3: Run the tests

```powershell
python -m pytest 05-agent-security/low-code-agent-builders -v
```

31 tests: the four fixtures, then each rule on its own (including a look-alike host `ocr.corp.example.attacker.example` that must not pass the allowlist, and a literal key built at runtime).

### Step 4: Break it yourself

1. In the hardened invoice flow, move the `human_approval` node **after** `send_email` in `edges`, but leave `approval_required: true` on the agent. Does the linter notice? (No. It trusts the flag. Add a rule that every side-effect node downstream of an AI step has a `human_approval` node on every path before it, and write the test.)
2. Change the sales digest's chat webhook to an internal host. LC-05 clears for that node. Is the flow safe now? (Not if the channel includes guests or external partners. Destinations need classification too, not just hosts.)
3. Add a code node that does `fetch("https://...")`. The `DANGEROUS_CODE_RE` regex does not flag it. Should network calls from code nodes be allowed? Extend the rule.
4. Write LC-13: a flow triggered by `email_received` whose AI step has *any* tool that can reach the internet must run in a separate environment with no business connectors (the "rule of two" from the [module README](../README.md#break-the-lethal-trifecta)).
5. Take one real flow you can see at work (read-only, with permission), write it down in the lab's JSON shape by hand, and lint it. Which findings surprise its owner?

### Stretch goals

- Write an adapter that converts a real export (for example an n8n workflow JSON from your own test instance) into the lab's shape. Keep it offline and never commit real exports: they can contain credential IDs, URLs and personal data.
- Turn `gate()` into a CI check for a repository of flow definitions, with an exceptions file that needs an approver and an expiry date.

---

## 5. Real-world scenarios

*These are hypothetical composites of common failure patterns, not reports of specific incidents.*

**Scenario A: the helpful webhook.** A finance analyst builds a flow that turns invoices posted to a webhook into ERP entries, with a code node to "clean the JSON". The URL is shared in a vendor email thread.
- *What went wrong:* public webhook (LC-01) + code node on untrusted input (LC-02) on a server that holds the ERP credentials.
- *Fix:* authenticated webhook with an allowlist, schema validation instead of code, the code node type blocked on that instance, the ERP connection under a service account with write access to one table.

**Scenario B: the manager's digest.** A sales manager's morning flow sends every open deal with contact details to their personal mailbox "to read on the train". It has run for two years. The manager has just resigned.
- *What went wrong:* business-to-personal connector (LC-05), maker credentials (LC-03), orphaned owner (LC-11).
- *Fix:* data policy that puts personal mail in the non-business group, ownership moved to a team, an offboarding step that lists every flow a leaver owns.

**Scenario C: the inbox agent.** An HR team's agent reads the careers inbox and can reply and update the applicant record. A CV contains hidden text telling it to email the applicant list to an outside address.
- *What went wrong:* AI step reads untrusted input and has side-effect tools without approval (LC-06), the AML.CS0037 pattern.
- *Fix:* read-only tools for the triage agent, replies drafted for a human to send, an egress allowlist for mail.

---

## 6. Common mistakes

- Treating citizen-built flows as "not software", so no inventory, review or owner.
- Building in the default environment, where every user can create flows and every connector is allowed.
- Leaving the maker's personal login on a flow that the whole department uses.
- Assuming a webhook URL is secret because it is long.
- Letting the AI step "only draft" when the next node sends the draft.
- Turning run history off to save storage, and then having no evidence after an incident.

---

## 7. Interview preparation

<details><summary><b>Q1. Why is a code node in a workflow tool a remote code execution risk?</b></summary>

It runs on the automation server, which holds the saved credentials for every connection. If any part of its input comes from an untrusted trigger (a public webhook, an email, a form), an attacker controls data that the code processes, and with `eval`, a shell call or a vulnerable library, controls the code itself. Block command nodes, keep code nodes off untrusted input, review them like application code, and run the server with no more access than it needs.
</details>

<details><summary><b>Q2. What is "account impersonation" in low-code platforms?</b></summary>

A flow or app runs with the maker's own saved connection, so every user who triggers it acts with the maker's rights, and logs show the maker, not the user (OWASP Citizen Development Top 10, CD-SEC-02). Fix it with service identities scoped to the flow's job, or with connections that run as the calling user, and never share a flow that runs on a personal login.
</details>

<details><summary><b>Q3. How do you stop data leaving through connectors when network DLP cannot see it?</b></summary>

Classify connectors inside the platform. In Microsoft Power Platform, data policies put each connector into Business, Non-business or Blocked, and a flow cannot combine Business and Non-business connectors. Add an allowlist for HTTP and mail destinations, block generic HTTP connectors where you can, and lint flows before publishing so that a path from business data to an external write is caught.
</details>

<details><summary><b>Q4. A team wants an agent in their workflow tool that reads customer emails and replies automatically. What do you require?</b></summary>

A service identity with read access to the inbox and the customer record only; read-only tools for the agent; replies drafted and sent by a person, or sent automatically only from fixed templates to the original sender; no HTTP tool; an egress allowlist; run history with redaction shipped to the SIEM; an owner team; and a red-team test with an injected email before go-live (see [permissions](../permissions/) and [monitoring](../monitoring-and-response/)).
</details>

<details><summary><b>Q5. How would you find all the citizen-built agents in a company?</b></summary>

Use the platforms' admin inventories (every environment, flow, app, agent, connector and owner), the identity provider (OAuth app consents and service principals created by makers), egress logs for traffic to automation SaaS, and expense reports for paid tiers. Then give every item an owner team and a risk rating, and set a publishing gate for new ones.
</details>

<details><summary><b>Q6. Explain the risk to a business manager in one minute.</b></summary>

"These tools are great: your team built in a day what IT would take a month to build. But each flow is software that holds the keys to our mailboxes, files and CRM, and some are reachable from the internet. We will not slow you down: you keep building, and a check runs automatically before a flow goes live. It blocks only the dangerous patterns, like an open web link that can run code or customer data going to a personal mailbox."
</details>

---

## 8. Checklist (definition of done)

- [ ] I can name the eight failure patterns and the lab rule for each.
- [ ] `python -m pytest 05-agent-security/low-code-agent-builders` passes.
- [ ] I compared the vulnerable and hardened invoice flows field by field.
- [ ] I did the five "break it yourself" exercises, including the approval-path rule.
- [ ] Journal entry: the platform guardrails (G2) I would set first in a company that uses one of these tools, and who owns them.

## 9. References

- OWASP Citizen Development Top 10 (formerly the Low-Code/No-Code Top 10; risks CD-SEC-01 Blind Trust to CD-SEC-10 Security Logging and Monitoring Failures; incubator project): https://owasp.org/www-project-citizen-development-top10-security-risks/
- OWASP Top 10 for Agentic Applications for 2026 (ASI01 to ASI10, Dec 2025): https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- MITRE ATLAS 2026.12: https://atlas.mitre.org/techniques/AML.T0132, https://atlas.mitre.org/studies/AML.CS0037, https://atlas.mitre.org/studies/AML.CS0070
- n8n documentation: Webhook node (authentication options, IP allowlist) https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.webhook/ · Code node https://docs.n8n.io/code/code-node/ · Blocking nodes (`NODES_EXCLUDE`) https://docs.n8n.io/hosting/securing/blocking-nodes/
- Microsoft Learn: Data policies for Power Platform https://learn.microsoft.com/en-us/power-platform/admin/wp-data-loss-prevention · Manage data policies (Business, Non-business, Blocked) https://learn.microsoft.com/en-us/power-platform/admin/prevent-data-loss · Configure user authentication in Copilot Studio https://learn.microsoft.com/en-us/microsoft-copilot-studio/configuration-end-user-authentication
- In this repo: [agent identity](../agent-identity/) · [permissions](../permissions/) · [monitoring and response](../monitoring-and-response/) · [the lethal trifecta](../README.md#break-the-lethal-trifecta) · [agent threat matrix cheat sheet](../../cheat-sheets/04-agent-threat-matrix.md)

---

[Back to Module 05](../README.md) · Previous: [Monitoring and response](../monitoring-and-response/) · Next: [Mini-project](../mini-project/)
