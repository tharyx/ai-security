# 07. Defender XDR settings: notifications, endpoint rules, alert tuning and cases

> **Module:** 07 · EDR / XDR / MDR · **Week:** 11 · **Time:** ~4 hours
> **You will:** set up incident, action and threat analytics email notifications; review the Defender for Endpoint advanced features and rules settings that change risk (indicators, ASR rule modes, device groups and RBAC, custom data collection); tune alerts without hiding attacks; and manage incidents and cases (assign, tag, classify, resolve). Work three more incident sources: Purview insider risk and DLP alerts, Defender for Cloud workload protection alerts, and threat analytics reports. Then audit a whole settings export offline, the way you would check a change an AI skill or a Terraform/Intune pipeline proposes.
> **Certification map:** SC-200 (study guide checked 2026-12-30, skills "as of January 19, 2027"): *Configure automation for Microsoft Defender XDR and Microsoft Sentinel* (email notifications; alerts including tuning, suppression and correlation; MDE advanced features; rules settings; custom data collection; ASR policies; device groups, permissions and automation levels) and *Respond to alerts and incidents in Microsoft Defender XDR* ("Manage security incidents by using case management"; threats identified by Microsoft Purview; alerts from Defender for Cloud workload protections), and *Detect threats by using Microsoft Defender XDR* ("Interpret Threat intelligence"). Also CySA+ CS0-004 domain 1 (security operations).
> **Lab:** [`lab/defender_settings_audit.py`](lab/defender_settings_audit.py) with a vulnerable and a hardened JSON fixture.

---

## In one minute

- Defender XDR settings are spread over two menus: **Settings > Microsoft Defender XDR** (email notifications, alert tuning, tenant-wide features) and **Settings > Endpoints** (advanced features, rules such as indicators and custom data collection, device groups and roles). ASR rules come from **endpoint security policies** (Intune or the Defender portal).
- A small setting can switch a control off in silence: an **Allow** indicator beats a Block for the same domain, an alert tuning rule with a `*` condition resolves real attacks, a device group with **No automated response** keeps attack disruption from containing those devices automatically, and a notification rule that only mails *Low* means nobody is woken for *High*.
- Microsoft now recommends **incident cases** on the **Cases** page for managing incidents (the legacy incidents page calls them preview). The analyst work is the same: assign, set severity and status, tag, classify, write a resolution note.
- If an AI skill or a pipeline changes these settings for you, review the **diff of findings**, not the diff of JSON. The lab does exactly that.

---

## 1. Why it matters in a SOC / cloud-security job

You will rarely build a Defender tenant from scratch. You will **inherit** one, or an AI assistant, an Intune/Terraform pipeline or a colleague will **propose a change** ("add an allow indicator so the user can reach the update site", "tune the noisy phishing alert"). Your job is to say yes or no in minutes, and to explain why.

- Settings decide **who hears about an incident** (email notifications), **what is blocked** (indicators, ASR), **what is hidden** (alert tuning), **what automation may do** (device group remediation levels) and **who may see which devices** (device groups and RBAC).
- SC-200 asks you to *configure* these, not just to know they exist.
- Auditors and incident reviews ask "who turned this off, when, and who approved it?". The resolution note and classification you write on each incident become the metrics in [08 · 05 Reporting and metrics](../08-vulnerability-management/05-reporting-metrics-and-post-incident-review.md).

---

## 2. Understand it

Facts below were read on Microsoft Learn on 2026-12-30 (pages updated between 2026-11-01 and 2026-12-14). Menu names and preview labels change: open the page in the References before you change a production tenant. All tenants, users, hosts and IPs here are FAKE.

### 2.1 Where the settings live

| What | Where in the Defender portal | Who can change it |
|---|---|---|
| Email notifications: **Incidents**, **Actions**, **Threat analytics** tabs | Settings > Microsoft Defender XDR > Email notifications | **Manage security settings** permission (with basic permissions: Security Administrator or higher) |
| Alert tuning (formerly alert suppression) | Settings > Microsoft Defender XDR > Alert tuning | Rules only cover the service sources you have permissions for |
| Endpoint advanced features (tamper protection, EDR in block mode, live response, custom network indicators, ...) | Settings > Endpoints > Advanced features | Security settings admins |
| Indicators (file, IP, URL/domain, certificate) | Settings > Endpoints > Indicators (under Rules) | |
| Custom data collection rules | Settings > Endpoints > Rules > Custom Data Collection | Needs MDE Plan 2 and a connected Sentinel workspace |
| Device groups (remediation level, matching rule, user access, rank) | Settings > Endpoints > Permissions > Device groups | Up to 2,000 groups per tenant |
| ASR rules and exclusions | Endpoint security policies (Intune, or the Defender portal's Windows policies tab), Group Policy, PowerShell | Policy owners |
| Incidents and cases | Investigation & response > Incidents & alerts > Incidents; **Cases** | Security Data Read (view), Security Data Manage (manage) |

> **DBA view.** This table is your `DBA_SYS_PRIVS` plus `init.ora` for the security product. A single parameter (`audit_trail=NONE`) can switch off a control nobody will notice until the incident. Treat every row as change-controlled configuration.

### 2.2 Email notifications: incidents, actions and threat analytics

There are three tabs on the same **Email notifications** page, and SC-200 names all three.

**Incidents tab: "Add incident notification rule".** Steps: Basics (name, description) → Notification settings → Recipients → Review rule → Create rule. Settings you choose:

- **Alert severity** that triggers a mail (for example High and Medium).
- **Alert sources** and, more finely, **detection sources**, with a severity per source (for example Medium and High from EDR, every severity from Defender Experts).
- **Device group scope**: all device groups, or a list. With RBAC you can only create, edit, delete and receive rules for device groups you are allowed to manage.
- **Send only one notification per incident** (otherwise updates send more mails).
- **Include organization name** and **include tenant-specific portal link** (useful when one team watches several tenants).
- **Send test email** on the Recipients page. Use it: it proves the mail is not filtered as spam.

**Actions tab** (response actions). Choose **action source** (manual, automated, or both; automated covers automatic attack disruption and AIR), the **actions** (the list depends on the workloads you have), the **device groups scope**, and the **action status** (completed, failed). Microsoft notes this tab does not yet cover custom detections that contain response actions.

**Threat analytics tab: "+ Create a notification rule".** Mails when threat analytics reports are published or updated. You can pick all reports, or reports of a type or with a tag (for example a ransomware tag). The rule name and description accept English letters and numbers only (no spaces or dashes).

Two warnings from the pages:

- Deleting a notification rule is **permanent**.
- Deleting a **device group** removes it from every notification rule that used it, and deletes a rule whose only scope was that group. A clean-up of device groups can silently end your night-shift notifications.

**What good looks like:** one rule for High (and usually Medium) incidents to an **internal distribution list** that the on-call phone also reads; one Actions rule for **Failed** actions (a failed isolation looks like a contained host if nobody is told); one threat analytics rule for the tags that matter to you. Not to personal mailboxes and not to an outside provider's inbox: incident mails carry incident names, severities, users and hosts. Give an MDR provider its own portal access instead ([06 MDR](06-mdr-managed-detection-and-response.md)). Sentinel notifications are a different mechanism (automation rules and playbooks, [06 · 03 §2.6](../06-siem-sentinel-splunk/03-microsoft-sentinel.md#26-incidents-workbooks-playbooks)).

### 2.3 Endpoint advanced features that change risk

Settings > Endpoints > Advanced features is a page of On/Off switches. The ones a reviewer should check first:

| Feature | Risk if wrong | Safe default for most tenants |
|---|---|---|
| **Tamper protection** | Off: an attacker with admin rights can switch Defender Antivirus settings off | On |
| **EDR in block mode** | Off: post-breach detections are not blocked when Defender Antivirus runs in passive mode (another AV is primary) | On |
| **Live response** / **for servers** | Powerful remote shell; needs RBAC to limit advanced commands ([03 §2.6.5](03-response-actions-and-products.md#26-microsoft-defender-xdr-depth-sc-200)) | On, with tight roles |
| **Allow unsigned script execution in live response** | On: any script can run as SYSTEM | Off; sign your scripts |
| **Custom network indicators** | Off: your IP/URL/domain indicators are not enforced | On, if you use network indicators |
| **Allow or block file** | Needed before you can block a file from its page (needs Defender Antivirus active and cloud protection) | On |
| **Restrict correlation to within scoped device groups** | On: an attack across groups becomes several incidents; Microsoft does not recommend it unless a local SOC needs it. Affects future correlation only | Off |
| **Automatically resolve alerts** | Resolves alerts where no threat was found or the threat was remediated; does not overwrite an analyst's manual status | Your choice: know it is on |
| **Device discovery**, **Microsoft Intune connection**, **Defender for Cloud Apps** | Integrations that share device data; check licences and data location | As designed |

> **DBA view.** Advanced features are like `ALTER SYSTEM SET ... SCOPE=BOTH`: tenant-wide, instant, and easy to forget. Keep a dated record of who changed which switch.

### 2.4 Rules settings: indicators (your own threat intelligence)

An **indicator** tells Defender for Endpoint what to do when it sees a file hash, an IP, a URL/domain or a certificate.

| Type | Actions available |
|---|---|
| File | Allow, Audit, Warn, Block execution, Block and remediate |
| IP address | Allow, Audit, Warn, Block execution |
| URL / domain | Allow, Audit, Warn, Block execution |
| Certificate | Allow, Block and remediate |

Rules to remember:

- Each indicator has an **expiration** and a **scope** (device groups). A domain indicator also matches subdomains. Only **external** IPs can be indicators, single addresses only (no CIDR ranges).
- **Conflict order for IP/URL/domain indicators is Allow > Warn > Block.** If someone adds an *Allow* for a domain that already has a *Block*, the domain is allowed. Certificate indicators use a separate order.
- Network indicators in non-Microsoft browsers and other processes need **network protection in block mode** and the **Custom network indicators** feature on. Microsoft browsers use SmartScreen.
- Limit: **15,000 indicators per tenant**, and increases are not supported. Keep bulk threat-intel feeds in Sentinel TI, not here.
- Policy changes can take **up to 48 hours** to apply on devices (usually under two hours). Do not tell a user "it is blocked now" five minutes after you added it.
- Microsoft advises against blocking applications by hash (every version has a new hash); use App Control for Business or AppLocker for that.
- Older names: *alert only* became **Audit**, *alert and block* became **Block and remediate**.

**Common mistake:** an "allow" added during an incident to unblock one user, with no expiry and scope **All devices**. Six months later the same domain hosts a phishing kit, and your block indicator does nothing because Allow wins.

### 2.5 Alert tuning (formerly alert suppression)

Alert tuning rules act on alerts that match their conditions. Custom rules can:

- **Hide alert**: suppress it and prevent incident creation. Hidden alerts stay in the `AlertInfo` and `AlertEvidence` tables. Only for Defender for Endpoint alerts.
- **Resolve alert**: create the alert and its incident as resolved.
- **Set as behavior**: turn the signal into a behavior (no alert, no incident; data stays in `BehaviorInfo` and `BehaviorEntities`). Not for Defender for Cloud or Defender for Office 365 alerts.

Conditions use evidence types (file, process, scheduled task, AMSI script, WMI event, ...), up to **200 conditions per rule**, combined with AND/OR. Only `*` is a wildcard, as `prefix*` or `*suffix`, and wildcard matching is **case-sensitive**; **Contains** is case-insensitive. Fields such as account name, IP and file hash do not take wildcards (use CIDR for IP ranges).

Traps the page spells out:

- When you select a **whole service source**, the rule also applies to **custom detections** from that source. Choose detection sources when you can.
- A rule created from an alert "for this alert type only" does not tune every alert with the same title. Use an **Alert title** condition on the Alert tuning page for that.
- **Built-in** tuning rules exist. They do not apply to alerts from custom detection rules or custom TI. If you use the Security Copilot phishing triage agent, Microsoft says to disable the built-in "Auto-Resolve - Email reported by user as malware or phish" rule and any custom rule that suppresses those alerts, because the agent does not classify suppressed alerts.

Microsoft's own caution: use tuning only for known internal business applications or security tests that trigger expected activity. Write the reason, a ticket number and a review date in the comment.

> **DBA view.** A tuning rule is a `WHERE` clause on your alert stream. `WHERE title LIKE '%'` deletes everything. Review it like a `DELETE` with no predicate.

Correlation (how alerts join into incidents) is automatic in Defender XDR. You influence it through *Restrict correlation to within scoped device groups* (2.3) and by merging incidents or cases by hand. More tuning patterns: [06 · Real-world pitfalls](../06-siem-sentinel-splunk/06-real-world-pitfalls.md).

### 2.6 ASR rule modes as values, and who wins a conflict

Lesson 03 covers the ASR rollout (audit → exclusions → block) in [§2.6.3](03-response-actions-and-products.md#26-microsoft-defender-xdr-depth-sc-200). What you also need when you read a policy, an Intune export or a Terraform plan is the **numeric modes**:

| Value | Mode | PowerShell name |
|---|---|---|
| 0 | Off | `Disabled` |
| 1 | Block | `Enabled` |
| 2 | Audit | `AuditMode` / `Audit` |
| 5 | Not configured | `NotConfigured` |
| 6 | Warn | `Warn` |

- Two rules **do not support Warn**: *Block credential stealing from the Windows local security authority subsystem* and *Block Office applications from injecting code into other processes*. A policy that sets 6 on them is a mistake.
- The three **standard protection** rules (vulnerable signed drivers, LSASS credential stealing, WMI event subscription persistence) can usually go to Block or Warn without long testing.
- **Who wins:** local `Set-MpPreference` has the lowest precedence. Group Policy beats MDM by default, unless the `MDMWinsOverGP` policy (Policy CSP only) is set to 1. Intune or Configuration Manager settings overwrite conflicting PowerShell settings at startup. So "I fixed it with PowerShell on the server" lasts until the next reboot.
- `Set-MpPreference` **overwrites** the rule list; `Add-MpPreference` adds. A script that uses Set to "add one rule" wipes the others.
- Exclusions: **global** (all rules) or **per-rule**. Prefer one signed file per rule over a folder.

### 2.7 Device groups, RBAC and automation levels

A device group is a matching rule (device name, domain, tags, OS) plus a **remediation level** plus the **Microsoft Entra user groups** that may see it.

- Current remediation level names on Learn: **No automated response**, **Semi - Approval required for all folders**, **Semi - Approval required for non-temporary folders**, **Semi - Approval required for system folders**, **Full remediation**. Older pages and lesson 03 use the earlier names ("Full - remediate threats automatically", "core folders"); same idea, check the names your portal shows.
- A device matching several groups joins only the **highest-ranked** one (rank 1 is highest). Devices matching nothing go to **Ungrouped devices (default)**, which you cannot delete or re-rank, but you can set its remediation level and user access.
- **A device group with no Entra user groups assigned is accessible to all users** with portal access. Scoping only works if you assign groups (and those groups have RBAC roles).
- Changes can take minutes to several hours to propagate.
- *No automated response* also stops attack disruption from containing those devices automatically ([03 §2.6.2](03-response-actions-and-products.md#26-microsoft-defender-xdr-depth-sc-200)). For fragile servers, prefer a **Semi** level.

> **DBA view.** Device groups are **Virtual Private Database (VPD) policies** on the device table: the same queue, different rows for different analysts. Forget the policy and everyone sees everything.

### 2.8 Custom data collection rules

Default MDE telemetry is filtered. **Custom data collection** lets you collect extra endpoint events with your own filters and send them to **Microsoft Sentinel**. Facts from the Learn pages (updated 2026-11-01; neither page labels the feature as preview, but check before an exam):

- **Needs:** Defender for Endpoint **Plan 2**, a **connected Sentinel workspace** (one workspace per tenant for this feature, and you must select it when you create rules), and **dynamic tags** from Asset Rule Management that have run at least once. **Manual (static) tags are not supported.**
- **OS:** Windows 10 and 11 (client version 10.8805 or later; Windows 10 needs ESU), Windows Server 2019 and later.
- **Tables:** `DeviceCustomProcessEvents`, `DeviceCustomImageLoadEvents`, `DeviceCustomFileEvents`, `DeviceCustomNetworkEvents`, `DeviceCustomScriptEvents`.
- **Limits:** up to **75,000 events per rule per device in a rolling 24 hours**; at the cap that rule stops on that device until the window resets. Deployment takes about 20 minutes to 1 hour.
- **Cost:** the feature is in Plan 2, but you pay **Sentinel ingestion**.
- **Steps:** Settings > Endpoints > Rules > Custom Data Collection → select the Sentinel workspace → Create rule (name, table, actions, conditions) → scope (all devices or dynamic tags) → Submit. Pilot on 5 to 10 devices for 24 to 48 hours first.

Check that it works with the query from the Learn page (FAKE device ID):

```kusto
search in (DeviceCustomFileEvents, DeviceCustomScriptEvents, DeviceCustomNetworkEvents, DeviceCustomProcessEvents, DeviceCustomImageLoadEvents) "dev-0000-lab"
| where DeviceId == "dev-0000-lab"
| summarize EventCount = count() by RuleName, RuleLastModificationTime, $table
| order by RuleLastModificationTime desc
```

**Common mistake:** a "collect everything" rule (`RemotePort not equals 0`) on all devices. It is how the Learn page shows a **test** rule, for a small pilot group. On all devices it is a cost spike, and the 75,000 cap means you still lose the events you wanted.

### 2.9 Incident handling and case management

**Legacy incident page (still available).** In **Manage incident** you:

- **Assign** one user or group (new incidents have no owner; assigning the incident also assigns its alerts).
- Set **severity**: high, medium, low, informational (it starts as the highest alert severity).
- Add **tags**: custom tags (white) and system tags (attack type, automatic actions such as AIR and attack disruption, Defender Experts, critical assets).
- Move **status** from **Active** to **In progress** to **Resolved**; resolving asks for a **resolution note** and resolves the linked active alerts.
- Set **classification**: **True positive** (with a threat type), **Informational, expected activity** (security tests, red team, expected behaviour of trusted apps and users), **False positive**, or leave **Not set** (the default). Classification is used to tune detection over time.
- Add **comments** (up to 30,000 characters each), rename the incident (a later merge overwrites a custom name), and **export to PDF**.

**Case management (the recommended experience).** The **Cases** page holds two case types:

- **Incident cases**: built from correlated incidents. Microsoft calls them the recommended way to manage incidents; the legacy incidents page (updated 2026-12-05) still labels them **preview**. Status, tags, classification, determination and closing notes sync to the related incident, and resolving the case resolves its active alerts.
- **Generic cases**: created by hand for other SecOps work (a hunt, a vulnerability follow-up, an audit request) and linked to incidents or indicators.

Cases add **tasks** (owner, due date, priority, closing notes), **comments and attachments**, **activity history**, **custom fields and SLA policies** from **case templates**, and a `SecurityCaseEvent` table in Log Analytics for audit and reporting. Requirements: the tenant must be onboarded to the Defender portal (cases are not in the Sentinel Azure-portal experience). Incident cases use the incident permissions (**Security Data Read** to view, **Security Data Manage** to manage). Generic cases map to Defender unified RBAC or Sentinel roles (Reader to view, Responder to create and manage, Contributor to configure templates and SLA policies). Existing incident email notification rules also fire on incident case updates.

Incident cases can also run **agentic playbooks** and track agent sessions in the case (only for customers with access to a named Microsoft programme; check the page). If an agent writes notes into a case, they are AI output: read them before you resolve. The Defender **analyst notes** feature (needs Security Copilot) marks generated notes as AI-generated until a person edits them.

Good case notes habits (fact, inference, decision; blameless; defanged indicators) are in [12 · 02 Incident reports and case notes](../12-soft-skills/02-incident-reports-and-case-notes.md).

### 2.10 Reviewing a change someone else (or an AI) made

If a skill, agent or pipeline manages these settings for you (Intune or Terraform for ASR policies, a bot that adds indicators, an AI triage skill that "tunes the noise"), you still approve the result. A quick review that works by hand or with the lab:

1. **Get both states.** Export or screenshot before and after (portal, API, Intune or Terraform plan).
2. **Diff the risk, not the text.** For each change ask: does it **allow** something (allow indicator, exclusion, tuning rule), **switch off** something (tamper protection, EDR block mode, ASR to Off/Audit), **widen** something (scope All devices, service source "all", group with no user groups), or **stop someone hearing** about something (notification rule removed or narrowed)?
3. **Check the evidence for the change.** "User cannot reach the update site" is a reason to investigate the domain, not to allow it tenant-wide.
4. **Add an expiry and an owner** to every exception.
5. **Re-check after propagation** (indicators can take up to 48 hours; device group changes up to several hours).

The lab's `new_findings(before, after)` does steps 1 and 2 for you.

### 2.11 Purview insider risk and DLP alerts as incident sources

SC-200 skill: "Investigate and remediate threats or compromised entities identified by Microsoft Purview". Checked on Microsoft Learn on 2026-12-30 (insider risk page updated 2026-12-05, labelled as containing prerelease information; DLP page updated 2026-12-08). Purview Audit is covered in [05 §2.6](05-xdr-cross-domain-correlation.md#26-responding-across-defender-xdr-workloads-sc-200).

**Why the SOC cares.** Not every incident starts with malware. A leaver copying a customer list to personal cloud storage, a compromised account mass-downloading SharePoint files, or a sensitive file mailed outside are **data** incidents. Purview **Data Loss Prevention (DLP)** and **Insider Risk Management (IRM)** see them; Defender XDR can put their alerts in the same incident as the sign-in and endpoint alerts for that user.

| | **DLP alerts** | **Insider risk (IRM) alerts** |
|---|---|---|
| What triggers them | A DLP policy match (sensitive info types, labels) in Exchange, SharePoint, OneDrive, Teams, devices | IRM policies that score a user's risky activity over time (for example data theft by a departing user) |
| Turn on | **Alerts on in each DLP policy** (Purview portal). Then check the built-in alert tuning rule below | **Data sharing** in IRM settings, including **Share user risk details with other security solutions** |
| Service source filter | **Microsoft Data Loss Prevention** (Service/detection sources) | **Microsoft Purview Insider Risk Management** |
| Licence (from the pages) | Office 365 / Microsoft 365 E5/A5, or the E5/A5 Compliance or Information Protection and Governance add-ons | An IRM-capable Microsoft 365 subscription plus Defender XDR access |
| Who can see them | Purview roles, not Defender unified RBAC: *Manage Alerts* / *View-Only Manage Alerts* (DLP + security alerts), *Information Protection Analyst*, *DLP Compliance Management* (DLP only). Administrative-unit limits carry over | Defender: Security Operator or Security Reader, **and** an IRM role group (Insider Risk Management, ... Analysts, ... Investigators) |
| Hunting | `CloudAppEvents` (Purview DLP audit data; you need access to it), built-in **Go hunt** queries (preview) | `AlertInfo`, `AlertEvidence`, `DataSecurityBehaviors`, `DataSecurityEvents` (needs IRM Analyst or Investigator) |
| Sync | Incident and alert work in the Defender portal | Status, severity and classification sync both ways within **30 minutes**. Defender *Resolved* maps to IRM *Confirmed* (true positive) or *Dismissed* (benign or false positive) |

**The trap from October 2026.** Microsoft's DLP page says a **built-in alert tuning rule for DLP signals** took effect in early October 2026: DLP signals become **behaviors**, not alerts, so they **do not appear in the incident queue**. They stay in `BehaviorInfo` and `BehaviorEntities`. If your SOC expects DLP incidents, disable that rule in Settings > Microsoft Defender XDR > Alert tuning (see 2.5), or hunt the behaviors. "No DLP incidents this month" may mean the tuning rule, not good behaviour.

**Investigating a DLP alert.** Incidents > filter **Service/detection sources = Microsoft Data Loss Prevention** (also by policy, user, device) → open the alert → **Alert story** (policy, sensitive info types, related events) → **Sensitive info types** and **Source** tabs (only with the content-viewer permissions) → remediate in place: for SharePoint/OneDrive files apply a retention or sensitivity label, **unshare**, delete; for email, download the message; act on the **user card** (disable, revoke sessions) or the **device card**. Then correlate:

```kusto
// What else did this user do around the DLP alert? (FAKE user and time)
let u = "alice@contoso.example";
let t = datetime(2026-12-18T10:00:00Z);
CloudAppEvents
| where Timestamp between ((t - 2h) .. (t + 2h))
| where AccountDisplayName =~ "alice" or tostring(RawEventData.UserId) =~ u
| summarize Actions = count(), Files = make_set(tostring(RawEventData.ObjectId), 20) by ActionType, Application
| order by Actions desc
```

**Insider risk specifics.** IRM alerts for one user are **correlated into one incident** with that user's other alerts; the **user entity page** shows the insider risk level and activity summary. Not yet in the integration (per the page): exfiltration through email events, risky AI usage events, third-party cloud app events, events before the alert, and admin exclusions. **Sentinel impact:** IRM incidents in Defender currently contain **no alerts**, so Sentinel automation on those incidents can fail; Microsoft recommends the **Microsoft Purview Insider Risk Management** Sentinel data connector for IRM alerts in Sentinel.

**Privacy and fairness.** Insider risk data is about **employees**. IRM has privacy settings that can show pseudonymised user names (check the Purview IRM settings page), investigations usually involve HR and legal, and access is deliberately split (Defender role **plus** IRM role group). An analyst who is not in an IRM role group should not get the details by other means. Write facts in the case, not judgements about the person.

**Attacker angle.** An external attacker with a stolen account looks like an insider to DLP: bulk downloads, sharing links to unknown addresses. Check the sign-in (new device, new country, risky sign-in) before you treat it as an employee problem.

### 2.12 Defender for Cloud plans and the alerts they raise

SC-200 skill: "Investigate and remediate alerts and incidents identified by Microsoft Defender for Cloud workload protections". Checked on Microsoft Learn on 2026-12-30 (integration page updated 2026-12-08; overview page 2026-08-10; alerts reference 2026-06-16).

**Plans decide alerts.** Defender for Cloud's free **Foundational CSPM** gives recommendations and secure score, not threat alerts. **Threat alerts come from the workload protection (CWPP) plans you switch on**, per subscription and resource type:

| Plan | Protects | Alert family in the reference (examples of what it looks for) |
|---|---|---|
| **Defender for Servers** (Plan 1 / Plan 2) | Windows and Linux machines in Azure, AWS, GCP, on-premises; uses Defender for Endpoint | Alerts for Windows machines, Linux machines, Azure VM extensions; **DNS** alerts come with Servers **Plan 2** for new subscriptions (standalone Defender for DNS only for older subscriptions) |
| **Defender for Containers** | Kubernetes clusters and nodes | Alerts for containers / Kubernetes clusters (suspicious pods, exposed dashboards, crypto-mining) |
| **Defender for Storage** | Storage accounts | Malware uploads (malware scanning), unusual access, SAS token misuse, possible data exfiltration |
| **Defender for Databases** | Azure SQL, SQL servers on machines, open-source relational databases, Cosmos DB | SQL injection, brute force, unusual location or app access |
| **Defender for App Service** | App Service web apps | Attacks on web apps (for example scanners, web shell behaviour, dangling DNS) |
| **Defender for Key Vault** | Key vaults | Unusual or suspicious access to secrets, keys, certificates |
| **Defender for Resource Manager** | Azure control plane | Suspicious management operations (for example an attack toolkit run against your subscription, or privilege-related operations from an unusual caller) |
| **Defender for APIs** | APIs published in API Management | API-specific threats |
| **AI services (AI threat protection)** | Generative AI applications | Alerts for AI workloads (for example jailbreak or sensitive-data exposure attempts) |
| (no plan) | Azure network layer, Azure DDoS Protection | Separate alert pages in the same reference |

Exact alert names are on each page of the alerts reference; read the page for the plans your organization runs, and its **Deprecated security alerts** page before you write a rule on an alert name. The reference's own tactic table still follows ATT&CK **v9** and uses names such as Defense Evasion, so its tactic labels will not match current ATT&CK (lesson [05 · 03](../05-soc-fundamentals/03-frameworks-attack-killchain-pyramid.md)).

**How the alerts flow.**

- **Into Defender XDR:** all Defender for Cloud alerts and incidents (multicloud too) appear in the Defender portal alert and incident queues, correlated with endpoint, identity and email alerts; the cloud resource appears in the **Assets** tab and in the attack story. **Informational** Defender for Cloud alerts are **not** sent. Alert status **syncs both ways**; but a **Defender for Endpoint** alert on a cloud VM shows in both places and its status does **not** sync. You need a Defender unified RBAC role for Defender for Cloud, or Global/Security Administrator. Access is tenant-wide: filter by **alert subscription ID** to work on one subscription.
- **Hunting:** `CloudAuditEvents` (ARM and Kubernetes control-plane events), `CloudProcessEvents` (processes in cloud workloads), `CloudStorageAggregatedEvents` (storage activity), plus `AlertInfo` / `AlertEvidence`.
- **Into Sentinel:** if you use the Defender XDR incident connector, use the **Tenant-based Microsoft Defender for Cloud** connector, **disconnect** the subscription-based (legacy) connector, and **turn off** analytics rules that create incidents from Defender for Cloud alerts; otherwise you get **duplicate** alerts and incidents.

**Investigate one.** Open the alert → affected resource and subscription → the MITRE tactic and the evidence → was the plan's prerequisite in place (agent, sensor, malware scanning)? → pivot: who touched the resource (`AzureActivity` / `CloudAuditEvents`), what ran on it (`DeviceProcessEvents` or `CloudProcessEvents`), which identity (`SigninLogs`, service principal sign-ins) → contain (isolate the VM via MDE, rotate keys or SAS, block the IP in NSG, remove the role assignment) → remediate the recommendation that allowed it.

```kusto
// Defender for Cloud alerts in the unified queue, last 7 days, by type (advanced hunting)
AlertInfo
| where Timestamp > ago(7d) and ServiceSource == "Microsoft Defender for Cloud"
| summarize Alerts = count() by Title, Severity
| order by Alerts desc
```

Check the exact `ServiceSource` value in your tenant first (`AlertInfo | distinct ServiceSource`). A loose filter such as `has "Defender for Cloud"` can also catch **Defender for Cloud Apps**, and an AI-written query with the wrong exact string returns "no Defender for Cloud alerts" ([06 · 08](../06-siem-sentinel-splunk/08-sentinel-tables-and-checking-ai-written-kql.md)).

**Common mistakes.** Thinking "Defender for Cloud is on" means alerts (only enabled CWPP plans alert); a plan on in production but off in the subscription the attacker used; Storage plan without malware scanning; double incidents in Sentinel from both connectors; closing the MDE alert in Defender for Cloud and expecting XDR to follow.

### 2.13 Threat analytics reports: reading one like an analyst

SC-200 skill: "Interpret Threat intelligence in Microsoft Defender XDR". Checked on Microsoft Learn on 2026-12-30 (threat analytics page updated 2026-12-06; it contains prerelease information). Email notifications for report updates: [2.2](#22-email-notifications-incidents-actions-and-threat-analytics).

**What it is.** **Threat analytics** is Microsoft's in-product threat intelligence: reports on active threat actors and campaigns, attack techniques, critical vulnerabilities, attack surfaces and prevalent malware, plus curated **OSINT** articles. Each report is joined to **your** data: do we have alerts for it, which assets, are we exposed?

**What a report holds:**

| Section | What you read there | What you do with it |
|---|---|---|
| **Overview** | Aliases, origin, related reports, targets, **MITRE techniques**; charts of related incidents, alerts over time, impacted assets, recommended actions, endpoint exposure | Decide in 2 minutes if it touches you |
| **Analyst report** | Microsoft researchers' write-up: attack chain, techniques, recommendations, **hunting guidance** | Copy the hunting ideas, not only the IOCs |
| **Related incidents** | Incidents and alerts tied to the threat (from MDE, MDI, MDO, Defender for Cloud Apps, Defender for Cloud); assign and manage from here | Make sure each one has an owner |
| **Impacted assets** | Devices, users, mailboxes, apps, cloud resources with active or resolved alerts | Scope the response |
| **Endpoints exposure** | **Exposure level** from vulnerabilities and misconfigurations the threat uses; security update status (from Defender Vulnerability Management) | Send to the patching team with the device list |
| **Recommended actions** | Secure Score-tracked mitigations (for example cloud-delivered protection, PUA protection, real-time protection) and their status | Raise the ones that are off; the analyst report has more that Secure Score does not track |
| **Indicators** (preview) | IOCs kept up to date, including expired ones; **verified tenants only** | Hunt back in time; feed your own indicators carefully (Allow wins over Block: 2.4) |

**Access.** A licence for at least one Defender product (Defender for Endpoint **P1 alone does not** give threat analytics); **Security data basics (read)** for reports, incidents and assets; **Vulnerability management (read)** and **Exposure Management (read)** for exposure and recommended actions. You see all reports, but only the incidents and assets of products you have. Sentinel-only customers see some sections only.

**Analyst workflow (ours, built on the page):**

1. Triage the threat analytics dashboard daily (or from the notification rule): sort by **related incidents** and **exposure**, not by how famous the actor is.
2. Open the report: does **Related incidents** show active incidents? Own them first.
3. **Impacted assets** and **Endpoints exposure**: list the devices and users; are the vulnerable devices internet-facing or high value?
4. Run the **analyst report's hunting guidance** in advanced hunting over your full retention, not only the indicators.
5. **Recommended actions**: open a change for each mitigation that is off, with the report as the reason.
6. Link your own **custom detection rules** to the report so their incidents show under Related incidents.
7. Write the result as a short intel note: relevant yes/no, evidence, exposure, actions, owner. "We read it" is not a result.

```kusto
// After reading a report: did any device run the techniques it lists? (FAKE indicators, 30 days)
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in ("203.0.113.66", "198.51.100.23") or RemoteUrl has "updates-check.example"
| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Hits = count() by DeviceName, InitiatingProcessFileName
```

**Common mistakes.** Treating a report as news; blocking only the listed IOCs (they change; the techniques do not); ignoring the exposure tab because "patching is another team"; an AI summary of the report replacing your own check of Related incidents and Impacted assets.

---

## 3. From DBA to security

> **From DBA to security.**
> - **Email notification rules = OEM / Cloud Control incident rules.** Who is paged for which severity and target group. Test the page before you need it.
> - **Indicators = a firewall allow/deny list with precedence.** Like overlapping `GRANT` and `REVOKE`, the order rules decide the result: here Allow wins.
> - **Alert tuning = a `WHERE` clause on the alert stream.** Review it like a `DELETE`.
> - **Device groups + Entra user groups = VPD policies.** No policy, no row filter.
> - **Custom data collection = fine-grained auditing (`DBMS_FGA`).** Precise policies are cheap and useful; "audit everything" fills the tablespace.
> - **Case templates and SLA policies = a service desk workflow.** Status, owner, due date, closing note, audit trail.

---

## 4. Hands-on

### 4.1 Repo lab: audit a settings export

The lab reads a JSON export in **our own teaching format** (Microsoft has no single "export all Defender settings" file). It runs 37 checks grouped as NOTIF, FEAT, IND, TUNE, ASR, DG, CDC and INC, and reports worst first. Checks marked POLICY in the code are our choices, not Microsoft rules.

```bash
.venv/Scripts/python cybersecurity-track/07-edr-xdr-mdr/lab/defender_settings_audit.py        # both fixtures
.venv/Scripts/python cybersecurity-track/07-edr-xdr-mdr/lab/defender_settings_audit.py diff   # review a proposed change
.venv/Scripts/python -m pytest cybersecurity-track/07-edr-xdr-mdr -p no:cacheprovider
```

Real output (start of the vulnerable fixture, and the hardened one):

```text
Defender settings audit: vulnerable fixture
===========================================
critical: 2, high: 18, medium: 13, low: 8
[CRITICAL] FEAT-001  tamper_protection
           Tamper protection is off: an attacker with admin rights can switch Defender Antivirus settings off.
[CRITICAL] TUNE-001  tuning:Stop the noise
           Rule resolves alerts with no real condition (empty or '*').
[HIGH    ] ASR-002   lsass_credential_theft
           Warn mode is set on a rule that does not support Warn.
...
Defender settings audit: hardened fixture
=========================================
No findings.
```

Now the review case. `proposed_change()` is a FAKE pull request an AI triage skill might open "to stop the noise": an allow indicator for a domain that is already blocked, plus a tuning rule. Real output of `diff`:

```text
Findings the proposed change would add
======================================
critical: 1, high: 3, low: 1
[CRITICAL] TUNE-001  tuning:Auto-close repeated phishing alerts
           Rule resolves alerts with no real condition (empty or '*').
[HIGH    ] IND-002   domain:bad-updates.example
           Allow indicator with no expiry (POLICY: every allow expires).
[HIGH    ] IND-006   domain:bad-updates.example
           Conflicting indicators ['allow', 'block_execution']. For IP/URL/domain indicators Allow wins over Warn and Block, so the block does nothing.
[HIGH    ] TUNE-002  tuning:Auto-close repeated phishing alerts
           Resolve action over a whole service source: it also resolves custom detection alerts from that source.
[LOW     ] TUNE-003  tuning:Auto-close repeated phishing alerts
           No comment or review date (POLICY: every tuning rule has an owner reason and a review date).
```

Read it as the approver: the change looks like "two small tidy-ups" in the JSON diff, but it **unblocks a phishing domain** and **auto-resolves every alert** from every source. Reject it, and ask for the evidence behind "the user cannot reach the update site".

Tests: `test_defender_settings_audit.py` (30 tests: the hardened fixture is clean, every check family fires on the vulnerable one, boundaries such as 30 vs 31 days in Audit and 13,499 vs 13,500 indicators, and the change review).

### 4.2 By hand in the portal (trial or lab tenant, read-only first)

If you have a Microsoft 365 E5 or Defender trial tenant (never practise on your employer's tenant without approval):

1. **Notifications.** Settings > Microsoft Defender XDR > Email notifications. List every rule on the three tabs: severity, scope, recipients. Is High covered? Any external recipients? Send a test email.
2. **Advanced features.** Settings > Endpoints > Advanced features. Write down the state of the nine features in 2.3 with the date.
3. **Indicators.** Settings > Endpoints > Indicators. Sort by action. For every **Allow**: expiry, scope, reason. Search for the same value with a Block.
4. **Alert tuning.** Settings > Microsoft Defender XDR > Alert tuning. For each custom rule: service sources, conditions, action, comment. Read the built-in rules too.
5. **Device groups.** Settings > Endpoints > Permissions > Device groups. Rank, remediation level, user groups. Which group holds the domain controllers?
6. **ASR.** In Advanced Hunting: `DeviceEvents | where Timestamp > ago(7d) and ActionType startswith "Asr" | summarize count() by ActionType` and compare Audited vs Blocked counts with the policy.
7. **An incident.** Open a test incident (or create one by hand). Assign it to yourself, add a tag, set In progress, add a comment, resolve it with classification *Informational, expected activity* and a resolution note. Then open the **Cases** page and find the same work as an incident case.
8. Fill a copy of the lab's JSON with what you found and run the auditor on it.
9. **Purview sources.** Settings > Microsoft Defender XDR > Alert tuning: is the built-in DLP rule on (DLP signals as behaviors)? In Incidents, filter Service/detection sources for Microsoft Data Loss Prevention and Microsoft Purview Insider Risk Management. Ask the Purview admin whether IRM data sharing is on. Write down who in the SOC holds an IRM role group.
10. **Defender for Cloud.** In the Azure portal, list which Defender plans are on per subscription. In advanced hunting run `AlertInfo | where Timestamp > ago(30d) | distinct ServiceSource` and then the 2.12 query with the exact value. In Sentinel, check that only the tenant-based Defender for Cloud connector is connected.
11. **Threat analytics.** Open the dashboard, pick the report with the most related incidents, and fill the seven-step workflow from 2.13 as a one-page intel note.

### 4.3 Break it yourself

Edit a copy of `defender_settings_hardened.json` and predict the finding before you run the lab:

1. Change the only incident rule's severities to `["Low"]` (NOTIF-001).
2. Delete the "Finance laptops" device group but keep the allow indicator scoped to it. What does the lab miss? (Hint: indicator scopes are not checked. Add that check and a test.)
3. Set `lsass_credential_theft` to mode 6 (ASR-002) and `wmi_event_persistence` to 2 (ASR-004).
4. Add an alert tuning condition value `"*"` with action `hide` (TUNE-001).
5. Give two device groups the same rank (DG-004). Which group would a domain controller that matches both land in?

---

## 5. Real-world scenarios

**Scenario 1: The silent weekend.** *What happened:* a ransomware incident started on Saturday and was seen on Monday. *Investigate:* the notification rules. The only incident rule was scoped to a device group that was deleted in a clean-up; the rule went with it. *Do:* recreate a rule scoped to all device groups for High, mail the on-call list, send a test email, and add "notification rules still exist" to the monthly settings review.

**Scenario 2: "Just allow it".** *What happened:* a user cannot reach a software update site, and an AI helper proposes an Allow indicator for the domain, scope All devices, no expiry. The domain already has a Block from last month's phishing case. *Investigate:* the domain history, the original incident, the requested URL path. *Do:* reject. Allow beats Block for domains. If the business need is real and the domain is now clean, delete the Block with a note instead, or allow only the exact URL for one device group with an expiry.

**Scenario 3: Custom data collection bill.** *What happened:* Sentinel ingestion doubled in a week. *Investigate:* `Usage | where TimeGenerated > ago(7d) | summarize sum(Quantity) by DataType`; the top table is `DeviceCustomNetworkEvents`. *Do:* find the rule scoped to all devices with an always-true condition, narrow it to a dynamic tag and real conditions, and pilot first next time.

---

## 6. Common mistakes

1. Notification rules to personal or outside mailboxes, or only for Low severity.
2. No Actions rule for **failed** response actions.
3. Allow indicators with no expiry and scope All devices; forgetting that Allow wins.
4. Expecting a new indicator to block within minutes (up to 48 hours).
5. Alert tuning rules with `*` conditions, a whole service source, or no review date.
6. Setting Warn on the two ASR rules that do not support it; "fixing" ASR with `Set-MpPreference` and losing the other rules or losing to Intune at reboot.
7. Device groups with no Entra user groups (everyone sees them), or *No automated response* on servers "to be safe".
8. Custom data collection on manual tags (not supported) or "everything on all devices".
9. Resolving incidents with classification **Not set** and no resolution note. The next report cannot count true and false positives.
10. Accepting an AI- or pipeline-proposed settings change by reading the JSON diff instead of the risk it creates.
11. "No DLP incidents" without checking the built-in DLP alert tuning rule (signals become behaviors) or the DLP policies' alert setting.
12. Expecting Defender for Cloud alerts from Foundational CSPM, or getting duplicate Sentinel incidents from both Defender for Cloud connectors.
13. Reading a threat analytics report for its IOCs only and skipping Related incidents, Impacted assets and Endpoints exposure.

---

## 7. Interview questions

<details><summary><b>Q1. Where do you configure incident email notifications in Defender XDR, and what can you filter on?</b></summary>Settings > Microsoft Defender XDR > Email notifications > Incidents. Filter by alert severity, alert sources and detection sources (with a severity per source) and device group; choose one mail per incident, org name and tenant link; add recipients and send a test email. You need Manage security settings (or Security Administrator with basic permissions).</details>

<details><summary><b>Q2. What are the three notification types SC-200 names?</b></summary>Incidents, response actions (manual and automated, completed or failed) and threat analytics report updates. They are three tabs on the same Email notifications page.</details>

<details><summary><b>Q3. An Allow and a Block indicator exist for the same domain. What happens?</b></summary>For IP, URL and domain indicators the order is Allow, then Warn, then Block, so the domain is allowed. Remove one of them so there is one decision, and give every Allow an expiry and an owner.</details>

<details><summary><b>Q4. What do you need before custom network indicators block in Chrome?</b></summary>Defender Antivirus active with behaviour monitoring and cloud protection, network protection in block mode, and the Custom network indicators feature turned on in Advanced features. Microsoft browsers use SmartScreen instead. FQDN blocking in non-Microsoft browsers also needs QUIC and Encrypted Client Hello turned off.</details>

<details><summary><b>Q5. Alert tuning: hide, resolve or set as behavior. When would you use each?</b></summary>Hide (MDE alerts only) when you never want an incident but want the data kept in AlertInfo/AlertEvidence. Resolve when you want a record of the alert as resolved. Set as behavior when the signal is useful for hunting but should not be an alert. All only for known, documented benign activity with exact conditions.</details>

<details><summary><b>Q6. Give the ASR mode values.</b></summary>0 Off, 1 Block, 2 Audit, 5 Not configured, 6 Warn. Two rules (LSASS credential stealing and Office code injection) do not support Warn.</details>

<details><summary><b>Q7. GPO says Audit, Intune says Block for the same ASR rule. Which applies?</b></summary>Group Policy wins by default, unless MDMWinsOverGP is set to 1 through the Policy CSP. Best answer: do not configure the same rule in both.</details>

<details><summary><b>Q8. What does a device group control?</b></summary>Which devices are in it (name, domain, tag, OS; highest rank wins), the automated remediation level, and which Entra user groups can see its devices and alerts. Without assigned user groups, everyone with portal access can see it.</details>

<details><summary><b>Q9. What is custom data collection and what are its limits?</b></summary>MDE Plan 2 rules that collect extra endpoint events into five DeviceCustom* tables in a connected Sentinel workspace. Targeting by dynamic tags only, 75,000 events per rule per device per rolling 24 hours, deployment up to about an hour, Sentinel ingestion cost.</details>

<details><summary><b>Q10. What classification would you set for a red-team exercise incident?</b></summary>Informational, expected activity, with the activity type for security tests, and a resolution note naming the exercise and its approval.</details>

<details><summary><b>Q11. What is the difference between an incident case and a generic case?</b></summary>An incident case is built from a correlated incident and syncs status, tags, classification and closing notes with it. A generic case is created by hand to track other SecOps work (a hunt, an audit request) and can link incidents and indicators. Both have tasks, comments, attachments, activity history and template-driven custom fields and SLAs.</details>

<details><summary><b>Q12. An AI assistant proposes a settings change. How do you review it?</b></summary>Get before and after, list what the change allows, switches off, widens or silences, check the evidence for each part, require an expiry and owner for exceptions, and re-check after propagation. Approve only what I can explain.</details>

<details><summary><b>Q13. Your SOC sees no DLP incidents in Defender XDR since October 2026. What do you check?</b></summary>The built-in alert tuning rule for DLP signals (it turns them into behaviors, kept in BehaviorInfo/BehaviorEntities), that alerts are turned on in the DLP policies, the licence, the analyst's Purview role (DLP access is Purview RBAC, not Defender unified RBAC) and administrative-unit scope.</details>

<details><summary><b>Q14. What do you need to see insider risk alerts in the Defender portal?</b></summary>Data sharing turned on in Purview Insider Risk Management settings, a Defender role such as Security Operator or Security Reader, and membership of an IRM role group (Insider Risk Management, Analysts or Investigators). Status and classification then sync with Purview within about 30 minutes.</details>

<details><summary><b>Q15. Which Defender for Cloud plan raises an alert about a malicious file uploaded to a storage account, and which about a suspicious pod?</b></summary>Defender for Storage (malware scanning) and Defender for Containers. Foundational CSPM gives recommendations, not threat alerts: alerts come from the workload protection plans enabled on that subscription.</details>

<details><summary><b>Q16. You ingest Defender XDR incidents into Sentinel and also Defender for Cloud alerts. How do you avoid duplicates?</b></summary>Use the tenant-based Defender for Cloud connector, disconnect the subscription-based (legacy) one, and turn off analytics rules that create incidents from Defender for Cloud alerts.</details>

<details><summary><b>Q17. Walk me through a threat analytics report.</b></summary>Overview (actor, targets, techniques, impact charts), Analyst report (attack chain and hunting guidance), Related incidents (own them), Impacted assets (scope), Endpoints exposure (vulnerable devices and update status), Recommended actions (Secure Score mitigations), Indicators (preview, verified tenants). I hunt the techniques, fix exposure and write an intel note with owner and actions.</details>

---

## 8. Checklist

- [ ] I can create incident, action and threat analytics notification rules and explain each setting.
- [ ] I can name the advanced features that change risk and their safe defaults.
- [ ] I know the indicator actions per type, the Allow > Warn > Block order, the 15,000 limit and the 48-hour delay.
- [ ] I can write an alert tuning rule with exact conditions, a reason and a review date.
- [ ] I can read ASR mode values and explain the GPO/MDM/PowerShell precedence.
- [ ] I can design device groups with ranks, remediation levels and user groups.
- [ ] I know the prerequisites, tables and limits of custom data collection.
- [ ] I can assign, tag, classify and resolve an incident, and explain incident vs generic cases.
- [ ] I ran the lab, read the `diff` output, and added one new check with a test.
- [ ] I can bring DLP and insider risk alerts into Defender incidents (settings, roles, tuning rule) and investigate one.
- [ ] I can say which Defender for Cloud plan raises which alert family and how they reach Defender XDR and Sentinel without duplicates.
- [ ] I can read a threat analytics report section by section and turn it into actions.

## 9. References

- SC-200 study guide: https://learn.microsoft.com/credentials/certifications/resources/study-guides/sc-200
- Incident email notifications: https://learn.microsoft.com/defender-xdr/m365d-notifications-incidents
- Response action email notifications: https://learn.microsoft.com/defender-xdr/m365d-response-actions-notifications
- Threat analytics email notifications: https://learn.microsoft.com/defender-xdr/m365d-threat-analytics-notifications
- Advanced features: https://learn.microsoft.com/defender-endpoint/advanced-features
- Indicators overview: https://learn.microsoft.com/defender-endpoint/indicators-overview and IP/URL/domain indicators: https://learn.microsoft.com/defender-endpoint/indicator-ip-domain
- Alert tuning: https://learn.microsoft.com/defender-xdr/alert-tuning
- ASR rules reference: https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference and configuration: https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-configure
- Device groups: https://learn.microsoft.com/defender-endpoint/machine-groups
- Custom data collection: https://learn.microsoft.com/defender-endpoint/custom-data-collection and https://learn.microsoft.com/defender-endpoint/create-custom-data-collection-rules
- Manage incidents (legacy): https://learn.microsoft.com/defender-xdr/manage-incidents
- Case management: https://learn.microsoft.com/defender-xdr/siem-defender-case-management and incident cases: https://learn.microsoft.com/defender-xdr/manage-incident-cases
- Insider risk alerts in the Defender portal: https://learn.microsoft.com/defender-xdr/irm-investigate-alerts-defender
- DLP alerts in Defender XDR: https://learn.microsoft.com/defender-xdr/dlp-investigate-alerts-defender
- Defender for Cloud in Defender XDR: https://learn.microsoft.com/azure/defender-for-cloud/concept-integration-365; plans: https://learn.microsoft.com/azure/defender-for-cloud/defender-for-cloud-introduction; alerts reference: https://learn.microsoft.com/azure/defender-for-cloud/alerts-reference
- Threat analytics: https://learn.microsoft.com/defender-xdr/threat-analytics

Previous: [06](06-mdr-managed-detection-and-response.md) · Back to [module README](README.md)
