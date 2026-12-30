# 08 · Sentinel tables, and checking the KQL your AI wrote

> **Module:** 06 · SIEM, Sentinel and Splunk · **Weeks:** 10 · **Time:** ~7 hours
> **You will:** know the 25 tables a Sentinel / Defender XDR analyst meets every week (what writes each one, the columns that matter, one short query, the classic trap), find where data lives with `search`, `union withsource` and `getschema`, understand time columns, ingestion delay and table tiers, and then review an AI triage skill's query and conclusion with a 12-point checklist and an offline reviewer.

| | |
|---|---|
| **Prerequisites** | Lessons 03, 05 and 06 |
| **Lab** | [`lab/kql_review.py`](lab/kql_review.py) + [`lab/test_kql_review.py`](lab/test_kql_review.py), with a fake workspace catalog and 12 fake AI reports in [`lab/fixtures/`](lab/fixtures/) |
| **Maps to** | SC-200 (KQL in Sentinel and Defender XDR advanced hunting, Sentinel data management); CySA+ CS0-004 security operations; the "verify AI output" habit from [module 15](../15-ai-for-security-operations/README.md) |

## In one minute

- **If an AI skill writes your queries, you still sign the conclusion.** "No sign-ins from that IP" is only as true as the table, the columns, the time window and the filters behind it. You need to read KQL well enough to check that, even if you rarely write it from scratch.
- **Find the data first.** `search "203.0.113.50" | summarize count() by $table` and `union withsource=T * | summarize count() by T` tell you which tables hold a value. `<Table> | getschema` lists real column names. `Usage` and `Heartbeat` tell you what is actually arriving.
- **Sign-ins live in four tables.** Interactive (`SigninLogs`), non-interactive (`AADNonInteractiveUserSignInLogs`), apps (`AADServicePrincipalSignInLogs`) and managed identities (`AADManagedIdentitySignInLogs`). A "no sign-ins" answer from `SigninLogs` alone is the most common AI mistake in this lesson.
- **Names are case-sensitive, `==` is case-sensitive.** `SignInLogs` is not a table. `UserPrincipalName == "Alice@..."` can miss `alice@...`. Use `=~` and `in~` for identities.
- **"No results" is not "it didn't happen".** The table may not be ingested, the incident may be older than what an interactive query can see, the data may not have arrived yet, the query may have errored, or `take 10` may have cut the rows.
- **The lab:** 12 fake AI reports. Accepted as-is, all 12 go into the case. Checked, **10 of 12 are not supported**, each with the reason and the fix.

All KQL here is a pattern to adapt: **verify table and column names in your workspace** (`getschema`). Facts about tiers, retention and table names were checked on Microsoft Learn on 2026-12-30; they change often, so check the linked page before you rely on a number. Every user, host, IP and GUID is fake.

---

## 1. Why it matters in a SOC / cloud-security job

Many SOCs now run an AI triage skill or agent: it reads the incident, queries Sentinel and Defender, looks up tickets, and writes "benign, no further activity". That is fast. It also moves the risky part of the job from writing queries to **checking them**, and checking needs more knowledge than writing, not less. You must know that the claim "the user did not sign in" needs two tables, that `DeviceName` holds a full name, and that a TI table retired in 2025 still answers with zero rows.

If you cannot do this, two things happen. Wrong "benign" closes reach the incident record and later the auditor. And when the AI tool is down, or when a regulator asks how you know, nobody in the team can answer. Lesson [15/08](../15-ai-for-security-operations/08-the-human-in-an-ai-run-security-team.md) is about that human role in general; this lesson gives you the KQL half of it.

**From DBA to security:** the tables here are your new `DBA_TABLES` and `V$` views. `getschema` is `DESCRIBE`. `union withsource` is searching `DBA_TAB_COLUMNS`. A case-sensitive `==` is a binary collation. `take 10` before `summarize` is `ROWNUM <= 10` before `GROUP BY`: you aggregate a random sample, not the table.

---

## 2. Understand it

### 2.1 Find where the data lives

Before you trust any query, find out which tables hold the thing you are looking for, and what their columns are really called.

```kusto
// Which tables mention this IP in the last day? ($table is the source table name)
search in (*) "203.0.113.50"
| where TimeGenerated > ago(1d)
| summarize Rows = count() by $table
```

```kusto
// Which tables have ANY data in the last day, and how much (cheap version: Usage, below)
union withsource = TableName *
| where TimeGenerated > ago(1d)
| summarize Rows = count() by TableName
| sort by Rows desc
```

```kusto
// Real column names and types of one table
SigninLogs | getschema | project ColumnName, ColumnType
```

`search` and `union *` scan everything, so keep the window short. In the unified Defender portal, Microsoft notes that queries mixing Sentinel and Defender tables are not supported for GCC-M customers and suggests listing tables explicitly instead of `*`; listing tables is a good habit anyway. Always check which **workspace** (or portal) you are in: a query that returns nothing in the wrong workspace looks exactly like a clean result (lesson 06, [2.16](06-real-world-pitfalls.md#216-diagnostic-logs-live-somewhere-else)).

### 2.2 Time columns and ingestion delay

| Column / function | Meaning | Trap |
|---|---|---|
| `TimeGenerated` | Time of the event in Log Analytics tables | If the source sends a time more than two days old or more than one day in the future, Azure Monitor replaces it with the receive time |
| `Timestamp` | Time of the event in Defender XDR advanced hunting tables | The Log Analytics reference pages for the same tables list `TimeGenerated`. A query written for one portal can fail in the other. Microsoft says that for Defender data streamed to Log Analytics, if it arrives more than 48 hours late, `TimeGenerated` is overwritten, so rely on `Timestamp` for the real event time. Run `<Table> \| getschema` to see whether your streamed rows carry `Timestamp` (lesson 06, [2.5](06-real-world-pitfalls.md#25-emailevents-has-several-rows-per-message-and-recipient)) |
| `_TimeReceived` | When Azure Monitor received the record | Not optimised for filtering large datasets |
| `ingestion_time()` | When the record became queryable | Use it to measure delay, or to find records that arrived in a window (also add a wider `TimeGenerated` filter) |

Average ingestion latency is under 10 seconds once data reaches the collection endpoint, but end to end it varies: Microsoft lists **3 to 20 minutes for the Azure activity log** and usually 3 to 10 minutes for resource logs. So a query that runs five minutes after the incident can miss the incident. Measure the delay in your own workspace:

```kusto
AzureActivity
| where TimeGenerated > ago(1d)
| extend DelayMin = datetime_diff("second", ingestion_time(), TimeGenerated) / 60.0
| summarize p50 = percentile(DelayMin, 50), p95 = percentile(DelayMin, 95), max(DelayMin)
```

### 2.3 Table plans and tiers: what you cannot see

Lesson 03, [2.11.1](03-microsoft-sentinel.md#2111-data-lake-analytics-tier-vs-data-lake-tier), explains the Sentinel analytics tier and data lake tier. Underneath, Azure Monitor has three **table plans**:

| | Analytics | Basic | Auxiliary / Lake |
|---|---|---|---|
| Use for | Detection and hunting data | Troubleshooting, incident response | Verbose, audit and compliance data |
| Query cost | Included | Per GB scanned | Per GB scanned |
| Alerts | Yes | Simple log alerts only | No |
| Query window | Analytics retention (90 days for Sentinel by default, extendable to 2 years) | Queries that include Basic (and no Auxiliary) tables cover the **last 30 days**; older data needs a search job | Total retention, up to 12 years, but slow |
| Other limits | | Workspace scope only; no `externaldata`, cross-service or resource-context queries | Same, plus no restore, no data export rules |

What this means for checking an AI's answer:

- **Older than the analytics retention = not there for an interactive query.** In the Defender portal, advanced hunting on an analytics table with longer lake retention still sees only the analytics period (Microsoft's example: 90 days analytics, two years total, advanced hunting sees 90 days). Older data needs a search job or a data lake query.
- **Defender XDR's own advanced hunting data** is 30 days by default. Microsoft says that from 15 November 2026, Microsoft 365 E5 customers can query supported Defender XDR data for up to 90 days. Longer than that needs the data streamed to Sentinel with longer retention.
- **A table on a cheap plan has no alert rules running on it.** "No alert fired" proves nothing for that table.
- **The portal's time picker matters for Basic and Auxiliary tables:** the time filter in the KQL does not replace it.

```kusto
// Where is my retention boundary? Oldest row per table (run per table; short output)
AuditLogs | summarize Oldest = min(TimeGenerated), Newest = max(TimeGenerated)
```

### 2.4 The tables you'll meet

For each table: who writes it, the columns you use most, one short query, and the trap that produces a wrong answer. Column lists are partial; run `getschema` for the full list.

#### 2.4.1 Identity: Entra ID sign-ins, directory changes, identity context

| Table | Written by | Key columns | Classic trap |
|---|---|---|---|
| `SigninLogs` | Entra ID, **interactive** user sign-ins (a person typed or approved something) | `UserPrincipalName`, `IPAddress`, `ResultType` (a **string**, `"0"` = success), `AppDisplayName`, `ConditionalAccessStatus`, `Location` | Only half the picture. Interrupts (50074, 50140 ...) look like failures; see lesson 03, [2.4](03-microsoft-sentinel.md#24-example-queries-on-real-sentinel-tables) |
| `AADNonInteractiveUserSignInLogs` | Entra ID, sign-ins a client does **for** the user (token refresh, SSO, background apps) | Same as `SigninLogs`; some JSON columns are strings | High volume. A stolen refresh token is used **here**, so "no sign-ins" from `SigninLogs` alone is wrong. JSON as strings: lesson 06, [2.8](06-real-world-pitfalls.md#28-non-interactive-sign-ins-store-json-as-strings) |
| `AADServicePrincipalSignInLogs` | Entra ID, **apps** signing in with a secret, certificate or federated credential | `ServicePrincipalId`, `ServicePrincipalName`, `AppId`, `IPAddress`, `ResultType`, `ResourceDisplayName`, `ServicePrincipalCredentialKeyId` | A leaked app secret is used here, never in `SigninLogs` |
| `AADManagedIdentitySignInLogs` | Entra ID, **managed identities** of Azure resources | `ServicePrincipalId`, `ServicePrincipalName`, `ResourceDisplayName`, `ResultType` | Often not connected at all; check `Usage` before you say "no activity" |
| `AuditLogs` | Entra ID directory changes: users, groups, roles, apps, consents, MFA methods | `OperationName`, `Category`, `Result`, `InitiatedBy` (dynamic), `TargetResources` (dynamic), `CorrelationId` | The actor is in `InitiatedBy.user` **or** `InitiatedBy.app`; a query reading only `.user` misses changes made by an app or agent |
| `IdentityInfo` | Sentinel UEBA: users from Entra ID (and on-premises AD via Defender for Identity) | `AccountUPN`, `AccountObjectId`, `Department`, `JobTitle`, `AssignedRoles`, `GroupMembership`, `IsAccountEnabled` | A snapshot table with **several rows per user**: dedupe with `arg_max` by `AccountObjectId`. Full re-sync every 14 days (changes in 15-30 minutes), default retention 30 days, so look back at least 14 days. The unified Defender-portal version renames columns (`AccountUPN` becomes `AccountUpn`, `MailAddress` becomes `EmailAddress`) |

```kusto
union SigninLogs, AADNonInteractiveUserSignInLogs          // both halves of a user's sign-ins
| where TimeGenerated > ago(1d) and UserPrincipalName =~ "alice@contoso.example"
| summarize SignIns = count(), IPs = make_set(IPAddress, 20) by Type, ResultType
```

```kusto
union AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs    // apps and identities
| where TimeGenerated > ago(7d) and AppId == "00000000-0000-0000-0000-000000000123"
| summarize count() by Type, ResultType, IPAddress, ServicePrincipalCredentialKeyId
```

```kusto
AuditLogs
| where TimeGenerated > ago(7d) and OperationName has "role"
| project TimeGenerated, OperationName, Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), TargetResources
```

```kusto
IdentityInfo
| where TimeGenerated > ago(14d)
| summarize arg_max(TimeGenerated, *) by AccountObjectId            // newest row per user
| where AccountUPN =~ "alice@contoso.example" | project AccountUPN, Department, AssignedRoles, IsAccountEnabled
```

#### 2.4.2 Azure and Microsoft 365

| Table | Written by | Key columns | Classic trap |
|---|---|---|---|
| `AzureActivity` | Azure activity log: **control plane** (create, update, delete, role assignments, locks) | `OperationNameValue`, `Caller`, `CallerIpAddress`, `ActivityStatusValue`, `_ResourceId`, `SubscriptionId` | Data-plane actions (reading a blob, a key vault secret) are **not** here: they are in resource logs, only if diagnostic settings send them. 3 to 20 minutes of delay |
| `OfficeActivity` | Microsoft 365 unified audit log (Exchange, SharePoint, OneDrive, Teams) | `Operation`, `UserId`, `ClientIP`, `RecordType`, `OfficeWorkload`, `OfficeObjectId` | Arrives later than sign-in data; measure the delay with `ingestion_time()` before you say "no inbox rule was created" |
| `CloudAppEvents` | Defender for Cloud Apps / Defender XDR (advanced hunting) | `ActionType`, `Application`, `AccountObjectId`, `AccountDisplayName`, `IPAddress`, `RawEventData` | Advanced hunting table: `Timestamp`, 30-day default |

```kusto
AzureActivity
| where TimeGenerated > ago(1d) and OperationNameValue =~ "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"
| project TimeGenerated, Caller, CallerIpAddress, ActivityStatusValue, _ResourceId
```

```kusto
OfficeActivity
| where TimeGenerated > ago(7d) and Operation in~ ("New-InboxRule", "Set-InboxRule")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
```

```kusto
CloudAppEvents
| where Timestamp > ago(7d) and ActionType has "InboxRule"
| project Timestamp, AccountDisplayName, IPAddress, ActionType, Application
```

#### 2.4.3 Windows, Linux and network appliances

| Table | Written by | Key columns | Classic trap |
|---|---|---|---|
| `SecurityEvent` | Windows Security log via the Azure Monitor Agent and a DCR | `EventID`, `Computer`, `Account`, `TargetUserName`, `SubjectUserName`, `LogonType`, `IpAddress`, `NewProcessName`, `CommandLine` | Only the events the DCR collects (lesson 03, [2.11.6](03-microsoft-sentinel.md#2116-windows-events-wef-vs-ama-and-dcrs)). Key IDs: 4624 logon, 4625 failed logon, 4648 explicit credentials, 4672 special privileges, 4688 process created (needs command-line auditing for `CommandLine`), 4720 user created, 1102 audit log cleared |
| `Syslog` | Linux syslog via the Azure Monitor Agent and a DCR | `Computer`, `HostIP`, `Facility`, `SeverityLevel`, `ProcessName`, `SyslogMessage` | The DCR picks facilities and a minimum level; a message below that level never arrives. Check the DCR before you say "no SSH failures" |
| `CommonSecurityLog` | CEF from firewalls, proxies, VPNs via a forwarder | `DeviceVendor`, `DeviceProduct`, `Activity`, `DeviceAction`, `SourceIP`, `DestinationIP`, `DestinationPort`, `RequestURL` | Field meaning and `DeviceAction` values differ by vendor; always filter by `DeviceVendor` / `DeviceProduct` |

```kusto
SecurityEvent
| where TimeGenerated > ago(1d) and EventID == 4625
| summarize Failures = count(), Accounts = dcount(TargetUserName) by Computer, IpAddress
```

```kusto
Syslog
| where TimeGenerated > ago(1d) and ProcessName == "sshd" and SyslogMessage has "Failed password"
| summarize Failures = count() by Computer, HostIP
```

```kusto
CommonSecurityLog
| where TimeGenerated > ago(1d) and DestinationIP == "198.51.100.7"
| summarize count() by DeviceVendor, DeviceProduct, SourceIP, DeviceAction
```

#### 2.4.4 Defender XDR advanced hunting

These tables come from Defender for Endpoint, Office 365, Identity and Cloud Apps. In advanced hunting the time column is `Timestamp` and the default lookback is 30 days (see 2.3). In Sentinel they exist only if the Defender XDR connector streams them.

| Table | Written by | Key columns | Classic trap |
|---|---|---|---|
| `DeviceProcessEvents` | Defender for Endpoint: process starts | `DeviceName`, `FileName`, `FolderPath`, `ProcessCommandLine`, `AccountUpn`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `SHA256` | `DeviceName` is the **FQDN**: `DeviceName == "ws-0042"` finds nothing. The command line is `ProcessCommandLine` (a common mix-up is `CommandLine`, which is the `SecurityEvent` name) |
| `DeviceNetworkEvents` | Defender for Endpoint: connections | `DeviceName`, `ActionType`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `LocalIP`, `InitiatingProcessFileName` | The `Initiating*` columns are the process that made the connection; report that, not its parent |
| `DeviceLogonEvents` | Defender for Endpoint: logons on the device | `DeviceName`, `ActionType` (`LogonSuccess`, `LogonFailed`), `LogonType`, `AccountName`, `RemoteIP` | `LogonType` is text here (`Network`, `RemoteInteractive`), a number in `SecurityEvent` |
| `DeviceFileEvents` | Defender for Endpoint: file create, modify, rename, delete | `DeviceName`, `ActionType`, `FileName`, `FolderPath`, `SHA256`, `InitiatingProcessFileName` | Hash columns can be empty; match on path and name too |
| `EmailEvents` | Defender for Office 365: delivery verdicts | `NetworkMessageId`, `RecipientEmailAddress`, `SenderFromAddress`, `Subject`, `DeliveryAction`, `ThreatTypes` | Several rows per message and recipient: lesson 06, [2.5](06-real-world-pitfalls.md#25-emailevents-has-several-rows-per-message-and-recipient) |
| `IdentityLogonEvents` | Defender for Identity (on-premises AD) and Entra sign-ins | `ActionType`, `Application`, `LogonType`, `Protocol`, `AccountUpn`, `IPAddress`, `DeviceName` | On-premises AD logons appear only where Defender for Identity sensors run |
| `AlertInfo` / `AlertEvidence` | Defender XDR alerts: one row per alert / one row per entity in an alert | `AlertId`, `Title`, `Severity`, `ServiceSource`, `AttackTechniques` / `AlertId`, `EntityType`, `EvidenceRole`, `AccountUpn`, `DeviceName`, `RemoteIP` | Counting `AlertEvidence` rows counts entities, not alerts; join on `AlertId` |

The advanced hunting schema also lists `EntraIdSignInEvents` / `EntraIdSpnSignInEvents` (and the older `AADSignInEventsBeta` / `AADSpnSignInEventsBeta`) for Entra sign-ins inside Defender; check the schema reference in your portal for which one you have.

```kusto
DeviceProcessEvents
| where Timestamp > ago(7d) and DeviceName startswith "ws-0042"
| where ProcessCommandLine has_any ("-enc", "-encodedcommand") | project Timestamp, DeviceName, AccountUpn, ProcessCommandLine
```

```kusto
DeviceNetworkEvents
| where Timestamp > ago(7d) and RemoteIP == "198.51.100.7"
| summarize Devices = dcount(DeviceId), Names = make_set(DeviceName, 50), Procs = make_set(InitiatingProcessFileName, 20)
```

```kusto
DeviceLogonEvents
| where Timestamp > ago(1d) and ActionType == "LogonFailed"
| summarize Failures = count() by DeviceName, AccountName, LogonType, RemoteIP
```

```kusto
DeviceFileEvents
| where Timestamp > ago(1d) and FolderPath has @"\Downloads\" and FileName endswith ".exe"
| project Timestamp, DeviceName, FileName, SHA256, InitiatingProcessFileName
```

```kusto
IdentityLogonEvents
| where Timestamp > ago(1d) and ActionType == "LogonFailed"
| summarize Failures = count(), Accounts = dcount(AccountUpn) by IPAddress, Protocol
```

```kusto
AlertInfo
| where Timestamp > ago(7d)
| join kind=inner (AlertEvidence | where EntityType == "User") on AlertId | summarize Alerts = dcount(AlertId) by AccountUpn, Severity
```

#### 2.4.5 Alerts, incidents and threat intelligence in Sentinel

| Table | Written by | Key columns | Classic trap |
|---|---|---|---|
| `SecurityAlert` | Every alert in Sentinel: analytics rules and connected products | `SystemAlertId`, `AlertName`, `AlertSeverity`, `ProductName`, `Status`, `Entities`, `CompromisedEntity` | One row per update; dedupe (lesson 06, [2.1](06-real-world-pitfalls.md#21-securityincident-and-securityalert-hold-one-row-per-update)) |
| `SecurityIncident` | Sentinel incidents | `IncidentName`, `IncidentNumber`, `Title`, `Severity`, `Status`, `Owner`, `AlertIds`, `Classification`, `Labels` | One row per update; the newest row can have empty `AlertIds` (lesson 06, [2.2](06-real-world-pitfalls.md#22-the-newest-incident-row-can-have-empty-alertids)) |
| `ThreatIntelIndicators` | Sentinel threat intelligence (STIX indicators); `ThreatIntelObjects` holds other STIX objects | `Id`, `ObservableKey`, `ObservableValue`, `Pattern`, `Confidence`, `IsActive`, `IsDeleted`, `ValidUntil` | The legacy **`ThreatIntelligenceIndicator`** table stopped receiving data after **31 July 2025**: a query on it returns zero rows and the AI writes "no TI match". Indicators are re-ingested every 7 to 10 days and every change writes a new row, so dedupe by `Id` |

```kusto
ThreatIntelIndicators
| where TimeGenerated > ago(30d)
| summarize arg_max(TimeGenerated, *) by Id                         // newest version of each indicator
| where IsActive and not(IsDeleted) and ObservableKey == "ipv4-addr:value" | project ObservableValue, Confidence, ValidUntil
```

#### 2.4.6 Workspace health: is the data even there?

| Table | Written by | Key columns | Classic trap |
|---|---|---|---|
| `Heartbeat` | Every Azure Monitor Agent, once a minute | `Computer`, `Category`, `OSType`, `Version`, `ComputerIP` | A heartbeat proves the agent is alive, not that its DCR collects the events you need |
| `Usage` | The workspace: billable volume per table | `DataType`, `Quantity` (MB), `IsBillable`, `Solution` | No row for a table in `Usage` means no data arrived; check this before any "none found" |

```kusto
Heartbeat
| where TimeGenerated > ago(1d)
| summarize LastSeen = max(TimeGenerated) by Computer | where LastSeen < ago(15m)          // silent machines
```

```kusto
Usage
| where TimeGenerated > ago(7d) and DataType in ("Syslog", "AADNonInteractiveUserSignInLogs", "AADManagedIdentitySignInLogs")
| summarize MB = sum(Quantity) by DataType, bin(TimeGenerated, 1d)
```

#### 2.4.7 ASIM parsers: one query over many sources

ASIM (Advanced Security Information Model) parsers are KQL functions that normalise many sources into one schema. The built-in **unifying parsers** are named `_Im_<schema>`, for example `_Im_Authentication`, `_Im_NetworkSession`, `_Im_ProcessEvent`, `_Im_Dns`; workspace-deployed versions are named `im<Schema>` (for example `imAuthentication`). Use the filtering parameters (`starttime`, `endtime`, and for authentication `username_has_any`, `srcipaddr_has_any_prefix`, `eventresult` ...): they filter before parsing and are faster.

```kusto
_Im_Authentication(starttime = ago(1d), endtime = now())
| where TargetUsername =~ "alice@contoso.example" and EventResult == "Failure"
| summarize count() by EventProduct, SrcIpAddr
```

Trap: the column names are ASIM names (`TargetUsername`, `SrcIpAddr`, `EventResult`), not the source names, and the result covers only the sources whose parsers are deployed and enabled. "None found" from ASIM needs a check of which sources it actually unions. Splunk's CIM solves the same problem; see lesson [07](07-splunk-knowledge-objects-lookups-and-dashboards.md).

### 2.5 Checking what the AI queried: the checklist

Ask the AI skill for four things with every conclusion: **the exact query, the workspace or portal it ran in, the time range it used, and the row count (or the error).** If it cannot give them, the conclusion is a guess. Then check:

| # | Check | How you see it | Fix |
|---|---|---|---|
| 1 | **Right table for the claim** | Does the claim's evidence live in this table? (2.4) | Sign-ins: four tables. Processes: `DeviceProcessEvents` or 4688. Azure changes: `AzureActivity` |
| 2 | **Table exists and has data** | `getschema`; `Usage`; a control query for something you know exists, same table and window | If not ingested, the answer is "unknown", not "none" |
| 3 | **Columns are real** | `getschema`; watch for borrowed names (`CommandLine` in `DeviceProcessEvents`) and case (`AccountUPN` vs `AccountUpn`) | Re-run with the real names; a query that errored is not "no results" |
| 4 | **Time window matches the incident** | Read the `where TimeGenerated` / `Timestamp` line; compare with the incident start and end | Write the window in the query with `between (datetime(...) .. datetime(...))`, plus some margin |
| 5 | **Not older than what you can see** | Incident date vs analytics retention and plan (2.3) | Search job or data lake for older data |
| 6 | **Data has arrived** | Query time vs incident end vs the table's delay (2.2) | Re-run later; for "nothing happened" claims wait at least the p95 delay |
| 7 | **Filters not too narrow** | `==` on a UPN or name; one spelling of a host (`ws-0042` vs FQDN); one UPN when the user has two | `=~`, `in~`, `startswith`, `has`; search by object ID where you can |
| 8 | **Joins on the right key** | `on` column: is it the same thing on both sides? Default `join` is `innerunique` (deduplicates the left side) | Say `kind=inner` or `leftouter` explicitly; join email clicks on message **and** recipient |
| 9 | **`summarize` did not hide rows** | `summarize count() by User` hides which IPs; `dcount` is an estimate; `make_set(x, 20)` caps the list | Look at the raw rows for the entity you are deciding on |
| 10 | **Nothing cut the rows** | `take`, `limit`, `top`, `sample`; tool row caps (lesson 06, [2.15](06-real-world-pitfalls.md#215-query-tools-clip-the-window-and-cap-rows)) | Count first, then look at examples |
| 11 | **Non-interactive and app sign-ins included** | `SigninLogs` alone | `union` with the other three sign-in tables |
| 12 | **You re-ran it** | Your own run, your workspace, your time range | Paste your run into the case, not the AI's |

The rule behind all twelve: **a "nothing found" conclusion needs more proof than a "found it" conclusion.** One real row proves something happened. Zero rows prove nothing until checks 1 to 11 pass.

### 2.6 From DBA to security

> **From DBA to security**
> - **Catalog first.** You would never trust a report against a table you had not `DESCRIBE`d. `getschema` and `Usage` are the same habit.
> - **Retention is a fact, not a setting you assume.** Like AWR retention or a purged audit trail: data older than the retention boundary is not "clean", it is gone from that view.
> - **Collation.** `==` is a binary (case-sensitive) comparison; `=~` is case-insensitive. Same bug as a case-sensitive `WHERE username = 'Alice'`.
> - **Explain plan.** Re-running the AI's query yourself is your explain plan: you see the rows, the time range and the error the AI did not mention.

---

## 3. Hands-on

### 3.1 Run the reviewer on 12 fake AI reports

The fixtures: [`lab/fixtures/kql_review_catalog.json`](lab/fixtures/kql_review_catalog.json) is a fake workspace (tables, columns as a subset, ingested or not, how far back an interactive query sees, typical delay). [`lab/fixtures/kql_review_cases.json`](lab/fixtures/kql_review_cases.json) holds 12 AI reports: incident window, the AI's conclusion, and its KQL.

```bash
python cybersecurity-track/06-siem-sentinel-splunk/lab/kql_review.py --summary
python cybersecurity-track/06-siem-sentinel-splunk/lab/kql_review.py            # with the reason for every finding
python cybersecurity-track/06-siem-sentinel-splunk/lab/kql_review.py --case C02 # one case
```

Real output (`--summary`):

```text
workspace catalog: law-soc-lab (fake) | 12 AI reports
case                       AI claim kind as-is     checked
C01-signin-checked         absent        ACCEPTED  ACCEPT         -
C02-interactive-only       absent        ACCEPTED  NOT SUPPORTED  CASE_SENSITIVE_FILTER, INTERACTIVE_ONLY
C03-window-too-short       absent        ACCEPTED  NOT SUPPORTED  WINDOW_MISSES_INCIDENT
C04-invented-names         present       ACCEPTED  RE-RUN         UNKNOWN_COLUMN, UNKNOWN_TABLE
C05-take-then-count        count         ACCEPTED  NOT SUPPORTED  TAKE_BEFORE_CONCLUSION
C06-retired-ti-table       absent        ACCEPTED  NOT SUPPORTED  MISSING_SOURCE, NOT_INGESTED
C07-no-time-filter         absent        ACCEPTED  NOT SUPPORTED  NO_TIME_FILTER
C08-outside-retention      absent        ACCEPTED  NOT SUPPORTED  OUTSIDE_RETENTION
C09-table-not-ingested     absent        ACCEPTED  NOT SUPPORTED  NOT_INGESTED
C10-ran-too-early          absent        ACCEPTED  NOT SUPPORTED  INGESTION_DELAY
C11-wrong-identity-table   absent        ACCEPTED  NOT SUPPORTED  MISSING_SOURCE
C12-asim-checked           present       ACCEPTED  ACCEPT         -
```

Part of the detail (real output):

```text
== C02-interactive-only: No sign-ins by alice@contoso.example from 203.0.113.50 during the incident.
  ERROR CASE_SENSITIVE_FILTER   Q1     UserPrincipalName compared with exact case ("Alice@Contoso.example"); the same UPN can appear in different case in different rows and tables: use =~ or in~
  ERROR INTERACTIVE_ONLY        report never queried AADNonInteractiveUserSignInLogs: a user's sign-ins are split between interactive (SigninLogs) and non-interactive (AADNonInteractiveUserSignInLogs) tables
  verdict: NOT SUPPORTED: fix the query and re-run before this goes in the case

== C04-invented-names: Encoded PowerShell ran on ws-0042, and bob@contoso.example had no other sign-ins.
  ERROR UNKNOWN_COLUMN          Q1     column CommandLineArgs is not in DeviceProcessEvents (did you mean ProcessCommandLine?)
  ERROR UNKNOWN_TABLE           Q2     table SignInLogs does not exist in this workspace (the table is SigninLogs: KQL names are case-sensitive); a failed query is not 'no results'
  verdict: RE-RUN: the evidence may be real but this query cannot show it

== C06-retired-ti-table: No traffic to any threat-intel IP during the incident.
  ERROR NOT_INGESTED            Q1     ThreatIntelligenceIndicator holds no data here (legacy table: Microsoft stopped ingesting into it after 31 July 2025); use ThreatIntelIndicators: zero rows prove nothing
  ERROR MISSING_SOURCE          report never queried ThreatIntelIndicators: a threat-intel match needs the current TI table and a traffic table
  verdict: NOT SUPPORTED: fix the query and re-run before this goes in the case

== C10-ran-too-early: No one deleted the resource lock on rg-payments.
  ERROR INGESTION_DELAY         Q1     query ran 2026-12-28 14:00, only 4 min after the incident ended; AzureActivity data can arrive up to 20 min late: re-run later
  verdict: NOT SUPPORTED: fix the query and re-run before this goes in the case
```

Read it as a reviewer: the "as-is" column is what lands in the case when nobody checks. Ten of twelve conclusions would have been written down without the evidence to support them. Note the two verdicts: a "nothing happened" or count claim with an error is **not supported**; a "found it" claim with a broken query must be **re-run** (the finding may be real, the query cannot show it).

The reviewer is a teaching tool with a small KQL reader, not a KQL parser. It knows only the catalog's subset of columns.

Run the tests (32 for this lab):

```bash
python -m pytest cybersecurity-track/06-siem-sentinel-splunk -p no:cacheprovider
```

### 3.2 Check your own query

Paste a query (yours, or one from your AI tool with names made fake) into `review_query`:

```bash
python -c "import sys; sys.path.insert(0, 'cybersecurity-track/06-siem-sentinel-splunk/lab'); import kql_review as kr; r = kr.review_query('SigninLogs | where TimeGenerated > ago(1d) | where UserPrincipalName == \"Alice@contoso.example\" | take 50', 'absent', 'user_signin', '2026-12-28T09:00:00Z', '2026-12-28T11:00:00Z', '2026-12-28T14:00:00Z'); [print(f.severity, f.code) for f in r.findings]; print(r.verdict)"
```

Real output:

```text
ERROR TAKE_BEFORE_CONCLUSION
ERROR CASE_SENSITIVE_FILTER
ERROR INTERACTIVE_ONLY
NOT SUPPORTED: fix the query and re-run before this goes in the case
```

Claim kinds are `absent`, `count` and `present`. Subjects are the keys of `requirements` in the catalog (`user_signin`, `service_principal_signin`, `process_execution`, `network_connection`, `ti_match`, `directory_change`, `linux_auth`, `azure_control_plane`, `windows_logon`).

### 3.3 By hand, in a real workspace (read-only)

Do this once a week on a closed incident that your AI skill handled. It takes about 30 minutes and keeps the skill (and your judgement) sharp.

1. Open the AI's case note. Copy its query, the workspace, the time range and its conclusion.
2. For each table in the query: run `<Table> | getschema` and `Usage | where DataType == "<Table>" | summarize sum(Quantity) by bin(TimeGenerated, 1d)` for the last 7 days.
3. Compare the time filter with the incident's first and last event. Check the table's retention and plan in the workspace's table settings.
4. Run a **control query**: the same table and window, filtered on something you know exists (your own sign-in, a known server's heartbeat). Zero rows in the control means the query, not the world, is broken.
5. Re-run the AI's query unchanged. Then run your fixed version (both sign-in halves, `=~`, explicit window, no `take`). Compare the row counts.
6. Write one line in the case: "Re-ran Q1 at <time> on <workspace>: N rows (AI reported M). Conclusion stands / changed because ...".

### 3.4 Break it yourself

1. In [`kql_review_cases.json`](lab/fixtures/kql_review_cases.json), change C01's `=~` to `==` and its `ago(Window)` to `ago(1h)`. Predict both findings, then run `--case C01`.
2. Set `"ingested": true` for `Syslog` in the catalog. Which finding disappears from C09, and why is that the only correct fix in a real workspace (hint: the fix is a DCR, not a JSON flag)?
3. Change `queryable_days` for `AuditLogs` to 180. C08 now passes. What does that cost in a real workspace, and what would you use instead for a one-off look back?
4. Add `| take 100` to C12's query. Why does the reviewer still accept it? (A "found it" claim is proved by one row.)
5. Write a case of your own for an Azure role assignment the AI says "never happened", using `AzureActivity`, with a window that ends five minutes after the incident. Predict the finding.

---

## 4. Real-world scenarios

**Scenario 1: "Benign: no sign-ins from the phishing IP."** The AI closed a phishing incident. *Investigate:* its query read `SigninLogs` for the last hour, filtered `UserPrincipalName == "Alice@Contoso.example"`. *Do:* re-run over the incident window on both sign-in tables with `=~`: two successful non-interactive token refreshes from the phishing IP 40 minutes after the click. Reopen, revoke sessions, reset credentials, check inbox rules and MFA methods.

**Scenario 2: "No TI matches this month."** The weekly report from the AI says zero threat-intel hits for three months. *Investigate:* the query uses `ThreatIntelligenceIndicator`. *Do:* move every rule, workbook and AI prompt to `ThreatIntelIndicators` / `ThreatIntelObjects`, re-run the last 90 days, and add a control query (a known indicator from your feed) to the weekly report so a silent table shows up as an error.

**Scenario 3: "The secret was not used."** An app secret was found in a public repository. The AI says no use. *Investigate:* it queried `SigninLogs` by `AppId`. *Do:* query `AADServicePrincipalSignInLogs` by `AppId` and `ServicePrincipalCredentialKeyId` over the full exposure window (from the commit time, not the alert time). Rotate the secret regardless.

**Scenario 4: "Nobody deleted the lock."** The AI checked `AzureActivity` five minutes after the change alert. *Do:* wait at least 20 minutes (or your measured p95), re-run, and record the time of your run in the case.

---

## 5. Common mistakes

- Treating "no rows" as "nothing happened" without a control query.
- Checking sign-ins in `SigninLogs` only; checking an app or managed identity in `SigninLogs` at all.
- `==` on a UPN, or `DeviceName == "<short name>"` in Defender tables.
- Accepting a query without a time filter, or with the tool's default window.
- Looking back further than the analytics retention and calling the result clean.
- Running "nothing happened" queries minutes after the event.
- `take` / `limit` before a count; `dcount` reported as an exact number.
- Querying the retired `ThreatIntelligenceIndicator` table.
- Mixing `Timestamp` (advanced hunting) and `TimeGenerated` (Log Analytics) without checking which portal the query runs in.
- Copying the AI's row count into the case instead of your own re-run.

---

## 6. Interview questions

<details><summary><b>Q1. Your AI triage tool says "no sign-ins from 203.0.113.50 for this user". What do you check?</b></summary>
Which tables it queried (all four sign-in tables if the identity could be a user, an app or a managed identity), the time window against the incident, the filter (`=~` not `==`, the right UPN or better the object ID), whether `take` or a row cap cut the result, whether the data had arrived, and whether the incident is inside the retention I can query. Then I re-run it myself with a control query.
</details>

<details><summary><b>Q2. What is the difference between SigninLogs and AADNonInteractiveUserSignInLogs?</b></summary>
`SigninLogs` holds interactive sign-ins where the user provided something (password, MFA). The non-interactive table holds sign-ins a client performs on the user's behalf, such as token refreshes and SSO. Token theft shows up mostly in the non-interactive table. App and managed-identity sign-ins have their own tables.
</details>

<details><summary><b>Q3. How do you find which table holds a value when you do not know the schema?</b></summary>
`search in (*) "<value>" | summarize count() by $table` on a short window, or `union withsource=T * | where ... | summarize by T`. Then `getschema` on the tables found, and `Usage` to see what is ingested.
</details>

<details><summary><b>Q4. Why might a query return nothing for an incident from four months ago?</b></summary>
Interactive queries see only the analytics retention (90 days by default for Sentinel). Older data in the data lake or long-term retention needs a search job or a lake query. Basic-plan tables can be queried only for the last 30 days. Defender XDR advanced hunting keeps 30 days by default.
</details>

<details><summary><b>Q5. Timestamp or TimeGenerated?</b></summary>
`Timestamp` in Defender XDR advanced hunting tables, `TimeGenerated` in Log Analytics tables. For Defender data streamed to Log Analytics, Microsoft notes `TimeGenerated` can be overwritten when data arrives more than 48 hours late, so `Timestamp` is the real event time.
</details>

<details><summary><b>Q6. What replaced ThreatIntelligenceIndicator?</b></summary>
`ThreatIntelIndicators` (STIX indicators) and `ThreatIntelObjects` (other STIX objects such as threat actors and relationships). Microsoft stopped ingesting into the legacy table after 31 July 2025, so queries on it silently return nothing new.
</details>

<details><summary><b>Q7. Why is `take 10` dangerous in an AI-written query?</b></summary>
`take` returns arbitrary rows, not the newest or the worst, and it cuts the set before any count. "Only 3 failures" after `take 10 | summarize` is a statement about a random sample.
</details>

<details><summary><b>Q8. What is ASIM and when does it give a wrong "none"?</b></summary>
ASIM parsers (`_Im_Authentication`, `_Im_NetworkSession` ...) normalise many sources into one schema with filtering parameters like `starttime`. A "none" from ASIM covers only the sources whose parsers are deployed and enabled, and uses ASIM column names, so you must know which sources it unions.
</details>

---

## 7. Checklist

- [ ] For each table in 2.4 I can say who writes it, two key columns and its trap.
- [ ] I can find where a value lives with `search` or `union withsource` and read a schema with `getschema`.
- [ ] I check `Usage` and a control query before I accept "none found".
- [ ] I know the time column, delay and queryable window of the tables I use.
- [ ] I query all four sign-in tables when the claim is about sign-ins.
- [ ] I use `=~` / `in~` for identities and the FQDN or `startswith` for device names.
- [ ] I ask the AI for query, workspace, time range and row count, and I re-run it myself.
- [ ] `python cybersecurity-track/06-siem-sentinel-splunk/lab/kql_review.py` and its tests run green.

## 8. References

- Microsoft Learn, [Azure Monitor Logs overview: table plans](https://learn.microsoft.com/azure/azure-monitor/logs/data-platform-logs) and [Query data in Basic and Auxiliary tables](https://learn.microsoft.com/azure/azure-monitor/logs/basic-logs-query) (30-day window, per-GB scanned charge).
- Microsoft Learn, [Log retention tiers in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/log-plans) (analytics tier 90 days by default, data lake tier).
- Microsoft Learn, [Log data ingestion time in Azure Monitor](https://learn.microsoft.com/azure/azure-monitor/logs/data-ingestion-time) (latency, `_TimeReceived`, `ingestion_time()`, `TimeGenerated` replacement).
- Microsoft Learn, [Advanced hunting with Microsoft Sentinel data in Microsoft Defender](https://learn.microsoft.com/defender-xdr/advanced-hunting-microsoft-defender) (`Timestamp` vs `TimeGenerated`, 90-day E5 lookback from 15 November 2026, analytics-retention limit).
- Microsoft Learn, [Data tables in the Microsoft Defender advanced hunting schema](https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables).
- Microsoft Learn, [Threat intelligence in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/understand-threat-intelligence) (`ThreatIntelIndicators`, `ThreatIntelObjects`, legacy table end date) and [ThreatIntelIndicators table reference](https://learn.microsoft.com/azure/azure-monitor/reference/tables/threatintelindicators).
- Microsoft Learn, table references: [AADServicePrincipalSignInLogs](https://learn.microsoft.com/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs), [AADManagedIdentitySignInLogs](https://learn.microsoft.com/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs), [DeviceProcessEvents](https://learn.microsoft.com/azure/azure-monitor/reference/tables/deviceprocessevents), [EmailEvents](https://learn.microsoft.com/azure/azure-monitor/reference/tables/emailevents).
- Microsoft Learn, [UEBA reference: IdentityInfo table](https://learn.microsoft.com/azure/sentinel/ueba-reference) (14-day sync, 30-day retention, unified-schema renames).
- Microsoft Learn, [Query normalized data with ASIM](https://learn.microsoft.com/azure/sentinel/normalization-about-parsers) and [ASIM authentication schema](https://learn.microsoft.com/azure/sentinel/normalization-schema-authentication).
- Microsoft Learn, KQL [entity names](https://learn.microsoft.com/kusto/query/schema-entities/entity-names) (identifiers are case-sensitive) and [string operators](https://learn.microsoft.com/kusto/query/datatypes-string-operators) (`==` vs `=~`, `in` vs `in~`).
- In this repo: [lesson 03 §2.11](03-microsoft-sentinel.md#211-sentinel-platform-depth-sc-200-data-lake-jobs-graph-mcp-and-ingestion), [lesson 06](06-real-world-pitfalls.md), [module 15 evidence discipline](../15-ai-for-security-operations/05-soc-copilot-and-threat-hunting.md#26-evidence-grading-and-the-evidence-ledger).

---

← [07 · Splunk knowledge objects, lookups, alerts and dashboards](07-splunk-knowledge-objects-lookups-and-dashboards.md) · [Module 06 README](README.md) · [15/08 · The human in an AI-run security team](../15-ai-for-security-operations/08-the-human-in-an-ai-run-security-team.md) →
