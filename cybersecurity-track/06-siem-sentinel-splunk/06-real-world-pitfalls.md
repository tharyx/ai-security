# 06 · Real-world Sentinel and Defender pitfalls

> **Module:** 06 · SIEM, Sentinel and Splunk · **Weeks:** 10 · **Time:** ~6 hours
> **You will:** avoid the 18 traps that make production KQL give wrong answers: counting incident updates as incidents, losing alerts in merged incidents, double-counting email rows, missing QR-code phish, misreading Conditional Access blocks, and calling a VPN hop "impossible travel".

| | |
|---|---|
| **Prerequisites** | Lessons 03 and 05 |
| **Lab** | [`lab/sentinel_pitfalls.py`](lab/sentinel_pitfalls.py) + [`lab/test_sentinel_pitfalls.py`](lab/test_sentinel_pitfalls.py): naive vs correct counts on simulated rows, offline |
| **Maps to** | SC-200 (Sentinel incidents, Defender XDR advanced hunting, KQL); real SOC shift work |

## In one minute

- **Most wrong numbers come from rows, not logic.** `SecurityIncident`, `SecurityAlert` and `EmailEvents` hold **several rows per thing**. Dedupe with `summarize arg_max(TimeGenerated, *) by <key>` before you count anything.
- **The newest row is not the whole story.** The newest incident row can have an empty `AlertIds`, and a merged incident is closed with a `Redirected` tag. Count alerts over **all** versions.
- **Never say a bare number.** Say "**N alerts at <time>, from <tables>**". Portal, Sentinel and Defender counts differ for documented reasons.
- **No row is not "nothing happened".** QR codes scanned on a phone leave no click row, `RiskLevelDuringSignIn` can be `hidden`, query tools can clip the window, and diagnostic logs may live in another workspace.
- **Some failures are good news for the attacker.** A Conditional Access block (53000/53003) means the **password was right**.
- **Geography lies.** Corporate SASE/VPN egress IPs geolocate to cloud regions. Check the ASN before "impossible travel".

All KQL here is a pattern to adapt: **verify table, column and operation names in your tenant** (`getschema`, `take 10`, `distinct OperationName`). Values in examples are fake (`example.com`, documentation IPs and ASNs).

---

## 1. Why it matters in a SOC / cloud-security job

The KQL in lessons 03 and 05 is correct on clean data. Production data is not clean: tables hold update rows, products correlate alerts after the fact, and licences hide fields. An analyst who reports "37 incidents" when there were 12, or "no one clicked" when three people scanned a QR code on their phones, sends the incident in the wrong direction. These traps were collected from running a SOC (and an AI SOC agent) on Sentinel and Defender XDR. Every one of them has produced a wrong report at least once.

| Group | Subsections |
|---|---|
| Incidents and alerts | [2.1](#21-securityincident-and-securityalert-hold-one-row-per-update) · [2.2](#22-the-newest-incident-row-can-have-empty-alertids) · [2.3](#23-why-alert-counts-differ-and-how-to-say-a-number) · [2.4](#24-related-incidents-pivot-repeat-stop-at-3-hops) |
| Email and URL clicks | [2.5](#25-emailevents-has-several-rows-per-message-and-recipient) · [2.6](#26-url-clicks-and-qr-codes) · [2.7](#27-hunt-qr-code-phish-to-mobile-sign-in-within-2-h) |
| Sign-ins and identity | [2.8](#28-non-interactive-sign-ins-store-json-as-strings) · [2.9](#29-risklevelduringsignin-can-be-hidden) · [2.10](#210-a-conditional-access-block-proves-the-password-was-right) · [2.11](#211-help-desk--vishing-chain-dedupe-resets-then-hunt) |
| Endpoint and cloud noise | [2.12](#212-network-protection-in-audit-mode) · [2.13](#213-over-broad-custom-indicators) · [2.14](#214-cloud-benign-true-positive-noise) |
| Query tools, retention, own traces | [2.15](#215-query-tools-clip-the-window-and-cap-rows) · [2.16](#216-diagnostic-logs-live-somewhere-else) · [2.17](#217-your-own-analysis-shows-up-in-the-logs) · [2.18](#218-check-the-asn-before-impossible-travel) |

---

## 2. Understand it

Each subsection has the same four parts: **the pitfall**, **why it happens**, **the pattern** (corrected KQL), and **say it** (how to phrase the result).

### 2.1 SecurityIncident and SecurityAlert hold one row per update

- **Pitfall:** `SecurityIncident | where TimeGenerated > ago(7d) | count` returns the number of **updates**. A busy incident that was created, assigned, commented on and closed is four or more rows. Status and owner taken from an old row are wrong.
- **Why:** both tables are append-only logs of changes. Each status change, owner change, new alert or comment writes a new full row.
- **Pattern:** take the newest row per incident first, then count. `IncidentName` is unique; `IncidentNumber` is per workspace, so it can collide across workspaces.

```kusto
SecurityIncident
| where TimeGenerated > ago(14d)
| summarize arg_max(TimeGenerated, *) by IncidentName           // newest version of each incident
| where not(tostring(Labels) has "Redirected")                  // merged sources, see 2.3 (verify how the tag appears)
| extend OwnerUpn = tostring(Owner.userPrincipalName)           // Owner is dynamic (verify the property name)
| summarize Incidents = count() by Status, Severity
```

```kusto
SecurityAlert
| where TimeGenerated > ago(14d)
| summarize arg_max(TimeGenerated, *) by SystemAlertId           // one row per alert, newest status
| summarize Alerts = count() by ProductName, AlertSeverity
```

- **Say it:** "12 incidents (newest version each, merged sources excluded) at 2026-12-01 09:30 UTC, from SecurityIncident." Not "37 incidents".

### 2.2 The newest incident row can have empty AlertIds

- **Pitfall:** after `arg_max`, you read `AlertIds` from the newest row and count alerts. Some incidents show **zero** alerts although older rows listed three.
- **Why:** not every update row repeats the full alert list. An update that only changes status or owner can carry an empty array, and the 150-alert cap per Sentinel incident truncates very large Defender incidents.
- **Pattern:** take status and owner from the newest row, but take alerts from the **union of all versions**.

```kusto
let Window = 14d;
let Latest = SecurityIncident
    | where TimeGenerated > ago(Window)
    | summarize arg_max(TimeGenerated, *) by IncidentName;
let AllVersionAlerts = SecurityIncident
    | where TimeGenerated > ago(Window)
    | mv-expand AlertId = AlertIds to typeof(string)
    | where isnotempty(AlertId)
    | summarize AlertIdsAllVersions = make_set(AlertId, 500) by IncidentName;
Latest
| join kind=leftouter AllVersionAlerts on IncidentName
| project IncidentNumber, Title, Status, Severity,
          AlertsAllVersions = array_length(AlertIdsAllVersions), AlertsNewestRow = array_length(AlertIds)
```

- **Say it:** "Incident 101: 3 alerts (union of all versions of SecurityIncident.AlertIds, joined to SecurityAlert), newest row lists 0."

### 2.3 Why alert counts differ, and how to say a number

- **Pitfall:** the portal says 9 alerts, your query says 7, a colleague's query says 12. Everyone argues about who is right.
- **Why:** they count different things at different times. Documented reasons:

| Reason | What happens | What to do |
|---|---|---|
| Late correlation | Defender adds alerts to an incident minutes or hours later | State the time of your count |
| **Merged incidents** | The source incident's alerts move to the target; the source is closed with a **`Redirected`** tag | Drop sources from incident counts; count alerts once under the target |
| Merges that never happen | Defender does not merge if one incident is closed, owners or classifications differ, the entity limit is reached, or device groups differ | Pivot yourself (2.4) |
| Manual moves | An analyst moved an alert to another incident | Count from the newest state |
| Incident creation off | A rule raises alerts but no incident (lab alert `a7`) | Count `SecurityAlert` as well as incidents |
| 150-alert cap | A Sentinel incident holds at most 150 alerts; a Defender incident can hold more | Count in Defender advanced hunting for huge incidents |
| Tuning / hidden alerts | Alert tuning (suppression) rules resolve or hide alerts | Check the tuning rules before saying "no alerts" |
| RBAC / device groups | You only see devices and alerts your role allows | Say whose view the count is |
| Ingestion lag | Rows arrive minutes after the event | Leave a margin; re-run before you close |
| Escalation incidents without entities | Some incidents (for example created by automation or escalation) carry no entities, so they never correlate | Link them by hand |

- **Pattern:** the lab's `count_phrase()` is the habit. Always count deduped rows and name the table.
- **Say it:** "**7 alerts at 2026-12-01 09:30 UTC, from SecurityAlert (arg_max by SystemAlertId); 6 of them in incidents, from SecurityIncident (all versions).**" The difference (here an alert from a rule with incident creation off) is part of the answer.

### 2.4 Related incidents: pivot, repeat, stop at 3 hops

- **Pitfall:** you investigate incident 201 alone, although the same IP was in 202 and the user from 202 was in 203. Or the opposite: everything looks related because every mail incident shares your own domain and your mail relay's IP.
- **Why:** correlation is incomplete (2.3), so related incidents stay separate. Shared **infrastructure** entities (own domains, mail relays, proxies, NAT) link everything to everything.
- **Pattern:** pivot on the entities of the current set, minus noise. Repeat with the **new** incident numbers until nothing new appears, at most **3 hops**, and report whether the limit cut you off.

```kusto
// One hop. Run again with the new incident numbers added to Seen and their entities added to Pivots (max 3 hops)
let Seen = dynamic([201]);                                         // incidents already in the case
let Pivots = dynamic(["203.0.113.10", "ana@example.com"]);         // entities of the current set, noise removed
// noise to remove before building Pivots: your own domains (example.com) and mail-relay IPs (198.51.100.25)
let AlertToIncident = SecurityIncident
    | where TimeGenerated > ago(14d)
    | mv-expand AlertId = AlertIds to typeof(string)
    | where isnotempty(AlertId)
    | distinct IncidentNumber, AlertId;
SecurityAlert
| where TimeGenerated > ago(14d)
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| where Entities has_any (Pivots)
| join kind=inner AlertToIncident on $left.SystemAlertId == $right.AlertId
| where IncidentNumber !in (Seen)
| summarize Alerts = dcount(SystemAlertId), Titles = make_set(AlertName, 5) by IncidentNumber
```

- **Say it:** "From incident 201: 202 (hop 1, shared IP 203.0.113.10), 203 (hop 2, shared account), 204 (hop 3, shared domain). Stopped at the 3-hop limit with more to check. Excluded as noise: example.com, 198.51.100.25."

### 2.5 EmailEvents has several rows per message and recipient

- **Pitfall:** "the phish reached 40 mailboxes" when it reached 17; "it is in quarantine" when only some copies are.
- **Why:** `EmailEvents` can write more than one row for the same message and recipient (for example as delivery details update). The location **at delivery** is in `DeliveryLocation`; later moves (ZAP, admin purge, user moves) are written to **`EmailPostDeliveryEvents`**. `OriginalThreatTypes` is the verdict **at the time of delivery**, `ThreatTypes` may be newer.
- **Pattern:** dedupe per `NetworkMessageId` + recipient, then overlay the newest post-delivery event.
- **Which time column (checked on Microsoft Learn, 30 Dec 2026):** in **Defender advanced hunting** the event time is `Timestamp` (the EmailEvents schema page lists it). In **Sentinel / Log Analytics**, filter on `TimeGenerated`: the Azure Monitor reference page for `EmailEvents` lists `TimeGenerated` and no `Timestamp`, and analytics rules use `TimeGenerated` for their lookback. Microsoft's advanced-hunting page adds a known issue for Defender tables **streamed** to Log Analytics: the two columns can differ, and a row that arrives more than 48 hours late gets `TimeGenerated` set to the ingestion time, so use `Timestamp` for the real event time when the streamed row has it. Run `EmailEvents | getschema` in your workspace to see which columns you really have, and name the column in your timeline. Microsoft's streaming advice for one row per email and recipient is the same `arg_max(TimeGenerated, *)` used below. `LatestDeliveryLocation` and `LatestDeliveryAction` are **not** sent by the Streaming API, so in Sentinel they can be empty: that is why the query falls back to `EmailPostDeliveryEvents`.

```kusto
let Window = 2d;
EmailEvents
| where TimeGenerated > ago(Window)
| summarize arg_max(TimeGenerated, *) by NetworkMessageId, RecipientEmailAddress
| join kind=leftouter (
    EmailPostDeliveryEvents
    | where TimeGenerated > ago(Window)
    | summarize arg_max(TimeGenerated, *) by NetworkMessageId, RecipientEmailAddress
    | project NetworkMessageId, RecipientEmailAddress, PostTime = TimeGenerated, PostAction = ActionType, PostLocation = DeliveryLocation
  ) on NetworkMessageId, RecipientEmailAddress
| extend CurrentLocation = coalesce(PostLocation, LatestDeliveryLocation, DeliveryLocation)
| project TimeGenerated, RecipientEmailAddress, SenderFromAddress, Subject,
          VerdictAtDelivery = OriginalThreatTypes, ThreatTypes, DeliveryLocation, CurrentLocation, PostAction, PostTime
```

- **Say it:** "2 recipients (deduped per NetworkMessageId + recipient) at 10:30 UTC, from EmailEvents + EmailPostDeliveryEvents: 1 moved to Quarantine by ZAP, **1 still in the inbox**."

### 2.6 URL clicks and QR codes

- **Pitfall:** "nobody clicked, `UrlClickEvents` is empty", or "both recipients clicked".
- **Why:** Safe Links records clicks it can see. A **QR code scanned on a personal phone** and many **URLs inside attachments** leave **no click row** at all. And a join on `NetworkMessageId` alone attaches one person's click to every recipient of the message.
- **Pattern:** join clicks on `NetworkMessageId` **and** recipient. When there is no click row, look for the **sign-in** instead (2.7).

```kusto
let Window = 2d;
EmailEvents
| where TimeGenerated > ago(Window)
| summarize arg_max(TimeGenerated, *) by NetworkMessageId, RecipientEmailAddress
| extend Upn = tolower(RecipientEmailAddress)
| join kind=leftouter (
    UrlClickEvents
    | where TimeGenerated > ago(Window)
    | project ClickTime = TimeGenerated, NetworkMessageId, Upn = tolower(AccountUpn), Url, ActionType, IsClickedThrough
  ) on NetworkMessageId, Upn                                      // message AND recipient
| project RecipientEmailAddress, Subject, ClickTime, Url, ActionType, IsClickedThrough
```

- **Say it:** "1 of 2 recipients has a click row (UrlClickEvents joined on NetworkMessageId + recipient). Absence of a click row does not exclude a QR scan or an attachment link."

### 2.7 Hunt: QR-code phish to mobile sign-in within 2 h

- **Pitfall:** QR phish is reported as "blocked, no clicks" while the user already gave their password on a phone.
- **Why:** see 2.6. Defender extracts URLs from QR codes: `EmailUrlInfo.UrlLocation == "QRCode"` marks them. That gives you the start of the chain; the sign-in gives you the end.
- **Pattern:** delivered mail with a QR URL → the recipient's successful **mobile** sign-in within 2 hours. Flag unmanaged devices and new ASNs.

```kusto
let Window = 2d;
let QrMail = EmailUrlInfo
    | where TimeGenerated > ago(Window) and UrlLocation == "QRCode"
    | distinct NetworkMessageId, Url
    | join kind=inner (
        EmailEvents
        | where TimeGenerated > ago(Window) and DeliveryAction == "Delivered"
        | summarize arg_max(TimeGenerated, *) by NetworkMessageId, RecipientEmailAddress
        | project MailTime = TimeGenerated, NetworkMessageId, Upn = tolower(RecipientEmailAddress), Subject
      ) on NetworkMessageId;
SigninLogs
| where TimeGenerated > ago(Window) and ResultType == "0"
| extend Upn = tolower(UserPrincipalName), OS = tostring(DeviceDetail.operatingSystem), Managed = tostring(DeviceDetail.isManaged)
| where OS has_any ("iOS", "Android")
| join kind=inner QrMail on Upn
| where TimeGenerated between (MailTime .. MailTime + 2h)
| project MailTime, SigninTime = TimeGenerated, Upn, Subject, Url, OS, Managed, IPAddress, AutonomousSystemNumber, AppDisplayName
```

- **Say it:** "1 user signed in on an unmanaged iOS device 16 minutes after a QR-code mail (EmailUrlInfo UrlLocation=QRCode + EmailEvents + SigninLogs, last 2 days). No click row exists for it." See also [quishing](../../cheat-sheets/03-attacks-and-detection-signals.md#qr-code-phishing-quishing).

### 2.8 Non-interactive sign-ins store JSON as strings

- **Pitfall:** `AADNonInteractiveUserSignInLogs | extend Country = LocationDetails.countryOrRegion` returns empty or fails, so "the token was used from the same country" is never checked.
- **Why:** in `SigninLogs`, `LocationDetails` and `DeviceDetail` are `dynamic`. In `AADNonInteractiveUserSignInLogs` they are **`string`** (Azure Monitor table reference). A `union` of the two gives you both shapes.
- **Pattern:** `parse_json` first.

```kusto
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(1d)
| extend Loc = parse_json(LocationDetails), Dev = parse_json(DeviceDetail)
| extend Country = tostring(Loc.countryOrRegion), City = tostring(Loc.city),
         OS = tostring(Dev.operatingSystem), DeviceId = tostring(Dev.deviceId)
| summarize Signins = count() by UserPrincipalName, Country, OS
```

- **Say it:** "Country taken from parsed LocationDetails in AADNonInteractiveUserSignInLogs" so the reader knows you did not read an empty field.

### 2.9 RiskLevelDuringSignIn can be "hidden"

- **Pitfall:** a rule `where RiskLevelDuringSignIn in ("medium", "high")` never fires, and everyone assumes there was no risky sign-in.
- **Why:** risk details need Entra ID P2 (Identity Protection). Without it, the column shows **`hidden`**, and every risk-based detection silently does nothing.
- **Pattern:** a control query before you trust any risk-based rule.

```kusto
SigninLogs
| where TimeGenerated > ago(7d)
| summarize Signins = count() by RiskLevelDuringSignIn, RiskLevelAggregated
// if everything is "hidden" or "none", risk-based rules are no-ops: use ASN / device / behaviour rules instead
```

- **Say it:** "Risk-based detection not available: RiskLevelDuringSignIn is 'hidden' for 100% of SigninLogs rows in the last 7 days." That is a gap to report, not a clean result.

### 2.10 A Conditional Access block proves the password was right

- **Pitfall:** "53003, blocked, nothing to see." The account goes back in the queue as a failed attempt.
- **Why:** Conditional Access is evaluated **after** first-factor authentication. AADSTS **53003** (blocked by Conditional Access) and **53000** (device not compliant) mean the first factor passed. If that factor was a password, the attacker has it. Wrong passwords show 50126.
- **Pattern:** flag CA blocks as "credential known", then check `AuthenticationDetails` to confirm the first factor was a password.

```kusto
SigninLogs
| where TimeGenerated > ago(1d) and ResultType in ("53000", "53003")
| summarize Blocks = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated),
            Codes = make_set(ResultType), IPs = make_set(IPAddress, 10), ASNs = make_set(tostring(AutonomousSystemNumber), 10)
          by UserPrincipalName
| extend Flag = "first factor passed, CA blocked the token: treat the password as known (confirm in AuthenticationDetails)"
```

- **Say it:** "eve@example.com: 53003 at 11:22 UTC from 203.0.113.66 (SigninLogs). The password was correct; reset it and revoke sessions even though access was blocked." A 53000 from the user's own unmanaged phone is often benign: ask them.

### 2.11 Help-desk / vishing chain: dedupe resets, then hunt

- **Pitfall:** "4 password resets for 2 users" in the report, and the reset → attacker sign-in chain goes unnoticed among them.
- **Why:** one admin reset writes **more than one audit row**: the admin's action ("Reset password (by admin)") and a row written by the reset service itself ("Reset user password", actor is an app, not a person). Count them once, keep the human actor. The Entra activity reference lists "Reset password", "Reset password (by admin)" and "Admin deleted security info"; check the exact strings with `distinct OperationName`.
- **Pattern:** dedupe resets per target in a short bin, then: reset or "Admin deleted security info" → a successful sign-in on an **unmanaged** device from an ASN the user never used, within 2 h.

```kusto
let Resets = AuditLogs
    | where TimeGenerated > ago(1d)
    | where OperationName has_any ("Reset password", "Reset user password") or OperationName == "Admin deleted security info"
    | extend Target = tolower(tostring(TargetResources[0].userPrincipalName)),
             Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
    | summarize ResetTime = min(TimeGenerated), Ops = make_set(OperationName), Actors = make_set(Actor)
          by Target, bin(TimeGenerated, 5m);                       // one reset per user per 5 minutes
let Known = SigninLogs
    | where TimeGenerated between (ago(30d) .. ago(1d)) and ResultType == "0"
    | summarize KnownASNs = make_set(tostring(AutonomousSystemNumber), 50) by Upn = tolower(UserPrincipalName);
SigninLogs
| where TimeGenerated > ago(1d) and ResultType == "0"
| extend Upn = tolower(UserPrincipalName), Asn = tostring(AutonomousSystemNumber), Managed = tostring(DeviceDetail.isManaged)
| where Managed != "true"
| join kind=inner Resets on $left.Upn == $right.Target
| where TimeGenerated between (ResetTime .. ResetTime + 2h)
| join kind=leftouter Known on Upn
| where coalesce(array_length(KnownASNs), 0) == 0 or not(set_has_element(KnownASNs, Asn))
| project ResetTime, SigninTime = TimeGenerated, Upn, Ops, Actors, IPAddress, Asn, AppDisplayName
// then join your ITSM / call records: was the caller verified by a callback on the directory number?
```

- **Say it:** "2 resets (deduped from 4 AuditLogs rows) at 12:00 UTC; 1 followed by an unmanaged sign-in from a new ASN within 40 minutes (AuditLogs + SigninLogs)." Background: [vishing before an MFA reset](../../cheat-sheets/03-attacks-and-detection-signals.md#52-vishing-before-an-mfa-reset--gap-extra-depth).

### 2.12 Network Protection in audit mode

- **Pitfall:** "the domain is on our block list, so users are safe."
- **Why:** Defender for Endpoint custom URL/IP indicators are enforced in **Microsoft Edge** by SmartScreen. In **other browsers** they depend on **Network Protection in block mode**. With Network Protection in **audit** mode, Chrome or Firefox users reach the site and you get only an audit event (verify current behaviour for your platform and version).
- **Pattern:** check the mode and what is actually happening before you trust a block list.

```kusto
DeviceEvents
| where TimeGenerated > ago(7d) and ActionType startswith "ExploitGuardNetworkProtection"   // verify ActionType values
| summarize Events = count(), Devices = dcount(DeviceId) by ActionType, InitiatingProcessFileName
// "...Audited" for chrome.exe / firefox.exe with no "...Blocked": the indicator is not enforced outside Edge
```

- **Say it:** "Indicator enforced in Edge only: Network Protection is in audit mode on N devices (DeviceEvents, 7 days)." Then raise the mode change as a ticket.

### 2.13 Over-broad custom indicators

- **Pitfall:** someone adds a whole URL-shortener or link-tracking domain as an indicator because one phish used it. A major vendor's legitimate mail uses the same domain, and the queue floods.
- **Why:** an indicator matches the domain, not the intent. Shared infrastructure (shorteners, mail tracking, CDNs, file-sharing) serves good and bad content.
- **Pattern:** find the flooding rule, then narrow the indicator to the full URL or path, set an expiry date, and record the owner.

```kusto
SecurityAlert
| where TimeGenerated > ago(7d)
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| summarize Alerts = count(), Entities = dcount(CompromisedEntity) by AlertName, ProductName
| top 10 by Alerts desc
```

- **Say it:** "One indicator produced 61% of alerts this week (SecurityAlert, deduped)." The fix is the indicator, not more analysts.

### 2.14 Cloud benign-true-positive noise

- **Pitfall:** the same cloud alert every day, closed every day.
- **Why:** **agentless** cloud scans re-raise the same finding on every scan. **Azure VM Run Command** used by admins or automation looks like remote execution (it is). **Managed data-platform autoscaling** creates "expensive compute" in the platform's **managed resource groups**, which looks like cryptomining. They are benign true positives: the detection is right, the activity is approved.
- **Pattern:** measure the repeat, then add the **narrowest** exclusion (alert type + exact resource or managed resource group + the known automation identity), with an owner and an expiry. Write down the risk: an attacker who uses the same Run Command on the same VM is now hidden.

```kusto
SecurityAlert
| where TimeGenerated > ago(14d)
| where ProductName has "Defender for Cloud" or ProductName == "Azure Security Center"   // verify ProductName
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| summarize Alerts = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Days = dcount(bin(TimeGenerated, 1d))
          by AlertName, CompromisedEntity
| where Days >= 5
```

- **Say it:** "Same alert on the same resource on 12 of 14 days (SecurityAlert, deduped): candidate for a scoped suppression; risk accepted by <owner>."

### 2.15 Query tools clip the window and cap rows

- **Pitfall:** an MCP server, API wrapper or AI agent tool returns "0 rows in 7 days" when it only searched 24 hours. Or an advanced hunting union returns the first N rows and the rest is silently missing.
- **Why:** some query tools apply a **default time range** (often 24 h) unless you pass one explicitly. Defender advanced hunting covers **30 days** of data and has **row and time limits** per query (verify the current quotas). Heavy unions hit them first.
- **Pattern:** pass the window explicitly, print the earliest and latest row you got back, and split heavy unions by table or by day.

```kusto
SigninLogs
| where TimeGenerated between (datetime(2026-11-24) .. datetime(2026-12-01))     // explicit, not the tool default
| summarize Rows = count(), Earliest = min(TimeGenerated), Latest = max(TimeGenerated)
// if Earliest is about 24 h before Latest, the tool clipped your window
```

- **Say it:** "0 rows for 2026-11-24 to 2026-12-01 (explicit window; control query returned rows for the same table)." That is the [absence is not exoneration](../05-soc-fundamentals/02-alert-triage.md#23-the-triage-checklist-use-it-every-time) rule.

### 2.16 Diagnostic logs live somewhere else

- **Pitfall:** "no Key Vault access in Sentinel, so the secret was not read."
- **Why:** resource **diagnostic settings** are set per resource. Teams often send them to a different Log Analytics workspace (or a storage account) with **shorter retention** than Sentinel.
- **Pattern:** check the resource's diagnostic setting, then check how far back the data really goes.

```kusto
union withsource = SourceTable AzureDiagnostics, AzureActivity
| where TimeGenerated > ago(90d)
| summarize Rows = count(), Earliest = min(TimeGenerated) by SourceTable
// for another workspace: workspace("<name or id>").AzureDiagnostics  (needs read access to it)
```

- **Say it:** "Key Vault data-plane logs: not in the Sentinel workspace; they go to <workspace> with 30 days retention. Not checked beyond that." Name what you did not see.

### 2.17 Your own analysis shows up in the logs

- **Pitfall:** your sandbox detonation, URL reputation lookups, the AI agent's queries or your test sign-in appear as "new activity" in the next analyst's timeline.
- **Why:** investigation tools act through real identities and IPs. The logs do not know it was you.
- **Pattern:** keep your SOC identities and egress IPs in a watchlist, and **label** (do not silently drop) that activity.

```kusto
let SocIdentities = dynamic(["soc-agent@example.com", "analyst1@example.com"]);   // from a watchlist
let SocEgressIPs = dynamic(["198.51.100.50"]);
SigninLogs
| where TimeGenerated > ago(1d)
| extend IsOurOwnActivity = UserPrincipalName in~ (SocIdentities) or IPAddress in (SocEgressIPs)
| summarize Signins = count() by IsOurOwnActivity, AppDisplayName
// LAQueryLogs (if enabled) records the queries themselves (verify it is on in your workspace)
```

- **Say it:** "3 lookups to the phish URL at 10:40-10:42 UTC were ours (SOC egress IP, proxy logs)."

### 2.18 Check the ASN before "impossible travel"

- **Pitfall:** GB at 09:00, US at 09:20, alert raised, user woken up. It was the corporate SASE or VPN.
- **Why:** SASE / secure web gateway / VPN egress IPs belong to the provider's network and often **geolocate to a cloud region** far from the user. The country changes; the user did not move.
- **Pattern:** check the ASN of both sign-ins against your corporate egress list before calling it travel. Microsoft's own SASE is visible in `IsThroughGlobalSecureAccess`.

```kusto
let CorporateEgressASNs = dynamic(["64510"]);            // your SASE / VPN provider ASNs, from a watchlist
SigninLogs
| where TimeGenerated > ago(1d) and ResultType == "0"
| extend Asn = tostring(AutonomousSystemNumber)
| sort by UserPrincipalName asc, TimeGenerated asc
| extend PrevUser = prev(UserPrincipalName), PrevCountry = prev(Location), PrevTime = prev(TimeGenerated), PrevAsn = prev(Asn)
| where UserPrincipalName == PrevUser and Location != PrevCountry and (TimeGenerated - PrevTime) <= 60m
| extend Verdict = iff(Asn in (CorporateEgressASNs) or PrevAsn in (CorporateEgressASNs) or IsThroughGlobalSecureAccess,
                       "corporate egress, not travel", "investigate")
| project UserPrincipalName, PrevCountry, Location, PrevTime, TimeGenerated, PrevAsn, Asn, Verdict
```

- **Say it:** "GB → US in 20 min for jo@example.com: second sign-in from corporate egress AS64510, not travel (SigninLogs)."

> **From DBA to security**
> - **`arg_max(TimeGenerated, *) by key` is "latest version of each row"**: the `ROW_NUMBER() OVER (PARTITION BY key ORDER BY ts DESC) = 1` pattern you used on audit and history tables.
> - **SecurityIncident is a journal table**, like a flashback or history table. Counting it without dedupe is counting redo entries and calling them rows.
> - **Merged incidents are like a row moved to another partition**: count it where it lives now, once.
> - **"Window clipped by the tool"** is the same lesson as a report that silently used yesterday's partition only. Always print min and max of the date column.

---

## 3. Hands-on

### 3.1 Run the lab

```bash
python cybersecurity-track/06-siem-sentinel-splunk/lab/sentinel_pitfalls.py
```

Real output:

```text
== 1. SecurityIncident / SecurityAlert: one row per update ==
naive  : SecurityIncident | count            -> 9 'incidents'
correct: arg_max by IncidentNumber, no merged -> 3 incidents {'Active': 1, 'Closed': 1, 'New': 1}
naive  : AlertIds of newest rows only         -> 3 alerts
correct: union AlertIds over all versions     -> 6 alerts {101: ['a1', 'a2', 'a3'], 103: ['a4', 'a5'], 104: ['a6']}
naive  : SecurityAlert | count                -> 9 'alerts'
say it : 7 alerts at 2026-12-01 09:30 UTC, from SecurityAlert (arg_max by SystemAlertId)
         6 alerts in incidents at 2026-12-01 09:30 UTC, from SecurityIncident (all versions)
         (the difference is a7: its rule has incident creation off)

== 2. Related incidents from 201 (max 3 hops) ==
no exclusions  : [202, 205, 207, 203, 204] (own domain and mail relay link everything)
hop 1: incident 202 via ip=203.0.113.10
hop 2: incident 203 via account=ben@example.com
hop 3: incident 204 via domain=lure.example.net
stopped by the 3-hop limit with more to find: True

== 3. EmailEvents dedupe + current location ==
naive rows: 6  message+recipient pairs: 4
  ana@example.com    verdict at delivery=none  now=Quarantine   Phish ZAP
  ben@example.com    verdict at delivery=none  now=Inbox/folder

== 4. Clicks and QR codes ==
join on NetworkMessageId only    : clicked = ['ana@example.com', 'ben@example.com']
join on message AND recipient    : clicked = ['ana@example.com']
QR mail -> mobile sign-in: cara@example.com iOS AS64501 managed=False 16 min after delivery (no click row)

== 5. Conditional Access block = the password was right ==
  eve@example.com    53003 (blocked by Conditional Access) from 203.0.113.66: treat the password as known
  gail@example.com   53000 (device not compliant) from 203.0.113.40: treat the password as known

== 6. Help-desk reset chain ==
naive reset rows: 4  deduped resets: 2
  hana@example.com unmanaged sign-in from new AS64502 after ['Admin deleted security info', 'Reset password (by admin)']

== 7. Impossible travel: check the ASN first ==
  jo@example.com   GB -> US in 20 min: corporate egress, not travel
  kim@example.com  GB -> BR in 30 min: investigate
```

Read it as a SOC report: 9 rows became 3 incidents and 7 alerts; ben still has the phish in his inbox; cara gave her password on a phone without a click row; eve's password is known to the attacker although she was "blocked"; jo did not travel.

Run the tests (24 for this lab, 70 for the module):

```bash
python -m pytest cybersecurity-track/06-siem-sentinel-splunk -p no:cacheprovider
```

### 3.2 Break it yourself

1. In `related_incidents()`, call it with `exclude_noise=False` and `max_hops=10`. How many incidents end up "related"? Which entity did it?
2. Delete the `POST_DELIVERY_EVENTS` row. What does the report now say about ana's copy, and why is that dangerous?
3. Change `dedupe_resets()` to keep the **first** row's actor without the `app:` check, then swap the two rows' times (the test `test_service_row_first_still_keeps_human_actor` does this). Who "did" the reset now?
4. Add `64496` to `CORPORATE_EGRESS_ASNS`. What happens to kim's alert? That is the risk of an over-broad egress list.

### 3.3 In a real tenant (read-only)

Run 2.1 and 2.2 on the last 14 days. Write down: rows, incidents after dedupe, incidents whose newest row has 0 alerts, and merged sources. Then write one sentence in the "N at <time>, from <tables>" form. Run 2.9 and record whether risk data is available to you.

---

## 4. Real-world scenarios

**Scenario 1: "How many incidents did we have last week?"** The dashboard tile says 212. *Investigate:* the tile counts `SecurityIncident` rows. *Do:* rebuild it with `arg_max(TimeGenerated, *) by IncidentName`, drop `Redirected` sources, show status from the newest row. Answer: "71 incidents at Monday 09:00 UTC, from SecurityIncident (newest version, merged excluded)".

**Scenario 2: "QR phish, zero clicks, close it?"** *Investigate:* `EmailUrlInfo` shows `UrlLocation == "QRCode"`, `UrlClickEvents` has no rows, the 2.7 hunt finds one recipient signing in on an iPhone 16 minutes later from a new ASN. *Do:* revoke sessions, reset, check inbox rules and MFA methods, and purge the remaining copies (2.5 shows two still in inboxes).

**Scenario 3: "Impossible travel for the CFO."** *Investigate:* the second sign-in's ASN is the company's SASE provider. *Do:* close as benign with the ASN as evidence, and add the ASN to the egress watchlist if it is missing. Do not add the whole country.

---

## 5. Common mistakes

- Counting `SecurityIncident` or `SecurityAlert` rows as incidents or alerts.
- Reading `AlertIds` from the newest row only.
- Reporting a count without time and tables.
- Linking incidents through your own domain or mail relay.
- Counting `EmailEvents` rows as recipients, or taking the location at delivery as the current location.
- Filtering Sentinel email tables on `Timestamp` (the Azure Monitor reference lists `TimeGenerated`; `Timestamp` is the advanced hunting column), or trusting `TimeGenerated` as the event time for streamed rows that arrived more than 48 hours late.
- Joining clicks on `NetworkMessageId` only; treating "no click row" as "no click".
- Treating 53000/53003 as a failed attack.
- Trusting risk-based rules without checking for `hidden`.
- Trusting a block list while Network Protection is in audit mode.
- Accepting a tool's default time window.
- Calling impossible travel without checking the ASN.

---

## 6. Interview questions

<details><summary><b>Q1. Why does `SecurityIncident | count` not give the number of incidents?</b></summary>
The table writes a new row for every update (status, owner, alerts, comments). Dedupe with `summarize arg_max(TimeGenerated, *) by IncidentName` first, take status and owner from that newest row, and exclude merged sources tagged `Redirected`.
</details>

<details><summary><b>Q2. An incident shows 0 alerts in your query but 3 in the portal. Why?</b></summary>
The newest row's `AlertIds` can be empty while older rows list the alerts. Union `AlertIds` over all versions of the incident (`mv-expand`, then `make_set`), and remember late correlation, merges and the 150-alert cap.
</details>

<details><summary><b>Q3. What happens to the source incident when Defender merges incidents?</b></summary>
Its alerts and tags move to the target incident, it is closed automatically and gets a `Redirected` tag. It disappears from the Defender portal but stays visible (closed) in Sentinel. Count its alerts once, under the target.
</details>

<details><summary><b>Q4. How do you find related incidents without drowning in noise?</b></summary>
Pivot on the entities of the current incidents, minus infrastructure noise (own domains, mail relays, proxies). Repeat with the new incidents until nothing new appears or 3 hops, and say whether the limit stopped you.
</details>

<details><summary><b>Q5. A user received a QR-code phish and there is no click. Are they safe?</b></summary>
Not yet. A QR code scanned on a phone leaves no Safe Links click row. Hunt for the recipient's mobile sign-in within about 2 hours of delivery, especially from a new ASN or an unmanaged device.
</details>

<details><summary><b>Q6. What does a 53003 tell you?</b></summary>
Conditional Access blocked the sign-in after the first factor succeeded. If the first factor was a password, the password is correct and known to whoever tried. Reset it and revoke sessions.
</details>

<details><summary><b>Q7. Your risk-based detection never fires. What do you check?</b></summary>
`RiskLevelDuringSignIn` and `RiskLevelAggregated` values. If they are `hidden`, the tenant lacks the licence for risk details and the rule is a no-op. Report it as a coverage gap and use behaviour rules.
</details>

<details><summary><b>Q8. How do you phrase a count in an incident report?</b></summary>
"N alerts at <time>, from <tables>", with how you deduped. Counts differ between portal, Sentinel and Defender because of correlation timing, merges, caps, tuning, RBAC and ingestion lag, so the time and source make the number checkable.
</details>

<details><summary><b>Q9. Impossible travel: GB then US 20 minutes later. First step?</b></summary>
Check the ASN of both sign-ins. Corporate SASE/VPN egress often geolocates to a cloud region. If it is your egress, it is not travel.
</details>

<details><summary><b>Q10. Why must an exclusion for Azure VM Run Command be narrow?</b></summary>
Because an attacker can use Run Command too. Scope it to the alert type, the exact resource and the known automation identity, with an owner and an expiry, and write down the accepted risk.
</details>

---

## 7. Checklist

- [ ] I dedupe `SecurityIncident`, `SecurityAlert` and `EmailEvents` before counting.
- [ ] I count alerts over all incident versions and handle `Redirected` sources.
- [ ] I write every count as "N at <time>, from <tables>".
- [ ] I can run a 3-hop related-incident pivot with noise exclusions.
- [ ] I can hunt QR-code phish to mobile sign-in, and I join clicks on message + recipient.
- [ ] I treat 53000/53003 as "password was right".
- [ ] I check risk-field licensing, Network Protection mode, tool time windows and log location before saying "nothing found".
- [ ] I check the ASN before calling impossible travel.
- [ ] `python -m pytest cybersecurity-track/06-siem-sentinel-splunk -p no:cacheprovider` passes.

## 8. References

- Microsoft Learn, Azure Monitor table reference: [SecurityIncident](https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityincident), [EmailEvents](https://learn.microsoft.com/azure/azure-monitor/reference/tables/emailevents), [EmailPostDeliveryEvents](https://learn.microsoft.com/azure/azure-monitor/reference/tables/emailpostdeliveryevents), [EmailUrlInfo](https://learn.microsoft.com/azure/azure-monitor/reference/tables/emailurlinfo), [UrlClickEvents](https://learn.microsoft.com/azure/azure-monitor/reference/tables/urlclickevents), [SigninLogs](https://learn.microsoft.com/azure/azure-monitor/reference/tables/signinlogs), [AADNonInteractiveUserSignInLogs](https://learn.microsoft.com/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs).
- Microsoft Learn, [EmailUrlInfo in advanced hunting](https://learn.microsoft.com/defender-xdr/advanced-hunting-emailurlinfo-table) (the `UrlLocation == "QRCode"` tip).
- Microsoft Learn, [EmailEvents in advanced hunting](https://learn.microsoft.com/defender-xdr/advanced-hunting-emailevents-table) (`Timestamp`; columns not in the Streaming API; `arg_max(TimeGenerated, *)` in a SIEM) and [Advanced hunting with Microsoft Sentinel data in Microsoft Defender](https://learn.microsoft.com/defender-xdr/advanced-hunting-microsoft-defender) (known issue: `Timestamp` vs `TimeGenerated` for streamed tables, 48 hours).
- Microsoft Learn, [Alert correlation and incident merging in the Microsoft Defender portal](https://learn.microsoft.com/defender-xdr/alerts-incidents-correlation).
- Microsoft Learn, [Microsoft Defender XDR integration with Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/microsoft-365-defender-sentinel-integration) (150-alert limit).
- Microsoft Learn, [Microsoft Entra authentication and authorization error codes](https://learn.microsoft.com/entra/identity-platform/reference-error-codes) (50126, 53000, 53003, 50074, 50140).
- Microsoft Learn, [Microsoft Entra audit log activity reference](https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities).
- Microsoft Learn, [Entity names in KQL](https://learn.microsoft.com/kusto/query/schema-entities/entity-names) (keywords as identifiers).
- RFC 5737 (documentation IPv4 ranges) and RFC 5398 (documentation ASNs 64496-64511), used for the fake data.

---

← [05 · KQL and SPL cheat sheet](05-kql-spl-cheat-sheet.md) · [Module 06 README](README.md) · [07 · Splunk knowledge objects, lookups, alerts and dashboards](07-splunk-knowledge-objects-lookups-and-dashboards.md) →
