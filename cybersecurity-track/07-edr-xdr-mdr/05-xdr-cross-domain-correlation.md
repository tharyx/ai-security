# 05. XDR: cross-domain correlation

> **Module:** 07 · EDR / XDR / MDR · **Week:** 11 · **Time:** ~3 hours
> **You will:** explain what XDR correlates and why, compare XDR with SIEM and SOAR, and list what must be true before XDR gives value.
> **Certification map:** SC-200 (Microsoft Defender XDR: incidents, email, identity and cloud apps); Security+ domain 4; CySA+ (correlation).

---

## 1. Why it matters in a SOC / cloud-security job

Attackers do not stay in one place. A single attack can touch an **email**, an **identity**, an **endpoint** and a **cloud app** within one hour. Four tools, four alerts, four tickets. Without correlation an analyst sees four small things, or worse, closes each one as "low".

- Your cloud-security role means identity and cloud-app signals matter as much as endpoint ones.
- Many companies you will interview with (or work for) use a vendor XDR portal as the main analyst screen.
- SC-200 is built around this idea: Defender XDR, Sentinel and KQL.

---

## 2. Understand it

![XDR joins signals into one incident](../../images/cyb-07-05-xdr-correlation.svg)

### 2.1 What "cross-domain" means

A *domain* is a type of security data. Typical XDR domains:

| Domain | Example signal |
|---|---|
| **Endpoint** | Office spawns PowerShell (EDR) |
| **Email / collaboration** | A phishing mail with a macro file was delivered; a user clicked a link |
| **Identity** | Sign-in from a new country; risky sign-in; a new MFA method added |
| **Cloud apps** | Mass download from file storage; new inbox forwarding rule |
| **Network / cloud workload** | Connection to a known C2 address; unusual container behavior |

XDR **joins** these on shared keys: **user, device, IP, file hash, URL, message ID, time**. The result is one **incident** with a timeline and an attack story.

Real output from a tiny join we ran on the lab's data plus two synthetic non-endpoint signals (email and identity). This is a toy, not the lab's code, but it shows the idea of joining by host:

```text
INCIDENT for WS-ACCT-07: 8 signals from 3 sources
   endpoint  EDR-001 Office app spawned PowerShell with an encoded command
   endpoint  EDR-002 LOLBin abuse: certutil downloads a file from a URL
   endpoint  EDR-002 LOLBin abuse: rundll32 loads code from a user-writable path or script
   endpoint  EDR-002 LOLBin abuse: mshta runs remote or script content
   endpoint  EDR-003 Service installed from a suspicious location
   endpoint  EDR-004 Non-system process read LSASS memory
   email     09:01 mail with invoice_Nov.docm delivered
   identity  09:20 sign-in from a new country
```

The email at 09:01 explains how the attack started. The new-country sign-in at 09:20 shows the stolen credentials *already being used*. Neither is visible in the EDR alone.

### 2.2 XDR vs SIEM vs SOAR

| | XDR | SIEM | SOAR |
|---|---|---|---|
| **Main job** | Detect and respond across the vendor's security products | Collect **any** log, search, report, meet compliance | Run automated playbooks |
| **Data** | Rich, structured, usually from the vendor's own sensors | Broad: firewalls, servers, apps, cloud, custom | Uses alerts from others |
| **Response** | Built-in (isolate, disable user, purge email) | Needs integration or SOAR | Its main job |
| **Strength** | Quick to value, deep detail, low noise | Flexibility and retention | Speed and consistency |
| **Weakness** | Weaker for third-party or custom data | Heavy tuning; analysts build correlation | Only as good as the playbooks |

In practice they **work together**. A common design is Defender XDR sending incidents to Microsoft Sentinel (a cloud SIEM/SOAR). Module 06 covers the SIEM side.

### 2.3 Native vs open XDR

- **Native XDR:** one vendor, its own sensors for endpoint, email, identity and cloud. Tight integration; deep data; lock-in.
- **Open (hybrid) XDR:** a platform that ingests *other vendors'* tools. More flexible; more integration work; data may be shallower.

Neither is "better". Choose by the tools you already own.

### 2.4 What makes XDR work (checklist)

1. **Sensors everywhere:** endpoint agent coverage on servers and laptops, not only some.
2. **Connectors on:** email, identity provider, cloud apps. Many are off by default or need licenses.
3. **Good identity data:** one user may have three names (UPN, SAM name, email). Entity matching needs clean identity.
4. **Time sync (NTP):** correlation by time breaks if clocks are wrong.
5. **Tuning and exclusions** reviewed regularly.
6. **Response permissions** agreed: what can run automatically?
7. **Retention** long enough for investigation (30 days is often too short for slow attacks).

### 2.5 Automated response in XDR

Typical automatic actions: isolate device, disable user, revoke sessions, soft-delete (purge) email from all mailboxes, block a file hash everywhere. Two cautions:

- Automation can break the business (disabling a CEO or a service account by mistake). Use *approval levels* and exclude critical accounts.
- Automated actions need **audit logs** and a human review of the first weeks.

### 2.6 Responding across Defender XDR workloads (SC-200)

These map to the SC-200 sections "Respond to alerts and incidents in Microsoft Defender XDR" and "Investigate Microsoft 365 activities to identify threats" (study guide checked 2026-12-30). All names, addresses and IDs below are FAKE.

**2.6.1 Defender for Office 365: Threat Explorer, ZAP, email remediation.** *SC-200:* "Investigate and remediate threats by using Microsoft Defender for Office 365, including automatic attack disruption".
- **Threat Explorer** (Plan 2) shows delivered, blocked and post-delivery email. Select messages and use **Take action**: move to Junk/Inbox/Deleted Items, **soft delete** (user and admin can recover it), **hard delete** (admins can recover it with single-item recovery). Approving needs the *Search and Purge* role. Two-step approval sends the request to the Action center **Pending** tab, and every action appears under **History**.
- **Zero-hour auto purge (ZAP)** moves or quarantines already-delivered mail that is later found to be malware, phishing or spam. It looks back **48 hours**, works only for Exchange Online mailboxes, and can be overridden by allow lists and mail flow rules. To see what ZAP did, filter Threat Explorer's **Additional action** column to *ZAP*.

```kusto
// FAKE: scope a phishing campaign before remediation
EmailEvents
| where SenderFromAddress == "billing@invoices.example" and Subject has "Invoice Nov"
| project Timestamp, NetworkMessageId, RecipientEmailAddress, DeliveryAction, LatestDeliveryLocation
```

- *Common mistake:* remediating only the reported mailbox. Scope by sender, URL and attachment hash across all recipients first. And remember that an allow-list entry for that sender can stop ZAP from acting.

**2.6.2 Defender for Identity: lateral movement, honeytokens, sensor coverage.** *SC-200:* "Investigate and remediate security alerts from Microsoft Defender for Identity" and "Investigate complex attacks, such as ... lateral movement".
- **Lateral movement paths** show how a non-sensitive account can reach a sensitive one through local-admin and session exposure. *Verify:* the standalone Defender for Identity article on lateral movement paths now redirects to the product index. Check the current Learn docs (identity inventory or Microsoft Security Exposure Management attack paths) for where this view lives today.
- **Honeytoken** tag (Settings → Identities): a dormant decoy user or device. Any sign-in from it raises an alert. **Sensitive** tags (Domain Admins and similar groups are tagged automatically) make detections such as "sensitive group change" work.
- **Sensor coverage:** the disable-user action for Active Directory accounts runs through the sensor on a domain controller. A DC without a sensor is a blind spot and also a place where you cannot respond. Watch the **Health issues** page.

```kusto
// FAKE: any activity by the decoy account is an incident
IdentityLogonEvents
| where AccountUpn == "svc-legacy-backup@corp.example"
| project Timestamp, ActionType, DeviceName, IPAddress, LogonType
```

- *Common mistake:* naming the honeytoken "honeytoken-admin" or giving it real privileges. Make it look like a forgotten service account that has no rights.

**2.6.3 Defender for Cloud Apps: OAuth app governance and session policies.** *SC-200:* "Investigate and remediate security risks identified by Microsoft Defender for Cloud Apps".
- **App governance** lists OAuth apps registered in Entra ID, Google and Salesforce, with their permissions, the users who consented, and flags such as *Highly privileged*, *Overprivileged*, *Unused* and *External unverified publishers*. Its alerts appear in Defender with detection source *App Governance*. Attack disruption can also act on a compromised OAuth app.
- **Session policies** (Conditional Access app control) let a user in while monitoring or controlling the session: *Monitor only*, *Block activities*, *Control file download (with inspection)*, *Control file upload (with inspection)*, with actions Audit / Block / Protect. They need Entra ID P1 and an Entra Conditional Access policy set to *Use Conditional Access App Control*.
- *Example action (FAKE):* the app "PDF-Helper-Pro" from an unverified publisher holds `Mail.ReadWrite` on 40 users → disable the app, remove the consents, review what its service principal did (see 2.6.5).
- *Common mistake:* a session policy that blocks downloads in the browser while the desktop sync client is still allowed. Pair it with an access policy for mobile and desktop apps.

**2.6.4 Microsoft Purview Audit and eDiscovery content search.** *SC-200:* "Investigate threats by using Microsoft Purview Audit" and "... by using Content search in Microsoft Purview eDiscovery".
- **Audit** answers "who did what": inbox rules, `MailItemsAccessed`, SharePoint downloads, admin changes. Audit (Standard) keeps **180 days**. E5 or audit add-on users get **one year** for Entra ID, Exchange and SharePoint by default. Records usually show up 60–90 minutes after the event, with no guaranteed time. You need the *Audit Logs* or *View-Only Audit Logs* role.

```powershell
# FAKE values; Exchange Online PowerShell
Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-08 `
  -UserIds "asha.k@corp.example" -Operations "New-InboxRule","UpdateInboxRules" -ResultSize 5000
```

- **Content search** answers "where does this content exist": find every mailbox or site that holds the phishing subject or a leaked file name, to scope the incident.
- *Common mistake:* starting the audit search the day after a 200-day-old compromise is found, on Standard retention. Retention is decided before the incident.

**2.6.5 Microsoft Graph activity logs.** *SC-200:* "Investigate threats by using Microsoft Graph activity logs".
- An audit trail of **every HTTP request** that Microsoft Graph received for your tenant: `AppId`, `ServicePrincipalId`, `UserId`, `IPAddress`, `RequestMethod`, `RequestUri`, `ResponseStatusCode`, `Scopes`, `Roles`, `SignInActivityId` (joins to sign-in logs). You turn it on with **diagnostic settings** to Log Analytics, Storage or Event Hubs. It needs Entra ID **P1/P2**. Events usually arrive within 30 minutes (sometimes up to 2 hours). It costs money at scale, and you cannot filter it in the diagnostic setting.

```kusto
// FAKE: what did the suspicious app or user change?
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(2d)
| where AppId == "00000000-0000-0000-0000-0000000000a1" or IPAddress == "203.0.113.50"
| where RequestMethod in ("POST", "PATCH", "DELETE")
| summarize Calls = count() by UserId, RequestMethod, RequestUri, ResponseStatusCode
```

- *Common mistake:* assuming the Entra **audit** log already shows Graph reads (for example mass `GET /users` or mailbox reads by an OAuth app). Reads like these show up in Graph activity logs, and only if you turned them on before the incident.

**2.6.6 Entra ID Protection: risky users and risky sign-ins.** *SC-200:* "Investigate and remediate compromised identities that are identified by Microsoft Entra ID".
- **Self-remediation** through risk-based Conditional Access: MFA clears sign-in risk, and a **secure password change** (MFA first, then change) clears user risk. Full features need Entra ID **P2** (or Entra Suite).
- **Admin actions:** reset password (temporary password), require a password change, **Dismiss** (risk only, the password stays unchanged), **Confirm compromised** (marks the user as confirmed compromised and gives feedback to ID Protection), then block the user if needed, **revoke refresh tokens** and disable compromised devices. Token-theft-type detections (for example *Anomalous token*, *Attacker in the Middle*) are no longer auto-remediated by MFA.

```kusto
// FAKE: risky sign-ins for one user in Sentinel / Log Analytics
SigninLogs
| where UserPrincipalName == "asha.k@corp.example" and RiskLevelDuringSignIn in ("medium", "high")
| project TimeGenerated, IPAddress, Location, AppDisplayName, RiskLevelDuringSignIn, ConditionalAccessStatus
```

- *Common mistake:* **dismissing** risk to "unblock" a user without resetting credentials or revoking sessions. If the attacker holds a stolen token, they stay in.

---

## 3. From DBA to security

> **From DBA to security.**
> - **XDR correlation** = **joining tables on a key**. Endpoint, identity and email are separate tables; `user` and `device` are the join keys. If keys are dirty (three spellings of the same user), the join fails. Data quality matters here exactly as in a warehouse.
> - **SIEM** is the **data warehouse** (everything, long retention). **XDR** is a **purpose-built data mart** with ready-made queries.
> - **Time sync** matters like **SCN/timestamp ordering** in recovery: wrong ordering gives a wrong story.
> - **Automated response** = a **scheduler job with DML**: powerful, so test it, limit its grants and log what it does.

---

## 4. Hands-on

### 4.1 Repo lab

The lab joins events by **host** and scores per host. Try to extend it: in a scratch file, add one more "signal" dictionary with `host` set to `WS-IT-02` and a source of `email`. Does `recommend()` change? (No: `recommend()` only uses endpoint alerts. Think about how you would weight non-endpoint signals.)

```bash
.venv/Scripts/python -m pytest cybersecurity-track/07-edr-xdr-mdr
```

```text
......................................................                   [100%]
54 passed in 0.19s
```

### 4.2 Optional

- In a **trial tenant**, open the Microsoft Defender portal and read an incident's **Attack story** and **Alerts** tabs. Notice how alerts from different products are grouped.
- If you have access to Sentinel, find the incident from Defender XDR there and compare the entities.
- In KQL (Defender advanced hunting) a typical join is `DeviceProcessEvents | join kind=inner (EmailEvents ...) on ...`. Practice with the public demo data if your tenant has it.

---

## 5. Practice platforms

- TryHackMe: SOC Level 1 and 2 paths include multi-source investigation rooms; search for "Microsoft Defender" and "Sentinel" content.
- HTB Academy: **SOC Analyst** path; **Sherlocks** often need you to combine endpoint, email and identity evidence.
- Microsoft Learn: free SC-200 learning path (Defender XDR modules).

---

## 6. Three realistic scenarios

**Scenario 1: Four alerts, one story.**
*What happened:* phishing mail (email alert), macro runs (endpoint alert), new sign-in from abroad (identity alert), mass file download (cloud app alert). *Investigate:* one XDR incident; read the attack story from first to last. *Do:* isolate the device, revoke sessions, reset password and MFA, purge the mail, restrict the cloud app, tell the user.

**Scenario 2: XDR is quiet but the SOC is blind.**
*What happened:* an attack on a Linux server and a third-party firewall. XDR shows nothing. *Investigate:* check whether those sources are connected. *Do:* send those logs to the SIEM and write detections there. XDR is not a replacement for a SIEM.

**Scenario 3: Auto-disable hits a service account.**
*What happened:* automated response disabled an account used by a batch job; payments failed. *Do:* restore, exclude service accounts from auto-disable, route them to *approval required*, and use managed identities where possible.

---

## 7. Common mistakes

1. Buying XDR and leaving email and identity connectors off.
2. Treating XDR as a SIEM replacement.
3. Ignoring entity quality (duplicate users and devices).
4. Turning on every automation at once without a pilot.
5. No ownership: who closes incidents, who tunes, who approves?
6. Closing an alert as "low" without checking if it is part of an incident.
7. Assuming the vendor's severity equals your business risk.

---

## 8. Interview questions

<details><summary><b>Q1. What is XDR?</b></summary>Extended Detection and Response: it collects and correlates signals from several domains (endpoint, email, identity, cloud, network) into incidents and offers response across them.</details>

<details><summary><b>Q2. XDR vs SIEM?</b></summary>XDR is vendor-focused, rich and quick to value, with built-in response. SIEM is open, collects any log, supports compliance and custom correlation, but needs more tuning. Most mature SOCs use both.</details>

<details><summary><b>Q3. XDR vs SOAR?</b></summary>SOAR automates playbooks across tools. XDR detects and correlates; its automation is mostly inside its own products.</details>

<details><summary><b>Q4. What keys does XDR use to correlate?</b></summary>User, device, IP address, file hash, URL, message ID, process GUID and time.</details>

<details><summary><b>Q5. Native vs open XDR?</b></summary>Native: one vendor's integrated products; deep but locked in. Open: ingests other vendors' products; flexible but needs more integration work.</details>

<details><summary><b>Q6. Why can bad time sync break an investigation?</b></summary>Correlation and timelines rely on timestamps. If hosts disagree by minutes, events appear out of order and joins fail.</details>

<details><summary><b>Q7. Give an example of an attack that only XDR can see fully.</b></summary>Phishing email → macro → token theft → sign-in from a new country → mass cloud file download. Each part is in a different product.</details>

<details><summary><b>Q8. What risks come with automated response?</b></summary>Wrong actions on critical accounts or servers, outages, and no audit. Use approvals, exclusions for critical assets, and review logs.</details>

<details><summary><b>Q9. What do you check if XDR shows few alerts?</b></summary>Sensor coverage, connector status, licensing, ingestion health, and whether the right data sources are in scope.</details>

<details><summary><b>Q10. How would you measure XDR value?</b></summary>Mean time to detect and respond, number of tickets per incident (fewer is better), false positive rate, coverage %, and analyst hours saved.</details>

<details><summary><b>Q11. Scenario: your CISO asks "XDR or SIEM?". What do you say?</b></summary>Ask what we need to cover. XDR for fast detection and response on our main stack, SIEM for broad logs, retention and compliance. Plan to use both and send XDR incidents to the SIEM.</details>

<details><summary><b>Q12. (SC-200) A phishing mail reached 300 mailboxes two hours ago. ZAP moved some of them. How do you finish the cleanup?</b></summary>In Threat Explorer (or `EmailEvents`), scope by sender, subject, URL and attachment hash. Check the Additional action column for ZAP to see what is already handled. Select the rest and Take action → soft delete (recoverable). Get approval if you lack Search and Purge. Track it in the Action center History. Then find who clicked (`UrlClickEvents`) and move to the identity and endpoint side for those users.</details>

<details><summary><b>Q13. (SC-200) A user is "High risk" in Entra ID Protection. Is dismissing the risk a remediation?</b></summary>No. Dismiss only changes the risk state. The password and sessions stay the same. Real remediation is a secure password change or admin reset, plus revoking refresh tokens, and confirm compromised if you believe it. Use dismiss only after an investigation shows a false positive.</details>

<details><summary><b>Q14. (SC-200) An OAuth app is suspected of reading mail. Which logs prove what it did?</b></summary>App governance shows its permissions and consenting users. Microsoft Graph activity logs (if turned on) show each API call by `AppId` / `ServicePrincipalId`, with URI, method, IP and status. Purview Audit (`MailItemsAccessed` with the right licence) shows mailbox access. Then disable the app and remove the consents.</details>

<details><summary><b>Q15. (SC-200) What is a honeytoken account in Defender for Identity, and how do you design one?</b></summary>A decoy user or device tagged Honeytoken. Nobody should ever use it, so any sign-in raises an alert. Make it believable (an old service-account style name, maybe in a group that looks interesting) but with no real rights. Keep it out of automation, and document it so your own admins don't trip it.</details>

---

## 9. Checklist

- [ ] I can name five XDR domains and a signal for each.
- [ ] I can compare XDR, SIEM and SOAR in a table from memory.
- [ ] I know the seven "make XDR work" conditions.
- [ ] I ran the lab tests.

## 10. References

- Microsoft Learn: Microsoft Defender XDR overview: https://learn.microsoft.com/defender-xdr/microsoft-365-defender
- Microsoft Learn: SC-200 study guide (check the official page for the current skills outline): https://learn.microsoft.com/credentials/certifications/security-operations-analyst/
- NIST SP 800-61 Rev. 3 (detection and analysis).
- MITRE ATT&CK: https://attack.mitre.org/
- SC-200 study guide (skills measured): https://learn.microsoft.com/en-us/credentials/certifications/resources/study-guides/sc-200
- Remediate malicious email (Threat Explorer actions): https://learn.microsoft.com/en-us/defender-office-365/remediate-malicious-email-delivered-office-365 · ZAP: https://learn.microsoft.com/en-us/defender-office-365/zero-hour-auto-purge
- Defender for Identity entity tags (sensitive, honeytoken): https://learn.microsoft.com/en-us/defender-for-identity/entity-tags
- App governance: https://learn.microsoft.com/en-us/defender-cloud-apps/app-governance-manage-app-governance · session policies: https://learn.microsoft.com/en-us/defender-cloud-apps/session-policy-aad
- Purview Audit search: https://learn.microsoft.com/en-us/purview/audit-search
- Microsoft Graph activity logs: https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview
- Entra ID Protection remediation: https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-remediate-unblock

Previous: [04](04-investigating-an-edr-alert.md) · Next: [06. MDR](06-mdr-managed-detection-and-response.md)
