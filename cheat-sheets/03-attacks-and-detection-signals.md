# Cheat Sheet: 23 Cyberattacks and Their Detection Signals

Attack → what to watch for → where to check. This is based on a widely shared "23 cyberattacks and detection signals" infographic (threat, signal, log source in five groups). Each row here adds concrete log tables, an ATT&CK tag, a query sketch, common false positives, the first triage step, and links to where this repo teaches it. The **NEW** [detection-signals lab](labs/detection-signals/) plants all 23 attacks in 14 fake log sources and runs one rule per attack.

![23 attacks: signal and log source](../images/cs-attacks-detection-signals.svg)

> **DBA analogy.** Every attack leaves rows in some table. Detection engineering is writing the query that finds those rows without returning half the table. The log source is the table, the signal is the `WHERE` clause, the threshold is the `HAVING`, and the baseline is yesterday's AWR report. If a table was never created (the log was never onboarded), no query can find the rows.

**How to read the query sketches.** KQL uses common Microsoft Sentinel / Defender XDR table names, and SPL uses typical Splunk sourcetypes. **Adapt the field names to your tables, and verify** with `| take 5` or `| head 5` first. The 20 everyday queries are already in the repo's [KQL and SPL cheat sheet](../cybersecurity-track/06-siem-sentinel-splunk/05-kql-spl-cheat-sheet.md#22-the-20-queries), so this page links to them instead of repeating them. **ATT&CK IDs are hints: verify them at attack.mitre.org**, because techniques get added and renumbered.

## Contents

1. [Identity and access](#1-identity-and-access) (IdP)
2. [Endpoint and server](#2-endpoint-and-server) (EDR)
3. [Network](#3-network) (SIEM, DNS, NDR)
4. [Cloud, web and API](#4-cloud-web-and-api) (WAF, API logs, DLP, CSPM, edge logs)
5. [Other high-impact](#5-other-high-impact) (SIEM, CI logs, agent logs)
6. [Detection maturity: IOC, behaviour, anomaly](#6-detection-maturity-ioc-behaviour-anomaly)
7. [Which log sources to onboard first](#7-which-log-sources-to-onboard-first)
8. [Corrections and hedges](#8-corrections-and-hedges)
9. [Interview quick-fire](#9-interview-quick-fire)

## The one-page map

| # | Attack | Watch for | Where to check (concrete) | ATT&CK (verify) | Lab rule |
|---|---|---|---|---|---|
| 1 | Password spraying | Few attempts per user across many accounts, from one source | Entra ID `SigninLogs` (50126), Okta System Log `user.session.start` failures | T1110.003 | `password_spraying` |
| 2 | Credential stuffing | Rapid tries of breached pairs, many unknown users, rotating IPs | IdP sign-in logs, WAF/CDN bot logs on `/login` | T1110.004 | `credential_stuffing` |
| 3 | MFA push bombing | Repeated denied/timed-out prompts, then an approve | Entra `SigninLogs` (500121 + MFA detail), Okta `deny_push` events | T1621 | `mfa_push_bombing` |
| 4 | Session hijacking | Session token used from a new IP and ASN, no re-auth | Entra `AADNonInteractiveUserSignInLogs` (`SessionId`), Okta session context | T1539, T1550.004, T1557 | `session_hijacking` |
| 5 | OAuth consent abuse | Consent to an unverified app with high-risk scopes | Entra `AuditLogs` "Consent to application", Okta `app.oauth2.as.consent.grant` | T1528, T1550.001 | `oauth_consent_abuse` |
| 6 | ClickFix | Pasted shell commands: explorer → PowerShell cradle + RunMRU | Defender `DeviceProcessEvents` + `DeviceRegistryEvents`, Sysmon 1/13, 4104 | T1204.004, T1059.001 | `clickfix` |
| 7 | Web shell | Web server process spawns a shell | EDR process tree (w3wp, httpd, nginx, java parents) | T1505.003 | `web_shell` |
| 8 | LOLBin abuse | Signed tools with network or odd arguments | EDR / Sysmon 1 command lines (certutil, mshta, regsvr32, rundll32) | T1218, T1105 | `lolbin_abuse` |
| 9 | Ransomware | Mass renames to a new extension, shadow copies deleted | EDR file events (`DeviceFileEvents`), Sysmon 11, file-server 4663 | T1486, T1490 | `ransomware` |
| 10 | Lateral movement | Admin logons to hosts the account never used | `DeviceLogonEvents`, Windows 4624 type 3/10 in the SIEM | T1021, T1078 | `lateral_movement` |
| 11 | DNS tunnelling | Long, high-entropy subdomains, volume per base domain | DNS resolver logs, `DnsEvents` / ASIM `_Im_Dns`, Zeek `dns.log` | T1071.004, T1572 | `dns_tunnelling` |
| 12 | C2 beaconing | Periodic outbound connections with low jitter | Zeek `conn.log`, NDR, VPC Flow Logs, `DeviceNetworkEvents` | T1071.001, T1573 | `c2_beaconing` |
| 13 | SQL injection | SQL syntax in parameters from one source | WAF logs (CRS 942xxx rules), app and DB error logs | T1190 | `sql_injection` |
| 14 | API token abuse | Known token from a new IP plus a call-rate surge | API gateway logs (APIM, Apigee, Kong, AWS API Gateway) | T1550.001, T1528 | `api_token_abuse` |
| 15 | Data exfiltration | Bulk export far above the user's baseline | DLP / CASB (Purview, Netskope), proxy upload bytes | T1567.002, T1052.001 | `data_exfiltration` |
| 16 | Cloud misconfiguration | Public access or risky policy changes | CloudTrail (`AWSCloudTrail`), `AzureActivity`, CSPM findings | T1530, T1562.007 | `cloud_misconfiguration` |
| 17 | Edge exploitation | Exploit signature, then config change / new admin | VPN/firewall syslog (`CommonSecurityLog`, `Syslog`) | T1190, T1136, T1098 | `edge_exploitation` |
| 18 | DDoS | Request spike with rising 5xx | WAF/CDN/load-balancer logs and metrics | T1498, T1499.002 | `ddos` |
| 19 | Spearphishing | Link click, then a risky sign-in | `UrlClickEvents` + `SigninLogs` in the SIEM | T1566.002, T1557 | `spearphishing` |
| 20 | Vishing | Call, then MFA reset, then new-device sign-in | ITSM/help-desk records + Entra `AuditLogs` + `SigninLogs` | T1566.004, T1656, T1098.005 | `vishing_mfa_reset` |
| 21 | Supply-chain attack | Package digest/signature/provenance mismatch | CI logs (dependency and attestation steps), registry audit | T1195.002, T1195.001 | `supply_chain` |
| 22 | Indirect prompt injection | Agent tool calls outside the approved plan after reading external content | Agent / MCP gateway tool-call logs | ATLAS AML.T0051.001 (not ATT&CK) | `indirect_prompt_injection` |
| 23 | Insider threat | Unusual data access or copying (e.g. a DBA's 02:00 bulk export) | DB audit / DAM + DLP + UEBA in the SIEM | T1213, T1005, T1052.001 | `insider_threat` |

---

## 1. Identity and access

The IdP is the front door. In the lab, losing the IdP log costs 7 of 23 detections, more than any other source.

### 1.1 Password spraying
- **What:** one common password tried against many accounts, slowly, to stay under lockout.
- **Signal:** one source, many distinct users, only 1-3 failures each, error = wrong password (not "user not found").
- **Where:** Entra `SigninLogs` (ResultType 50126), Okta System Log (`user.session.start` with `FAILURE`), on-prem AD 4625/4771, VPN auth logs.
- **Query:** query 4 in the [KQL and SPL cheat sheet](../cybersecurity-track/06-siem-sentinel-splunk/05-kql-spl-cheat-sheet.md#22-the-20-queries) and the Sigma-style [password_spray.yml](../cybersecurity-track/06-siem-sentinel-splunk/lab/rules/password_spray.yml).
- **False positives:** office NAT on password-expiry morning, a misconfigured app with an old service password, a pen test.
- **First triage:** did **any** of the targeted accounts later succeed from that IP or ASN? (Query 5, success after failures.) A success makes it an incident.
- **Learn:** [Password attacks](../cybersecurity-track/03-security-foundations/02-threats-vulnerabilities-attacks.md#24-password-attacks) · [Alert triage](../cybersecurity-track/05-soc-fundamentals/02-alert-triage.md#23-the-triage-checklist-use-it-every-time) · [Password-spray playbook](../cybersecurity-track/15-ai-for-security-operations/lab/fixtures/playbooks/PB-02-password-spray.md)

### 1.2 Credential stuffing
- **What:** automated logins with username/password pairs leaked from **other** sites.
- **Signal:** high attempt rate, many usernames tried once each, a large share of "user does not exist", rotating IPs that share an ASN or user agent (tool fingerprint). A few successes are the compromised accounts.
- **Where:** IdP sign-in logs (Entra 50034 user not found, 50126), WAF/CDN bot management on `/login`, API gateway auth endpoints.
- **False positives:** a partner's SSO misconfiguration, load tests.
- **First triage:** list the **successful** accounts in the burst and reset them, then block the tool fingerprint (ASN + user agent / JA4), not only the IPs.
- **Learn:** [API authentication attacks](../appsec-course/10-api-authentication/02-authentication-attacks.md) · [Rate limiting at every stage](../appsec-course/15-implementing-api-security-mechanisms/02-rate-limiting-at-every-stage.md)

```kusto
// Stuffing: many unknown users from one ASN + user agent in 10 minutes (adapt field names; verify)
SigninLogs
| where ResultType in ("50034", "50126")
| summarize Attempts = count(), Users = dcount(UserPrincipalName),
            UnknownShare = countif(ResultType == "50034") * 1.0 / count(), IPs = dcount(IPAddress)
          by AutonomousSystemNumber, UserAgent, bin(TimeGenerated, 10m)
| where Attempts >= 30 and UnknownShare >= 0.3
```

### 1.3 MFA push bombing (MFA fatigue) · gap, extra depth
- **What:** the attacker already has the password and fires push prompts until the user taps "Approve" to make them stop, often with a "this is IT, please approve" call.
- **Signal:** for one user, ≥5 denied or timed-out pushes within ~30 minutes, **then an approval**, often from an IP or ASN the user never used. The approval is the incident; the denials are the warning.
- **Where:** Entra `SigninLogs` (ResultType 500121 with the MFA denial detail in `AuthenticationDetails` / `Status`), Okta System Log (`system.push.send_factor_verify_push`, `user.mfa.okta_verify.deny_push`; verify event names), Duo authentication logs.
- **Mitigate:** number matching (Microsoft Authenticator enforces it by default; verify for your provider), show app and location in the prompt, limit prompts per minute, let users report "I didn't do this", and move high-risk users to **phishing-resistant MFA** (FIDO2 / passkeys / certificate-based).
- **False positives:** a phone app stuck in a retry loop, a user who keeps ignoring prompts from a legitimate old session.
- **First triage:** call the user on a known number. If they approved by mistake: revoke sessions, reset the password, and check new MFA methods and inbox rules.
- **Learn:** [MFA factors](../cybersecurity-track/03-security-foundations/04-identity-and-access-management.md#22-authentication-factors-and-mfa) · [Password attacks (MFA fatigue)](../cybersecurity-track/03-security-foundations/02-threats-vulnerabilities-attacks.md#24-password-attacks)

```kusto
// Push bombing: >=5 MFA denials/timeouts, then a success, per user (adapt; verify result codes)
let denies = SigninLogs
    | where ResultType == "500121"
    | summarize Denies = count(), FirstDeny = min(TimeGenerated), LastDeny = max(TimeGenerated) by UserPrincipalName;
SigninLogs
| where ResultType == "0" and AuthenticationRequirement == "multiFactorAuthentication"
| join kind=inner denies on UserPrincipalName
| where Denies >= 5 and TimeGenerated between (LastDeny .. LastDeny + 30m)
| project TimeGenerated, UserPrincipalName, Denies, IPAddress, AutonomousSystemNumber, Location
```
```text
index=okta eventType IN ("user.mfa.okta_verify.deny_push","system.push.send_factor_verify_push","user.authentication.auth_via_mfa")
| eval denied=if(eventType=="user.mfa.okta_verify.deny_push" OR 'outcome.result'=="FAILURE",1,0)
| stats sum(denied) as denies, max(eval(if(denied=0,_time,null()))) as approved_at by actor.alternateId
| where denies>=5 AND isnotnull(approved_at)
```

### 1.4 Session hijacking / token theft · gap, extra depth
- **What:** the attacker steals a **session cookie or refresh token** (adversary-in-the-middle phishing kits, info-stealer malware) and replays it. MFA already happened, so the attacker skips it.
- **Signal:** the **same session ID / token** used from a new IP **and** a new ASN or country, with no fresh interactive sign-in. A new IP in the same mobile ASN is usually just the phone changing networks.
- **Where:** Entra `AADNonInteractiveUserSignInLogs` and `SigninLogs` (join on `SessionId`), Defender XDR "AiTM" and "anomalous token" alerts, Okta session context (`authenticationContext.externalSessionId`), app logs that record session IDs.
- **Mitigate:** token protection / token binding where supported, continuous access evaluation (CAE), compliant-device conditional access, short session lifetimes for admins, phishing-resistant MFA (it defeats AiTM kits). Verify which apps and platforms your provider covers.
- **False positives:** corporate VPN with split egress, mobile carriers, cloud proxies (Zscaler-style) that change egress ASN.
- **First triage:** revoke the user's refresh tokens and sessions, then check what the token did (mail access, inbox rules, file downloads, new MFA methods). Resetting the password alone does not kill a stolen token.
- **Learn:** [Conditional access and session risk](../cybersecurity-track/03-security-foundations/04-identity-and-access-management.md#26-conditional-access-and-session-risk) · [The right off-switch for each trust path](../cybersecurity-track/14-defending-against-ai-driven-attacks/03-exposure-and-identity-revocation.md#23-the-right-off-switch-for-each-path) · [Token storage defences](../appsec-course/10-api-authentication/03-authentication-defenses-and-token-storage.md) · [impossible_travel.yml](../cybersecurity-track/06-siem-sentinel-splunk/lab/rules/impossible_travel.yml)

```kusto
// Same SessionId seen from two ASNs, the second one non-interactive (adapt; verify)
let interactive = SigninLogs | where ResultType == "0"
    | project SessionId, StartIP = IPAddress, StartASN = AutonomousSystemNumber, UserPrincipalName;
AADNonInteractiveUserSignInLogs
| where ResultType == "0"
| join kind=inner interactive on SessionId
| where IPAddress != StartIP and AutonomousSystemNumber != StartASN
| project TimeGenerated, UserPrincipalName, SessionId, StartIP, IPAddress, AutonomousSystemNumber, Location
```

### 1.5 OAuth consent abuse (illicit consent grant) · gap, extra depth
- **What:** a phishing link asks the user to "sign in" to a harmless-looking app. Really it is an OAuth consent screen, and the attacker's app gets a token for the user's mail or files. No password is stolen, so a reset does not help.
- **Signal:** a user consents to an **unverified, multi-tenant** app asking for **high-risk scopes** such as `Mail.Read`, `Mail.Send`, `Files.ReadWrite.All` and `offline_access` (long-lived refresh). Bonus signals: an app name that imitates a known brand, a reply URL on a new domain, many users consenting to the same new app.
- **Where:** Entra `AuditLogs` (OperationName "Consent to application", "Add service principal"), Defender for Cloud Apps / app governance, M365 unified audit log, Okta `app.oauth2.as.consent.grant`.
- **Mitigate:** restrict user consent (only verified publishers and low-risk permissions, or none), turn on the **admin consent workflow**, review existing grants regularly, and use app governance policies to flag over-privileged apps.
- **False positives:** real business apps that are not yet publisher-verified.
- **First triage:** revoke the app's grants and disable the service principal, then check what it read (mail access logs). Do not only reset the password.
- **Learn:** [Playbook D: suspicious OAuth consent](../cybersecurity-track/10-cloud-security/06-cloud-incident-response.md#25-playbook-d-suspicious-oauth-consent-entra--microsoft-365) · [OAuth and token types](../appsec-course/11-api-authorization-and-oauth/03-oauth-and-token-types.md) · [Entra ID identity](../cybersecurity-track/10-cloud-security/02-cloud-identity.md#22-azure--entra-id)

```kusto
// User consent to apps with high-risk scopes (adapt; scopes sit in TargetResources modifiedProperties)
AuditLogs
| where OperationName == "Consent to application"
| extend App = tostring(TargetResources[0].displayName), Props = tostring(TargetResources[0].modifiedProperties)
| where Props has_any ("Mail.Read", "Mail.Send", "Files.ReadWrite.All", "offline_access")
| project TimeGenerated, InitiatedBy = tostring(InitiatedBy.user.userPrincipalName), App, Props
```

---

## 2. Endpoint and server

EDR gives you the process tree: who started what, with which command line. Read the [EDR investigation lesson](../cybersecurity-track/07-edr-xdr-mdr/04-investigating-an-edr-alert.md) first. It covers parent-child anomalies, LOLBins and persistence, with a lab.

### 2.1 ClickFix · gap, extra depth (the repo had 0 hits before this page)
- **What:** a fake CAPTCHA, "verify you are human" page or fake browser error tells the user to press **Win+R**, then **Ctrl+V**, then **Enter**. The page has already put a PowerShell or mshta command on the clipboard, so the user runs the attacker's command and no exploit is needed. Often a fake "Verification ID" comment is added to the end, so the Run box looks harmless. Variants use Win+X → Terminal or the File Explorer address bar ("FileFix").
- **Signal:** (1) `explorer.exe` is the **parent** of `powershell.exe` / `pwsh.exe` / `mshta.exe` / `cmd.exe`; (2) the command line has a **download cradle** (`iwr`, `irm`, `Invoke-WebRequest`, `DownloadString`, `curl`, `mshta http…`) or `-enc` / `-EncodedCommand`; (3) a new value appears under `HKCU\…\Explorer\RunMRU` (the Win+R history) with the same command. All three together are strong evidence, and the RunMRU value is also good forensic proof.
- **Where:** Defender `DeviceProcessEvents` + `DeviceRegistryEvents`, CrowdStrike process and registry telemetry, Sysmon 1 (process) + 13 (registry value set), PowerShell script-block logging (4104), then proxy/DNS for the download URL.
- **Mitigate:** stop standard users from using Win+R (Group Policy "Remove Run menu from Start Menu"; it does not stop the Terminal and address-bar variants), restrict PowerShell for standard users (AppLocker/WDAC, Constrained Language Mode), turn on ASR rules (for example "Block execution of potentially obfuscated scripts"; verify the rule names), turn on script-block logging, and train users: **"no real CAPTCHA asks you to press keys"**.
- **False positives:** admins who paste one-liners into Win+R (scope the rule to non-admin users), software installers that use `iwr | iex`.
- **First triage:** isolate the host, get the full command from RunMRU or 4104, block the URL and domain, and look for what was dropped (often an info-stealer, so treat the user's browser sessions as stolen: see 1.4).
- **Learn:** [Parent-child anomalies](../cybersecurity-track/07-edr-xdr-mdr/04-investigating-an-edr-alert.md#23-parent-child-anomalies-to-know) · [Why encoded PowerShell alone is not enough](../cybersecurity-track/07-edr-xdr-mdr/04-investigating-an-edr-alert.md#24b-why-encoded-powershell-alone-is-not-enough) · [Sysmon telemetry](../cybersecurity-track/07-edr-xdr-mdr/02-edr-telemetry-and-sysmon.md#22-sysmon-free-endpoint-telemetry) · [encoded_powershell.yml](../cybersecurity-track/06-siem-sentinel-splunk/lab/rules/encoded_powershell.yml) · [Malicious-execution playbook](../cybersecurity-track/15-ai-for-security-operations/lab/fixtures/playbooks/PB-03-malicious-execution.md)

```kusto
// ClickFix: explorer -> shell with a cradle, plus a RunMRU write within 2 minutes (adapt; verify)
let mru = DeviceRegistryEvents
    | where RegistryKey has @"\Explorer\RunMRU" and ActionType == "RegistryValueSet"
    | project DeviceId, MruTime = Timestamp, RegistryValueData;
DeviceProcessEvents
| where InitiatingProcessFileName =~ "explorer.exe"
| where FileName in~ ("powershell.exe", "pwsh.exe", "mshta.exe", "cmd.exe")
| where ProcessCommandLine matches regex @"(?i)(iwr|irm|invoke-webrequest|downloadstring|curl |mshta\s+http|-enc(odedcommand)?\s)"
| join kind=inner mru on DeviceId
| where abs(datetime_diff("second", Timestamp, MruTime)) <= 120
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, RegistryValueData
```
```text
index=sysmon EventCode=1 ParentImage="*\\explorer.exe" (Image="*\\powershell.exe" OR Image="*\\mshta.exe" OR Image="*\\cmd.exe")
| regex CommandLine="(?i)(iwr|irm|invoke-webrequest|downloadstring|curl |mshta\s+http|-enc)"
| join type=inner host [ search index=sysmon EventCode=13 TargetObject="*\\Explorer\\RunMRU\\*" | rename Details as runmru | fields host runmru ]
| table _time host User CommandLine runmru
```

### 2.2 Web shell · gap (no detection lab before)
- **What:** a script file (`.aspx`, `.jsp`, `.php`) dropped on a web server, usually after an exploit, that runs commands sent over HTTP.
- **Signal:** a **web server process** (`w3wp.exe`, `httpd`, `nginx`, `java`/Tomcat, `php-cgi`) spawning `cmd.exe`, `powershell`, `sh`, `whoami`, `net`. Supporting signals: a new script file in the web root, POSTs to a page nobody linked to.
- **Where:** EDR process events, Sysmon 1, Linux auditd `execve`, file-integrity monitoring on web roots, WAF/access logs for the URL.
- **False positives:** apps that legitimately shell out (image converters, ASP.NET compiling with `csc.exe`). Baseline per application.
- **First triage:** find the file the requests hit (access log + file creation time), keep a copy, then look for the initial exploit and any credential theft from the server.
- **Learn:** [Parent-child anomalies](../cybersecurity-track/07-edr-xdr-mdr/04-investigating-an-edr-alert.md#23-parent-child-anomalies-to-know) · [Post-exploitation](../appsec-course/12-input-validation-and-injection/05-post-exploitation-and-graphql.md) · [reverse-shell-detector lab](../appsec-course/12-input-validation-and-injection/labs/reverse-shell-detector/README.md)

```kusto
DeviceProcessEvents   // web server spawns a shell (adapt; verify)
| where InitiatingProcessFileName in~ ("w3wp.exe", "httpd.exe", "nginx.exe", "java.exe", "php-cgi.exe", "tomcat9.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe")
| summarize Cmds = make_set(ProcessCommandLine, 10), First = min(Timestamp) by DeviceName, InitiatingProcessFileName
```

### 2.3 LOLBin abuse
- **What:** "living off the land": signed Windows binaries used to download, decode or run attacker code, so nothing new and unsigned touches the disk at first.
- **Signal:** the binary is normal, the **arguments** are not: `certutil -urlcache -f http…`, `certutil -decode`, `mshta http…`, `regsvr32 /i:http… scrobj.dll`, `rundll32 javascript:…`, `bitsadmin /transfer`.
- **Where:** EDR / Sysmon 1 command lines, AppLocker/WDAC events, proxy/DNS for the download.
- **False positives:** `certutil -hashfile` (admins checking downloads), vendor installers using `rundll32` / `regsvr32` with local DLLs.
- **First triage:** what did it download or register, and what ran next (child processes, network)?
- **Learn:** [LOLBins: look at the arguments](../cybersecurity-track/07-edr-xdr-mdr/04-investigating-an-edr-alert.md#24-lolbins-look-at-the-arguments) · [EDR lab](../cybersecurity-track/07-edr-xdr-mdr/lab/)

```text
index=edr (process_name=certutil.exe process="*urlcache*") OR (process_name=regsvr32.exe process="*/i:http*")
 OR (process_name=mshta.exe process="*http*") OR (process_name=rundll32.exe process="*javascript:*")
| stats values(process) as cmd by host user process_name
```

### 2.4 Ransomware
- **What:** data encrypted (and usually stolen first) for extortion.
- **Signal:** one process **renames or writes many files within seconds**, most to **one new extension**. Earlier signals: `vssadmin delete shadows`, `wbadmin delete`, backup agents stopped, security tools tampered with. Lateral movement (3.1) often comes just before.
- **Where:** EDR file events (`DeviceFileEvents`, ActionType FileRenamed), Sysmon 11, file-server object access (4663), backup alerts, canary files.
- **False positives:** backup or sync tools, archive extraction, build systems. They write many files but rarely rename to one new extension.
- **First triage:** contain first (isolate the host, disable the account running the process), then scope: which shares, which accounts. Do not wait for a full investigation.
- **Learn:** [Response actions](../cybersecurity-track/07-edr-xdr-mdr/03-response-actions-and-products.md#21-the-main-response-actions) · [Containment at AI speed](../cybersecurity-track/14-defending-against-ai-driven-attacks/04-containment-and-recovery-at-ai-speed.md) · [Backup security](../cybersecurity-track/11-database-security/05-backup-security.md)

```kusto
DeviceFileEvents   // >=30 renames to one new extension per process per minute (adapt; verify)
| where ActionType == "FileRenamed"
| extend NewExt = tostring(split(FileName, ".")[-1]), OldExt = tostring(split(PreviousFileName, ".")[-1])
| where NewExt != OldExt
| summarize Renames = count(), Exts = dcount(NewExt), TopExt = take_any(NewExt)
          by DeviceName, InitiatingProcessFileName, bin(Timestamp, 1m)
| where Renames >= 30 and Exts <= 2
```

---

## 3. Network

### 3.1 Lateral movement
- **What:** moving from the first host to others (RDP, SMB, WinRM, PsExec-style) with stolen credentials.
- **Signal:** an account (especially an **admin or service account**) logs on from a source host to destinations it **never used before**, several within an hour (fan-out). A service account logging on from a **workstation** is a strong signal by itself.
- **Where:** `DeviceLogonEvents`, Windows Security 4624 (type 3 network, type 10 RDP) and 4648 in the SIEM, NDR for east-west SMB/RDP/WinRM. The infographic says "SIEM" because that is where you join logons across hosts.
- **False positives:** a new admin's first week, new servers, IT projects. In the lab this is the **one** false positive (`it.ops2`). Join with HR joiner data and change tickets.
- **First triage:** is the source host compromised? Check its alerts and process tree, then disable or rotate the account.
- **Learn:** [XDR cross-domain correlation](../cybersecurity-track/07-edr-xdr-mdr/05-xdr-cross-domain-correlation.md) · [ATT&CK and the kill chain](../cybersecurity-track/05-soc-fundamentals/03-frameworks-attack-killchain-pyramid.md#21-mitre-attck-in-plain-words) · [Rare process (query 9)](../cybersecurity-track/06-siem-sentinel-splunk/05-kql-spl-cheat-sheet.md#22-the-20-queries)

```kusto
let known = DeviceLogonEvents | where Timestamp between (ago(30d) .. ago(1d)) and IsLocalAdmin
    | distinct AccountName, RemoteDeviceName, DeviceName;
DeviceLogonEvents   // admin logons to hosts this account never used from this source (adapt; verify)
| where Timestamp > ago(1d) and IsLocalAdmin and LogonType in ("Network", "RemoteInteractive")
| join kind=leftanti known on AccountName, RemoteDeviceName, DeviceName
| summarize NewHosts = make_set(DeviceName, 20), N = dcount(DeviceName) by AccountName, RemoteDeviceName, bin(Timestamp, 1h)
| where N >= 2
```

### 3.2 DNS tunnelling · gap (now with a per-domain lab rule)
- **What:** data or C2 traffic hidden in DNS queries (`<encoded-data>.t.evil.example`), because DNS is allowed almost everywhere.
- **Signal:** under **one base domain**: many **unique** subdomains, **long** labels (over ~25 to 40 characters), **high Shannon entropy** (random-looking base32/hex: about 3.5 to 4.5 bits per character, while English words score lower), many TXT/NULL records, and high volume from one client. Entropy alone fires on CDNs and antivirus hash lookups, so combine it with volume per base domain.
- **Where:** DNS resolver logs (Windows DNS analytic log, Infoblox, Route 53 Resolver query logs, Azure DNS), Sentinel `DnsEvents` / ASIM `_Im_Dns`, Zeek `dns.log` in NDR, EDR DNS events (Sysmon 22).
- **False positives:** antivirus/reputation lookups that put hashes in subdomains, CDNs, telemetry. Allow-list them explicitly, and keep the list visible (the lab prints what the allow-list hides).
- **First triage:** which process on the client makes the queries (EDR), and how much data left? (Sum of query lengths ≈ bytes out.) Then sinkhole the domain.
- **Learn:** [DNS basics](../cybersecurity-track/02-networking/04-dns-dhcp-http-tls.md#22-dns-domain-name-system) · [DNS log analyzer lab (per-client tunnelling and DGA)](../cybersecurity-track/02-networking/04-dns-dhcp-http-tls.md#41-the-lab-dns-log-analyzer) · [Top DNS domains (query 16)](../cybersecurity-track/06-siem-sentinel-splunk/05-kql-spl-cheat-sheet.md#22-the-20-queries)

```kusto
DnsEvents   // or _Im_Dns with DnsQuery (adapt; verify)
| extend Base = strcat_array(array_slice(split(Name, "."), -2, -1), ".")
| extend Sub = substring(Name, 0, strlen(Name) - strlen(Base) - 1)
| summarize Unique = dcount(Sub), AvgLen = avg(strlen(Sub)), Clients = make_set(ClientIP, 5) by Base
| where Unique >= 50 and AvgLen >= 25
```
```text
index=dns
| rex field=query "^(?<sub>.+)\.(?<base>[^.]+\.[^.]+)$"
| eval sublen=len(sub)
| stats dc(sub) as unique avg(sublen) as avg_len values(src) as clients by base
| where unique>=50 AND avg_len>=25
```
(Entropy in SPL: the URL Toolbox app's `ut_shannon` macro, verify. The two-label "base domain" is a simplification: use the Public Suffix List for `co.uk`-style domains.)

### 3.3 C2 beaconing · gap (now with a CV lab rule)
- **What:** malware checks in with its command-and-control server on a timer ("anything for me?").
- **Signal:** many connections from one host to one destination with **regular** gaps. Measure it with the **coefficient of variation** of the gaps: CV = standard deviation ÷ mean. CV near 0 means machine-like regularity (the lab beacon: every 60 s ± 3 s, CV 0.03). A human browsing has a CV near 1 or above. Add these: small, similar byte counts, a rare destination, a young domain, and the same JA3/JA4 fingerprint.
- **Where:** Zeek `conn.log`, NDR, VPC/NSG flow logs, firewall logs, proxy logs, `DeviceNetworkEvents` / Sysmon 3.
- **False positives:** monitoring agents, update checks, NTP, chat keep-alives. Allow-list known destinations, and keep the list reviewed.
- **First triage:** which process makes the connection (EDR), what is the destination (age, reputation, other hosts talking to it)?
- **Learn:** [What to look for in packets](../cybersecurity-track/02-networking/09-packet-analysis-wireshark-tshark.md#24-what-to-look-for) · [Firewalls, proxies, IDS](../cybersecurity-track/02-networking/06-firewalls-nat-vpn-proxies-ids-ips.md) · [Hypothesis-driven hunting](../cybersecurity-track/15-ai-for-security-operations/05-soc-copilot-and-threat-hunting.md#24-hypothesis-driven-hunting-with-peak)

```kusto
DeviceNetworkEvents   // CV of inter-arrival gaps per host->destination (adapt; verify)
| where Timestamp > ago(1d) and RemoteIPType == "Public"
| project DeviceName, RemoteIP, RemotePort, Timestamp
| sort by DeviceName asc, RemoteIP asc, RemotePort asc, Timestamp asc
| extend Gap = iff(DeviceName == prev(DeviceName) and RemoteIP == prev(RemoteIP) and RemotePort == prev(RemotePort),
                   datetime_diff("second", Timestamp, prev(Timestamp)), long(null))
| where isnotnull(Gap)
| summarize N = count(), MeanGap = avg(Gap), SdGap = stdev(Gap) by DeviceName, RemoteIP, RemotePort
| where N >= 20 and MeanGap between (10 .. 3600)
| extend CV = SdGap / MeanGap
| where CV <= 0.1
```
```text
index=zeek sourcetype=bro:conn:json
| sort 0 id.orig_h id.resp_h id.resp_p _time
| streamstats current=f last(_time) as prev_time by id.orig_h id.resp_h id.resp_p
| eval gap=_time-prev_time
| stats count avg(gap) as mean stdev(gap) as sd by id.orig_h id.resp_h id.resp_p
| where count>=20 AND mean>=10 AND mean<=3600
| eval cv=sd/mean | where cv<=0.1
```
KQL `stdev()` and SPL `stdev()` are **sample** standard deviations, while the lab uses the population version. The difference is tiny for 20 or more gaps.

---

## 4. Cloud, web and API

### 4.1 SQL injection
- **What:** user input reaches a SQL statement as code (`' OR '1'='1`, `UNION SELECT`, time-based `SLEEP()`).
- **Signal:** several requests from one source with SQL syntax in parameters. **5xx errors or bigger responses** on those requests suggest the input reached the database. WAF logs show **attempts**. Success shows in app and DB errors (for example ORA-00933 / ORA-01756 spikes) and in response sizes.
- **Where:** WAF logs (OWASP CRS 942xxx rules, AWS WAF SQLi rule group, Azure WAF `ApplicationGatewayFirewallLog`), app logs, DB audit / DAM.
- **False positives:** names with apostrophes (O'Brien), searches such as "select a plan" or "union station". A rule needs SQL **syntax**, not SQL words.
- **First triage:** did any matching request get a 200 with an unusual size? Fix with **bind variables** (prepared statements). The WAF only buys time.
- **Learn:** [SQL injection](../appsec-course/12-input-validation-and-injection/02-injection-vulnerabilities.md#3-sql-injection) · [Prepared statements](../appsec-course/12-input-validation-and-injection/02-injection-vulnerabilities.md#9-prepared-statements) · [mini-sqlmap lab](../appsec-course/12-input-validation-and-injection/labs/mini-sqlmap/README.md)

```kusto
AzureDiagnostics   // Azure WAF on Application Gateway; field names differ per WAF (adapt; verify)
| where Category == "ApplicationGatewayFirewallLog" and ruleId_s startswith "942"
| summarize Hits = count(), Rules = make_set(ruleId_s, 10), Uris = make_set(requestUri_s, 5) by clientIp_s, bin(TimeGenerated, 10m)
| where Hits >= 3
```

### 4.2 API token abuse · gap (0 hits by name before)
- **What:** a leaked API key or token (in a repo, CI log, mobile app or laptop) is used by someone else, usually to scrape data or enumerate IDs (BOLA).
- **Signal:** a **known token** suddenly used from a **new IP/ASN**, with a call rate **far above its own baseline**, often walking sequential IDs (`/customers/10001, 10002, …`) and with a rising 404 share. A new IP at a **normal** rate is usually a partner migrating (the lab does not alert on it).
- **Where:** API gateway logs (Azure APIM `ApiManagementGatewayLogs`, Apigee, Kong, AWS API Gateway access logs), WAF, cloud audit for the identity behind the token, secret-scanning alerts (the leak itself).
- **Mitigate:** short-lived tokens, IP/mTLS binding for partners, per-token rate limits and quotas, object-level authorization, and secret scanning in repos and CI.
- **First triage:** rotate or revoke the token, then list what the new IP read (that is the data-breach scope).
- **Learn:** [OWASP API Top 10](../appsec-course/13-owasp-api-top-10-and-other-threats/01-owasp-api-top-10-2019-and-2023.md) · [Rate limiting](../appsec-course/15-implementing-api-security-mechanisms/02-rate-limiting-at-every-stage.md) · [Playbook A: compromised access key](../cybersecurity-track/10-cloud-security/06-cloud-incident-response.md#22-playbook-a-compromised-aws-access-key)

```kusto
let known = ApiManagementGatewayLogs | where TimeGenerated between (ago(14d) .. ago(1d))
    | summarize KnownIPs = make_set(CallerIpAddress, 200) by ApimSubscriptionId;
ApiManagementGatewayLogs   // token from a new IP with a surge (adapt; verify column names)
| where TimeGenerated > ago(1d)
| summarize Calls = count(), NotFound = countif(ResponseCode == 404) by ApimSubscriptionId, CallerIpAddress, bin(TimeGenerated, 10m)
| join kind=inner known on ApimSubscriptionId
| where not(set_has_element(KnownIPs, CallerIpAddress)) and Calls >= 50
```

### 4.3 Data exfiltration
- **What:** bulk data leaves the organisation: personal cloud storage, USB, external email, or an attacker's server.
- **Signal:** today's bytes or records to **non-corporate** destinations, far above **the user's own** daily median (UEBA-style). A fixed byte threshold either misses quiet users or alerts on the video team.
- **Where:** DLP / CASB (Microsoft Purview, Netskope, endpoint DLP), proxy upload bytes, NDR egress volume, cloud storage audit.
- **False positives:** large legitimate uploads to approved destinations, migrations, a new role.
- **First triage:** what data (label, records) went where, and is the user leaving? (HR signal.)
- **Learn:** [Bytes-out query (query 14)](../cybersecurity-track/06-siem-sentinel-splunk/05-kql-spl-cheat-sheet.md#22-the-20-queries) · [Network and data protection](../cybersecurity-track/10-cloud-security/04-network-and-data-protection.md) · [LLM data leakage](../02-llm-security/data-leakage/README.md)

### 4.4 Cloud misconfiguration
- **What:** a storage bucket or database made public, or admin ports opened to the internet. Sometimes an attacker does it, often a rushed engineer.
- **Signal:** **control-plane change events**: `DeleteBucketPublicAccessBlock`, `PutBucketPolicy` with `Principal: "*"` and no condition, `PutBucketAcl` to AllUsers, `AuthorizeSecurityGroupIngress` with `0.0.0.0/0` on 22/3389/**1521**/1433/5432, Azure storage `allowBlobPublicAccess=true`. The infographic says CSPM. CSPM reports the **state** on its next scan, while the audit event is the near-real-time signal. Use both.
- **Where:** CloudTrail (`AWSCloudTrail`), `AzureActivity`, GCP Audit Logs, CSPM findings, IaC scans in CI.
- **False positives:** intended public assets (website buckets, public load balancers on 443). Tag them and allow-list by tag.
- **First triage:** revert the change, then check data access during the exposure window (S3 server access logs / data events).
- **Learn:** [The five cloud lab detections](../cybersecurity-track/10-cloud-security/03-cloud-logging-and-detection.md#24-the-five-lab-detections) · [CSPM, CNAPP and IaC scanning](../cybersecurity-track/10-cloud-security/05-cspm-cnapp-iac-scanning.md) · [Playbook B: public S3 bucket](../cybersecurity-track/10-cloud-security/06-cloud-incident-response.md#23-playbook-b-public-s3-bucket)

```kusto
AWSCloudTrail   // public access and open admin ports (adapt; RequestParameters is JSON text)
| where EventName in ("PutBucketPolicy", "PutBucketAcl", "DeleteBucketPublicAccessBlock", "AuthorizeSecurityGroupIngress")
| where RequestParameters has_any ('"Principal":"*"', "AllUsers", "0.0.0.0/0")
| project TimeGenerated, UserIdentityArn, EventName, RequestParameters, SourceIpAddress
```

### 4.5 Edge-device exploitation · gap, extra depth
- **What:** attackers exploit VPN gateways, firewalls and load balancers (internet-facing, often unpatched, usually **no EDR**), then create admin accounts, change configs and move inside. Many recent mass-exploitation campaigns hit these devices.
- **Signal:** an **exploit or critical IPS signature** against the appliance, followed within minutes by a **config change**, a **new local admin**, or an **admin login from a non-management IP**. Other signals: the appliance making unusual outbound connections, logs that stop.
- **Where:** VPN/firewall syslog in the SIEM (`CommonSecurityLog`, `Syslog`), the vendor's admin/config audit log, NDR on traffic **from** the appliance, the vendor's integrity-check tool.
- **Mitigate:** patch by **CISA KEV** and exposure (internet-facing first), send appliance logs to the SIEM **off-box** (attackers wipe local logs), keep management interfaces off the internet, run vendor integrity checks (and remember that some have been fooled; verify current vendor guidance), and alert on any admin change outside a change ticket.
- **False positives:** planned changes by known admins from the management network (the lab ignores those).
- **First triage:** treat the appliance as compromised. Collect logs off-box, follow the vendor's incident guidance (a factory reset may be needed), and rotate every credential the device held (VPN users, LDAP bind, certificates).
- **Learn:** [Exposure-first prioritisation](../cybersecurity-track/14-defending-against-ai-driven-attacks/03-exposure-and-identity-revocation.md#21-exposure-first-prioritisation) · [Scoring and prioritisation (KEV)](../cybersecurity-track/08-vulnerability-management/03-scoring-and-prioritization.md) · [VPN basics](../cybersecurity-track/02-networking/06-firewalls-nat-vpn-proxies-ids-ips.md#23-vpn)

```kusto
let exploit = CommonSecurityLog   // vendor fields differ (adapt; verify)
    | where DeviceVendor == "<your vendor>" and LogSeverity in ("9", "10")
    | project ExploitTime = TimeGenerated, DeviceName, AttackerIP = SourceIP, Activity;
CommonSecurityLog
| where Activity has_any ("admin account created", "configuration changed", "admin login")
| join kind=inner exploit on DeviceName
| where TimeGenerated between (ExploitTime .. ExploitTime + 60m) and SourceIP !startswith "10.20.0."   // your mgmt subnet
| project ExploitTime, TimeGenerated, DeviceName, AttackerIP, Activity, SourceUserName
```

### 4.6 DDoS
- **What:** floods that exhaust bandwidth, connections or application resources.
- **Signal:** requests per minute **far above baseline** for several minutes **and** a **rising 5xx share**. Also: many sources, one path, odd user agents. A spike with no errors is often a flash sale or a press mention.
- **Where:** WAF/CDN logs and metrics, load-balancer metrics, NetFlow, the upstream provider's DDoS alerts. Layer 3/4 volumetric floods never reach your WAF logs.
- **First triage:** confirm user impact (5xx, latency), turn on the provider's DDoS mode or rate rules, and check whether the flood hides something else (credential stuffing, 1.2).
- **Learn:** [Rate limiting at every stage](../appsec-course/15-implementing-api-security-mechanisms/02-rate-limiting-at-every-stage.md) · [request-throttling lab](../appsec-course/15-implementing-api-security-mechanisms/labs/request-throttling/README.md) · [Model denial of service (LLM)](../caisp-course/ch3-llm-top-10-vulnerabilities/04-model-denial-of-service.md)

```text
index=waf host="shop.example.com"
| bin _time span=1m
| stats count as rpm count(eval(status>=500)) as err by _time
| eventstats median(rpm) as base
| eval ratio=err/rpm
| where rpm>=10*base AND ratio>=0.2
```

---

## 5. Other high-impact

### 5.1 Spearphishing
- **What:** a targeted email with a link (often an AiTM login page) or attachment.
- **Signal:** the infographic's "link click followed by risky login": a **click** on a link from a first-time sender, then within ~30 minutes an **interactive sign-in from an ASN the user never used**, or an Entra sign-in risk of medium/high. Then watch for new inbox rules and MFA methods.
- **Where:** email security click logs (Defender for Office 365 `UrlClickEvents`, Proofpoint TAP) joined with IdP sign-ins in the SIEM. Proxy/DNS for the lure domain.
- **False positives:** users who click and then travel, and VPN egress changes. Require both the click and the new ASN.
- **First triage:** purge the email from every mailbox, block the domain, and run 1.4 (token theft) for every user who clicked and then signed in.
- **Learn:** [What works: behaviour and context](../cybersecurity-track/16-ai-assisted-security-testing/01-how-attackers-use-ai-phishing-vishing-smishing.md#23-what-works-behaviour-and-context) · [Phishing playbook](../cybersecurity-track/15-ai-for-security-operations/lab/fixtures/playbooks/PB-01-phishing.md) · [Social engineering](../cybersecurity-track/03-security-foundations/02-threats-vulnerabilities-attacks.md#23-social-engineering)

```kusto
UrlClickEvents   // click, then a risky or new-ASN sign-in within 30 min (adapt; verify)
| where ActionType == "ClickAllowed"
| project ClickTime = Timestamp, AccountUpn, Url
| join kind=inner (SigninLogs | where ResultType == "0"
    | project SigninTime = TimeGenerated, UserPrincipalName, IPAddress, AutonomousSystemNumber, RiskLevelDuringSignIn)
    on $left.AccountUpn == $right.UserPrincipalName
| where SigninTime between (ClickTime .. ClickTime + 30m) and RiskLevelDuringSignIn in ("medium", "high")
```

### 5.2 Vishing before an MFA reset · gap, extra depth
- **What:** a phone call to the **help desk** pretending to be an employee (often a travelling executive with a "lost phone"). The agent resets MFA or issues a temporary access pass, and the attacker registers their own device. This is the pattern public reporting links to Scattered Spider-style intrusions. AI voice cloning makes the caller more convincing.
- **Signal:** a help-desk call or ticket for an MFA reset where the **callback was not verified**, then an **MFA method reset** in the IdP, then a **new device registered** and a **sign-in from a new ASN**, all within about 2 hours.
- **Where:** ITSM / help-desk records (ServiceNow, Jira Service Management) or telephony logs, Entra `AuditLogs` (authentication-method changes such as "Admin deleted security info", "User registered security info", Temporary Access Pass created; verify the operation names), `SigninLogs`. The infographic says "SIEM" because only the SIEM holds the call record and the IdP events together.
- **Mitigate:** **call back on a number from the directory**, never the caller's number. Require manager or second-agent approval for MFA resets on privileged and executive accounts, use identity verification (video plus ID, or a verification service), apply a reset cool-down with restricted access for the first hours, and **alert on every reset → new device → new ASN chain**.
- **False positives:** real lost phones. The verified callback and a sign-in from a known location separate them, and the lab does not alert on the verified reset.
- **First triage:** call the real user on the directory number. If it was not them: revoke sessions, remove the new device and methods, and review what the account touched.
- **Learn:** [How attackers use AI for vishing](../cybersecurity-track/16-ai-assisted-security-testing/01-how-attackers-use-ai-phishing-vishing-smishing.md) · [Deepfake fraud: the Arup case](../cybersecurity-track/14-defending-against-ai-driven-attacks/01-what-ai-changes-for-attackers.md#22-deepfake-fraud-the-arup-case-2024) · [One identity, many trust paths](../cybersecurity-track/14-defending-against-ai-driven-attacks/03-exposure-and-identity-revocation.md#22-one-identity-many-trust-paths)

```kusto
let resets = AuditLogs   // authentication-method changes; operation names vary (adapt; verify)
    | where OperationName has_any ("security info", "Temporary Access Pass")
    | project ResetTime = TimeGenerated, User = tostring(TargetResources[0].userPrincipalName), OperationName;
SigninLogs
| where ResultType == "0"
| join kind=inner resets on $left.UserPrincipalName == $right.User
| where TimeGenerated between (ResetTime .. ResetTime + 2h)
| project ResetTime, TimeGenerated, UserPrincipalName, IPAddress, AutonomousSystemNumber, DeviceDetail
// then join your help-desk table (e.g. ServiceNow_CL) on the user for callback_verified == false
```

### 5.3 Supply-chain attacks
- **What:** a dependency, build tool or update is tampered with, so your own pipeline builds the attacker's code.
- **Signal:** the infographic's "package signature mismatch", in practice: a **fetched digest that does not match the lockfile** (same version number, different bytes), a **missing or invalid signature/attestation**, an **untrusted builder** in the provenance, or a dependency fetched from an unexpected registry (dependency confusion).
- **Where:** CI logs from dependency-install and verification steps (pip `--require-hashes`, `npm ci` integrity checks, cosign / Sigstore verification, npm provenance, PyPI attestations), registry audit logs, SBOM diffs between builds.
- **False positives:** rare when the signals are hash and signature based. Most noise comes from teams that do not pin hashes at all, which is a gap, not a false positive.
- **First triage:** stop the pipeline and the deployment, find every build that pulled the bad artefact, and treat the build runner and its secrets as exposed.
- **Learn:** [Attacks on package managers](../csse-course/ch2-attacking-code-and-application-supply-chain/03-supply-chain-attacks-on-package-managers.md#7-dependency-confusion) · [Proving integrity with cryptography](../csse-course/ch6-common-defenses-against-supply-chain-attacks/01-proving-integrity-with-cryptography.md) · [cosign signing lab](../csse-course/ch6-common-defenses-against-supply-chain-attacks/labs/cosign-container-signing/README.md)

```text
index=ci step="dependency_verify" (signature!="valid" OR provenance_builder="unknown")
| eval digest_mismatch=if(fetched_digest!=lock_digest,1,0)
| where digest_mismatch=1 OR signature!="valid"
| table _time pipeline build package version lock_digest fetched_digest signature provenance_builder
```

### 5.4 Indirect prompt injection
- **What:** instructions hidden in content an AI agent reads (an email, web page, document) take over the agent and make it call tools for the attacker.
- **Signal:** after the agent reads **external / untrusted** content, it calls a **tool that is not in the approved plan** (or that the user's request did not need), especially a **sink**: send mail, HTTP POST, share link, run shell. Critical when the destination is external.
- **Where:** agent traces and tool-call logs (agent framework or MCP gateway), egress logs, DLP on the sink. This needs a log schema you design: trace ID, plan, content origin, tool, destination.
- **False positives:** agents allowed to re-plan. Log re-plans as their own event and review them.
- **First triage:** stop the agent's session and credentials, find the source document, and check what the tool call sent.
- **Learn:** [Direct vs indirect injection](../02-llm-security/prompt-injection/README.md#22-direct-vs-indirect) · [Agent detection: baselines plus rules](../05-agent-security/monitoring-and-response/README.md#24-detection-baselines-plus-rules) · [AI SOAR playbooks lab (incident A)](../brightix-course/m06-ai-security-monitoring-and-soc/labs/ai-soar-playbooks/README.md)

### 5.5 Insider threats · gap, extra depth (the DBA angle)
- **What:** a trusted person (or their stolen account) misuses legitimate access: bulk reads, exports, copying before leaving.
- **Signal:** **unusual for this person**: bulk `SELECT`s or Data Pump (`expdp`) exports of sensitive schemas **outside the person's own baseline hours**, objects they never touch, new client hosts or tools, followed by a **copy** to USB or personal cloud storage. A DBA pulling 250,000 `HR.EMPLOYEES` rows at 02:13 and then copying 2 GB to USB is the lab scenario.
- **Where:** database audit (Oracle Unified Audit `UNIFIED_AUDIT_TRAIL`; SQL Server Audit) plus a DAM tool for row counts (Unified Audit does not record rows fetched; verify for your version), DLP, PAM session recordings, and **UEBA** (Sentinel `BehaviorAnalytics`, Splunk UBA) joining HR signals (resignation, performance plan).
- **Mitigate (DBA view):** least privilege (no standing DBA for daily work), PAM check-out with a ticket, separate **audit administration** from DBA work (the `AUDIT_ADMIN` role; Database Vault realms keep DBAs out of application data), dual control for exports, and audit policies on sensitive schemas sent off-box to the SIEM.
- **False positives:** the nightly export job (baseline it, as the lab does), month-end reports, emergency work during an incident (link it to the change ticket).
- **First triage:** check for a ticket or change record, then **quietly** involve HR and legal before contacting the person, and preserve the evidence.
- **Learn:** [DB activity monitoring: five detections](../cybersecurity-track/11-database-security/03-activity-monitoring-and-siem.md#23-five-detections-example-logic) · [Oracle security controls](../cybersecurity-track/11-database-security/02-oracle-security-controls.md) · [Insider threats](../cybersecurity-track/03-security-foundations/02-threats-vulnerabilities-attacks.md#27-insider-threats) · [Database audit lab](../cybersecurity-track/11-database-security/lab/)

```text
index=oracle sourcetype="oracle:audit:unified" DBUSERNAME="DBA_*" ACTION_NAME IN ("SELECT","EXPORT")
| eval hour=tonumber(strftime(_time,"%H"))
| lookup dba_usual_hours DBUSERNAME OUTPUT first_hour last_hour
| where (hour<first_hour OR hour>last_hour) AND rows_returned>=100000
| table _time DBUSERNAME OS_USERNAME USERHOST OBJECT_SCHEMA OBJECT_NAME rows_returned
```
(`rows_returned` comes from your DAM tool, and `dba_usual_hours` is a lookup you build from 30 days of history; both are assumptions, adapt them.)

---

## 6. Detection maturity: IOC, behaviour, anomaly

| Level | Example from this page | Strength | Weakness |
|---|---|---|---|
| **Atomic IOC** (indicator of compromise) | Block `203.0.113.50`, the domain `verify-human.example.net`, a file hash | Cheap, precise, easy to share (STIX) | The attacker changes it in minutes: bottom of the [Pyramid of Pain](../cybersecurity-track/05-soc-fundamentals/03-frameworks-attack-killchain-pyramid.md#25-the-pyramid-of-pain) |
| **Behavioural signal** (indicator of attack) | explorer → PowerShell cradle + RunMRU, web server → shell, ≥5 MFA denies → approve | Survives new IPs, domains and hashes; maps to ATT&CK | Needs the right telemetry, and legitimate tools behave similarly (tuning) |
| **Anomaly / baseline** (UEBA) | DBA rows outside **their** hours, token from a new IP at **5×** its rate, beacon CV ≤ 0.1, bytes vs the user's median | Finds new attacks and insiders with no known pattern | Needs history; noisy on new users, new apps and changes (the lab's `it.ops2` false positive) |

Good programmes layer all three. An IOC hit is evidence, a behaviour is a detection, and an anomaly is a lead for a hunt. See [IOC vs IOA](../cybersecurity-track/05-soc-fundamentals/03-frameworks-attack-killchain-pyramid.md#26-ioc-vs-ioa) and [precision and recall in SOC words](../cybersecurity-track/15-ai-for-security-operations/04-detection-engineering-with-ai.md#23-precision-and-recall-in-soc-words). Test every rule with a true-positive and a benign sample before you ship it ([testing detections](../cybersecurity-track/06-siem-sentinel-splunk/02-detection-engineering.md#24-testing-detections)).

## 7. Which log sources to onboard first

From the lab's "drop one source" table (section 6 of the demo) plus cost and effort:

| Priority | Source | Attacks it covers here | Why this order |
|---|---|---|---|
| 1 | **IdP** sign-in + audit (Entra ID, Okta) | 7: spray, stuffing, push bombing, session hijack, consent, + half of spearphish and vishing | Identity is the new perimeter; cheap and usually native connectors |
| 2 | **EDR** (process, file, registry, logon) | 5: ClickFix, web shell, LOLBin, ransomware, lateral movement | The process tree is the best single endpoint signal; it also holds DNS/network events in real life |
| 3 | **Cloud control-plane audit** (CloudTrail, Azure Activity) | Cloud misconfiguration (+ key abuse) | Free or cheap, small volume, high value |
| 4 | **Email security clicks** | Spearphishing (with the IdP) | Phishing is still the top initial-access vector |
| 5 | **Edge appliances** (VPN/firewall, off-box syslog) | Edge exploitation | No EDR on these, and attackers wipe local logs |
| 6 | **WAF / CDN** | SQL injection, DDoS (+ stuffing at `/login`) | Covers internet-facing apps |
| 7 | **DNS resolver** | DNS tunnelling (+ C2 domains, phishing domains) | Large volume but cheap per event; filter or summarise |
| 8 | **API gateway**, **DLP**, **DB audit / DAM** | API token abuse, exfiltration, insider threat | Crown-jewel data paths; start with sensitive schemas only |
| 9 | **NDR / flow**, **CI**, **agent tool logs**, **help-desk** | Beaconing, supply chain, prompt injection, vishing context | Build as your environment needs them; agent logs are new: design the schema early |

The lab's "IdP + EDR only" run catches **11 of 23**, and vishing only in a degraded form (medium severity, no call record). That is a common starting point for a small SOC, and the other 12 show what to add next.

## 8. Corrections and hedges

> **Read the infographic with these corrections.**
> - **"Where to check" is the analysis point, not always where the data starts.** Lateral movement, spearphishing, vishing and insider threat say "SIEM": the data comes from EDR/Windows logons, email and IdP, ITSM, and DB audit, and the SIEM is where you join them.
> - **Push bombing** is less effective where number matching is enforced (Microsoft Authenticator since 2023; verify for your provider). Attackers moved to AiTM phishing and help-desk resets, so cover those as well.
> - **Session hijacking via "new IP" alone is weak.** Attackers use residential proxies in the victim's own country. Prefer token binding/protection, CAE and device compliance, and treat IP/ASN as one signal among several.
> - **C2 beaconing with jitter.** Frameworks add 10 to 50% random jitter, which pushes CV above 0.1. Use longer windows, byte-size regularity, rare destinations, domain age and JA3/JA4 as well.
> - **DNS tunnelling is not only "long subdomains".** Look also at TXT/NULL record types, volume per base domain and NXDOMAIN rates. Expect false positives from CDNs and antivirus lookups.
> - **Ransomware does not always rename.** Some families encrypt in place or only parts of files (intermittent encryption). Watch for shadow-copy deletion, backup tampering and canary files too.
> - **"Package signature mismatches."** Most npm/PyPI packages are not signed. In practice, rely on lockfile hash pinning, provenance/attestations (Sigstore, npm provenance, PyPI attestations; verify current support) and registry pinning.
> - **Cloud misconfiguration via CSPM is periodic.** CSPM sees the state on its next scan. The audit-log event is the real-time signal.
> - **DDoS at layers 3/4** never reaches WAF logs. You need provider or NetFlow telemetry.
> - **Indirect prompt injection is not an ATT&CK technique.** Use MITRE ATLAS (AML.T0051.001, LLM Prompt Injection: Indirect; verify) and OWASP LLM01.
> - **ATT&CK IDs that moved recently** (verify at attack.mitre.org): T1204.004 Malicious Copy and Paste (ClickFix, added in 2025), T1566.004 Spearphishing Voice, T1656 Impersonation, T1621 MFA Request Generation.
> - **Error codes and operation names** (Entra 50126, 50034, 500121; Okta event types; AuditLogs operation names) are the ones commonly documented. Confirm them in your own tenant before you build a rule on them.
> - **Scattered Spider** is a name used in public reporting for a loose group. Attribution is not needed to detect the help-desk pattern.

## 9. Interview quick-fire

<details><summary><b>Password spraying vs credential stuffing: how do you tell them apart in the logs?</b></summary>

Spraying is **one password, many accounts, slowly**: one source, many distinct users, 1-3 tries each, "wrong password" errors, low rate. Stuffing is **leaked pairs, fast**: a high rate, many usernames that do not exist in your directory, rotating IPs that share an ASN or a tool user agent, and a few successes. Different fixes too: spraying → smart lockout, banned-password lists and MFA. Stuffing → bot management and rate limits on login, breached-password checks and MFA. Either way, first check which accounts **succeeded**.
</details>

<details><summary><b>A user approved an MFA push they didn't initiate. What do you do?</b></summary>

Treat the account as compromised: revoke all sessions and refresh tokens, reset the password, review and remove MFA methods and devices registered recently, and check mailbox rules, OAuth consents and file access since the approval. Then look at the denials before the approval (the push-bombing pattern) and where the sign-in came from. Prevent it with number matching and phishing-resistant MFA for high-risk users.
</details>

<details><summary><b>What is ClickFix and how would you detect it?</b></summary>

A social-engineering technique: a fake CAPTCHA or error page puts a command on the clipboard and tells the user to press Win+R, Ctrl+V, Enter. Detect it with EDR: `explorer.exe` as the parent of PowerShell, mshta or cmd, a download cradle or encoded command in the command line, and a matching RunMRU registry write. Then follow the network connection and the dropped file. Mitigate by blocking Win+R and PowerShell for standard users where you can, with ASR rules, script-block logging and user training ("real CAPTCHAs never ask you to type commands").
</details>

<details><summary><b>How do you detect C2 beaconing, and how do attackers evade it?</b></summary>

Group connections by source, destination and port. Compute the gaps between connections and their coefficient of variation (standard deviation ÷ mean). Machine-regular traffic has a CV near 0. Add small, similar payload sizes, rare or young destinations and TLS fingerprints. Attackers add jitter and long sleep times and use popular cloud services as C2, so use longer windows, look at payload regularity, and allow-list known agents instead of raising the CV threshold.
</details>

<details><summary><b>An OAuth app got Mail.Read consent from 30 users this morning. Next steps?</b></summary>

Check the app: publisher verified? multi-tenant? reply URL domain? Scopes such as Mail.Read, Mail.Send, offline_access? If it is malicious: disable the service principal, revoke the grants for all users, and search mail access by that app ID to scope the breach. Password resets do not help, because the app holds its own tokens. Prevent it by restricting user consent to verified publishers and low-risk scopes, and turning on the admin consent workflow.
</details>

<details><summary><b>You have budget for three new log sources. Which and why?</b></summary>

Start where the most attacks are visible for the least cost: IdP sign-in and audit logs (identity attacks), EDR (endpoint and lateral movement), and cloud control-plane audit (cheap, small, catches misconfiguration and key abuse). Then edge appliances (no EDR on them) and email clicks. Justify each with a coverage map: which ATT&CK techniques or attacks become visible, and what you would miss without it. The lab's "drop one source" table is that argument in miniature.
</details>

<details><summary><b>As an ex-DBA, how would you detect insider data theft from a database?</b></summary>

Audit the sensitive schemas (Unified Auditing policies on SELECT and on Data Pump exports), send the audit trail off the server to the SIEM, and baseline each DBA: usual hours, hosts, tools and objects. Alert on bulk reads or exports outside that baseline, and correlate with DLP (USB or personal-cloud copies) and HR signals. Reduce the need to watch: no standing DBA privilege for daily work, PAM check-out with tickets, separation of audit administration from DBA work, and Database Vault realms for application data.
</details>

<details><summary><b>A help-desk agent reset MFA for the "CFO travelling abroad". What should have stopped it, and how do you detect it?</b></summary>

Process: call back on the directory number (not the caller's), require a second approver for executive and privileged accounts, and verify identity with something a voice cannot fake. Detection: correlate the ticket or call (callback not verified) with the IdP's MFA-method reset, a new device registration and a sign-in from a new ASN within a couple of hours. Without the help-desk record you only see the IdP half, which is why the lab rates that "degraded" alert as medium instead of critical.
</details>

---

Practise all 23 in the **NEW** [detection-signals lab](labs/detection-signals/): 14 fake log sources, one rule per attack, a scorecard, a "which source would have caught it" table, and the "IdP + EDR only" comparison. Only test systems you own or have written permission to test.
