# Cheat Sheet: 32 Cyberattacks (Including the AI Era) and Their Detection Signals

Attack → what to watch for → where to check → how to protect. This started from a widely shared "23 cyberattacks and detection signals" infographic (threat, signal, log source in five groups). It now also covers a newer "30 critical cyberattacks in the AI era" infographic, which adds account takeover, fileless malware, network scanning and seven AI threats, plus a short protection line for every row, and a "types of cyber attacks" infographic (25 types in 5 families). Each row adds concrete log tables, an ATT&CK or ATLAS tag, a query sketch, common false positives, the first triage step, and links to where this repo teaches it. The [detection-signals lab](labs/detection-signals/) plants **37 attacks in 18 fake log sources** and runs one rule per attack.

## In one minute

- **32 rows** in the one-page map: the original 23, plus account takeover, fileless malware, network scanning and six AI-era threats (prompt injection was already row 22). Every row now has a **protection** line of five words or fewer.
- **Every attack leaves rows in some log.** The rule is the query; the log source is the table. If the table was never onboarded, no query finds the attack.
- **AI-era attacks are caught by behaviour and process,** not by "was this made by AI?": a look-alike domain plus a payment-change intent, an executive request with no callback, a dataset hash that differs from its manifest, an API key asking for full scores 600 times an hour.
- **New threats need new logs:** the ML pipeline and model registry, the inference or AI gateway, and the finance and call records. In the lab, IdP + EDR alone catch **17 of 37**.
- The [attack-types taxonomy](#7-attack-types-taxonomy) covers all 25 types, with deep dives on device code phishing, quishing, infostealers, wipers, clickjacking, path traversal, command injection and the four kinds of flood.

![The original 23 attacks: signal and log source (rows 24-32 are in the map below)](../images/cs-attacks-detection-signals.svg)

> **DBA analogy.** Every attack leaves rows in some table. Detection engineering is writing the query that finds those rows without returning half the table. The log source is the table, the signal is the `WHERE` clause, the threshold is the `HAVING`, and the baseline is yesterday's AWR report. If a table was never created (the log was never onboarded), no query can find the rows.

**How to read the query sketches.** KQL uses common Microsoft Sentinel / Defender XDR table names, and SPL uses typical Splunk sourcetypes. **Adapt the field names to your tables, and verify** with `| take 5` or `| head 5` first. The 20 everyday queries are already in the repo's [KQL and SPL cheat sheet](../cybersecurity-track/06-siem-sentinel-splunk/05-kql-spl-cheat-sheet.md#22-the-20-queries), so this page links to them instead of repeating them. **ATT&CK IDs are hints: verify them at attack.mitre.org**, because techniques get added and renumbered.

## Contents

1. [Identity and access](#1-identity-and-access) (IdP), now with account takeover
2. [Endpoint and server](#2-endpoint-and-server) (EDR), now with fileless malware
3. [Network](#3-network) (SIEM, DNS, NDR), now with network scanning
4. [Cloud, web and API](#4-cloud-web-and-api) (WAF, API logs, DLP, CSPM, edge logs)
5. [Other high-impact](#5-other-high-impact) (SIEM, CI logs, agent logs)
6. [AI-era threats](#6-ai-era-threats) (email, finance and call records, EDR, agent logs, ML pipeline, inference logs)
7. [Attack types taxonomy](#7-attack-types-taxonomy) (25 types: phishing, identity, malware, web, DDoS)
8. [Detection maturity: IOC, behaviour, anomaly](#8-detection-maturity-ioc-behaviour-anomaly)
9. [Which log sources to onboard first](#9-which-log-sources-to-onboard-first)
10. [Corrections and hedges](#10-corrections-and-hedges)
11. [Interview quick-fire](#11-interview-quick-fire)

## The one-page map

| # | Attack | Watch for | Where to check (concrete) | ATT&CK / ATLAS (verify) | Protection (≤5 words) | Lab rule |
|---|---|---|---|---|---|---|
| 1 | Password spraying | Few attempts per user across many accounts, from one source | Entra ID `SigninLogs` (50126), Okta System Log `user.session.start` failures | T1110.003 | Enforce strong password policy | `password_spraying` |
| 2 | Credential stuffing | Rapid tries of breached pairs, many unknown users, rotating IPs | IdP sign-in logs, WAF/CDN bot logs on `/login` | T1110.004 | Block and rate-limit logins | `credential_stuffing` |
| 3 | MFA push bombing | Repeated denied/timed-out prompts, then an approve | Entra `SigninLogs` (500121 + MFA detail), Okta `deny_push` events | T1621 | Use number-matching MFA | `mfa_push_bombing` |
| 4 | Session hijacking | Session token used from a new IP and ASN, no re-auth | Entra `AADNonInteractiveUserSignInLogs` (`SessionId`), Okta session context | T1539, T1550.004, T1557 | Monitor and expire sessions | `session_hijacking` |
| 5 | OAuth consent abuse | Consent to an unverified app with high-risk scopes | Entra `AuditLogs` "Consent to application", Okta `app.oauth2.as.consent.grant` | T1528, T1550.001 | Restrict and review app consent | `oauth_consent_abuse` |
| 6 | ClickFix | Pasted shell commands: explorer → PowerShell cradle + RunMRU | Defender `DeviceProcessEvents` + `DeviceRegistryEvents`, Sysmon 1/13, 4104 | T1204.004, T1059.001 | Block suspicious command execution | `clickfix` |
| 7 | Web shell | Web server process spawns a shell | EDR process tree (w3wp, httpd, nginx, java parents) | T1505.003 | Detect and remove web shells | `web_shell` |
| 8 | LOLBin abuse | Signed tools with network or odd arguments | EDR / Sysmon 1 command lines (certutil, mshta, regsvr32, rundll32) | T1218, T1105 | Monitor and restrict LOLBins | `lolbin_abuse` |
| 9 | Ransomware | Mass renames to a new extension, shadow copies deleted | EDR file events (`DeviceFileEvents`), Sysmon 11, file-server 4663 | T1486, T1490 | Use EDR and offline backups | `ransomware` |
| 10 | Lateral movement | Admin logons to hosts the account never used | `DeviceLogonEvents`, Windows 4624 type 3/10 in the SIEM | T1021, T1078 | Segment network and limit access | `lateral_movement` |
| 11 | DNS tunnelling | Long, high-entropy subdomains, volume per base domain | DNS resolver logs, `DnsEvents` / ASIM `_Im_Dns`, Zeek `dns.log` | T1071.004, T1572 | Monitor and block suspicious DNS | `dns_tunnelling` |
| 12 | C2 beaconing | Periodic outbound connections with low jitter | Zeek `conn.log`, NDR, VPC Flow Logs, `DeviceNetworkEvents` | T1071.001, T1573 | Detect and block C2 traffic | `c2_beaconing` |
| 13 | SQL injection | SQL syntax in parameters from one source | WAF logs (CRS 942xxx rules), app and DB error logs | T1190 | WAF and parameterised queries | `sql_injection` |
| 14 | API token abuse | Known token from a new IP plus a call-rate surge | API gateway logs (APIM, Apigee, Kong, AWS API Gateway) | T1550.001, T1528 | Rotate and scope API tokens | `api_token_abuse` |
| 15 | Data exfiltration | Bulk export far above the user's baseline | DLP / CASB (Purview, Netskope), proxy upload bytes | T1567.002, T1052.001 | DLP and egress controls | `data_exfiltration` |
| 16 | Cloud misconfiguration | Public access or risky policy changes | CloudTrail (`AWSCloudTrail`), `AzureActivity`, CSPM findings | T1530, T1686.001 (was T1562.007) | Harden and continuously monitor | `cloud_misconfiguration` |
| 17 | Edge exploitation | Exploit signature, then config change / new admin | VPN/firewall syslog (`CommonSecurityLog`, `Syslog`) | T1190, T1136, T1098 | Patch and secure edge devices | `edge_exploitation` |
| 18 | DDoS | Request spike with rising 5xx | WAF/CDN/load-balancer logs and metrics | T1498, T1499.002 | DDoS mitigation and autoscale | `ddos` |
| 19 | Spearphishing | Link click, then a risky sign-in | `UrlClickEvents` + `SigninLogs` in the SIEM | T1566.002, T1557 | Phishing-resistant MFA, link scanning † | `spearphishing` |
| 20 | Vishing | Call, then MFA reset, then new-device sign-in | ITSM/help-desk records + Entra `AuditLogs` + `SigninLogs` | T1566.004, T1684.001 (was T1656), T1098.005 | Call back on directory number † | `vishing_mfa_reset` |
| 21 | Supply-chain attack | Package digest/signature/provenance mismatch | CI logs (dependency and attestation steps), registry audit | T1195.002, T1195.001 | Verify vendors and code integrity | `supply_chain` |
| 22 | Prompt injection (indirect here; direct in 6.4) | Agent tool calls outside the approved plan after reading external content | Agent / MCP gateway tool-call logs | ATLAS AML.T0051.001 (not ATT&CK) | Validate and sanitise inputs ‡ | `indirect_prompt_injection` |
| 23 | Insider threat | Unusual data access or copying (e.g. a DBA's 02:00 bulk export) | DB audit / DAM + DLP + UEBA in the SIEM | T1213, T1005, T1052.001 | Monitor behaviour, enforce least privilege | `insider_threat` |
| 24 | Account takeover (ATO) | Unusual sign-in, then MFA-method, mailbox-rule or profile changes | IdP: Entra `SigninLogs` + `AuditLogs`, M365 `OfficeActivity` (`New-InboxRule`) | T1078.004, T1098.005, T1114.003, T1564.008 | Enable risk-based authentication | `account_takeover` |
| 25 | Fileless malware | Encoded script + in-memory injection, no file dropped | EDR: memory/injection events, AMSI, 4104, Sysmon 8/10 | T1059.001, T1027, T1055, T1620 | Memory and behaviour analytics | `fileless_malware` |
| 26 | Network scanning | One source → many hosts/ports, mostly rejected | NDR: Zeek `conn.log` (`conn_state`), firewall denies, VPC Flow Logs | T1046, T1595.001 | Rate-limit and block scanning | `network_scanning` |
| 27 | AI-generated phishing | Young look-alike domain + payment-change intent (not "AI text") | SIEM: `EmailEvents` + domain-age TI + ERP vendor-master audit | T1566.002, T1583.001; ATLAS AML.T0052 | AI-aware email filtering | `ai_generated_phishing` |
| 28 | Deepfake impersonation | Exec "call" → urgent payment or new beneficiary, no callback | SOC: payment audit + call records (Teams, Zoom, PBX) | T1684.001 (was T1656), T1566.004; ATLAS AML.T0088, AML.T0052.001 | Verify identities via trusted channels | `deepfake_impersonation` |
| 29 | Malicious AI agents | Agent runtime spawns off-list shells, egress to unknown domains | EDR on agent hosts + agent/MCP gateway logs | T1059, T1567; ATLAS AML.T0053, AML.T0086 | Restrict and sandbox AI agents | `malicious_ai_agent` |
| 30 | Data poisoning | Ingest from unapproved source, hash ≠ manifest, label shift | AI logs: ML pipeline / registry audit (MLflow, SageMaker, DVC) | ATLAS AML.T0020 | Use trusted verified datasets | `data_poisoning` |
| 31 | Model theft / exfiltration | Bulk weight downloads; extraction-style API querying | Cloud logs: registry + storage data events; inference logs | ATLAS AML.T0025, AML.T0005.001 | Control access and encrypt models | `model_theft` |
| 32 | Adversarial AI attacks | Bursts of near-duplicate, low-confidence inputs with label flips | AI logs: inference / AI gateway, model monitoring | ATLAS AML.T0043, AML.T0015 | Test, monitor and harden models | `adversarial_input` |

**Protection column.** The wording follows the newer infographic where it has a line. † marks our own wording for rows whose line we did not have; ‡ marks a slogan this page corrects (6.4). Five words are a reminder, not a control design: each row's section has the real mitigation. Rows 24-32 are new: sections [1.6](#16-account-takeover-ato), [2.5](#25-fileless-malware), [3.4](#34-network-scanning) and [6](#6-ai-era-threats). The newer infographic says "30" attacks; merged with the original 23 (prompt injection appears in both), this page has 32 distinct rows. Count them on your copy (verify).

Five more lab rules come from the [taxonomy](#7-attack-types-taxonomy): `device_code_phishing`, `quishing`, `infostealer_token_replay`, `wiper` and `syn_flood`.

---

## 1. Identity and access

The IdP is the front door. In the lab, losing the IdP log costs 10 of 37 detections, more than any other source.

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

*Why the query changed:* the first version counted denials over the whole table with no window, so 5 denials spread over a month still fired. 500121 also covers more than "user tapped Deny": timeouts, wrong codes, "No, it's not me" and broken Authenticator registrations all land there. The query now bins denials **per user per 30 minutes**, requires a success **after** the last denial, and lists the detail text so you can read the reason.

```kusto
// Push bombing: >=5 MFA failures for one user in a 30-minute bin, then a LATER success (adapt; verify)
// 500121 = "authentication failed during strong authentication request": several reasons, read Reasons
let Window = 30m;
let DenialBursts = SigninLogs
    | where TimeGenerated > ago(1d) and ResultType == "500121"
    | summarize Denials = count(), FirstDenial = min(TimeGenerated), LastDenial = max(TimeGenerated),
                Reasons = make_set(tostring(Status.additionalDetails), 5), DenialIPs = make_set(IPAddress, 10)
          by UserPrincipalName, Bucket = bin(TimeGenerated, Window)
    | where Denials >= 5;
SigninLogs
| where TimeGenerated > ago(1d) and ResultType == "0"
| join kind=inner DenialBursts on UserPrincipalName
| where TimeGenerated between (LastDenial .. LastDenial + Window)   // the success comes after the denials
| summarize arg_min(TimeGenerated, IPAddress, AutonomousSystemNumber, Location)
          by UserPrincipalName, Bucket, Denials, FirstDenial, LastDenial, ReasonText = tostring(Reasons)
```
(A burst that crosses a bin edge is split in two. If that matters, lower the threshold or use a sliding window such as `row_window_session()`.)
```text
index=okta eventType IN ("user.mfa.okta_verify.deny_push","system.push.send_factor_verify_push","user.authentication.auth_via_mfa")
| eval t=_time, denied=if(eventType=="user.mfa.okta_verify.deny_push" OR 'outcome.result'=="FAILURE",1,0)
| eval approved=if(eventType=="user.authentication.auth_via_mfa" AND 'outcome.result'=="SUCCESS",1,0)
| bin _time span=30m
| stats sum(denied) as denies max(eval(if(denied==1,t,null()))) as last_deny max(eval(if(approved==1,t,null()))) as approved_at by _time, actor.alternateId
| where denies>=5 AND approved_at > last_deny
```

### 1.4 Session hijacking / token theft · gap, extra depth
- **What:** the attacker steals a **session cookie or refresh token** (adversary-in-the-middle phishing kits, info-stealer malware) and replays it. MFA already happened, so the attacker skips it.
- **Signal:** the **same session ID / token** used from a new IP **and** a new ASN or country, with no fresh interactive sign-in. A new IP in the same mobile ASN is usually just the phone changing networks.
- **Where:** Entra `AADNonInteractiveUserSignInLogs` and `SigninLogs` (join on `SessionId`), Defender XDR "AiTM" and "anomalous token" alerts, Okta session context (`authenticationContext.externalSessionId`), app logs that record session IDs.
- **Mitigate:** token protection / token binding where supported, continuous access evaluation (CAE), compliant-device conditional access, short session lifetimes for admins, phishing-resistant MFA (it defeats AiTM kits). Verify which apps and platforms your provider covers.
- **False positives:** corporate VPN with split egress, mobile carriers, cloud proxies (Zscaler-style) that change egress ASN.
- **First triage:** revoke the user's refresh tokens and sessions, then check what the token did (mail access, inbox rules, file downloads, new MFA methods). Resetting the password alone does not kill a stolen token.
- **Learn:** [Conditional access and session risk](../cybersecurity-track/03-security-foundations/04-identity-and-access-management.md#26-conditional-access-and-session-risk) · [The right off-switch for each trust path](../cybersecurity-track/14-defending-against-ai-driven-attacks/03-exposure-and-identity-revocation.md#23-the-right-off-switch-for-each-path) · [Token storage defences](../appsec-course/10-api-authentication/03-authentication-defenses-and-token-storage.md) · [impossible_travel.yml](../cybersecurity-track/06-siem-sentinel-splunk/lab/rules/impossible_travel.yml)

*Why the query changed:* the non-interactive table had no time filter (it is the biggest identity table you have, so the query was slow and costly), and rows with an **empty** `SessionId` joined with each other, which produced false "same session" pairs. Both sides now filter on time and `isnotempty(SessionId)`, and the replay must come after the interactive start.

```kusto
// Same SessionId: interactive start on one network, later non-interactive use from a new ASN (adapt; verify)
let Interactive = SigninLogs
    | where TimeGenerated > ago(7d) and ResultType == "0" and isnotempty(SessionId)   // wider: the session may be older
    | summarize StartTime = min(TimeGenerated), StartIPs = make_set(IPAddress, 20),
                StartASNs = make_set(tostring(AutonomousSystemNumber), 20) by SessionId, UserPrincipalName;
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(1d) and ResultType == "0" and isnotempty(SessionId)
| join kind=inner Interactive on SessionId, UserPrincipalName
| where TimeGenerated > StartTime
| where not(set_has_element(StartASNs, tostring(AutonomousSystemNumber))) and not(set_has_element(StartIPs, IPAddress))
| extend Country = tostring(parse_json(LocationDetails).countryOrRegion)   // a string in this table: parse it
| summarize FirstReplay = min(TimeGenerated), ReplayIPs = make_set(IPAddress, 10), Countries = make_set(Country, 5),
            Apps = make_set(AppDisplayName, 10) by UserPrincipalName, SessionId, StartTime
```

### 1.5 OAuth consent abuse (illicit consent grant) · gap, extra depth
- **What:** a phishing link asks the user to "sign in" to a harmless-looking app. Really it is an OAuth consent screen, and the attacker's app gets a token for the user's mail or files. No password is stolen, so a reset does not help.
- **Signal:** a user consents to an **unverified, multi-tenant** app asking for **high-risk scopes** such as `Mail.Read`, `Mail.Send`, `Files.ReadWrite.All` and `offline_access` (long-lived refresh). Bonus signals: an app name that imitates a known brand, a reply URL on a new domain, many users consenting to the same new app.
- **Where:** Entra `AuditLogs` (OperationName "Consent to application", "Add service principal", and "Add app role assignment to service principal" for **application** permissions an admin granted), Defender for Cloud Apps / app governance, M365 unified audit log, Okta `app.oauth2.as.consent.grant`.
- **Mitigate:** restrict user consent (only verified publishers and low-risk permissions, or none), turn on the **admin consent workflow**, review existing grants regularly, and use app governance policies to flag over-privileged apps.
- **False positives:** real business apps that are not yet publisher-verified.
- **First triage:** revoke the app's grants and disable the service principal, then check what it read (mail access logs). Do not only reset the password.
- **Learn:** [Playbook D: suspicious OAuth consent](../cybersecurity-track/10-cloud-security/06-cloud-incident-response.md#25-playbook-d-suspicious-oauth-consent-entra--microsoft-365) · [OAuth and token types](../appsec-course/11-api-authorization-and-oauth/03-oauth-and-token-types.md) · [Entra ID identity](../cybersecurity-track/10-cloud-security/02-cloud-identity.md#22-azure--entra-id)

*Why the query changed:* "Consent to application" covers **delegated** consent. Application permissions (an app that reads every mailbox with no user present) are granted as an app role and log "Add app role assignment to service principal". That row is rarer and more dangerous, so it is kept without a scope filter.

```kusto
// Delegated consent with high-risk scopes + admin-granted application permissions (adapt; verify)
let RiskyScopes = dynamic(["Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite.All", "offline_access"]);
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName in ("Consent to application", "Add app role assignment to service principal")
| extend App = tostring(TargetResources[0].displayName), Props = tostring(TargetResources[0].modifiedProperties),
         Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| where OperationName == "Add app role assignment to service principal" or Props has_any (RiskyScopes)
| project TimeGenerated, OperationName, Actor, App, Props
```
(For app role assignments, `TargetResources[0]` can be the resource API (for example Microsoft Graph) rather than the client app; read one sample row and pick the right element.)

### 1.6 Account takeover (ATO)
*Row 24, new in the AI-era infographic.*
- **What:** the attacker signs in with a real account (a phished, stuffed or stolen password, plus an MFA bypass such as AiTM, push fatigue or a SIM swap) and then **settles in**: registers their own MFA method, adds a mailbox rule that forwards or hides mail, and changes the recovery phone or email. The changes **after** the sign-in are what separates ATO from a single bad login, and they are why a password reset alone fails.
- **Signal:** a risky sign-in (an ASN **and** a device never seen for the user, or an IdP risk of medium/high), then within about an hour one or more **persistence changes**: "User registered security info", `New-InboxRule` / `Set-InboxRule` (Outlook on the web, PowerShell) or `UpdateInboxRules` (rules made in the Outlook desktop client) with `ForwardTo` / `DeleteMessage` or keywords such as *invoice*, *payment*, *security*, mailbox forwarding through `Set-Mailbox`, or a recovery-contact change. Two or more kinds of change: critical.
- **Where:** Entra `SigninLogs` + `AuditLogs` (authentication-methods operations), M365 unified audit / Sentinel `OfficeActivity` (`New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`, `Set-Mailbox`; Defender XDR `CloudAppEvents` carries the same actions, verify the `ActionType` values), Okta System Log (factor activation, profile update; verify the event types), IdP risk detections.
- **Mitigate (the infographic's "enable risk-based authentication"):** sign-in-risk and user-risk Conditional Access policies (verify licensing), phishing-resistant MFA, a Conditional Access policy that only allows **security-info registration** from a trusted network or compliant device, and external auto-forwarding blocked by default.
- **False positives:** a traveller setting up a new laptop, a new joiner's first day. The lab requires a new ASN **and** an unknown device, so the traveller's inbox rule on his known laptop stays quiet.
- **First triage:** revoke sessions, remove the attacker's MFA method, inbox rules and recovery contacts, reset the password, then read what the forwarding rule sent. ATO is often step one of invoice fraud, so check the payments too (6.2).
- **Learn:** [Session hijacking (1.4)](#14-session-hijacking--token-theft--gap-extra-depth) · [The right off-switch for each trust path](../cybersecurity-track/14-defending-against-ai-driven-attacks/03-exposure-and-identity-revocation.md#23-the-right-off-switch-for-each-path) · [Conditional access and session risk](../cybersecurity-track/03-security-foundations/04-identity-and-access-management.md#26-conditional-access-and-session-risk) · lab rule `account_takeover`

*Why the query changed:* "Update user" fires on almost every directory sync and profile edit, so it drowned the real changes. It is replaced by the security-info operations and by `UpdateInboxRules`, the operation Exchange logs when the rule is made in the **Outlook desktop client** (the old query only saw rules made in Outlook on the web or PowerShell). Both sides now have a time filter.

```kusto
// ATO: a risky sign-in, then MFA-method or mailbox-rule changes within 1 hour (adapt; verify operation names)
let risky = SigninLogs
    | where TimeGenerated > ago(1d) and ResultType == "0" and RiskLevelDuringSignIn in ("medium", "high")
    | project SigninTime = TimeGenerated, UserPrincipalName, IPAddress, AutonomousSystemNumber;
let changes = union
    (AuditLogs | where TimeGenerated > ago(1d)
        | where OperationName in ("User registered security info", "Admin registered security info", "User changed default security info")
        | project ChangeTime = TimeGenerated, UserPrincipalName = tostring(TargetResources[0].userPrincipalName), Change = OperationName),
    (OfficeActivity | where TimeGenerated > ago(1d)
        | where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
        | project ChangeTime = TimeGenerated, UserPrincipalName = UserId, Change = Operation);
risky
| join kind=inner changes on UserPrincipalName
| where ChangeTime between (SigninTime .. SigninTime + 1h)
| summarize Changes = make_set(Change), Kinds = dcount(Change) by UserPrincipalName, SigninTime, IPAddress
```
(The lab uses "new ASN + unknown device" instead of the IdP's risk level, so you can see the logic. In production, use both, and remember `RiskLevelDuringSignIn` shows `hidden` without the Entra ID P2 licence: then the `risky` half silently returns nothing. `UpdateInboxRules` rows carry the rule details in `OperationProperties`, which can be thin; read the rule in the mailbox too.)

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

### 2.5 Fileless malware
*Row 25, new in the AI-era infographic.*
- **What:** code that lives in memory instead of on disk. A script host (PowerShell, mshta, wscript) decodes a payload and loads it with reflection, or injects it into another process. Persistence can sit in a WMI subscription or a registry value that holds a script. No new EXE lands on disk, so a hash-based scanner sees nothing. "Fileless" is a spectrum: the first stage is often a document, LNK or script file on disk.
- **Signal:** an **encoded or obfuscated** command line (`-enc`, `FromBase64String`, `[Reflection.Assembly]::Load`, `IEX` on a downloaded string) from an **unusual parent** (Word, Excel, Outlook, WMI, mshta), **and** memory telemetry from that process shortly after (remote thread creation, APC injection, process hollowing, reflective load, an AMSI detection), **and no matching file write**. Each signal alone is noisy. Together they are strong.
- **Where:** EDR memory and injection events (Defender `DeviceEvents` action types such as `CreateRemoteThreadApiCall` and `AmsiScriptDetection`; verify the names), Sysmon 8 (CreateRemoteThread) and 10 (ProcessAccess), PowerShell 4104 script-block logging (shows the **decoded** script), Sysmon 19-21 or WMI-Activity logs for WMI persistence.
- **Mitigate (the infographic's "memory and behaviour analytics"):** EDR with memory scanning and behaviour rules, AMSI plus script-block logging, ASR rules such as "Block Office applications from creating child processes" and "...from injecting code into other processes" (verify names), PowerShell Constrained Language Mode and WDAC for standard users.
- **False positives:** configuration-management agents (SCCM, Intune) run encoded PowerShell, and screen readers and some security tools inject into other processes. The lab plants both, and neither alerts, because each has only one of the signals.
- **First triage:** isolate the host and **capture memory before any reboot** (fileless evidence dies with the process), pull the decoded script from 4104, then check WMI subscriptions and run keys for persistence.
- **Learn:** [Why encoded PowerShell alone is not enough](../cybersecurity-track/07-edr-xdr-mdr/04-investigating-an-edr-alert.md#24b-why-encoded-powershell-alone-is-not-enough) · [Sysmon telemetry](../cybersecurity-track/07-edr-xdr-mdr/02-edr-telemetry-and-sysmon.md#22-sysmon-free-endpoint-telemetry) · [Exploit protection and ASR rules](../cybersecurity-track/03-security-foundations/07-defense-in-depth-and-control-testing.md#263-exploit-protection-and-asr-rules) · lab rule `fileless_malware`

```kusto
// Fileless: encoded script host, then an injection event from the same process within 5 min (adapt; verify ActionTypes)
let script = DeviceProcessEvents
    | where FileName in~ ("powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe")
    | where ProcessCommandLine matches regex @"(?i)(\s-e(nc|ncodedcommand)?\s|frombase64string|reflection\.assembly)"
    | project DeviceId, ScriptTime = Timestamp, ProcessId, Parent = InitiatingProcessFileName, ProcessCommandLine;
DeviceEvents
| where ActionType in ("CreateRemoteThreadApiCall", "QueueUserApcRemoteApiCall", "AmsiScriptDetection")
| join kind=inner script on $left.DeviceId == $right.DeviceId, $left.InitiatingProcessId == $right.ProcessId
| where Timestamp between (ScriptTime .. ScriptTime + 5m)
| project ScriptTime, Timestamp, DeviceName, Parent, ActionType, ProcessCommandLine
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

### 3.4 Network scanning
*Row 26, new in the AI-era infographic.*
- **What:** finding live hosts and open services. **External** scanning of your internet edge never stops (search engines for devices, researchers, botnets) and is mostly noise. **Internal** scanning from a workstation is a strong signal: a compromised host is mapping the network before lateral movement (3.1).
- **Signal:** one source touches **many distinct host:port pairs** in a few minutes, and **most connections fail**: rejected (Zeek `conn_state` `REJ`) or unanswered (`S0`). Horizontal (one port, many hosts, for example 445 or 3389) and vertical (many ports, one host) both count. In the lab: 300 host:port pairs in 3 minutes, 89% failed.
- **Where:** NDR / Zeek `conn.log`, firewall deny logs, VPC Flow Logs (`REJECT`), IDS scan signatures, EDR network events (`DeviceNetworkEvents`, Sysmon 3).
- **Mitigate (the infographic's "rate-limit and block scanning"):** for internal scans, microsegmentation (a workstation has no reason to reach server admin ports), deception (decoy IPs and ports that nobody legitimate touches), and a short, reviewed allow-list of authorised scanners with their schedule. At the edge, reduce what is exposed: blocking every scanner IP is whack-a-mole.
- **False positives:** the vulnerability scanner, asset discovery (CMDB), monitoring. Allow-list them by source **and** schedule, and keep the list visible: the lab prints that `10.20.0.50` would alert without it.
- **First triage:** which process on the source scanned (EDR), what is that host's recent history, and is there lateral movement from it?
- **Learn:** [TCP vs UDP (scans and floods by layer)](../cybersecurity-track/02-networking/01-osi-and-tcp-ip.md#24-tcp-vs-udp) · [Microsegmentation](../cybersecurity-track/03-security-foundations/07-defense-in-depth-and-control-testing.md#272-microsegmentation) · [AI-assisted recon (the attacker's side)](../cybersecurity-track/16-ai-assisted-security-testing/02-ai-assisted-recon-and-attack-surface.md) · lab rule `network_scanning`

```text
index=zeek sourcetype=bro:conn:json NOT id.orig_h IN ("10.20.0.50")
| bin _time span=5m
| eval pair='id.resp_h'.":".'id.resp_p', failed=if(conn_state IN ("REJ","S0","RSTO","RSTR","OTH"),1,0)
| stats dc(pair) as pairs dc(id.resp_h) as hosts dc(id.resp_p) as ports avg(failed) as failed_share by _time id.orig_h
| where pairs>=100 AND failed_share>=0.5
```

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
- **Layers:** this row is the HTTP (layer 7) flood. SYN, UDP and DNS floods are in [7.5](#75-ddos-4), with the lab's `syn_flood` rule.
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
UrlClickEvents   // click, then a risky sign-in within 30 min. Sentinel: TimeGenerated; Defender advanced hunting: Timestamp
| where TimeGenerated > ago(1d) and ActionType == "ClickAllowed"
| project ClickTime = TimeGenerated, AccountUpn, Url, NetworkMessageId
| join kind=inner (SigninLogs | where ResultType == "0"
    | project SigninTime = TimeGenerated, UserPrincipalName, IPAddress, AutonomousSystemNumber, RiskLevelDuringSignIn)
    on $left.AccountUpn == $right.UserPrincipalName
| where SigninTime between (ClickTime .. ClickTime + 30m) and RiskLevelDuringSignIn in ("medium", "high")
```
(QR codes scanned on a phone and links inside attachments often leave **no click row**: hunt the sign-in instead, see [Real-world pitfalls §2.6](../cybersecurity-track/06-siem-sentinel-splunk/06-real-world-pitfalls.md#26-url-clicks-and-qr-codes).)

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

> **Dedupe resets first.** One admin reset usually writes more than one audit row (the admin's action plus a row by the reset service), so a raw join counts the same reset twice. Collapse rows per user within a few minutes before joining. The pattern, and the "admin reset or 'Admin deleted security info' → unmanaged new-ASN sign-in within 2 h" chain, are in [Sentinel pitfalls §2.11](../cybersecurity-track/06-siem-sentinel-splunk/06-real-world-pitfalls.md#211-help-desk--vishing-chain-dedupe-resets-then-hunt).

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
*Row 22. The newer infographic calls it "prompt injection" and files it under AI threats: see [6.4](#64-prompt-injection-reconciled-with-row-22) for the direct form and the "validate and sanitise inputs" correction.*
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

## 6. AI-era threats

The newer infographic adds seven AI threats. Six are new rows here (27 to 32). The seventh, prompt injection, was already row 22 (see 6.4). The detection idea does not change: find the behaviour in the right log. What changes is **the log**. "AI logs" and "cloud logs" in the infographic mean the ML pipeline and model-registry audit, the inference or AI-gateway log, and, for deepfakes, the finance and call records that show the **result** of the fraud. Most SOCs collect none of these yet. The lab needs four new sources for this section (see its [log-source table](labs/detection-signals/README.md#the-18-log-sources)).

For the full agent and LLM threat picture, use the [agent threat matrix](04-agent-threat-matrix.md) and [02 LLM security](../02-llm-security/README.md). This section is only the SOC view: signal, log, first step.

### 6.1 AI-generated phishing
*Row 27.*
- **What:** LLMs write fluent, personalised lures in any language, at scale, using details scraped from LinkedIn and company sites. Bad grammar is gone as a signal.
- **Signal: behaviour, not authorship.** A **look-alike sender domain** (edit distance 1 or 2 from a real partner, for example `northwind-suppl1es.example`), **registered days ago**, a **first-time sender**, and an **intent** to move money, change bank details or collect credentials. Then the follow-up action: a vendor-master change in the ERP, a reply, or a sign-in from a new ASN. "Was this written by AI?" is not a usable signal. In the lab, the attack scores 0.31 on an AI-text score and a harmless vendor newsletter scores 0.97, and the rule ignores the score.
- **Where:** email security message logs (Defender for Office 365 `EmailEvents`, message trace, impersonation and intent verdicts; verify the fields), domain-age threat intel, the ERP vendor-master audit. The infographic says SIEM because the mail, threat intel and ERP are joined there.
- **Mitigate (the infographic's "AI-aware email filtering"):** impersonation and look-alike protection for your real partners' domains, ML filters that score **behaviour** (sender history, intent, links), DMARC enforcement on your own domain, a report button, and the control the attacker cannot write around: **every bank-detail change is confirmed by calling back on a number already on file**.
- **False positives:** a partner's genuinely new domain after a rebrand, new suppliers. A real vendor changing banks is not a detection problem: it is what the callback is for.
- **First triage:** purge the message everywhere, block the domain and its siblings, check who replied or changed vendor data, and if money moved, call the bank's fraud line at once (recalls are time-critical).
- **Learn:** [Why "detect AI-written text" is not a control](../cybersecurity-track/16-ai-assisted-security-testing/01-how-attackers-use-ai-phishing-vishing-smishing.md#22-why-detect-ai-written-text-is-not-a-control) · [Behaviour beats authorship: the lab](../cybersecurity-track/16-ai-assisted-security-testing/01-how-attackers-use-ai-phishing-vishing-smishing.md#24-behaviour-beats-authorship-the-lab) · [Speed and scale at each stage](../cybersecurity-track/14-defending-against-ai-driven-attacks/01-what-ai-changes-for-attackers.md#21-speed-and-scale-at-each-stage) · [Evading a phishing detector](labs/evasion-and-adversarial-training/README.md) · lab rule `ai_generated_phishing`

```kusto
// Look-alike vendor domains. KQL has no edit-distance function I know of (verify): precompute look-alikes
// of your partners' domains with a permutation tool (for example dnstwist) into a watchlist, then join.
// Sentinel tables use TimeGenerated (Timestamp exists only in Defender advanced hunting); one row per message + recipient after dedupe
EmailEvents
| where TimeGenerated > ago(1d) and EmailDirection == "Inbound"
| where SenderFromDomain in~ ((_GetWatchlist("VendorLookalikes") | project SearchKey))
| summarize arg_max(TimeGenerated, *) by NetworkMessageId, RecipientEmailAddress
| project TimeGenerated, RecipientEmailAddress, SenderFromAddress, SenderFromDomain, Subject, DeliveryAction
```

### 6.2 Deepfake impersonation
*Row 28.*
- **What:** a synthetic voice or video of an executive or colleague, cloned from public recordings, used on a call or meeting to push an urgent payment, a credential reset or access. In the reported Arup case (2024), a finance worker joined a video call where every other "colleague" was synthetic, and paid out about US$25 million. The same trick hits help desks (5.2) and remote hiring.
- **Signal: the result, not the face.** An **executive-sourced** request via call or video that leads to an **urgent payment or a new beneficiary** with **no callback**, asks to skip the normal approval ("confidential, do not discuss"), and comes from an **external tenant or a number not in the directory** that uses the executive's display name.
- **Where:** finance / ERP payment and vendor-master audit, call and meeting records (Teams call records, Zoom, PBX CDRs), help-desk tickets. The infographic says SOC: detection here is mostly process plus people, and the SOC joins the records.
- **Mitigate (the infographic's "verify identities via trusted channels"):** call back on the directory number, agreed code words for high-risk requests, a second approver above a payment threshold, external-meeting labels or restrictions on unknown tenants, and training with real examples. Deepfake-detection tools exist, but it is an arms race: do not make them the control.
- **False positives:** a real, urgent executive request. The callback separates them: the lab's verified CEO payment does not alert.
- **First triage:** stop or recall the payment (the bank's fraud line, now), keep the call record and any recording, tell the impersonated executive, and check whether other staff got the same call.
- **Learn:** [Deepfake fraud: the Arup case](../cybersecurity-track/14-defending-against-ai-driven-attacks/01-what-ai-changes-for-attackers.md#22-deepfake-fraud-the-arup-case-2024) · [How attackers use AI for vishing](../cybersecurity-track/16-ai-assisted-security-testing/01-how-attackers-use-ai-phishing-vishing-smishing.md#21-what-ai-changes-in-each-channel) · [Vishing before an MFA reset (5.2)](#52-vishing-before-an-mfa-reset--gap-extra-depth) · lab rule `deepfake_impersonation`

### 6.3 Malicious AI agents
*Row 29.*
- **What:** an AI agent (a coding agent, a browser or computer-use agent, an MCP-connected assistant) that executes harmful actions. It may be **hijacked** by prompt injection (5.4), **poisoned** by a malicious skill, plugin or MCP server, simply **over-privileged**, or **built by the attacker** (agentic malware, AI-orchestrated intrusions such as the one reported as GTG-1002).
- **Signal:** the agent runtime's process tree spawns **shell commands outside its allow-list** (or chains them with `;`, `&`, `|`), reads secrets (`.env`, SSH keys, cloud credential files), or talks to **domains outside its egress allow-list**. In the agent's own logs: tool calls outside the approved plan.
- **Where:** EDR on the agent host (process and network events), agent / MCP gateway tool-call logs, egress proxy and DNS. The infographic says EDR, and the lab rule needs only EDR.
- **Mitigate (the infographic's "restrict and sandbox AI agents"):** run agents in a container or VM sandbox, give them short-lived and narrowly scoped credentials (no standing secrets), a command allow-list, an egress allow-list, a separate identity per agent, and human approval for sinks (send, pay, delete, push).
- **False positives:** coding agents really do run `git`, tests and package installs. Allow-list exactly those (the lab's `DEV-AGENT02` stays quiet), with no chaining.
- **First triage:** kill the agent session and revoke its tokens, read the trace to find what content it read just before (the injection source), and rotate every secret it could read.
- **Learn:** [Agent threat matrix: tool abuse](04-agent-threat-matrix.md#2-tool-abuse-infographic-asi02--asi05--llm03) · [Agent threat matrix: monitoring](04-agent-threat-matrix.md#7-monitoring-infographic-asi08--asi10--llm06) · [Sandboxing agent code execution](../05-agent-security/sandboxing/README.md) · [Agent detection: baselines plus rules](../05-agent-security/monitoring-and-response/README.md#24-detection-baselines-plus-rules) · [AI-orchestrated intrusion: GTG-1002](../cybersecurity-track/14-defending-against-ai-driven-attacks/01-what-ai-changes-for-attackers.md#23-ai-orchestrated-intrusion-gtg-1002-reported-november-2025) · [Agent threat gaps lab](labs/agent-threat-gaps/README.md) · lab rule `malicious_ai_agent`

```kusto
DeviceProcessEvents   // shells spawned by agent runtimes, minus the allow-list (adapt the runtime names; verify)
| where InitiatingProcessFileName in~ ("ai-agent-runner.exe", "mcp-host.exe", "node.exe", "python.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "bash", "sh")
| where not(ProcessCommandLine matches regex @"(?i)^(cmd(\.exe)?\s+/c\s+)?(git (status|diff)|npm test)\s*$")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
```
(`node.exe` and `python.exe` are also ordinary programs, so scope the rule to hosts or service accounts that run agents.)

### 6.4 Prompt injection (reconciled with row 22)
- The newer infographic lists **prompt injection**: hidden instructions hijacking AI outputs, checked in agent logs, with "validate and sanitise inputs" as the defence. This page already covers the **indirect** form in [5.4](#54-indirect-prompt-injection), because that is the one a SOC sees in tool-call logs. Row 22 now carries both names.
- **Direct** injection (the user types it) shows in the AI gateway or prompt logs: jailbreak patterns, guardrail blocks per user, repeated refusals followed by a success.
- **Correction:** no input filter reliably removes injections. Filters help, but the controls that hold are privilege separation, an approved plan per task, human approval for sinks, and treating model output as untrusted. See [what does not work on its own](../02-llm-security/prompt-injection/README.md#what-does-not-work-on-its-own) and [direct vs indirect](../02-llm-security/prompt-injection/README.md#22-direct-vs-indirect).

### 6.5 Data poisoning
*Row 30.*
- **What:** the attacker corrupts training, fine-tuning or RAG data (flipped labels, a hidden trigger "backdoor", biased samples) so the model learns the wrong thing. Ways in: scraped web sources, a shared drive, a compromised pipeline account or config, a third-party dataset, user-feedback loops.
- **Signal:** an ingest from a source **outside the approved list**, a **computed hash that differs from the manifest**, an unexpected writer of the data files, a **distribution shift** against history (in the lab, the fraud-label rate jumps from about 0.04 to 0.21), and a training job that uses an **unreviewed** dataset version. Later: accuracy drops on a canary set.
- **Where:** ML pipeline, dataset and model-registry audit (MLflow, SageMaker, Vertex AI, Azure ML, DVC), object-storage data events (who wrote the file), CI logs for pipeline-config changes. Most platforms do **not** log content hashes unless you add that step.
- **Mitigate (the infographic's "use trusted verified datasets"):** approved sources only, signed manifests and hashes (data provenance), dataset versioning, a review gate before training, label-distribution checks, and canary or holdout evaluation before deployment.
- **False positives:** a legitimate new source that nobody registered (fix the registry, not the rule), seasonal shifts in labels.
- **First triage:** freeze the dataset version and stop the training or deployment, diff against the last good version, find who wrote the files, and retrain from the last good data.
- **Learn:** [Data and model poisoning](../02-llm-security/model-threats/README.md#22-data-and-model-poisoning-llm052026) · [Training-data hygiene lab](labs/training-data-hygiene/README.md) · lab rule `data_poisoning`

### 6.6 Model theft / exfiltration
*Row 31.*
- **What:** copying the model. (a) **Artifact theft:** the weights are taken from the registry, object storage, a build runner or a laptop. (b) **Extraction through the API:** many queries, then a copy is trained on the answers, which is easier when the API returns full scores or log-probabilities. Related attacks take the **training data** out instead: model inversion and membership inference.
- **Signal:** (a) model-weight downloads far above the identity's baseline, from a new IP, off-hours, or to external storage (the lab: 36 GB vs a 76 MB daily median); (b) per API key: a volume spike against its baseline, very diverse or grid-like inputs, and most calls asking for full scores (the lab: 600 calls an hour, 100% unique, 100% with scores, against a baseline of 6 an hour).
- **Where:** model-registry and storage audit (the infographic's "cloud logs": CloudTrail S3 data events, Azure Storage logs; data events are often **off by default** and cost money, verify), inference or AI-gateway logs, DLP for model file types (`.safetensors`, `.onnx`, `.gguf`, `.pt`).
- **Mitigate (the infographic's "control access and encrypt models"):** least privilege on the registry, private endpoints, KMS encryption with logged key use, no long-lived keys for contractors; on APIs, quotas per key, return labels instead of full scores where you can, and abuse monitoring. Watermarking and fingerprinting of models are still maturing (verify).
- **False positives:** the deployment pipeline (the lab's daily 9 GB download is its baseline and stays quiet), researchers pulling models for evaluation, batch-scoring partners (baseline each key).
- **First triage:** revoke the identity or key, find where the bytes went, and assess what was lost (business value, and any training data the model can leak).
- **Learn:** [Model extraction and theft](../02-llm-security/model-threats/README.md#23-model-extraction-and-theft-llm062026) · [Evasion, adversarial training and model extraction lab](labs/evasion-and-adversarial-training/README.md) · [Membership inference and model inversion lab](../brightix-course/m03-llm-vulnerabilities-owasp/labs/model-inversion-membership-inference/README.md) · lab rule `model_theft`

```kusto
AIGatewayLogs_CL   // your AI gateway / APIM log; the table and column names are placeholders (adapt)
| where TimeGenerated > ago(1d)
| summarize Calls = count(), UniqueInputs = dcount(InputHash_s), WithScores = countif(ReturnScores_b)
          by ApiKey_s, ClientIp_s, bin(TimeGenerated, 1h)
| extend UniqueShare = UniqueInputs * 1.0 / Calls, ScoreShare = WithScores * 1.0 / Calls
| where Calls >= 300 and UniqueShare >= 0.9 and ScoreShare >= 0.9
```

### 6.7 Adversarial AI attacks
*Row 32.*
- **What:** inputs crafted to make a model wrong: a spam, malware or fraud classifier is pushed to say "benign", an image gets a small perturbation, an LLM gets a jailbreak suffix. Without access to the model, the attacker **probes the decision boundary through the API**.
- **Signal:** from one key, a **burst of near-duplicate inputs** with small changes (character swaps, extra spaces), **low confidence** near the threshold, **label flips**, often with full scores requested, and then a success. On the model side: a rising share of low-confidence predictions.
- **Where:** inference or AI-gateway logs, model monitoring (confidence distribution, drift), and the downstream effect (the spam that got through).
- **Mitigate (the infographic's "test, monitor and harden models"):** adversarial training, red-teaming before release, returning labels instead of scores, rate limits and near-duplicate detection per key, and ensembles or input normalisation where they help (check them with adaptive attacks).
- **False positives:** load tests send identical, **confident** requests (the lab's `key_loadtest` stays quiet), A/B tests, a user re-submitting edits of their own text.
- **First triage:** limit or block the key, collect the variant that succeeded, add it to the training and evaluation sets, and check whether it was already used in production.
- **Learn:** [Adversarial ML defences](../02-llm-security/adversarial-ml-defenses/README.md) · [Evasion and adversarial training lab](labs/evasion-and-adversarial-training/README.md) · lab rule `adversarial_input`

---

## 7. Attack types taxonomy

A second infographic, "Types of cyber attacks", lists **25 types in 5 families**. Most are already rows above, so each line here gives a one-line definition, the key signal and the key defence, and links to the row. The thin ones get a short deep dive below their table. Five of them also have new lab rules (`device_code_phishing`, `quishing`, `infostealer_token_replay`, `wiper`, `syn_flood`). **Concepts, signals and defences only: no attack tooling.**

### 7.1 Phishing (6)

| Type | What, in one line | Key signal | Key defence | More |
|---|---|---|---|---|
| Spear phishing | A targeted email lure, often to an AiTM login page | Click, then a sign-in from a new ASN | Phishing-resistant MFA, link scanning | [5.1](#51-spearphishing) |
| SMS phishing (smishing) | The lure arrives by text message, on a phone outside your mail filter | User reports; mobile sign-ins from new ASNs | Mobile threat defence, phishing-resistant MFA | [AI in each channel](../cybersecurity-track/16-ai-assisted-security-testing/01-how-attackers-use-ai-phishing-vishing-smishing.md#21-what-ai-changes-in-each-channel) |
| Voice phishing (vishing) | A phone call, now often with a cloned voice | Call → MFA reset → new device | Callback on the directory number | [5.2](#52-vishing-before-an-mfa-reset--gap-extra-depth), [6.2](#62-deepfake-impersonation) |
| QR code phishing (quishing) | The link hides in a QR image, scanned on a personal phone | QR-flagged mail, then a mobile sign-in from a new ASN | QR-decoding mail filter, compliant-device access | below |
| Consent phishing | A "sign in" that is really an OAuth consent screen | Consent to an unverified app with high-risk scopes | Restrict user consent, admin consent workflow | [1.5](#15-oauth-consent-abuse-illicit-consent-grant--gap-extra-depth) |
| Device code phishing | The victim types the attacker's device code on the real sign-in page | Device-code sign-in for a user with no device-code history | Block the device code flow with Conditional Access | below |

#### Device code phishing
- **How it works:** the OAuth 2.0 **device authorization grant** (RFC 8628) lets a device without a keyboard (a TV, a meeting-room panel, a CLI) sign in: the device shows a short code, and the user types it on a sign-in page on another device. The attacker starts this flow themselves, sends the code in a lure ("enter this code to join the Teams meeting"), and the victim signs in on the **real** Microsoft page, with **real** MFA. The attacker's waiting client then receives the access and refresh tokens. Microsoft has reported campaigns using it, for example the one it named Storm-2372 (February 2025; verify).
- **Why training fails:** the URL is genuine, the MFA prompt is genuine, and nothing is typed on a fake site. "Check the link" advice does not help.
- **Signal:** a sign-in with authentication protocol **device code** for a user who never uses it (most users never should), especially from an IP or ASN that is not theirs. In the lab, the meeting-room account uses it every morning (its baseline), and `lena` uses it once, from a new ASN: critical.
- **Where:** Entra `SigninLogs` and `AADNonInteractiveUserSignInLogs`, filtered on `AuthenticationProtocol == "deviceCode"` (verify the field and value in your tenant), Okta System Log for its device authorization flow.
- **Defence:** a Conditional Access policy with the **authentication flows** condition that **blocks device code flow**, with documented exceptions only (for example meeting-room devices). Microsoft recommends blocking it wherever possible; check current licensing and feature status at source. Also: revoke refresh tokens when you detect it, and use token protection where supported.
- **First triage:** revoke the user's sessions and refresh tokens, then check what the token was used for (mail, files, device registration).

*Why the query changed:* it now keeps a **per-user first-seen** date for device code, so the output says "first device-code sign-in ever for this user, at <time>". The baseline starts from **interactive** sign-ins on purpose: the non-interactive table is dominated by meeting-room devices and the authentication broker refreshing tokens, so a baseline built there marks almost everyone as "known". The non-interactive table is used only in step 2, to see what the new token did.

```kusto
// Step 1: users whose FIRST successful device-code sign-in (30-day lookback) is in the last day (verify the field and value)
let NewDeviceCodeUsers = SigninLogs
    | where TimeGenerated > ago(30d) and AuthenticationProtocol == "deviceCode" and ResultType == "0"
    | summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Signins = count(),
                IPs = make_set(IPAddress, 10), ASNs = make_set(tostring(AutonomousSystemNumber), 10),
                Apps = make_set(AppDisplayName, 10) by UserPrincipalName
    | where FirstSeen > ago(1d);
// Step 2: what the new token did afterwards (the same users' non-interactive refreshes in the last day)
NewDeviceCodeUsers
| join kind=leftouter (
    AADNonInteractiveUserSignInLogs
    | where TimeGenerated > ago(1d) and ResultType == "0"
    | summarize TokenUses = count(), TokenApps = make_set(ResourceDisplayName, 10), TokenIPs = make_set(IPAddress, 10)
          by UserPrincipalName) on UserPrincipalName
| project UserPrincipalName, FirstSeen, Signins, IPs, ASNs, Apps, TokenUses, TokenApps, TokenIPs
```
(Exclude the documented meeting-room and kiosk accounts with a watchlist, not by name patterns.)

#### QR code phishing (quishing)
- **How it works:** the link is inside a **QR code image** in the email body or a PDF, so filters that only rewrite and scan text links do not see it (many now decode QR codes; verify yours). The user scans it with a **personal phone**, outside the corporate proxy and EDR, and lands on an AiTM login page.
- **Signal:** a message flagged as containing a QR code (often "your MFA expires", "sign this document"), from a new domain, followed within an hour or two by a **mobile** sign-in from a new ASN on an **unknown** device, or by token replay (1.4). In the lab: the QR mail at 10:05, then a mobile sign-in to OfficeHome from a new ASN at 10:21.
- **Defence:** QR-decoding mail filtering, Conditional Access that requires a compliant or managed device for mobile access, phishing-resistant MFA (it defeats AiTM kits), and training: "never scan a QR code to sign in to work".
- **ATT&CK:** there is no dedicated sub-technique; map it to Phishing (T1566.001 attachment / T1566.002 link; verify). An AI assistant once invented "T1566.099" for it: [why you validate IDs](../cybersecurity-track/15-ai-for-security-operations/03-threat-intel-with-ai.md).

### 7.2 Identity (5)

| Type | What, in one line | Key signal | Key defence | More |
|---|---|---|---|---|
| Password spraying | One common password against many accounts, slowly | One source, many users, 1-3 failures each | Banned passwords, smart lockout, MFA | [1.1](#11-password-spraying) |
| Credential stuffing | Leaked username/password pairs from other sites | High rate, many unknown users, one tool fingerprint | Bot management, breached-password checks | [1.2](#12-credential-stuffing) |
| MFA bombing | Push after push until the user taps Approve | ≥5 denials, then an approval | Number matching, phishing-resistant MFA | [1.3](#13-mfa-push-bombing-mfa-fatigue--gap-extra-depth) |
| Token theft | A session cookie or refresh token is stolen (AiTM kit, infostealer) | Same token from a new IP and ASN | Token protection, CAE, compliant devices | [1.4](#14-session-hijacking--token-theft--gap-extra-depth), infostealers below |
| Session hijacking | The stolen session is replayed, so MFA is skipped | No re-auth on a new network | Revoke sessions, short lifetimes for admins | [1.4](#14-session-hijacking--token-theft--gap-extra-depth) |

### 7.3 Malware (5)

| Type | What, in one line | Key signal | Key defence | More |
|---|---|---|---|---|
| Ransomware | Encrypts (and usually steals) data for extortion | Mass renames to one extension, shadow copies deleted | EDR, offline/immutable backups | [2.4](#24-ransomware) |
| Infostealers | Steal browser passwords, cookies and tokens, sold as "logs" | Non-browser process reads browser stores, then token replay | EDR, token protection, passkeys | below |
| Spyware | Covert monitoring: keys, screen, microphone, location | Keyboard hooks, screen capture, steady uploads | EDR/MTD, fast mobile patching | below |
| Banking trojans | Steal banking sessions with web injects or app overlays | Browser injection, overlay/accessibility abuse | EDR/MTD, no sideloading, transaction signing | below |
| Wipers | Destroy data and boot records, often dressed as ransomware | Mass deletes + raw-disk (MBR) write, no renames | Offline/immutable backups, segmentation | below |

#### Infostealers
- **What:** commodity malware-as-a-service that grabs saved browser passwords, **session cookies and tokens**, autofill data and crypto wallets, uploads them in seconds, and is often gone afterwards. The "logs" are sold, and buyers replay the cookies to skip MFA. Several families have been widely reported in recent years (verify current names). Delivery: cracked software, malvertising, fake updates, ClickFix (2.1), and malicious agent skills ([the ClawHavoc case](../caase-course/ch4-computer-use-browser-and-coding-agents/03-openclaw-case-study.md)).
- **Signal:** a **non-browser process reads browser credential or cookie databases** (`Login Data`, `Cookies`, `key4.db`, `logins.json`), a small, quick upload, an EDR "stealer" detection, and then, hours or days later, that user's **token used from a new ASN with no MFA**. In the lab, the endpoint rule fires on its own (high), and the IdP replay raises it to critical. The session-hijacking rule also fires on the replay: one incident, two rules.
- **Defence:** EDR in block mode, token protection / binding and CAE, short session lifetimes, passkeys and a password manager (a passkey cannot be stolen as a reusable password, but cookies still can), and blocked installs of unmanaged software. **After an infection, revoke every session and rotate every password saved in that browser**, including the user's personal accounts.
- **First triage:** isolate the host, revoke the user's sessions and tokens, list what the browser held, then hunt for replays.

#### Spyware and banking trojans
- **Spyware** ranges from stalkerware to commercial mercenary spyware on phones (including zero-click exploits). On desktops, EDR sees keyboard hooks, screen-capture APIs and regular uploads. On phones, you need mobile threat defence, fast OS patching, the vendors' threat notifications, and hardened modes such as Lockdown Mode for high-risk staff (verify current features). ATT&CK hints: T1056.001, T1113, T1123 (verify).
- **Banking trojans** steal online-banking sessions with **web injects** (extra fields injected into the bank's real page) or, on Android, **overlays** and abuse of accessibility permissions. Many now also act as loaders for other malware. Signals: browser injection telemetry, apps asking for accessibility rights, fraud alerts from the bank. Defences: EDR/MTD, no sideloading, and bank-side transaction signing on a separate device for finance staff. ATT&CK hint: T1185 Browser Session Hijacking (verify).

#### Wipers
- **What:** destructive malware that deletes or overwrites files and the **boot record or partition table**, so data and machines cannot recover. Many wipers **pose as ransomware** with a ransom note, but there is no working key to buy (publicly reported examples include NotPetya in 2017 and several wipers used against Ukraine in 2022; verify details). Assume there is no decryptor: recovery is from backups or not at all.
- **Signal:** one process **deletes or overwrites many files in a minute** **and** **writes to the raw disk** (`\\.\PhysicalDrive0`, the MBR) or deletes shadow copies and backups, often with a "ransom" note but **no renames or encryption**. In the lab, the ransomware rule stays quiet (nothing renamed), and the wiper rule fires on deletes plus the MBR write. A 200-file temp cleanup and a disk imager **reading** the raw disk do not alert.
- **Defence:** **offline or immutable backups with tested restores** (see [immutable backups and restore testing](../cybersecurity-track/03-security-foundations/07-defense-in-depth-and-control-testing.md#241-immutable-backups-and-restore-testing)), segmentation, EDR tamper protection, and admin tiering, because wipers often spread with domain-admin credentials or Group Policy.
- **First triage:** isolate fast and protect the backups first. Do not reboot hosts whose boot record may be gone (they will not start, and memory evidence is lost), then rebuild from known-good images.
- **ATT&CK (verify):** T1485 Data Destruction, T1561.002 Disk Structure Wipe, T1490 Inhibit System Recovery.

### 7.4 Web application (5)

| Type | What, in one line | Key signal | Key defence | More |
|---|---|---|---|---|
| SQL injection | Input reaches a SQL statement as code | SQL syntax in parameters, 5xx, DB errors | Bind variables (prepared statements) | [4.1](#41-sql-injection) |
| Cross-site scripting (XSS) | Input becomes script in another user's browser | WAF 941xxx rules, CSP violation reports | Output encoding, strict CSP, Trusted Types | [XSS](../appsec-course/12-input-validation-and-injection/02-injection-vulnerabilities.md#2-cross-site-scripting-xss) |
| Clickjacking | Your page in an invisible frame; the user clicks your real button | Hard to log: CSP `frame-ancestors` violation reports | CSP `frame-ancestors`, X-Frame-Options fallback | below |
| Path traversal | `../` in a file parameter reads files outside the intended folder | `../`, `%2e%2e%2f` in parameters, WAF 930xxx | Resolve the path, check it stays under the base folder | below |
| Command injection | Input reaches an operating-system shell | `;`, `&&`, `$()` in parameters, web server spawning shells | No shell: argument lists, strict validation | below |

#### Clickjacking
- **How it works:** another site loads your page (for example a "Transfer" or "Approve" button) in an invisible `<iframe>` and puts its own bait ("Win a prize") on top. The user's click lands on your real button, with their real session.
- **Signal:** hard to see in logs. Use CSP violation reports for `frame-ancestors`, `Referer` values from unknown sites on sensitive actions, and header scanners that flag a missing policy.
- **Defence:** `Content-Security-Policy: frame-ancestors 'none'` (or `'self'` plus named partners), `X-Frame-Options: DENY` only as a fallback for old browsers, `SameSite` cookies, and re-confirmation for sensitive actions.
- **Learn:** [X-Frame-Options and frame-ancestors](../appsec-course/14-api-defenses-data-security-and-headers/03-security-headers-csp-and-cors.md#5-x-frame-options-and-frame-ancestors) · [security-headers-analyzer lab](../appsec-course/14-api-defenses-data-security-and-headers/labs/security-headers-analyzer/README.md)

#### Path traversal
- **How it works:** a parameter such as `?file=report.pdf` is joined to a folder path, and `../` sequences (also URL-encoded or double-encoded) climb out of the folder to read configuration files, keys or source code. AI agents have the same bug when a tool takes a file path from model output.
- **Signal:** `../`, `..\`, `%2e%2e%2f` in parameters (WAF CRS 930xxx rules, verify), 200 responses on those requests with unusual sizes, file-access audit on sensitive paths.
- **Defence:** canonicalise the path and check that the **resolved** path is still under the base folder, prefer IDs mapped to files over file names, and run the app with least privilege.
- **Learn:** [Fuzzing: interesting values (path traversal)](../appsec-course/12-input-validation-and-injection/03-fuzzing-and-brute-forcing.md) · [Function-call parameter abuse lab](../caase-course/ch3-agent-memory-context-and-tool-use/labs/03-function-call-parameter-abuse/README.md)

#### Command injection
- **How it works:** input is placed into a shell command line (for example a "ping this host" feature), and shell characters (`;`, `&&`, `|`, `$( )`, backticks) add the attacker's commands.
- **Signal:** shell metacharacters in parameters (WAF CRS 932xxx, verify), and on the server the same signal as a web shell: the **web server process spawns a shell** (2.2).
- **Defence:** do not use a shell: call the program with an argument list (`shell=False` in Python), validate input strictly (a hostname regex), or use a library call that needs no external program.
- **Learn:** [Command injection in the vulnerable shop](../appsec-course/01-security-champions-and-appsec-basics/06-risks-beyond-the-top-10.md#6-the-hands-on-exercises-in-one-table) · [vulnerable-shop lab](../appsec-course/01-security-champions-and-appsec-basics/labs/vulnerable-shop/README.md) · [Web shell (2.2)](#22-web-shell--gap-no-detection-lab-before)

### 7.5 DDoS (4)

The key question for any flood is **which layer**, because the layer decides who can see it and who can stop it. Layer 3/4 floods never reach your WAF logs, and a WAF cannot stop a flood that fills your internet link.

| Type | Layer | What, in one line | Key signal | Key defence |
|---|---|---|---|---|
| HTTP flood | 7 (application) | Many valid-looking requests exhaust the app or database | Requests per path far above baseline + rising 5xx and latency, many IPs, odd user agents / JA4 | WAF rate rules, bot management, CDN caching, autoscaling **with a cost cap** ([4.6](#46-ddos), lab rule `ddos`) |
| SYN flood | 4 (transport) | SYNs that never finish the handshake fill the server's connection backlog | High SYN rate to one service, mostly **half-open** (Zeek `S0`) | SYN cookies, load-balancer or cloud DDoS protection, upstream scrubbing (lab rule `syn_flood`) |
| UDP flood | 3/4 | A volume of UDP packets fills the link or the device | Bandwidth and packets-per-second spikes, ICMP "port unreachable" storms | Upstream scrubbing by the ISP or cloud provider, drop unneeded UDP at the edge |
| DNS flood | 7 (DNS) | (a) A query flood on your DNS servers (random subdomains, "water torture"); (b) **reflection / amplification**: small spoofed queries to open resolvers send large answers to the victim | (a) NXDOMAIN spike with random labels; (b) large DNS responses you never asked for | Anycast DNS provider, response rate limiting (RRL), no open resolvers, source-address validation (BCP 38) |

- **Autoscaling is not free.** Scaling out absorbs an HTTP flood but turns it into a bill ("denial of wallet"). Set budgets, alerts and maximum instance counts. The same applies to LLM APIs ([model denial of service](../caisp-course/ch3-llm-top-10-vulnerabilities/04-model-denial-of-service.md)).
- **A flood can be a smokescreen.** While the team watches the graphs, check for credential stuffing (1.2) and data exfiltration (4.3).
- **Provider services** (AWS Shield, Azure DDoS Protection, Cloudflare and others) differ in what each tier covers. Verify at source before you rely on one.

```text
index=zeek sourcetype=bro:conn:json id.resp_p=443
| bin _time span=1m
| stats count as attempts count(eval(conn_state=="S0")) as half_open dc(id.orig_h) as sources by _time id.resp_h
| eventstats median(attempts) as base by id.resp_h
| eval half_share=half_open/attempts
| where attempts>=max(10*base,100) AND half_share>=0.5
```

---

## 8. Detection maturity: IOC, behaviour, anomaly

| Level | Example from this page | Strength | Weakness |
|---|---|---|---|
| **Atomic IOC** (indicator of compromise) | Block `203.0.113.50`, the domain `verify-human.example.net`, a file hash | Cheap, precise, easy to share (STIX) | The attacker changes it in minutes: bottom of the [Pyramid of Pain](../cybersecurity-track/05-soc-fundamentals/03-frameworks-attack-killchain-pyramid.md#25-the-pyramid-of-pain) |
| **Behavioural signal** (indicator of attack) | explorer → PowerShell cradle + RunMRU, web server → shell, ≥5 MFA denies → approve | Survives new IPs, domains and hashes; maps to ATT&CK | Needs the right telemetry, and legitimate tools behave similarly (tuning) |
| **Anomaly / baseline** (UEBA) | DBA rows outside **their** hours, token from a new IP at **5×** its rate, beacon CV ≤ 0.1, bytes vs the user's median, model-weight bytes vs the identity's median, API calls vs the key's hourly median | Finds new attacks and insiders with no known pattern | Needs history; noisy on new users, new apps and changes (the lab's `it.ops2` false positive) |

Good programmes layer all three. An IOC hit is evidence, a behaviour is a detection, and an anomaly is a lead for a hunt. See [IOC vs IOA](../cybersecurity-track/05-soc-fundamentals/03-frameworks-attack-killchain-pyramid.md#26-ioc-vs-ioa) and [precision and recall in SOC words](../cybersecurity-track/15-ai-for-security-operations/04-detection-engineering-with-ai.md#23-precision-and-recall-in-soc-words). Test every rule with a true-positive and a benign sample before you ship it ([testing detections](../cybersecurity-track/06-siem-sentinel-splunk/02-detection-engineering.md#24-testing-detections)).

## 9. Which log sources to onboard first

From the lab's "drop one source" table (section 6 of the demo) plus cost and effort:

| Priority | Source | Attacks it covers here | Why this order |
|---|---|---|---|
| 1 | **IdP** sign-in + audit (Entra ID, Okta) | 10: spray, stuffing, push bombing, session hijack, consent, account takeover, device code phishing, + half of spearphish, vishing and quishing (+ infostealer context) | Identity is the new perimeter; cheap and usually native connectors |
| 2 | **EDR** (process, file, registry, logon, memory, network) | 9: ClickFix, web shell, LOLBin, ransomware, lateral movement, fileless, infostealer, wiper, malicious AI agent | The process tree is the best single endpoint signal; it also holds DNS/network events in real life |
| 3 | **Cloud control-plane audit** (CloudTrail, Azure Activity) | Cloud misconfiguration (+ key abuse) | Free or cheap, small volume, high value |
| 4 | **Email security** (clicks + message verdicts) | Spearphishing and quishing (with the IdP), AI-generated phishing | Phishing is still the top initial-access vector |
| 5 | **Edge appliances** (VPN/firewall, off-box syslog) | Edge exploitation | No EDR on these, and attackers wipe local logs |
| 6 | **WAF / CDN** | SQL injection, DDoS (+ stuffing at `/login`) | Covers internet-facing apps |
| 7 | **DNS resolver** | DNS tunnelling (+ C2 domains, phishing domains) | Large volume but cheap per event; filter or summarise |
| 8 | **API gateway**, **DLP**, **DB audit / DAM** | API token abuse, exfiltration, insider threat | Crown-jewel data paths; start with sensitive schemas only |
| 9 | **NDR / flow**, **CI**, **agent tool logs**, **help-desk** | Beaconing, scanning, SYN flood, supply chain, prompt injection, vishing context | Build as your environment needs them; agent logs are new: design the schema early |
| 10 | **MLOps / model registry**, **inference / AI gateway**, **payments + call records** | Data poisoning, model theft, adversarial input, deepfake impersonation | New for most SOCs: ask the data-science, platform and finance teams; they own the logs |

The lab's "IdP + EDR only" run catches **17 of 37**, and vishing only in a degraded form (medium severity, no call record). That is a common starting point for a small SOC, and the other 20 show what to add next. Note which ones they are: four of the six AI-era rules need sources (MLOps, inference, payments) that most SOCs have never asked for.

## 10. Corrections and hedges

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
> - **Indirect prompt injection is not an ATT&CK technique.** Use MITRE ATLAS (AML.T0051.001, LLM Prompt Injection: Indirect) and OWASP LLM01.
> - **ATT&CK IDs that moved recently** (verify at attack.mitre.org): T1204.004 Malicious Copy and Paste (ClickFix, added in 2025), T1566.004 Spearphishing Voice, T1684.001 Impersonation, T1621 MFA Request Generation.
> - **Renamed/revoked in ATT&CK v19 (April 2026).** The *Defense Evasion* tactic was split into **Stealth** (TA0005, same ID) and **Defense Impairment** (TA0112), and several IDs were revoked: T1562.007 Disable or Modify Cloud Firewall → **T1686.001** *Disable or Modify System Firewall: Cloud Firewall*; T1656 Impersonation → **T1684.001** *Social Engineering: Impersonation* (tactic Stealth); T1562.008 Disable or Modify Cloud Logs → **T1685.002**; T1070.001 Clear Windows Event Logs → **T1685.005**. Rows 16, 20 and 28 show the old ID in brackets because older rules, Navigator layers and vendor mappings still use it. Release notes: https://attack.mitre.org/resources/updates/updates-april-2026/
> - **Error codes and operation names** (Entra 50126, 50034, 500121; Okta event types; AuditLogs operation names) are the ones commonly documented. Confirm them in your own tenant before you build a rule on them.
> - **KQL sketches corrected after production use** (1.3 windowed denials and a later success, 1.4 time filter and `isnotempty(SessionId)`, 1.5 app role assignments, 1.6 `UpdateInboxRules` instead of "Update user", 5.1 and 6.1 `TimeGenerated` on Sentinel email tables, 7.1 per-user first-seen from interactive sign-ins). Each has a *why the query changed* line. More traps: [Real-world Sentinel and Defender pitfalls](../cybersecurity-track/06-siem-sentinel-splunk/06-real-world-pitfalls.md).
> - **Scattered Spider** is a name used in public reporting for a loose group. Attribution is not needed to detect the help-desk pattern.
>
> **From the AI-era and taxonomy infographics:**
> - **"30 attacks".** Merged with the original 23 (prompt injection appears in both), this page has 32 distinct rows. Count them on your copy (verify).
> - **Five-word protections are slogans.** "Validate and sanitise inputs" does not stop prompt injection on its own (6.4), "rate-limit and block scanning" does little at the internet edge (3.4), and "autoscale" against DDoS needs a cost cap (7.5).
> - **"AI-aware email filtering" is not AI-text detection.** Filters that work score behaviour and context. Detectors of "AI-written" text are unreliable, and the lab ignores that score on purpose (6.1).
> - **Deepfake "detection" is mostly process.** Callback and dual approval catch it; pixel and voice analysis is an arms race (6.2).
> - **"Cloud logs" for model theft:** S3/Blob data events are often off by default and cost money, and extraction through the API leaves no download at all (6.6).
> - **"AI logs" for poisoning and adversarial inputs** usually do not exist until you build them: content hashes per dataset version, per-key inference logs with confidence (6.5, 6.7).
> - **ATLAS IDs** (AML.T0005.001, T0015, T0020, T0025, T0043, T0051.001, T0052, T0052.001, T0053, T0086, T0088) were checked against ATLAS 2026.12 (23 December 2026). Model extraction through the API is now *Replicate AI Model Behavior: Replicate Behavior from Model Outputs* (AML.T0005.001); the older AML.T0024.002 "Extract AI Model" was retired in 2026.10. ATLAS renames and adds agent techniques often, so re-check at atlas.mitre.org; the current map is [sheet 09](09-mitre-atlas-map.md).
> - **Device code flow blocking** uses the Conditional Access "authentication flows" condition; check licensing, exceptions (meeting-room devices) and current status at source.
> - **Quishing has no ATT&CK sub-technique** of its own; map it to T1566 (7.1).
> - **Malware family names and campaign names** (infostealer families, Storm-2372, NotPetya, the 2022 wipers, GTG-1002, Arup) come from public reporting. Use them as examples, not as detection logic.

## 11. Interview quick-fire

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

<details><summary><b>The attacker passed MFA. How do you still catch the account takeover?</b></summary>

Look at what happens **after** the sign-in. A new ASN on an unknown device is a lead; the confirmation is persistence within the next hour: a new MFA method registered, an inbox rule that forwards or deletes mail about invoices, a changed recovery phone. Two kinds of change together are critical. Respond by revoking sessions, removing the attacker's method, rules and recovery contacts, and resetting the password, then check what the forwarding rule sent and whether any payment details changed. Prevent it with risk-based Conditional Access, phishing-resistant MFA and a policy that only allows security-info registration from trusted devices or networks.
</details>

<details><summary><b>What is device code phishing, and why does "check the URL" training not help?</b></summary>

The attacker starts an OAuth device-code sign-in, sends the victim the code ("enter it to join the meeting"), and the victim types it on the **real** sign-in page and completes **real** MFA. The attacker's client receives the tokens. Nothing was fake, so URL checks fail. Detect sign-ins whose authentication protocol is device code for users with no device-code history, and block the flow with a Conditional Access authentication-flows policy, keeping documented exceptions (for example meeting-room devices).
</details>

<details><summary><b>A server shows a ransom note. How do you tell ransomware from a wiper, and why does it matter?</b></summary>

Ransomware renames or encrypts files (one new extension, high-entropy content) and usually deletes shadow copies. A wiper deletes or overwrites files and often writes to the raw disk or boot record, and the "ransom" note is cover: nothing is recoverable by paying. It matters for the decision: with a wiper there is no negotiation path, so you go straight to isolation, protecting backups, and rebuilding from offline or immutable copies. Do not reboot hosts whose boot record may be gone.
</details>

<details><summary><b>Your company now trains and serves its own models. What does the SOC need to detect poisoning, theft and adversarial probing?</b></summary>

New logs, then ordinary rules. From the ML pipeline: the source and content hash of every dataset version, compared with a signed manifest, and which training job used which version with what review. From the model registry and storage: who downloaded which weights, from where, how many bytes. From the inference or AI gateway: per API key, the volume, input diversity, whether full scores were requested, and the confidence of each answer. With those, poisoning is a hash or source mismatch, theft is bytes or calls far above a per-identity baseline, and adversarial probing is a burst of near-duplicate, low-confidence inputs with label flips.
</details>

---

Practise all of them in the [detection-signals lab](labs/detection-signals/): 37 planted attacks in 18 fake log sources, one rule per attack, a scorecard (37/37 detected, 1 false positive), a "which source would have caught it" table, and the "IdP + EDR only" comparison (17 of 37). Only test systems you own or have written permission to test.

[Cheat sheets home](README.md) · Previous: [02 LLM red teaming quick guide](02-llm-red-teaming-quick-guide.md) · Next: [04 The agent threat matrix](04-agent-threat-matrix.md)
