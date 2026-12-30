# 03. EDR response actions and product concepts

> **Module:** 07 · EDR / XDR / MDR · **Week:** 10 · **Time:** ~4 hours
> **You will:** choose the right response action for an alert, explain the risks of each one, and compare Microsoft Defender for Endpoint, CrowdStrike Falcon and SentinelOne by *concepts*, not by marketing.
> **Certification map:** SC-200 (investigate and respond with Defender for Endpoint); Security+ domain 4 (incident response); NIST SP 800-61 (containment, eradication, recovery).

---

## 1. Why it matters in a SOC / cloud-security job

Finding the attacker is half the job. The other half is **stopping them without breaking the business**.

- A wrong "isolate" on a domain controller can stop logons for the whole company.
- A slow response lets ransomware spread to file servers.
- Many SOCs write a **playbook** (a step list) that says which action may be taken automatically and which needs an approval.

Your employer will use one of these products. Interviewers ask about all three, so learn the shared ideas.

---

## 2. Understand it

![Response actions from light to heavy](../../images/cyb-07-03-edr-response-actions.svg)

### 2.1 The main response actions

| Action | What it does | Use when | Risk |
|---|---|---|---|
| **Isolate host** (network containment) | Cuts the host from the network. The agent keeps a channel to the EDR cloud so you can still manage it | Confirmed or very likely compromise; spreading threat | User and service downtime. A server may stop serving customers |
| **Kill process / process tree** | Stops the running malicious process and its children | A live threat on a host | The attacker may have persistence and restart it. A wrong kill can crash a legitimate app |
| **Quarantine file** | Moves a file to a safe place, removes execute rights, keeps a copy for analysis | A known bad file on disk | False positive blocks a legitimate file. Keep the original for the case |
| **Live response** | Opens a remote shell-like session to run commands, collect files, list processes | Deep investigation, collect evidence | Powerful: only trained staff, logged, approved |
| **Collect investigation package** | Gathers logs, autoruns, network info into an archive | Evidence for the case | Time; large files |
| **Block indicator** | Blocks a hash, IP, URL or certificate across all hosts | Known bad item | Over-blocking if the indicator is wrong |
| **Disable user / revoke sessions** | Done in identity tools (XDR can trigger it) | Stolen credentials | User disruption |
| **Remediate / roll back** | Some products can undo changes (for example restore files after ransomware). Rules differ by product | Ransomware | Not guaranteed. Backups are still the real plan |

### 2.2 Choosing the action: three questions

1. **How sure am I?** (confidence: low, medium, high)
2. **How bad if I am right?** (blast radius: one laptop, a server, a domain controller)
3. **How bad if I act and am wrong?** (business impact of the action)

A simple rule many teams use:

| Confidence | Asset | Action |
|---|---|---|
| High | Workstation | Isolate now, then investigate |
| High | Server / DC | Call the owner, get approval, then isolate (or contain a narrower way) |
| Medium | Any | Collect evidence first, watch, escalate |
| Low | Any | Monitor, tune the rule |

The lab encodes the same idea: a **score** per host. At 80 or more, it recommends *isolate*; from 40 to 79 it recommends *investigate*. A protected host (such as a domain controller) **needs human approval**.

### 2.3 After the action

Containment is not the end. Follow the incident-response phases (NIST SP 800-61 Rev. 3 aligns them with CSF 2.0 functions): **detect and analyze, contain, eradicate, recover, lessons learned**.

- **Scope:** search other hosts for the same hash, command line, domain or service name.
- **Eradicate:** remove persistence (services, tasks, Run keys), reset credentials that were exposed.
- **Recover:** restore, un-isolate, monitor closely.
- **Document:** timeline, actions, who approved. Auditors and insurers will ask.

### 2.4 Product concepts (neutral)

All three are cloud-managed EDR platforms with a sensor on each endpoint. Features and names change often. Always check the vendor's current documentation.

| Idea | Microsoft Defender for Endpoint | CrowdStrike Falcon | SentinelOne |
|---|---|---|---|
| **Delivery** | Built into Windows; onboard via Intune, Group Policy or a script. Part of the Microsoft Defender XDR portal | One lightweight sensor, cloud console | One agent, cloud console |
| **Data you query** | Advanced hunting (KQL tables such as `DeviceProcessEvents`) | Event search in the console and its query language | Deep visibility style queries |
| **Isolation** | "Isolate device" (full or selective) | "Network containment" | "Network quarantine" |
| **Remote investigation** | Live response session | Real Time Response | Remote shell |
| **Automation** | Automated investigation and remediation (AIR) | Policies and workflows | Policies and automatic remediation |
| **Managed service** | Microsoft Defender Experts (add-on) | Vendor MDR and managed hunting offerings | Vendor MDR offerings |

How to think about them:

- **Same job, different workflow.** If you know one console, you can learn another in days.
- **Ecosystem fit** matters. A Microsoft shop gets deep links to Entra ID, Intune, Office 365 and Sentinel. A mixed shop may value a vendor-neutral sensor.
- **Test, do not trust.** Run a proof of concept with your own attack simulations (see "Atomic Red Team" for safe tests), not only the vendor's demo.

### 2.5 Tamper protection and health

An attacker with admin rights will try to **disable the agent**. Turn on tamper protection, alert on "sensor stopped" or "host silent", and report agent coverage as a metric.

### 2.6 Microsoft Defender XDR depth (SC-200)

The SC-200 skills outline (study guide checked 2026-12-30; it lists skills "as of January 19, 2027") asks you to *configure* and *respond with* the features below. Names and preview status change often: re-check each Microsoft Learn page before an exam or a change.

**2.6.1 Automatic attack disruption.** *SC-200:* "Configure automatic attack disruption in Microsoft Defender XDR" and "Investigate and remediate incidents identified by automatic attack disruption".
- *What triggers it:* Defender correlates signals from endpoint, identity, email and SaaS into one **high-confidence incident** (ransomware, business email compromise and similar attacks in progress). It acts at the incident level, not on a single indicator.
- *What it does:* **contain device** (block it from talking to all onboarded devices), **contain IP** (for devices that are not onboarded), **disable user** (Defender for Identity), **contain user** (endpoint-layer block of that user's communication), **revoke sessions / suspend user** in Entra ID, and OAuth-app actions. Automatic **isolate device** of workstations is marked *preview*; Okta and AWS actions through Sentinel are *preview*.
- *Where you see it:* an **Attack Disruption** tag in the incident queue, a yellow banner on the incident, and an entry in the Action center. Every action can be undone by your team.
- *Prerequisites:* a qualifying licence (for example Microsoft 365 E5 or Defender for Endpoint Plan 2), the Defender products deployed (each product runs its own actions), MDE device discovery set to **Standard**, device groups not set to "No automated response", the Defender for Identity sensor on the domain controllers plus working action accounts, the Microsoft 365 connector in Defender for Cloud Apps, and Exchange Online mailboxes with mailbox auditing (for example `MailItemsAccessed`, `UpdateInboxRules`).
- *Common mistake:* a nightly HR script that "re-enables all active employees" silently undoes a disruption. Microsoft's own docs warn about this. Also: exclude break-glass and critical accounts deliberately (exclusions exist), not by turning automation off for everyone.

**2.6.2 Automated investigation and response (AIR), device groups and automation levels.** *SC-200:* "Manage automated investigation and response capabilities" and "Configure and manage device groups, permissions, and automation levels".
- Each **device group** has a remediation level: **Full remediation** (recommended, and the default for newer tenants; older pages call it "Full - remediate threats automatically"), three **Semi** levels (approval required for all folders / for non-temporary folders / for system folders; older pages said "core folders"), or **No automated response** (not recommended).
- Under semi-automation, pending actions wait in the Action center's **Pending** tab and **time out after seven days** (treated as rejected).
- Use groups to give servers, VIP laptops and kiosks different levels, and to scope which analysts see which devices (RBAC).
- *Change to know:* Microsoft's page says that from **September 1, 2026** AIR no longer runs as a separate investigation experience and cannot be triggered by hand. Its detection and response is built into the default antivirus stack. The SC-200 outline still names AIR, so learn both the concept and this change.
- *Common mistake:* putting the "Servers" group on *No automated response* "to be safe". That also excludes those servers from automatic containment during attack disruption.

**2.6.3 Attack surface reduction (ASR) rules.** *SC-200:* "Configure security policies for Microsoft Defender for Endpoint, including attack surface reduction (ASR) rules".
- Modes: **Not configured**, **Off/Disabled**, **Audit**, **Warn** (user can unblock for 24 hours; newer platform versions need admin approval to unblock), **Block**.
- Rollout: plan → **Audit** (read the ASR report and `DeviceEvents | where ActionType startswith "Asr"`) → add narrow exclusions → **Block** ring by ring → monitor. Microsoft calls three rules "standard protection" and says you can usually block them without long testing: *Block abuse of exploited vulnerable signed drivers*, *Block credential stealing from the Windows local security authority subsystem*, *Block persistence through WMI event subscription* (test the WMI rule first if you use Configuration Manager).
- Rules you will see in most rollouts: *Block all Office applications from creating child processes*, *Block executable content from email client and webmail*, *Block execution of potentially obfuscated scripts*, *Block process creations originating from PSExec and WMI commands*, *Use advanced protection against ransomware*.
- Requirements: Microsoft Defender Antivirus in **active** mode with real-time and cloud protection on. ASR is Windows only.
- *Exclusions are risk:* an excluded file runs and produces **no event at all**, so you also lose visibility. Prefer a per-rule exclusion for one signed binary over a global folder exclusion like `C:\Tools\*`.

**2.6.4 Custom detection rules from advanced hunting.** *SC-200:* "Create custom detection rules by using Advanced Hunting" and "Manage custom detection rules".

```kusto
// FAKE example: Office app starts PowerShell with an encoded command
DeviceProcessEvents
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe")
| where FileName =~ "powershell.exe" and ProcessCommandLine has "-enc"
| where DeviceName !startswith "lab-build-"   // documented exception, FAKE host prefix
| project Timestamp, DeviceId, DeviceName, ReportId, AccountUpn, ProcessCommandLine
```

- Return `Timestamp`, `DeviceId` and `ReportId` (for MDE tables) so alerts get the right device scope and process tree.
- Frequency: **Continuous (NRT)** (one table, no joins or unions), every 1, 3, 12 or 24 hours (fixed lookbacks of 4 h, 12 h, 48 h, 30 days). A rule produces at most **150 alerts per run**.
- Actions: devices (isolate, collect investigation package, antivirus scan, initiate investigation, restrict app execution), files (allow/block, quarantine), users (mark compromised, disable, reset authentication), email (move or soft/hard delete; needs `NetworkMessageId` and `RecipientEmailAddress`). Turning on attack disruption for a custom rule is *preview* and needs **All devices** scope.
- *Common mistake:* attaching **Isolate device** to a noisy rule on day one. Run it alert-only for a week, tune it, then add actions.

**2.6.5 Live response safety.** *SC-200:* "Perform actions on the device, including live response and collecting investigation packages".
- It is off until an admin enables it in **Advanced features** (servers are a separate switch). **Unsigned script execution** is a separate switch that Microsoft warns increases exposure: keep it off and sign your scripts.
- RBAC splits **basic** commands (`processes`, `persistence`, `getfile`) from **advanced** ones (`run`, `putfile`, `remediate`). Give advanced rights to few people.
- The session **command log** records each command. Sessions time out after 30 minutes idle, and a device can be in only one session at a time.
- *Common mistake:* pressing Ctrl+C and assuming `remediate` stopped. It only cancels in the portal; the agent may finish the change.

---

## 3. From DBA to security

> **From DBA to security.**
> - **Isolate host** is like **taking a RAC node out of the cluster** or putting a database in `RESTRICTED SESSION`: users are cut, but you (the DBA) can still get in to fix it.
> - **Approval before isolating a domain controller** is like **change control before bouncing production**. You do not stop a core system on a hunch.
> - **Live response** is like **SYSDBA access**: powerful, so it must be logged and limited to a few trained people.
> - **Rollback** is *not* a backup: you still need tested restore, as with RMAN.

---

## 4. Hands-on

### 4.1 Repo lab: simulated response

The lab class `SimulatedEDR` changes only an in-memory object. Real output from a run:

```text
REFUSED isolate SRV-DC01: protected host needs human approval
ISOLATED SRV-DC01 (simulated: only the EDR channel stays open)
ISOLATED WS-ACCT-07 (simulated: only the EDR channel stays open)
KILLED process G-102 on WS-ACCT-07 (simulated)
```

Lines 1 and 2 are the same request: first without approval (refused), then with approval (done). Open `lab/edr_analyzer.py` and find `isolate_host`. Questions to answer:

1. Why does it keep an `audit` list?
2. What happens if you isolate an already isolated host? (It returns `NOOP`. Safe to repeat.)

And the score ladder, also from the lab:

```text
lsass only -> 60 investigate
office+lolbins -> 100 isolate_host
all -> 100 isolate_host
```

One credential-dump alert alone gives 60 (investigate). Add the Office and LOLBin alerts and the host crosses the isolate line.

### 4.2 Free options to try (optional)

- If your employer already uses one of the three products, ask for a **read-only** analyst role. Look at the device page and the incident graph.
- Microsoft offers trial tenants for Defender; use only a trial tenant and a test VM.
- Atomic Red Team (open source, Red Canary) has small, documented tests mapped to ATT&CK. Run them only on your own VM.

---

## 5. Practice platforms

- TryHackMe: **SOC Level 1** and **SOC Level 2** paths. Search for rooms about incident response and endpoint investigation.
- HTB Academy: **SOC Analyst** job-role path; HTB Labs **Sherlocks** let you practice finding what happened on an endpoint.
- Library: "MITRE ATT&CK in Action" playbooks assign a **response owner** and an **approval level** to each response. Notice the same idea of approval tiers.

---

## 6. Three realistic scenarios

**Scenario 1: Ransomware starts on a laptop.**
*What happened:* many files are renamed in minutes; the EDR alerts "mass file modification". *Do:* isolate **immediately** (workstation, high confidence). Then check file shares the user could reach, disable the account sessions, and collect evidence.

**Scenario 2: Credential dumping on a file server.**
*What happened:* a tool read LSASS memory on a production file server. *Do:* call the server owner and the incident manager. Get approval, then isolate or restrict (block outbound except the EDR). Reset exposed credentials, including service accounts. Check for lateral movement from this server.

**Scenario 3: False positive on a backup agent.**
*What happened:* quarantining a backup agent file made backups fail. *Do:* restore the file, add a narrow, documented exception (full path and signer, not a whole folder), and note it in the tuning log. Lesson: test response actions on critical software in advance.

---

## 7. Common mistakes

1. Isolating a server without telling its owner.
2. Killing the child process but leaving the persistence (service, task, Run key).
3. Quarantining without keeping a copy for analysis.
4. Broad exclusions to silence a false positive.
5. Resetting only one password when the attacker reached many.
6. Letting live response sessions go unlogged.
7. Not telling the user: a user whose laptop "died" will often make a call that helps you; tell them what to do (and not to reboot).

---

## 8. Interview questions

<details><summary><b>Q1. What does "isolate host" do, and why can you still manage it?</b></summary>It blocks the host's normal network traffic. The agent keeps one allowed channel to the EDR cloud, so analysts can still run commands and collect evidence.</details>

<details><summary><b>Q2. When would you not isolate immediately?</b></summary>On a critical server or domain controller where downtime is costly. First involve the owner and get approval, or use a narrower control (block specific connections, disable the account).</details>

<details><summary><b>Q3. Killing a process is not enough. Why?</b></summary>The attacker may have persistence (service, scheduled task, Run key, WMI) that restarts it. You must find and remove all persistence and the root cause.</details>

<details><summary><b>Q4. What is live response?</b></summary>A remote investigation session on the endpoint (commands, file collection, process list) through the EDR console. It must be logged and limited to trained staff.</details>

<details><summary><b>Q5. Difference between quarantine and delete?</b></summary>Quarantine moves and neutralizes the file but keeps it recoverable and available for analysis; delete destroys it. Evidence handling usually prefers quarantine.</details>

<details><summary><b>Q6. What is tamper protection?</b></summary>A setting that prevents local users and malware from stopping, uninstalling or reconfiguring the agent.</details>

<details><summary><b>Q7. Compare MDE, CrowdStrike and SentinelOne in one answer.</b></summary>All are cloud-managed EDR with a sensor, detection, isolation, remote investigation and automation. Differences are mostly ecosystem fit, query language, console workflow and managed-service options. Choose by a proof of concept on your environment.</details>

<details><summary><b>Q8. What is a "blast radius"?</b></summary>How much damage a problem (or a wrong action) can cause. Weigh the blast radius of the attack against the blast radius of your response.</details>

<details><summary><b>Q9. After isolating a host, what are your next three steps?</b></summary>Scope (hunt for the same indicators elsewhere), eradicate (remove persistence, reset credentials), and preserve evidence and document the timeline.</details>

<details><summary><b>Q10. Scenario: the EDR auto-quarantined a file used by payroll software at month end. What do you do?</b></summary>Restore the file from quarantine after checking its hash and signer, tell the payroll owner, add a narrow exception, and record the change. Review whether auto-remediation should have approval for this asset group.</details>

<details><summary><b>Q11. Why log every response action?</b></summary>For audit, learning, and to prove who approved what. Also to avoid two analysts working against each other.</details>

<details><summary><b>Q12. (SC-200) Attack disruption contained a user, but the help desk re-enabled the account an hour later. What went wrong and how do you fix it?</b></summary>Disruption is an incident-level containment. Someone undid it without checking the incident. Check the Action center and the incident's Attack Disruption tag. Re-contain the user, investigate and remediate (reset credentials, revoke sessions), then release on purpose. Also review any automation that re-enables accounts, and make undoing a disruption an incident-commander decision.</details>

<details><summary><b>Q13. (SC-200) Full vs semi automation for a device group: which and why?</b></summary>Full automation is Microsoft's recommendation: remediation happens on verdicts without waiting. Semi automation sends actions to the Action center's Pending tab for approval, and they expire after seven days. Use full for workstations. Consider a semi level for sensitive servers if you have an on-call team that really approves within minutes. Avoid "No automated response", because it also blocks automatic containment.</details>

<details><summary><b>Q14. (SC-200) How do you roll out ASR rules without breaking line-of-business apps?</b></summary>Put the three standard protection rules in Block. Run the others in Audit for a few weeks and read the ASR report and the audited events. Add narrow per-rule exclusions (one signed file, not a folder). Move rules to Block or Warn ring by ring, and keep monitoring. Remember that excluded files create no events.</details>

<details><summary><b>Q15. (SC-200) Your custom detection never creates alerts with the right device scope. What do you check?</b></summary>Check that the query returns `Timestamp`, `DeviceId` and `ReportId` from the same event. Check that the frequency matches the lookback, and that you didn't add a `Timestamp` filter that fights the built-in lookback. If you want NRT, check that the query uses one table and no joins.</details>

---

## 9. Checklist

- [ ] I can list five response actions and a risk for each.
- [ ] I can say when approval is needed before isolation.
- [ ] I ran the lab snippet and saw REFUSED vs ISOLATED.
- [ ] I can compare the three products by concept.

## 10. References

- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- Microsoft Learn, respond to threats with Defender for Endpoint (isolate device, live response): https://learn.microsoft.com/defender-endpoint/
- CrowdStrike and SentinelOne official documentation (check the vendor portals; access depends on your licence).
- Atomic Red Team project: https://github.com/redcanaryco/atomic-red-team
- MITRE ATT&CK Mitigations: https://attack.mitre.org/mitigations/enterprise/
- SC-200 study guide (skills measured): https://learn.microsoft.com/en-us/credentials/certifications/resources/study-guides/sc-200
- Automatic attack disruption: https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption · configure it: https://learn.microsoft.com/en-us/defender-xdr/configure-attack-disruption
- AIR automation levels: https://learn.microsoft.com/en-us/defender-endpoint/automation-levels
- ASR rules overview and deployment: https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview · https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-deployment
- Custom detection rules: https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules
- Live response: https://learn.microsoft.com/en-us/defender-endpoint/live-response

Previous: [02](02-edr-telemetry-and-sysmon.md) · Next: [04. Investigating an EDR alert](04-investigating-an-edr-alert.md)
