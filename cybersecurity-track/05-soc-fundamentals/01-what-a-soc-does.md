# 01 · What a SOC does

> **Module:** 05 · SOC Fundamentals · **Week:** 3 · **Time:** ~6 hours
> **You will:** explain what a Security Operations Center (SOC) does, name the tiers, tools and metrics, and read a synthetic alert queue like a Level 1 analyst.

| | |
|---|---|
| **Prerequisites** | Module 03 (security basics: CIA, logs, authentication) |
| **Lab** | [`lab/`](lab/): run `demo.py` to see a queue of 17 alerts; run `soc_operating_model_demo.py` for the daily state ledger ([`state_ledger.py`](lab/state_ledger.py)) and ops metrics ([`ops_metrics.py`](lab/ops_metrics.py)) |
| **Maps to** | Security+ SY0-701/801 domain 4 (security operations); CySA+ CS0-004 (1.1 secrets and APIs in section 2.8); Microsoft SC-200; TryHackMe SOC Level 1; HTB CDSA |

---

## 1. Why it matters in your SOC + cloud security job

Your new job starts with the SOC. Before you learn any tool, you must know **what the team is for and where you fit**.

- A SOC is the team that watches for attacks 24x7 and responds. It is a *people + process + tools* system. Tools alone do nothing.
- On day one, you will probably sit in the **L1 seat**: you receive alerts, decide "is this real?", and escalate or close.
- Managers judge you by a few numbers (speed, quality, noise). If you know these numbers, you know what "good" looks like.
- In cloud security, many alerts come from cloud services (Entra ID sign-ins, cloud audit logs). The method is the same.

Real situations you will see: a user reports a strange email; an EDR alert says "suspicious PowerShell"; a SIEM rule says "20 failed logins"; a cloud rule says "admin role added".

---

## 2. Understand it

![SOC tiers, tools and metrics](../../images/cyb-05-soc-tiers-and-tools.svg)

### 2.1 What a SOC does (the five jobs)

| Job | Plain meaning | Example |
|---|---|---|
| **Monitor** | Watch logs and alerts all the time | Check the alert queue each shift |
| **Detect** | Write and tune rules that find bad activity | "Alert if 10 failed logins in 5 minutes" |
| **Triage and investigate** | Decide if an alert is real, find the scope | "Did the login succeed? Which other accounts?" |
| **Respond** | Contain and fix | Isolate a laptop, reset a password |
| **Improve** | Learn and tune | Fix a noisy rule, write a new playbook |

### 2.2 Tiers and roles

| Role | Main work | Typical skills |
|---|---|---|
| **L1 analyst (triage)** | Work the queue. Enrich the alert. Verdict. Escalate with notes. | Logs, ATT&CK basics, ticketing, clear writing |
| **L2 analyst (investigation)** | Deeper investigation. Pivot across logs. First containment steps. | KQL/SPL, EDR, email and identity logs |
| **L3 / threat hunter / IR** | Hunt for threats no rule found. Forensics. Lead big incidents. | Memory/disk forensics, malware basics, scripting |
| **Detection engineer** | Build, test and tune rules (see Module 06) | Sigma, KQL/SPL, git |
| **Threat intel analyst** | Collect and share intel (see lesson 04) | OSINT, STIX/TAXII |
| **SOC manager / incident commander** | Staffing, metrics, big-incident decisions | Communication, risk |

Some companies use other names (Tier 1/2/3, "analyst / senior analyst / engineer"). The idea is the same: **fast broad triage at the bottom, slow deep work at the top.**

### 2.3 Shifts and handover

A 24x7 SOC uses shifts (for example 3 x 8 hours or 12-hour rotations; some teams use "follow the sun" across regions). The **handover** is a critical moment: write what is open, what you are waiting for, and what the next person must do first. A good handover note is short, has ticket numbers, and says *why*.

**The daily state ledger.** Once a day (or once a shift), export the open tickets and compare them with the ledger from your last run. Every ticket gets exactly one state:

| State | Meaning | What you do |
|---|---|---|
| **NEW** | Not in the ledger | Triage it (lesson 02) |
| **CHANGED** | Status, severity, owner or alert count changed; the ledger says which field and from what to what | Re-read it: a new alert or a severity rise may change the verdict |
| **UNCHANGED** | Nothing tracked changed | One line, no re-work. Waiting on someone? Chase the person, not the ticket |
| **MISSING** | In the ledger, not in today's export, and not closed | Find out why: a filter, a clipped export, a merged incident. Absence is not exoneration |

**Catch up skipped days.** After a weekend or leave, do not start from "the last 24 hours". List the skipped dates, process every export you have in date order, and write down the dates that have no export (changes on those days are merged into the next one, so you cannot see the order). The ledger makes the handover honest: "3 NEW, 2 CHANGED, 1 MISSING since Tuesday" is a fact, not a feeling.

### 2.4 The tooling stack

| Tool | Short for | What it gives you |
|---|---|---|
| **SIEM** | Security Information and Event Management | Collects logs, searches, correlates, raises alerts (Sentinel, Splunk, Elastic, QRadar, Wazuh) |
| **EDR / XDR** | Endpoint / Extended Detection and Response | Deep endpoint telemetry, process trees, isolate host (Defender, CrowdStrike, SentinelOne). See Module 07 |
| **SOAR** | Security Orchestration, Automation and Response | Runs playbooks: enrich IP, disable user, open ticket (Logic Apps, Splunk SOAR, XSOAR) |
| **TIP / intel feeds** | Threat Intelligence Platform | Known-bad IPs, domains, hashes, actor reports |
| **Ticketing** | | Case record, SLA clock, audit trail (ServiceNow, Jira) |
| **Others** | | Email security, proxy/DNS logs, vulnerability scanner, identity provider (Entra ID), cloud security posture tools |

### 2.5 Metrics (what managers measure)

| Metric | Meaning | Good direction |
|---|---|---|
| **MTTD** | Mean time to **detect**: from attack start (first activity) to alert | Lower |
| **MTTA** | Mean time to **acknowledge** an alert | Lower |
| **MTTR** | Mean time to **respond / resolve** (define which one in your SOC) | Lower |
| **Closed at creation** | Share of incidents closed within a minute of creation by automation or an MSSP, never acknowledged by a person | Known and sampled, not hidden |
| **FP / BTP / TP per rule** | Outcome counts for each detection rule | Feeds the tuning backlog |
| **False-positive rate** | False alerts / all alerts | Lower |
| **Alert volume per analyst per shift** | Workload | Sustainable |
| **Escalation accuracy** | Escalated alerts that were really needed | Higher |

Warning: do not chase speed only. An analyst who closes 100 alerts in an hour without checking is *fast and wrong*. A false negative (a real attack closed as false) is the worst result.

Example calculation: 400 alerts last week, 320 were false positives. False-positive rate = 320 / 400 = **80%**. This is typical for a young SOC. The fix is **tuning**, not working harder.

**Medians, not means.** The names say "mean", but report the **median** per severity next to the mean, and name the outliers:

- **Old first-activity timestamps wreck the mean.** One incident whose "first activity" is a file created a year ago, or a sign-in found by a 90-day hunt, adds a year to one MTTD. Averaged over five High incidents, the mean MTTD becomes 73 days while the median is 30 minutes (lab output in section 3.2). The median says how the SOC usually performs; the outlier is a separate story ("found by a hunt, dwell time one year").
- **Per severity.** A Low alert that waits 2 hours is fine; a High alert that waits 2 hours is not. One number for all severities hides both.
- **Missing is not zero.** An incident that nobody acknowledged has **no** MTTA. Counting it as 0 minutes makes the SOC look faster.
- **Closed at creation distorts MTTR the other way.** Automation that closes incidents in 0 minutes pulls the median MTTR to zero. Report the share separately and **sample** those incidents for review (lesson 02, section 2.10).

**Per-rule outcomes feed the tuning backlog.** Count TP, BTP and FP for each rule and rank by noise (FP + BTP):

| Pattern | Fix |
|---|---|
| FP-heavy (the rule logic is wrong) | Fix the logic: threshold, join, missing field |
| BTP-heavy (the rule is right, the activity is approved) | The narrowest reviewed exception, with an owner and an expiry, and a note of what it would hide |
| Too few incidents | Watch; do not tune on two data points |

### 2.6 How an alert reaches you

```text
log source -> collection -> SIEM/EDR rule -> alert -> queue (ticket) -> L1 triage -> close or escalate
```

### 2.7 From DBA to security

> **From DBA to security**
> - **Alert queue = your monitoring screen.** Like watching Oracle Enterprise Manager for incidents, but the "incidents" may be human attackers.
> - **Audit trail = logs.** Your DBA habit of reading `DBA_AUDIT_TRAIL`, `alert.log` and listener logs is exactly the log-reading skill a SOC needs.
> - **AWR baselines = detection baselines.** "Normal" load vs "abnormal" load is the same thinking as "normal sign-ins vs anomaly".
> - **On-call and runbooks = shifts and playbooks.** You already know the discipline of runbooks, handover and escalation paths.
> - **Change tickets = the way to tell benign from bad.** A DBA who sees a `DROP USER` asks "is there a change request?" A SOC analyst asks the same.

### 2.8 Two pieces of architecture the SOC watches: secrets and APIs

CySA+ CS0-004 1.1 asks you to understand the architecture you defend. Two parts of it produce a large share of modern cloud incidents, and an L1 analyst meets both every week.

**Secrets.** A *secret* is anything that proves identity to a machine: API keys, OAuth client secrets, access tokens and refresh tokens, service-account passwords, database connection strings, SSH keys, signing keys and certificates. Attackers want them because a secret skips MFA and looks like normal automation. The integrations an AI triage skill or agent uses (a Sentinel or Jira connector, a Slack or GitHub token) are secrets too, and often powerful ones.

What good looks like (the OWASP Secrets Management Cheat Sheet, in short):

| Practice | Meaning | What the SOC checks |
|---|---|---|
| **Central store (vault)** | Secrets live in one managed service (Azure Key Vault, AWS Secrets Manager, HashiCorp Vault as examples), not in code, config files, tickets or chat | Secrets found anywhere else are findings |
| **Least privilege** | Each workload can read only its own secrets; admins of the vault are not its readers | Who can read which secret, and is it still needed? |
| **Short-lived or no secret** | Prefer dynamic, expiring credentials, or a managed / workload identity that has no secret to steal | Long-lived keys with no expiry |
| **Rotation** | Automated, by risk; immediate when compromise is suspected | Key age; keys older than the policy |
| **Audit every access** | Log reads, creates, rotations, failures and policy changes, to the SIEM | Reads from new identities, new IPs, or many secrets at once |
| **Detect secrets in code** | Pre-commit hooks and CI scanning ([devsecops 05: secrets scanning](../../devsecops-course/05-static-analysis-and-secrets/02-secrets-scanning-and-pre-commit.md)) | Scanner alerts are incidents, not hygiene tickets |

What it looks like in logs: Azure Key Vault writes `AuditEvent` records whose `operationName` is `SecretGet`, `SecretList`, `KeyDecrypt` and so on, with the caller identity and IP; AWS CloudTrail records the Secrets Manager call `GetSecretValue`. The attacker pattern is an identity that **lists** the vault and then **reads many secrets** in minutes, or a normal workload's secret being used from an IP that is not that workload.

**When a secret leaks** (a key in a public repository, a token pasted in a ticket): **revoke or rotate first**, then remove it from the history (deleting the line is not enough; it is in the git history and in every clone), then read the access logs for the whole time it was exposed, because "we rotated it" does not tell you whether someone used it. Full treatment: [devsecops 13: secrets management](../../devsecops-course/13-secrets-management/README.md).

**APIs.** Cloud consoles, mobile apps and SaaS integrations all talk through APIs, usually HTTPS + JSON with a token in a header. The OWASP API Security Top 10 (2023 edition) lists the main risks: broken object level authorization (API1), broken authentication (API2), broken object property level authorization (API3), unrestricted resource consumption (API4), broken function level authorization (API5), unrestricted access to sensitive business flows (API6), server side request forgery (API7), security misconfiguration (API8), improper inventory management (API9) and unsafe consumption of APIs (API10). The application-security view is in [appsec 13](../../appsec-course/13-owasp-api-top-10-and-other-threats/01-owasp-api-top-10-2019-and-2023.md); the SOC view is what each looks like in gateway, WAF and application logs:

| Pattern in API / gateway logs | Likely abuse |
|---|---|
| One token requests `/orders/1001`, `/orders/1002`, `/orders/1003` ... and gets `200` for orders that are not its own | Object-level authorization flaw being enumerated (API1) |
| Many `401` then a `200` for one account, from rotating IPs | Credential stuffing against the API login (API2) |
| A normal user's token calling `/admin/...` routes | Function-level authorization (API5) |
| Thousands of calls per minute from one key; big page sizes | Scraping or resource exhaustion (API4, API6) |
| Requests to an old `/v1/` that the docs no longer list | Forgotten API version (API9) |
| A parameter containing `http://169.254.169.254/` or an internal host name | SSRF trying to reach cloud metadata or internal services (API7) |
| A token used from a new country and a new user agent minutes after a phishing click | Stolen token replay: revoke sessions, not only the password |

Two habits follow. First, an API key in a URL query string ends up in proxy, web server and browser logs, so treat it as leaked. Second, "the request was authenticated" is not "the request was allowed": most API incidents are valid tokens doing things they should not.

---

## 3. Hands-on

### 3.1 Repo lab: read a real queue

```bash
python cybersecurity-track/05-soc-fundamentals/lab/demo.py
```

Real output (the top of it):

```text
ID      RULE                   SCORE  VERDICT               ACTION                         ATT&CK
--------------------------------------------------------------------------------------------------------------
A-1003  success_after_failures   100  true_positive         escalate_L3_declare_incident   T1110,T1078
A-1002  password_spray            97  true_positive         escalate_L3_declare_incident   T1110.003
A-1006  encoded_powershell        85  true_positive         escalate_L3_declare_incident   T1059.001,T1027
A-1012  phishing_report           78  true_positive         escalate_L2                    T1566.002
A-1016  impossible_travel         73  true_positive         escalate_L2                    T1078
...
Summary: benign_true_positive=5, false_positive=3, needs_investigation=1, true_positive=8
```

Questions for you (answers are in the next lesson):
1. Which alert would you open first, and why?
2. Eight alerts out of 17 are true positives, which is unrealistically high. Why did we do that? (Hint: it is a teaching queue.)
3. How many alerts did the *rules* get wrong, and how many were fine but harmless?

### 3.2 Repo lab: the daily state ledger and ops metrics

```bash
python cybersecurity-track/05-soc-fundamentals/lab/soc_operating_model_demo.py
```

Real output (parts 1 and 2; fake tickets in `lab/soc_ops_data/ticket_exports/`, one file per day, no file for 2026-12-09):

```text
STATE LEDGER  run 2026-12-08  last run 2026-12-07
-- 2026-12-08  NEW=1 CHANGED=1 UNCHANGED=2 MISSING=0
   NEW       INC-1004  Inbox forwarding rule to an external domain
   CHANGED   INC-1001  Sign-in from a new country  [status: New -> Active; owner: unassigned -> ana; alert_count: 2 -> 3]

STATE LEDGER  run 2026-12-11  last run 2026-12-08
Skipped days: 2026-12-09, 2026-12-10
No export for: 2026-12-09 (changes on those days are merged into the next export)
-- 2026-12-10  NEW=1 CHANGED=2 UNCHANGED=2 MISSING=0
   NEW       INC-1005  MFA method added then risky sign-in
   CHANGED   INC-1002  Unsanctioned remote-access tool ran  [status: Active -> Closed]
   CHANGED   INC-1004  Inbox forwarding rule to an external domain  [status: New -> Active; severity: High -> Critical; owner: unassigned -> cara; alert_count: 1 -> 2]
-- 2026-12-11  NEW=1 CHANGED=1 UNCHANGED=2 MISSING=1
   NEW       INC-1006  Encoded PowerShell on a server
   CHANGED   INC-1005  MFA method added then risky sign-in  [status: New -> Active; owner: unassigned -> ben]
   MISSING   INC-1003  Agentless cloud scan re-raised alert  [not in today's export and not closed in the ledger]

SEV     METRIC  N       MEAN     MEDIAN
High    MTTD    5     73.0 d     30 min
High    MTTA    5     11 min     10 min
High    MTTR    5      3.4 h      3.0 h
Medium  MTTD    5     11 min      5 min
Medium  MTTA    1     50 min     50 min
Medium  MTTR    5     36 min      0 min
Low     MTTD    2     18 min     18 min
Low     MTTA    2      1.5 h      1.5 h
Low     MTTR    2      5.0 h      5.0 h
MTTD outliers (>10x severity median): INC-2003
Closed at creation: 33%; sample for human review: INC-2006, INC-2008

Tuning backlog
  agentless_scan_finding   n=3 TP=0 BTP=3 FP=0  -> add narrow reviewed exception with owner and expiry (BTP-heavy)
  impossible_travel        n=3 TP=0 BTP=0 FP=3  -> fix rule logic (FP-heavy)
  vm_run_command           n=1 TP=0 BTP=1 FP=0  -> watch: too few incidents to tune
  brute_force              n=2 TP=1 BTP=0 FP=1  -> watch: too few incidents to tune
```

How to read it:

- **The catch-up run** on 2026-12-11 processed 12-10 first, so the escalation of INC-1004 to Critical is visible as its own change, not lost in a three-day diff.
- **INC-1003 is MISSING**, not closed. Before you forget it, ask why it left the export.
- **High MTTD: mean 73 days, median 30 minutes.** One incident (INC-2003, first activity a year-old file timestamp) causes it. Without it the mean and the median agree (`test_without_the_outlier_mean_and_median_agree`).
- **Medium MTTA has n=1**: four incidents were never acknowledged by a person, and **Medium median MTTR is 0 minutes** because automation closed them at creation. Both are reasons to sample, not reasons to celebrate.

Break it yourself: delete `2026-12-10.json` in a copy of the export folder and predict the 12-11 report (the Critical escalation is still there, but you can no longer say when it happened). Then change INC-2003's `first_activity` to the same day and predict the High mean MTTD.

### 3.3 Optional free tools
- A free ticket tool (Jira free tier or a plain text file) to practice writing case notes.
- Wazuh (open-source SIEM/XDR) in Docker, only if your laptop has spare RAM. It is heavy (about 8 GB RAM for the single-node Docker setup); the home-lab guide in [15 · 09](../15-ai-for-security-operations/09-open-source-soc-automation-wazuh-and-n8n.md) shows a small setup and how to automate it with n8n.

### 3.4 Practice platforms
- **TryHackMe:** *Cyber Security 101* path, then *SOC Level 1* (leads to the SAL1 certificate).
- **HTB Academy:** *SOC Analyst* job-role path (leads to HTB CDSA).
- **HTB Labs:** Sherlocks (short defensive investigations).

---

## 4. Real-world scenarios

**Scenario 1: the quiet night shift.** At 03:00 the queue shows 40 new "failed login" alerts from one IP. *Investigate:* group them by source IP, check if any login succeeded, look up the IP in intel. *Do:* if no success, block the IP and note it; if one success, escalate at once.

**Scenario 2: handover gone wrong.** The day shift leaves a ticket "looking at it". The night shift does not know the host was already isolated and un-isolates it during a test. *Fix:* handover notes must state **current state** (isolated: yes/no) and **next action**.

**Scenario 3: a manager asks "why is MTTR rising?"** You find the SOC added a new noisy rule that adds 200 alerts a day. *Do:* show the false-positive rate per rule, propose tuning. Metrics point to *causes*, not people.

---

## 5. Common mistakes

- Closing alerts quickly to make numbers look good.
- Treating "no intel hit" as "safe".
- Not writing notes ("it was fine" is not a note).
- Escalating everything (alert fatigue for L2) or nothing (missed incidents).
- Forgetting the time zone. Always work in UTC and write the zone in notes.
- Reporting one mean MTTD for all severities. Use medians per severity and name the outliers.
- Counting "never acknowledged" as 0 minutes, or hiding "closed at creation" inside MTTR.
- Starting from "the last 24 hours" after a weekend. Catch up every skipped day from the ledger.

---

## 6. Interview questions

<details><summary><b>Q1. What is a SOC?</b></summary>
A team, with processes and tools, that monitors, detects, investigates and responds to security events, usually 24x7.
</details>

<details><summary><b>Q2. What is the difference between L1, L2 and L3?</b></summary>
L1 triages and escalates. L2 investigates deeper and does first containment. L3 hunts, does forensics and leads major incidents, and often helps with detection engineering.
</details>

<details><summary><b>Q3. What is a SIEM and what does SOAR add?</b></summary>
A SIEM collects and correlates logs and raises alerts. SOAR automates the response steps with playbooks (enrich, notify, disable account).
</details>

<details><summary><b>Q4. Define MTTD and MTTR.</b></summary>
Mean time to detect (attack start to detection) and mean time to respond or resolve. Lower is better, but quality must stay high.
</details>

<details><summary><b>Q5. Your false-positive rate is 85%. What do you do?</b></summary>
Find which rules create most of the noise, check why (threshold, missing allow-list, bad logic), tune them with a test, and track the rate per rule. Do not just close alerts faster.
</details>

<details><summary><b>Q6. What is the worst error in triage?</b></summary>
A false negative: a real attack closed as harmless. It means the attacker keeps access.
</details>

<details><summary><b>Q7. Why does a shift handover matter?</b></summary>
Open cases lose state between people. A good handover lists ticket IDs, current state, pending actions and deadlines.
</details>

<details><summary><b>Q8. What is the difference between EDR and SIEM?</b></summary>
EDR gives deep endpoint data and response actions (isolate host). The SIEM gathers many sources (network, cloud, identity) and correlates them. SOCs use both.
</details>

<details><summary><b>Q9. Scenario: you get 300 alerts in one hour from one rule. What first?</b></summary>
Check if it is a real event (attack burst) or a broken rule or a change (for example a new scanner). Look at the common fields. Tell L2 or the detection owner, and do not close all of them blind.
</details>

<details><summary><b>Q10. Explain to an executive why we need a SOC.</b></summary>
Attackers do not work office hours. A SOC finds and stops attacks early, which reduces damage and downtime, and gives evidence for audits and insurance.
</details>

<details><summary><b>Q11. Why report median MTTD instead of the mean?</b></summary>
One incident with an old first-activity timestamp (a year-old file, a hit from a 90-day hunt) can add months to the mean of a whole severity. The median shows normal performance; I report both per severity and explain the outlier separately as dwell time.
</details>

<details><summary><b>Q12. You come back after three days off. How do you pick up the queue?</b></summary>
I run the state ledger from my last run: every ticket is NEW, CHANGED, UNCHANGED or MISSING. I process each skipped day's export in order, note days with no export, and start with NEW and CHANGED High tickets. MISSING tickets get a "why did it leave the export?" check.
</details>

<details><summary><b>Q13. 30% of incidents are closed at creation by automation. Is that good?</b></summary>
It is a number to manage, not a success. Nobody looked at them, so I review a seeded sample each week. If the sample finds wrong closures, the automation rule is tuned or switched to "suggest" instead of "close".
</details>

<details><summary><b>Q14. A developer pushed a cloud access key to a public repository an hour ago and deleted the commit. What do you do?</b></summary>
Revoke or rotate the key now (deleting the commit does not remove it from history or from clones and scrapers). Then read the cloud audit logs for every use of that key since the push, from which IPs, doing what. Remove it from history, find out why the pre-commit and CI secret scans did not stop it, and open an incident if anything other than the developer used it.
</details>

<details><summary><b>Q15. What does good secrets management look like, in one minute?</b></summary>
Secrets in a central vault, not in code or tickets; each workload reads only its own; prefer managed identities or short-lived credentials; automated rotation; every read logged to the SIEM; secret scanning in pre-commit and CI; a tested revoke-and-rotate runbook.
</details>

<details><summary><b>Q16. Which API log pattern suggests broken object level authorization being exploited?</b></summary>
One token requesting many sequential or guessed object IDs and getting success responses for objects that belong to other users. Authentication worked; authorization did not. Confirm with the application owner, then block the token and fix the check on the server side.
</details>

---

## 7. Checklist

- [ ] I can draw the L1/L2/L3 flow and the tool stack from memory.
- [ ] I can define MTTD, MTTR, false-positive rate.
- [ ] I ran `demo.py` and read the queue.
- [ ] I wrote one handover note (5 lines) for the demo queue.
- [ ] I ran `soc_operating_model_demo.py` and can explain NEW / CHANGED / UNCHANGED / MISSING and the catch-up.
- [ ] I can explain why the High mean MTTD is 73 days and the median is 30 minutes.
- [ ] I can say what to do in the first hour after a secret leaks, and name four API abuse patterns in gateway logs.

## 8. References

- NIST SP 800-61 Rev. 3 (incident response) and NIST CSF 2.0: https://csrc.nist.gov
- Microsoft Learn, SC-200 study guide: https://learn.microsoft.com/credentials/certifications/security-operations-analyst/
- MITRE ATT&CK: https://attack.mitre.org
- TryHackMe SOC Level 1 path and HTB Academy SOC Analyst path (check the platform pages for current content).
- OWASP Secrets Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
- OWASP API Security Top 10 (2023): https://api-security.owasp.org/editions/2023/en/0x11-t10
- Microsoft Learn, Azure Key Vault logging (operation names): https://learn.microsoft.com/azure/key-vault/general/logging
- AWS, logging Secrets Manager events with CloudTrail: https://docs.aws.amazon.com/secretsmanager/latest/userguide/monitoring-cloudtrail.html
