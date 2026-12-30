# 03 · Frameworks: MITRE ATT&CK, Cyber Kill Chain, Pyramid of Pain, IOCs vs IOAs

> **Module:** 05 · SOC Fundamentals · **Week:** 5 · **Time:** ~8 hours
> **You will:** map any alert to an ATT&CK tactic and technique, explain the Kill Chain, use the Pyramid of Pain to choose better detections, and link alerts into campaigns with the Diamond Model.

| | |
|---|---|
| **Prerequisites** | Lessons 01-02 |
| **Lab** | The ATT&CK table in [`lab/triage.py`](lab/triage.py) (`RULES`) and `demo.py`; the Diamond Model lab [`lab/diamond.py`](lab/diamond.py) (section 3.4) |
| **Maps to** | Security+ SY0-701/801 domains 2 and 4 (threats, security operations; SY0-801 5.5 names the Diamond Model); CySA+ CS0-004 3.1 (Kill Chain, Diamond Model, ATT&CK); SC-200 (map incidents to ATT&CK); TryHackMe SOC Level 1 (threat intel and frameworks rooms) |

---

## 1. Why it matters in a SOC / cloud-security job

- Every serious SIEM and EDR labels its alerts with ATT&CK IDs (for example `T1110.003`). You must read and write them.
- Reports to managers say "we have coverage for 40 percent of Credential Access". That is ATT&CK language.
- Interviews: "Explain tactics versus techniques" is one of the most common SOC questions.
- Cloud security: ATT&CK has an **Enterprise** matrix with cloud platforms (Azure AD / Entra ID, Office 365, IaaS). Use it for cloud alerts too.

---

## 2. Understand it

### 2.1 MITRE ATT&CK in plain words

**ATT&CK** (Adversarial Tactics, Techniques, and Common Knowledge) is a free catalog of how real attackers behave, built from public reports. It is a *knowledge base*, not a product.

| Word | Meaning | Example |
|---|---|---|
| **Tactic** | The attacker's **goal** at one step ("why") | Credential Access (TA0006) |
| **Technique** | **How** they reach the goal | Brute Force (T1110) |
| **Sub-technique** | A more specific way | Password Spraying (T1110.003) |
| **Procedure** | The exact real-world use by a group or tool | A named group sprays Office 365 accounts with 3 passwords |
| **Mitigation / detection / data source** | Defender advice | Enable MFA; look at sign-in logs |

The Enterprise matrix has 15 tactics, from Reconnaissance to Impact. There are separate matrices for Mobile and ICS (industrial control systems). The content changes with each release, so always check the current version on the ATT&CK site.

> **Renamed in ATT&CK v19 (April 2026).** TA0005 *Defense Evasion* is now **Stealth** (hide, look normal: obfuscation, masquerading, process injection, indicator removal), and a new tactic **Defense Impairment** (TA0112) holds the techniques that break or switch off defences (disable or modify tools, clear Windows event logs, disable cloud logs, firewall changes). Several IDs moved with it: for example T1562 *Impair Defenses* was revoked in favour of T1685 *Disable or Modify Tools*, and T1070.001 *Clear Windows Event Logs* became T1685.005. Job postings, older SIEM rules, Sigma tags and many tools still say "Defense Evasion", so learn both names and write the ATT&CK version you mapped against.

![Kill Chain and ATT&CK side by side](../../images/cyb-05-killchain-attack-mapping.svg)

### 2.2 How to map an alert to ATT&CK (5 steps)

1. **Describe the behavior** in one plain sentence, without tool names. "Many accounts fail to sign in from one IP."
2. **Pick the tactic** (the goal). Goal here: get credentials, so *Credential Access*.
3. **Search the techniques** inside that tactic. "Brute Force" has sub-techniques: guessing, cracking, spraying, stuffing.
4. **Choose the most specific sub-technique** that your *evidence* supports, not your guess. Many accounts + few passwords = *Password Spraying* T1110.003.
5. **Write the evidence and the data source.** "Entra sign-in logs, 38 users, 76 attempts in 10 minutes."

If the evidence is not clear, map to the parent technique (T1110) and say so.

Real mapping used by the lab:

```text
impossible_travel        Initial Access / T1078
password_spray           Credential Access / T1110.003
success_after_failures   Credential Access / T1110; Initial Access / T1078
brute_force              Credential Access / T1110.001
port_scan                Discovery / T1046
encoded_powershell       Execution / T1059.001; Stealth / T1027
av_detection             Execution / T1204.002
new_admin_member         Persistence / T1098
phishing_report          Initial Access / T1566.002
data_exfil_volume        Exfiltration / T1567.002
```

Note that one alert can map to several tactics (PowerShell is Execution *and* the encoding is Stealth, the tactic called Defense Evasion before v19). T1078 *Valid Accounts* belongs to several tactics in ATT&CK (initial access, persistence, privilege escalation, stealth). The tactic you choose depends on the story of *this* alert.

### 2.3 Using ATT&CK in the SOC

| Use | How |
|---|---|
| **Triage** | Tells you what likely comes next. After Initial Access, expect Execution, Persistence. |
| **Investigation** | A checklist of things to look for. Found credential dumping? Look for lateral movement. |
| **Detection coverage** | Map your rules to techniques. Gaps are visible. |
| **Reporting** | Speak in a shared language. |
| **Threat intel** | Group reports list techniques they use. |

Warning: "covered" in a heat map does not mean "detected well". One weak rule can turn a cell green. Test the rule (Module 06).

### 2.4 The Lockheed Martin Cyber Kill Chain

A 7-step model of an intrusion (Lockheed Martin, 2011):

| Step | Meaning | Defender idea |
|---|---|---|
| 1 Reconnaissance | Attacker studies the target | Reduce public info |
| 2 Weaponization | Builds the malicious file/link | (invisible to you) |
| 3 Delivery | Sends it (email, USB, web) | Mail filter, awareness |
| 4 Exploitation | Code runs or user is tricked | Patching, EDR |
| 5 Installation | Gets persistence | Monitor autoruns, new services |
| 6 Command and Control | Remote control channel | Egress filtering, DNS logs |
| 7 Actions on Objectives | Steals data, encrypts, etc. | DLP, backups, segmentation |

**Idea:** break the chain at any link and the attack fails. **Limits:** it is linear, perimeter-minded and weak for insider and cloud-identity attacks. ATT&CK is richer and not linear. Many teams use both: Kill Chain to explain to managers, ATT&CK to work.

### 2.5 The Pyramid of Pain

![Pyramid of Pain](../../images/cyb-05-pyramid-of-pain.svg)

David Bianco's model (2013) asks: *if I detect and block this type of indicator, how hard is it for the attacker to adapt?*

| Level | Example | Attacker effort to change |
|---|---|---|
| Hash values | SHA-256 of a malware file | Trivial: change one byte |
| IP addresses | C2 server IP | Easy: rent another |
| Domain names | `login-update.example` | Simple: register another (costs a little) |
| Network / host artifacts | Odd user agent, mutex, registry key | Annoying |
| Tools | A known attack framework | Challenging: they must find or build a new one |
| TTPs | The way they work (macro, then encoded PowerShell, then scheduled task) | Tough: they must change habits |

**Lesson for the SOC:** a hash or IP block is quick and useful *today*, but a detection on **behavior** (Word spawning PowerShell with an encoded command) keeps working for months.

### 2.6 IOC vs IOA

| | **IOC** (Indicator of Compromise) | **IOA** (Indicator of Attack) |
|---|---|---|
| Focus | **What** was left behind (artifact) | **What the attacker is doing** (behavior, intent) |
| Examples | Hash, IP, domain, file name | Office app spawning a shell; many accounts failing from one IP |
| Timing | Usually after something happened | During the attack |
| Pyramid level | Bottom (hashes, IPs, domains) | Top (tools, TTPs) |
| Weakness | Short life, easy to change | Needs good logs and tuning, more false positives |

Use both. IOCs are fast and cheap for known threats. IOAs find new ones.

### 2.7 From DBA to security

> **From DBA to security**
> - **ATT&CK = the checklist of how data theft happens.** You know the DBA version: stolen credentials, privilege escalation (`GRANT DBA`), data export (Data Pump), covering tracks (audit off). Map each to a technique.
> - **IOC vs IOA = error code vs behavior.** An ORA error is an artifact (IOC). A sudden full-table scan by an unknown user at 03:00 is a behavior (IOA).
> - **Pyramid of Pain = fixing root cause.** Killing one session is like blocking one IP. Fixing the missing privilege control is like detecting the TTP.

### 2.8 The Diamond Model of Intrusion Analysis

ATT&CK tells you **what** the attacker did. The Kill Chain tells you **where in the attack** you are. The third model on the exams answers a different question: **how are these events connected, and what should I look at next?** It is the **Diamond Model of Intrusion Analysis**, written by Sergio Caltagirone, Andrew Pendergast and Christopher Betz in a 2013 report (DTIC ADA586960, approved for public release). Security+ SY0-801 names it under 5.5 and CySA+ CS0-004 under 3.1.

**The event and its four corners.** The smallest unit is one **event**: one step an adversary took against a victim. Every event has four **core features**, drawn as the corners of a diamond, with an edge between each pair:

```text
                 ADVERSARY
        (who: a person, group, persona;
         often "unknown" at first)
               /           \
              /             \
     CAPABILITY ----------- INFRASTRUCTURE
 (what they used: malware   (what they used to reach you:
  hash, tool, exploit,       IP, domain, mail sender,
  technique)                 cloud account, C2 server)
              \             /
               \           /
                  VICTIM
        (who or what was hit: host,
         user, mailbox, app, data)
```

The reading is a sentence: *an adversary used a capability over some infrastructure against a victim.* For a SOC alert, the fields fall onto the corners like this:

| Alert field (Sentinel / EDR / mail) | Corner |
|---|---|
| Source or destination IP outside your estate, domain, URL host, sender domain, C2 address | Infrastructure |
| File hash, tool or binary name, exploit / CVE, ATT&CK technique | Capability |
| Host name, user (UPN), mailbox, cloud resource | Victim |
| A named group from threat intel (with its source and confidence) | Adversary |

**Meta-features.** Each event also carries six **meta-features** (the paper's list): **timestamp** (start and end), **phase** (where it sits in a phased model; the paper lets you use the Kill Chain), **result** (success, failure or unknown, or which of C, I, A was hit), **direction** (seven values: victim-to-infrastructure, infrastructure-to-victim, infrastructure-to-infrastructure, adversary-to-infrastructure, infrastructure-to-adversary, bidirectional, unknown), **methodology** (the class of activity: spear-phish, port scan, password spray) and **resources** (what the event needed: software, knowledge, money for domains, network access). Every feature also has a **confidence**. The paper also writes the model as seven numbered axioms; you do not need to recite them.

**The extended diamond** adds two more meta-features across the middle: **social-political** (the relationship between adversary and victim: why *this* victim?) and **technology** (what links capability and infrastructure, for example DNS or HTTPS).

**Pivoting** is the real reason analysts use it. You take one known element and use your data sources to find related elements. The empty corner is the question; the edges tell you where to look. The paper's own example: malware found on a host (victim → capability), reversing it gives the C2 domain (capability → infrastructure), the domain resolves to an IP, firewall logs for that IP show other infected hosts (infrastructure → victim), and the IP registration gives clues about the adversary (infrastructure → adversary). The paper names six starting points: **victim-, capability-, infrastructure-, adversary-, social-political- and technology-centred** approaches. In a SOC you will mostly use the first three, because those are the corners your logs hold.

| Pivot | SOC version |
|---|---|
| Infrastructure → victim | "Which other hosts talked to `update-check.example` or `203.0.113.77`?" (proxy, DNS, firewall, `DeviceNetworkEvents`) |
| Capability → victim | "Where else does this SHA-256 exist?" (EDR file events, `DeviceFileEvents`) |
| Capability → infrastructure | Sandbox or reverse engineering shows the C2 domains inside the sample |
| Infrastructure → infrastructure | Passive DNS and certificate data: what else resolves to that IP, what else uses that certificate? |
| Infrastructure → adversary | Registration and hosting data. Weak: often fake, but a reused fake persona can still link campaigns |

**Threads and groups.** Events against one victim, ordered by phase, form an **activity thread**: the story of one intrusion, with gaps that become hypotheses ("we see delivery and C2 but no exploitation event; how did the document run code?"). Events and threads that look **alike** (shared infrastructure, shared capability, same methodology) form an **activity group**. A group is a cluster built from similarity, **not proof of who did it**. A name from a feed in one event of the group is a lead to check, not an attribution.

**How it complements the Kill Chain and ATT&CK.**

| Model | Question it answers | Unit |
|---|---|---|
| Cyber Kill Chain | Where in the intrusion are we? What comes next? | Phase |
| MITRE ATT&CK | Exactly which behaviour was this? What detection and mitigation apply? | Tactic / technique |
| Diamond Model | How are these events related? Which corner do I pivot from next? Is this one campaign or three? | Event, thread, group |

They fit together in one event: the Diamond's **phase** meta-feature holds the Kill Chain step, and the **capability** corner holds the ATT&CK technique. The Diamond adds the relationships the other two do not draw.

**Two traps the lab makes you hit.** (1) **Shared infrastructure glues unrelated incidents together**: a CDN or shared-hosting address, a cloud provider range or a popular file-sharing domain is used by thousands of unrelated sites. Pivoting on it merges an adware download with an intrusion. Keep a "do not pivot on" list. (2) **A technique is not a link**: thousands of unrelated intrusions use T1071.001 (web protocols for C2). Two events that share only a technique ID are not related; a shared hash, C2 address or unusual domain is a much stronger link.

---

## 3. Hands-on

### 3.1 Repo lab: see mappings next to verdicts

```bash
python cybersecurity-track/05-soc-fundamentals/lab/demo.py
```

The `ATT&CK` column shows each alert's technique IDs (see the table in lesson 02). Now:

1. Open `lab/triage.py` and read `RULES`. For each rule, ask: *is the mapping the most specific one the evidence supports?* (For example `brute_force` uses T1110.001 *Password Guessing*; a rule that cannot tell guessing from spraying should map to T1110.)
2. Look at `A-1006`: Word, encoded PowerShell, malware domain. Which Kill Chain step is this (delivery, exploitation, installation, or C2)? Write your answer, then check the next list.
3. Find a technique page on https://attack.mitre.org (try T1059.001) and read the **Detection** and **Mitigations** sections. List the data sources.

Answers: step 2 is *exploitation* and the start of *C2* (the domain fetches a second stage). ATT&CK tactics: Execution (T1059.001), Stealth (T1027; "Defense Evasion" before ATT&CK v19).

### 3.2 Optional free tools

- **ATT&CK Navigator** (web tool at mitre-attack.github.io): color the techniques your lab rules cover. Add `T1110.003`, `T1110.001`, `T1078`, `T1098`, `T1059.001`, `T1571` and see the gaps.
- The mini SIEM in Module 06 has rules tagged with ATT&CK IDs.

### 3.3 Practice platforms

- **TryHackMe:** the *MITRE* room and the *Cyber Defense Frameworks* content in SOC Level 1.
- **HTB Academy:** *SOC Analyst* path (search the catalog for the detection and threat-hunting modules).

### 3.4 Repo lab: the Diamond Model (section 2.8)

[`lab/diamond.py`](lab/diamond.py) reads seven FAKE alerts from [`lab/diamond_events.json`](lab/diamond_events.json), puts each field on a corner, lists the empty corners, pivots, and builds activity groups and a thread. Tests: [`lab/test_diamond_model.py`](lab/test_diamond_model.py) (15).

```bash
python cybersecurity-track/05-soc-fundamentals/lab/diamond.py
python -m pytest cybersecurity-track/05-soc-fundamentals/lab/test_diamond_model.py -p no:cacheprovider
```

Real output (parts):

```text
[A-2003] 2026-12-01T08:20:00Z  phase=command-and-control  result=success  direction=bidirectional
  adversary      : FAKE-GROUP-7
  capability     : sha256:FAKE-LOADER-01, T1071.001
  infrastructure : 203.0.113.77, update-check.example
  victim         : WS-FIN-03, alice@contoso.example
  methodology    : HTTPS beacon every 60 s

=== GAPS IN A-2004 (where to pivot next) ===
 - adversary: unknown adversary: pivot from infrastructure (registration, passive DNS, hosting) or capability (code reuse) - and keep it unknown until the evidence says otherwise

=== PIVOT ON 203.0.113.77 ===
[('A-2003', 'infrastructure'), ('A-2004', 'infrastructure')]

=== ACTIVITY GROUPS, NAIVE (shared hosting address counted) ===
  ['A-2001']
  ['A-2002', 'A-2003', 'A-2004', 'A-2005', 'A-2006']
  ['A-2007']

=== ACTIVITY GROUPS, shared hosting ignored: 192.0.2.80 ===
  ['A-2001']
  ['A-2002', 'A-2003', 'A-2004', 'A-2005']
  ['A-2006']
  ['A-2007']

=== WHAT HOLDS THE BIG GROUP TOGETHER ===
  203.0.113.77             ['A-2003', 'A-2004']
  sha256:FAKE-LOADER-01    ['A-2002', 'A-2003']
  sha256:FAKE-LOADER-02    ['A-2004', 'A-2005']
  events: ['A-2002', 'A-2003', 'A-2004', 'A-2005']
  victims: ['SRV-HR-01', 'WS-ENG-11', 'WS-FIN-03', 'alice@contoso.example', 'bob@contoso.example', 'carol@contoso.example']
  adversary_claims: [('A-2003', 'FAKE-GROUP-7', 'intel feed, low confidence')]
  attribution: 1 of 4 events carry an adversary name; treat it as a lead, not a fact

=== ACTIVITY THREAD FOR WS-FIN-03 ===
{'victim': 'WS-FIN-03', 'events': ['A-2001', 'A-2002', 'A-2003'], 'missing_phases': ['exploitation']}
```

How to read it:

1. **The chain of pivots.** A-2002 and A-2003 share the loader hash; A-2003 and A-2004 share the C2 address; A-2004 and A-2005 share a second loader hash. Three victims, one campaign, and no single indicator is on all four events. That is why you pivot step by step instead of searching for one IOC.
2. **The naive run pulls in A-2006** (an adware download that the proxy blocked) only because both touched `192.0.2.80`, a shared-hosting address. Same IP, unrelated activity.
3. **A-2001 (the phishing email) is not in the group** but is in the thread for `WS-FIN-03`. Thread = cause and effect against one victim; group = similarity across victims. Both are true at once.
4. **The thread has a hole at `exploitation`**: delivery, then installation, but no event that shows how the document ran code. That is your next query (Office child processes on `WS-FIN-03` around 08:10-08:14).

**By hand (no lab).** Take any three alerts from your queue or from `lab/alerts.json`. For each, draw a diamond on paper and fill the four corners from the alert fields; write `?` where you have nothing. Then for each `?` write the one query that could fill it and the table you would run it on. If two diamonds share a corner value, check whether that value is shared infrastructure before you call them related.

**Break it yourself.** (a) Remove `192.0.2.80` from `shared_infrastructure` in the JSON and re-run: the adware joins the campaign. (b) Call `dm.activity_groups(events, link_techniques=True)` in a Python shell: with the technique IDs as links, does anything new merge? (Not in this data; the test `test_technique_ids_do_not_link_events_by_default` shows two unrelated beacons that do.) (c) Give A-2005 the actor `FAKE-GROUP-7` too and re-run `describe_group`: two events now carry the name, but the source is still one low-confidence feed.

---

## 4. Real-world scenarios

**Scenario 1: A report says "tactic T1566".** A colleague writes "tactic T1566 Phishing". *Fix:* T1566 is a **technique** (Initial Access is the tactic, TA0001). In interviews this exact slip is common.

**Scenario 2: Block list vs behavior.** Your team blocks 200 IPs from a feed each week, yet an attacker keeps returning. *Investigate:* they rotate IPs, so you are at the bottom of the Pyramid. *Do:* add detections on behavior: many failed logins across accounts (spray), new MFA method registered, mailbox forwarding rule created.

**Scenario 3: Coverage report.** A manager shows a green ATT&CK heat map. You test two rules and find one never fires (the log source is not collected). *Do:* separate "rule exists" from "rule tested with data". Add a test for each.

**Scenario 4: Three tickets, one campaign?** Three beacon alerts on three hosts over five days, three different hashes. Your AI triage skill closed each one separately as "contained, host reimaged". *Investigate:* draw the three diamonds. Two share a C2 address, two share a hash. *Do:* reopen as one incident, pivot from the C2 address across the proxy and DNS logs for the whole estate (infrastructure → victim) to find hosts that never alerted, and ask the AI to show the query it used for scope. Per-alert closure hides campaigns.

---

## 5. Common mistakes

- Confusing tactic and technique.
- Choosing a sub-technique without evidence.
- Treating the Kill Chain as strict order. Real attacks skip, loop and repeat.
- Believing a hash block stops a group.
- Reading a coverage heat map as security.
- Copying the technique ID without the evidence.
- Linking incidents on a shared CDN, hosting or cloud-provider address, or on a technique ID alone.
- Treating an activity group as attribution ("it was group X") because one feed named a group once.
- Filling the adversary corner with a guess. Write "unknown" and the confidence.

---

## 6. Interview questions

<details><summary><b>Q1. What is MITRE ATT&CK?</b></summary>
A public knowledge base of adversary tactics, techniques and procedures, based on real observations. SOCs use it for mapping alerts, hunting, coverage and reporting.
</details>

<details><summary><b>Q2. Tactic vs technique?</b></summary>
Tactic is the goal (why), for example Credential Access. Technique is the method (how), for example Brute Force T1110. Sub-technique is more specific, for example Password Spraying T1110.003.
</details>

<details><summary><b>Q3. Map this: many accounts fail sign-in from one IP, then one succeeds.</b></summary>
Credential Access, T1110.003 Password Spraying. The success gives Initial Access with a valid account, T1078. Evidence comes from sign-in logs.
</details>

<details><summary><b>Q4. Name the Cyber Kill Chain steps.</b></summary>
Reconnaissance, Weaponization, Delivery, Exploitation, Installation, Command and Control, Actions on Objectives.
</details>

<details><summary><b>Q5. What are the limits of the Kill Chain?</b></summary>
It is linear and malware-and-perimeter oriented. It handles insider threats, stolen cloud credentials and living-off-the-land attacks poorly. ATT&CK covers those better.
</details>

<details><summary><b>Q6. Explain the Pyramid of Pain.</b></summary>
It ranks indicators by the pain they cause an attacker when you detect them: hashes (trivial), IPs, domains, artifacts, tools, and TTPs (tough). Detect high, when you can.
</details>

<details><summary><b>Q7. IOC vs IOA?</b></summary>
IOC is an artifact of compromise (hash, IP). IOA is attacker behavior in progress (Word starts PowerShell). IOAs last longer but need better tuning.
</details>

<details><summary><b>Q8. How do you use ATT&CK to measure detection coverage?</b></summary>
Map every rule to techniques, mark which have tested rules and working data sources, and prioritize the gaps by the threats that matter to your business. Do not count untested rules as coverage.
</details>

<details><summary><b>Q9. Why can the same technique appear under several tactics?</b></summary>
A technique can serve different goals. Valid Accounts (T1078) can be used to enter, to stay and to move up. The tactic is chosen by the goal in context.
</details>

<details><summary><b>Q10. Your alert fires on `cmd.exe /c whoami`. Map it.</b></summary>
Execution (T1059.003 Windows Command Shell) and Discovery (T1033 System Owner/User Discovery). One behavior can show two goals. Then check the parent process and the user for context.
</details>

<details><summary><b>Q11. What are the four core features of the Diamond Model?</b></summary>
Adversary, capability, infrastructure and victim, connected by edges. Each intrusion event has all four, even if some are still unknown. The meta-features are timestamp, phase, result, direction, methodology and resources, each with a confidence.
</details>

<details><summary><b>Q12. What is pivoting in the Diamond Model? Give a SOC example.</b></summary>
Using one known element plus your data sources to find related elements. Example: an EDR alert gives a hash (capability); the sandbox shows its C2 domain (infrastructure); DNS and proxy logs show three more hosts resolving that domain (victims). The edges of the diamond tell you which corner to try next.
</details>

<details><summary><b>Q13. How does the Diamond Model differ from the Kill Chain and ATT&CK?</b></summary>
The Kill Chain orders an intrusion into phases; ATT&CK names the exact behaviours. The Diamond Model describes each event and the relationships between events, so you can link alerts into campaigns and find the next pivot. They combine: the phase meta-feature holds the Kill Chain step and the capability corner holds the ATT&CK technique.
</details>

<details><summary><b>Q14. Activity thread vs activity group?</b></summary>
A thread is the ordered chain of events against one victim (cause and effect, phase by phase); its gaps become hypotheses. A group is a cluster of events and threads that look alike (shared infrastructure, capability, methodology). A group is an analytic grouping, not proof of who the adversary is.
</details>

<details><summary><b>Q15. Two incidents share one IP address. Are they related?</b></summary>
Not yet. First check what the IP is: a CDN, shared hosting, a cloud provider range or a VPN exit is shared by many unrelated users. Look for a second, rarer link (same hash, same unusual domain, same certificate, same methodology) before you merge them.
</details>

---

## 7. Checklist

- [ ] I can explain tactic, technique, sub-technique and procedure.
- [ ] I mapped five lab alerts to ATT&CK using the five-step method.
- [ ] I can name the seven Kill Chain steps and place one alert on it.
- [ ] I can place five indicators on the Pyramid of Pain.
- [ ] I built a small Navigator layer for the lab rules.
- [ ] I can draw a diamond for one alert, name the six meta-features, and say which corner I would pivot from next.
- [ ] I ran `diamond.py` and can explain why A-2006 leaves the group when `192.0.2.80` is ignored.

## 8. References

- MITRE ATT&CK: https://attack.mitre.org
- ATT&CK Navigator: https://mitre-attack.github.io/attack-navigator/
- Lockheed Martin Cyber Kill Chain: search the Lockheed Martin site, "Cyber Kill Chain".
- David Bianco, "The Pyramid of Pain" (2013 blog post, still available online).
- Sergio Caltagirone, Andrew Pendergast, Christopher Betz, "The Diamond Model of Intrusion Analysis" (2013), DTIC ADA586960: https://apps.dtic.mil/sti/pdfs/ADA586960.pdf (the PDF is also mirrored on the authors' former site, activeresponse.org).
