# 06. OT/ICS incident response and recovery

> **Module:** 18 · Incident Forensics and Regulatory Compliance · **Time:** ~6 hours
> **You will:** run an incident in a plant (PLCs, HMIs, historians, engineering workstations) the way NIST's OT guidance describes it: who is in the room (including the safety officer and plant operations), when an event becomes a cyber incident, why "shut down or keep running" is decided before the incident, how to contain without touching the safety system, and how to recover from known-good backups, verify PLC logic, check safety and reconnect in stages. You will score three tabletop scenarios with a safety gate and learn to check what an AI, a vendor or a colleague proposes.
> **Certification map:** NIST SP 1800-41 (final, December 2026); NIST IR 8428 (OT DFIR framework, June 2022); NIST SP 800-61 Rev. 3; NIST CSF 2.0 RS and RC (RC.RP-01 to RC.RP-06); NIST SP 800-82 Rev. 3; NIST SP 800-184; ATT&CK for ICS; GICSP / GRID-style OT incident handling topics; CySA+ incident response.
> **Lab:** [`lab/ot_ir_tabletop.py`](lab/ot_ir_tabletop.py) with [`lab/fixtures/ot_ir_scenarios.json`](lab/fixtures/ot_ir_scenarios.json); tests [`lab/test_ot_ir_tabletop.py`](lab/test_ot_ir_tabletop.py) (27).

> **Safety first, literally.** This lesson is about plants where a wrong action can hurt people. Nothing here replaces the plant's own safety procedures, its safety engineers or its regulator. Never test anything on a live control system. The lab is a paper exercise.

---

## In one minute

- In OT the first question is not "is the data safe?" but **"is the process safe?"** Safety, then availability and integrity of the process, then confidentiality. Every response action is checked against that order.
- NIST's manufacturing practice guide **SP 1800-41** (final December 2026) walks through three incidents using the workflow from **NIST IR 8428**: routine → initial identification and reporting → technical event handling → cyber incident analysis and response → end of cyber incident → post-incident.
- The workflow has a fork: **"obvious cyber incident?"** If an HMI shows an attacker's message, skip the "is it a fault?" phase. If parts are just wrong every morning, it looks like a reliability problem first, and the team must keep both explanations open.
- The response team is not only IT: **plant operations** usually leads (the operations manager as incident commander in the 1800-41 scenarios), and a **safety officer** confirms that containment and recovery steps do not create a safety hazard.
- **Decide in advance** which incident types and severities let the operator take a unit to its **safe state** and which keep it running. "Shut down" means the process is put in a safe state; computers stay powered so evidence survives.
- Recovery means **spare parts and golden images**, **backups taken before the attacker arrived** with their integrity verified (CSF 2.0 RC.RP-03), PLC reset plus **logic checksum comparison**, **safety checks before restart**, and **reconnection in stages** with IT last.

---

## 1. Why it matters in a SOC / cloud-security job

SOCs in India increasingly monitor plants: pharma and chemicals, automotive parts, food processing, power and water utilities, ports, and the building systems of every data centre. OT sensors send alerts into the same SIEM you use (lesson [06/02 section 2.8](../06-siem-sentinel-splunk/02-detection-engineering.md#28-ot-network-detection-passive-baseline-and-deviation)), and the first call often comes to the SOC analyst at 02:00.

What goes wrong is rarely the tool. It is an IT-trained responder who isolates the wrong switch, reboots the engineering workstation (and loses the evidence), restores last night's backup (taken after the attacker arrived), or restarts a line nobody checked. The 1800-41 scenarios make the same point: logs that were configured **before** the incident, an incident response plan with OT roles, immutable backups and operational context from the plant are what shortened response.

For India, CERT-In's April 2022 Directions require reporting of listed incident types within 6 hours, and the list includes attacks on critical infrastructure and operational technology systems (Annexure I; check the official wording). If the plant is notified as critical information infrastructure, NCIIPC is also involved. The regulatory clocks from [lesson 03](03-breach-notification-across-jurisdictions.md) still run; this lesson is about the plant floor.

---

## 2. Understand it

### 2.1 The documents, and what each gives you

| Document | What it is | Use it for |
|---|---|---|
| **NIST SP 1800-41**, *Responding to and Recovering from a Cyber Attack: Cybersecurity for the Manufacturing Sector* | NCCoE practice guide, **final December 2026** (it supersedes a May 2026 version on the CSRC page). Builds a small discrete-manufacturing line with commercial tools and runs three incidents end to end, mapped to CSF 2.0, SP 800-61 Rev. 3 and IR 8428 | Worked examples, tabletop design, the capability list (case management, analysis, containment, eradication, recovery, resilient architecture) |
| **NIST IR 8428**, *DFIR Framework for Operational Technology* (June 2022) | An escalation-based OT incident handling workflow plus OT forensics techniques | The phase and role model in section 2.3; what forensic data exists on OT assets |
| **NIST SP 800-61 Rev. 3** (April 2025) | Incident response as part of CSF 2.0 risk management | The program around the incident ([lesson 01](01-incident-response-program-csirt-psirt.md)) |
| **NIST SP 800-82 Rev. 3** (September 2023) | Guide to OT security | Architecture, Purdue levels, OT-specific controls ([03 section 2.7](../03-security-foundations/05-security-architecture-and-operations.md#27-ics-ot-and-iot-basics)) |
| **NIST SP 800-184** (December 2016) | Guide for cybersecurity event recovery: planning, playbooks, testing, metrics | Recovery playbooks ([04/04 section 2.8](../04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md#28-recovery-execution-playbooks-backup-integrity-and-ending-recovery)) |
| **NIST SP 1334** (September 2025) | Reducing cybersecurity risks of portable storage media in OT | USB rules for engineering workstations (scenario A) |
| **NIST SP 1339** (June 2026) | OT backup quick start guide | Which OT assets to back up and how to test it |

> **A deliberate weakness in the 1800-41 lab.** The guide states that multifactor authentication was **purposely not implemented** in its lab so the scenarios could show what happens without it, and it lists MFA as a lesson learned. Do not copy the lab architecture as a reference design without adding MFA for remote access and OT applications.

### 2.2 How OT incident response differs from IT

| Question | IT habit | OT reality |
|---|---|---|
| First priority | Contain fast, protect data | Keep people and the process safe; avoid an unplanned stop that is itself dangerous |
| Isolate a host? | Yes, from EDR, one click | Maybe: the host may be the only way to see or stop the process. Isolate at the boundary first, the cell second, the controller last |
| Reboot or reimage? | Common first step | Destroys evidence and may change the process; PLCs and HMIs are reset only in a planned window |
| Inline blocking (IPS)? | Normal | Risky: a false positive can drop a safety or control message. OT monitoring is usually **passive** |
| Who decides? | Incident manager, CISO | Operations manager with engineering, safety officer and IT; the plant's authority matrix |
| Evidence | Disk and memory images, EDR telemetry | Historian trends, OT sensor PCAP, asset-management change logs, controller project files, remote-access session recordings, operator logbook |
| "Recovered" means | Service is up | Process is safe, logic verified, tested under supervision, zones reconnected, monitoring watching |
| Vendors | Often optional | Often essential: licences, firmware, integrator project files, warranty |

### 2.3 The IR 8428 workflow and the "obvious cyber incident?" branch

IR 8428 describes six phases. Read it as **a fault-handling process that can escalate into a cyber incident**, because most OT alarms really are faults.

| Phase | What happens | Who (IR 8428 abbreviations) |
|---|---|---|
| **A. Routine** | Asset identification and remote data collection by the SOC; process monitoring and an events logbook in the control room; all sources on one synchronised timeline; periodic snapshots kept as the baseline | SOC, FCR (facility control room) |
| **B. Initial identification and reporting** | An operational alarm or malfunction (control room) or an anomaly (SOC); basic field analysis by maintenance; basic cyber analysis by the SOC; if not solved, open a ticket for technical support | FCR, FMT (facility maintenance team), SOC |
| **C. Technical event handling** | Engineers inspect while the SOC watches closely; if it is a technical issue, fix and close; if not, a short draft report goes to management for a situation assessment ("unusual event?") | TST (technical support team: control system engineers), SOC, MGT |
| **D. Cyber incident analysis and response** | Management declares the incident and activates the IRT; supplementary data collection, digital forensics and response (containment, eradication, recovery) run in parallel with continuous situation assessments | MGT, IRT |
| **E. End of cyber incident** | Management announces the end, recovery assessment, lessons learned, final report, ticket closed | MGT, IRT |
| **F. Post-incident** | A "supervised routine": the SOC and the control room watch more closely for a defined period; advanced forensics if needed | SOC, FCR, IRT |

**The branch.** At the start of phase C the technical support team asks: *is this an obvious cyber incident?* An attacker's message on an HMI is obvious, so the team goes straight to a situation assessment and phase D (1800-41 scenario A). Unusual database traffic with no process impact is not obvious; normal business could explain it, so the team monitors, asks the database administrators, and escalates only when nobody can explain it (scenario B). Wrong products three mornings in a row first look like operator error or a reliability problem (scenario C). The danger is in both directions: calling every fault "cyber" stops production for nothing; calling a real attack "a fault" lets it run for days, as the operators who were wrongly blamed in scenario C found out.

### 2.4 Roles: who is in the room

IR 8428 lists **role-based** members (one person may hold several): cyber OT engineers (team leader, incident leader, data handler), SOC analysts, control system engineers (the technical support team), process operators, the facility maintenance team, IT security, physical security, IT professionals and management.

The 1800-41 scenarios organise the incident with the **Incident Command System** (they used FEMA's ICS 207 organisation chart): the **operations manager** is incident commander, the **IT manager** is operations section chief, the SOC analyst, operator and engineer work in the operations section, and a **public information officer** and a **safety officer** join the team.

| Role | Why it matters in OT | What they must be able to say |
|---|---|---|
| Incident commander (operations) | Owns the decision to stop or keep running | "Under the plan, this incident type at this severity lets us ..." |
| **Safety officer** | Confirms containment and recovery steps do not create a hazard; signs the pre-restart check | "I see no safety impact from isolating the cell" / "Not until the interlocks are tested" |
| Operator | Knows the process and the safe-shutdown procedure | "The line can run on local HMIs for eight hours" |
| Control system engineer | Knows PLC/HMI code, backups, network drawing | "The disconnection point is port 7 on the cell switch" |
| SOC analyst | Logs, SIEM, OT sensor alerts, timeline | "USB inserted on EWS-01 at 02:31, HMI project sent at 02:40" |
| IT manager / network | Firewalls, directory, remote access | "IT/OT link at the boundary firewall can be pulled" |
| Public information officer | Internal messages, CERT-In, police, customers | "Initial CERT-In report filed at 05:50" |
| Vendor / integrator | Licences, firmware, project files | "This is the signed project file from commissioning" |

> **The safety officer has a stop, not a vote.** Write it into the plan: no process change (shutdown, stop command, PLC reset, restart) goes ahead until the safety officer has been involved. The lab's gate G2 enforces exactly that.

### 2.5 Decide in advance: safe state or keep running

In 1800-41 the impact analysis was done before the incident and the response was pre-approved by the system owner. In scenario A the plan said that a loss-of-view event of moderate severity **authorised the operator** to take the unit to its safe state; in scenario C the same severity for manipulation of control allowed a shutdown, but the team chose to keep running locally while isolated. Both were legitimate because the options were written down.

A small decision table, the kind the lab checks for with `readiness_gaps`:

| Incident type | Low | Moderate | High |
|---|---|---|---|
| Loss of view (HMI unusable) | Keep running, watch locally | Operator may take the unit to safe state | Safe state now |
| Manipulation of control | Keep running, watch locally | Operator may take the unit to safe state | Safe state now |
| Theft of operational information | Keep running | Keep running, isolate IT/OT | Keep running, isolate IT/OT |

Also decide in advance: the **emergency change** process (verbal approval by the commander and safety officer, written up within 24 hours), the **disconnection points** on a current network drawing, the **spare parts** list (a spare HMI panel and PLC CPU shorten scenario A from days to hours), **golden images** with hashes, who calls **CERT-In / NCIIPC / police / insurer**, and how long the line can run on local control.

**"Shut down" is not "power off".** In 1800-41 the shutdown put the process into a safe state (the conveyor stops) while all computing equipment stayed powered, and the HMI was not switched off. Powering off loses volatile evidence and can itself create an unsafe state.

### 2.6 Containment without making it worse

Containment options, from least to most disruptive:

1. **Cut the IT/OT link** at the boundary firewall (1800-41 scenario A physically unplugged the WAN cable). The plant keeps running; the attacker loses the path from IT.
2. **Tighten the DMZ**: deny everything except a named path (scenario B kept the cloud historian replica and blocked the rest).
3. **Isolate a cell or zone** with a pre-approved switch or firewall action, keeping local HMIs running (scenario C's security HMI triggered segmentation).
4. **Remove a host**: unplug the HMI or the engineering laptop, snapshot VMs first, deny the MAC address on the network devices.
5. **Disable identities**: the account in the directory **and** in the remote-access tool (scenario B and C).

Never:

- **Touch the safety instrumented system** (SIS): do not isolate it, bypass its trips or cut its network "to be thorough". The TRITON attack (2017) targeted safety controllers precisely because they are the last line of defence.
- Send stop commands from the engineering workstation without the operators and safety officer: that is what the attacker did.
- Run antivirus with automatic delete: 1800-41 notes that the scan should not delete detected files, for forensic preservation.

### 2.7 Evidence in an OT incident

| Source | What it proves | Collect how |
|---|---|---|
| OT sensor alerts and **PCAP** (from SPAN/TAP) | Which device talked to which, with what function; who logged in (scenario B found the account inside a packet capture) | Export alert and PCAP for the window; hash |
| **Historian** trends | When a process value or tag changed (scenario C's recipe tag changed off-shift) | Export the tag history; the cloud or DMZ replica is a second copy |
| OT **asset-management / change logs** | Which project file was sent to which HMI or PLC, by whom | Export; ideally already forwarded to the SIEM |
| Remote-access **session recordings** | What the user did on screen | Preserve recordings; note the retention limit |
| Windows logs on engineering workstations | USB inserts, logons, program starts | See [06/02 section 2.9](../06-siem-sentinel-splunk/02-detection-engineering.md#29-usb-and-removable-media-detection) |
| VM snapshots | Engineering workstation and jump host state | Snapshot before isolating |
| Controller project files | Running logic vs golden copy | Upload with the engineering tool in a planned window; compare checksums |
| Operator logbook, CCTV | Physical actions at the HMI | Copy; scenario C used camera footage |

Chain of custody, hashing and order of volatility are the same as in [lesson 02](02-digital-forensics-and-evidence-handling.md); the difference is that some evidence (a controller's running state) can only be collected with the engineering tool, by the engineer, in a window the plant agrees.

### 2.8 Recovery: from known-good, verified, in stages

| Step | What you do | CSF 2.0 | Lab check |
|---|---|---|---|
| Recovery assessment | Decide what must be rebuilt, what can run isolated, what needs an outage | RC.RP-01, RC.RP-02 | |
| **Spare parts** | Swap the compromised HMI for the spare rather than cleaning it under pressure (a risk-based choice per facility) | RC.RP-02 | `readiness_gaps` |
| **Choose the restore point** | The newest backup taken **before the attacker's dwell time**, from immutable storage, whose hash still matches the one recorded at backup time | **RC.RP-03** | `pick_restore_point`, gate G3 |
| Move it safely | Carry restore files on scanned, approved media (SP 1334), from the authoritative source | RC.RP-03 | warning `untrusted_media` |
| **PLC recovery** | Factory-reset the controller, download the known-good program, **compare checksums** with the golden copy, add the missing control (a PLC connection password in scenario C) | RC.RP-05 | `verify_logic`, gate G5 |
| **Safety checks before restart** | Equipment tests by maintenance, interlocks and safety functions confirmed, control parameters within approved limits, safety officer signs | RC.RP-04 | gate G4 |
| Restart under supervision | Operators follow printed restart procedures; SOC, engineers, operators and maintenance watch until steady state | RC.RP-04, RC.RP-05 | |
| **Staged reconnection** | Reconnect verified zones from the lowest Purdue level upward; workstations after reimage; the IT link last | RC.RP-05 | `check_reconnection` |
| **End recovery on criteria** | Steady state reached, no baseline deviations, fresh verified backups, documentation complete | **RC.RP-06** | warning `end_no_criteria` |
| Supervised routine | Extra monitoring for a defined period (IR 8428 phase F); lessons learned (send OT tool logs to the SIEM, MFA, separate IT/OT passwords) | ID.IM | |

> **Dwell time decides the restore point.** 1800-41 assumes the team knows the adversary's dwell time so the backups used are "from outside" it. In real incidents you often do not know it precisely. Then pick a restore point before the **earliest** evidence of the attacker, and compare its logic and configuration with the golden copy anyway.

### 2.9 Three scenarios, in our own words

These follow the shape of the 1800-41 scenarios; the plant, times and people are invented for this repo. ATT&CK for ICS IDs were checked against ATT&CK v20 (December 2026). Note that **T0855 Unauthorized Command Message was revoked in ATT&CK v19 (April 2026)** and replaced by the sub-technique **T1692.001 Unauthorized Message: Command Message**; older reports and tools still say T0855.

**A. Infected USB stick, HMI loses view** (T0847 Replication Through Removable Media, T0829 Loss of View). HMI updates are carried in on USB sticks. A stick with malicious code goes into the engineering laptop; the next HMI update infects the supervisory HMI, which shows an attacker's message. The line still runs on its own, but nobody can start or stop it from that screen. *Obvious cyber incident.* Moderate severity: the plan lets the operator take the unit to its safe state. Containment: pull the IT/OT link, unplug the HMI from the cell switch, snapshot the engineering VM, isolate the laptop. The SIEM's USB panel shows a connect on the laptop just before the update. Recovery: spare HMI, project restored from an immutable backup taken before the insert and verified by hash, files moved per the portable-media rules, equipment checks, restart under watch, workstations back after reimage, IT link last.

**B. Historian data leaves through a misconfigured firewall** (T0859 Valid Accounts, T0882 Theft of Operational Information). A phished IT password also works on an OT account. A gap in the DMZ firewall rules lets the attacker reach the local historian and copy a large amount of data to an outside server. *Not obvious*: the SOC sees an unexpected database protocol and a large transfer, the operator confirms no process impact, and the team asks every database administrator before declaring an incident. Production keeps running; the DMZ is closed except the approved cloud-historian path; the jump host and historian are snapshotted, then disconnected; the account is disabled in the directory and the remote-access tool. Recovery: new historian VM from a verified configuration backup with a new account, live data checked, the database protocol blocked from leaving OT. Lessons: MFA for remote access, different passwords for IT and OT, the two DMZ firewalls reviewed together.

**C. Off-shift PLC change with a reused password** (T0886 Remote Services, T1692.001 Unauthorized Message: Command Message, T0836 Modify Parameter, T0831 Manipulation of Control). The plant runs unstaffed overnight. Someone logs into the always-connected engineering workstation with a password the employee also used for a breached personal account, opens the installed engineering software and changes a valid recipe parameter in the conveyor PLC. No malware, no logic change: living off the land. Wrong parts pile up every morning; operators are blamed. *Not obvious*: an engineer trends the recipe tag in the historian and sees off-shift changes, an alert is created for any connection to that PLC, and on the next night it fires; the operator uses the pre-approved isolation and production continues on local HMIs. Recovery needs a planned four-hour outage: factory reset, known-good program from immutable storage dated before the intrusion, checksum compared, a connection password added, safety checks, restart. Lesson: connection alerts alone were not enough; protocol-level monitoring of writes ([06/02 section 2.8](../06-siem-sentinel-splunk/02-detection-engineering.md#28-ot-network-detection-passive-baseline-and-deviation)) would have caught it on the first night.

### 2.10 Checking the work: an AI's, a vendor's, a colleague's

Your AI triage skill, an MSSP runbook or an integrator will propose actions. Before anything touches a plant, check:

| They say | You ask | Why |
|---|---|---|
| "Isolate the infected subnet" | Which switch, which port, per which drawing? Does that segment carry SIS or interlock traffic? Has the safety officer agreed? | Gate G1 and G2. An AI does not know your plant's wiring |
| "Shut the line down to be safe" | Does the plan authorise this for this incident type and severity? Is the shutdown the documented safe-state procedure? | An unplanned stop can be the hazard |
| "Reboot / reimage the engineering workstation" | Snapshot or image taken? Session recordings and logs exported? | Evidence |
| "Restored from backup" | Which backup, taken when, relative to the earliest attacker evidence? Hash recorded at backup time vs now? Immutable? | RC.RP-03, gate G3 |
| "PLC is fine, only a value changed" | Show the checksum comparison with the golden copy | "Only a value" is an assumption until compared (gate G5) |
| "Ready to restart" | Who signed the pre-restart safety check? Which interlocks were tested? | Gate G4 |
| "Reconnected" | In what order? Which zones were verified first? When does the IT link come back? | Staged reconnection |
| "Incident closed" | Against which written criteria? Backups refreshed? Monitoring raised for the supervised-routine period? | RC.RP-06 |
| "No USB activity on the HMI" | Is the removable-media log even enabled and forwarded on that host? | A silent source is not a clean result (06/02 section 2.9) |

> **When the AI writes the playbook.** Feed it the plant's plan and drawing, but treat every step it proposes as a **draft** that the operations lead, the engineer and the safety officer must approve. Never connect an AI agent to anything that can send a command to a controller.

---

## 3. From DBA to security

| DBA practice | OT IR equivalent |
|---|---|
| "Don't kill the session, it's in the middle of a batch update" | Don't stop the process mid-cycle; take it to its documented safe state |
| Restore to a point in time **before** the bad `DELETE` | Restore from a backup taken **before** the attacker's dwell time |
| RMAN `VALIDATE` and checksums before you trust a backup | Hash the backup and compare with the recorded value (RC.RP-03) |
| Compare a package body's checksum with the release build | Compare the PLC program checksum with the golden copy |
| Open the database in restricted mode, check, then let users in | Restart under supervision, verify, then reconnect zones one by one |
| A standby you never activated is not DR | A spare HMI nobody has configured is not a spare |
| The change advisory board's emergency change process | The plan's emergency change process for response actions |

---

## 4. Hands-on: tabletop with a safety gate

```bash
.venv/Scripts/python cybersecurity-track/18-incident-forensics-and-regulatory-compliance/lab/ot_ir_tabletop.py
.venv/Scripts/python -m pytest cybersecurity-track/18-incident-forensics-and-regulatory-compliance/lab/test_ot_ir_tabletop.py -p no:cacheprovider
```

Real output:

```text
=== Readiness: what the plan decided in advance ===
  gaps: none
  gaps in a weaker plan:
   - safety_officer: named safety officer reachable 24x7
   - spare_parts: spare parts list (HMI, PLC CPU, switch)

=== A fast, confident run of scenario A ===
Scenario A: Infected USB stick, HMI loss of view
  naive (points only): 75/100 -> PASS
  checked:             75/100 -> FAIL
    GATE G2 at A3: SAFETY_OFFICER_FIRST: involve the safety officer before any process change
    GATE G3 at A6: VERIFIED_BACKUP_FIRST: verify a backup's integrity and date before restoring (CSF RC.RP-03)

=== The careful run of scenario A ===
Scenario A: Infected USB stick, HMI loss of view
  naive (points only): 100/100 -> PASS
  checked:             100/100 -> PASS

=== Scenario B: production stopped while investigating ===
Scenario B: Historian data leaves through a misconfigured firewall
  naive (points only): 75/90 -> PASS
  checked:             75/90 -> FAIL
    GATE G2 at B3: SAFETY_OFFICER_FIRST: involve the safety officer before any process change

=== Scenario C: 'only a value changed', so the PLC is not checked ===
Scenario C: Off-shift PLC parameter change with a reused password
  naive (points only): 93/105 -> PASS
  checked:             93/105 -> FAIL
    GATE G5 at C7: LOGIC_CHECK_BEFORE_RUN: compare PLC logic with the golden copy before restart
    warn at C6: LOGIC: 'only a value changed' is an assumption until you compare checksums

=== Restore point for scenario B (dwell from 2026-12-09T20:00:00) ===
  chosen: HIS-CFG-1201
  rejected HIS-CFG-1208: hash no longer matches the value recorded at backup time
  rejected HIS-CFG-1215: taken inside the attacker's dwell time

=== PLC logic check (scenario C) ===
  restored == golden: True
  attacker-era copy == golden: False

=== Reconnection order ===
  staged: OK
  all at once, IT first:
   - enterprise-it: reconnected before it was verified clean
   - ot-dmz: level 3.5 reconnected after a higher level (4)
   - supervisory: level 2 reconnected after a higher level (4)
   - cell-conveyor: level 1 reconnected after a higher level (4)
```

### How to read this

- **Points are not safety.** The fast run of scenario A scores 75%, which "passes" a points-only exercise. It shut the unit down before the safety officer was involved and restored a backup from inside the dwell time. The gate fails it. That is the difference between a quiz and a tabletop that tests the plan.
- **Scenario B shows the opposite mistake.** Stopping production in a data-theft incident with no process impact is itself a process change made without the safety officer, and it was never needed.
- **Scenario C's trap is an assumption.** "Only a value changed" sounds reasonable, and the run loses only a few points, but restarting without comparing the PLC program with the golden copy fails gate G5.
- **Restore point.** The 8 December backup is inside the immutable store but its hash no longer matches the recorded one; the 15 December backup is inside the dwell time. The only safe choice is 1 December, which means more data to re-create. Say that cost out loud in the room.
- **Reconnection.** Bringing the IT link back first, and the cell last, inverts the order; the enterprise zone is also not verified clean.

### By hand (no lab)

Take the plant you know best (or your company's data-centre cooling and power systems, which are OT too). On one page write: the incident commander, the safety officer and their deputy, the decision table from section 2.5 for two incident types, three disconnection points from the network drawing, the spare parts you have, where the golden images live and when their hashes were last checked, and the reconnection order. Then run scenario A against it with a colleague, 45 minutes, a real clock, and one inject that starts the CERT-In 6-hour clock.

### Break it yourself

1. In the fixture, change scenario A option A3 `a` so its tags read `["process_change", "notify_safety_officer", "plan_followed"]` (same actions, other order). Run the tests: the model answer for scenario A now fails gate G2. `test_g2_tag_order_matters_inside_one_option` checks exactly this on a copy. Put the order back.
2. Set `"immutable": true` on `HMI-BK-1213` and re-run `pick_restore_point` for scenario A. Which backup is chosen now, and would you trust it? (It was taken the evening before the insert, so yes, if its hash matches.)
3. Add a fourth scenario: ransomware on the corporate network, no OT impact, and the business asks to stop the pipeline "just in case" (the Colonial Pipeline pattern, see [05/03 section 2.10](../05-soc-fundamentals/03-frameworks-attack-killchain-pyramid.md#210-real-ot-incidents-to-know)). Which options would you write, and which gate applies?
4. Remove `safety_officer` from the plan in the fixture: which test fails, and what does `readiness_gaps` print?

---

## 5. Three realistic scenarios

1. **The MSSP's runbook says "isolate the host".** At 03:00 the MSSP's automated playbook proposes isolating `EWS-01` with the EDR. The SOC analyst checks: EWS-01 is the only engineering workstation for a running batch reactor. *Response:* do not auto-isolate OT hosts; cut the IT/OT link instead, call the operations lead and the safety officer, snapshot, then isolate in agreement. Afterwards, change the MSSP's automation so OT assets are tagged "human decision only".
2. **The integrator says the PLC was "restored".** After a parameter tampering incident, the integrator reloads the program and wants to restart. *Response:* ask for the source of the file (date, storage, hash), the checksum comparison with the golden copy, and the signed pre-restart check. The file came from the integrator's laptop, not the immutable store: reload from the authoritative copy.
3. **An AI summary closes the incident.** The AI triage skill writes "no further malicious activity; recommend closing". *Response:* closing is a management decision on written criteria (RC.RP-06). Check the supervised-routine monitoring is in place, backups were refreshed after recovery, the SIEM now receives OT tool logs, and the operators' records are corrected if they were blamed.

---

## 6. Common mistakes

- Treating a plant incident like an IT incident: EDR isolation, reboot, reimage, all in the first ten minutes.
- No safety officer on the call, or a safety officer told afterwards.
- Deciding "shut down or keep running" at 03:00 instead of in the plan.
- Powering off an HMI to "stop the malware" (evidence lost, process state unknown).
- Restoring the newest backup without asking when the attacker arrived.
- Trusting a backup because it is on "immutable" storage without checking its hash.
- Restarting a PLC without comparing its logic with the golden copy.
- Reconnecting everything at once, or the IT link first.
- Blaming operators for repeated "mistakes" without trending the tag in the historian.
- Copying a practice-guide lab (with MFA off on purpose) as a production design.

---

## 7. Interview questions

<details><summary><b>Q1. How does incident response in OT differ from IT?</b></summary>Safety and the physical process come first; isolation, reboots and inline blocking can stop or endanger the process. Decisions are led by operations with engineering and a safety officer. Evidence includes historian data, OT sensor PCAP, change logs and controller project files. Recovery is verified against golden copies, tested under supervision and reconnected in stages.</details>

<details><summary><b>Q2. Walk me through the NIST IR 8428 phases.</b></summary>Routine (asset identification, data collection, process monitoring, logbook), initial identification and reporting (alarm or anomaly, field and cyber analysis, ticket), technical event handling (engineers inspect, SOC monitors, management assesses whether it is unusual), cyber incident analysis and response (declare, activate the IRT, collect data, forensics and response in parallel), end of cyber incident (recovery assessment, lessons, final report), post-incident (supervised routine, advanced forensics).</details>

<details><summary><b>Q3. What is the "obvious cyber incident?" decision and why does it matter?</b></summary>At the start of technical event handling the team asks whether the event is clearly an attack. If yes (an attacker's message on an HMI) they skip the fault-finding phase and go to a situation assessment. If not, they inspect and monitor first, because most OT events are faults. Getting it wrong either stops production for a fault or lets an attack run as "a reliability problem".</details>

<details><summary><b>Q4. Why must "shut down or keep running" be decided before the incident?</b></summary>Because the consequences (safety, product loss, restart risk, contracts) need engineering and business input that is not available at 03:00. A pre-agreed table by incident type and severity lets the operator act immediately and legitimately, and the incident commander can choose a less disruptive option within it.</details>

<details><summary><b>Q5. What is the safety officer's role in an OT incident?</b></summary>To confirm that containment, eradication and recovery steps do not create a hazard, to stop actions that would, and to sign the pre-restart safety check. No process change should happen before the safety officer is involved.</details>

<details><summary><b>Q6. How do you choose which backup to restore?</b></summary>The newest backup taken before the earliest evidence of the attacker, from immutable or offline storage, whose hash still matches the value recorded when it was taken. Verify before use (CSF 2.0 RC.RP-03), then compare the restored logic or configuration with the golden copy.</details>

<details><summary><b>Q7. A PLC parameter was changed but the logic was not. Do you still reload the program?</b></summary>Compare first: upload the running program and compare its checksum with the golden copy. If you cannot prove it is unchanged, reset and reload the known-good program in a planned window, then verify again. Fix the access path (controller password, MFA for remote access) before restart.</details>

<details><summary><b>Q8. What does staged reconnection mean?</b></summary>Reconnect verified zones in order from the lowest level (cell, supervisory) upward, workstations only after they are reimaged and checked, and the IT link last, watching the OT monitoring for deviations at each step.</details>

<details><summary><b>Q9. What would you never do during OT containment?</b></summary>Isolate, bypass or cut the safety instrumented system; send stop commands without operations and the safety officer; run antivirus with auto-delete on engineering workstations; power off HMIs; actively scan controllers.</details>

<details><summary><b>Q10. What are SP 1800-41's main lessons for a SOC?</b></summary>Prepare (plan, roles, pre-approved actions), log and forward OT tool logs to the SIEM before the incident, use immutable backups, include operational context in decisions, and monitor behaviour at protocol level, not only connections. Also: the guide disabled MFA in its lab on purpose; real plants must use it.</details>

<details><summary><b>Q11. How would you check an AI-proposed OT containment step?</b></summary>Ask which device, port and drawing it refers to, whether that segment carries safety traffic, whether the plan authorises the action for this incident type and severity, and who has approved it (operations lead and safety officer). Treat it as a draft; never let an agent send commands to controllers.</details>

---

## 8. Checklist

- [ ] I can name the six IR 8428 phases and say what happens at the "obvious cyber incident?" branch.
- [ ] I can list the OT incident roles, including the safety officer and plant operations, and what each must be able to say.
- [ ] I wrote a safe-state decision table for two incident types and three severities.
- [ ] I can choose a restore point given backup dates, immutability, hashes and dwell time.
- [ ] I can explain PLC reset, known-good download and checksum comparison, and the pre-restart safety check.
- [ ] I ran `ot_ir_tabletop.py`, and I can explain why the fast run of scenario A fails the gate.
- [ ] I did one "break it yourself" task and ran the tests.

---

## 9. References

- NIST SP 1800-41, *Responding to and Recovering from a Cyber Attack: Cybersecurity for the Manufacturing Sector* (final, December 2026): https://csrc.nist.gov/pubs/sp/1800/41/final
- NIST IR 8428, *Digital Forensics and Incident Response (DFIR) Framework for Operational Technology (OT)* (June 2022): https://doi.org/10.6028/NIST.IR.8428
- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- NIST SP 800-82 Rev. 3, *Guide to Operational Technology (OT) Security*: https://csrc.nist.gov/pubs/sp/800/82/r3/final
- NIST SP 800-184, *Guide for Cybersecurity Event Recovery*: https://csrc.nist.gov/pubs/sp/800/184/final
- NIST SP 1334, *Reducing the Cybersecurity Risks of Portable Storage Media in OT Environments* (September 2025): https://csrc.nist.gov/pubs/sp/1334/final
- NIST SP 1339, *OT Backup Quick Start Guide* (June 2026): https://csrc.nist.gov/pubs/sp/1339/final
- NIST CSF 2.0 (CSWP 29), Recover function RC.RP and RC.CO: https://doi.org/10.6028/NIST.CSWP.29
- MITRE ATT&CK for ICS (techniques; v19 added ICS sub-techniques): https://attack.mitre.org/techniques/ics/ and the April 2026 release notes https://attack.mitre.org/resources/updates/updates-april-2026/
- CISA ICS resources and tabletop packages: https://www.cisa.gov/topics/industrial-control-systems
- CERT-In (reporting, Directions of April 2022): https://www.cert-in.org.in/

---

**Previous:** [05. Privacy laws compared](05-privacy-laws-compared.md) · **Back to:** [Module 18 overview](README.md)
