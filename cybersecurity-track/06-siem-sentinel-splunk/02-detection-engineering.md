# 02 · Detection engineering basics

> **Module:** 06 · SIEM, Sentinel and Splunk · **Weeks:** 6-7 · **Time:** ~10 hours
> **You will:** write a detection rule from a threat idea, test it with true-positive and benign cases, express it in Sigma, and manage it like code; then detect deviations on an OT network passively and catch USB storage on plant and office hosts.

| | |
|---|---|
| **Prerequisites** | Lesson 01; Module 05 lesson 03 (ATT&CK) |
| **Lab** | [`lab/rules/*.yml`](lab/rules/), [`lab/minisiem.py`](lab/minisiem.py), [`lab/test_minisiem.py`](lab/test_minisiem.py); OT and USB (sections 2.8-2.9): [`lab/ot_baseline.py`](lab/ot_baseline.py), [`lab/removable_media.py`](lab/removable_media.py) |
| **Maps to** | SC-200 (create analytics rules); Security+ SY0-701/801 domain 4; Splunk Core Certified Power User topics (searches and alerts; verify the blueprint); TryHackMe SOC Level 2 |

---

## 1. Why it matters in a SOC / cloud-security job

Alerts do not fall from the sky. Someone writes each rule. A bad rule wastes the whole SOC's time (noise) or lets attackers through (misses). Even if you start as L1, you will soon be asked: "can you tune this rule?" Then: "can you write one?" Detection engineering is the career step after L1/L2 and is well paid.

---

## 2. Understand it

![Detection as code](../../images/cyb-06-detection-as-code.svg)

### 2.1 The detection lifecycle

| Step | Question | Output |
|---|---|---|
| 1 **Idea** | Which threat or technique? (ATT&CK) | Use-case card |
| 2 **Data check** | Do we collect the logs? Are the fields filled? | Confirmed source and fields |
| 3 **Write** | Simple, specific logic | Rule file |
| 4 **Test** | Does it fire on bad activity? Stay quiet on normal activity? | Test cases: true positives and benign negatives |
| 5 **Review** | Does a peer agree? Is the false-positive path documented? | Pull request |
| 6 **Deploy** | Start in "alert only" or low severity, then raise | Rule in production |
| 7 **Monitor and tune** | Alerts per day, true-positive rate, analyst feedback | Better rule |
| 8 **Retire** | Threat is gone or data changed | Archived rule |

### 2.2 Rule building blocks

| Block | Meaning | Example (from the lab) |
|---|---|---|
| **Selection** | Which events match | `action: logon_failure`, `source: [windows, linux]` |
| **Filter / exclusion** | Known good to remove | `parent_process|endswith: ccmexec.exe` |
| **Condition** | How blocks combine | `selection and not filter` |
| **Aggregation** | Count, distinct count, sequence, over a time window | 10 failures per `src_ip` and `user` in 5 minutes |
| **Metadata** | Name, ID, level, ATT&CK tags, owner, false positives, references | `tags: [attack.t1110.001]` |

Good rules are **specific** (few false positives), **robust** (hard to dodge by a small change), and **explainable** (the analyst knows what to check next).

Types of logic:
- **Atomic / signature:** one event looks bad (an encoded PowerShell command).
- **Threshold:** many events (brute force).
- **Behavior / anomaly:** compared to a baseline (rare outbound port).
- **Sequence:** A then B (failure x10, then success).
- **Intel match:** a field matches a list.

### 2.3 Sigma: a vendor-neutral rule format

**Sigma** is an open YAML format for detection rules, described as "what YARA is for files, and Snort is for network traffic, Sigma is for logs". You write a rule once, then convert it to KQL (Sentinel), SPL (Splunk), Elastic and others with a converter (`sigma-cli` / pySigma, with a backend per product).

A real-style Sigma rule:

```yaml
title: Suspicious Encoded PowerShell Command
id: 11111111-2222-4333-8444-555555555555      # use a fresh UUID
status: experimental
description: PowerShell started with an encoded command
author: you
date: 2026/11/10
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        Image|endswith: '\powershell.exe'
    selection_cli:
        CommandLine|contains:
            - ' -enc '
            - ' -EncodedCommand '
    filter_sccm:
        ParentImage|endswith: '\CcmExec.exe'
    condition: selection_img and selection_cli and not filter_sccm
falsepositives:
    - Software deployment tools
level: high
tags:
    - attack.execution
    - attack.t1059.001
```

Things to notice:
- `logsource` says *where* the log lives, not the product-specific table. The converter maps it.
- Field modifiers: `|contains`, `|startswith`, `|endswith`, `|re`, `|all`. A list means OR.
- `condition` is boolean logic over named blocks.
- Newer Sigma specification versions also define *correlation rules* (counts over time, sequences) as separate rule documents. Check the current Sigma spec at the SigmaHQ site.

**The lab's rules are "Sigma-like":** same ideas, simplified, with an `aggregation` block, and they run on the lab's common schema (`process`, `command_line`, `parent_process`) instead of vendor field names. The lab's `ENC` rule:

```yaml
detection:
  selection:
    action: process_create
    process|endswith: powershell.exe
    command_line|contains:
      - ' -enc '
      - ' -encodedcommand '
  filter:
    parent_process|endswith: ccmexec.exe
  condition: selection and not filter
```

Same logic in KQL (Sentinel) and SPL (Splunk), on real tables:

```kusto
// KQL: Microsoft Defender XDR / Sentinel (DeviceProcessEvents table)
DeviceProcessEvents
| where FileName =~ "powershell.exe"
| where ProcessCommandLine contains " -enc " or ProcessCommandLine contains " -encodedcommand "
| where InitiatingProcessFileName !~ "CcmExec.exe"
```

```text
# SPL: Sysmon in Splunk (field names depend on your add-on, check yours)
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
  Image="*\\powershell.exe" (CommandLine="* -enc *" OR CommandLine="* -encodedcommand *")
  NOT ParentImage="*\\CcmExec.exe"
```

### 2.4 Testing detections

A detection with no tests is a guess. For every rule keep at least:

| Test | Purpose | Lab example |
|---|---|---|
| **True positive** | The rule fires on a realistic attack | 12 failed logons in 4 minutes fires brute force |
| **Benign negative** | The rule stays quiet on normal behavior | 3 typos do not fire |
| **Boundary** | Just under and just over the threshold or window | 10 failures slowly over hours do not fire |
| **Filter test** | The exclusion removes only what you intend | SCCM parent is filtered; a lookalike `svc-provisioning-evil` is not |
| **Evasion test** | Small attacker change still detected? | `-EncodedCommand` as well as `-enc` |
| **Regression** | Old bugs stay fixed | Run all tests on each change |

Other ways to test: replay saved logs, simulate the technique with a safe tool (**Atomic Red Team**) in a lab VM, and **purple teaming** (red and blue together). Check detection **coverage** by technique and **quality** by test result.

The lab has tests for every rule. A sample (real output):

```bash
python -m pytest cybersecurity-track/06-siem-sentinel-splunk -k "sccm or filter or spray" -vv
```

```text
test_spray_fires_on_ten_accounts_from_one_ip PASSED [ 14%]
test_spray_ignores_shared_nat_with_three_users PASSED [ 28%]
test_spray_ignores_slow_attempts_outside_the_window PASSED [ 42%]
test_spray_ignores_successful_sign_ins PASSED [ 57%]
test_approved_provisioning_account_is_filtered PASSED [ 71%]
test_filter_is_exact_not_a_prefix PASSED [ 85%]
test_sccm_parent_is_filtered_out PASSED [100%]
7 passed, 39 deselected in 0.14s
```

### 2.5 Detection as code

Treat rules like software:

| Practice | Why |
|---|---|
| Rules in a **git** repository | History: who changed what and why |
| **Pull request review** | A second pair of eyes catches broad rules |
| **Automated tests in CI** (`pytest` here) | A tuning change cannot silently break a detection |
| **Linting** (valid YAML, required fields, ATT&CK tags, `falsepositives` documented) | Consistency. The lab test `test_six_rules_with_unique_ids_and_attack_tags` is an example |
| **CI/CD deploy** | Push rules to Sentinel (ARM/Bicep templates or the Sentinel repositories feature) or Splunk (apps/REST) the same way every time |
| **Environment promotion** | test, then staging, then production |
| **Metrics** | Alerts per rule, true-positive rate, time-to-tune |

### 2.6 Common detection pitfalls

| Pitfall | Example | Fix |
|---|---|---|
| Too broad | Alert on every PowerShell | Add specific conditions (encoded, download cradle, Office parent) |
| Too narrow | Matches only `-enc`, not `-EncodedCommand`, `-e` | Cover variants; test evasion |
| Missing context | No asset or user info | Enrich with watchlists/lookups |
| Time window mistakes | Query runs every hour but looks back 5 minutes | Match schedule to lookback, allow for ingestion delay |
| Case/escape errors | `\` in Windows paths | Test on real events |
| No false-positive plan | The first noisy day, someone disables it | Document known false positives and owners |
| Detecting only IOCs | Hash lists | Add behavior |

### 2.7 From DBA to security

> **From DBA to security**
> - **A detection rule is a monitoring query.** If you have written an Oracle alert such as "tablespace > 90%" or "more than 5 failed logins in `DBA_AUDIT_TRAIL` for one user", you have already written a threshold detection.
> - **Testing and CI = your change management.** You test a DB change on a copy before production. Do the same for rules.
> - **Exclusions = hint or profile exceptions.** They help, but each one hides something. Keep them small, owned and expiring.
> - **Baselines (AWR).** Anomaly detection depends on knowing normal. Build the baseline before you write the anomaly rule.

### 2.8 OT network detection: passive baseline and deviation

Plants (PLCs, HMIs, historians, engineering workstations; see [module 03, section 2.7](../03-security-foundations/05-security-architecture-and-operations.md#27-ics-ot-and-iot-basics)) rarely run EDR, and many controllers fall over under an ordinary scan. So OT detection is mostly **passive network monitoring** plus the plant's own logs, and its alerts end up in the same SIEM you work in.

**How the traffic gets to the sensor.** A switch **SPAN** (mirror) port or a network **TAP** copies traffic to an OT-aware sensor, which decodes industrial protocols (Modbus/TCP 502, S7comm 102, EtherNet/IP 44818, DNP3 20000, OPC UA 4840). Nothing is injected into the plant. In NIST SP 1800-41's lab a SPAN aggregator fed the same mirrored traffic from several plant networks to two different OT monitoring platforms, and both forwarded alerts by syslog to the SIEM. A SPAN port can drop packets when it is oversubscribed; a TAP does not, but needs a cable change. Either way, **check the sensor actually sees each zone** before you trust a "no alerts" day.

**Learn, then detect.** OT traffic is very repetitive: the same HMI polls the same PLC with the same function codes every second, for years. Sensors exploit that: they run in a **learning mode** for a period (1800-41's equipment learned for over 24 hours), then alert on deviations. What they typically flag:

| Deviation | Example | Why it matters | ATT&CK for ICS (starting point, v20) |
|---|---|---|---|
| **New asset** | A laptop nobody registered appears on the cell network | Rogue or transient device; often the start of discovery | T0846 Remote System Discovery; T0864 Transient Cyber Asset |
| **New talker** | The engineering workstation talks to a PLC it never talked to | Lateral movement or misuse of the engineering tool | T0886 Remote Services |
| **Unauthorised protocol** | A database protocol from the historian to the DMZ jump host; RDP straight into level 2 | Breaks the zone and conduit policy | T0869 Standard Application Layer Protocol |
| **New function code** | A pair that only ever **read** registers now **writes** them | A command the process never needed | T1692.001 Unauthorized Message: Command Message; T0836 Modify Parameter |
| **Off-shift write** | A parameter write at 02:14 in a lights-out plant | Exactly 1800-41 scenario C | T1692.001; T0836 |
| **Program change** | Program download, online edit, controller stop or mode change | Logic tampering (TRITON downloaded logic to safety controllers) | T0843 Program Download; T0858 Change Operating Mode |
| **External destination / large transfer** | Historian data leaving through the DMZ | Theft of operational information (scenario B) | T0882 Theft of Operational Information |

> **ID check.** ATT&CK v19 (April 2026) gave the ICS matrix sub-techniques and **revoked T0855 Unauthorized Command Message in favour of T1692.001**. Many OT sensors, Sigma rules and blog posts still print T0855; translate when you map.

**Other OT evidence you can bring into the SIEM:**

- The **historian**: trends of process values and tags. It answers "when did the recipe change?" (scenario C found the change in the historian, not in the SIEM).
- **OT asset-management and change-management tools**: which project was downloaded to which controller, by whom. 1800-41's lessons learned: these logs existed but were not in the SIEM, and the response would have been faster if they had been.
- **Remote-access gateway** session logs and recordings for vendors and engineers.
- **Engineering workstation** Windows logs (logons, USB, program starts) through the normal agent, if the plant allows one.

**Tuning rules for OT alerts.**

- **Baselines can learn the attacker.** If the learning window already contains malicious activity, it becomes "normal". Review what was learned (every write, every program change) before switching to detect mode, and re-learn only after a review. Keep a few **rules that do not depend on the baseline** (writes outside staffed hours, program downloads) so a dirty baseline does not blind you. The lab shows both effects.
- **Every alert needs a plant contact.** An OT alert without the engineer who knows the line is noise to the SOC. Put the owner and the shift contact in the asset record.
- **Correlate with the change calendar.** A program download during an approved maintenance window is expected; the same at 03:00 on a Sunday is an incident.
- **Do not auto-contain.** A SOAR playbook that isolates an engineering workstation with EDR can stop the only way to operate a line. OT responses follow [module 18, lesson 06](../18-incident-forensics-and-regulatory-compliance/06-ot-ics-incident-response-and-recovery.md).

Example SIEM searches over OT sensor alerts forwarded by syslog (field names depend on the sensor and its parser; check yours with `getschema` or the fields sidebar):

```kusto
// KQL: OT sensor alerts arriving through the CEF connector (CommonSecurityLog)
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where DeviceProduct has "OT"            // replace with your sensor's product string
| where Activity has_any ("write", "download", "new asset", "baseline")
| extend Hour = hourofday(TimeGenerated)
| where Hour < 8 or Hour >= 20            // the plant's lights-out hours
| project TimeGenerated, DeviceVendor, Activity, SourceIP, DestinationIP, Message
```

```text
# SPL: the same idea over a syslog index from OT sensors
index=ot_sensors (signature="*write*" OR signature="*download*" OR signature="*baseline*")
| eval hour=tonumber(strftime(_time, "%H"))
| where hour<8 OR hour>=20
| table _time, src, dest, signature, severity
```

**Checking the work.** When a colleague or your AI triage skill reports "no suspicious OT activity", ask: which sensor and which zones were covered in that window, is the sensor still in learning mode, were the plant's change-management logs checked, and was the query limited to "high" severity (writes are often only "medium")?

### 2.9 USB and removable media detection

Removable media is still how files reach many plants (HMI updates, PLC projects, vendor patches), and it is how 1800-41 scenario A started. The same detections help on IT hosts (data theft, malware on sticks). Know three Windows sources and what each needs:

| Source | What it records | Must be turned on? | Notes |
|---|---|---|---|
| **Microsoft-Windows-DriverFrameworks-UserMode/Operational** | Device driver events. Event **2003** is commonly used as "USB device connected" and **2100 / 2102** as "disconnected" (1800-41 used 2003 and 2102) | **Yes: the log is disabled by default.** Enable it in Event Viewer (Properties, *Enable logging*) or by policy, then forward it (e.g. a Splunk `[WinEventLog://Microsoft-Windows-DriverFrameworks-UserMode/Operational]` input or a Sentinel data collection rule) | Microsoft documents these IDs thinly; confirm the IDs and fields on your Windows build before writing rules |
| **Security log 6416** "A new external device was recognized by the System" | Device ID (instance path, often with the serial), device name, class name and GUID, hardware and compatible IDs, location | **Yes:** advanced audit policy **Audit PNP Activity**, Success (Microsoft recommends Success on domain controllers, member servers and workstations) | Microsoft's tip: report 6416 when the subject is **not SYSTEM**. The same subcategory gives 6419-6424 (device disabled/enabled, installation forbidden or allowed by policy: 6423 shows a device-control block) |
| **Defender for Endpoint** `DeviceEvents` | `PnpDeviceConnected`, USB drive mount events, `RemovableStoragePolicyTriggered` (device-control verdicts), `RemovableStorageFileEvent` (file evidence, if configured) | Media audit events are on by default for onboarded devices; **device control** policies must be designed (allow by serial or vendor, read-only, block) | Details sit in `AdditionalFields` (parse with `parse_json`). Advanced hunting keeps up to 300 `RemovableStoragePolicyTriggered` events per device per day; the report can lag by hours. Many OT hosts cannot run the agent |

```kusto
// KQL (Defender XDR advanced hunting, or Sentinel with the Defender connector)
// AdditionalFields keys follow Microsoft's examples; run `| take 10` first and check yours
DeviceEvents
| where ActionType == "PnpDeviceConnected"
| extend af = parse_json(AdditionalFields)
| extend ClassName = tostring(af.ClassName), MediaDeviceId = tostring(af.DeviceId),
         Description = tostring(af.DeviceDescription)
| where ClassName in ("USB", "DiskDrive", "WPD") or MediaDeviceId has "USBSTOR"
| where DeviceName in~ ("ews-01", "hmi-sup-01")          // your OT hosts, from a watchlist
| project Timestamp, DeviceName, InitiatingProcessAccountName, ClassName, MediaDeviceId, Description
```

```kusto
// KQL (Sentinel, SecurityEvent): 6416 not raised by SYSTEM
SecurityEvent
| where EventID == 6416
| where SubjectUserName !endswith "$" and SubjectUserName !~ "SYSTEM"
| project TimeGenerated, Computer, SubjectUserName, EventData
```

```text
# SPL: connects from the DriverFrameworks log (sourcetype as set in your inputs.conf)
index=wineventlog source="*DriverFrameworks-UserMode/Operational" EventCode=2003
| stats count earliest(_time) as first latest(_time) as last by host
```

**Rules worth having** (the lab implements them on synthetic events):

1. **Any storage device on an OT host** that is not an approved, organisation-issued stick.
2. **Approved stick without a recent clean scan** at the media-scanning kiosk (SP 1334 describes procedural, physical and technical controls for portable media in OT: dedicated sticks, scanning stations, logging).
3. **A serial never seen before**, anywhere in the estate.
4. **USB connect followed by an OT project or program transfer** from the same host within minutes: correlate the USB event with the OT change log.
5. **Silent source**: an OT host that sends **no** removable-media telemetry at all. With the DriverFrameworks log off by default, "no USB events" usually means "not logged", not "not used".

**Checking the work.** If an AI summary says "no USB activity on HMI-SUP-01", ask: which source did it query, is that log enabled and forwarded on that host (does the host appear in the table at all?), and does one physical insert appear twice (DriverFrameworks and 6416 a second apart) in its counts?

---

## 3. Hands-on

### 3.1 Repo lab: read, then write a rule

1. Open `lab/rules/password_spray.yml` and `lab/rules/new_admin_member.yml`. Find: selection, filter, condition, aggregation, falsepositives, tags.
2. Write a **new rule**: "Security log cleared" (Windows event 1102 means someone cleared the audit log, ATT&CK T1685.005 *Clear Windows Event Logs*, tactic Defense Impairment). Older rules and blogs tag this T1070.001 under Defense Evasion: ATT&CK v19 (April 2026) revoked that ID, moved it to T1685.005 and split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112).
   - Add the event to `make_sample_data.py` (one 1102 event from `DC-01`, plus nothing for the benign case) and add `1102` to `WIN_ACTIONS` as `log_cleared` in `minisiem.py` (parsing: user from `SubjectUserName`).
   - Create `rules/log_cleared.yml` (`selection: action: log_cleared`, level `high`).
   - Add two tests in `test_minisiem.py`: a true positive, and a benign negative (an ordinary logon).
3. Run the pipeline and the tests:

```bash
python cybersecurity-track/06-siem-sentinel-splunk/lab/make_sample_data.py
python cybersecurity-track/06-siem-sentinel-splunk/lab/demo.py
python -m pytest cybersecurity-track/06-siem-sentinel-splunk
```

Note: `test_sample_data_produces_exactly_the_planted_alerts` will fail until you add your alert to its expected list. That is the regression test doing its job.

4. **Tune on purpose.** In `rare_outbound_port.yml`, remove `8443` from the filter. Run the demo. Which new alert appears? (The benign dev tool at `192.0.2.25`.) Which test fails? (The benign-noise test.) Put it back, or better: add a documented exclusion for that host.

### 3.2 Optional free tools
- **sigma-cli / pySigma** (`pip install sigma-cli`): convert the Sigma rule above to KQL and SPL (install a backend plugin for each target).
- **SigmaHQ rules repository** on GitHub: read 5 real rules; look at `falsepositives` fields.
- **Atomic Red Team** in an isolated Windows VM you own: run a safe test for T1059.001 and check that the rule fires.
- `yamllint` for rule hygiene.

### 3.3 Practice platforms
- **TryHackMe:** SOC Level 2 content on detection and Sigma/YARA (search the catalog for current rooms).
- **HTB Academy:** SOC Analyst path (detection and Sigma-related modules; check the current list).

### 3.4 Repo lab: OT baseline and removable media (sections 2.8 and 2.9)

[`lab/ot_baseline.py`](lab/ot_baseline.py) learns a baseline from two days of SYNTHETIC Modbus/TCP-style and S7-style flows (HMI polling, historian reads, daytime engineering reads), then checks one day with planted deviations. [`lab/removable_media.py`](lab/removable_media.py) normalises DriverFrameworks, 6416 and Defender-style events and applies the five rules from section 2.9. Tests: [`lab/test_ot_baseline.py`](lab/test_ot_baseline.py) (18) and [`lab/test_removable_media.py`](lab/test_removable_media.py) (10).

```bash
python cybersecurity-track/06-siem-sentinel-splunk/lab/ot_baseline.py
python cybersecurity-track/06-siem-sentinel-splunk/lab/removable_media.py
python -m pytest cybersecurity-track/06-siem-sentinel-splunk/lab/test_ot_baseline.py cybersecurity-track/06-siem-sentinel-splunk/lab/test_removable_media.py -p no:cacheprovider
```

Real output of `ot_baseline.py`:

```text
Learned from 200 flows, 2026-12-12T00:00:00 .. 2026-12-13T23:10:00: 6 talker tuples, 7 hosts
Learning-window warnings: none

=== IOC-only (blocklist) on 108 flows ===
  2026-12-15T15:20:00 198.51.100.10 -> 203.0.113.66 https
  (only the last hop to the outside; the PLC changes are invisible)

=== Baseline deviations: 16 findings ===
  medium NEW_FUNCTION       2026-12-15T02:14:00 192.0.2.31 -> 192.0.2.11 s7/write_var: function write_var is new for this pair (learned: ['read_var'])
  high   OFF_SHIFT_WRITE    2026-12-15T02:14:00 192.0.2.31 -> 192.0.2.11 s7/write_var: write by EWS-01 during lights-out hours
  medium NEW_TALKER         2026-12-15T03:02:00 192.0.2.31 -> 192.0.2.12 s7/download_block: this conversation was never seen while learning
  high   PROGRAM_CHANGE     2026-12-15T03:02:00 192.0.2.31 -> 192.0.2.12 s7/download_block: download_block on PLC-ROBOT-01: check the change log
  medium NEW_ASSET          2026-12-15T10:00:00 192.0.2.99 -> 192.0.2.11 modbus/43: 192.0.2.99 is not in the asset inventory
  medium UNAUTHORISED_PROTO 2026-12-15T10:00:00 192.0.2.99 -> 192.0.2.11 modbus/43: modbus is not allowed for unknown -> plc
  medium NEW_TALKER         2026-12-15T10:00:00 192.0.2.99 -> 192.0.2.11 modbus/43: this conversation was never seen while learning
  medium NEW_ASSET          2026-12-15T10:00:02 192.0.2.99 -> 192.0.2.12 modbus/43: 192.0.2.99 is not in the asset inventory
  medium UNAUTHORISED_PROTO 2026-12-15T10:00:02 192.0.2.99 -> 192.0.2.12 modbus/43: modbus is not allowed for unknown -> plc
  medium NEW_TALKER         2026-12-15T10:00:02 192.0.2.99 -> 192.0.2.12 modbus/43: this conversation was never seen while learning
  medium NEW_FUNCTION       2026-12-15T13:00:00 192.0.2.21 -> 192.0.2.11 modbus/16: function 16 is new for this pair (learned: ['3', '6'])
  medium UNAUTHORISED_PROTO 2026-12-15T15:05:00 192.0.2.41 -> 198.51.100.10 postgresql/-: postgresql is not allowed for historian -> jump
  medium NEW_TALKER         2026-12-15T15:05:00 192.0.2.41 -> 198.51.100.10 postgresql/-: this conversation was never seen while learning
  high   EXTERNAL_DEST      2026-12-15T15:20:00 198.51.100.10 -> 203.0.113.66 https/-: OT/DMZ host JUMP-01 sent traffic outside the plant
  medium NEW_TALKER         2026-12-15T15:20:00 198.51.100.10 -> 203.0.113.66 https/-: this conversation was never seen while learning
  high   LARGE_TRANSFER     2026-12-15T16:10:00 192.0.2.41 -> 198.51.100.20 https/-: 5000000 bytes vs learned max 50000

By kind: {'EXTERNAL_DEST': 1, 'LARGE_TRANSFER': 1, 'NEW_ASSET': 2, 'NEW_FUNCTION': 2, 'NEW_TALKER': 5, 'OFF_SHIFT_WRITE': 1, 'PROGRAM_CHANGE': 1, 'UNAUTHORISED_PROTO': 3}

=== Learning while the attacker is already active ===
  WARN 1 off-shift controller write(s) were learned as normal: review them before trusting the baseline
  WARN 1 program-change operation(s) inside the learning window: confirm each against the change log
  engineering-workstation findings, clean baseline: ['NEW_FUNCTION', 'NEW_TALKER', 'OFF_SHIFT_WRITE', 'PROGRAM_CHANGE']
  engineering-workstation findings, dirty baseline: ['OFF_SHIFT_WRITE', 'PROGRAM_CHANGE']
  (baseline-only checks vanish; rule checks that do not depend on 'normal' survive)
```

Real output of `removable_media.py`:

```text
count_only (dashboard): {'EWS-01': 2, 'EWS-02': 2, 'FIN-LT-07': 1}
after collapsing duplicate sources: {'EWS-01': 1, 'EWS-02': 2, 'FIN-LT-07': 1}

Checked rules:
  FIRST_SEEN_SERIAL  EWS-01     2026-12-14T02:31:00 serial SN-UNKNOWN-77 never seen before
  USB_ON_OT_HOST     EWS-01     2026-12-14T02:31:00 unapproved device SN-UNKNOWN-77 on an OT host
  USB_THEN_CHANGE    EWS-01     2026-12-14T02:40:00 HMI project transfer to HMI-SUP-01 9 min after USB SN-UNKNOWN-77
  NOT_SCANNED        EWS-02     2026-12-14T11:00:00 approved SN-KIOSK-002 but no clean kiosk scan in the last 24 h
  NON_SYSTEM_6416    FIN-LT-07  2026-12-14T12:00:00 6416 subject is alice, not SYSTEM
  SILENT_SOURCE      HMI-SUP-01 -                   no removable-media telemetry: check the log is enabled and forwarded
```

How to read it:

1. **The IOC list sees one hop.** The blocklist catches only the jump host's connection to a known-bad address. The off-shift write, the program download and the rogue laptop all use plant addresses, so only behaviour (the baseline and the rules) finds them.
2. **One planted event, several findings.** The 02:14 write is both a new function for that pair and an off-shift write. In a real SOC that is one alert with two reasons; group by flow before you count alerts.
3. **The dirty baseline.** When the attacker's traffic was already present during learning, `NEW_FUNCTION` and `NEW_TALKER` disappear for the engineering workstation. The two rules that do not depend on "normal" still fire, and `learning_quality` warns that writes and program changes were learned. That is why you review a baseline before trusting it.
4. **The USB dashboard double counts.** One insert on EWS-01 appears in two sources a second apart. `collapse` keeps one. The silent HMI is not "clean"; it has no telemetry.

**By hand (no lab).** Take one week of OT sensor alerts (or the lab's printed findings) and, for each, write: the asset owner to call, whether it fell in a change window, and the one ATT&CK for ICS technique you would map it to. Then pick three Windows hosts and check, in Event Viewer, whether `DriverFrameworks-UserMode/Operational` is enabled and whether `auditpol /get /subcategory:"Plug and Play Events"` shows Success.

**Break it yourself.** (a) In `ot_baseline.py` set `STAFFED = (0, 24)`: which finding disappears, and which rule would you now rely on? (b) In `make_learning_flows`, give the HMI a daily FC 16 write and re-run: the 13:00 `NEW_FUNCTION` goes away. Is that tuning or blindness? (c) In `removable_media.sample()`, add `"SN-UNKNOWN-77"` to `approved`: which findings remain, and why does `NOT_SCANNED` now fire?

---

## 4. Real-world scenarios

**Scenario 1: The noisy rule.** *What happened:* a "new local admin" rule creates 120 alerts/day. *Investigate:* group by the actor: 90% are the software-deployment service account. *Do:* filter that account **and** require it to come from the deployment server, review monthly, add a test for the filter and for a different account (still alerts).

**Scenario 2: The bypassed rule.** *What happened:* a pentester used `-e` instead of `-enc` and was not detected. *Do:* extend variants, test evasion, move to a behavior rule (Office parent, long Base64 string, download cradle).

**Scenario 3: The rule that never fired.** *What happened:* 6 months, zero alerts, nobody noticed. *Investigate:* the field was `CommandLine` in one table and `ProcessCommandLine` in another; the parser changed. *Do:* test against real recent data, alert on "rule returns no results AND data volume is zero".

**Scenario 4: Wrong parts every morning.** *What happened:* a plant's conveyor makes the wrong product overnight three days running; operators are blamed. The OT sensor only alerts on **new connections**, and the engineering workstation has always been allowed to talk to that PLC. *Investigate:* trend the recipe tag in the historian (it changes at 02:00-03:00), then look for **writes** from the engineering workstation in lights-out hours. *Do:* add an off-shift write rule and a program-change rule that do not depend on the baseline, forward the OT change-management log to the SIEM, and hand the incident to the plant's OT response ([module 18, lesson 06](../18-incident-forensics-and-regulatory-compliance/06-ot-ics-incident-response-and-recovery.md)).

**Scenario 5: "No USB activity."** *What happened:* after an HMI infection, the AI triage skill reports no USB events on the engineering laptop. *Investigate:* the laptop appears nowhere in the DriverFrameworks data: the log was never enabled, and Audit PNP Activity is off. *Do:* record "not logged", not "not used"; check the Defender device events if the agent is present, the OT asset-management log for the HMI project transfer, and the laptop itself (forensic image, `setupapi.dev.log`, USB registry keys) for the insert history. Then enable the sources on every OT host and add the silent-source check.

---

## 5. Common mistakes

- Writing the rule before checking the data.
- Testing only the true positive.
- Using exact matches for things attackers can change (file names, hashes).
- Broad exclusions ("ignore all of IT").
- Pushing straight to production with high severity.
- No owner, no review date.
- Copying a public rule without understanding it.

---

## 6. Interview questions

<details><summary><b>Q1. How do you build a detection from scratch?</b></summary>
Pick a threat (ATT&CK technique), confirm the data and fields exist, write simple specific logic, test with true-positive and benign cases, review, deploy at low severity, monitor and tune.
</details>

<details><summary><b>Q2. What is Sigma and why use it?</b></summary>
An open YAML format for log detections. Write once and convert to many SIEM languages, which supports sharing and vendor independence.
</details>

<details><summary><b>Q3. What is detection as code?</b></summary>
Managing rules in version control with review, automated tests and CI/CD deployment, like software.
</details>

<details><summary><b>Q4. Brute force vs password spray: how do the detections differ?</b></summary>
Brute force: many failures for one account from one source. Spray: few attempts per account across many accounts from one source, so count distinct users per source.
</details>

<details><summary><b>Q5. What tests do you write for a rule?</b></summary>
True positive, benign negative, boundary (threshold and window), filter, evasion variants, and regression tests in CI.
</details>

<details><summary><b>Q6. How do you reduce false positives without losing detections?</b></summary>
Analyze samples, add scoped and reviewed exclusions, tighten logic or add context (asset lists), re-run true-positive tests. Avoid removing the rule or very broad exclusions.
</details>

<details><summary><b>Q7. IOC-based vs behavior-based detection?</b></summary>
IOC rules match known artifacts and are cheap but short-lived. Behavior rules match attacker actions and last longer but need tuning.
</details>

<details><summary><b>Q8. Why do some rules never fire in production?</b></summary>
Data not arriving, fields not parsed, wrong time window or schedule, ingestion delay, wrong field name or case, or a broad exclusion.
</details>

<details><summary><b>Q9. How do you measure detection quality?</b></summary>
Precision (true positive share of alerts), alert volume, coverage of important ATT&CK techniques with *tested* rules, time-to-triage, and tuning time.
</details>

<details><summary><b>Q10. Scenario: you must detect impossible travel in Sentinel and Splunk. How?</b></summary>
Take successful sign-ins, sort by user and time, compare each event's country with the previous one, and alert when countries differ within a time limit (for example 60 minutes). Exclude known VPN egress IPs. In KQL use `prev()`; in SPL use `streamstats`.
</details>

<details><summary><b>Q11. What is purple teaming?</b></summary>
Red (attackers) and blue (defenders) work together: run a technique, see if it is detected, then improve the detection immediately.
</details>

<details><summary><b>Q12. How do you monitor an OT network without disrupting it?</b></summary>
Passively: a SPAN port or TAP copies traffic to an OT-aware sensor that decodes industrial protocols; nothing is injected and controllers are not scanned. The sensor learns a baseline, then alerts on new assets, new talkers, unauthorised protocols, new function codes (reads becoming writes), off-shift writes, program downloads and data leaving the plant. Alerts go to the SIEM with the plant contact attached.
</details>

<details><summary><b>Q13. What is the risk of baseline (learning-mode) detection?</b></summary>
If the attacker is already active while the sensor learns, their traffic becomes normal. Learning windows that are too short make rare legitimate jobs look anomalous. Review what was learned (especially writes and program changes), and keep rules that do not depend on the baseline, such as writes in lights-out hours.
</details>

<details><summary><b>Q14. Which Windows logs show a USB storage device being connected?</b></summary>
The DriverFrameworks-UserMode/Operational log (disabled by default; 2003 is commonly used for connect, 2100/2102 for disconnect), Security event 6416 when Audit PNP Activity is enabled, and Defender for Endpoint DeviceEvents such as PnpDeviceConnected and RemovableStoragePolicyTriggered. The host's own setupapi log and registry keep history for forensics.
</details>

<details><summary><b>Q15. A report says "no USB activity on the HMI". What do you check?</b></summary>
Whether the queried source is enabled and forwarded on that host (does the host appear in the table at all), whether the right source was queried, the time window, and whether the OT change log shows a project transfer. No telemetry is a coverage gap, not evidence of absence.
</details>

<details><summary><b>Q16. Which ATT&CK for ICS technique fits "an engineering workstation wrote a new value to a PLC at 02:00"?</b></summary>
T1692.001 Unauthorized Message: Command Message (it replaced T0855 Unauthorized Command Message in ATT&CK v19), with T0836 Modify Parameter for the effect and possibly T0886 Remote Services or T0859 Valid Accounts for how the attacker got onto the workstation.
</details>

---

## 7. Checklist

- [ ] I can explain selection, filter, condition and aggregation.
- [ ] I can read and write a basic Sigma rule.
- [ ] I added a new rule with a true-positive test and a benign negative test.
- [ ] I broke a rule on purpose and a test caught it.
- [ ] I know how detection-as-code fits into CI/CD.
- [ ] I can explain passive OT monitoring (SPAN/TAP, learning mode, deviations) and why baselines can learn the attacker.
- [ ] I can name three Windows sources for USB events, what each needs turned on, and the silent-source trap.
- [ ] I ran `ot_baseline.py` and `removable_media.py` and did one "break it" task.

## 8. References

- SigmaHQ (rules and specification): https://github.com/SigmaHQ/sigma and https://sigmahq.io
- pySigma and sigma-cli documentation.
- MITRE ATT&CK data sources and detections: https://attack.mitre.org
- Palantir, "Alerting and Detection Strategy Framework" (blog, search by title).
- Microsoft Learn, "Create custom analytics rules to detect threats" (Sentinel).
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
- NIST SP 1800-41, *Responding to and Recovering from a Cyber Attack: Cybersecurity for the Manufacturing Sector* (final, December 2026; Appendix C shows USB logging and OT detection set-up): https://csrc.nist.gov/pubs/sp/1800/41/final
- NIST SP 1334, *Reducing the Cybersecurity Risks of Portable Storage Media in OT Environments* (September 2025): https://csrc.nist.gov/pubs/sp/1334/final
- NIST SP 800-82 Rev. 3, *Guide to Operational Technology (OT) Security*: https://csrc.nist.gov/pubs/sp/800/82/r3/final
- MITRE ATT&CK for ICS techniques: https://attack.mitre.org/techniques/ics/
- Microsoft Learn, event 6416 and Audit PNP Activity: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-6416 and https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-pnp-activity
- Microsoft Learn, device control events in Defender for Endpoint: https://learn.microsoft.com/en-us/defender-endpoint/device-control-report
