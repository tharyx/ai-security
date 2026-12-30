# 05 · Security architecture and operations basics

> **Module:** 03 Security Foundations · **Week:** 7 · **Time:** ~7 hours
> **You will:** explain segmentation, hardening, logging, backups, BC/DR and the basic incident response cycle, and recognize which one fits a given situation; then go further for Security+ SY0-801: the technical implications of change (2.8), architecture models such as serverless, microservices, air-gapped and embedded (2.9), device placement and fail-open vs fail-closed with a lab (2.10), and SCAP (2.11).
> **Certification:** Security+ SY0-701/801 domains 3 and 4 (security architecture, security operations) · ISC2 CC domains 2, 4 and 5

---

## 1. Why it matters in a SOC / cloud-security job

This lesson is the daily work. The SOC runs on logs, responds to incidents, and depends on good architecture and tested backups.

- Ransomware crews attack backups first. A backup that was never tested, or that sits on the same network, is not a backup.
- Flat networks let one infected laptop reach every server.
- No logs means no investigation. "We do not know what happened" is the worst incident report.
- Unhardened default configurations (open storage, default passwords) are the root cause of many cloud exposures.

---

## 2. Understand it

![Defense in depth and the incident response cycle](../../images/cyb-03-defense-and-ir.svg)

### 2.1 Segmentation and secure network design

Split the network into zones so a problem stays in one place.

| Idea | Meaning |
|---|---|
| VLAN / subnet | Logical network groups |
| DMZ | Zone for public-facing servers, separated from the internal network |
| Firewall (stateful, next-gen, WAF) | Allows or blocks by rule. A WAF understands web traffic. |
| Micro-segmentation | Rules per workload, common in cloud (security groups, NSGs) |
| Jump host / bastion | The only controlled way to reach admin ports |
| VPN / ZTNA | Remote access, ZTNA gives per-app access, not whole-network access |
| IDS / IPS | Detects / blocks suspicious traffic |
| Air gap | No network connection at all (rare, for high-security or offline backup) |

Basic rule: **deny by default, allow only what is needed, log the denies.**

Network details are in `../02-networking/`.

### 2.2 Hardening

Make a system harder to attack by removing what is not needed.

- Remove or disable unused services, ports, accounts and software.
- Change default passwords. Apply a **secure baseline** (CIS Benchmarks, vendor guides).
- Patch regularly, with a test-then-deploy process.
- Turn on disk encryption, host firewall, EDR and logging.
- Restrict admin rights. Use configuration management to keep it consistent, and detect **drift** (when a system moves away from its baseline).

### 2.3 Logging and monitoring

| Log source | Typical question it answers |
|---|---|
| Operating system (Windows Event Log, Linux auth log) | Who logged in? What ran? |
| Firewall / proxy / DNS | Where did traffic go? |
| Identity provider | Sign-in, MFA, role changes |
| Cloud audit log (control plane) | Who created or changed a resource? |
| Application and database audit | What data was accessed or changed? |
| EDR | What processes ran on endpoints? |

Good logging rules: **synchronize time (NTP)**, send logs off the host to a central place (SIEM) so an attacker cannot erase them, protect them from change, keep them long enough (legal and investigation needs), and know which events matter. A **SIEM** collects, normalizes and correlates logs and raises alerts. A baseline of "normal" lets you spot "odd".

### 2.4 Backups (and the 3-2-1 idea)

| Rule | Meaning |
|---|---|
| 3 copies | Production plus two backups |
| 2 media types | For example disk and tape or cloud object storage |
| 1 offsite | Different location, ideally offline or immutable (cannot be changed or deleted for a time) |

Also: encrypt backups, separate backup credentials from the domain, **test restores** and measure restore time.

### 2.5 BC and DR

- **BCP (business continuity plan):** keep the *business* running during a disruption.
- **DRP (disaster recovery plan):** restore *IT systems* after a disaster.
- **BIA (business impact analysis):** which processes matter most, and what does downtime cost?
- **RTO:** how fast we must be back. **RPO:** how much data loss is acceptable.
- Sites: hot (ready now), warm (partly ready), cold (empty space).
- Test with a tabletop exercise (talk through it), a walkthrough, a simulation, and a full failover.

More on BIA and RTO/RPO in module 04, lesson 04.

### 2.6 Incident response overview

Lifecycle: **Prepare → Detect and analyze → Contain → Eradicate and recover → Lessons learned.** NIST SP 800-61 Rev. 3 (April 2025) now ties incident response into the CSF 2.0 functions, so it is part of normal risk management, not a separate silo.

| Step | What you do | Example |
|---|---|---|
| Prepare | Plans, contacts, tools, training, logging | A written playbook for ransomware |
| Detect and analyze | Confirm it is real, find scope, set severity | Alert says 30 files renamed in 1 minute |
| Contain | Stop spread, keep evidence | Isolate the host with EDR |
| Eradicate and recover | Remove cause, restore, monitor | Rebuild from clean image, restore backup |
| Lessons learned | Review, fix the root cause | Blameless review within 1–2 weeks |

Evidence handling: record who, what, when. Keep a chain of custody for anything legal might need. Take memory and disk images before you wipe. Communication: use a separate channel if the main one may be compromised.

SOC detail is in module 05.

> **From DBA to security**
> - **RMAN backup, validate and restore tests, Data Guard** = backup and DR. A DBA who has done a full restore under pressure already knows RTO and RPO. Say that in interviews.
> - **Hardening an Oracle database** (CIS Benchmark for Oracle, remove sample schemas, lock default accounts, secure the listener) is the same hardening idea.
> - **Unified Audit and alert log** = the log sources. **AWR/ASH baselines** = a "normal" baseline, which is how anomaly detection works.
> - **Change control for patching (PSU/RU)** = patch management process.
> - **Standby on another site** = a warm or hot site.

### 2.7 ICS, OT and IoT basics

**Operational technology (OT)** is hardware and software that monitors or controls physical things: pumps, valves, turbines, conveyor belts, building air conditioning, lifts, door locks. **ICS** (industrial control systems) is the part of OT that runs industrial processes. The ISC2 CC 2026 outline (objective 4.1, embedded systems) and Network+ N10-009 (objective 4.1, segmentation for IoT, IIoT, SCADA, ICS and OT) both expect the basics.

| Component | What it does | IT comparison |
|---|---|---|
| **PLC** (programmable logic controller) | A rugged small computer that reads sensors and drives actuators in a loop, many times a second | A stored procedure that never stops running |
| **RTU** (remote terminal unit) | Like a PLC at a remote site (a pipeline station), often over radio or cellular | A remote agent |
| **HMI** (human-machine interface) | The operator screen showing the process and accepting commands | An admin console |
| **SCADA** | Supervisory control and data acquisition across a wide area (power grid, water network) | Central monitoring for many sites |
| **DCS** (distributed control system) | Control inside one plant (a refinery) | |
| **Historian** | Time-series database of process values | A reporting database, often the bridge to IT |
| **Engineering workstation** | Where PLC logic is written and pushed | The DBA's laptop with `SYSDBA`: the crown jewel |
| **SIS** (safety instrumented system) | Independent controller that shuts the process down safely | The last line of defence for people |

**Safety and availability come first.** In IT, a leak of data is the worst case; in OT, a wrong valve position can injure people or damage the environment. So the order is often described as safety, then availability and integrity, then confidentiality. Consequences:

- **You cannot just patch or reboot.** Plants run for months between maintenance windows; some controllers run vendor-certified software that a patch would void. Use compensating controls (segmentation, allow-lists, monitoring) and patch in planned outages.
- **Active scanning can break things.** Some older PLCs crash under an ordinary port scan. Start with **passive** asset discovery (watching traffic from a SPAN port or tap) and agree any active test with the plant engineers.
- **Old protocols have no security.** Modbus/TCP (port 502), DNP3 (20000), EtherNet/IP (44818), BACnet/IP (UDP 47808) and Siemens S7comm (102) usually have no authentication: anyone who can reach the device can send a command. OPC UA (4840) has security modes; check they are turned on.
- **Incident response is different.** Isolating a host may stop production or a safety function. OT playbooks are written with the operations team and the SIS in mind.

**The Purdue model** (from the Purdue Enterprise Reference Architecture, used in ISA-95 and IEC 62443 discussions) is the usual way to draw an OT network in levels:

| Level | Contents |
|---|---|
| 5 | Enterprise network, internet, cloud |
| 4 | Business systems: ERP, email, file servers |
| 3.5 | **IT/OT DMZ**: jump hosts, patch servers, historian replicas, file transfer. No direct traffic crosses from level 4 to level 3 |
| 3 | Site operations: historians, plant-wide management, OT domain services |
| 2 | Area supervisory control: HMIs, SCADA servers, engineering workstations |
| 1 | Basic control: PLCs, RTUs, safety controllers |
| 0 | The physical process: sensors, motors, valves |

Rules of thumb: every connection between levels 4 and 3 terminates in the DMZ; remote vendor access goes through a jump host with MFA and session recording, turned on only when needed; one-way gateways (data diodes) can send historian data out without allowing anything in; and IEC 62443 calls the segments **zones** and the controlled paths between them **conduits**. Cloud-connected OT (IIoT, remote monitoring) breaks the strict levels, so it needs the same thinking: which zone, which conduit, who can send a command.

**IoT** (cameras, smart TVs, badge readers, sensors, printers) shares many OT problems in an office or home:

| Risk | Example | Control |
|---|---|---|
| Default or hard-coded passwords | The Mirai botnet (2016) took over cameras and routers by logging in with factory credentials | Change on install; buy devices without shared defaults; NAC |
| No or slow updates | A camera model whose vendor stopped publishing firmware | Inventory with EOL dates; replace; segment the rest |
| Flat placement | A smart TV on the staff VLAN can scan servers | Separate IoT VLAN/SSID, internet-only or to its controller only |
| Cloud dependence | The device talks to a vendor cloud you do not control | Review the vendor's security; restrict egress to known endpoints |
| Weak local services | Telnet, UPnP, unencrypted web admin | Disable; block UPnP at the edge |
| Privacy | Microphones and cameras in meeting rooms | Data handling rules; physical covers; procurement checks |

**For a SOC analyst:** OT and IoT devices rarely run EDR, so network monitoring (flow data, an OT-aware IDS, DNS logs) is your main evidence. An IoT device talking to a new country, or any IT host talking Modbus to a PLC, is worth an alert. NIST SP 800-82 Rev. 3 (*Guide to Operational Technology Security*, September 2023) is the main free reference; NIST opened a draft Rev. 4 for comment in 2026, so check for the current version. Network segmentation basics are in [Networking lesson 05](../02-networking/05-routing-switching-vlans.md#24-network-access-control-and-segmentation-ideas).

### 2.8 Change management: the technical side

Security+ SY0-801 objective 1.2 covers the change process (approval, owners, impact analysis, testing, a backout plan, the maintenance window) **and** the technical implications of a change. The process side, with change types and the CAB, is in [vulnerability management lesson 04](../08-vulnerability-management/04-remediation-operations-and-db-patching.md#25-working-with-change-management). This section is the technical side: what a change does to the systems and to the security tools, and why the SOC must know about it.

| Technical implication | What goes wrong if nobody thinks about it | What the SOC sees | Control |
|---|---|---|---|
| **Allow lists and deny lists** | A new version of an app has a new hash or publisher, so application allowlisting blocks it; a SaaS moves to new IP ranges, so the egress allow list breaks it; a new admin tool is on the EDR deny list | Blocked-execution alerts right after the change window; users report "the app will not start" | Update the lists as a step **in** the change ticket, tested in staging first |
| **Restricted activities** | The engineer "also fixes" something not in the ticket. Out-of-scope work is an unauthorised change, however well meant | Config changes on hosts not named in the ticket, or outside the window | Ticket lists the exact hosts and actions; compare change logs against the ticket afterwards |
| **Downtime** | Security tools go down with the service: an EDR agent removed for the install and never put back, logging stopped during the outage | A gap in a host's telemetry; heartbeat or agent-health alerts | Plan the downtime, tell the SOC, add "re-enable and verify security agents" to the checklist |
| **Service restart** | A restart can load a different config from disk (the hardened setting was only in memory), drop sessions, or re-enable a default | Windows System log 7036 (service changed state) and 7045 (new service installed); Security log 4697 (service installed) | Make the hardened config persistent; validate after restart |
| **Application restart** | Cached credentials, feature flags or WAF exceptions reset; a cluster node returns with an old version | Error spikes, a node with a different version or certificate | Post-change validation, health checks, version check across nodes |
| **Legacy applications** | An old app depends on TLS 1.0, a shared password or a fixed IP; a "simple" change breaks it, so people stop changing anything near it | Weak-protocol alerts, accounts that never rotate | Record the dependency and an exception with an owner; isolate the app; plan its replacement |
| **Dependencies** | A firewall rule change breaks the nightly backup job; a library upgrade breaks an agent; a certificate renewal breaks a pinned client | Failed jobs hours later, far from the change itself | Map upstream and downstream dependencies (CMDB, the BIA list) before the change |
| **Documentation** | Diagrams, runbooks and the asset inventory describe the old state, so the next incident starts from wrong facts | Investigators chase hosts or rules that no longer exist | "Update documentation" is a closing step of every change |
| **Version control** | Nobody can say what the config was before the change, or roll back cleanly | Drift between the approved and the running config | Keep configs and IaC in git: pull requests, reviews, tags, a diff between approved and running state |

**For a SOC analyst:** correlate alerts with the change calendar before you escalate (a reboot storm at 02:00 inside an approved window is not an attack), but **check the ticket really exists and covers that host**. Attackers abuse change windows the same way: they act during maintenance because noise is expected, they use a fake "planned maintenance" story in phishing or help-desk calls, and they disable security tools "for the upgrade". A change with no ticket is a finding, even when it turns out to be innocent.

### 2.9 Architecture models and what each changes for security

Security+ SY0-801 objective 3.1 asks how the choice of architecture changes security. Each model moves the attack surface, the owner of each control, and where your logs come from.

| Model | What it is | Main security implications | Where the SOC's evidence comes from |
|---|---|---|---|
| **On-premises** | You own the hardware, the building and every layer | Full control and full responsibility, including physical security and patching | Your own logs, EDR, network sensors |
| **Cloud** | Rented compute, storage and services ([cloud lesson 01](../10-cloud-security/01-cloud-security-fundamentals.md#21-shared-responsibility)) | Shared responsibility; identity and configuration are the new perimeter | Control-plane audit logs, the provider's detection services |
| **Hybrid** | Both, joined by VPN, private links and identity sync | The join is the weak point: directory sync accounts, VPN gateways, flat routes between sites | Both sets of logs, which must line up in time and identity |
| **Infrastructure as code (IaC)** | Infrastructure defined in files and applied by a pipeline ([IaC scanning](../10-cloud-security/05-cspm-cnapp-iac-scanning.md#23-iac-scanning-shift-left)) | One template mistake is copied everywhere; the pipeline's credentials can change everything | Pipeline logs, plan output, drift reports |
| **Virtualisation** | Many virtual machines on one hypervisor ([VMs](../01-it-fundamentals/04-virtualization-containers-cloud-basics.md#21-virtual-machines)) | Hypervisor and management console are crown jewels; VM escape is rare but severe; snapshots hold copies of data | Hypervisor and console audit logs |
| **Containers** | Apps packaged with their libraries, sharing the host kernel ([containers](../01-it-fundamentals/04-virtualization-containers-cloud-basics.md#22-containers)) | Image vulnerabilities, privileged containers, a shared kernel, secrets baked into images | Orchestrator audit logs, runtime sensors, image scan results |
| **Serverless** | Functions that run on demand; the provider runs the servers | No OS for you to patch, but over-privileged function roles, injection through event data (a file name, a queue message), secrets in environment variables | Provider logs only: functions live for seconds, so there is no host to image |
| **Microservices** | An application split into many small services that call each other over APIs | Many more internal (east-west) connections; each service needs its own identity and authorisation; one weak service can be a way in | API gateway and service-mesh logs, joined by a correlation ID per request |
| **Network infrastructure** | Physical isolation (air gap), logical segmentation (VLANs, security groups), software-defined networking | Segmentation limits the blast radius; SDN controllers become high-value targets ([SDN planes](../02-networking/11-modern-networks-sdn-sdwan-qos-and-ipv6.md#21-planes-and-software-defined-networking-sdn)) | Firewall and flow logs, controller audit logs |
| **Centralised vs decentralised** | One central system vs many independent ones | Central: easier to monitor and patch, but a single point of failure and a single prize. Decentralised: resilient, but harder to see and keep consistent | Central: one log source. Decentralised: many, often with gaps |
| **ICS, SCADA, OT and IoT** | Systems that control physical processes, plus smart devices ([section 2.7](#27-ics-ot-and-iot-basics)) | Safety first; slow or no patching; protocols without authentication | Network monitoring, because agents rarely run there |
| **Embedded systems and RTOS** | Firmware inside a device; a real-time operating system that must respond within a fixed time (a car brake controller, a medical pump) | Little CPU and memory for encryption or agents, long service life, updates that must be signed and safe to apply | Usually none on the device: gateway and network logs |

**Air-gapped networks.** An air gap means no network path at all between the protected network and anything else. It protects classified systems, some OT and offline backups. Air gaps are usually crossed by people and media, not by the network: an infected USB drive (the public analyses of Stuxnet describe this route), a maintenance laptop that is also used on the office network, a "temporary" wireless bridge or a second network card, or a compromised update file. Controls: a media-scanning kiosk and a written transfer procedure, one-way data diodes where data must leave, disabled wireless and USB storage on the inside, and a local log collector inside the gap. Patching is slower, so hardening and allow-listing matter more.

**Microservices.** The old model had one perimeter around one application. With microservices every service is reachable by the others, so: authenticate service-to-service calls (mutual TLS, often from a service mesh), give each service its own identity and least privilege, put an API gateway at the edge for authentication and rate limits, and log a **correlation ID** on every call, or you will never rebuild one request across thirty services.

**The considerations** the objective lists are the trade-offs behind every choice:

| Consideration | The question to ask |
|---|---|
| Availability and resilience | What fails, and does the rest keep working? |
| Cost | Who pays for redundancy, licences and the people to run it? |
| Responsiveness and scalability | Can it grow with demand and stay fast? |
| Ease of deployment and of recovery | How fast can we rebuild it from nothing? |
| Risk transference | What risk moves to a provider or insurer, and what stays with us? |
| Patch availability and inability to patch | Will the vendor ship fixes, and can we apply them? (OT, embedded, legacy) |
| Power and compute | Can a small device afford encryption, logging or an agent? |

### 2.10 Placing controls: zones, attack surface, inline vs tap, fail-open vs fail-closed

Security+ SY0-801 objective 3.2 is about deciding **where** each security device goes and **how it behaves when it breaks**.

**Security zones.** Group systems by trust level and control every path between groups: untrusted (internet), the screened subnet or DMZ (public-facing servers), internal (staff and servers), restricted (databases with Restricted data, PAM vaults), management (out-of-band interfaces, hypervisor consoles) and OT. Traffic between zones goes through a control point with a rule and a log. Cloud uses the same idea with subnets, security groups and separate accounts. Zero trust architecture and SSE replace "trusted inside" with a decision per request ([networking lesson 11, ZTA and SASE/SSE](../02-networking/11-modern-networks-sdn-sdwan-qos-and-ipv6.md#24-zero-trust-architecture-and-sasesse)), and admin access belongs on a separate management path ([in-band vs out-of-band](../02-networking/11-modern-networks-sdn-sdwan-qos-and-ipv6.md#218-in-band-vs-out-of-band-management)).

**Attack surface** is every place an attacker can reach and send input: open ports, login pages, APIs, VPN gateways, email, people, suppliers' connections. Reduce it (close ports, remove services, put admin interfaces on the management zone only) and measure it (an external attack-surface scan finds what you forgot).

**Where devices go.** Firewalls sit at zone boundaries. A WAF sits directly in front of the web application. An IPS sits inline behind the edge firewall, where traffic is already filtered. Sensors (IDS, NetFlow, packet capture) sit where traffic converges, such as the core switch or the internet edge. Jump servers sit in the management zone. Put a device where it can see the traffic it is meant to judge, including after TLS is decrypted if it must read content.

**Active vs passive, inline vs tap.** An **active** control changes traffic (blocks, resets, quarantines); a **passive** one only watches and reports. An **inline** device sits in the path: it can block, it adds latency, and when it fails the traffic is affected. A device on a **tap** or **SPAN** (mirror) port receives a copy: it cannot affect production traffic, it cannot reliably block, and a SPAN port can drop packets under load (a hardware tap does not). The IDS vs IPS table in [networking lesson 06](../02-networking/06-firewalls-nat-vpn-proxies-ids-ips.md#25-ids-and-ips) shows the same split.

**Failure modes.** Every inline control must have a decided behaviour when it fails:

| Mode | Behaviour on failure | Good for | Risk |
|---|---|---|---|
| **Fail-open** | Traffic passes without inspection | Services where an outage is worse than a short gap in inspection, such as a web proxy for Internal browsing | Attackers who can crash or overload the device get through: a denial-of-service against the IPS becomes a bypass |
| **Fail-closed** | Traffic stops | Paths to Confidential or Restricted data | The control's outage becomes a service outage, so it needs an HA pair |
| **Fail-safe** (physical) | A door unlocks on power loss | Escape routes: people must be able to leave | The building is open during a power cut, so guard it another way |
| **Fail-secure** (physical) | A door stays locked on power loss | Server rooms and safes that are not escape routes | Must never be used on an escape route |

The AI version of the same decision is in [the guarded SOC agent lesson](../15-ai-for-security-operations/07-building-a-guarded-soc-agent.md#23-the-guard-features-why-each-exists-and-its-test): a guard that cannot decide must refuse (fail-closed). NAC that lets everyone in when RADIUS is down is the classic fail-open mistake ([802.1X](07-defense-in-depth-and-control-testing.md#273-network-access-control-8021x)).

The lab [`lab/fail_modes.py`](lab/fail_modes.py) audits a fake device list. Real output:

```text
ID   device                 place   fail    healthy+attack       | failed+attack
D01  IPS                    inline  closed  blocked              | dropped (outage)
D02  IDS sensor             tap     open    passes, alert raised | passes, unseen (visibility lost)
D03  WAF                    inline  open    blocked              | passes, UNINSPECTED
D04  web proxy              inline  open    blocked              | passes, UNINSPECTED
D05  fire-exit door lock    inline  closed  blocked              | dropped (outage)
D06  server-room door lock  inline  closed  blocked              | dropped (outage)
D07  email gateway          inline  closed  blocked              | dropped (outage)
D08  NAC (802.1X)           inline  open    blocked              | passes, UNINSPECTED
D09  NetFlow collector      tap     open    passes, alert raised | passes, unseen (visibility lost)

9 devices audited, 5 findings
  D02  FM-01  IDS sensor: on a tap it sees a copy of the traffic; it can alert, not block
  D03  FM-02  WAF: fails open in front of Restricted data with no compensating control
  D03  FM-03  WAF: fails open silently: no alert when traffic bypasses inspection
  D05  FM-04  fire-exit door lock: escape-route door locks on power loss; it must fail safe (unlock)
  D07  FM-05  email gateway: single inline device that fails closed: its outage is a service outage
```

What to notice: D04 and D08 also fail open but pass, because the proxy only protects Internal browsing and raises a bypass alert, and the NAC has a compensating control (its fallback VLAN reaches only the remediation server). **For a SOC analyst:** a "device in bypass mode", "sensor not reporting" or "agent stopped" event is a security event, not just an IT ticket: it is the moment an attacker would choose.

```bash
.venv/Scripts/python cybersecurity-track/03-security-foundations/lab/fail_modes.py
.venv/Scripts/python -m pytest cybersecurity-track/03-security-foundations -p no:cacheprovider -k fail_modes
```

### 2.11 SCAP: how scanners check hardening automatically

Section 2.2 says "apply a secure baseline". At scale nobody checks a baseline by hand: a scanner reads the baseline as a machine-readable file and tests every host. **SCAP** (Security Content Automation Protocol) is the NIST suite of specifications that makes that file format standard, so content written once works in many tools. The current release is **SCAP 1.4**, defined by NIST SP 800-126 Rev. 4 and its annex SP 800-126A Rev. 4 (both final, June 2026); SCAP 1.3 (SP 800-126 Rev. 3) came before it and you will still meet it in tools and older content.

| Part | Kind | What it does | Plain example |
|---|---|---|---|
| **XCCDF** (1.2) | Checklist language | The benchmark document: rules, groups, profiles (for example "Level 1 server"), scoring | "Rule: password history must be at least 24" |
| **OVAL** (5.12.3) | Assessment language | How to test the machine's real state: registry keys, file contents, package versions | "Read this registry value; pass if it is 24 or more" |
| **OCIL** (2.0) | Questionnaire language | Questions for things a machine cannot check | "Is the server room door log reviewed monthly?" |
| **CPE** (2.3) | Naming | A standard name for a platform or product, so a rule applies only where it fits | "This rule is for this operating system version" |
| **CCE** (5) | Naming | A standard ID for a configuration setting, so two tools agree they mean the same setting | One CCE ID per setting, across benchmarks |
| **CVE** | Naming | A standard ID for a publicly known vulnerability | Vulnerability scans report CVE IDs |
| **CVSS** (v4.0 preferred, v3.1 supported) | Scoring | Severity of a vulnerability | A base score of 9.8 |
| **CCSS** (1.0) | Scoring | Severity of a configuration weakness | A weak setting scored like a vulnerability |
| **ARF** (1.1) and **AID** (1.1) | Reporting | Standard result format, tied to an identified asset | Results imported into a SIEM or GRC tool |
| **TMSAD** (1.0) | Integrity | Signing content so you know the benchmark was not tampered with | A signed data stream |

**How a scanner uses it.** You load a SCAP **data stream** (one file bundling XCCDF, OVAL and CPE content), choose a profile, and the scanner checks each host and writes ARF results plus a report. With the open-source OpenSCAP tool that looks like `oscap xccdf eval --profile <profile-id> --results-arf arf.xml --report report.html <datastream.xml>` (check `oscap --help` for your version). Where content comes from: the **NIST National Checklist Program** (the public repository of checklists, many in SCAP format), DISA STIGs, vendor baselines and CIS Benchmarks ([cloud lesson 01](../10-cloud-security/01-cloud-security-fundamentals.md#24-cis-benchmarks)). Vulnerability scanners use the same building blocks (CPE to know the product, CVE and CVSS for the finding); see [scanner types](../08-vulnerability-management/02-scanners-and-scan-types.md#22-the-scanners) and [reading a result](../08-vulnerability-management/02-scanners-and-scan-types.md#25-reading-a-result).

A fake, shortened XCCDF result (IDs replaced with placeholders, not real content):

```xml
<rule-result idref="xccdf_example.rule_password_history" severity="medium">
  <result>fail</result>
  <ident system="(the CCE namespace)">CCE-xxxxx-x</ident>
</rule-result>
```

**For a SOC analyst:** the compliance score is less useful than the **change** in it. A host that passed yesterday and fails today on "audit logging enabled" is drift and possibly an attacker covering tracks; send those results to the SIEM. Two attacker angles: SCAP scanners log in with privileged credentials, so protect the scan account like an admin account ([credentialed scanning](../08-vulnerability-management/02-scanners-and-scan-types.md#23-authenticated-scanning-do-it-safely)); and a benchmark score says nothing about a setting the benchmark does not contain.

---

## 3. Hands-on

No code lab. Use free tools and your own machine or VMs.

1. **Check your logs.** On Windows 11: Event Viewer → Security log. Find event ID 4624 (successful logon) and 4625 (failed logon). Note the fields (account, logon type, source).
2. **Harden a VM.** In a WSL Ubuntu or a throwaway VM: list listening ports with `ss -tulpn`, remove one service you do not need, enable the host firewall (`ufw`), and check `last` and `/var/log/auth.log`.
3. **Run a CIS-style check (optional).** `lynis audit system` on a Linux VM gives a hardening report. Read the top suggestions.
4. **Write a backup plan.** For a 50 GB Oracle database: say how you apply 3-2-1, the RPO, the RTO, who tests it and how often.
5. **Tabletop.** Read the incident-response steps above and write a one-page "what we do if ransomware hits the finance share" plan. Use the template in `../12-soft-skills/templates/incident-report.md` for the report part.

---

## 4. Practice platforms

- **TryHackMe:** Cyber Security 101 and SOC Level 1 cover logging, Windows event logs, and basic IR. Search "Windows Event Logs", "Linux Logging", "Incident Response".
- **HTB Academy:** the SOC Analyst job-role path has logs and detection modules.
- **HTB Sherlocks / LetsDefend content:** defensive investigations to practise log reading. (LetsDefend content is moving into HTB, so check the current site.)

---

## 5. Three realistic scenarios

**1. Backups encrypted too.** *What happened:* ransomware encrypted the file server and the backup server, because the backup server was domain-joined and reachable with the same admin credentials. *Investigate:* EDR timeline, when the backup service account was first used. *Do:* isolate, rebuild, restore from the offline or immutable copy, rotate all credentials. Long term: separate backup credentials, immutable storage, restore tests.

**2. The public storage bucket.** *What happened:* a cloud alert shows a storage bucket with public read. *Investigate:* what is in it, since when, who created it (cloud audit log), and any access from unknown IPs. *Do:* block public access, assess the data exposure, notify the owner and privacy team, add a preventive guardrail (policy that blocks public buckets).

**3. Missing logs.** *What happened:* during an investigation the web server logs only cover 3 days. *Investigate:* look at central SIEM copies, the load balancer logs and cloud logs for gaps. *Do:* complete the picture from other sources, then fix retention and forwarding as an action in the lessons-learned review.

---

## 6. Common mistakes

- Not testing restores.
- Keeping backups reachable from the same credentials as production.
- Logging everything but nobody reads it. Have use cases and alerts.
- Unsynchronized clocks, so log timelines do not match.
- Skipping containment because you want to "understand first". Isolate early, if the business can accept it.
- Writing a DR plan once and never testing it.

---

## 7. Interview questions

<details><summary><b>Q1. What is network segmentation and why does it matter?</b></summary>
Splitting the network into zones with controlled traffic between them. It limits how far an attacker can move and lets you apply different rules per zone.
</details>

<details><summary><b>Q2. What is a DMZ?</b></summary>
A separate zone for public-facing servers. If they are compromised, the attacker is still outside the internal network.
</details>

<details><summary><b>Q3. What is hardening?</b></summary>
Reducing the attack surface: remove unneeded services and accounts, change defaults, patch, apply a secure baseline such as CIS, and monitor drift.
</details>

<details><summary><b>Q4. What does a SIEM do?</b></summary>
Collects and normalizes logs, correlates events, raises alerts and supports search and investigation.
</details>

<details><summary><b>Q5. Why send logs to a central server?</b></summary>
Attackers delete local logs. A central, protected copy survives and also allows correlation across systems.
</details>

<details><summary><b>Q6. Explain 3-2-1 backups.</b></summary>
Three copies, on two media types, with one offsite. Add immutability and tested restores for ransomware resilience.
</details>

<details><summary><b>Q7. RTO vs RPO?</b></summary>
RTO is how long we can be down. RPO is how much data we can lose, measured in time since the last good copy.
</details>

<details><summary><b>Q8. BCP vs DRP?</b></summary>
The BCP keeps the whole business running. The DRP restores IT systems. The DRP is part of the BCP.
</details>

<details><summary><b>Q9. List the incident response phases.</b></summary>
Prepare, detect and analyze, contain, eradicate and recover, lessons learned.
</details>

<details><summary><b>Q10. When do you contain and when do you investigate first?</b></summary>
Contain quickly when the harm is spreading, and capture volatile evidence first if you can do it quickly. Use the playbook and the severity level. When in doubt, ask the incident lead.
</details>

<details><summary><b>Q11. Scenario: an EDR alert says a laptop is talking to a known bad IP. First steps?</b></summary>
Confirm the alert (process, user, time). Isolate the host with EDR if the evidence is strong. Collect evidence, check for other hosts contacting the IP, reset the user's credentials, and open an incident.
</details>

<details><summary><b>Q12. What is a tabletop exercise?</b></summary>
A discussion-based drill where the team walks through a scenario to test the plan, roles and communication, without touching real systems.
</details>

<details><summary><b>Q13. How would you prove a backup is good?</b></summary>
Restore it to an isolated environment, check data integrity and application function, and record the time taken against the RTO. Do it regularly.
</details>

<details><summary><b>Q14. How is securing OT different from securing IT?</b></summary>
Safety and availability come first, so you cannot patch, reboot or isolate freely. Devices live for decades, protocols such as Modbus have no authentication, and some controllers crash under active scans. You rely on segmentation (Purdue levels, an IT/OT DMZ), passive monitoring, controlled remote access, and patching in planned outages, and you write incident playbooks with the plant engineers.
</details>

<details><summary><b>Q15. Explain the Purdue model in one minute.</b></summary>
Levels from the physical process up: 0 sensors and actuators, 1 PLCs and controllers, 2 HMIs and SCADA, 3 site operations and historians, 3.5 the IT/OT DMZ, 4 business IT, 5 enterprise and internet. Traffic between business IT and OT stops in the DMZ; nothing from the internet reaches levels 0 to 2 directly.
</details>

<details><summary><b>Q16. Scenario: an EDR-less IP camera on the staff VLAN is sending traffic to an unknown overseas IP. What do you do?</b></summary>
Check flow and DNS logs for what else it talked to, isolate it (block at the switch port or move it to a quarantine VLAN), check whether default credentials were in use, then fix the class of problem: an IoT VLAN with egress limited to the vendor's endpoints, credential changes at install, and an inventory with firmware and EOL status.
</details>

<details><summary><b>Q17. Name four technical implications of a change and what each can break.</b></summary>
Allow and deny lists (a new binary hash is blocked by application allowlisting), service restarts (a hardened setting that was only in memory is lost), dependencies (a firewall change breaks the backup job), and legacy applications (an old app that only speaks TLS 1.0 stops working). Each one belongs in the change ticket with a test and a backout step, plus updated documentation and the config in version control.
</details>

<details><summary><b>Q18. Scenario: an EDR agent stopped on twelve servers at 02:10. There is a patch window tonight. Is it an attack?</b></summary>
Maybe not, but do not assume. Find the change ticket and check it names those twelve servers and includes stopping the agent. Check who stopped it (account, process), whether it came back after the window, and what else happened on those hosts while it was down. No ticket, or hosts outside the ticket, means escalate. Either way, "re-enable and verify agents" should be a step of the change.
</details>

<details><summary><b>Q19. How do attackers usually cross an air gap, and how do you defend it?</b></summary>
Through people and media: infected USB drives, maintenance laptops that also join other networks, rogue wireless bridges or dual-homed hosts, and tampered update files. Defend with a media-scanning kiosk and a transfer procedure, disabled USB storage and wireless inside, data diodes where data must leave, and a log collector inside the gap that someone actually reviews.
</details>

<details><summary><b>Q20. What changes for security when a monolith becomes microservices or serverless?</b></summary>
Microservices: many more internal API calls, so every service needs its own identity, mutual authentication, least privilege and a correlation ID in its logs; an API gateway handles the edge. Serverless: no OS to patch, but over-privileged function roles, injection through event data and secrets in environment variables become the main risks, and evidence lives only in the provider's logs because the function is gone in seconds.
</details>

<details><summary><b>Q21. Inline vs tap: which can block, and what happens when each fails?</b></summary>
Only an inline device can block. When it fails it either passes traffic uninspected (fail-open) or stops it (fail-closed). A device on a tap or SPAN port receives a copy, cannot reliably block, and its failure has no effect on traffic: you only lose visibility. That is why sensor health alerts matter.
</details>

<details><summary><b>Q22. Fail-open or fail-closed for a WAF in front of a payments app? And for a fire-exit door?</b></summary>
The WAF protects Restricted data, so fail-closed with an HA pair, or fail-open only with a compensating control (the origin accepts traffic only from the WAF, strong input validation) and an alert on bypass. The fire-exit door must fail safe (unlock on power loss) because life safety comes first; a server-room door that is not an escape route can fail secure.
</details>

<details><summary><b>Q23. What is SCAP and how do XCCDF and OVAL work together?</b></summary>
SCAP is NIST's suite of specifications for machine-readable security checks (SCAP 1.4 is current, NIST SP 800-126 Rev. 4). XCCDF is the checklist: rules, profiles and scoring. OVAL is the test of the real machine state behind each rule. CPE says which platforms a rule applies to, CCE identifies the setting, CVE and CVSS identify and score vulnerabilities, and ARF carries the results.
</details>

<details><summary><b>Q24. A host's benchmark score drops from 96% to 88% overnight. What do you look at?</b></summary>
Which rules flipped from pass to fail and whether a change ticket explains them. Rules such as "audit logging enabled" or "Defender real-time protection on" failing without a ticket are a possible attacker action, so check the host's security log and EDR timeline for that time. Then fix through the configuration tool so the drift does not come back.
</details>

---

## 8. Checklist

- [ ] I can describe segmentation, hardening, logging and 3-2-1 backups.
- [ ] I can name the main ICS components, draw the Purdue levels and list three IoT risks with controls.
- [ ] I know the difference between BCP, DRP, BIA, RTO and RPO.
- [ ] I can list the incident response steps and what happens in each.
- [ ] I read a real Windows or Linux log and found a login event.
- [ ] I can list the technical implications of a change and what the SOC sees when one goes wrong.
- [ ] I can explain the security trade-offs of serverless, microservices, containers, air-gapped and embedded systems.
- [ ] I ran `lab/fail_modes.py` and can say why each of the five devices was flagged.
- [ ] I can name the SCAP components and say what XCCDF, OVAL, CPE and CCE each do.

## 9. References

- NIST SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management* (2025).
- CIS Benchmarks and CIS Critical Security Controls.
- NIST SP 800-34 (contingency planning).
- NIST SP 800-82 Rev. 3, *Guide to Operational Technology (OT) Security* (September 2023): https://csrc.nist.gov/pubs/sp/800/82/r3/final
- CISA industrial control systems resources: https://www.cisa.gov/topics/industrial-control-systems
- CompTIA Security+ objectives, domains 3 and 4; ISC2 CC domains 2, 4 and 5.
- Microsoft Learn: Windows security auditing events.
- NIST, Security Content Automation Protocol (SCAP 1.4 components and versions): https://csrc.nist.gov/projects/security-content-automation-protocol/scap-releases/scap-1-4
- NIST SP 800-126 Rev. 4, *Technical Specification for the Security Content Automation Protocol (SCAP): SCAP Version 1.4* (final, 8 June 2026): https://csrc.nist.gov/pubs/sp/800/126/r4/final
- NIST National Checklist Program: https://ncp.nist.gov/

**Next:** [06 · Certification map](06-cert-map.md)
