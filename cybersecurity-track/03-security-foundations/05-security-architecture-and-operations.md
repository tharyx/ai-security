# 05 · Security architecture and operations basics

> **Module:** 03 Security Foundations · **Week:** 7 · **Time:** ~7 hours
> **You will:** explain segmentation, hardening, logging, backups, BC/DR and the basic incident response cycle, and recognize which one fits a given situation.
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

---

## 8. Checklist

- [ ] I can describe segmentation, hardening, logging and 3-2-1 backups.
- [ ] I can name the main ICS components, draw the Purdue levels and list three IoT risks with controls.
- [ ] I know the difference between BCP, DRP, BIA, RTO and RPO.
- [ ] I can list the incident response steps and what happens in each.
- [ ] I read a real Windows or Linux log and found a login event.

## 9. References

- NIST SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management* (2025).
- CIS Benchmarks and CIS Critical Security Controls.
- NIST SP 800-34 (contingency planning).
- NIST SP 800-82 Rev. 3, *Guide to Operational Technology (OT) Security* (September 2023): https://csrc.nist.gov/pubs/sp/800/82/r3/final
- CISA industrial control systems resources: https://www.cisa.gov/topics/industrial-control-systems
- CompTIA Security+ objectives, domains 3 and 4; ISC2 CC domains 2, 4 and 5.
- Microsoft Learn: Windows security auditing events.

**Next:** [06 · Certification map](06-cert-map.md)
