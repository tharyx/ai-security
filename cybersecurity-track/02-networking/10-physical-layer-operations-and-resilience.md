# Lesson 10: Physical Layer, Network Operations and Resilience

> **Module:** 02 Networking · **Week:** 4 · **Time:** ~5 hours
> **You will:** pick the right cable, fibre and transceiver; name the common topologies and where traffic flows in each; explain first hop redundancy, MTU and spanning tree in enough detail to find a loop or a rogue root; set up SNMPv3, flow export and syslog so the SOC gets usable data; keep network documentation and change records; use DR numbers (RPO, RTO, MTTR, MTBF) correctly; know what honeypots are for; and troubleshoot by symptom.
> **Maps to:** CompTIA Network+ N10-009 objectives 1.5 (media and transceivers), 1.6 (topologies), 2.1 (FHRP, VIP), 2.2 (spanning tree, MTU, jumbo frames), 2.4 (physical installations), 3.1 (documentation, life cycle, change and configuration management), 3.2 (SNMP, flow data, syslog, baselines), 3.3 (DR metrics, sites, HA), 4.1 (deception technologies), 5.2 to 5.5 (troubleshooting) · ISC2 CC (outline effective 1 Sep 2026) 5.4 asset life cycle (EOL devices)
> **Lab:** [`lab/stp_sim.py`](lab/stp_sim.py), [`lab/netmon_audit.py`](lab/netmon_audit.py), [`lab/resilience.py`](lab/resilience.py), demo [`lab/demo_ops.py`](lab/demo_ops.py)

---

## In one minute

- **Layer 1 problems look like security problems.** A bad cable, a wrong transceiver or a duplex mismatch gives packet loss, CRC errors and "link flapping" alerts. Check the physical layer before you call it an attack.
- **Spanning tree** stops layer 2 loops by electing a **root bridge** (lowest priority, then lowest MAC) and blocking redundant ports. Leave the priorities at default and the oldest switch in the cupboard may become root. A rogue switch with priority 0 can take over; **BPDU guard** and **root guard** stop it.
- **SNMP v1/v2c** sends its community string in clear text. Use **SNMPv3 with authPriv**. Default communities such as `public` are a finding on every audit.
- **Flow data** (NetFlow v9, IPFIX, sFlow) answers "who talked to whom, when and how much". **Syslog** answers "what did the device say". **NTP** makes both line up in time.
- **Syslog levels** run from 0 (emergency) to 7 (debug). A device set to level 4 does not send level 5 notices, which is where many vendors put logins and config changes.
- **RPO** is data you can lose, **RTO** is time you can be down, **MTTR** is how long a repair takes, **MTBF** is how long between failures. Availability = MTBF / (MTBF + MTTR).
- **Honeypots and honeynets** are decoys: any touch is suspicious, so the alerts have very few false positives.
- When an AI tool tells you "STP is fine", "SNMP is secure" or "no config changes were logged", you should be able to check it yourself in a few commands. This lesson shows how.

---

## 1. Why it matters in a SOC / cloud-security job

- **Availability is part of security** (the A in CIA). A switching loop or a failed gateway takes a site down as surely as a DDoS. The SOC often sees it first, as a wall of alerts.
- **Your detections depend on this plumbing.** Firewall, switch and router logs only reach the SIEM if syslog is set up. Flow records only exist if a device exports them. If NTP is missing, timestamps are wrong and your timeline is wrong.
- **Network devices are targets.** Default SNMP communities, read-write SNMP, unauthenticated first hop redundancy and open switch ports are classic ways in. Security+ and CySA+ questions use them, and so do real attackers.
- **Documentation and change records are evidence.** "Was this rule there last week, and who approved it?" is a question you answer from change management and configuration backups.
- **If an AI skill triages for you**, it will say things like "interface Gi1/0/24 shows CRC errors, likely cable fault" or "topology change notifications from acc2". You need to know what those words mean, whether the conclusion follows, and what the AI did not look at.

---

## 2. Understand it

### 2.1 Cabling and media

**Copper twisted pair** (RJ45 connector). Ethernet over twisted pair is limited to about **100 m** per channel.

| Category | Typical use | Notes |
|---|---|---|
| Cat 5e | 1 Gbps | Still common in older buildings |
| Cat 6 | 1 Gbps; 10 Gbps only over short runs (about 55 m) | Most new office cabling |
| Cat 6a | 10 Gbps to 100 m | Good default for new builds and Wi-Fi 6/7 access points |
| Cat 7 | 10 Gbps, shielded | An ISO/IEC class, not a TIA category; rarely installed |
| Cat 8 | 25 / 40 Gbps up to about 30 m | Data-centre, switch to server in the same row |

- **UTP vs STP (shielded twisted pair):** shielded cable resists interference near motors, lifts and power lines, but the shield must be grounded correctly. (Here STP means *shielded twisted pair*, not spanning tree. The Network+ objectives use both.)
- **Plenum vs non-plenum:** plenum-rated jackets give less toxic smoke. Building codes require them in air-handling spaces (above false ceilings, under raised floors).
- **Coaxial:** RG-6 with an **F-type** connector for cable broadband and TV; **BNC** on older equipment and some video.
- **Direct attach copper (DAC):** twinaxial cable with transceivers fixed on each end. Cheap and low power for a few metres between a switch and a server.
- **RJ11:** the smaller phone connector. Seeing it in a network question usually means "wrong cable".

**Fibre** carries light, so it is immune to electrical interference, goes much further, and is hard to tap without being noticed.

| | Multimode (MM) | Single-mode (SM) |
|---|---|---|
| Core | Wider (50 or 62.5 µm) | Narrow (about 9 µm) |
| Light source | LED / VCSEL, cheaper optics | Laser, more expensive optics |
| Distance | Hundreds of metres (for example 10 Gbps over OM3 / OM4 about 300 / 400 m) | Kilometres (10 km and more) |
| Typical jacket | Aqua (OM3/OM4) | Yellow (OS1/OS2) |
| Use | Inside a building or data centre | Between buildings, campus, metro |

**Fibre connectors:** **LC** (small, the usual one on SFPs), **SC** (square push-pull), **ST** (round bayonet, older), **MPO** (many fibres in one connector, used for 40/100 Gbps and higher). Mixing MM and SM, or a wrong connector, is a common reason a new link never comes up.

### 2.2 Transceivers

A **transceiver** is the module that turns electrical signals into light (or into signals on a DAC) in a switch port.

| Form factor | Typical speed |
|---|---|
| SFP | 1 Gbps |
| SFP+ | 10 Gbps |
| SFP28 | 25 Gbps |
| QSFP+ | 40 Gbps |
| QSFP28 | 100 Gbps |

Both ends must match in **speed, wavelength, fibre type and protocol** (Ethernet vs Fibre Channel). Most optics report their temperature and light levels (digital optical monitoring), so `show interfaces transceiver` (Cisco-style example) tells you whether the light reaching the far end is too weak. Some switches refuse third-party optics, which matters when you plan spares.

### 2.3 Topologies and architectures

| Topology | Shape | Strength | Weakness / security note |
|---|---|---|---|
| **Star / hub-and-spoke** | Everything connects to a centre (switch, or a head-office router for branches) | Simple, easy to monitor at the hub | The hub is a single point of failure and a choke point you can inspect |
| **Mesh** (full or partial) | Many paths between nodes | Survives failures | Many links to manage; loops at layer 2 need spanning tree |
| **Point to point** | One link, two ends | Simple WAN or building link | No redundancy unless doubled |
| **Hybrid** | A mix | Fits real sites | Harder to document |
| **Three-tier** | Access, distribution, core | Classic campus design; policy at distribution | Many layers of spanning tree |
| **Collapsed core** | Core and distribution merged | Smaller sites, fewer boxes | Core failure hits more |
| **Spine and leaf** | Every leaf connects to every spine; servers connect to leaves | Any server to any server in two hops; scales sideways | East-west traffic does not cross a perimeter firewall: you need microsegmentation and sensors inside |

**Traffic flows:** **north-south** goes in and out of the data centre (users, internet). **East-west** goes between servers inside it. Attackers moving laterally create east-west traffic. A perimeter firewall only sees north-south, which is why flow data and host-level controls matter inside.

### 2.4 First hop redundancy (FHRP) and virtual IPs

A host has one default gateway. If that router fails, the host is cut off. **FHRP** lets two or more routers share a **virtual IP (VIP)** and a virtual MAC. One is active, the others take over within seconds.

| Protocol | Owner | Roles | Notes |
|---|---|---|---|
| **HSRP** | Cisco | Active / standby | Common in Cisco campuses |
| **VRRP** | Open standard (IETF, RFC 5798 for v3) | Master / backup | Multi-vendor; v3 supports IPv6 |
| **GLBP** | Cisco | One virtual IP, several forwarders | Adds load sharing |

Things to know: **priority** decides who is active; **preemption** lets a higher-priority router take the role back after it recovers; **interface tracking** lowers priority when the uplink fails, so the router without internet hands over.

**Security angle:** if anyone on the segment can send FHRP hellos with a higher priority, they become the gateway and sit on-path for every host. Use the authentication your platform supports (HSRP supports MD5 authentication; current VRRP versions define no authentication, so protect VRRP with ACLs and control-plane filtering), and treat an unexpected change of active router as an alert.

The same idea appears elsewhere: load balancer VIPs, Oracle RAC SCAN/VIP addresses, and cloud floating IPs.

### 2.5 MTU and jumbo frames

- **MTU** (maximum transmission unit) is the largest IP packet a link carries without fragmenting. Standard Ethernet: **1500 bytes**.
- **Jumbo frames** raise it (9000 is the usual figure; exact maximums vary by vendor) for storage, backup and vMotion-style traffic. Every device on the path must agree, or large packets are dropped while small ones (ping, DNS) work.
- **Tunnels eat MTU.** PPPoE costs 8 bytes (1492), GRE 24 (1476), VXLAN 50 (the underlay needs 1550 to carry 1500 inside), IPsec and WireGuard more. **TCP MSS** = MTU minus 40 bytes for IPv4 (1460 on a 1500 link).
- **Path MTU discovery** relies on ICMP "fragmentation needed" (IPv4 type 3 code 4) and ICMPv6 "packet too big". A firewall that blocks all ICMP creates a **black hole**: the TCP handshake works, then large transfers hang. IPv6 routers do not fragment, and the IPv6 minimum MTU is 1280.
- **Giants** in interface counters are frames larger than the port expects: often a jumbo mismatch.

Test by hand: Windows `ping -f -l 1472 192.0.2.1` (don't fragment, 1472 bytes of data + 28 bytes of headers = 1500); Linux `ping -M do -s 1472 192.0.2.1`; `tracepath` shows the path MTU.

### 2.6 Spanning tree in detail

Lesson 5 said STP prevents loops. Here is how, and why it matters.

**Why loops kill a network.** Ethernet frames have no TTL. A broadcast (ARP, DHCP) entering a loop is copied by every switch, forever, and multiplied at each branch. Within seconds you get a **broadcast storm**: links at 100%, switch CPUs at 100%, MAC tables flapping because the same MAC appears on different ports. Everything in the VLAN stops. A single patch cable between two wall sockets can do it.

**The election (classic 802.1D, the logic RSTP keeps):**

1. **Root bridge** = lowest **bridge ID** = priority (default 32768, set in steps of 4096) then MAC address. Equal priorities mean the **lowest MAC wins**, which is often the oldest switch.
2. Every other switch picks one **root port**: lowest total **path cost** to the root. Ties: lowest sender bridge ID, then lowest sender port ID.
3. On every link, one end is the **designated port** (the end closer to the root; same tie-breaks).
4. Ports that are neither root nor designated are **blocked** (RSTP calls them alternate or backup ports). That removes the loop.

**Path cost (classic short values):** 10 Mbps = 100, 100 Mbps = 19, 1 Gbps = 4, 10 Gbps = 2. Newer "long" values (802.1t) are 20,000,000 divided by the speed in Mbps (1 Gbps = 20,000). All switches must use the same method.

**Port states (802.1D):** blocking → listening → learning → forwarding (plus disabled). With default timers (hello 2 s, forward delay 15 s, max age 20 s) a change can take 30 to 50 seconds. **RSTP (802.1w)** has only discarding, learning and forwarding, and converges in about a second or two on point-to-point links. Many switches run a per-VLAN or multiple-instance variant (PVST+, Rapid PVST+, MSTP).

**Protection features:**

| Feature | Where | What it does |
|---|---|---|
| **PortFast / edge port** | Ports to end devices | Skips listening/learning so PCs get DHCP quickly |
| **BPDU guard** | Edge ports | Shuts the port (err-disabled) if any BPDU arrives: someone plugged in a switch |
| **Root guard** | Ports towards switches that must never become root | Blocks the port (root-inconsistent) while it receives a better BPDU than the current root's |
| **Loop guard** | Non-designated ports | Stops a port from forwarding if BPDUs stop arriving (one-way links) |
| **Storm control** | Any port | Drops broadcast/multicast above a threshold |

**Security angle:** an attacker (or a curious employee with a cheap switch) sends BPDUs with priority 0 and becomes root. Traffic now flows through their device (on-path) or the network reconverges again and again (denial of service). The fix is configuration: set root priorities on purpose, enable BPDU guard on all access ports, root guard on distribution-facing ports, and alert on topology change notifications.

### 2.7 SNMP: v2c vs v3

**SNMP** lets a **manager** (the NMS) read and sometimes change values on an **agent** (the device). Values live in a **MIB**, each identified by an **OID**. The manager polls the agent on **UDP 161**; the agent sends **traps** (fire and forget) or **informs** (acknowledged) to **UDP 162**.

| | v1 / v2c | v3 |
|---|---|---|
| Authentication | Community string, sent in clear text | Per-user, HMAC (prefer SHA-2 where supported, over MD5 or SHA-1) |
| Encryption | None | Optional; AES preferred over DES |
| Security levels | None | `noAuthNoPriv`, `authNoPriv`, `authPriv` (use this) |
| Risk | Anyone who sniffs one packet has the password; `public`/`private` defaults; read-write lets them change config | Misconfigured to a lower level, or v2c left on next to v3 |

A **read-write** community is effectively an admin password sent in clear text. Restrict SNMP to the monitoring servers with an ACL, put it on the management network, and disable v1/v2c once the NMS speaks v3.

### 2.8 Flow data: NetFlow, IPFIX, sFlow

A **flow** is a summary of packets that share the same key (source and destination IP and port, protocol, and some interface fields): start time, end time, bytes, packets, TCP flags. No payload.

| Format | Notes |
|---|---|
| **NetFlow v5** | Old, fixed fields, IPv4 only |
| **NetFlow v9** | Template-based, IPv6, extensible |
| **IPFIX** | The IETF standard based on v9 (RFC 7011); usual collector port UDP 4739 |
| **sFlow** | Samples packets (1 in N) and counters; common on high-speed switches |

Settings that change what you can detect:

- **Sampling.** 1:1 sees every flow. 1:4096 on a busy link is fine for capacity planning but misses a small beacon every 60 seconds.
- **Active timeout.** A long download is exported only when it ends or when the active timeout expires. With 30 minutes, an exfiltration in progress is invisible for 30 minutes.
- **Where you export.** Flows at the internet edge show north-south. Flows on the core or leaf switches show east-west (lateral movement).

Cloud equivalents are VPC Flow Logs and Azure VNet flow logs ([lesson 8](08-cloud-networking.md#24-logging-and-detection)). In the SIEM, flows are bulk data: in Microsoft Sentinel they often go to a cheaper tier and are summarised ([module 06](../06-siem-sentinel-splunk/03-microsoft-sentinel.md)).

### 2.9 Syslog severity levels

Syslog (RFC 5424) gives every message a **facility** (where it came from) and a **severity**:

| Level | Name | Example |
|---|---|---|
| 0 | Emergency | System unusable |
| 1 | Alert | Immediate action needed |
| 2 | Critical | Hardware failure |
| 3 | Error | Interface error |
| 4 | Warning | Threshold crossed |
| 5 | Notice | Normal but significant: link up/down, config change on many devices |
| 6 | Informational | Login, ACL hit logging |
| 7 | Debug | Troubleshooting only |

A device configured to log at level **N** sends levels **0 to N**. Level 4 to the collector loses every notice and informational message, which on many platforms includes the "configuration changed by user X" and login events the SOC needs. Level 7 to the collector floods it.

The **PRI** at the start of a message is `facility × 8 + severity`: `<189>` is facility 23 (local7), severity 5 (notice). Classic syslog is **UDP 514** (no delivery guarantee, spoofable); syslog over **TLS** is **TCP 6514** (RFC 5425). Send to two collectors, or to a local relay that buffers, and make sure NTP is set.

### 2.10 Network documentation, life cycle and change management

| Document | Answers | Security use |
|---|---|---|
| **Physical diagram**, rack diagram, cable map | Which box, which rack, which port, which patch panel | Find the switch port of a rogue device; plan physical access |
| **Logical diagram** (layer 1, 2, 3) | VLANs, subnets, routing, trust zones | Threat modelling; scoping an incident |
| **Asset inventory** (hardware, software, licences, warranty) | What we own, support status | Unknown devices are findings |
| **IPAM** | Which IP and subnet belongs to whom | Turns an IP in an alert into an owner |
| **SLA** | What uptime and support we promised or were promised | Severity and escalation decisions |
| **Wireless survey / heat map** | Where the signal reaches | Signal leaking into the car park; rogue AP hunting |
| **Baseline metrics** | What normal looks like (bandwidth, errors, CPU) | Anomaly alerting needs a baseline |
| **Baseline / golden configuration** and config backups | What the device should look like | Drift detection; "who changed this?" |

**Life-cycle management:** track **end of life (EOL)** and **end of support (EOS)** dates; an EOS switch gets no security patches. Patch OS and firmware through change management. **Decommission** properly: remove configs and keys, wipe or destroy storage (see the asset end-of-life section in [module 17 lesson 03](../17-security-program-and-policy/03-assets-classification-and-dlp.md)), update the inventory, IPAM, DNS and monitoring.

**Change management:** a request, a risk assessment, an approval, a scheduled window, a backout plan, and a record of what was actually done. For a security analyst, the change record is how you tell an authorised config change from an attacker's. If an AI or a pipeline makes the change, the same record must exist.

### 2.11 DR and high availability metrics

[Security foundations lesson 05](../03-security-foundations/05-security-architecture-and-operations.md#25-bc-and-dr) and [risk lesson 04](../04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md#23-business-impact-analysis-bia) cover BCP, BIA, RTO and RPO. The network view:

| Term | Meaning | Network example |
|---|---|---|
| **RPO** | Maximum data loss, measured in time | Config backups nightly → you may lose a day of changes |
| **RTO** | Maximum time to restore the service | Branch WAN must be back in 4 hours |
| **MTTR** | Mean time to repair | Spare switch on the shelf: 1 hour; vendor courier: next day |
| **MTBF** | Mean time between failures | From vendor data or your own incident history |

**Availability = MTBF / (MTBF + MTTR).** "Three nines" (99.9%) is about 8.8 hours of downtime a year, four nines about 53 minutes, five nines about 5 minutes. Shortening MTTR (spares, documentation, config backups) is usually cheaper than buying a higher MTBF.

**Sites:** **hot** (running, data in sync, minutes to switch), **warm** (hardware ready, data restored or replicated with lag, hours), **cold** (space and power only, days). **Active-active:** both paths carry traffic (more capacity, but each must handle the full load if the other fails). **Active-passive:** one waits. **Testing:** a **tabletop exercise** talks through the plan; a **validation test** actually fails over.

### 2.12 Deception technologies

| Item | What | Value |
|---|---|---|
| **Honeypot** | A decoy system with no real users (a fake SSH server, a fake database) | Any connection is suspicious, so alerts are high-fidelity |
| **Honeynet** | A network of decoys | Watch an attacker's tools and movement |
| **Honeytoken / honeyfile / canary** | A fake credential, document or record | Use of it proves someone took it |

Low-interaction honeypots emulate a service and log the attempt (safe and cheap). High-interaction honeypots are real systems and need strong containment so they cannot be used to attack others. Place internal decoys where an attacker doing discovery would find them, give them believable names, and send their alerts straight to the SOC at high severity. Deception detects; it does not justify "hacking back". In AI systems the same idea appears as decoy model endpoints and honey credentials.

### 2.13 Physical installations

- **MDF** (main distribution frame) is the main wiring room; **IDFs** (intermediate distribution frames) are the cupboards on each floor. Lock them; log access.
- **Racks** are measured in rack units (1U = 1.75 inches). Match **port-side intake or exhaust** of switches to the hot and cold aisles, or the switch overheats.
- **Patch panels** and **fibre distribution panels** terminate cabling; label both ends.
- **Power:** a **UPS** rides through short outages and gives time for a clean shutdown or a generator start; a **PDU** distributes power in the rack (managed PDUs report load). Watch the **power load** and **voltage**. **PoE** budgets (802.3af about 15 W, 802.3at about 30 W, 802.3bt up to about 60 to 90 W per port) limit how many access points and cameras a switch can power.
- **Environment:** temperature, humidity (too dry means static, too wet means corrosion), and **fire suppression** that does not destroy the equipment (clean agent rather than water where possible). More in [module 17 lesson 05](../17-security-program-and-policy/05-physical-and-environmental-security.md).

### 2.14 Network+ troubleshooting table

Use the method from [IT fundamentals lesson 05](../01-it-fundamentals/05-troubleshooting-methodology.md): identify the problem, theory, test, plan, implement or escalate, verify, document. Then:

| Symptom | Likely cause | Check |
|---|---|---|
| No link light | Wrong or broken cable, TX/RX transposed on fibre, wrong transceiver, port administratively down or err-disabled | Cable tester, visual fault locator, `show interface status`, swap the optic |
| Link up, slow, errors rising | Bad cable, interference, **duplex mismatch**, dirty fibre | `show interfaces counters errors`: CRC errors, runts (too small), giants (too large) |
| Port went down by itself | BPDU guard or port security err-disabled it | `show interface status err-disabled`, the syslog message |
| Whole VLAN down, switch CPUs at 100%, MAC flapping | Layer 2 loop, STP disabled or misconfigured | `show spanning-tree`, topology change counters, find the new link |
| Traffic takes an odd path, core link idle | Wrong root bridge | `show spanning-tree root` |
| Small pings work, file transfers or VPN hang | MTU / jumbo mismatch, ICMP blocked (PMTUD black hole) | `ping -f -l 1472` (Windows), `ping -M do -s 1472` (Linux), `tracepath` |
| Host has 169.254.x.x | No DHCP answer: pool exhausted, wrong VLAN, DHCP snooping | `ipconfig /all`, DHCP server scope, switch port VLAN |
| Can reach the subnet, not beyond | Wrong default gateway or mask, FHRP failover problem | `ipconfig`, `ip route`, `show standby` / `show vrrp` (vendor examples) |
| Two hosts fight over an IP | Duplicate IP | `arp -a`, DHCP logs, IPAM |
| Name works by IP, not by name | DNS | `nslookup`, `dig` ([lesson 4](04-dns-dhcp-http-tls.md)) |
| Jitter, choppy calls | Congestion, no QoS, Wi-Fi interference | Interface utilisation, Wi-Fi analyser |
| AP clients drop as they walk | Roaming or channel overlap | Wireless survey ([lesson 7](07-wireless-basics.md)) |
| PoE device reboots | Power budget exceeded, wrong PoE standard | `show power inline` (vendor example) |

Other tools from the objectives: **toner** (find a cable in a bundle), **tap** and **port mirroring** (copy traffic to a sensor), **LLDP/CDP** (which device is on the other end of this port), `traceroute`/`tracert`, `netstat`, `nmap` and a protocol analyser ([lesson 9](09-packet-analysis-wireshark-tshark.md)).

---

## 3. From DBA to security

| You know | Network operations equivalent |
|---|---|
| RAC interconnect needs jumbo frames end to end, or the cluster evicts nodes | MTU mismatch: small packets work, big ones fail |
| SCAN / VIP addresses that move on node failure | FHRP virtual IP and virtual MAC |
| Data Guard lag vs the RPO in the SLA | `rpo_met(interval, rpo, lag)` in the lab: lag counts |
| `alert.log` severity and `ORA-` errors | Syslog levels: decide what reaches the central collector |
| Enterprise Manager targets and metrics | SNMP polling and traps to the NMS |
| AWR baselines | Network baseline metrics for anomaly alerting |
| Change tickets for every `ALTER SYSTEM` in production | Network change management and golden configs |
| `DBMS_SCHEDULER` job history | Config backup history: who changed what, when |

---

## 4. Hands-on

### 4.1 The lab: spanning tree simulator

File [`lab/stp_sim.py`](lab/stp_sim.py). Topology in the demo: two core switches joined by 10 Gbps, two access switches each with an uplink to both cores (1 Gbps). Every priority is left at 32768, and `acc1` is the oldest switch with the lowest MAC.

```bash
.venv/Scripts/python cybersecurity-track/02-networking/lab/demo_ops.py
```

Real output, part 1 and 2:

```text
=== 1. STP with every priority left at 32768 ===
physical loop present: True
default priorities:
  root bridge: acc1
  acc1   root path cost  0  root port -
  acc2   root path cost  8  root port 1
  core1  root path cost  4  root port 2
  core2  root path cost  4  root port 2
  blocked ports: [('acc2', 2), ('core2', 1)]

after 'spanning-tree priority' 4096 on core1 and 8192 on core2:
  root bridge: core1
  acc1   root path cost  4  root port 1
  acc2   root path cost  4  root port 1
  core1  root path cost  0  root port -
  core2  root path cost  2  root port 1
  blocked ports: [('acc1', 2), ('acc2', 2)]
classic 802.1D convergence after an indirect failure: 50 s

=== 2. Rogue switch (priority 0) plugged into acc2 port 10 ===
  no guard               -> new-root          root was core1, now rogue
  {'root_guard': True}   -> root-inconsistent root guard blocked acc2 port 10: superior BPDU from rogue
  {'bpdu_guard': True}   -> err-disabled      BPDU guard shut acc2 port 10 on the first BPDU
```

Reading it:

- With defaults, the **access switch `acc1` is root** because its MAC is lowest. `core2` port 1, the **10 Gbps core link, is blocked**, so core-to-core traffic goes through a 1 Gbps access switch. Nothing is "down", so nobody notices until performance suffers or `acc1` reboots and the whole tree reconverges.
- Work it by hand: `acc2` can reach `acc1` at cost 8 through either core (4 + 4). The tie is broken by the sender's bridge ID: `core1` (MAC ending `20`) beats `core2` (`30`), so `acc2` port 1 is the root port and port 2 blocks.
- After setting priorities on purpose, `core1` is root, the core link forwards (cost 2), and each access switch blocks its uplink to `core2`, which stays as the backup path.
- A rogue switch with priority 0 becomes root if nothing stops it. Root guard and BPDU guard both stop it, in different ways.

### 4.2 The lab: monitoring config auditor

File [`lab/netmon_audit.py`](lab/netmon_audit.py) reads a vendor-neutral JSON export of one device (two fixtures: [`netmon_weak.json`](lab/fixtures/netmon_weak.json), [`netmon_hardened.json`](lab/fixtures/netmon_hardened.json)) and reports SNMP, syslog, NTP and flow-export problems.

```bash
.venv/Scripts/python cybersecurity-track/02-networking/lab/netmon_audit.py cybersecurity-track/02-networking/lab/fixtures/netmon_weak.json
```

Real output:

```text
branch-sw-01.example: {'critical': 2, 'high': 2, 'medium': 6, 'low': 6}
  critical snmp_default_community   default community string 'public' in use
  critical snmp_default_community   default community string 'private' in use
  high     snmp_rw_community        read-write community 'private' lets anyone who sniffs it change the config
  high     snmp_v1_v2c              SNMP v2c enabled: community strings cross the network in clear text
  medium   ntp_missing              no NTP: timestamps drift and cannot be correlated with other logs
  medium   snmp_no_acl              community 'public' accepts requests from any source
  medium   snmp_no_acl              community 'private' accepts requests from any source
  medium   snmpv3_level             SNMPv3 user 'nms-legacy' uses authNoPriv
  medium   snmpv3_weak_auth         SNMPv3 user 'nms-legacy' authenticates with MD5
  medium   syslog_level_too_low     remote level 4 (warning) drops notice and informational events such as logins and config changes
  low      flow_long_active_timeout active timeout 1800 s: long connections appear very late
  low      flow_sparse_sampling     sampling 1:4096 will miss small flows such as beacons
  low      flow_v5                  NetFlow v5 is IPv4-only with fixed fields
  low      snmp_no_traps            no trap/inform receiver configured
  low      syslog_single_collector  one collector: a single point of failure for your evidence
  low      syslog_udp_only          UDP syslog only: no delivery guarantee, no encryption, spoofable
```

The hardened fixture gives `{'critical': 0, 'high': 0, 'medium': 0, 'low': 0}`. The command exits with 1 if any critical or high finding exists, so it can gate a pipeline. Notice that the weak device **has SNMPv3 configured**. A summary that says "SNMPv3 is enabled" is true and still misleading, because v2c with `public` is enabled next to it.

The demo also decodes a syslog PRI:

```text
syslog PRI 189 -> facility 23, severity 5 (notice); forwarded at level 4? False
```

That is a config-change message the weak device would never send to the SIEM.

### 4.3 Resilience numbers

[`lab/resilience.py`](lab/resilience.py). Real output from the demo:

```text
=== 4. Resilience numbers ===
MTBF 8760 h, MTTR 4 h -> availability 0.99954, 240 min/year down
3 nines -> 525.6 min/year
4 nines -> 52.6 min/year
5 nines -> 5.3 min/year
nightly backup (1440 min) vs RPO 60 min met? False
1500 over PPPoE + GRE -> MTU 1468, TCP MSS 1428; a 1500-byte packet needs fragmentation: True
```

Tests (27 in `test_network_ops.py`, 58 in the module):

```bash
.venv/Scripts/python -m pytest cybersecurity-track/02-networking
```

### 4.4 By hand

On your own machine:

1. `netsh interface ipv4 show subinterfaces` (Windows) or `ip link` (Linux): find your MTU.
2. `ping -f -l 1472 <your gateway>` then `-l 1473`. The second should fail with "needs to be fragmented". You just found the path MTU.
3. `ipconfig /all`: note the gateway. If your office uses FHRP, that gateway is a virtual IP; `arp -a` shows its virtual MAC.

On a lab switch, Cisco Packet Tracer, or a vendor simulator (commands are Cisco IOS-style examples; other vendors differ):

| Question | Command |
|---|---|
| Who is root and what is my root port? | `show spanning-tree` / `show spanning-tree root` |
| Which ports are err-disabled and why? | `show interfaces status err-disabled` |
| Are there CRC errors, runts, giants? | `show interfaces counters errors` |
| Is the optic receiving enough light? | `show interfaces transceiver` |
| Which SNMP versions and users exist? | `show snmp user`, `show running-config | include snmp` |
| Where do logs go, at what level? | `show logging` |
| Is time in sync? | `show ntp status` |
| Is flow export running? | `show flow exporter` / vendor equivalent |
| What is on the other end of this port? | `show lldp neighbors` / `show cdp neighbors` |

In Packet Tracer, build the four-switch topology from 4.1, leave the priorities alone, and check which switch becomes root. Then set the priorities and watch the blocked port move. Then add a fifth switch on an access port with PortFast and BPDU guard.

### 4.5 Checking what an AI (or a colleague) told you

| Claim | What to check | Why the claim can be wrong |
|---|---|---|
| "The core switch is the STP root" | `show spanning-tree root` on two switches | It may be true for one VLAN and not another (per-VLAN STP), or true until the old access switch reboots |
| "SNMP is secure, v3 is configured" | List every version and community, not just v3 users | v2c with `public` can still be on next to v3, as in the lab |
| "No config changes were logged" | The remote syslog level and the collector | Level 4 never sends level 5 config-change notices: absence of logs is not absence of change |
| "NetFlow shows no traffic to that IP" | Sampling rate, active timeout, which devices export | 1:4096 sampling or a 30-minute timeout hides a small or ongoing flow |
| "Packet loss is an attack" | Interface counters, optic light levels, duplex | CRC errors and a weak optic are physical faults |
| "Our availability target is met" | MTBF and MTTR inputs, and what counts as down | Planned maintenance windows are often excluded quietly |
| "Backups meet the RPO" | Interval plus replication lag, and the last restore test | An untested backup is a hope, not an RPO |

Ask the tool to show the command output or the config lines it used, then run one of them yourself.

### Break it yourself

1. In a copy of `demo_ops.py`, give `acc2` priority 0. Predict which ports block, then run it. Which link carries core-to-core traffic now?
2. Change the core link to 1 Gbps (`speed_mbps=1000`). Does the root path of `acc1` change in the fixed topology? Work it out by hand first.
3. Edit a copy of `netmon_hardened.json`: add `"v2c"` to `versions` with a community named `ops-ro` that has an ACL. Which rules fire? Is the result what you expected, and is it what you want?
4. Add a rule to `netmon_audit.py` that flags `"telnet": true` in a `management` section, with a test.
5. Use `resilience.availability` to find the MTTR you would need for four nines with an MTBF of 8,760 hours.

---

## 5. Practice platforms

- **Cisco Packet Tracer** (free with a Networking Academy account): STP, FHRP, SNMP and syslog labs.
- **TryHackMe:** search for networking rooms covering SNMP and network services; the *SOC Level 1* path for log and flow analysis.
- **HTB Academy:** network enumeration modules include SNMP (seen from the attacker side: default communities and `snmpwalk`).
- **Professor Messer's free Network+ N10-009 videos** follow the objective numbers used in this lesson's header (check the current playlist).

---

## 6. Three realistic scenarios

1. **The Monday storm.** At 09:05 every user on floor 3 loses the network; the SOC sees hundreds of "host unreachable" alerts and asks whether it is ransomware. *Investigate:* switch CPU, MAC flapping messages and topology changes on the floor's IDF switch. *Finding:* a desk switch was plugged into two wall sockets; the access ports had no BPDU guard. *Do:* shut one port, enable PortFast with BPDU guard and storm control on all access ports, and add an alert on topology change bursts.
2. **The SNMP walk.** A vulnerability scan reports `public` on 40 printers and switches. An attacker inside could read routing tables, ARP caches and interface lists, and on two devices with read-write, change config. *Do:* remove v1/v2c, create SNMPv3 users with authPriv for the NMS, add ACLs, and check the change records: who added read-write, and why?
3. **The missing evidence.** During an incident you need to know whether a server sent data to `203.0.113.40` last night. The edge firewall logs only denies, the core exports NetFlow v5 at 1:4096 with a 30-minute timeout, and the switch clocks are 7 minutes apart because NTP was never set. *Do:* use what exists (firewall allows are not there, so check proxy and EDR), document the gap in the incident report, then fix the logging baseline: IPFIX 1:1 at the edge, 60 s active timeout, NTP everywhere, allow logging on critical rules.

---

## 7. Common mistakes

- Blaming an attack before checking interface counters and the physical layer.
- Leaving STP priorities at default, or turning STP off "because it was slow" (use RSTP and edge ports instead).
- PortFast without BPDU guard.
- Enabling jumbo frames on the servers but not on every switch in the path.
- Blocking all ICMP and breaking path MTU discovery.
- Adding SNMPv3 and forgetting to remove v2c.
- Sending syslog at warning level only, or at debug level permanently.
- Using one flow sampling rate for both capacity planning and security.
- Documentation that was right on the day of installation and never again.
- Confusing RPO (data) with RTO (time), or quoting "five nines" without saying what counts as down.
- A honeypot that can be used to attack other systems, or whose alerts go to an unread mailbox.

---

## 8. Interview questions

<details><summary><b>Q1. Single-mode vs multimode fibre?</b></summary>
Single-mode has a narrow core and uses lasers: kilometres of distance, more expensive optics, usually yellow jackets. Multimode has a wider core and cheaper optics: hundreds of metres, used inside buildings and data centres, usually aqua. The transceiver and the fibre type must match.
</details>

<details><summary><b>Q2. How is the STP root bridge elected, and why should you set it yourself?</b></summary>
Lowest bridge ID wins: priority first (default 32768), then MAC. With defaults the lowest MAC wins, often an old access switch, so traffic takes poor paths and the fast core link may block. Set the core switches' priorities on purpose (for example 4096 and 8192) and protect the edge with BPDU guard and root guard.
</details>

<details><summary><b>Q3. What happens in a layer 2 loop without STP?</b></summary>
Frames have no TTL, so broadcasts circulate and multiply: a broadcast storm. Links and switch CPUs saturate, MAC tables flap, and the VLAN stops working within seconds.
</details>

<details><summary><b>Q4. BPDU guard vs root guard?</b></summary>
BPDU guard is for edge ports: any BPDU shuts the port (err-disabled). Root guard is for ports towards switches that must never be root: a superior BPDU puts the port in root-inconsistent (blocked) until the superior BPDUs stop.
</details>

<details><summary><b>Q5. SNMP v2c vs v3?</b></summary>
v2c authenticates with a community string sent in clear text and has no encryption. v3 has per-user authentication and optional encryption; use the authPriv level with SHA-2 and AES where supported. Disable v2c once v3 works, restrict SNMP with ACLs, and never use read-write communities.
</details>

<details><summary><b>Q6. NetFlow vs packet capture?</b></summary>
Flow records are metadata (who, when, how much, which ports), cheap to keep for months and available on most devices. Packet capture has the payload but is expensive and usually short-lived. Use flows to find the interesting conversation, then packets (if you have them) to see what was in it.
</details>

<details><summary><b>Q7. A switch logs to the SIEM at level 4. What is missing?</b></summary>
Levels 5 (notice), 6 (informational) and 7 (debug). On many devices logins, config changes and interface up/down events are at 5 or 6, so the SOC cannot see who changed the config.
</details>

<details><summary><b>Q8. What is an FHRP and what is the security risk?</b></summary>
A protocol (HSRP, VRRP, GLBP) that lets routers share a virtual gateway IP so hosts keep working when one fails. If an attacker on the segment can send hellos with a higher priority, they become the gateway and sit on-path. Use authentication where the protocol supports it, filter the protocol on host ports, and alert on unexpected role changes.
</details>

<details><summary><b>Q9. Small pings work but file copies across the VPN hang. Why?</b></summary>
Probably MTU: the tunnel reduces the MTU, large packets with "don't fragment" set are dropped, and the ICMP messages that would tell the sender to use smaller packets are blocked. Test with `ping -f -l` and smaller sizes, allow the needed ICMP, or clamp the TCP MSS on the tunnel.
</details>

<details><summary><b>Q10. RPO vs RTO vs MTTR vs MTBF?</b></summary>
RPO is how much data (in time) you can lose; RTO is how long the service can be down; MTTR is the average time to repair a failure; MTBF is the average time between failures. Availability is MTBF / (MTBF + MTTR).
</details>

<details><summary><b>Q11. Hot, warm and cold sites?</b></summary>
Hot: running and in sync, switch over in minutes, most expensive. Warm: hardware ready, data needs restoring or catching up, hours. Cold: space, power and connectivity only, days. The RTO decides which you need.
</details>

<details><summary><b>Q12. What is a honeypot good for in a SOC?</b></summary>
High-fidelity detection: nobody legitimate should touch it, so any connection is worth an alert. It also shows attacker tools and paths. Keep it contained, believable and monitored, and send its alerts to the SOC at high priority.
</details>

<details><summary><b>Q13. Spine and leaf vs three-tier?</b></summary>
Three-tier (access, distribution, core) suits campuses and mostly north-south traffic. Spine and leaf connects every leaf to every spine, giving equal two-hop paths for east-west traffic between servers. In spine-leaf, lateral movement never crosses a perimeter firewall, so you need microsegmentation and internal monitoring.
</details>

<details><summary><b>Q14. Interface counters show rising CRC errors and runts on one port. What do you suspect?</b></summary>
A physical problem: a damaged or poorly terminated cable, interference, or a duplex mismatch (the half-duplex side shows collisions, the full-duplex side shows CRC errors and runts). Check both ends' speed and duplex, test or replace the cable, and look at the optic if it is fibre.
</details>

<details><summary><b>Q15. An AI assistant summarised a switch config as "monitoring is secure: SNMPv3 enabled, logging to SIEM". What would you check?</b></summary>
Every SNMP version and community (v2c may still be on), the SNMPv3 security level and algorithms, ACLs on SNMP, the syslog level and transport, whether NTP is set, and whether flow export exists. Ask for the config lines behind the summary and run `show snmp user` and `show logging` yourself.
</details>

---

## 9. Checklist

- [ ] I can choose copper, multimode or single-mode fibre and the matching connector and transceiver for a link.
- [ ] I can name six topologies and say where north-south and east-west traffic flow.
- [ ] I can work out an STP root bridge, root ports and blocked ports by hand, and I checked my answer with the lab.
- [ ] I can explain BPDU guard, root guard, PortFast and storm control.
- [ ] I can explain FHRP, a VIP, and the on-path risk.
- [ ] I found my own MTU with `ping -f -l`.
- [ ] I can list the SNMPv3 security levels and the problems with v2c.
- [ ] I can recite the eight syslog levels and say what level 4 drops.
- [ ] I can compute availability from MTBF and MTTR, and I know hot vs warm vs cold.
- [ ] I ran `demo_ops.py` and `netmon_audit.py` and did one "break it yourself" change.
- [ ] I answered the questions without looking.

---

## 10. References

- CompTIA Network+ (N10-009) and its exam objectives: https://www.comptia.org/certifications/network
- ISC2 CC exam outline (effective 1 September 2026): https://www.isc2.org/certifications/cc/cc-certification-exam-outline
- RFC 5424, The Syslog Protocol: https://www.rfc-editor.org/rfc/rfc5424 · RFC 5425, syslog over TLS: https://www.rfc-editor.org/rfc/rfc5425
- RFC 3414, SNMPv3 User-based Security Model: https://www.rfc-editor.org/rfc/rfc3414 · RFC 7860, SHA-2 for SNMPv3: https://www.rfc-editor.org/rfc/rfc7860
- RFC 7011, IPFIX: https://www.rfc-editor.org/rfc/rfc7011 · RFC 3954, NetFlow v9: https://www.rfc-editor.org/rfc/rfc3954
- RFC 5798, VRRP version 3: https://www.rfc-editor.org/rfc/rfc5798
- RFC 1191, Path MTU discovery: https://www.rfc-editor.org/rfc/rfc1191 · RFC 8201, Path MTU discovery for IPv6: https://www.rfc-editor.org/rfc/rfc8201
- IEEE 802.1D and 802.1Q (bridging and spanning tree; the current spanning tree text lives in 802.1Q), published by the IEEE Standards Association
- NSA/CISA *Network Infrastructure Security Guidance* (SNMP, logging, NTP, management plane hardening)
- Previous: [Packet analysis with Wireshark and tshark](09-packet-analysis-wireshark-tshark.md) · Back to the [module README](README.md) · Next: [Modern networks: SDN, SD-WAN, VXLAN, SASE, QoS and IPv6](11-modern-networks-sdn-sdwan-qos-and-ipv6.md)
