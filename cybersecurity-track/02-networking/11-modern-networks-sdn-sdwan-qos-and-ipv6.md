# Lesson 11: Modern Networks: SDN, SD-WAN, VXLAN, SASE, QoS and IPv6

> **Module:** 02 Networking · **Week:** 4 · **Time:** ~6 hours
> **You will:** tell the control, data and management planes apart and say why SDN and SD-WAN controllers are crown jewels; explain VXLAN (VNI, VTEP) and why data centres and clouds use it; place ZTNA, SWG, CASB and FWaaS inside SASE/SSE and zero trust; choose NAS or SAN (iSCSI, Fibre Channel, FCoE) and know what a CDN changes in your logs; read a QoS policy (classification, DSCP marking, queuing, policing vs shaping); work with IPv6 addresses, SLAAC, DHCPv6 and the transition tools, and defend against rogue router advertisements; explain NTP strata, NTS and PTP; work out which route a router really uses; configure-level knowledge of subinterfaces, LACP, voice VLANs and speed/duplex; separate in-band from out-of-band management; use geofencing correctly; and troubleshoot latency, jitter, loss and bottlenecks with numbers.
> **Maps to:** CompTIA Network+ N10-009 objectives 1.2 (NAS/SAN, CDN, QoS), 1.8 (SDN/SD-WAN, VXLAN, zero trust, SASE/SSE, IPv6 addressing and transition), 2.1 (route selection, subinterfaces), 2.2 (link aggregation, speed and duplex, voice VLAN), 3.4 (SLAAC, DHCPv6, NTP, PTP, NTS), 3.5 (in-band and out-of-band management, console, jump box), 4.1 (geofencing), 5.4 (performance issues) · CompTIA Security+ SY0-801 3.3 (geolocation and geofencing as a data and access control)
> **Lab:** [`lab/route_select.py`](lab/route_select.py), [`lab/netperf_check.py`](lab/netperf_check.py), [`lab/ipv6_check.py`](lab/ipv6_check.py), demo [`lab/demo_modern.py`](lab/demo_modern.py)

---

## In one minute

- Every network device has three jobs: the **data plane** forwards packets, the **control plane** decides where they should go (routing protocols, spanning tree), and the **management plane** is how people and tools configure and watch it (SSH, API, SNMP). **SDN** moves the control plane into a central **controller**. One controller compromise = every switch compromised.
- **SD-WAN** builds encrypted tunnels over several cheap links (broadband, 4G/5G, MPLS) and picks the best one per application. Branches often send internet traffic straight out ("local breakout"), so the HQ firewall no longer sees it. That is why **SASE** (SD-WAN + cloud security: **SWG**, **CASB**, **ZTNA**, **FWaaS**) exists. **SSE** is the security half without the SD-WAN.
- **VXLAN** wraps layer 2 frames in UDP port **4789** with a 24-bit **VNI** (about 16 million segments instead of 4094 VLANs). The **VTEP** does the wrapping. It has no built-in authentication or encryption: do not treat the VNI as a security boundary.
- **QoS**: classify traffic, **mark** it (DSCP **EF = 46** for voice), **queue** it (voice in a strict-priority queue), and choose **policing** (drop the excess) or **shaping** (buffer the excess, adds delay).
- **IPv6** hosts configure themselves from **router advertisements** (SLAAC). Anyone on the VLAN can send a fake RA and become the default router for every host. **RA guard** on the switch stops it. Many networks "without IPv6" have it switched on in every laptop.
- **Route selection:** a more specific prefix always wins for the packet. AD (administrative distance) and metric only decide which route for the *same* prefix is installed. A RIP /26 beats an EIGRP /24.
- **Time:** NTP stratum 1 is next to a reference clock, 16 means unsynchronised. **NTS** authenticates NTP. **PTP** gives sub-microsecond time for finance, telecoms and industrial networks. Wrong time breaks your incident timeline, certificates and Kerberos.
- **Performance** has numbers: latency, jitter, loss, utilisation, and the **bandwidth-delay product**. "1 Gbps link" does not mean "1 Gbps per transfer". The lab shows a 64 KB TCP window at 100 ms RTT topping out at 5.2 Mbps.

---

## 1. Why it matters in a SOC / cloud-security job

- **Your logs change shape.** SD-WAN and SASE move inspection from the HQ firewall to a cloud service, so the proxy and firewall logs you need come from a provider's API, and sign-ins come from the provider's egress IPs (the "impossible travel" false positive in [module 06](../06-siem-sentinel-splunk/06-real-world-pitfalls.md#218-check-the-asn-before-impossible-travel)).
- **Controllers and management planes are prime targets.** An attacker who owns an SDN controller, an SD-WAN orchestrator, a console server or a jump host owns the network. These appear in real breach reports and in Security+ and CySA+ questions.
- **IPv6 is the blind spot.** If the SOC watches only IPv4, an attacker can use IPv6 (rogue RAs, a NAT64 address you never searched for, link-local traffic that skips IPv4 ACLs).
- **Overlays hide traffic.** VXLAN, GRE and IPsec tunnels carry traffic inside other traffic. A packet capture of the underlay shows UDP 4789, not the SMB session inside it. Cloud traffic mirroring delivers your copies in VXLAN, so your sensors must decode it.
- **Performance tickets look like attacks.** Choppy calls, slow transfers and packet loss arrive as "is this a DDoS?". You need to rule out duplex mismatches, MTU, congestion and QoS before you escalate.
- **If an AI skill triages for you**, it will say "route to 192.0.2.77 goes via the EIGRP route because AD 90 is best", "the user was blocked by geofencing so the sign-in was not malicious", or "IPv6 is disabled here". You need to know when those sentences are wrong. Section 4.5 is the checklist.

---

## 2. Understand it

### 2.1 Planes and software-defined networking (SDN)

| Plane | Job | Examples | If an attacker gets it |
|---|---|---|---|
| **Data (forwarding) plane** | Move each packet out the right port, fast, in hardware | Switching ASICs, forwarding table lookups, ACL hits | They can only send traffic like any host |
| **Control plane** | Decide where traffic should go and tell the data plane | OSPF, BGP, spanning tree, ARP/ND, an SDN controller | They can reroute traffic through themselves (on-path) or black-hole it |
| **Management plane** | Configure, monitor, update | SSH, HTTPS GUI, REST/NETCONF APIs, SNMP, syslog | They can change anything, including logging |

The IRTF's SDN reference (RFC 7426) also separates an **operational plane** (the device's own state: ports up, memory) and an **application plane** (apps that tell the network what they need). You do not need those for Network+, but the split helps when reading vendor docs.

**SDN** in one sentence: take the control plane out of each box and run it centrally. The controller talks **southbound** to devices (OpenFlow, NETCONF, vendor APIs) and **northbound** to applications and automation (REST APIs). Benefits: one place to apply policy, automation, consistent config. Risks:

- The controller is a single point of compromise and of failure. Put it on the management network, behind MFA, with API tokens that are short-lived and scoped.
- The northbound API is what your automation and your AI agents call. An over-privileged token there is an over-privileged admin.
- **Logs to collect:** controller audit logs (who pushed what policy), API access logs, device "controller disconnected" events.

**Control-plane protection** on any router: limit what can reach the CPU (control-plane policing), authenticate routing neighbours (OSPF and BGP authentication), and filter routing protocol packets on user-facing ports.

### 2.2 SD-WAN

An **SD-WAN** puts an edge device in each site and builds an **overlay** of encrypted tunnels (usually IPsec) over whatever **underlay** links the site has: MPLS, broadband, 4G/5G, satellite. A central **orchestrator/controller** pushes policy.

| Feature | What it means | Security angle |
|---|---|---|
| **Transport independence** | Any link that carries IP can join | Cheap broadband replaces some MPLS; traffic now crosses the internet, so encryption matters |
| **Application-aware path selection** | The edge measures latency, jitter and loss per tunnel and steers each app to the best path | A sudden path change shows up as a performance blip; useful when correlating "slow" tickets |
| **Local internet breakout** | SaaS and web traffic leave the branch directly | The HQ firewall and proxy no longer see branch web traffic. You need cloud-delivered security (SASE/SSE, 2.4) or you have a hole |
| **Zero-touch provisioning** | A new box ships to the branch, phones home, downloads its config | The enrolment process must check the device's identity, or a stolen or fake box joins your WAN |
| **Central orchestration** | One GUI/API for every site | The orchestrator is a crown jewel: MFA, admin roles, audit logs to the SIEM |

**SOC view:** collect orchestrator audit logs, tunnel up/down and path-change events, and the branch edge's firewall logs. A branch "breaking out" to the internet with no security stack is a classic audit finding.

### 2.3 VXLAN

A **VLAN** ID is 12 bits: 4094 usable segments, and the segment ends at the router. A data centre with many tenants, or a workload that must keep its IP while moving between racks, needs more segments and layer 2 that stretches over a routed (layer 3) fabric. **VXLAN** (RFC 7348) does that.

- A **VTEP** (VXLAN tunnel end point) takes an Ethernet frame, adds an 8-byte **VXLAN header** with a 24-bit **VNI** (VXLAN network identifier, about 16 million values), then UDP, outer IP and outer Ethernet headers, and sends it across the routed **underlay** to the remote VTEP.
- Destination **UDP port 4789** (assigned by IANA). The UDP source port is a hash of the inner flow, so the underlay can load-balance with ECMP.
- **Overhead about 50 bytes** for IPv4 (14 outer Ethernet + 20 IPv4 + 8 UDP + 8 VXLAN). The underlay needs MTU 1550 or more to carry 1500-byte frames inside; otherwise you get the MTU problems of [lesson 10](10-physical-layer-operations-and-resilience.md#25-mtu-and-jumbo-frames). The lab shows both.
- **How VTEPs learn** where a MAC lives: by flooding (multicast or head-end replication) or, in most modern fabrics, with **BGP EVPN** as a control plane. Spine-and-leaf (lesson 10) plus VXLAN/EVPN is the usual modern data-centre design.
- **Data Centre Interconnect (DCI):** VXLAN can stretch a segment between data centres. That also stretches the failure domain and the attack surface.

**Clouds** use their own overlays (VXLAN, or the similar **Geneve**, RFC 8926) under the VPC/VNet you see. You do not configure them, but you meet VXLAN in **traffic mirroring**: AWS VPC Traffic Mirroring, for example, delivers mirrored packets wrapped in VXLAN to UDP 4789, and AWS's documentation warns that the VNI is not validated and must not be treated as a trust boundary.

**Security:** VXLAN has no authentication and no encryption. Anyone who can send UDP 4789 to a VTEP can try to inject frames into a segment. Filter UDP 4789 at the underlay edge so only VTEPs can reach VTEPs, encrypt across untrusted links (MACsec or IPsec), and make sure your IDS decodes VXLAN, or it sees only "UDP 4789" while the lateral movement is inside.

### 2.4 Zero trust architecture and SASE/SSE

[Security foundations lesson 01](../03-security-foundations/01-core-concepts.md#26-zero-trust-basics) introduces zero trust. The NIST model (SP 800-207) has three logical parts:

| Component | Job | Example |
|---|---|---|
| **Policy engine (PE)** | Decides whether a subject may reach a resource, using policy plus signals (identity, device health, threat intel) | The conditional access engine of an identity provider |
| **Policy administrator (PA)** | Sets up or tears down the session based on the PE's decision | Issues the session token, tells the gateway to open the path |
| **Policy enforcement point (PEP)** | Enables, monitors and ends the connection | A ZTNA connector, an identity-aware proxy, an agent on the device |

The network idea underneath: **no implicit trust from network location**. Being "on the VPN" or "in the office" is not enough; every session is checked, and access is per application, not per network.

**SASE** (secure access service edge) is an industry term, not a standard, for delivering networking and security together from a cloud service close to the user. **SSE** (security service edge) is the security part without SD-WAN. NIST SP 800-215 discusses both as part of the modern enterprise network.

| Building block | What it does | Replaces / complements | What the SOC gets |
|---|---|---|---|
| **ZTNA** (zero trust network access) | Gives a user access to one application after checking identity and device, without putting them on the network | Remote-access VPN | Per-app access logs: user, device, app, allowed/denied |
| **SWG** (secure web gateway) | Cloud proxy: URL filtering, TLS inspection, malware scanning for web traffic | On-prem proxy ([lesson 6](06-firewalls-nat-vpn-proxies-ids-ips.md#24-proxies)) | Web proxy logs for every user, wherever they are |
| **CASB** (cloud access security broker) | Sees and controls SaaS use: shadow IT discovery, inline control, API scanning of sanctioned SaaS, DLP | Nothing on-prem did this well | SaaS activity logs, DLP alerts, risky app discovery |
| **FWaaS** (firewall as a service) | Layer 3-7 firewall in the cloud for branch and remote traffic | Branch firewalls | Firewall logs from the provider |
| **SD-WAN** (SASE only) | The transport, see 2.2 | MPLS-only WAN | Path and tunnel events |

**Attacker angle:** the SASE tenant admin console is a single point of control (disable inspection for everyone); agents can be removed on unmanaged devices; split policies ("bypass inspection for this SaaS") become exfiltration routes; and all users share a few egress IPs, so IP-based allow-lists at partners now trust everyone on that provider unless they are tenant-specific.

### 2.5 Storage networks: NAS vs SAN

| | NAS (network-attached storage) | SAN (storage area network) |
|---|---|---|
| What the client sees | A **file share** (files and folders) | A **block device** (a disk, a LUN) it formats itself |
| Protocols | SMB (TCP 445), NFS (TCP/UDP 2049) | Fibre Channel, iSCSI, FCoE |
| Network | The normal IP network | A dedicated FC fabric, or a separated, often lossless, Ethernet network |
| Typical use | User shares, home directories, backups | Databases, VM datastores, clusters |
| Who enforces access | The NAS: share and file permissions, user accounts | The fabric and the array: zoning, LUN masking, initiator authentication |

**SAN transports:**

- **Fibre Channel (FC):** its own protocol stack, switches and HBAs (host bus adapters). Devices are identified by **WWNs** (world wide names). **Zoning** on the FC switch decides which hosts can see which storage ports; **LUN masking** on the array decides which LUNs a host sees.
- **iSCSI:** SCSI commands over TCP (RFC 7143), target port **TCP 3260**. The client is the **initiator** (named by an IQN), the storage is the **target**. Use **CHAP** authentication, a separate VLAN or network, and no route from user subnets. iSCSI with no CHAP on a flat network means anyone who reaches TCP 3260 may be able to mount a database's disk.
- **FCoE:** Fibre Channel frames carried directly in Ethernet (no IP, so it is not routable). It needs a lossless Ethernet (data centre bridging, priority flow control) because FC expects no drops.

**SOC view:** ransomware loves NAS shares (mass file renames over SMB show up in file-server audit logs and in EDR). A SAN volume is invisible to share auditing: protect it at the hypervisor or array, and send array admin logs (snapshot deletion is a classic pre-ransomware step) to the SIEM.

### 2.6 Content delivery networks (CDN)

A **CDN** is a set of edge servers in many locations that cache and serve your content close to users. The **origin** is your real server. DNS (often with **anycast**, where one IP is announced from many places) sends each user to a nearby edge.

What changes for security:

- **Logs:** your origin's web logs show CDN IPs, not users. The real client IP is in a header the CDN adds (`X-Forwarded-For` or a vendor header). Only trust that header when the request really came from the CDN's address ranges.
- **Origin exposure:** if the origin's IP is public and accepts traffic from anyone, attackers skip the CDN and its WAF/DDoS protection. Allow only the CDN's ranges (or a private connection) to reach the origin.
- **Caching mistakes:** caching a page with personal data (web cache deception), or letting an unkeyed header change a cached response (cache poisoning).
- **TLS:** the CDN usually terminates TLS, so it holds a certificate for your domain. That is a trust decision, and it belongs in your vendor risk review.
- **Benefit:** a CDN absorbs many volumetric DDoS attacks and often includes a WAF ([lesson 6](06-firewalls-nat-vpn-proxies-ids-ips.md#211-firewall-vs-ngfw-vs-waf)).

### 2.7 QoS: classification, marking, queuing, policing and shaping

**QoS** decides which traffic suffers when a link is full. It does not create bandwidth. It only matters where there is congestion, typically the WAN edge.

1. **Classify:** recognise traffic (by port, application, VLAN, or an existing mark).
2. **Mark:** write the class into the packet so later devices do not have to re-classify.
   - **DSCP** is 6 bits in the IP header's traffic class/ToS byte (RFC 2474). The other 2 bits are **ECN** (congestion notification).
   - **802.1p / CoS** (the PCP field) is 3 bits in the 802.1Q VLAN tag: layer 2 only, lost at the first router.
3. **Queue:** when the interface is busy, each class waits in its own queue. A **strict-priority** (low-latency) queue is always served first: voice goes there. Others share the rest by weight (class-based weighted fair queuing). **WRED** drops some low-priority packets early so TCP slows down before the queue is full.
4. **Police or shape** traffic that exceeds a rate.

| | Policing | Shaping |
|---|---|---|
| Excess traffic | Dropped (or re-marked lower) | Buffered and sent later |
| Effect | No added delay, but loss | No loss up to the buffer size, but added delay and jitter |
| Typical use | Inbound limits, capping a class, the provider's side of a contract | Your outbound WAN edge, so you, not the provider, decide what is dropped |

**Common marks** (service classes from RFC 4594):

| Class | DSCP name | Decimal |
|---|---|---|
| Voice (telephony) | EF (expedited forwarding, RFC 3246) | 46 |
| Call signalling | CS5 | 40 |
| Video conferencing | AF41 (assured forwarding, RFC 2597) | 34 |
| Network control (routing protocols) | CS6 | 48 |
| Low-latency data | AF21 | 18 |
| Bulk / high-throughput data | AF11 | 10 |
| Scavenger / low priority | CS1 | 8 |
| Best effort | DF (CS0) | 0 |

**Trust boundary:** decide where you accept marks. Trust IP phones (identified with CDP/LLDP), re-mark everything from PCs. If you trust PCs, any user or malware can mark its upload EF and jump ahead of every call.

**The contract trap:** a branch has a 1 Gbps port but a 100 Mbps contract. The router never sees congestion (its port is not full), so its queues never engage; the provider polices at 100 Mbps and drops at random. Fix: **shape** to 100 Mbps on your side, then queue inside the shaper. The lab's QoS auditor flags this.

**SOC view:** QoS policies are configuration, so they belong in change management. Watch the queue-drop counters on WAN links; a sudden flood of traffic marked EF from a workstation is worth a look.

### 2.8 IPv6 addressing deep dive

[Lesson 2](02-ip-addressing-and-subnetting.md#24-ipv6-quick-facts) gave the quick facts. The parts you need for work:

**Writing addresses:** 8 groups of 16 bits in hex. Drop leading zeros in each group, and replace **one** run of all-zero groups with `::`. `2001:0db8:0000:0000:0000:0000:0000:0001` is `2001:db8::1`. Use lower case (RFC 5952 style) so string searches in the SIEM match.

**Address types and scopes:**

| Prefix | Type | Notes |
|---|---|---|
| `::1/128` | Loopback | |
| `::/128` | Unspecified | Source address before a host has one (DAD, DHCPv6 solicit) |
| `fe80::/10` | **Link-local** | Every IPv6 interface has one; never routed; used for neighbour discovery and as the next hop |
| `fc00::/7` (in practice `fd00::/8`) | **Unique local (ULA)** | Private, like RFC 1918, but not meant to be NATed to the internet |
| `2000::/3` | **Global unicast** | Internet-routable |
| `ff00::/8` | **Multicast** | `ff02::1` all nodes, `ff02::2` all routers, `ff02::1:2` DHCPv6 servers and relays |
| `ff02::1:ff00:0/104` | **Solicited-node multicast** | Built from the last 24 bits of an address; replaces ARP broadcasts |
| `::ffff:0.0.0.0/96` | IPv4-mapped | How dual-stack software shows an IPv4 peer (`::ffff:192.0.2.1`) |
| `64:ff9b::/96` | NAT64 well-known prefix | An IPv4 host hidden inside an IPv6 address (2.10) |
| `2002::/16` | 6to4 | Legacy transition; should not appear in a modern network |
| `2001:db8::/32` | Documentation | Examples only, like 192.0.2.0/24 |

**There is no broadcast** in IPv6, and **anycast** (one address on several hosts, nearest wins) is just a unicast address used that way.

**Subnet sizes:** a LAN is a **/64** (64 bits network, 64 bits interface ID); SLAAC needs exactly that. A site commonly gets a /48 or /56 from its provider, so a /48 holds 65,536 /64 subnets. Point-to-point router links often use **/127** (RFC 6164). Subnetting is done on the 16-bit boundary between /48 and /64: no host counting, you will never run out.

**Interface IDs** (the last 64 bits):

| Method | How | Privacy |
|---|---|---|
| **Modified EUI-64** | MAC address split in half, `ff:fe` inserted, the universal/local bit flipped | The MAC, and the device, can be tracked across networks. The lab reads the MAC back out of such an address |
| **Stable privacy** (RFC 7217) | A hash of the prefix, the interface and a secret: stable on one network, different on the next | Current recommendation for stable addresses (RFC 8064) |
| **Temporary** (RFC 8981) | Random, changes regularly (often daily); used for outgoing connections | Good for users, harder for the SOC: one laptop shows many addresses over a week |
| **DHCPv6 or manual** | Assigned by a server or an admin | Servers and network devices |

**SOC consequence:** one host has several IPv6 addresses at once (link-local, a stable global, one or more temporary). To attribute an IPv6 address to a device, you need neighbour cache data (switch or router ND tables), DHCPv6 logs, or EDR inventory with the full address list, not one "IP" field.

### 2.9 SLAAC, DHCPv6 and router advertisements

IPv6 hosts learn their configuration from **Neighbor Discovery** (RFC 4861, ICMPv6):

| Message | ICMPv6 type | Job |
|---|---|---|
| Router Solicitation (RS) | 133 | Host: "any routers here?" |
| **Router Advertisement (RA)** | 134 | Router: "I am a router, here are the prefixes, here is how to configure" |
| Neighbor Solicitation (NS) | 135 | "Who has this address?" (the ARP request of IPv6), and duplicate address detection |
| Neighbor Advertisement (NA) | 136 | "I have it" (the ARP reply) |
| Redirect | 137 | "Use a better next hop" |

ND messages must arrive with **hop limit 255**, which proves they were not routed from elsewhere. That is why ND attacks are local: the attacker must be on the same link (or own a device that is).

**SLAAC** (stateless address autoconfiguration, RFC 4862): the host takes a /64 prefix from an RA whose prefix information has the **A (autonomous)** flag set, adds its own interface ID, checks nobody else uses it (**DAD**, duplicate address detection, with an NS), and uses it. The **default gateway** comes from the RA too: it is the router's link-local address. **DNS servers** can also come in the RA (the RDNSS option) or from DHCPv6.

**DHCPv6** (now RFC 9915, January 2026, which replaced RFC 8415): clients use **UDP 546**, servers and relays **UDP 547**, and clients send to `ff02::1:2`. Messages: Solicit, Advertise, Request, Reply. Clients are identified by a **DUID**, not a MAC, which matters when you search DHCP logs. **Prefix delegation** (IA_PD) hands a whole prefix to a downstream router (how a home router gets its /56).

The RA's flags tell hosts what to use:

| RA flags | Host behaviour |
|---|---|
| A=1, M=0, O=0 | SLAAC only (DNS from RDNSS in the RA) |
| A=1, O=1 | **Stateless DHCPv6**: address by SLAAC, other settings (DNS, domain) from DHCPv6 |
| M=1 (A=0) | **Stateful DHCPv6**: address from DHCPv6 |

Note: **DHCPv6 never gives a default gateway**. That always comes from RAs. A network that "only uses DHCPv6" still depends on RAs, so it still needs RA guard.

### 2.10 IPv6 transition: dual stack, tunnelling, NAT64

| Method | How | Watch out for |
|---|---|---|
| **Dual stack** | Hosts and networks run IPv4 and IPv6 side by side; the host prefers IPv6 when both work | Two sets of firewall rules, two sets of logs. A rule added for IPv4 only leaves IPv6 open |
| **Tunnelling** (configured 6in4, GRE, and legacy automatic ones: 6to4, Teredo, ISATAP) | IPv6 packets inside IPv4 packets | Automatic tunnels bypass firewalls that do not look inside; 6to4 was deprecated for default use (RFC 7526) and Teredo (UDP 3544) on a corporate network is a finding |
| **NAT64 + DNS64** (RFC 6146, RFC 6147) | IPv6-only clients reach IPv4-only servers: DNS64 makes up an AAAA record by embedding the IPv4 address in the last 32 bits of a /96 prefix (the well-known `64:ff9b::/96`, or a network-specific prefix of the operator's own, RFC 6052), and the NAT64 gateway translates | With a NAT64 prefix of `2001:db8:64::/96`, your IOC search for `192.0.2.33` misses `2001:db8:64::c000:221`, which is the same server (`c000:221` is 192.0.2.33 in hex). The lab's `nat64_extract` converts it back |
| **464XLAT** | NAT64 plus a client-side translator so IPv4-only apps work on IPv6-only mobile networks | Common on mobile carriers: phones may reach you over IPv6 even when you "do not use IPv6" |

**Why IPv6 at all?** IPv4 addresses ran out; providers use carrier-grade NAT (CGNAT), which shares one public IPv4 among many customers. That breaks "one IP = one user" in your logs: with CGNAT you need the source port and exact time to identify a subscriber. IPv6 brings back end-to-end addressing.

### 2.11 IPv6 attack surface: RA spoofing and RA guard

| Attack | How | Effect | Defence |
|---|---|---|---|
| **Rogue RA** | A host sends RAs with itself as router (router lifetime > 0) | Every host on the VLAN uses it as default gateway: on-path for all traffic | **RA guard** (RFC 6105) on access ports: only the router's port may send RAs |
| **Rogue prefix / flags** | RA with a new prefix, or M/O flags changed | Hosts build addresses in the attacker's prefix, or ask a rogue DHCPv6 server | RA guard; **DHCPv6 guard** (block DHCPv6 server replies from host ports) |
| **"IPv6 not in use" networks** | Hosts have IPv6 on by default; the attacker becomes the only IPv6 router and DNS server (a known attack-tool technique) | DNS for the whole VLAN through the attacker, even on an IPv4-only network | RA guard even where you do not deploy IPv6, or disable IPv6 deliberately through policy and test it |
| **RA guard evasion** | Hide the RA behind extension headers or split it into fragments (RFC 7113) | Simple RA guard that checks only the first header misses it | Switches that parse the full header chain and drop such packets |
| **ND spoofing** | Fake NAs (like ARP spoofing) | On-path between two hosts | **ND inspection / source guard** using DHCPv6 snooping or ND snooping bindings |
| **ND cache exhaustion** | Scan a whole /64 so the router tries to resolve millions of addresses | Router CPU and memory exhaustion | Rate-limit ND, "unknown neighbour" limits, ACLs on unused space |
| **Missing IPv6 ACLs** | Only IPv4 filters configured | IPv6 path open to the same servers | Mirror every security rule in both families; test with `ping -6` and `nmap -6` |

**SEND** (secure neighbour discovery) exists but is rarely deployed. RA guard is the practical control.

**In logs:** switch "RA guard drop" messages, a new router appearing in `show ipv6 routers` / host routing tables, new default routes on endpoints (EDR network config events), and DNS queries going to an unknown IPv6 server. The lab's `ra_guard_findings` reviews a list of observed RAs against the trusted router ports and expected prefixes.

### 2.12 Time protocols: NTP strata, NTS and PTP

Why the SOC cares: correlation, certificates (validity dates), Kerberos (fails with more than a few minutes of skew by default), one-time passwords, and evidence. "The firewall says 09:07, the server says 09:14" ruins a timeline ([lesson 10](10-physical-layer-operations-and-resilience.md#29-syslog-severity-levels) covers syslog; it needs NTP).

**NTP** (RFC 5905, **UDP 123**):

| Stratum | Meaning |
|---|---|
| 0 | The reference clock itself (GPS receiver, atomic clock); not on the network |
| **1** | A **primary server** directly attached to a reference clock |
| 2-15 | Secondary servers, each a step further away (a server syncing from stratum 1 is stratum 2) |
| **16** | **Unsynchronised**: do not trust this clock |

Good practice: several internal NTP servers that sync from several external sources, all devices pointing to the internal ones, UTC everywhere in logs, and alerts when a device reports stratum 16 or a large offset.

**Attacks:** spoofed NTP replies shift a victim's clock (break certificate checks, replay old tokens, confuse logs); NTP servers that answer old monitoring queries were abused for DDoS amplification. Restrict who can query your servers and disable those queries.

**NTS** (Network Time Security, RFC 8915, 2020): adds authentication to NTP. A **key-establishment** step runs over **TLS 1.3** on **TCP 4460**, then NTP packets carry authentication in extension fields. Time itself is not secret, so it is still sent in the clear; NTS stops forgery and tampering. Older NTP symmetric-key authentication needs shared keys on every device; NTS works like HTTPS with certificates.

**PTP** (Precision Time Protocol, IEEE 1588, current edition 1588-2019; UDP 319 and 320): sub-microsecond accuracy, used where NTP's milliseconds are not enough: trading systems (regulators require accurate timestamps), mobile networks, power grids, broadcast and industrial control. A **grandmaster** clock (selected by the best master clock algorithm) feeds the network; **boundary clocks** and **transparent clocks** in switches correct for the delay each switch adds. Accuracy depends on hardware timestamping in NICs and switches. Security: a rogue grandmaster with a better announced quality can take over; restrict PTP to the dedicated timing VLAN.

### 2.13 Route selection: prefix length, administrative distance, metric

[Lesson 5](05-routing-switching-vlans.md#23-routing-layer-3) said routers use the longest prefix match. The full picture has two stages:

**Stage 1: which routes go into the routing table (for each prefix):**

1. Several sources may offer the **same prefix** (say `192.0.2.0/24` from OSPF and from EIGRP). The router installs the one with the **lowest administrative distance (AD)**: how much it trusts that source.
2. If one source offers several paths to that prefix, the **lowest metric** wins (OSPF cost, EIGRP composite metric, RIP hop count, BGP path attributes). Equal metrics: all are installed (**ECMP**) and flows are hashed across them.

**Stage 2: forwarding a packet:** among the installed routes that contain the destination, the **longest prefix** wins. AD and metric are not compared again here.

**Default AD values** (Cisco IOS defaults; other vendors use different numbers, check yours):

| Source | AD |
|---|---|
| Connected | 0 |
| Static | 1 |
| eBGP | 20 |
| EIGRP (internal) | 90 |
| OSPF | 110 |
| IS-IS | 115 |
| RIP | 120 |
| EIGRP (external) | 170 |
| iBGP | 200 |
| Unknown / unusable | 255 (never installed) |

**Worked example** (the lab runs it). The router learns:

| Prefix | From | AD | Metric | Next hop |
|---|---|---|---|---|
| `0.0.0.0/0` | static | 1 | 0 | 203.0.113.1 |
| `192.0.2.0/24` | OSPF | 110 | 20 | 198.51.100.2 |
| `192.0.2.0/24` | OSPF | 110 | 30 | 198.51.100.5 |
| `192.0.2.0/24` | EIGRP | 90 | 3072 | 198.51.100.3 |
| `192.0.2.64/26` | RIP | 120 | 2 | 198.51.100.4 |

1. For `192.0.2.0/24`, OSPF metric 20 beats OSPF metric 30, then EIGRP (AD 90) beats both OSPF routes (AD 110). The metric comparison between OSPF and EIGRP never happens: the metrics are in different units.
2. Installed: the default route, the EIGRP /24 and the RIP /26.
3. A packet to `192.0.2.77` matches the /0, the /24 and the /26. **The /26 wins**, so it goes to 198.51.100.4 via RIP, the "worst" protocol.
4. A packet to `192.0.2.10` is not in the /26, so the EIGRP /24 wins. A packet to `203.0.113.200` matches only the default route.

**Floating static route:** a static route with a high AD on purpose (for example 250) as a backup. While OSPF provides the route, OSPF (110) wins; when the OSPF route disappears, the static one is installed. Used for backup links such as 4G.

**Security angle:** because the most specific prefix wins, **route hijacking** works by announcing a more specific prefix (BGP hijacks announce a /24 inside someone's /22). Inside a company, a rogue router injecting a more specific route into OSPF (no neighbour authentication) pulls traffic to itself. Defences: routing protocol authentication, prefix filters, RPKI for BGP, and alerts on routing table changes.

### 2.14 Subinterfaces and router-on-a-stick

A router with one physical interface can route between many VLANs by splitting it into **subinterfaces**, one per VLAN, each with an 802.1Q tag and an IP address that is the gateway for that VLAN. The switch port facing it is a **trunk**. This is **router-on-a-stick**.

```text
interface Gi0/1.10            ! vendor example (Cisco IOS-style)
 encapsulation dot1Q 10
 ip address 192.0.2.1 255.255.255.192
interface Gi0/1.20
 encapsulation dot1Q 20
 ip address 192.0.2.65 255.255.255.192
```

Pros: cheap, one cable. Cons: all inter-VLAN traffic crosses one link twice (in and out), so it is a bottleneck; a layer 3 switch with **SVIs** (switch virtual interfaces, one per VLAN) does the same job in hardware. Firewalls use the same idea (one subinterface per VLAN/zone) so inter-VLAN traffic is filtered.

**Security angle:** the subinterface is where inter-VLAN ACLs or firewall rules live. If the router has no rules, VLANs separate broadcast domains but not access. The trunk must allow only the VLANs that need routing, and its native VLAN should be unused ([lesson 5](05-routing-switching-vlans.md#22-vlans), VLAN hopping).

### 2.15 Link aggregation (LACP)

**Link aggregation** bundles several physical links into one logical link (port channel, LAG, EtherChannel, bond, team) for more capacity and for redundancy: if one member fails, traffic moves to the others without spanning tree reconverging. **LACP** (Link Aggregation Control Protocol, IEEE 802.1AX, which took over from the older 802.3ad) negotiates the bundle.

- LACP modes: **active** (sends LACP) and **passive** (answers). Active-active or active-passive forms a bundle; passive-passive does not. "On" (static, no LACP) skips negotiation and can create a loop if one side is not bundled.
- Members must match: speed, duplex, VLANs, trunk/access mode.
- Traffic is spread **per flow** by a hash (MACs, IPs, ports). One big flow uses one member only: two 10 Gbps links do not give one transfer 20 Gbps.
- **Multi-chassis** LAG (a bundle split across two switches, vendor-specific names) gives switch-level redundancy.

**SOC view:** a member link going down raises an interface-down log but no outage; several in a row may be a failing optic or someone in the comms room. Uneven hashing can saturate one member and cause drops while the bundle looks half-empty: check per-member counters.

### 2.16 Voice VLANs

An IP phone often sits between the wall port and the PC. The switch port carries two VLANs: the **data VLAN** untagged for the PC and the **voice VLAN** tagged for the phone. The switch tells the phone which VLAN to use with **CDP** or **LLDP-MED**, and usually trusts the phone's QoS marks (2.7) but not the PC's.

Why a separate VLAN: QoS (voice gets priority), separate addressing and DHCP options for the phones, and security (phones and call servers separated from user PCs).

**Attacker angle:** an attacker unplugs the phone, plugs in a laptop, and pretends to be a phone (sends CDP/LLDP or simply tags frames) to land in the voice VLAN, which is often less filtered and close to call servers. Defences: 802.1X or MAB (MAC authentication bypass, weak on its own) for phones, ACLs between the voice VLAN and everything except the call servers, and alerts when a non-phone device appears in it.

### 2.17 Speed and duplex

**Auto-negotiation** lets both ends agree on speed and duplex. Rules to remember:

- **Both auto:** best common speed, full duplex. This is the right default. Gigabit copper (1000BASE-T) requires auto-negotiation.
- **One side fixed, one side auto:** the auto side can detect the speed (parallel detection) but not the duplex, so at 10/100 it falls back to **half duplex**. If the fixed side is full duplex, you have a **duplex mismatch**.
- **Both fixed:** they must match by hand.
- **Speed mismatch:** the link does not come up.

**Duplex mismatch symptoms:** the link is up, ping works (little traffic), but throughput collapses under load. The **half-duplex** side logs **late collisions**; the **full-duplex** side logs **CRC/FCS errors and runts**. The lab's `negotiate` and `diagnose_counters` show both ends. [Lesson 10's table](10-physical-layer-operations-and-resilience.md#214-network-troubleshooting-table) has the general counter meanings.

**Why the SOC cares:** a mismatch looks like packet loss, and packet loss looks like an attack ("our server is being DDoSed, transfers fail"). It is also a reason a sensor or tap misses packets.

### 2.18 In-band vs out-of-band management

| | In-band | Out-of-band (OOB) |
|---|---|---|
| Path | Management traffic shares the production network (SSH to the switch's normal IP) | A separate path: a management network, a console server, a 4G/serial modem |
| Works when the network is down? | No: break the network, lose access | Yes: that is the point |
| Risk | Management exposed to every user subnet unless filtered | A forgotten modem or console server with default passwords is a back door into everything |

**Tools:**

- **Console port** (serial, RJ45 or USB): local, always works, needs physical access. A **console server** (terminal server) connects many consoles to the OOB network.
- **Management VLAN / VRF:** in-band but separated, reachable only from admin networks.
- **Jump host / jump box / bastion:** the only machine allowed to reach the management plane. Admins log in to it (with MFA and session recording), then on to devices. Cloud equivalents: managed bastion services and identity-aware proxies ([lesson 8](08-cloud-networking.md#22-security-group-and-nsg-rules)).
- **APIs:** controllers and cloud devices are managed by API: the API token is the management plane.
- Server OOB: baseboard management controllers (iDRAC, iLO-style) are full remote control of the hardware, below the OS and the EDR.

**SOC view:** management-plane logins (AAA/TACACS+ or RADIUS logs, jump host logs, console server logs) are high-value detections: a device login that did not come from the jump host is an alert. Attackers who land in the management network can disable logging first, so forward logs off the device immediately.

### 2.19 Geofencing

**Geofencing** means allowing, blocking or changing behaviour based on **where** a device or user is. Two very different signals sit behind it:

| Signal | How location is known | Used for | How it fails |
|---|---|---|---|
| **IP geolocation** | A database maps the public source IP to a country/region | Conditional access ("block sign-ins from countries we never work in"), firewall country blocks, impossible-travel detections | VPNs, residential proxies and cloud hosts in an allowed country bypass it; SASE/VPN egress IPs geolocate to the provider's region; the databases are approximate |
| **Device location (GPS / Wi-Fi / cell)** | The device's location service, reported by an agent or app | MDM geofences (lock or wipe a device that leaves a site, enable the camera only off-site), app features, physical-site rules | Users and malware can spoof GPS on rooted or jailbroken devices; it needs a managed agent and raises privacy questions |

An example from an identity platform: Microsoft Entra Conditional Access "named locations" can be IP ranges or **countries**, decided by IP address or by GPS coordinates from the Authenticator app, with an option to include or exclude IPs that cannot be mapped to any country. When a cloud proxy or VPN sits in the path, the platform sees the proxy's address, and it does not trust an `X-Forwarded-For` header because a client could fake it.

**Data and compliance use (Security+ 3.3):** geolocation also decides where data may be stored or processed (data sovereignty): keeping backups and replicas in permitted regions, or blocking downloads from outside a country. That is policy enforced by cloud region choices and access policies, not only by network filters.

**SOC view:** sign-in logs carry location fields (in Microsoft Sentinel, for example, `SigninLogs` has `Location` and `LocationDetails`; note the [string vs dynamic trap](../06-siem-sentinel-splunk/06-real-world-pitfalls.md#28-non-interactive-sign-ins-store-json-as-strings)). A geofence block is a *signal*, not proof of an attack: check the ASN (is it your SASE provider?), the device, and whether a successful sign-in followed from an allowed country through a proxy. Attackers know about country blocks and rent infrastructure in the victim's own country.

### 2.20 Performance faults: latency, jitter, loss, congestion, bottlenecks

| Term | Meaning | Typical cause | How to measure |
|---|---|---|---|
| **Bandwidth** | The capacity of a link (1 Gbps) | The contract or the port speed | Interface speed, contract |
| **Throughput** | What actually gets through per second | Bottlenecks, loss, TCP window, protocol overhead | Transfer tests (`iperf3`), interface counters |
| **Goodput** | Useful application data per second | Throughput minus headers and retransmissions | Application metrics |
| **Latency** | Delay, one way or round trip (RTT) | Distance (light in fibre: about 5 ms per 1000 km one way), queues, slow devices, satellites (geostationary: about 600 ms RTT) | `ping`, `traceroute`, `mtr`, TCP handshake times in a pcap |
| **Jitter** | Variation in latency between packets | Queues filling and emptying, Wi-Fi retries, path changes | Voice/video tools, RTP stream analysis in Wireshark |
| **Packet loss** | Packets that never arrive | Congestion drops, errors (CRC), policing, Wi-Fi interference | `ping` statistics, interface drops/errors, TCP retransmissions |
| **Congestion** | More traffic offered than a link can carry | Busy hours, backups, one large flow, a DDoS | Utilisation over 90%, output drops, queue depth |
| **Bottleneck** | The slowest part of the path, which sets the ceiling | A 200 Mbps branch link between two 10 Gbps networks; a router-on-a-stick trunk; an overloaded firewall | Utilisation on each hop; the lab's `bottleneck` |

**Two numbers analysts get wrong:**

- **Bandwidth-delay product (BDP)** = bandwidth × RTT: the data that must be "in flight" to fill the pipe. 1 Gbps × 100 ms = 12.5 MB.
- **One TCP flow cannot go faster than window / RTT.** With a 64 KB window and 100 ms RTT, the ceiling is about 5.2 Mbps on any link speed. Modern systems scale the window, but middleboxes that strip the window scaling option, or apps with small buffers, bring this back. "The link is 1 Gbps but the copy runs at 5 Mbps" is often physics, not an attack.

**Voice and video targets** (common design targets; ITU-T G.114 is the usual reference for delay, and vendors publish their own figures, so check yours): one-way delay up to about **150 ms**, jitter under about **30 ms**, loss under about **1%**.

**Wireless performance** ([lesson 7](07-wireless-basics.md#21-basics)): interference (microwaves, neighbouring networks), **channel overlap** (2.4 GHz has only three non-overlapping 20 MHz channels: 1, 6, 11), low signal (RSSI) or low signal-to-noise ratio, too few access points (insufficient coverage), clients sticking to a distant AP (roaming misconfiguration), and clients being disassociated (which can also be a **deauthentication attack**, [lesson 7](07-wireless-basics.md#23-attacks-to-know)).

**Worked example: "calls at the branch are choppy, is it an attack?"**

1. *Identify:* only the branch, only in the afternoon, calls and video, not email.
2. *Measure:* the lab's `voice_quality` on probe data gives latency 104 ms (fine), **jitter 81 ms** and **loss 4%** (both bad).
3. *Find the bottleneck:* the path is office LAN 1 Gbps → SD-WAN broadband 200 Mbps → data centre 10 Gbps. The 200 Mbps link runs at 97% utilisation with output drops (`diagnose_counters`: congestion).
4. *Check QoS:* the auditor on the branch router finds voice marked AF41 instead of EF, not in the priority queue, PC markings trusted, and no shaper to the provider contract (section 4.2).
5. *Rule out the physical layer:* no CRC errors, no late collisions on the uplink.
6. *Conclusion:* congestion without working QoS, during the afternoon backup window. Not an attack, unless the traffic causing the congestion is itself suspicious (check flow data for who used the 200 Mbps: an unexpected upload to an unknown destination is exfiltration until proven otherwise).
7. *Fix and verify:* shape to the contract, voice EF in the priority queue, trust phones only, move the backup window; re-measure jitter and loss. Document the change.

---

## 3. From DBA to security

| You know | Network equivalent |
|---|---|
| The optimiser picks an execution plan; hints and statistics change it | AD and metric pick the installed route; the most specific prefix decides the packet |
| A more selective index beats a full scan | Longest prefix match beats the default route |
| Resource Manager consumer groups give OLTP priority over batch | QoS classes: voice in the priority queue, bulk in a low-weight queue |
| Data Guard on a separate network so redo does not compete with users | A dedicated storage or replication network (SAN, iSCSI VLAN, voice VLAN) |
| ASM disks presented as LUNs from the SAN, with zoning and masking | FC zoning and LUN masking; iSCSI initiator/target with CHAP |
| `SQLNET.EXPIRE_TIME`, `SDU` and TCP buffer settings for a remote standby | TCP window vs RTT: why a long-distance standby lags even on a fast link |
| RAC clusterware evicts nodes when clocks drift | NTP strata and offsets; PTP where microseconds matter |
| A DBA console reachable only from the admin jump server | Out-of-band management and jump hosts |

---

## 4. Hands-on

### 4.1 The lab: route selection simulator

File [`lab/route_select.py`](lab/route_select.py). Run the whole lesson demo:

```bash
.venv/Scripts/python cybersecurity-track/02-networking/lab/demo_modern.py
```

Real output, part 1:

```text
=== 1. Route selection: metric, then AD, then longest prefix ===
step a: two OSPF routes to the same /24
routing table (RIB):
  installed 0.0.0.0/0 via 203.0.113.1 [static AD 1/metric 0]
  installed 192.0.2.0/24 via 198.51.100.2 [ospf AD 110/metric 20]
  rejected  192.0.2.0/24 via 198.51.100.5 [ospf AD 110/metric 30]: metric 30 loses to metric 20 (same source and AD)
packet to 192.0.2.77: next hop 198.51.100.2 (192.0.2.0/24 is the longest match (/24); also matched: 0.0.0.0/0)
step b: EIGRP also offers the /24
  rejected  192.0.2.0/24 via 198.51.100.2 [ospf AD 110/metric 20]: AD 110 loses to AD 90 for the same prefix 192.0.2.0/24
  rejected  192.0.2.0/24 via 198.51.100.5 [ospf AD 110/metric 30]: AD 110 loses to AD 90 for the same prefix 192.0.2.0/24
packet to 192.0.2.77: next hop 198.51.100.3 (192.0.2.0/24 is the longest match (/24); also matched: 0.0.0.0/0)
step c: RIP offers a more specific /26
  192.0.2.77     -> 198.51.100.4 (192.0.2.64/26 is the longest match (/26); also matched: 192.0.2.0/24, 0.0.0.0/0)
  192.0.2.10     -> 198.51.100.3 (192.0.2.0/24 is the longest match (/24); also matched: 0.0.0.0/0)
  203.0.113.200  -> 203.0.113.1 (only 0.0.0.0/0 matches)
floating static backup (AD 250) for the default route:
  OSPF default present -> 0.0.0.0/0 via 198.51.100.9 [ospf AD 110/metric 1]
  OSPF default lost    -> 0.0.0.0/0 via 203.0.113.9 [static AD 250/metric 0]
```

Reading it: in step b, the OSPF metric 20 route did not lose to EIGRP's metric 3072 on metric (3072 is "bigger"); it lost on AD. In step c, the RIP route wins for `.77` only, because it is more specific. Try your own destination: `route_select.py 192.0.2.65`.

### 4.2 The lab: speed/duplex, MTU and QoS checker

File [`lab/netperf_check.py`](lab/netperf_check.py), fixtures [`qos_weak.json`](lab/fixtures/qos_weak.json) and [`qos_good.json`](lab/fixtures/qos_good.json). Real output, parts 2 to 5 of the demo:

```text
=== 2. Speed and duplex ===
  sw1 Gi1/0/5 auto/auto <-> srv-db01 nic0 auto/auto: 1000 Mbps, full/full, mismatch=False
  sw1 Gi1/0/6 100/full <-> printer-3f auto/auto: 100 Mbps, full/half, mismatch=True
    - one side fixed, one side auto: printer-3f cannot learn the duplex and assumes half
    - duplex mismatch: printer-3f (half) logs late collisions; sw1 Gi1/0/6 (full) logs CRC/FCS errors and runts. Ping works, throughput collapses under load
  sw1 Gi1/0/7 100/full <-> cam-lobby 100/full: 100 Mbps, full/full, mismatch=False
  counters switch side: CRC errors / runts: the full-duplex end of a duplex mismatch, or a bad cable, dirty fibre or interference
  counters printer side: late collisions: this end is half duplex facing a full-duplex peer (duplex mismatch), or the cable is too long
  counters WAN uplink: output drops at high utilisation: congestion at a bottleneck; add capacity or QoS so the right traffic is dropped

=== 3. MTU through a VXLAN overlay ===
  underlay links 1500, VXLAN inside -> usable MTU 1450
  1400 bytes DF=True ICMP blocked=False: delivered
  1500 bytes DF=True ICMP blocked=False: dropped; sender told to use a smaller size (PMTUD)
  1500 bytes DF=True ICMP blocked=True: black hole: dropped and the 'too big' ICMP never reaches the sender
  underlay raised to 1550 -> usable MTU 1500

=== 4. QoS policy audit ===
  qos_weak.json: 9 findings
    high   trust_endpoint_markings
    high   voice_not_priority
    medium no_shaper_to_contract
    medium oversubscribed
    ... 5 more
  qos_good.json: 0 findings

=== 5. Voice quality and TCP throughput ===
  quiet link: {'latency_ms': 39.5, 'jitter_ms': 1.4, 'loss_pct': 0.2, 'ok': True, 'problems': []}
  busy link : {'latency_ms': 104.2, 'jitter_ms': 81.0, 'loss_pct': 4.0, 'ok': False, 'problems': ['jitter 81 ms > 30 ms', 'loss 4.0% > 1.0%']}
  1 Gbps, 100 ms RTT -> BDP 12,500,000 bytes in flight to fill the pipe
  64 KB window, 100 ms RTT -> one flow tops out at 5.2 Mbps
  bottleneck on the path: ('SD-WAN broadband', 200)
```

The QoS auditor on its own (exit code 1 when a high finding exists, so it can gate a pipeline):

```bash
.venv/Scripts/python cybersecurity-track/02-networking/lab/netperf_check.py cybersecurity-track/02-networking/lab/fixtures/qos_weak.json
```

```text
branch-rtr-01.example: 9 QoS findings
  high   trust_endpoint_markings  DSCP from any PC is trusted: anyone can mark bulk traffic EF and jump the queue; trust phones only, or re-mark at the access switch
  high   voice_not_priority       voice is not in the strict-priority (low-latency) queue
  medium no_shaper_to_contract    port is 1000 Mbps but the provider contract is 100 Mbps: without a shaper the provider polices (drops) and your queues never engage
  medium oversubscribed           classes reserve 110% of the link
  medium priority_queue_too_big   priority queue gets 40% of the link (guidance: about 33% or less); it can starve every other class
  medium realtime_shaped          'video' is shaped: shaping buffers packets, which adds delay and jitter to real-time traffic
  medium voice_not_ef             voice marked DSCP 34, expected EF (46)
  medium voice_policed            voice is policed (dropped) outside the priority queue
  low    priority_unpoliced       class 'video' sits in the priority queue without a policer
```

### 4.3 The lab: IPv6 helper and RA review

File [`lab/ipv6_check.py`](lab/ipv6_check.py). Real output, part 6 of the demo:

```text
=== 6. IPv6 ===
  2001:db8:10::11:22ff:fe33:4455     documentation (EUI-64: MAC 02:11:22:33:44:55 is readable)
  2001:db8:10::7a3c:91e2:5b04:d1f6   documentation
  fd12:3456:789a::10                 unique-local
  fe80::1                            link-local
  2001:db8:64::c000:221              inside NAT64 prefix 2001:db8:64::/96: real IPv4 destination 192.0.2.33
  the same server via the well-known prefix 64:ff9b::/96: classify -> nat64-well-known-prefix
  RA guard review (trusted: acc1 port 48, expected prefix 2001:db8:10::/48):
    high   acc1 port 12 (02:00:00:00:0c:0c): rogue RA from an untrusted port, advertises itself as default router
    high   acc1 port 12 (02:00:00:00:0c:0c): unexpected prefix 2001:db8:666::/64: hosts will build addresses in it
    high   acc1 port 17 (02:00:00:00:11:11): RA hidden behind extension headers or fragments; RA guard that only checks the first header misses it
    high   acc1 port 17 (02:00:00:00:11:11): rogue RA from an untrusted port, sends RAs (router lifetime 0, but prefixes and flags still change host config)
```

(The examples use the documentation prefix, so `classify` says "documentation"; a real internet address would be "global-unicast".) The CLI takes any addresses, plus your own NAT64 prefix with `--nat64` (the well-known prefix is always checked):

```bash
.venv/Scripts/python cybersecurity-track/02-networking/lab/ipv6_check.py --nat64 2001:db8:64::/96 2001:db8:10::11:22ff:fe33:4455 2001:db8:64::c000:221
```

```text
2001:db8:10::11:22ff:fe33:4455: documentation, EUI-64 interface ID -> MAC 02:11:22:33:44:55, solicited-node ff02::1:ff33:4455
2001:db8:64::c000:221: documentation, NAT64 (2001:db8:64::/96): real IPv4 destination 192.0.2.33, solicited-node ff02::1:ff00:221
```

Tests (42 in `test_modern_networks.py`, 100 in the module):

```bash
.venv/Scripts/python -m pytest cybersecurity-track/02-networking
```

### 4.4 By hand

On your own machine:

1. `ipconfig /all` (Windows) or `ip -6 addr` (Linux): list every IPv6 address. Which is link-local, which is temporary? Does any contain `ff:fe` in the middle?
2. `netsh interface ipv6 show neighbors` or `ip -6 neigh`: the IPv6 "ARP table". `ip -6 route` / `route print -6`: your IPv6 default gateway is a `fe80::` address. That came from a router advertisement.
3. `w32tm /query /status` (Windows) or `chronyc tracking` / `timedatectl` (Linux): your NTP source, stratum and offset.
4. `ping -n 50 <gateway>` then a far host: compare min/avg/max (jitter) and loss. `tracert` / `traceroute` / `mtr` to see where latency jumps.
5. `route print` (Windows) or `ip route`: find a route that is more specific than your default route.

On a lab router or Packet Tracer (Cisco IOS-style examples; other vendors differ):

| Question | Command |
|---|---|
| Which route is used for this destination, and why? | `show ip route 192.0.2.77` |
| Where did each route come from (AD/metric)? | `show ip route` (the `[110/20]` pair is AD/metric) |
| Are the LACP members bundled? | `show etherchannel summary` / `show lacp neighbor` |
| Speed, duplex and errors | `show interfaces Gi1/0/6` (look for late collisions, CRC, runts) |
| Which VLANs does this phone port carry? | `show interfaces switchport` (access VLAN and voice VLAN) |
| QoS drops per class | `show policy-map interface` |
| Is RA guard on? | `show ipv6 nd raguard policy` (platform-specific) |
| NTP | `show ntp associations`, `show ntp status` |

In Packet Tracer: build router-on-a-stick with two VLANs, then add a static route with AD 250 as a backup to an OSPF route, shut the OSPF link, and watch `show ip route` change.

### 4.5 Checking what an AI (or a colleague) told you

| Claim | What to check | Why the claim can be wrong |
|---|---|---|
| "Traffic to 192.0.2.77 uses the EIGRP route because it has the best AD" | `show ip route 192.0.2.77` | A more specific route from any protocol wins first; AD only compares routes for the same prefix |
| "IPv6 is disabled, so RA attacks do not apply" | `ip -6 addr` on a few endpoints, RA guard config on access switches | IPv6 is on by default in modern OSes; "not deployed" is not "disabled" |
| "No traffic to the IOC 192.0.2.33" | Also search the NAT64 form (`<your NAT64 /96 prefix>` + `c000:221`, for example `2001:db8:64::c000:221`, or the same suffix under `64:ff9b::/96`), and IPv6 logs at all | NAT64 and dual-stack traffic carry the same destination in IPv6 form |
| "The sign-in was blocked by geofencing, so the account is safe" | Later successful sign-ins, their ASN, device and MFA result | The attacker may retry from an allowed country through a proxy |
| "Impossible travel: GB to US in 20 minutes" | ASN of both IPs vs your SASE/VPN egress list | SASE egress IPs geolocate to the provider's region |
| "Packet loss means a DDoS" | Interface errors (duplex), utilisation, QoS drops, the time pattern | Duplex mismatch and congestion during backups look the same at first |
| "QoS is configured" | Marks (EF?), priority queue, trust boundary, shaper to the contract | A policy that never engages, or trusts every PC, is "configured" and useless |
| "VXLAN keeps tenants separated" | Who can send UDP 4789 to the VTEPs; encryption on untrusted links | The VNI is a label, not authentication |
| "Time is fine, NTP is configured" | Stratum (16?), offset, which sources, NTS or authentication | A device can be configured for NTP and still be unsynchronised |

Ask the tool to show the command output or the log rows behind the claim, then run one yourself.

### Break it yourself

1. In a copy of `demo_modern.py`, add `rs.Route("192.0.2.64/26", "198.51.100.8", "static", ad=130)`. Predict the next hop for `192.0.2.77` before running it. (Hint: RIP has AD 120.)
2. Give two OSPF routes the same metric and look at the `note` line. What does ECMP mean for a packet capture taken on only one of the two paths?
3. Change `qos_good.json` so voice uses DSCP 34. Which rule fires? Then set `"trust": "endpoint"`: why is that one rated high?
4. Call `npc.negotiate(npc.Port("a", 100, "half"), npc.Port("b"))`. Is this a mismatch? Why can a "working" half-duplex link still be a problem?
5. Add a rule to `ra_guard_findings` that flags an RA whose M flag is set when the network uses SLAAC only (`"m_flag": true` in the event), with a test.
6. Use `npc.tcp_window_limit_mbps` to find the window you need for 100 Mbps at 80 ms RTT. Compare with `npc.bdp_bytes(100, 80)`.

---

## 5. Practice platforms

- **Cisco Packet Tracer** (free with a Networking Academy account): router-on-a-stick, floating static routes, EtherChannel/LACP, voice VLANs, basic QoS and IPv6 SLAAC labs.
- **GNS3 / EVE-NG** with vendor images you are licensed for: VXLAN/EVPN and IPv6 first-hop security labs.
- **TryHackMe / HTB Academy:** networking and network-attack modules (search for IPv6 and MITM rooms; names change).
- **Wireshark sample captures** (wiki.wireshark.org SampleCaptures): IPv6 neighbour discovery, VXLAN and RTP streams; use *Telephony > RTP > RTP Streams* to see jitter and loss.
- **Professor Messer's free Network+ N10-009 videos** follow the objective numbers in this lesson's header (check the current playlist).

---

## 6. Three realistic scenarios

1. **The quiet IPv6 router.** EDR shows a dozen laptops on one floor with a new IPv6 default gateway and DNS server, all `fe80::` addresses from the same MAC. The network team says "we don't run IPv6". *Investigate:* the switch port of that MAC (the MAC address table), the RA guard config (none), DNS logs from those laptops. *Finding:* a contractor laptop running an attack tool answering as an IPv6 router and DNS server. *Do:* isolate the port, enable RA guard and DHCPv6 guard on all access ports, add a detection for new IPv6 default routes on endpoints, and decide deliberately whether IPv6 stays enabled.
2. **The branch that broke out.** A branch moved to SD-WAN with local internet breakout. Three months later, an incident shows malware downloads from that branch that no proxy log contains. *Finding:* the SaaS breakout policy sent "all internet" direct, skipping the SWG. *Do:* route branch internet through the SSE service (or the branch firewall's inspection), forward SD-WAN orchestrator audit logs and branch firewall logs to the SIEM, and add a control test: a fake EICAR download from each branch must be blocked and logged.
3. **The 5 Mbps replication.** A database standby 1,500 km away lags hours behind; the AI triage summary says "possible exfiltration throttling or attack on the WAN". *Investigate:* RTT (about 30 ms), link utilisation (low), TCP window in a pcap (64 KB, no window scaling: a middlebox strips the option). *Finding:* window / RTT = about 17 Mbps ceiling per flow; physics, not attack. *Do:* fix the middlebox, check the RPO, and close the ticket with the evidence. Then check the AI tool's sources: it never looked at the window.

---

## 7. Common mistakes

- Comparing metrics between different routing protocols, or forgetting that the longest prefix decides before AD.
- Forgetting a floating static route needs a higher AD than the dynamic route it backs up.
- Hard-coding speed and duplex on one side only.
- Treating a VLAN, a VNI or a SASE egress IP as an identity.
- Running dual stack with IPv4-only firewall rules, logging, or IOC searches.
- "We don't use IPv6" without RA guard or a tested decision to disable it.
- Trusting DSCP marks from every PC; no shaper to the provider's contract; putting video and voice in one large priority queue.
- Expecting LACP to make one transfer faster.
- Management on the user VLAN; a console server or modem with default credentials; no jump host.
- Believing a country block stops a determined attacker.
- Using geostationary satellite, a congested link, or Wi-Fi interference as "it must be an attack" without measuring.
- No NTP monitoring: a stratum 16 device silently writing wrong timestamps into evidence.

---

## 8. Interview questions

<details><summary><b>Q1. What are the control, data and management planes? Which one does SDN centralise?</b></summary>
The data plane forwards packets; the control plane decides the paths (routing protocols, spanning tree); the management plane configures and monitors (SSH, APIs, SNMP). SDN moves the control plane to a central controller that programs the devices. That makes the controller and its API a high-value target: protect it like a domain controller.
</details>

<details><summary><b>Q2. What does SD-WAN change for security monitoring?</b></summary>
Branches use several internet links with encrypted overlays and often break out to the internet locally, so the HQ firewall and proxy no longer see branch web traffic. You need cloud security (SSE/SASE) or local inspection, and you must collect orchestrator audit logs, tunnel events and branch firewall logs. The orchestrator itself needs MFA and admin role control.
</details>

<details><summary><b>Q3. What is VXLAN and why do data centres use it?</b></summary>
It carries layer 2 frames inside UDP (port 4789) across a routed network, with a 24-bit VNI giving about 16 million segments instead of 4094 VLANs. VTEPs encapsulate and decapsulate. It lets workloads keep their addresses across racks and data centres and scales multi-tenant fabrics. It adds about 50 bytes, so the underlay needs a larger MTU, and it has no built-in authentication or encryption.
</details>

<details><summary><b>Q4. ZTNA vs VPN?</b></summary>
A VPN puts the user on the network; after that, network rules decide what they can reach. ZTNA gives access to one application at a time after checking identity, device and context, and the user never gets a network-level path. Lateral movement from a compromised laptop is much harder with ZTNA, and the logs are per application.
</details>

<details><summary><b>Q5. Name the parts of SASE and SSE.</b></summary>
SSE is the cloud-delivered security: secure web gateway, CASB, ZTNA and firewall as a service (often with DLP). SASE is SSE plus SD-WAN, delivered together. Both are industry terms, not standards; NIST SP 800-215 discusses them.
</details>

<details><summary><b>Q6. NAS vs SAN? Where do iSCSI and FCoE fit?</b></summary>
NAS shares files over SMB or NFS on the IP network. A SAN presents block devices (LUNs). Fibre Channel is the classic SAN fabric; iSCSI carries SCSI over TCP (port 3260); FCoE carries FC frames directly in lossless Ethernet and is not routable. Secure iSCSI with CHAP and a separate network; secure FC with zoning and LUN masking.
</details>

<details><summary><b>Q7. How does a CDN change what you see in web logs?</b></summary>
The origin sees CDN edge IPs; the real client IP is in a forwarding header added by the CDN, which you should only trust for requests that really came from the CDN's ranges. Also make sure the origin accepts traffic only from the CDN, or attackers bypass its WAF and DDoS protection.
</details>

<details><summary><b>Q8. Policing vs shaping?</b></summary>
Policing drops (or re-marks) traffic above the rate: no delay, but loss. Shaping buffers the excess and sends it later: no loss up to the buffer, but delay and jitter. Shape outbound at your WAN edge to the provider's contracted rate so your queues decide what gets dropped.
</details>

<details><summary><b>Q9. What DSCP value is voice and why does the trust boundary matter?</b></summary>
EF, decimal 46, in a strict-priority queue. If you trust marks from PCs, anyone (or any malware) can mark bulk traffic EF and starve calls; trust phones and re-mark everything else at the access switch.
</details>

<details><summary><b>Q10. How does a host get an IPv6 address with SLAAC, and where does its gateway come from?</b></summary>
It receives a router advertisement with a /64 prefix (autonomous flag set), builds an interface ID (stable privacy or temporary random, or EUI-64 on older systems), checks for duplicates with a neighbour solicitation, and uses the address. The default gateway is the router's link-local address from the RA. DHCPv6 can add DNS (stateless) or assign addresses (stateful), but never the gateway.
</details>

<details><summary><b>Q11. Name the IPv6 address types you would see on a laptop.</b></summary>
A link-local `fe80::` address, one or more global unicast addresses (a stable one and temporary ones), possibly a unique local `fd00::/8` address, plus multicast groups such as all-nodes `ff02::1` and the solicited-node groups. Loopback is `::1`.
</details>

<details><summary><b>Q12. What is a rogue RA attack and how do you stop it?</b></summary>
A host sends router advertisements claiming to be the router (and often a DNS server). Every host on the VLAN starts using it, putting the attacker on-path, even on networks that "do not use IPv6". Stop it with RA guard on access ports (plus DHCPv6 guard), using switches that also catch RAs hidden behind extension headers or fragments, and detect new IPv6 default routes on endpoints.
</details>

<details><summary><b>Q13. Dual stack vs tunnelling vs NAT64?</b></summary>
Dual stack runs both protocols everywhere (simplest, but double the rules and logs). Tunnelling carries IPv6 inside IPv4 across IPv4-only parts (legacy automatic tunnels such as 6to4 and Teredo should be blocked). NAT64 with DNS64 lets IPv6-only clients reach IPv4-only servers by embedding the IPv4 address in an IPv6 prefix such as `64:ff9b::/96`; your IOC searches must cover that form.
</details>

<details><summary><b>Q14. What do NTP strata 1 and 16 mean? What does NTS add?</b></summary>
Stratum 1 is a server directly attached to a reference clock; each hop adds one; 16 means unsynchronised. NTS adds authentication and integrity to NTP: a TLS 1.3 key exchange on TCP 4460, then authenticated NTP packets, so time replies cannot be forged.
</details>

<details><summary><b>Q15. When do you need PTP instead of NTP?</b></summary>
When you need sub-microsecond accuracy: financial trading timestamps, mobile networks, power grids, broadcast and industrial systems. PTP (IEEE 1588) uses a grandmaster clock and hardware timestamping, with boundary or transparent clocks in switches. NTP's milliseconds are fine for logs.
</details>

<details><summary><b>Q16. A router has a /24 from EIGRP and a /26 from RIP that both contain the destination. Which is used?</b></summary>
The RIP /26, because the longest prefix wins when forwarding. AD (90 vs 120) only decides between routes for the same prefix. If both were /24, EIGRP would win on AD; between two OSPF /24s, the lower cost would win.
</details>

<details><summary><b>Q17. What is a floating static route?</b></summary>
A static route configured with a higher AD than the dynamic route for the same prefix (for example 250 against OSPF's 110). It stays out of the routing table until the dynamic route disappears, then takes over: a simple backup path.
</details>

<details><summary><b>Q18. What is router-on-a-stick?</b></summary>
One router interface trunked to a switch and split into 802.1Q subinterfaces, one per VLAN, each acting as that VLAN's gateway. It is cheap but the trunk is a bottleneck; layer 3 switches with SVIs do the same in hardware. It is also where inter-VLAN filtering must happen.
</details>

<details><summary><b>Q19. Two 10 Gbps links are bundled with LACP. Why does one file copy still run at 10 Gbps at most?</b></summary>
Link aggregation hashes each flow to one member link to keep packets in order. A single flow uses one member; many flows spread across the bundle. Members must match in speed, duplex and VLAN settings.
</details>

<details><summary><b>Q20. What is a voice VLAN and how can an attacker abuse it?</b></summary>
A tagged VLAN on an access port for the IP phone, while the PC uses the untagged data VLAN; the switch announces it with CDP or LLDP-MED and trusts the phone's QoS marks. An attacker can pretend to be a phone to join that VLAN, which is often less filtered. Use 802.1X for phones and ACLs that let the voice VLAN reach only call servers.
</details>

<details><summary><b>Q21. How do you recognise a duplex mismatch?</b></summary>
Link up, small pings fine, throughput terrible under load. The half-duplex side shows late collisions; the full-duplex side shows CRC errors and runts. Cause is usually one side hard-coded and the other on auto. Set both to auto (or both to the same fixed values).
</details>

<details><summary><b>Q22. In-band vs out-of-band management? What is a jump box for?</b></summary>
In-band uses the production network, so you lose access when the network breaks; out-of-band uses a separate path (management network, console servers, modems) that still works. A jump box is the single, hardened, MFA-protected and recorded host from which admins reach the management plane; device logins from anywhere else are alerts.
</details>

<details><summary><b>Q23. What is geofencing and what are its limits?</b></summary>
Allowing, blocking or changing behaviour by location: IP geolocation for conditional access and firewall country blocks, device GPS for MDM rules. IP location is approximate and bypassed with VPNs and proxies in an allowed country; SASE egress IPs appear in the provider's region; GPS can be spoofed on rooted devices. Use it as one signal with identity and device checks, not as proof.
</details>

<details><summary><b>Q24. Bandwidth vs throughput, and why is a 1 Gbps link giving one transfer 5 Mbps?</b></summary>
Bandwidth is capacity; throughput is what gets through. One TCP flow cannot exceed window / RTT: a 64 KB window at 100 ms RTT is about 5.2 Mbps whatever the link speed. Check window scaling, RTT, loss and the bottleneck link before calling it an attack.
</details>

<details><summary><b>Q25. Calls are choppy at one branch every afternoon. How do you troubleshoot?</b></summary>
Measure jitter, loss and latency; find the bottleneck link and its utilisation and drops; check interface errors to rule out physical faults; check QoS (voice EF, priority queue, trust boundary, shaper to the contract). Then check what is filling the link (flow data): a backup, or an unexpected upload that needs a security look.
</details>

---

## 9. Checklist

- [ ] I can name the three planes and say what an attacker gains from each, and why the SDN controller and SD-WAN orchestrator need crown-jewel protection.
- [ ] I can explain VXLAN (VNI, VTEP, UDP 4789, 50 bytes) and why the VNI is not a trust boundary.
- [ ] I can place ZTNA, SWG, CASB and FWaaS in SSE and SASE, and name NIST's PE, PA and PEP.
- [ ] I can choose NAS or SAN and secure iSCSI and FC.
- [ ] I can say what a CDN changes in web logs and how attackers bypass it.
- [ ] I can read a QoS policy: marks (EF 46), queues, policing vs shaping, trust boundary, shaper to contract.
- [ ] I can list IPv6 address types, build an EUI-64 address by hand, and explain SLAAC vs stateless vs stateful DHCPv6.
- [ ] I can explain dual stack, tunnelling and NAT64, and convert a NAT64 address back to IPv4.
- [ ] I can explain rogue RAs, RA guard and its evasion.
- [ ] I know NTP strata (1 and 16), what NTS adds, and when PTP is needed.
- [ ] I can work out the route a router uses: longest prefix, then (for the same prefix) AD, then metric; and I know floating static routes.
- [ ] I can explain subinterfaces, LACP hashing, voice VLANs and duplex mismatch symptoms.
- [ ] I can separate in-band from out-of-band management and say what a jump host is for.
- [ ] I can explain geofencing by IP and by GPS and their limits.
- [ ] I can compute BDP and the TCP window ceiling, and I ran `demo_modern.py` and one "break it yourself" change.
- [ ] I answered the questions without looking.

---

## 10. References

- CompTIA Network+ (N10-009) and its exam objectives: https://www.comptia.org/en-us/certifications/network/ · CompTIA Security+ V8 (SY0-801): https://www.comptia.org/en-us/certifications/security/v8/
- RFC 7426, SDN layers and architecture terminology (IRTF, 2015): https://www.rfc-editor.org/rfc/rfc7426
- RFC 7348, VXLAN (2014): https://www.rfc-editor.org/rfc/rfc7348 · RFC 8926, Geneve: https://www.rfc-editor.org/rfc/rfc8926 · AWS VPC Traffic Mirroring packet format: https://docs.aws.amazon.com/vpc/latest/mirroring/traffic-mirroring-packet-formats.html
- NIST SP 800-207, Zero Trust Architecture (August 2020): https://csrc.nist.gov/pubs/sp/800/207/final · NIST SP 800-215, Guide to a Secure Enterprise Network Landscape (November 2022): https://csrc.nist.gov/pubs/sp/800/215/final
- RFC 7143, iSCSI (2014): https://www.rfc-editor.org/rfc/rfc7143 · IANA service names and port numbers: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml
- RFC 2474 (DSCP field): https://www.rfc-editor.org/rfc/rfc2474 · RFC 2597 (AF): https://www.rfc-editor.org/rfc/rfc2597 · RFC 3246 (EF): https://www.rfc-editor.org/rfc/rfc3246 · RFC 4594 (DiffServ service classes): https://www.rfc-editor.org/rfc/rfc4594 · ITU-T Recommendation G.114, *One-way transmission time* (05/2003, amended 11/2009), on the ITU website
- RFC 4291 (IPv6 addressing): https://www.rfc-editor.org/rfc/rfc4291 · RFC 5952 (text representation): https://www.rfc-editor.org/rfc/rfc5952 · RFC 4193 (ULA): https://www.rfc-editor.org/rfc/rfc4193 · RFC 6164 (/127 links): https://www.rfc-editor.org/rfc/rfc6164
- RFC 4861 (Neighbor Discovery): https://www.rfc-editor.org/rfc/rfc4861 · RFC 4862 (SLAAC): https://www.rfc-editor.org/rfc/rfc4862 · RFC 7217 (stable privacy IIDs): https://www.rfc-editor.org/rfc/rfc7217 · RFC 8064: https://www.rfc-editor.org/rfc/rfc8064 · RFC 8981 (temporary addresses): https://www.rfc-editor.org/rfc/rfc8981 · RFC 8106 (RDNSS): https://www.rfc-editor.org/rfc/rfc8106
- RFC 9915, DHCPv6 (January 2026, obsoletes RFC 8415): https://www.rfc-editor.org/rfc/rfc9915
- RFC 4213 (dual stack and configured tunnels): https://www.rfc-editor.org/rfc/rfc4213 · RFC 6052 (IPv4-embedded IPv6, 64:ff9b::/96): https://www.rfc-editor.org/rfc/rfc6052 · RFC 6146 (NAT64): https://www.rfc-editor.org/rfc/rfc6146 · RFC 6147 (DNS64): https://www.rfc-editor.org/rfc/rfc6147 · RFC 7526 (6to4 relay anycast deprecated): https://www.rfc-editor.org/rfc/rfc7526
- RFC 6105 (RA guard): https://www.rfc-editor.org/rfc/rfc6105 · RFC 7113 (RA guard evasion and fixes): https://www.rfc-editor.org/rfc/rfc7113
- RFC 5905 (NTPv4): https://www.rfc-editor.org/rfc/rfc5905 · RFC 8915 (NTS, 2020): https://www.rfc-editor.org/rfc/rfc8915 · IEEE 1588-2019, *Standard for a Precision Clock Synchronization Protocol for Networked Measurement and Control Systems*, published by the IEEE Standards Association
- Cisco support document 15986, *What Is Administrative Distance?* (default AD table; also explains that AD is used when installing routes and longest prefix match when forwarding), on Cisco's support site
- IEEE 802.1AX-2020, *Link Aggregation* (the LACP standard; the 802.1 working group pages list its history from 802.3ad), published by the IEEE Standards Association
- Microsoft Entra Conditional Access network/location condition: https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network
- Previous: [Physical layer, operations and resilience](10-physical-layer-operations-and-resilience.md) · Back to the [module README](README.md) · Next module: [03 Security foundations](../03-security-foundations/README.md)
