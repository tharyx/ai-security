# Lesson 6: Firewalls, NAT, VPN, Proxies and IDS/IPS

> **Module:** 02 Networking · **Week:** 4 · **Time:** ~6 hours
> **You will:** explain the main network security devices (including firewall vs NGFW vs WAF and where each sits in the cloud), and use a firewall-log analyzer to find port scans, denied-traffic spikes and traffic to rare ports.
> **Maps to:** CompTIA Network+ N10-009 domain 4 (network security) · Security+ SY0-701/801 (network security appliances) · SC-200 and Splunk (firewall log detections)

---

## 1. Why it matters in a SOC / cloud-security job

Firewall and proxy logs are the largest log source in many SOCs. Typical first alerts: a port scan, a spike of denied traffic, an allowed connection to a strange port. You also meet VPN logs (who connected from where) and IDS/IPS alerts. Understanding what each device can and cannot see lets you judge an alert quickly.

## 2. Understand it

![Network security devices in a typical network](../../images/cyb-02-security-zones.svg)

### 2.1 Firewalls

| Type | Looks at | Example | Limit |
|---|---|---|---|
| Packet filter (stateless) | IP, port, protocol per packet | Simple ACL | No memory of connections |
| **Stateful** | Tracks connections: lets replies in for allowed outbound traffic | Most firewalls, cloud security groups | Does not read application content |
| **Next-generation (NGFW)** | App awareness, user identity, IPS, TLS inspection | Palo Alto, Fortinet, Check Point | Cost and tuning; decryption needs approval |
| **WAF** (web application firewall) | HTTP requests (layer 7) | Azure WAF, AWS WAF | Protects web apps against injection and bots |
| Host firewall | One computer | Windows Defender Firewall, `ufw` | Needs central management |

**Rule design:**

- **Default deny**, then allow what is needed. Rules are read top to bottom. First match wins.
- A rule is: source, destination, port/protocol, action (allow/deny), logging on or off.
- Log **denies** and also **allows** on sensitive zones. Review old rules (rule bloat is a risk).
- A **DMZ** holds public-facing servers, separated from the internal network.

#### 2.1.1 Firewall vs NGFW vs WAF

Interviewers ask this a lot. The simple test is: **what can the device see, and what can it decide on?**

**Traditional firewall (OSI layers 3-4).**

- Filters on **source and destination IP, port and protocol**. Rules are ACLs: allow or deny, first match wins.
- **Segments** the network: between VLANs, between VRFs (separate routing tables on the same router), between zones such as user, server and DMZ. See [lesson 5](05-routing-switching-vlans.md).
- **Stateless** filters check each packet on its own (router ACLs, AWS NACLs). **Stateful** firewalls remember connections and allow the replies (most firewalls, security groups, NSGs).
- **Blind spot:** it cannot tell *what* runs on a port. "Allow TCP 443" allows a browser, a VPN tunnel and malware C2, because they all look the same to it.

**Next-generation firewall, NGFW (layers 3-7).** Everything above, plus:

- **Application awareness:** it identifies the application from the traffic itself, not from the port. So it can allow "Microsoft 365" and block "personal file sharing", even though both use 443.
- **Built-in IPS:** it can block known attack patterns in line (see [2.5](#25-ids-and-ips)).
- **URL filtering and malware control:** it blocks by web category or reputation, scans files, and with some vendors sends unknown files to a sandbox (verify per product).
- **User and application identity:** it links to the directory (Active Directory, Entra ID) so a rule can say "Finance group may use the payroll app", not just "10.20.0.0/24 may use port 443".
- **TLS inspection:** to see inside encrypted traffic it must decrypt it, using a company CA certificate trusted by endpoints. That needs legal and privacy approval and an exclusion list (banking, health). Without it, an NGFW sees only metadata such as SNI, certificate and volume.

**Web application firewall, WAF (layer 7, HTTP/HTTPS only).**

- Sits **in front of web apps and APIs**, usually as a reverse proxy, CDN edge or load balancer feature. It terminates TLS so it can read the request.
- Inspects the **HTTP request**: method, URL, query string, headers, cookies, body. It blocks **SQL injection, cross-site scripting (XSS)**, path traversal, known exploit strings, bad bots, and floods (rate limiting).
- Uses **managed rules and signatures** (the **OWASP Core Rule Set, CRS**, is the best-known open rule set; many WAFs use it or build on it), **anomaly scoring** (many small signs add up to a block), and **behaviour or bot detection**.
- Has two modes: **detection** (log only) and **prevention** (block). New WAFs start in detection to find false positives, then move to prevention.
- Cloud examples (verify features and names at source): **AWS WAF** (on CloudFront, Application Load Balancer, API Gateway), **Azure WAF** on **Application Gateway** or **Front Door**, **Cloudflare WAF**, and **Google Cloud Armor**.
- **Blind spot:** it protects only HTTP/S. It does nothing for SSH, RDP or database ports, and it does not fix insecure code. It only makes the bug harder to reach.

| | Traditional firewall | NGFW | WAF |
|---|---|---|---|
| **OSI layers** | 3-4 | 3-7 | 7 (HTTP/S) |
| **Decides on** | IP, port, protocol, connection state | The above + application, user, URL category, file, IPS signature | HTTP method, path, headers, body, rate, bot score |
| **Protects** | Networks and segments | Users and networks (outbound and between zones) | Web apps and APIs (inbound) |
| **Typical place** | Network edge, between VLANs/VRFs, host firewall | Internet edge, data-centre core, cloud hub network | In front of the web tier: CDN, reverse proxy, app gateway |
| **Cloud examples** | Security groups, NSGs, NACLs | Azure Firewall Premium, AWS Network Firewall (closest built-in services), Palo Alto VM-Series, FortiGate-VM | AWS WAF, Azure WAF (App Gateway / Front Door), Cloudflare, Cloud Armor |
| **Blind spot** | What app runs on an allowed port | Encrypted traffic without TLS inspection | Everything that is not HTTP; logic bugs in the app |
| **Log the analyst reads** | Allow/deny with 5-tuple (the lab format) | App, user, URL category, threat name | Rule ID, matched field, client IP, action (log/block) |

**DBA analogy.** A traditional firewall is `TCP.INVITED_NODES`: *which host* may connect. An NGFW also knows *which program and which OS user* is connecting, like checking `PROGRAM` and `OSUSER` in `V$SESSION`. A WAF reads *the statement itself*, like a database firewall (for example Oracle Database Firewall) that blocks a dangerous SQL text.

**Where each sits in a cloud architecture.**

```text
Internet
   |
[WAF]  AWS WAF on CloudFront/ALB  |  Azure WAF on Front Door/App Gateway  |  Cloudflare
   |
[L7 load balancer] --> web subnet  (security group / NSG: 443 from the WAF only)
                          |
                       app subnet  (SG / NSG: app port from the web subnet only)
                          |
                       DB subnet   (SG / NSG: 1521 or 1433 from the app subnet only)

Outbound from all subnets --> hub network --> [central firewall: Azure Firewall Premium
                                               or AWS Network Firewall] --> Internet
                                               (egress allow-list, FQDN/URL filtering, IDPS,
                                                TLS inspection where licensed and approved)
```

| Cloud control | Layer | Job | AWS | Azure |
|---|---|---|---|---|
| Security group / NSG | 3-4, stateful | Micro-segmentation per instance, NIC or subnet | Security group | Network security group (NSG), application security group |
| Subnet ACL | 3-4, stateless | Coarse subnet guardrail | Network ACL | (NSG on the subnet does this job) |
| Central network firewall | 3-7 | Egress control, east-west inspection, IDPS | AWS Network Firewall (stateful, Suricata-compatible rules, domain lists) | Azure Firewall; the **Premium** SKU adds IDPS, TLS inspection, URL filtering and web categories (verify SKU features) |
| WAF | 7 | Protect public web apps and APIs | AWS WAF | Azure WAF on Application Gateway or Front Door |

See [cloud networking](08-cloud-networking.md#22-security-group-and-nsg-rules) for SG/NSG rules and [module 10 lesson 04](../10-cloud-security/04-network-and-data-protection.md) for private endpoints.

**They are not alternatives: you layer them.** A request to a public app passes the **WAF** (bad HTTP), then the **security group/NSG** (wrong source or port), and the server's outbound traffic passes the **central firewall/NGFW** (C2 and exfiltration). Each one stops what the others cannot see. This is defence in depth: see [network security as a layer](../03-security-foundations/07-defense-in-depth-and-control-testing.md#27-layer-4-network-security).

**Common mistakes with these three:**

- **WAF in detection-only mode forever.** It was meant to be for two weeks of tuning, and two years later it still blocks nothing. Set a date to switch to prevention, review the false positives, and add narrow exclusions (one rule, one parameter, one path), not "disable the rule set".
- **Any/any rules.** "Allow any source, any port" to fix an urgent outage, never removed. Every rule needs an owner, a reason and a review date.
- **TLS not inspected.** An NGFW without decryption sees only metadata, and a WAF that does not terminate TLS sees nothing. Decide where inspection happens, and document the exclusions.
- **WAF bypass through the origin.** The app server also accepts traffic directly from the internet, so attackers skip the WAF. Allow inbound to the origin only from the WAF or CDN (service tags, managed prefix lists, or a secret header check).
- **WAF logs not in the SIEM.** Blocks and matches are good detection data. Send them to Sentinel or Splunk ([module 06](../06-siem-sentinel-splunk/README.md)).

**Mini scenario.** The WAF (detection mode) logs 300 SQL injection rule matches on `/api/login` from `203.0.113.50` in ten minutes, and the app answered most with HTTP 200. *Investigate:* were any responses unusually large or slow (possible data returned)? Check the database audit log for errors or odd queries at those times, and whether the IP touched other paths. *Do:* block the IP or rate-limit the path, ask the app team to check that the login query is parameterised, and put that rule group into prevention mode after a short false-positive check.

### 2.2 NAT (Network Address Translation)

NAT rewrites addresses at the edge.

| Type | What it does |
|---|---|
| **SNAT / PAT** (overload) | Many private hosts share one public IP; ports tell them apart |
| **DNAT** (port forwarding) | Outside address:port maps to an inside server |
| Static NAT | One-to-one mapping |

NAT is **not a security control by itself**. It hides internal addressing, but a stateful firewall does the real work. For analysts, NAT means the *source IP in an external log is the firewall's public IP*. To find the real host, use the firewall's NAT logs or the proxy logs.

### 2.3 VPN

A **VPN** builds an encrypted tunnel.

| Type | Use | Protocols |
|---|---|---|
| Remote-access | A person to the company | SSL/TLS VPN, IPsec/IKEv2, WireGuard |
| Site-to-site | Office to office, on-prem to cloud | IPsec |
| **Split tunnel** | Only company traffic goes through the VPN | Faster, but the user's other traffic is unprotected |
| Full tunnel | Everything goes through the VPN | Easier to monitor |

Detections: impossible travel (a login from two far places in a short time), logins at odd hours, MFA fatigue, a VPN login followed at once by admin tools. Vulnerable VPN gateways are a favourite attacker entry: patch quickly.

### 2.4 Proxies

- **Forward proxy:** users go through it to reach the internet. It filters, caches and *logs URLs*. Great for SOC work.
- **Reverse proxy:** sits in front of servers (load balancing, TLS termination, WAF).
- Transparent vs explicit proxy: transparent needs no browser setting.
- Proxy logs show user, URL, category, bytes. A host uploading gigabytes to a new file-sharing site is a data-theft clue.

### 2.5 IDS and IPS

| | IDS | IPS |
|---|---|---|
| Position | Out of band (a copy of traffic via TAP/SPAN) | In line |
| Action | Alert | Alert and **block** |
| Risk | Missed attacks if no one reads alerts | A false positive can block real traffic |
| Examples | Snort, Suricata, Zeek (network analysis) | Suricata inline, NGFW IPS |

Detection methods: **signature** (known patterns), **anomaly** (unusual behaviour), **heuristic**. Terms: **true positive** (real attack, alert), **false positive** (alert, no attack), **false negative** (attack, no alert; the dangerous one), **true negative**.

### 2.6 Related controls

NAC (network access control, 802.1X), DLP (data loss prevention), NDR (network detection and response), SASE/SSE (cloud-delivered security, ZTNA). Zero trust: verify each request, least privilege, assume breach.

## 3. From DBA to security

| You know | Security use |
|---|---|
| `TCP.INVITED_NODES` in `sqlnet.ora` | A host allow-list, like a firewall rule in the database |
| Oracle Connection Manager (CMAN) as a gateway | A proxy/firewall for database traffic |
| Auditing failed logins (ORA-01017) and failed connections | Denied-traffic logs; spikes = attack or misconfiguration |
| Baselining in AWR: "is this load normal?" | Baselining denied traffic per minute (the lab does exactly this) |

## 4. Hands-on

### 4.1 The lab: firewall log analyzer

File [`lab/firewall_analyzer.py`](lab/firewall_analyzer.py). Log format (one line per event):

```text
2026-11-02T09:00:01Z DENY TCP 203.0.113.9:44012 -> 192.0.2.10:22
```

| Function | Idea | Defaults |
|---|---|---|
| `detect_port_scans` | One source touches many different ports on one target within a short time | >= 15 ports in 60 s |
| `detect_denied_spikes` | Per-minute DENY count compared with the median (a baseline) | >= 3x median and >= 20 |
| `detect_rare_ports` | ALLOWED traffic to a port not on the known list, seen only a few times | <= 3 hits |

```bash
.venv/Scripts/python cybersecurity-track/02-networking/lab/demo.py
```

The firewall part of the real output:

```text
=== 2. Firewall log ===
215 events parsed
high    port_scan     203.0.113.9    203.0.113.9 probed 30 different ports on 198.51.100.10 within 60s
medium  denied_spike  09:03          33 denied connections in one minute (median is 3)
medium  denied_spike  09:06          23 denied connections in one minute (median is 3)
medium  denied_spike  09:07          25 denied connections in one minute (median is 3)
medium  rare_port     port 4444      2 allowed connection(s) to uncommon port 4444 from 192.0.2.33
```

Reading it:

- `203.0.113.9` swept 30 ports in 30 seconds: a scan. The `09:03` spike is the *same* scan (33 denies in that minute), so the two alerts are one story.
- `09:06` and `09:07`: 45 denied connections to port 3389 from five sources. Looks like an RDP attack from several IPs: a distributed attempt.
- `192.0.2.33` was **allowed** to reach port 4444 twice. The firewall did not stop it, so this needs a human look. It is the most important line, because it was a *permit*.
- Normal clients to 443, 80, 53 and 1521 produce no alerts. The parser also skipped a comment line and a garbage line.

The tests cover the parser, a normal client that must not trigger a scan alert, a slow scan outside the time window, a denied-only port that must not appear in "rare", and known ports that must not be rare.

```bash
.venv/Scripts/python -m pytest cybersecurity-track/02-networking
```

**Break it yourself:** (a) set `min_ports=40`. Does the scan disappear? What does that teach you about thresholds? (b) Add a rule that flags an *allowed* connection from the internet to port 1521. (c) Add `detect_beaconing`: the same source and destination at regular intervals (hint: standard deviation of the gaps).

### 4.2 Free tools (optional)

- **Windows Defender Firewall** > Advanced > turn on logging; **`ufw`** in WSL.
- **Suricata** or **Zeek** in a VM, with the free Emerging Threats rules, on a pcap you have. Heavy, so use a VM with 2 GB.
- **pfSense** or **OPNsense** in a VM to see a real firewall UI.

## 5. Practice platforms

- **TryHackMe:** search "Firewalls", "Snort", "Zeek", "Suricata", and the SOC Level 1 network analysis rooms.
- **HTB Academy:** modules on network traffic analysis and IDS/IPS in the SOC Analyst path (check names in the catalogue).

## 6. Three realistic scenarios

1. **Port scan from the internet.** A single IP hits 1,000 ports. *Meaning:* reconnaissance, usually automated. *Do:* confirm nothing was allowed through, check if the IP appears elsewhere (other hosts, other days), block or rate-limit, and look for follow-up attempts. A scan alone is rarely an incident, but a scan then a successful login is.
2. **VPN login from two countries.** The same user connects from two places 20 minutes apart. *Investigate:* IPs, device IDs, MFA events. *Do:* revoke sessions, reset the password and MFA, check mail rules and data access.
3. **Allowed outbound to a rare port.** As in the lab: the host `192.0.2.33` reached `198.51.100.10:4444`. *Investigate:* what process (EDR), what else happened, destination reputation. *Do:* isolate if suspicious, add an egress rule so only needed ports leave.

## 7. Common mistakes

- Only logging denies. Allowed traffic to sensitive ports is just as important.
- "Any-any" allow rules that stay forever.
- Treating NAT as security.
- Putting an IPS inline without tuning, then blocking business traffic.
- Not controlling *outbound* traffic (egress). Attackers use it for C2.
- Trusting thresholds blindly. A busy vulnerability scanner will look like an attacker. Maintain an allow-list for your own scanners.

## 8. Interview questions

<details><summary><b>Q1. Stateful vs stateless firewall?</b></summary>
A stateful firewall tracks connections and allows replies automatically. A stateless one checks each packet alone against rules.
</details>

<details><summary><b>Q2. What is a DMZ?</b></summary>
A separate network zone for public-facing servers, between the internet and the internal network, so a hacked web server does not sit directly in the internal network.
</details>

<details><summary><b>Q3. What is NAT, and is it a security control?</b></summary>
It rewrites addresses so many private hosts can share public IPs. It hides internal addressing but is not a real security control. The firewall rules do the protecting.
</details>

<details><summary><b>Q4. IDS vs IPS?</b></summary>
An IDS watches a copy of traffic and alerts. An IPS sits in line and can also block.
</details>

<details><summary><b>Q5. Explain true positive, false positive, false negative.</b></summary>
True positive: a real attack was alerted. False positive: an alert with no attack. False negative: a real attack without an alert (most dangerous).
</details>

<details><summary><b>Q6. Forward proxy vs reverse proxy?</b></summary>
A forward proxy represents users going out. A reverse proxy represents servers receiving requests (load balancing, TLS, WAF).
</details>

<details><summary><b>Q7. What is a WAF and what does it protect against?</b></summary>
A web application firewall filters HTTP traffic. It helps against SQL injection, cross-site scripting and bot abuse. It does not replace secure code.
</details>

<details><summary><b>Q8. Site-to-site VPN vs remote-access VPN?</b></summary>
Site-to-site connects two networks (often IPsec). Remote-access connects one user device to the network.
</details>

<details><summary><b>Q9. Scenario: the firewall shows 50 denied packets to 50 different ports from one IP in 20 seconds. What is it and what next?</b></summary>
A port scan. Check if anything was allowed from that IP, whether it targeted other hosts, its reputation, and block it. Watch for later logons or exploit traffic.
</details>

<details><summary><b>Q10. Why is egress filtering important?</b></summary>
Malware must call out to be controlled and to steal data. Allowing only needed outbound ports and destinations limits that.
</details>

<details><summary><b>Q11. What is "default deny"?</b></summary>
Block everything except what is explicitly allowed. It is the safest base for firewall policy.
</details>

<details><summary><b>Q12. A denied-traffic spike appears at 03:00. Attack or noise?</b></summary>
Compare to the baseline for that hour, check sources and targets (one target or many), look for a new misconfigured app or scanner, and check whether anything was allowed. Document the reasoning either way.
</details>

<details><summary><b>Q13. Firewall vs NGFW vs WAF: what is the difference?</b></summary>
A traditional firewall works at layers 3-4: IP, port, protocol and connection state. An NGFW adds layer 7 awareness for users and networks: which application, which user (directory integration), URL categories, malware control and IPS, and it can see inside TLS only if it decrypts. A WAF works only on HTTP/S in front of web apps and APIs. It reads the request and blocks SQL injection, XSS and bots, often with the OWASP Core Rule Set. You use them together, not instead of each other.
</details>

<details><summary><b>Q14. Our Azure app already has NSGs. Do we still need a WAF?</b></summary>
Yes, if the app is public. An NSG allows or denies port 443, but it cannot see that a request on 443 contains SQL injection. The WAF (Application Gateway or Front Door WAF) inspects the HTTP request. The NSG should then allow 443 to the app only from the WAF, so nobody can bypass it. For outbound control add a central firewall such as Azure Firewall.
</details>

<details><summary><b>Q15. The WAF has been in detection mode for a year. What do you do?</b></summary>
Pull the last 30 days of WAF logs and group matches by rule and path. Separate real attacks from false positives, then fix each false positive with a narrow exclusion (one rule, one field, one path). Agree a date with the app owner, switch to prevention (in stages if needed: highest-confidence rules first), and watch errors and blocks closely for the first days. Record the owner and a review date so it does not drift back.
</details>

## 9. Checklist

- [ ] I can compare packet filter, stateful, NGFW and WAF.
- [ ] I can say which OSI layers a firewall, an NGFW and a WAF see, and where each sits in a cloud design (SG/NSG, central firewall, WAF).
- [ ] I can explain NAT types and why NAT is not security.
- [ ] I ran the firewall analyzer and explained each alert, including why the `rare_port` line matters most.
- [ ] I did one "break it yourself" change with a test.
- [ ] I answered the questions without looking.

## 10. References

- NIST SP 800-41 Rev. 1 *Guidelines on Firewalls and Firewall Policy*: https://csrc.nist.gov/publications
- NSA/CISA *Network Infrastructure Security Guidance*
- CompTIA Network+ objectives: https://www.comptia.org/certifications/network
- Suricata and Zeek documentation: https://docs.suricata.io, https://docs.zeek.org
- OWASP Core Rule Set (CRS): https://coreruleset.org
- AWS WAF and AWS Network Firewall: https://docs.aws.amazon.com/waf/ , https://docs.aws.amazon.com/network-firewall/
- Azure Web Application Firewall and Azure Firewall Premium features: https://learn.microsoft.com/azure/web-application-firewall/ , https://learn.microsoft.com/azure/firewall/premium-features
- Next: [Wireless basics](07-wireless-basics.md)
