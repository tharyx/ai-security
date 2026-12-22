# 07 · Defense in depth and control testing: 5 layers, 40 controls

> **Module:** 03 Security Foundations · **Week:** 7 · **Time:** ~8 hours
> **You will:** explain defense in depth with the 5-layer model (data, application, endpoint, network, people and access), name the 40 controls and what each one stops, prove a control works with a control test, and show with a lab why layers must be independent.
> **Certification:** Security+ SY0-701/801 domains 1, 3 and 4 (security controls, architecture, operations) · ISC2 CC domains 1, 3 and 4

---

## 1. Why it matters in a SOC / cloud-security job

"Defense in depth" is one of the most common interview questions, and one of the most commonly answered badly. "We have many layers" is not an answer. A good answer names the layers, says what each one stops, and says **how you know it works**.

- Every real incident report reads like a list of layers that failed: the macro ran, the payload downloaded, the stolen password worked, the network was flat, the backups were deleted. Your job in the SOC is to see which layer failed and which one finally held.
- Auditors and managers ask "is this control effective?" A setting in a console is not proof. A **control test** is proof.
- The most dangerous failure is not one missing control. It is **many controls that fail together** because they share one dependency (one admin account, one policy tool, one cloud tenant).

This lesson ties together controls that the track teaches in many places (modules 01, 02, 04, 05, 07, 08, 10, 11, 14, plus the AppSec, DevSecOps and supply-chain courses) and fills the gaps the track did not cover yet: control testing, immutable backups with restore drills, data masking, application allowlisting, macro restrictions, exploit protection and ASR rules, USB control, Secure Boot in practice, DNS filtering, microsegmentation, NAC, a phishing simulation programme, time-limited admin, separate admin accounts and PAWs, and facility access.

---

## 2. Understand it

![Defense in depth: 5 layers, 40 controls, 5 defense checks](../../images/cyb-03-defense-in-depth.svg)

### 2.1 The model in plain words

Think of a **castle**. The moat, the outer wall, the gate guards, the inner wall and the locked treasury each stop some attackers. An attacker who swims the moat still meets the wall. Or think of an **onion**: the data is in the middle, and each ring around it must be peeled off.

| Layer (outside → inside) | Goal | Defense-check question |
|---|---|---|
| 5 People and access | Verify identities and restrict unauthorized access | **Can unauthorized access be prevented?** |
| 4 Network security | Restrict connectivity and contain lateral movement | **Can malicious traffic and movement be limited?** |
| 3 Endpoint security | Harden devices and restrict malicious execution | **Can malicious execution be restricted?** |
| 2 Application security | Prevent software exploitation and isolate workloads | **Can software resist exploitation?** |
| 1 Data security | Protect confidentiality, integrity and availability | **Can data remain secure and recoverable?** |

Across all five: **governance, monitoring, response and control testing** (section 2.9).

> **From DBA to security: you already run defense in depth**
>
> | Layer | Your Oracle world |
> |---|---|
> | Data | TDE, Data Redaction, Unified Auditing, RMAN backups, Data Guard |
> | Application | App server, connection pool, bind variables, the listener |
> | Endpoint | The database server OS: patches, `oracle` user rights, file permissions |
> | Network | Firewall in front of port 1521, valid-node checking, native network encryption or TLS |
> | People and access | Named DB accounts, roles, `SYSDBA` control, password profiles, proxy users |
>
> When you say "SQL injection got past the app, but the app account had only `SELECT` on three views, so the attacker could not drop tables", you are explaining defense in depth. Module 11 shows the same idea as [Oracle defense in layers](../11-database-security/02-oracle-security-controls.md).

> **The airport explanation (good for interviews and for non-technical people)**
>
> A traveller goes through many checks between the terminal door and the plane. No single check is trusted alone, and each one records what it saw.
>
> | At the airport | In security | What it stops or shows |
> |---|---|---|
> | Guard at the terminal entrance | **Perimeter firewall** | Who may enter at all |
> | Giving your name at check-in | **Identification** | Claiming an identity |
> | Agent matching your face to your ID | **Authentication** | Proving the claim |
> | X-ray of your bag | **Malware scanning** | Known bad items |
> | Banned items stopped at the checkpoint | **Intrusion prevention (IPS)** | Blocking before they get through |
> | Locked staff-only doors | **Network segmentation** | A problem in one zone can't spread |
> | CCTV between zones | **NDR** (network detection and response) | Unusual movement between zones |
> | Officer taking one traveller aside | **EDR** | Isolating one suspicious device |
> | The control room seeing every camera and checkpoint | **SIEM** | Alerts joined into one picture |
> | Face scan again at the gate | **Re-authentication** (step-up MFA) | Proving it is still you before a sensitive step |
> | Boarding pass for one flight only | **Authorisation** | Access to one resource, not all |
> | Cabin yes, cockpit no | **Least privilege** | Only what the role needs |
> | Scanner logging when and where you boarded | **Audit logging** | A trail if anything goes wrong |
>
> Where the analogy breaks: airports check people once per trip, but attackers are already inside after one stolen session token. That is why zero trust re-checks identity and device on every request (sections 2.8 and 2.9).

### 2.2 Layers must be independent

Lesson 01 said it briefly ([defense in depth](01-core-concepts.md#24-defense-in-depth)): three firewalls from the same vendor with the same rules are one layer, not three. Here is the bigger version of that rule:

- **Different methods.** A layer that blocks by file reputation and a layer that blocks by network destination fail in different ways. Two layers that both trust "signed by Microsoft" fail together.
- **Different dependencies.** If the endpoint policy, the DNS filter, Conditional Access and DLP are all pushed from one cloud tenant, one bad policy rollout or one stolen Global Administrator turns them all off at once. On the diagram they are four layers. In an incident they are one.
- **Different people.** If the same admin account can change the firewall, delete the backups and disable the EDR, the attacker needs only that account. Separation of duties and separate backup admins are layer independence for people.
- **A failure in one layer should be visible in another.** Even if the endpoint layer misses the payload, the network layer should see the beacon (flow logs, DNS logs).

The lab in section 3 measures this: it removes one whole layer (the chain is still stopped), then fails one shared dependency (the chain gets through).

### 2.3 The five defense checks as audit questions

Each defense-check question has three honest answers. Use the same rule as the lab:

| Answer | Meaning |
|---|---|
| **Yes** | Every control in the layer is configured **and** passed a recent test |
| **Partial** | At least half pass; the rest are missing, misconfigured or not recently proven |
| **No** | Fewer than half pass |

The word **evidence** matters. "Yes, because the policy exists" is weak. "Yes, because on 30 November we ran an unsigned test binary on three laptops and it was blocked, here is the event" is strong.

### 2.4 Layer 1: Data security

**Check: can data remain secure and recoverable?**

| # | Control | What it stops | Typical tools (examples; verify current names) | Control test (prove it works) | Where the repo teaches it |
|---|---|---|---|---|---|
| D1 | Data access permissions | Reading data you should not see | DB roles and grants, S3 bucket policies and Block Public Access, Azure RBAC on storage | Access review vs HR list; try to read as a user without the grant | [IAM](04-identity-and-access-management.md#24-access-control-models), [Oracle least privilege](../11-database-security/02-oracle-security-controls.md#21-least-privilege-roles-and-accounts) |
| D2 | Storage encryption | Stolen disks, snapshots, backups read offline | Oracle TDE, SQL Server TDE, EBS/S3 encryption with KMS, Azure Storage encryption | Config scan (AWS Config, Azure Policy) shows every store encrypted | [Cloud data protection](../10-cloud-security/04-network-and-data-protection.md#22-data-protection), [TDE](../11-database-security/02-oracle-security-controls.md#24-tde-transparent-data-encryption) |
| D3 | Key management | Key theft, key misuse, keys deleted (data lost) | AWS KMS, Azure Key Vault (soft delete, purge protection), HSMs, Oracle wallet / OKV | Key user tries to delete or export a key: denied; rotation date checked | [Key management](03-cryptography-and-pki.md#27-key-management) |
| D4 | Data masking | Real personal data leaking from test and dev copies, or to support staff | Static: Oracle Data Masking and Subsetting, Data Safe masking. Dynamic: Oracle Data Redaction, SQL Server / Azure SQL Dynamic Data Masking | Sample non-prod rows for real card numbers, emails, phones | **New here: [2.4.2](#242-data-masking-static-vs-dynamic)**; [Data Redaction](../11-database-security/02-oracle-security-controls.md#25-data-redaction) |
| D5 | Data loss prevention | Sensitive data leaving by email, USB, web upload, cloud app | Microsoft Purview DLP, Google Workspace DLP, CASB / SSE products | Send test (fake) card numbers to an external test mailbox: blocked | [Insider threats](02-threats-vulnerabilities-attacks.md#27-insider-threats) (concept) |
| D6 | Integrity verification | Silent tampering or corruption of data and logs | DB block checksums, `RMAN VALIDATE`, file integrity monitoring, CloudTrail log file validation, Azure SQL ledger | Run the validation; alter a test file and see the alert | [Cloud logging](../10-cloud-security/03-cloud-logging-and-detection.md), [Unified Auditing](../11-database-security/02-oracle-security-controls.md#23-unified-auditing) |
| D7 | Immutable backups | Ransomware or a rogue admin deleting backups | S3 Object Lock (compliance mode), AWS Backup Vault Lock, Azure Backup immutable vault (locked), Azure Blob immutability | Try to delete a locked backup as an admin: refused | **New here: [2.4.1](#241-immutable-backups-and-restore-testing)**; [Backup security](../11-database-security/05-backup-security.md#22-immutable-backups) |
| D8 | Recovery validation | "We have backups" that cannot be restored in time | RMAN restore to a test host, AWS Backup restore testing, Azure Site Recovery test failover | Timed restore drill, data checked, result against RTO and RPO | **New here: [2.4.1](#241-immutable-backups-and-restore-testing)**; [BC and DR](05-security-architecture-and-operations.md#25-bc-and-dr) |

#### 2.4.1 Immutable backups and restore testing

Ransomware crews look for backups first. If they can delete them, they can make you pay. An **immutable** (WORM: write once, read many) backup cannot be changed or deleted until its retention date, **even by an administrator**.

| Option | What to know |
|---|---|
| S3 Object Lock, **governance** mode | Users with a special permission can still remove the lock. Good for testing, weak against a stolen admin. |
| S3 Object Lock, **compliance** mode | Nobody, including the root user, can delete the object before the date. Choose the retention carefully: you cannot shorten it. |
| AWS Backup Vault Lock | Same idea for a backup vault (governance or compliance mode; compliance becomes unchangeable after a cooling-off period, check the docs). |
| Azure Backup immutable vault, **locked** | Once locked, immutability cannot be turned off. Unlocked immutability can still be disabled. |
| Separate account or tenant | Put backups in a separate AWS account or subscription with **different admins**. Immutability plus separation is the strong pattern. |

**Restore testing (recovery validation)** proves the backup is usable:

1. Restore to an **isolated** environment (never on top of production).
2. Check the data: row counts, application smoke test, `RMAN VALIDATE` or checksums.
3. Time it. Compare with the **RTO** (how fast we must be back) and the data age with the **RPO** (how much data we can lose).
4. Record evidence: date, backup ID, time taken, who checked, result. Repeat at least quarterly for critical systems, and after big changes.

The lab's D8 check fails a backup if the last restore test is older than 90 days, failed, was slower than the RTO, or lost more data than the RPO.

#### 2.4.2 Data masking: static vs dynamic

| Type | What it does | Use it for | Oracle / SQL Server example |
|---|---|---|---|
| **Static masking** | Permanently replaces real values in a **copy** (UAT, dev, analytics) | Non-production copies, vendor test data | Oracle Data Masking and Subsetting, Oracle Data Safe masking (verify licensing) |
| **Dynamic masking / redaction** | Hides values **in query results** for some users; stored data unchanged | Support staff, reports in production | Oracle Data Redaction (`DBMS_REDACT`), SQL Server / Azure SQL Dynamic Data Masking |

Two traps a DBA should know:

- **Dynamic masking is not encryption.** A user who can run ad-hoc queries can sometimes infer masked values with `WHERE` clauses. Microsoft's own documentation for Dynamic Data Masking says it should be used with other controls. Treat it as a "reduce exposure" control, not a wall.
- **Masking must follow the schema.** A new `PHONE` column added last sprint is often missed in the masking job. That is exactly the gap the lab plants (`ORA-SALES-UAT unmasked PII: CUSTOMERS.PHONE`). Test by sampling the copy, not by reading the masking job definition.

### 2.5 Layer 2: Application security

**Check: can software resist exploitation?**

| # | Control | What it stops | Typical tools (examples) | Control test | Where the repo teaches it |
|---|---|---|---|---|---|
| A1 | Input validation | Malformed and malicious input reaching logic | Schema validation (JSON Schema, Pydantic), allowlists, API gateway validation | Fuzzing / DAST in CI | [Input validation](../../appsec-course/12-input-validation-and-injection/01-input-validation-and-sanitization.md) |
| A2 | Parameterized queries | SQL injection | Bind variables, prepared statements, ORM | SAST rule for string-built SQL; SQLi test payloads | [SQL injection](../09-pentesting-fundamentals/03-web-app-testing-and-burp.md#22-sql-injection-cwe-89), [Injection](../../appsec-course/12-input-validation-and-injection/02-injection-vulnerabilities.md) |
| A3 | API authorization | One user reading another's records (BOLA/IDOR), privilege abuse | Object-level checks, policy engines (OPA, Cedar), OAuth scopes | Request user B's record with user A's token: denied | [Authorization attacks](../../appsec-course/11-api-authorization-and-oauth/02-authorization-attacks-and-defenses.md) |
| A4 | Secrets management | Hard-coded passwords and keys in code or images | HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, secret scanning | Secret scan of repo history; rotation works without outage | [Secrets management](../../devsecops-course/13-secrets-management/README.md) |
| A5 | Dependency scanning | Known-vulnerable libraries | SCA tools (Dependabot, OWASP Dependency-Check, Trivy, Grype) with a pipeline gate | Seed a known-vulnerable test package: the gate blocks it | [SCA](../../devsecops-course/04-software-component-analysis/01-software-component-analysis-basics.md) |
| A6 | Verified software builds | Tampered builds and images (supply-chain attacks) | Signing (Sigstore cosign), SLSA provenance, admission policies | Deploy an unsigned test image: rejected | [Proving integrity](../../csse-course/ch6-common-defenses-against-supply-chain-attacks/01-proving-integrity-with-cryptography.md), [SLSA](../../csse-course/ch7-managing-a-secure-software-supply-chain-program/03-standards-and-frameworks.md) |
| A7 | Workload isolation | One compromised app reaching others or the host | Containers as non-root, read-only filesystem, namespaces, seccomp, separate accounts / VMs | Container hardening checklist and a runtime policy test | [Host and kernel hardening](../../devsecops-course/11-defending-containers-at-scale/03-daemon-host-and-kernel-hardening.md), [Isolation](../../csse-course/ch6-common-defenses-against-supply-chain-attacks/05-code-isolation-and-sandboxing.md) |
| A8 | WAF and rate limiting *(added)* | Common web attacks and abuse at volume | AWS WAF, Azure WAF / Front Door, API gateway throttling | Burst of requests: throttled; known attack payload: blocked | [Rate limiting and gateways](../../appsec-course/14-api-defenses-data-security-and-headers/04-rate-limiting-and-api-gateways.md) |

The source infographic shows seven application controls. A8 is added here so every layer has eight; it is the common "edge" control in front of applications.

AI systems follow the same model: the [guardrails handbook](../../guardrails/README.md) and the [AI guardrails stack](../../guardrails/10-ai-guardrails-stack.md) are defense in depth for an LLM application (input, tool, output and policy layers).

### 2.6 Layer 3: Endpoint security

**Check: can malicious execution be restricted?**

| # | Control | What it stops | Typical tools (examples) | Control test | Where the repo teaches it |
|---|---|---|---|---|---|
| E1 | Secure Boot | Bootkits and rootkits that load before the OS | UEFI Secure Boot, TPM measured boot, Windows device health attestation; Azure Trusted Launch, EC2 UEFI Secure Boot (verify per instance type) | Compliance report: Secure Boot on for every device | [Boot process](../01-it-fundamentals/01-hardware-and-os-basics.md#22-boot-process); **new here: [2.6.5](#265-secure-boot-and-measured-boot-in-practice)** |
| E2 | OS patching | Exploits for known vulnerabilities | Intune / WSUS / Autopatch, SCCM, `dnf`/`apt` automation, AWS Systems Manager Patch Manager | Patch compliance report against the SLA | [Patch SLAs](../08-vulnerability-management/04-remediation-operations-and-db-patching.md#21-patch-slas) |
| E3 | Application allowlisting | Unknown programs running at all | App Control for Business (formerly WDAC), AppLocker, `fapolicyd` on RHEL | Run an unsigned test binary from Downloads: blocked | **New here: [2.6.1](#261-application-allowlisting)** |
| E4 | Macro restrictions | Malicious Office macros (a classic first step) | Office "block macros from the internet" policy, trusted publishers, Intune / Group Policy | Open a harmless test macro file downloaded from the internet: blocked | **New here: [2.6.2](#262-office-macro-restrictions)** |
| E5 | EDR | Undetected malicious behavior on hosts | Microsoft Defender for Endpoint, CrowdStrike Falcon, SentinelOne, Elastic | Atomic Red Team test raises the expected alert | [Endpoint evolution](../07-edr-xdr-mdr/01-endpoint-security-evolution.md#22-prevention-vs-detection), [Tamper protection](../07-edr-xdr-mdr/03-response-actions-and-products.md#25-tamper-protection-and-health) |
| E6 | Exploit protection and ASR | Exploits and common attacker behaviors (Office spawning shells, LSASS theft, ransomware) | Windows Exploit protection, Microsoft Defender ASR rules, Credential Guard | Microsoft's ASR test files in a lab VM; check block events | **New here: [2.6.3](#263-exploit-protection-and-asr-rules)**; [LSASS](../07-edr-xdr-mdr/04-investigating-an-edr-alert.md#26-credential-access-lsass) |
| E7 | Host firewall | Peer-to-peer attacks between laptops, exposed services | Windows Defender Firewall, `nftables`/`firewalld`/`ufw` | Port scan from a peer workstation: closed | [Hardening](05-security-architecture-and-operations.md#22-hardening) |
| E8 | USB device control | Data copied out, malware carried in, rogue keyboards | Defender for Endpoint device control, Intune policies, USBGuard on Linux | Insert a test USB stick: write (or all access) blocked | **New here: [2.6.4](#264-usb-and-device-control)** |

#### 2.6.1 Application allowlisting

Antivirus asks "is this file known bad?". Allowlisting asks "is this file on the approved list?" and blocks everything else. It stops a whole class of attacks: random downloaded tools, dropped payloads, many ransomware binaries.

- **Windows:** App Control for Business (Microsoft's current name for Windows Defender Application Control, WDAC) is the stronger option; AppLocker is older and easier, with per-user rules. Rules are usually based on publisher signature, path or hash. Microsoft recommends App Control for new deployments; check current guidance.
- **Linux:** `fapolicyd` (Red Hat family) decides which files may execute based on trust databases (RPM database, rules).
- **Rollout:** start in **audit mode**, collect what would be blocked, build the rules, then **enforce**. The most common real-world failure is staying in audit mode forever. Audit mode logs, it does not block. The lab marks audit-only allowlisting as **FAIL** for that reason.
- **Watch out:** "allow everything in `C:\Program Files`" is fine; "allow everything in the user's profile" defeats the purpose. Script hosts and LOLBins (`mshta`, `regsvr32`) need extra rules.

#### 2.6.2 Office macro restrictions

Macros in Office documents are a long-standing first step in phishing. The key setting: **block macros in files that came from the internet**. Windows marks downloaded files and email attachments with **Mark-of-the-Web** (an alternate data stream `Zone.Identifier`). Since 2022 Microsoft has rolled out blocking of VBA macros in such files by default in current Office versions (verify for your update channel), and admins can enforce it with policy.

Good practice: block macros from the internet by policy, allow only signed macros from trusted publishers where the business truly needs them, keep a short, reviewed exception list, and add the ASR rule "Block all Office applications from creating child processes" as a second layer. Attackers moved to ISO/ZIP containers and shortcut files partly to strip Mark-of-the-Web, so keep the OS patched and watch those file types too.

#### 2.6.3 Exploit protection and ASR rules

- **Exploit protection** (built into Windows; successor of the old EMET tool) applies memory-safety mitigations such as DEP, ASLR and control-flow guard system-wide or per application. It makes many exploits crash instead of run.
- **Attack surface reduction (ASR) rules** in Microsoft Defender block risky behaviors that malware uses but normal users rarely need. Examples: "Block all Office applications from creating child processes", "Block credential stealing from the Windows local security authority subsystem (lsass.exe)", "Use advanced protection against ransomware". Each rule has modes such as audit, warn and block.
- **Rollout:** audit first, review the events in Defender or your SIEM, add narrow exclusions, then block. Re-test after each Office or Windows feature update. The Microsoft Learn ASR rules reference lists every rule and its GUID ([module 07 reference](../07-edr-xdr-mdr/04-investigating-an-edr-alert.md#26-credential-access-lsass)).

#### 2.6.4 USB and device control

USB storage carries malware in and data out, and "BadUSB" devices pretend to be keyboards. Options, from weak to strong: audit only → read-only → block all removable storage with a small list of approved, encrypted devices (by vendor/product/serial ID). Tools: Defender for Endpoint device control (Windows and macOS), Intune device restrictions, USBGuard on Linux. For servers, also disable USB boot in firmware and lock the firmware with a password.

#### 2.6.5 Secure Boot and measured boot in practice

Module 01 explained what Secure Boot is. In operations, it means:

- Secure Boot is **on** for every device and VM template (Azure Trusted Launch and EC2 instances that support UEFI Secure Boot; check the instance/VM type).
- **Measured boot** records each boot step into the **TPM**. A remote service can then check the measurements (Windows device health attestation, Intune compliance). A device that fails is marked non-compliant, and Conditional Access can block it.
- Firmware and the Secure Boot revocation list (DBX) need patching too. Bootkits such as BlackLotus (2023) abused a vulnerable, signed boot manager, so Secure Boot is only as good as its revocation list.

### 2.7 Layer 4: Network security

**Check: can malicious traffic and movement be limited?**

| # | Control | What it stops | Typical tools (examples) | Control test | Where the repo teaches it |
|---|---|---|---|---|---|
| N1 | Ingress filtering | Direct attacks on exposed services (RDP, SSH, DB ports) | Firewalls, security groups / NSGs, WAF, load balancers | External port scan of your own public IPs | [Firewalls](../02-networking/06-firewalls-nat-vpn-proxies-ids-ips.md#21-firewalls), [SG and NSG rules](../02-networking/08-cloud-networking.md#22-security-group-and-nsg-rules) |
| N2 | Microsegmentation | Lateral movement inside the network | Security groups referencing security groups, Azure ASGs + NSGs, Kubernetes NetworkPolicy, identity-based segmentation products | Connection test from user VLAN to DB port: refused | [Segmentation](05-security-architecture-and-operations.md#21-segmentation-and-secure-network-design); **new here: [2.7.2](#272-microsegmentation)** |
| N3 | DNS filtering | Connections to malware, phishing and newly registered domains; DNS tunneling | Route 53 Resolver DNS Firewall, Azure DNS security policy, protective DNS services, Defender network protection | Resolve a test-block domain: sinkholed; direct DNS to 8.8.8.8 blocked | [DNS](../02-networking/04-dns-dhcp-http-tls.md#22-dns-domain-name-system); **new here: [2.7.1](#271-dns-filtering-protective-dns)** |
| N4 | Network IDS/IPS | Known attack traffic and C2 patterns | Suricata, Snort, Zeek (detection), AWS Network Firewall, Azure Firewall Premium IDPS | Replay a test pcap with a known signature: alert/block | [IDS and IPS](../02-networking/06-firewalls-nat-vpn-proxies-ids-ips.md#25-ids-and-ips) |
| N5 | Egress filtering | Payload downloads, C2 beacons, exfiltration | Default-deny outbound, proxy allowlist, NAT gateway + firewall | `curl` to an unlisted internet host from a user subnet: blocked | [Firewalls](../02-networking/06-firewalls-nat-vpn-proxies-ids-ips.md#21-firewalls), [Cloud networking](../02-networking/08-cloud-networking.md#23-the-usual-misconfigurations) |
| N6 | Encrypted transport | Sniffing and tampering in transit | TLS 1.2+, Oracle native network encryption or TLS, IPsec/VPN | TLS scan of internal listeners; no plaintext ports | [TLS](03-cryptography-and-pki.md#26-tls-in-practice) |
| N7 | Network access control | Unknown or unhealthy devices joining the network | 802.1X with RADIUS (NPS, FreeRADIUS, Cisco ISE, Aruba ClearPass), WPA3-Enterprise | Plug an unmanaged laptop into a wall port: lands in quarantine VLAN | [Switching and NAC](../02-networking/05-routing-switching-vlans.md#24-network-access-control-and-segmentation-ideas), [Wireless security modes](../02-networking/07-wireless-basics.md#22-security-modes); **new here: [2.7.3](#273-network-access-control-8021x)** |
| N8 | Flow monitoring | Blind spots: no record of who talked to whom | VPC Flow Logs, Azure VNet flow logs, NetFlow/IPFIX, Zeek, NDR | SIEM search returns flow records from every segment | [Cloud network logging](../02-networking/08-cloud-networking.md#24-logging-and-detection) |

#### 2.7.1 DNS filtering (protective DNS)

Almost every attack uses DNS: the phishing link, the payload download, the C2 domain. A **protective DNS** resolver refuses to resolve known-bad and suspicious domains (malware, phishing, newly registered domains) and logs every query.

- **Cloud:** Amazon **Route 53 Resolver DNS Firewall** (domain lists, including AWS-managed threat lists, with allow/block/alert actions per VPC). Azure **DNS security policy** (generally available since mid-2025: allow/alert/block rules on domain lists per virtual network; Microsoft added a managed threat-intelligence domain list later in 2025; verify current features and regions).
- **Endpoints and offices:** protective DNS services (some governments run them for the public sector, such as the UK NCSC PDNS and CISA's service for US federal agencies), commercial DNS security services, and Defender for Endpoint network protection.
- **Make it hard to bypass:** block outbound port 53 (and DNS-over-HTTPS to unapproved resolvers where possible) so devices must use your resolver. The lab requires `direct_dns_blocked` for a PASS.

#### 2.7.2 Microsegmentation

Segmentation splits the network into zones (VLANs, subnets). **Microsegmentation** goes further: rules per workload, so the web server may talk to the app server on one port, and nothing else.

- **AWS:** security groups that reference other security groups ("db-sg allows 1521 only from app-sg").
- **Azure:** NSGs with application security groups (ASGs) as sources and destinations.
- **Kubernetes:** a NetworkPolicy that selects pods by label. Two traps: by default all pods can talk to all pods until a policy selects them, and policies are enforced only if the network plugin (CNI) supports them.
- **Identity-based segmentation:** some products label workloads by identity and enforce with host agents, so rules follow the workload, not the IP.

The control test is simple and powerful: from each segment, try to connect to the database port. Only the app tier (and the admin PAW subnet on the admin port) should succeed. The lab's N2 check fails any flow into `db-tier` from a source not on the allowed list.

#### 2.7.3 Network access control (802.1X)

NAC answers "which device is plugging in, and is it allowed?". With **802.1X**, the switch port or Wi-Fi access point (authenticator) asks the device (supplicant) to prove its identity to a RADIUS server, ideally with a **device certificate (EAP-TLS)**. Unknown devices go to a quarantine or guest VLAN. Posture checks can also require a healthy, patched device. Weak points: MAC authentication bypass (MAB) for printers and cameras (MAC addresses can be spoofed), and "fail-open" configuration when RADIUS is down.

### 2.8 Layer 5: People and access

**Check: can unauthorized access be prevented?**

| # | Control | What it stops | Typical tools (examples) | Control test | Where the repo teaches it |
|---|---|---|---|---|---|
| P1 | FIDO2 authentication | Phished passwords and relayed MFA codes (AiTM) | FIDO2 security keys, passkeys, Windows Hello for Business; Conditional Access authentication strengths | Sign in with password + app code to an admin role: refused | [MFA](04-identity-and-access-management.md#22-authentication-factors-and-mfa) |
| P2 | Least privilege | Over-powered accounts turning one compromise into a disaster | RBAC, access reviews, IAM Access Analyzer, no local admin for users | Quarterly access review; IAM analyzer findings closed | [IAM](04-identity-and-access-management.md#24-access-control-models), [Cloud identity](../10-cloud-security/02-cloud-identity.md#23-common-misconfigurations) |
| P3 | Time-limited admin access | Standing admin rights that a thief can use any time | Entra Privileged Identity Management (PIM), AWS IAM Identity Center with temporary elevated access (TEAM or partner tools), PAM vaults | Activate a role, wait, confirm it expired; list standing assignments | [PAM](04-identity-and-access-management.md#25-privileged-access-management-pam), [PIM](../10-cloud-security/02-cloud-identity.md#22-azure--entra-id); **new here: [2.8.2](#282-time-limited-admin-access-jit)** |
| P4 | Account revocation | Leavers and stolen sessions that keep working | HR-driven deprovisioning, "revoke sessions", key and token rotation | Replay a leaver's token after revocation: rejected | [Revocation by test](../14-defending-against-ai-driven-attacks/03-exposure-and-identity-revocation.md#24-prove-revocation-by-test-not-by-checkbox) |
| P5 | Separate admin accounts | Admin credentials stolen from an everyday laptop or mailbox | `adm-` accounts with no mailbox, privileged access workstations (PAWs), Conditional Access for admin roles | Admin sign-in from a normal laptop: blocked | **New here: [2.8.3](#283-separate-admin-accounts-paws-and-tiering)** |
| P6 | Phishing exercises | Users who click and do not report | Defender for Office 365 attack simulation training (license-dependent), GoPhish (open source) in a lab | Campaign metrics: report rate vs click rate | [Social engineering](02-threats-vulnerabilities-attacks.md#23-social-engineering); **new here: [2.8.1](#281-a-phishing-simulation-programme)** |
| P7 | Facility access controls | Physical theft, rogue devices, tailgating into server rooms | Badges, visitor logs, CCTV, locked racks; ISO 27001 Annex A physical controls | Badge log review; tailgating walk-through | [ISO 27001 Annex A](../04-risk-management-and-iso27001/03-iso-27001-2022.md#23-annex-a-93-controls-in-4-themes); **new here: [2.8.4](#284-facility-access)** |
| P8 | Separation of duties | One person completing a risky action alone (fraud, sabotage) | Role conflict matrices, approvals in CI/CD and change management | Check the conflict matrix; try to approve your own change | [Least privilege and SoD](01-core-concepts.md#25-least-privilege-need-to-know-separation-of-duties) |

#### 2.8.1 A phishing simulation programme

A simulation programme is a people control **and** a control test for the email and reporting process. Run it ethically:

- **Agree the rules first** with HR, legal and works councils where they exist. Write down what data is kept and who sees it.
- **No public shaming and no punishment** for a single click. The goal is a reporting culture. Fear makes people hide mistakes, which is worse.
- **Realistic but fair lures.** Avoid cruel themes (fake bonuses during layoffs, health scares).
- **Teach at the moment of the click** with a short page, not an hour-long course.

Metrics that matter:

| Metric | Why |
|---|---|
| **Report rate** (people who reported the simulation) | The SOC can only respond to what is reported. This is the number to grow. |
| **Click rate** | Useful trend, but it depends on how hard the lure was |
| **Credential submission rate** | The dangerous action |
| **Time to first report** | One fast report can protect everyone if the SOC acts on it |

A healthy programme has **report rate ≥ click rate**. The lab's P6 check uses exactly that rule, and also checks the last campaign is less than 90 days old and the rules are agreed.

#### 2.8.2 Time-limited admin access (JIT)

Standing admin rights mean an attacker who steals the account gets admin **at any time**. **Just-in-time (JIT)** access makes admins **eligible** for a role; they **activate** it when needed, for a limited time, with MFA, a reason and sometimes approval. Everything is logged.

- **Microsoft Entra PIM:** eligible vs active assignments; activation duration is configurable per role (8 hours is the common default maximum; check your settings); MFA, justification and approval can be required. PIM needs Entra ID P2 or Entra ID Governance licensing (verify).
- **AWS:** IAM Identity Center has no built-in PIM equivalent; AWS publishes an open-source solution called **TEAM** (Temporary Elevated Access Management) that grants time-bound permission-set assignments, and AWS partners offer similar tools. Verify the current options before recommending one.
- **Exceptions:** two **break-glass** accounts with standing Global Administrator, long random passwords or FIDO2 keys kept in a safe, excluded from normal Conditional Access, and **alerted on every sign-in**.

The lab's P3 check fails any standing admin assignment that is not break-glass, and any maximum activation over 8 hours.

#### 2.8.3 Separate admin accounts, PAWs and tiering

- **Separate admin accounts:** `asha@corp.example.com` reads email and browses; `adm-asha@corp.example.com` administers. The admin account has no mailbox and no web browsing, so phishing cannot reach it directly.
- **Privileged access workstations (PAWs):** dedicated, hardened devices (or hardened VMs) used only for admin work. If the admin's normal laptop is infected, the admin credentials were never on it. Conditional Access can require "admin roles only from compliant PAW devices".
- **Tiering:** keep the most powerful systems (identity provider, domain controllers, backup system, the cloud tenant root) in their own tier, managed only from that tier. Never log in to a normal workstation with a tier-0 account. Microsoft now describes this as its "enterprise access model", which replaced the older Active Directory tier model; the idea is the same.

The DBA version: you never ran `SYSDBA` work from the shared jump host everyone uses for browsing, and you did not give the reporting user `DBA` "just for now".

#### 2.8.4 Facility access

Physical access beats many technical controls: a person in the server room can boot from USB, steal a disk or plug in a rogue device. Controls: badge readers with logs, visitor sign-in and escorts, locked server rooms and racks, CCTV, clean-desk rules, and secure disposal of disks. In the cloud, the provider runs the data-centre controls (shared responsibility), but **your** offices, network cupboards and laptops are still yours. Test with a badge-log review against HR records and an announced, approved tailgating walk-through.

### 2.9 Across all layers: governance, monitoring, response and control testing

The infographic's footnote is the most important line: **all layers require governance, monitoring, response and control testing**.

- **Governance:** an owner for each control, a written standard (for example "admin activation max 8 hours"), exceptions with expiry dates ([risk acceptance](../08-vulnerability-management/04-remediation-operations-and-db-patching.md#23-exceptions-and-risk-acceptance)), and a mapping to frameworks such as [ISO/IEC 27001](../04-risk-management-and-iso27001/03-iso-27001-2022.md) and [NIST CSF 2.0](../04-risk-management-and-iso27001/02-nist-csf-2.md).
- **Monitoring:** every control should log its decisions (blocked macro, refused connection, denied activation) to the [SIEM](../06-siem-sentinel-splunk/01-siem-concepts.md). A blocking control that does not log hides the attack you just stopped.
- **Response:** playbooks for when a layer fails ([incident response](../05-soc-fundamentals/05-incident-response-nist-800-61.md)).
- **Control testing:** proof that each control works today, not only on the day it was configured.

**Control testing methods**

| Method | What it proves | Example | Typical frequency |
|---|---|---|---|
| Configuration check | The setting is present everywhere | CSPM, AWS Config, Azure Policy, CIS-CAT, Intune compliance reports, this lab's 40 checks | Continuous or daily |
| Functional test | The control actually blocks | Run an unsigned binary, open a test macro file, connect from the wrong subnet | Monthly / quarterly, and after changes |
| Attack simulation / breach-and-attack simulation (BAS) | Controls and detections respond to real attacker techniques | Atomic Red Team (open-source tests mapped to MITRE ATT&CK), MITRE Caldera, commercial BAS platforms | Monthly or per new threat |
| Purple teaming | Red and blue work together: run a technique, check prevention and detection, fix, repeat | One ATT&CK technique per session | Quarterly |
| Detection testing | The SIEM rule fires on the right data | [Testing detections](../06-siem-sentinel-splunk/02-detection-engineering.md#24-testing-detections) | Every rule change (CI) |
| Restore drill | Backups can be restored within RTO and RPO | Timed restore to an isolated account | Quarterly for critical systems |
| Revocation test | Access is really gone after offboarding or an incident | [Replay test](../14-defending-against-ai-driven-attacks/03-exposure-and-identity-revocation.md#24-prove-revocation-by-test-not-by-checkbox) | Every incident, sampled leavers |
| Tabletop exercise | People, roles and decisions work | [Tabletop design](../14-defending-against-ai-driven-attacks/04-containment-and-recovery-at-ai-speed.md#26-designing-a-tabletop-exercise-for-ai-speed) | Twice a year |
| Penetration test | A skilled human finds what checklists miss | [Pentesting module](../09-pentesting-fundamentals/README.md) | Yearly and after big changes |

Only run attack simulations on systems you own or are authorized to test, in an agreed window, and tell the SOC (or plan it as a blind test with management approval).

**Evidence** for each test: date, scope, method, result, who ran it, link to logs or screenshots, and the fix ticket if it failed. **Control drift** is when a control was configured correctly once but its last test is old or failed. The lab treats a configured control with a stale (older than 90 days) or failed test as **PARTIAL**, and a partial control does **not** count as a blocker in the attack chain. This is strict on purpose: it is the difference between "we think" and "we know".

### 2.10 How an attack chain is stopped at each layer

The classic chain from a phishing email to ransomware, with the controls that can stop it (block) or see it (detect):

| # | Attacker step (ATT&CK, verify IDs) | Blocked by | Detected by |
|---|---|---|---|
| 1 | Phishing email with a macro document is opened (T1566.001) | Email security (outside these 40) | P6 user report |
| 2 | Macro runs and starts a script (T1204.002) | E4 macro restrictions, E6 ASR | E5 EDR |
| 3 | Payload downloaded and executed (T1105) | E3 allowlisting, N3 DNS filtering, N5 egress | E5, N4 |
| 4 | Command-and-control beacon (T1071) | N3, N5 | N4, N8 flow logs |
| 5 | Credentials stolen from the laptop (T1003.001) | E6 (LSASS rule, Credential Guard), P1 FIDO2, P5 separate admin accounts | E5 |
| 6 | Lateral movement to app and DB tiers (T1021) | N2 microsegmentation, E7 host firewall | N4, N8 |
| 7 | Privilege escalation (T1068) | P2 least privilege, P3 JIT admin, E2 patching | E5 |
| 8 | Data exfiltration (T1041) | D5 DLP, N5 egress | N8 |
| 9 | Ransomware encrypts files (T1486) | E3, E6 ransomware rule | E5 |
| → | Recovery | D7 immutable backups + D8 restore validated | |

Defense in depth means the attacker must win at **every** step and you need to win at **one**, and you should be able to see the attempt in at least one other layer. Application controls (A1–A8) stop a different chain: an internet attack on a web app (SQL injection → data theft), which [module 09](../09-pentesting-fundamentals/04-exploitation-and-privilege-escalation-concepts.md#25-breaking-the-chain-defense-in-depth) walks through.

> **From DBA to security**
> - **Control test = `RMAN VALIDATE` and restore drills.** You never trusted a backup job's "COMPLETED" status alone. Treat every control the same way.
> - **Control drift = configuration drift.** You compared `init.ora` and parameter baselines across databases. Comparing 40 security settings plus their last test date is the same work.
> - **Static vs dynamic masking = Data Masking pack vs `DBMS_REDACT`.** One changes the copy, the other changes what a session sees.
> - **Separate admin accounts = named DBA accounts instead of shared `SYS`**, and **JIT admin = granting `DBA` for a change window and revoking it after**.
> - **Microsegmentation = valid-node checking on the listener** (`tcp.validnode_checking`, `tcp.invited_nodes`): only the app servers may connect to 1521.

---

## 3. Hands-on: test 40 controls and walk an attack chain

```bash
.venv/Scripts/python -m pytest cybersecurity-track/03-security-foundations -p no:cacheprovider
.venv/Scripts/python cybersecurity-track/03-security-foundations/lab/demo_defense_in_depth.py
```

The fake estate ([`lab/samples/estate.json`](lab/samples/estate.json)) is "Example Retail Ltd" (`corp.example.com`): an Oracle production database and a UAT copy, a reports bucket, two apps, 120 laptops, five network segments in `10.x`, two admins with separate accounts, two leavers, two backups in a separate AWS account (`444455556666`, a documentation value), the date each control was last tested, and which management plane each control depends on. [`lab/defense_in_depth.py`](lab/defense_in_depth.py) has one config check per control, the drift rule, the scorecard and the attack-chain simulator.

Real output, parts (a) and (b):

```text
=== (a) CONTROL TESTS: Example Retail Ltd (corp.example.com), as of 2026-12-15 ===
id  control                          status   evidence
D1  Data access permissions          PASS     no public access; access reviews < 90 days
D2  Storage encryption               PASS     all stores encrypted at rest
D3  Key management                   PASS     rotation <= 365d, admins != users, deletion protected
D4  Data masking                     FAIL     ORA-SALES-UAT unmasked PII: CUSTOMERS.PHONE
D5  Data loss prevention             PASS     email, endpoint and cloud apps in block mode
D6  Integrity verification           PASS     checksums and tamper-evident audit on prod stores
D7  Immutable backups                PASS     compliance-mode lock, separate admins, retention >= 30d
D8  Recovery validation              PASS     every backup restored < 90d ago, within RTO and RPO
A1  Input validation                 PASS     schema/allowlist validation on every app
A2  Parameterized queries            FAIL     string-built SQL: reporting-portal
A3  API authorization                PASS     object-level checks, default deny
A4  Secrets management               PASS     secrets in a vault, none hard-coded
A5  Dependency scanning              PASS     scanning with a pipeline gate, no open critical
A6  Verified software builds         PASS     signed builds, signature verified at deploy
A7  Workload isolation               PASS     non-root, read-only filesystem, own namespace
A8  WAF and rate limiting (added)    PASS     WAF in block mode plus rate limiting
E1  Secure boot                      PASS     Secure Boot on 120/120, health attestation required
E2  OS patching                      PASS     no device past the 14-day critical SLA
E3  Application allowlisting         FAIL     App Control for Business (WDAC) in audit mode: it logs but does not block
E4  Macro restrictions               PASS     macros from the internet (Mark-of-the-Web) blocked, no exceptions
E5  EDR                              PASS     EDR on 120/120, tamper protection, block mode
E6  Exploit protection and ASR       PASS     exploit protection baseline + 3 key ASR rules in block mode
E7  Host firewall                    PARTIAL  on for all profiles, inbound default block  [drift: last test stale: 227d ago, limit 90d]
E8  USB device control               PASS     removable storage blocked (2 approved exception devices)
N1  Ingress filtering                PASS     only 443 via the WAF is internet-facing
N2  Microsegmentation                PASS     db-tier reachable only from app-tier, paw-mgmt
N3  DNS filtering                    PASS     malware, phishing, newly registered blocked; direct DNS to the internet blocked
N4  Network IDS/IPS                  PARTIAL  IPS in prevent mode at the edge and east-west  [drift: last test FAILED (2026-11-28: replayed a test C2 pcap: no alert raised)]
N5  Egress filtering                 FAIL     egress default allow (user-vlan may reach any internet host on 443)
N6  Encrypted transport              PASS     TLS 1.2+ everywhere, no plaintext listeners
N7  Network access control           PASS     802.1X wired, enterprise Wi-Fi, unknown devices quarantined
N8  Flow monitoring                  PASS     flow logs on every segment, sent to the SIEM
P1  FIDO2 authentication             PASS     FIDO2/passkeys required for admins and all users
P2  Least privilege                  PASS     no local admin for users, no over-privileged service accounts
P3  Time-limited admin access        PASS     only break-glass is standing; JIT max 8h with MFA
P4  Account revocation               PASS     leavers disabled within 1 day, sessions revoked
P5  Separate admin accounts          PASS     separate admin accounts used only from PAWs
P6  Phishing exercises               PASS     report rate 35% >= click rate 9%
P7  Facility access controls         PASS     badges, restricted server room, visitor log
P8  Separation of duties             PASS     no toxic role combinations
totals: {'PASS': 34, 'PARTIAL': 2, 'FAIL': 4}

=== (b) THE FIVE DEFENSE-CHECK QUESTIONS ===
Data security          partial  7/8  Can data remain secure and recoverable?
    - D4 FAIL: ORA-SALES-UAT unmasked PII: CUSTOMERS.PHONE
Application security   partial  7/8  Can software resist exploitation?
    - A2 FAIL: string-built SQL: reporting-portal
Endpoint security      partial  6/8  Can malicious execution be restricted?
    - E3 FAIL: App Control for Business (WDAC) in audit mode: it logs but does not block
    - E7 PARTIAL: last test stale: 227d ago, limit 90d
Network security       partial  6/8  Can malicious traffic and movement be limited?
    - N4 PARTIAL: last test FAILED (2026-11-28: replayed a test C2 pcap: no alert raised)
    - N5 FAIL: egress default allow (user-vlan may reach any internet host on 443)
People and access      yes      8/8  Can unauthorized access be prevented?
```

Real output, parts (c) to (g):

```text
=== (c) ATTACK CHAIN against the current estate ===
#  step                                         ATT&CK     blocked by     detected by
1  phishing email with a macro document opened  T1566.001  -              P6
2  macro runs and starts a script               T1204.002  E4, E6         E5
3  payload downloaded and executed              T1105      N3             E5
4  command-and-control beacon                   T1071      N3             N8
5  credential theft from the laptop             T1003.001  E6, P1, P5     E5
6  lateral movement to app and DB tiers         T1021      N2             N8
7  privilege escalation to admin                T1068      P2, P3, E2     E5
8  data exfiltration                            T1041      D5             N8
9  ransomware encrypts files                    T1486      E6             E5
verdict: STOPPED at step 2; 8/9 steps blocked across 4 layers (data, endpoint, network, people); impact: recoverable

=== (d) REMOVE ONE WHOLE LAYER AT A TIME ===
without data         -> STOPPED at step 2    still blocking: endpoint, network, people
without application  -> STOPPED at step 2    still blocking: data, endpoint, network, people
without endpoint     -> STOPPED at step 3    still blocking: data, network, people
without network      -> STOPPED at step 2    still blocking: data, endpoint, people
without people       -> STOPPED at step 2    still blocking: data, endpoint, network

=== (e) CORRELATED FAILURE: one shared dependency ===
controls the attacker must defeat to pass every step: 10 -> D5, E2, E4, E6, N2, N3, P1, P2, P3, P5
  corp-tenant                      10 of them, spanning 4 layers (data, endpoint, network, people)

--- corp-tenant fails (bad policy rollout, or a stolen standing Global Admin)
#  step                                         ATT&CK     blocked by     detected by
1  phishing email with a macro document opened  T1566.001  -              P6
2  macro runs and starts a script               T1204.002  -              -
3  payload downloaded and executed              T1105      -              -
4  command-and-control beacon                   T1071      -              -
5  credential theft from the laptop             T1003.001  -              -
6  lateral movement to app and DB tiers         T1021      -              -
7  privilege escalation to admin                T1068      -              -
8  data exfiltration                            T1041      -              -
9  ransomware encrypts files                    T1486      -              -
verdict: NOT STOPPED; no step has a proven blocker; impact: recoverable

--- corp-tenant AND the backup account fail together
verdict: NOT STOPPED; impact: not recoverable

=== (f) CONTROL DRIFT: configured but not proven ===
E7 Host firewall          config=PASS -> PARTIAL: last test stale: 227d ago, limit 90d
N4 Network IDS/IPS        config=PASS -> PARTIAL: last test FAILED (2026-11-28: replayed a test C2 pcap: no alert raised)
after re-testing E7 today: PASS
E7 holding at step 6 before re-test? False; after? True

=== (g) FIX THE GAPS AND ADD ONE INDEPENDENT CONTROL ===
scorecard after fixes: data=yes, application=yes, endpoint=yes, network=yes, people=yes
egress fixed but still managed in the tenant; tenant fails -> NOT STOPPED
egress moved to a separately managed perimeter firewall; tenant fails -> STOPPED at step 3 (blocked steps [3, 4, 8]); impact: recoverable
```

### How to read this

- **(a) Four real gaps, two drifts.** Allowlisting is in audit mode (FAIL), egress is open on 443 (FAIL), the UAT copy has an unmasked phone column (FAIL), and one app builds SQL with strings (FAIL). The host firewall and the IPS look perfect in the console but are PARTIAL: one was last tested 227 days ago, the other failed its last test. `test_baseline_statuses_are_exactly_the_planted_gaps` locks this in.
- **(b) Only one layer can answer "yes".** People and access is 8/8. The other four are partial, with the evidence listed (`test_scorecard_answers_the_five_questions`).
- **(c) The chain is stopped at step 2 and blocked at 8 of 9 steps across 4 layers.** Note the stale host firewall (E7) gets **no credit** at step 6, and the failed IPS (N4) gets no detection credit at step 4 (`test_partial_controls_do_not_count_as_blockers`).
- **(d) Remove any whole layer and the chain is still stopped.** Without the endpoint layer, DNS filtering takes over at step 3 (`test_removing_any_single_layer_still_stops_the_chain`). That is defense in depth working.
- **(e) But all 10 controls the attacker must beat hang off one dependency.** DLP (data), patching, macros and ASR (endpoint), NSGs and the DNS policy (network), FIDO2, least privilege, PIM and admin separation (people) are all managed in `corp-tenant`. One bad policy rollout or one stolen standing Global Administrator, and the chain goes straight through. Five layers on the diagram, one in practice (`test_correlated_dependency_lets_the_chain_through`).
- **The immutable backups are the only truly independent layer.** They live in a separate AWS account with different admins and a compliance-mode lock, so even with the tenant gone the impact is "recoverable". Fail that account too and it becomes "not recoverable" (`test_backups_in_a_separate_account_are_the_last_independent_layer`).
- **(f) Drift is fixed by testing, not by configuring.** Re-running the E7 test today turns it PASS and gives it credit at step 6 again (`test_retest_restores_pass`).
- **(g) Fixing gaps is not enough; independence is the second fix.** After all four fixes every layer answers "yes", but egress is still managed in the tenant, so a tenant failure still gets through. Moving egress to a separately managed perimeter firewall makes the chain stop at step 3 even with the tenant gone (`test_independent_egress_survives_tenant_failure`).

### Break it yourself (predict first, then run)

1. In `estate.json`, set `"immutability": "governance"` on `rman-sales`. Predict D7's status and the recovery verdict in part (c). Why is governance mode weaker against a stolen admin?
2. Add a flow `{"from": "user-vlan", "to": "db-tier", "port": 1521}`. Which control fails, and how does part (d) "without endpoint" change?
3. Change `pim.max_activation_hours` to 12 and add `adm-ben@corp.example.com` to `standing_admin_assignments`. Which step of the chain loses a blocker?
4. Remove `"E7"` from `control_tests`. What does the drift column say now?
5. Move `N3` out of `corp-tenant` into a new dependency `"protective-dns-provider"`. Does part (e) still say NOT STOPPED? Which steps are now blocked?

---

## 4. Practice platforms

- **TryHackMe:** rooms on Windows hardening, Sysmon, Atomic Red Team and purple teaming (search the room list for "Atomic Red Team", "Purple", "Windows Hardening", "Network Security"). SOC Level 1 covers phishing analysis.
- **HTB Academy:** SOC Analyst path modules on Windows event logs, detection and Active Directory.
- **Your own lab VM (never a work device without approval):** run one Atomic Red Team test in a throwaway Windows VM with Defender, in audit mode first, then block mode, and compare the events. In a free AWS account, create a bucket with Object Lock (governance mode for practice) and prove that a delete of a locked version fails.

---

## 5. Worked scenario: "Prove our defenses work" for a 150-person retailer

**The ask.** The CFO read about a ransomware attack on a competitor and asks: "Would that happen to us? Show me, don't tell me."

**Step 1: map the attack chain.** You use the 9-step chain from section 2.10, because the competitor's report described phishing → macro → credential theft → ransomware.

**Step 2: run the config checks.** Exports from Intune, Entra, the firewall and AWS go into the estate file. Result: 34 PASS, 2 PARTIAL, 4 FAIL (part (a)).

**Step 3: run functional tests on the controls that matter for this chain.** In an agreed window with IT: a harmless macro test file (blocked), an unsigned test binary (logged, **not blocked**: allowlisting is in audit mode), a `curl` to an unlisted host (connected: egress is open), a test C2 pcap replayed on the IPS (no alert: rule set out of date), a restore drill of the sales database (3 hours against a 4-hour RTO: pass).

**Step 4: answer the CFO in one paragraph.** "A phishing attack like our competitor's would most likely be stopped at the second step: Office blocks internet macros and a second rule blocks Office from starting programs. If those failed, DNS filtering would block the download and the command channel. Our backups are locked in a separate account, and we restored the sales database in 3 hours last month. Two weaknesses: almost all our controls are managed from one Microsoft tenant, so a stolen top admin account would switch most of them off; and our outbound internet filtering is open. Fixes: enforce allowlisting (4 weeks, IT), egress allowlist on a separately managed firewall (6 weeks, network), re-test the IPS this week."

**Step 5: governance.** Each finding gets an owner, a date and a re-test. The control test dates go into the estate file, so next quarter the scorecard is evidence, not opinion.

Two shorter scenarios:

1. **"Allowlisting is on" (audit-only).** An EDR alert shows `invoice_tool.exe` ran from `Downloads`. The allowlisting log shows "would have been blocked". *Do:* contain the host, then plan enforcement: collect audit events for two weeks, build publisher rules, enforce on a pilot group, then everyone.
2. **The UAT refresh.** A tester screenshots a "fake" customer record in a bug ticket; the phone number is real. *Do:* treat it as a data incident (who saw it, where it went), fix the masking job for the new column, add a sampling test after every refresh.

---

## 6. Common mistakes

- Answering "we have many layers" without naming what each one stops or how it was tested.
- Leaving allowlisting, ASR rules or DLP in **audit mode** forever.
- Counting controls that share one dependency (tenant, admin account, policy tool) as separate layers.
- Backups that the production admin can delete, or immutability in governance mode only.
- "Backups completed" as evidence, with no timed restore drill.
- Masking jobs that miss new columns; dynamic masking treated as encryption.
- Admins reading email and browsing with their admin account.
- Phishing simulations that shame people, or that measure only the click rate.
- Running attack simulations without authorization or without telling the SOC.
- Tests done once at go-live, never again (control drift).

---

## 7. Interview questions

<details><summary><b>Q1. Explain defense in depth in 60 seconds.</b></summary>
Defense in depth means several independent layers of controls, so one failure does not become a breach. I use five layers: data, application, endpoint, network, and people and access. Each answers one question: can data stay secure and recoverable, can software resist exploitation, can malicious execution be restricted, can malicious traffic and movement be limited, can unauthorized access be prevented. For a phishing attack, macro blocking stops it on the endpoint, DNS and egress filtering stop the download and C2 on the network, phishing-resistant MFA and separate admin accounts stop credential reuse, segmentation stops lateral movement, and immutable, tested backups make ransomware recoverable. Across all layers you need governance, monitoring, response and regular control testing.
</details>

<details><summary><b>Q2. Why must layers be independent? Give an example of a hidden single point of failure.</b></summary>
Because controls that share a dependency fail together. Example: endpoint policies, DNS filtering, Conditional Access and DLP all managed from one cloud tenant. A stolen standing Global Administrator, or one bad policy rollout, removes them all at once. Fixes: protect the tenant (PIM, PAWs, phishing-resistant MFA, break-glass monitoring) and keep some controls on a different plane, such as immutable backups in a separate account and an egress firewall managed separately.
</details>

<details><summary><b>Q3. How do you prove a control works?</b></summary>
A config check shows the setting exists; a functional test shows it blocks. For example, run an unsigned test binary to test allowlisting, open a test macro file from the internet, connect from the user subnet to the DB port, replay a leaver's token, and time a restore. Record date, scope, result and evidence. Repeat on a schedule and after changes, because controls drift. Atomic Red Team or a BAS tool can automate technique-level tests mapped to ATT&CK, only on systems you are authorized to test.
</details>

<details><summary><b>Q4. What makes a backup ransomware-resistant?</b></summary>
Immutability that even admins cannot remove (S3 Object Lock in compliance mode, a locked Azure immutable vault, AWS Backup Vault Lock), a separate account with different admins and credentials, encryption, enough retention to go back before the attacker arrived, and regular timed restore tests against the RTO and RPO. A backup that has never been restored is a hope.
</details>

<details><summary><b>Q5. Static vs dynamic data masking?</b></summary>
Static masking permanently replaces real values in a copy, for test and dev. Dynamic masking or redaction (Oracle Data Redaction, SQL Server Dynamic Data Masking) hides values in query results for some users while the stored data is unchanged. Dynamic masking is not a security boundary against users who can run ad-hoc queries, so combine it with least privilege and auditing. Test masking by sampling the copy, because new columns get missed.
</details>

<details><summary><b>Q6. Allowlisting, macro blocking and ASR rules: what do they each stop?</b></summary>
Macro blocking stops macros in files from the internet (Mark-of-the-Web) from running at all. ASR rules block behaviors, such as Office starting child processes, credential theft from LSASS, or ransomware-like activity. Allowlisting (App Control for Business or AppLocker; fapolicyd on Linux) blocks any program not on the approved list, so a dropped payload never runs. All three must be enforced, not left in audit mode.
</details>

<details><summary><b>Q7. How do you stop admin credentials from being stolen and reused?</b></summary>
Separate admin accounts with no mailbox or browsing, used only from privileged access workstations; just-in-time elevation with Entra PIM or a temporary elevated access tool on AWS, with short activation, MFA and approval; phishing-resistant MFA (FIDO2) for every admin; tiering so top-tier accounts never sign in to ordinary devices; and only two monitored break-glass accounts with standing rights.
</details>

<details><summary><b>Q8. How would you measure a phishing simulation programme?</b></summary>
Report rate first, then click rate, credential submission rate and time to first report. A healthy programme has a report rate at least as high as the click rate and a falling time to first report. Run it with HR and legal agreement, no public shaming, fair lures and short training at the moment of the click. The goal is a reporting culture that feeds the SOC.
</details>

---

## 8. Checklist

- [ ] I can draw the 5 layers and say each layer's defense-check question.
- [ ] I can name the 8 controls per layer, what each stops and one control test for each.
- [ ] I can explain why layers must be independent and give a hidden single point of failure.
- [ ] I can explain immutable backups (governance vs compliance), restore testing, RTO and RPO.
- [ ] I can explain static vs dynamic masking, allowlisting, macro blocking, ASR rules, DNS filtering, microsegmentation, NAC, JIT admin and PAWs.
- [ ] I ran the lab, read parts (a)–(g), and did at least two "break it yourself" changes.

## 9. References

- NIST SP 800-53 Rev. 5 (controls) and SP 800-53A Rev. 5 (assessing controls); NIST SP 800-84 (test, training and exercise programs).
- NIST Cybersecurity Framework 2.0; NIST IR 8374 Rev. 1 (ransomware profile).
- CIS Critical Security Controls v8.1 (for example Control 2 software inventory and allowlisting, Control 11 data recovery, Control 14 awareness training).
- Australian Cyber Security Centre (ASD's ACSC) Essential Eight: application control, patching, Office macro settings, user application hardening, restricting admin privileges, MFA, regular backups.
- CISA #StopRansomware Guide.
- MITRE ATT&CK (technique IDs above); Red Canary Atomic Red Team; MITRE Caldera.
- Microsoft Learn: attack surface reduction rules reference; exploit protection; App Control for Business and AppLocker; device control; macros from the internet blocked by default in Office; Privileged Identity Management; privileged access strategy and enterprise access model; Azure DNS security policy; Azure Backup immutable vault.
- AWS documentation: S3 Object Lock; AWS Backup Vault Lock; Route 53 Resolver DNS Firewall; IAM Identity Center temporary elevated access; TEAM (Temporary Elevated Access Management) open-source solution.
- Kubernetes documentation: Network Policies.
- Oracle documentation: Data Redaction; Data Masking and Subsetting; Data Safe.

Tool and product names change often. Verify names, licensing and defaults on the vendor's site before you recommend them at work.

**Back to:** [Module 03 overview](README.md) · **Related:** [05 · Security architecture and operations](05-security-architecture-and-operations.md) · [Guardrails handbook (the same idea for AI systems)](../../guardrails/README.md)
