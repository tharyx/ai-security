# 04 · Third-party risk, BIA and BC/DR

> **Module:** 04 Risk Management and ISO 27001 · **Week:** 8 · **Time:** ~6 hours
> **You will:** assess a supplier's risk, take part in vendor selection (EOI, RFI, RFP, RFQ, conflict of interest, right to audit), run a simple business impact analysis (BIA), set RTO and RPO, explain how BCP and DRP fit together, and choose resilience techniques (clustering, load balancing, autoscaling, platform diversity, capacity planning).
> **Certification:** Security+ SY0-701/801 domains 3 and 5 · ISC2 CC domain 2 · ISO/IEC 27001 controls 5.19–5.23 (suppliers), 5.29–5.30 (continuity), 8.13–8.14 (backup, redundancy)

---

## 1. Why it matters in a SOC / cloud-security job

Your company is only as secure as the vendors it trusts, and every cloud provider and SaaS tool is a vendor.

- A supplier with network or data access can become the way in. Supply-chain attacks are a major trend. Check the details of any case you quote in an interview, from a reliable source.
- Cloud outages are a reality. Even large providers have regional failures. Your continuity plan must assume it.
- After a ransomware attack, the question is: "how fast can we restore which systems?" That is the BIA and DR plan, answered under pressure.
- The **shared responsibility model** decides which risks belong to you and which to the provider.

---

## 2. Understand it

![BIA, RTO and RPO on a timeline](../../images/cyb-04-bia-rto-rpo.svg)

### 2.1 Third-party (vendor) risk

| Stage | What to do |
|---|---|
| **Inventory and tier** | List all vendors. Tier them: high (sensitive data, deep access, critical service) → low (office supplies) |
| **Due diligence** | Before signing: security questionnaire, certifications (ISO/IEC 27001 certificate with the right *scope*, SOC 2 report), pen test summary, financial and legal checks |
| **Contract** | Security requirements, breach notification time, audit rights, data location, subcontractors, exit and data return/deletion |
| **Ongoing monitoring** | Annual reassessment (more often for high tier), security ratings, news, incident notices |
| **Offboarding** | Remove access, collect or delete data, rotate shared secrets, record it |

Questions to ask any vendor: What data do you hold? Who can access it? Is it encrypted at rest and in transit? Do you have MFA for admins? How do you handle incidents and when will you tell us? What happens to our data when we leave?

Related terms: **SLA** (service level agreement), **MSA** (master services agreement), **DPA** (data processing agreement, where personal data is shared), **SBOM** (software bill of materials: a list of components in software, useful for supply-chain risk), **fourth party** (your vendor's vendor).

### 2.2 Shared responsibility in the cloud

| Layer | IaaS (VMs) | PaaS | SaaS |
|---|---|---|---|
| Physical, hardware | Provider | Provider | Provider |
| OS and runtime | **You** | Provider | Provider |
| Application | **You** | **You** | Provider |
| Identity, access, data | **You** | **You** | **You** |

Rule: **you are always responsible for your data, your identities and your configuration.** Most cloud incidents are customer misconfiguration.

### 2.3 Business impact analysis (BIA)

A BIA finds which business processes matter most and what happens when they stop.

1. List business processes (not systems) such as "take orders", "pay staff".
2. For each, estimate impact over time: money, customers, legal, safety, reputation.
3. Find the **maximum tolerable downtime (MTD)**: the point where the damage is unacceptable.
4. Set **RTO** (recovery time objective) *shorter* than MTD, and **RPO** (recovery point objective): the maximum data loss.
5. List dependencies: which systems, data, people, suppliers and sites each process needs.
6. Rank the processes. This gives the restore order.

| Term | Meaning | Example |
|---|---|---|
| MTD / MAO | Maximum tolerable downtime / outage | 24 hours for order taking |
| RTO | Target time to restore service | 4 hours |
| RPO | Target age of the latest usable data | 15 minutes |
| WRT | Work recovery time: time to catch up after systems return | 2 hours |
| MTTR / MTBF | Mean time to repair / between failures | Reliability metrics |

RTO + WRT should fit inside MTD.

RPO sets backup frequency. RPO of 15 minutes means you need log shipping or replication, not nightly backups.

### 2.4 BCP and DRP

| | BCP (business continuity plan) | DRP (disaster recovery plan) |
|---|---|---|
| Focus | Keep critical *business processes* going | Restore *IT systems and data* |
| Content | Alternate work sites, manual workarounds, communication, roles | Backup and restore steps, failover, system order, runbooks |
| Owner | Business leaders | IT / operations |

Recovery site types: **hot** (live copy, minutes), **warm** (equipment ready, data restored, hours), **cold** (empty space, days). Cloud gives extra options: multi-region, pilot light, backup and restore.

**Testing is the point.** Types: document review, tabletop (talk-through), walkthrough, simulation, parallel test (run the DR site beside production), and full failover. Record the actual recovery time and compare it with the RTO. Fix the plan after each test.

### 2.5 Ransomware and recovery

Backups should survive an attacker with admin rights: offline or **immutable** copies, separate credentials, tested restore of identity services (the directory) first, and a **clean room** to check restored systems before connecting them. The NIST ransomware profile (see lesson 02) lists the outcomes to aim for.

> **From DBA to security**
> This is your home ground.
> - **RTO/RPO:** you have set them for databases. Say so: "I have designed backup and standby strategies against agreed RPO and RTO."
> - **RMAN, Data Guard, Flashback, archived redo shipping:** each one is a recovery technique with a different RPO and RTO. Describe them that way.
> - **Restore tests:** if you have done a surprise restore at 3 a.m., you know why testing matters. Use that as a STAR story (module 12).
> - **Dependencies:** a database restore is useless without the network, storage, directory, application and DNS. A BIA asks the same.
> - **Vendors:** Oracle support, cloud providers, hosting. You already manage vendors. Now add the security questions.

### 2.6 Choosing a vendor: RFI, RFP, RFQ, EOI, conflict of interest, right to audit

Security+ SY0-801 objective 5.3 adds the **selection** step that comes before section 2.1's due diligence. Security should be inside the buying process from the first document, not asked to "approve" a vendor the business already picked.

| Document | What the buyer is asking | Security's part |
|---|---|---|
| **EOI** (expression of interest) | "Who is interested and able to do this?" A short first filter | Ask for certifications held (with scope) and the countries data would be in, so unsuitable vendors drop out early |
| **RFI** (request for information) | "Tell us how you would do this." Learning the market, no commitment | Ask how they handle identity, logging, encryption, incidents and subcontractors |
| **RFP** (request for proposal) | "Propose a solution and a price against our requirements." The main evaluation | Put security requirements, the questionnaire and evidence requests in the RFP, with a **weight** in the scoring, and define deal-breakers (no MFA for admins, no breach notice clause) |
| **RFQ** (request for quotation) | "Price this exact, already-defined item." | Make sure the specification being priced already includes the security features (SSO, log export) so they are not a costly extra later |

A common order is EOI or RFI, then RFP, then RFQ for a well-defined part, but organisations mix them; what matters is that security requirements are in writing before vendors answer.

**Conflict of interest.** A person who scores or approves a vendor must not have a personal stake in it: shares, a relative working there, a recent job there, a gift or a promised job. Each evaluator declares interests before the evaluation and steps out where one exists, and the declaration is kept with the decision. A hidden conflict can turn into a bribery case (see [module 17, AML and anti-bribery](../17-security-program-and-policy/01-building-a-cybersecurity-program.md#210-compliance-areas-beyond-security-amlctf-and-anti-bribery)).

**Agreement types** you will see: **NDA** (confidentiality, signed before sensitive details are shared), **MSA** (the master terms), **SOW** or work order (one specific piece of work under the MSA), **SLA** (measurable service levels, with credits), **MOU/MOA** (a memorandum of understanding or agreement, often less binding, common between public bodies or partners), **BPA** (business partners agreement: how two partners share work, profit and responsibility), and the **DPA** for personal data.

**Right to audit.** A clause that lets you, or an auditor you appoint, check the vendor's controls: on site, by document review, or by technical testing. Large cloud providers rarely accept individual audits; they offer independent reports (SOC 2 Type II, ISO/IEC 27001 certificates with their scope) instead. Ask for the report, check its period and scope, and read the "complementary user entity controls": those are your part of the work. Keep the right to audit for smaller vendors that hold sensitive data.

**Rules of engagement.** Before anyone tests a vendor's systems (or a vendor tests yours, such as a penetration testing firm), agree in writing: scope (IP ranges, apps, accounts), allowed techniques, testing windows, emergency contacts, a stop condition, and how findings and any data seen are handled. Scanning a vendor without permission is an attack, however good the reason. Details are in [pentesting lesson 01](../09-pentesting-fundamentals/01-ethics-scope-and-methodology.md#24-types-of-tests).

**Vendor monitoring** after signature: reassessment by tier (yearly for high-tier, more often after incidents), renewal of certificates and assurance reports (and the bridge letter that covers the gap between reports), security ratings and breach news, SLA reports, changes of subcontractor (fourth parties) or data location, and an exit plan that is tested.

**For a SOC analyst:** vendors appear in your logs as guest accounts, VPN users, OAuth apps with consent to your data, API keys and support sessions. Give each one an owner and an expiry, alert on use outside agreed hours or from new places, and treat a vendor's breach notice as the start of your own incident. Attackers use vendors in two ways: compromising a managed service provider to reach all its customers, and posing as a vendor to change bank details for an invoice (business email compromise).

### 2.7 Resilience by design: diversity, clustering, load balancing, autoscaling, capacity

Section 2.4 covers sites and recovery plans; [networking lesson 10](../02-networking/10-physical-layer-operations-and-resilience.md#211-dr-and-high-availability-metrics) covers availability numbers and [FHRP virtual IPs](../02-networking/10-physical-layer-operations-and-resilience.md#24-first-hop-redundancy-fhrp-and-virtual-ips). Security+ SY0-801 objective 3.4 also asks how systems are **built** to keep running.

| Technique | What it is | What it protects against | Security catch |
|---|---|---|---|
| **High availability** | Removing single points of failure so the service survives a component loss | Hardware and component failure | HA pairs must be patched and hardened the same; the standby is often forgotten |
| **Clustering** | Several servers act as one system, sharing state; another node takes over when one fails (active-active or active-passive) | Server failure; planned maintenance with no downtime | Shared storage and cluster credentials are high-value; a "split brain" (both nodes think they lead) can corrupt data |
| **Load balancing** | A device or service spreads requests over many servers and skips unhealthy ones | Overload and single-server failure | It sees all traffic, so it is often where TLS ends and where a WAF sits; protect its admin interface and certificates. Load balancing is not clustering: the servers behind it may not share any state |
| **Autoscaling** | Adding or removing instances automatically based on load | Demand spikes | New instances must start from a hardened, scanned image, join the inventory and get their agents automatically; set a maximum, or a flood of requests becomes a huge bill ("denial of wallet") |
| **Platform diversity** | Using different operating systems, vendors or technologies for the same function | One vulnerability or one bad update taking down everything | More skills, patching and tooling to maintain; diversity only helps where the copies really are independent |
| **Multi-cloud** | Using more than one cloud provider | One provider's outage, commercial lock-in | Several identity models, logging formats and consoles to secure; misconfiguration risk grows with each one |
| **Geographic dispersion** | Copies in different regions or sites | Regional disasters and power or network loss | Each copy must meet the data-residency rule (see [module 17, geofencing](../17-security-program-and-policy/03-assets-classification-and-dlp.md#211-geolocation-and-geofencing)) |
| **Power resilience** | UPS, generators, dual power supplies and feeds | Power cuts and surges | Covered with equipment protection in [module 17, lesson 05](../17-security-program-and-policy/05-physical-and-environmental-security.md#23-protecting-equipment) |

**Capacity planning** asks, before the crisis, whether there is enough of three things:

- **People:** enough trained staff for on-call and incidents, cross-training so no single person is the only one who can restore a system, and succession for key roles.
- **Technology:** tools and licences that scale (the SIEM ingestion limit, the EDR licence count, the backup software's limits).
- **Infrastructure:** compute, storage, network bandwidth, power and cooling, with headroom for growth and for a failover that moves all the load to one site.

**For a SOC analyst:** resilience features show up in alerts. A health-check failure storm can be an attack or a failed deployment; a sudden autoscaling event can be a DDoS, a crypto-mining compromise or a product launch; a cluster failover at 03:00 deserves a look at what failed. Attackers target the shared parts: the load balancer's certificate, the cluster's storage, the image pipeline that every autoscaled instance comes from.

### 2.8 Recovery execution: playbooks, backup integrity and ending recovery

Sections 2.3 to 2.5 set the targets and the plan. This section is about the day you actually recover from a cyber attack, which is different from recovering from a flood: the attacker may still be inside, and the backups may be infected.

**NIST SP 800-184** (*Guide for Cybersecurity Event Recovery*, December 2016) splits recovery into two phases:

- **Tactical recovery:** carrying out a **recovery playbook** written before the incident. The guide describes organising a playbook into **initiation** (what triggers it, who declares it), **execution** (ordered steps, dependencies, checks) and **termination** (when and how recovery ends). It says it is not itself a playbook; it tells you how to plan and prepare one, ideally one per type of cyber event.
- **Strategic recovery:** using the lessons to improve the organisation's controls (all the CSF functions) so the next event is less likely and less damaging.

A one-page recovery playbook, per incident type:

| Part | Content | Example (ransomware on the file servers) |
|---|---|---|
| Trigger and authority | Who may start it, after what | Incident commander, once containment is confirmed |
| Preconditions | What must be true first | Attacker access removed; credentials reset; clean build environment ready |
| Restore order | Dependencies first | Directory and DNS, then storage, then file servers, then applications |
| Restore point rule | Which backup is allowed | Newest backup from **before** the earliest attacker activity, immutable copy, hash verified |
| Verification | How each step is proven | Malware scan of restored data, configuration compared with the baseline, test logons |
| Reconnection | In stages | Isolated clean network first, then internal users, then partners and internet |
| Communication | Who is told, when | Status to staff every 4 hours; regulator updates per [module 18 lesson 03](../18-incident-forensics-and-regulatory-compliance/03-breach-notification-across-jurisdictions.md) |
| End criteria | When recovery is over | See the table below |

**What CSF 2.0 expects** (Recover function, *Incident Recovery Plan Execution*, RC.RP; paraphrased, check the official text):

| ID | In short |
|---|---|
| RC.RP-01 | The recovery part of the incident response plan is executed once the incident response process starts it |
| RC.RP-02 | Recovery actions are selected, scoped, prioritised and performed |
| **RC.RP-03** | **The integrity of backups and other restoration assets is verified before they are used** |
| RC.RP-04 | Critical mission functions and cybersecurity risk management are considered when setting post-incident operational norms |
| RC.RP-05 | Restored assets are verified, systems and services are restored, and normal operating status is confirmed |
| **RC.RP-06** | **The end of incident recovery is declared based on criteria, and incident-related documentation is completed** |

The communication outcomes sit next to them (RC.CO: recovery activities and progress communicated to stakeholders; public updates through approved methods and messaging). PR.DS-11 (backups created, protected, maintained and tested) is the Protect-side partner of RC.RP-03.

**Verifying a backup before you restore it (RC.RP-03).**

1. **Date against dwell time.** When did the attacker first get in (earliest evidence, not first alert)? Anything taken after that may contain their persistence: accounts, scheduled tasks, web shells, changed configuration.
2. **Integrity.** Compare a hash of the backup with the hash recorded **when it was taken**, stored somewhere the attacker could not reach. Immutable or offline storage reduces the risk but is not a substitute for the check.
3. **Restore into isolation first.** A clean, separate network; scan the restored data and systems with current signatures and the incident's IOCs; compare configuration with the known-good baseline.
4. **Application checks.** Databases: `RMAN VALIDATE`, consistency checks, row counts against the last known totals, and a review of users, roles and triggers created during the dwell time.
5. **Record it.** Which backup, its hash, who checked it, when. Auditors and regulators ask.

For OT (PLC programs, HMI projects, engineering workstations), NIST's **SP 1339** *OT Backup Quick Start Guide* (June 2026) covers which assets to back up and how to build backups into change management and test them; restoring them safely is in [module 18, lesson 06](../18-incident-forensics-and-regulatory-compliance/06-ot-ics-incident-response-and-recovery.md#28-recovery-from-known-good-verified-in-stages).

**Criteria for ending recovery (RC.RP-06).** "The system is up" is not a criterion. Write them in the playbook:

| Criterion | Evidence |
|---|---|
| Critical services restored and tested by their business owners | Sign-off per service |
| No sign of the attacker for an agreed watch period | Hunting results; EDR and SIEM quiet for the IOCs and techniques seen |
| Root cause addressed, or a compensating control in place | Change records (patch, MFA, firewall rule) |
| Fresh backups taken after recovery and verified | Backup job reports with hashes |
| Monitoring raised for a defined post-incident period | Detection changes, watch list |
| Documentation complete | Incident report, decisions log, evidence register, lessons-learned actions with owners |
| Notifications and regulator updates done | Notification log |

**Rotation is not recovery.** Resetting passwords and keys removes one access path; it does not restore integrity. Recovery is finished only when the restored systems are verified and the end criteria are met.

**Checking the work.** When an MSP, a cloud provider or your AI assistant reports "restored and verified", ask: which backup (ID and timestamp), compared with which dwell-time estimate, what hash was recorded at backup time and what does it show now, where was it restored first, which scans and checks were run, and who signed which end criterion. A screenshot of a green "restore succeeded" job is evidence that the copy worked, not that the copy was clean.

---

## 3. Hands-on

No new code lab. Reuse and extend the risk register lab.

1. **Add vendor risks.** Add three vendor risks to `lab/samples/risks.yaml` (a payroll SaaS, a cloud hosting provider, an IT contractor with admin access). Give honest likelihood and impact, a treatment (transfer, mitigate) and an owner. Run the demo.
2. **Vendor questionnaire.** Write a 10-question security questionnaire for a SaaS vendor that will hold customer data. Mark which answers are red flags.
3. **Mini BIA (1 hour).** List 5 processes of a fictional shop (take orders, pay staff, ship goods, support customers, run the website). For each give MTD, RTO and RPO, and the systems that support it. Decide the restore order.
4. **RTO check.** For a 500 GB database, estimate the restore time from your backup tool and storage. Is it shorter than the RTO you wrote? If not, what changes (faster storage, standby, snapshots)?
5. **RFP security section (45 minutes).** For a fictional payroll SaaS, write the security part of an RFP: ten requirements, which are deal-breakers, how many of the 100 scoring points security gets, the evidence you will ask for (assurance report, pen test summary), and a right-to-audit and breach-notice clause in your own words. Add a one-line conflict-of-interest declaration for the evaluators.
6. **Resilience review.** For the order system in your mini BIA, mark which of clustering, load balancing, autoscaling, multi-region and platform diversity it would need to meet its RTO, and write one security catch for each choice.
7. **Optional free tools:** OpenSSF Scorecard and `pip-audit` / `npm audit` show the health of open-source dependencies (software supply chain). Use them on a small personal project.
8. **Recovery playbook (45 minutes, section 2.8).** For the order system in your mini BIA, write the one-page playbook from section 2.8 for ransomware. Then take three backups with made-up timestamps and hashes (one after the attacker's first activity, one on mutable storage, one whose current hash differs from the recorded one) and decide which you may restore. Check your reasoning against `pick_restore_point` in the [module 18 OT tabletop lab](../18-incident-forensics-and-regulatory-compliance/lab/ot_ir_tabletop.py), which applies the same rule.

---

## 4. Practice platforms

- **TryHackMe / HTB:** these cover recovery in incident response rooms and cloud labs. Search "Incident response", "Ransomware" and "Cloud shared responsibility".
- **Free:** ready-to-use templates from NIST (SP 800-34 contingency planning), and CISA's free tabletop exercise packages (CTEP).
- **Library:** the NIST ransomware profile (IR 8374 Rev. 1), and the incident response playbook documents in the library, are good for exercises.

---

## 5. Three realistic scenarios

**1. The supplier breach notice.** *What happened:* a payroll SaaS vendor reports a breach that may include employee data. *Investigate:* what data of ours, which period, was it encrypted, what did the contract promise? *Do:* open an incident, ask for the vendor's forensic summary, assess legal duties (privacy team and counsel decide on notification), rotate shared credentials and API keys, update the vendor's risk rating.

**2. DR plan versus reality.** *What happened:* the plan says RTO 4 hours for the order system. In a test, restore takes 11 hours because of the network and the directory. *Do:* record the real number, brief the business owner, and choose: faster technology, reduce scope, or accept the longer RTO formally.

**3. The cloud region problem.** *What happened:* a provider region has an outage and the main app is down. *Investigate:* what was single-region? What was not tested? *Do:* use the BCP to run manual workarounds and customer communication, then decide on multi-region design based on the BIA, not on fear.

---

## 6. Common mistakes

- Accepting an ISO certificate without checking the scope and the date.
- Questionnaires with no follow-up. A "no" needs an action.
- Setting RTO and RPO by guessing, instead of asking the business.
- A backup that nobody has restored.
- A DR plan stored only on the systems that fail.
- Planning for system loss only, forgetting people, buildings and suppliers.
- Assuming the cloud provider backs up your data for you, without checking.

---

## 7. Interview questions

<details><summary><b>Q1. What is third-party risk management?</b></summary>
Identifying, assessing, monitoring and managing the security risk that suppliers bring, from selection through contract, monitoring and exit.
</details>

<details><summary><b>Q2. How do you assess a new SaaS vendor?</b></summary>
Tier it by data sensitivity and access. Use a questionnaire, review its certificates (with scope) and reports, check the contract (breach notice, audit rights, data return), and set a review schedule.
</details>

<details><summary><b>Q3. What is the cloud shared responsibility model?</b></summary>
The provider secures the cloud infrastructure. The customer secures what they put in it: identities, data, configuration, and more of the stack the closer to IaaS they are.
</details>

<details><summary><b>Q4. What is a BIA?</b></summary>
A study of which business processes are critical, the impact of their downtime over time, and what recovery targets (RTO, RPO) and dependencies they need.
</details>

<details><summary><b>Q5. RTO vs RPO?</b></summary>
RTO: how quickly service must be back. RPO: how much recent data we can lose.
</details>

<details><summary><b>Q6. What is MTD and how does it relate to RTO?</b></summary>
Maximum tolerable downtime is the longest outage the business survives. RTO plus work recovery time must be less than MTD.
</details>

<details><summary><b>Q7. BCP vs DRP?</b></summary>
BCP keeps the business running. DRP restores IT. DRP is one part of BCP.
</details>

<details><summary><b>Q8. Hot, warm and cold site?</b></summary>
Hot: running copy, fast failover. Warm: hardware ready, data must be restored. Cold: space only, slowest and cheapest.
</details>

<details><summary><b>Q9. How would you test a DR plan?</b></summary>
Start with a tabletop, then walkthrough and simulation, and eventually an actual restore or failover in an isolated environment. Measure real times against RTO and RPO and fix gaps.
</details>

<details><summary><b>Q10. How do you protect backups from ransomware?</b></summary>
Immutable or offline copies, separate credentials, network isolation, monitoring of backup deletion, and regular tested restores.
</details>

<details><summary><b>Q11. Scenario: your key vendor is breached. What do you do first?</b></summary>
Get facts from the vendor, find what data and access of ours are involved, rotate credentials and tokens, increase monitoring on the integration, open an incident and involve legal and privacy as needed.
</details>

<details><summary><b>Q12. How can a DBA's experience help in BC/DR?</b></summary>
Practical backup, restore, standby and failover design against real RPO and RTO, plus restore testing discipline and knowledge of dependencies between systems.
</details>

<details><summary><b>Q13. RFI vs RFP vs RFQ vs EOI?</b></summary>
EOI: who is interested and qualified. RFI: how would you do it (learning, no commitment). RFP: propose a solution and price against our written requirements (the main evaluation, where security requirements and their scoring weight go). RFQ: price this exact, already-defined item. Security must be in the requirements before vendors answer.
</details>

<details><summary><b>Q14. A large cloud provider refuses your right-to-audit clause. What do you do?</b></summary>
Rely on its independent assurance instead: the SOC 2 Type II report and ISO/IEC 27001 certificate, checking period, scope and exceptions, plus the complementary user entity controls that are our job. Record the reliance in the vendor file, keep contractual breach-notice and data-location terms, and keep the right to audit for smaller vendors holding sensitive data.
</details>

<details><summary><b>Q15. How do you handle a conflict of interest in a vendor evaluation?</b></summary>
Every evaluator declares interests before scoring (shares, relatives, past or promised jobs, gifts). Anyone with a conflict steps out of that evaluation, and the declarations are filed with the decision. An undeclared conflict found later is escalated to compliance; it may be a bribery issue.
</details>

<details><summary><b>Q16. Clustering vs load balancing?</b></summary>
A cluster is several nodes acting as one system with shared state, so another node takes over the work when one fails. A load balancer spreads independent requests across servers and skips unhealthy ones; the servers may share nothing. They are often combined. Security-wise, protect the cluster's shared storage and credentials and the load balancer's certificates and admin interface.
</details>

<details><summary><b>Q17. What security problems does autoscaling create?</b></summary>
Every new instance must be secure from its first second: built from a hardened, scanned golden image, registered in the inventory, with EDR and logging installed automatically. Without a maximum, an attack that drives load can scale up the bill ("denial of wallet"). Short-lived instances also mean evidence must be in central logs, not on the host.
</details>

<details><summary><b>Q18. Does platform diversity always improve resilience?</b></summary>
Only when the copies really are independent. Two operating systems that share one identity system, one network or one admin team can still fail together. Diversity also costs skills, tooling and patching effort, so use it where one shared flaw would hurt most.
</details>

<details><summary><b>Q19. What are the three areas of capacity planning?</b></summary>
People (enough trained staff, cross-training, succession), technology (tools and licences that scale) and infrastructure (compute, storage, bandwidth, power and cooling, with headroom for a full failover to one site).
</details>

<details><summary><b>Q20. What is a recovery playbook and how is it organised?</b></summary>
A pre-written, per-incident-type procedure for the tactical recovery phase (NIST SP 800-184): initiation (trigger, authority, preconditions), execution (restore order by dependency, restore-point rule, verification, staged reconnection, communication) and termination (end criteria and documentation). Strategic recovery then feeds the lessons into the wider security program.
</details>

<details><summary><b>Q21. How do you verify a backup before restoring after ransomware?</b></summary>
Pick one taken before the earliest attacker activity; compare its hash with the hash recorded at backup time; prefer immutable or offline copies; restore into an isolated network first; scan with current signatures and the incident's IOCs; compare configuration and accounts with the known-good baseline; record the backup ID, hash and checker. This is CSF 2.0 RC.RP-03.
</details>

<details><summary><b>Q22. When is recovery over?</b></summary>
When written criteria are met and documented (CSF 2.0 RC.RP-06): critical services restored and accepted by owners, no attacker activity over an agreed watch period, root cause fixed or compensated, fresh verified backups, monitoring raised, notifications done and the incident documentation complete. Not when the dashboard turns green.
</details>

---

## 8. Checklist

- [ ] I can describe a vendor risk process from onboarding to exit.
- [ ] I can explain shared responsibility for IaaS, PaaS and SaaS.
- [ ] I did a mini BIA and can state MTD, RTO and RPO for each process.
- [ ] I can explain why restore tests matter in numbers, not words.
- [ ] I can put EOI, RFI, RFP and RFQ in order and say where security requirements go, and explain right to audit, conflict of interest and rules of engagement.
- [ ] I can explain clustering, load balancing, autoscaling, platform diversity, multi-cloud and capacity planning, with one security catch for each.
- [ ] I wrote a one-page recovery playbook for one incident type, with a restore-point rule, verification steps (RC.RP-03) and end criteria (RC.RP-06).

## 9. References

- NIST SP 800-34 Rev. 1 (contingency planning) and NIST SP 800-161 Rev. 1 (supply chain risk management).
- ISO/IEC 27001:2022 controls 5.19–5.23 and 5.29–5.30; ISO 22301 (business continuity management).
- CISA Cybersecurity Tabletop Exercise Packages (CTEP).
- NIST IR 8374 Rev. 1 (ransomware profile).
- CompTIA Security+ objectives (SY0-801 objectives 3.4 and 5.3): https://www.comptia.org/en-us/certifications/security/v8/; ISC2 CC domain 2.
- NIST SP 800-184, *Guide for Cybersecurity Event Recovery* (December 2016): https://csrc.nist.gov/pubs/sp/800/184/final
- NIST CSF 2.0 (CSWP 29), Recover function (RC.RP, RC.CO) and PR.DS-11: https://doi.org/10.6028/NIST.CSWP.29
- NIST SP 1339, *OT Backup Quick Start Guide* (June 2026): https://csrc.nist.gov/pubs/sp/1339/final

**Next:** [05 · NIST RMF and SP 800-53](05-nist-rmf-and-800-53.md) · **Back to:** [Module 04 overview](README.md)
