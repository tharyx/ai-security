# 03. Assets, classification, labeling, handling and DLP

> **Module:** 17 · Security Program and Policy · **Time:** ~4 hours
> **You will:** build an asset inventory that security can use, choose a classification scheme (government vs private sector, with the Indian context), write a labeling and handling standard as a matrix, reclassify and declassify safely, and pick the right DLP technology, including DLP for GenAI prompts.
> **Certification map:** CISSP Domain 2 (asset security); Security+ (data classification, DLP); ISO/IEC 27001:2022 A.5.9 to A.5.14, A.8.10, A.8.12; NIST CSF 2.0 ID.AM, PR.DS.
> **Lab:** [`lab/handling_matrix.py`](lab/handling_matrix.py) with [`lab/fixtures/data_flows.json`](lab/fixtures/data_flows.json).

---

## In one minute

- You cannot protect what you have not listed. An inventory is useful only when each entry has an **owner**, a **classification** and a **location**.
- **Owner** decides (classifies, approves access). **Custodian** runs the controls (the DBA, the cloud team). **User** follows the rules.
- Keep the private-sector scheme small: four levels (Public, Internal, Confidential, Restricted) is enough for most firms.
- A **label** tells people and tools what the data is. A **handling standard** tells them what to do with it, per class, for storing, sending, printing, AI use and disposal. Write it as one matrix.
- Unlabelled data should be treated as Confidential until the owner says otherwise.
- **DLP** enforces the handling standard on endpoints, networks, email, cloud apps and, now, prompts to AI tools.

---

## 1. Why it matters in a SOC / cloud-security job

- Alert triage depends on asset context: "S3 bucket made public" is noise for a marketing image bucket and a breach for a KYC export bucket. The inventory and labels tell you which.
- DPDP, GDPR and CERT-In reporting all start with "what data was affected?". Without classification, the first day of every incident is spent finding out.
- DLP alerts land in the SOC. Knowing the handling rules behind them lets you separate a real exfiltration from a user sending a public brochure.
- As a DBA you were a **custodian**: you ran TDE, masking and backups for data someone else owned. That role still exists, now for cloud storage and AI indexes too.

---

## 2. Understand it

### 2.1 The inventory: what to list and what to record

| Asset type | Examples | Discovery sources |
|---|---|---|
| Hardware | Laptops, servers, network devices, HSMs, OT | EDR, MDM, DHCP/NAC, purchase records |
| Software and services | Installed apps, SaaS, APIs | EDR inventory, SSO app catalogue, CASB discovery, expense reports |
| Cloud resources | Accounts/subscriptions, VMs, buckets, databases, keys | Cloud APIs, CSPM ([module 10](../10-cloud-security/05-cspm-cnapp-iac-scanning.md)) |
| Data stores | Databases, file shares, data lakes, backups, vector indexes | Data discovery scans, DBA catalogues, DSPM |
| Identities | Human, service, workload, AI agent identities | Directory, IAM, PAM |
| AI systems | Models, assistants, agents, AI features inside SaaS | The AI register in [07-ai-governance lesson 01](../../07-ai-governance/01-ai-inventory-and-system-register.md) |
| Cryptographic assets | Certificates, keys, algorithms in use | Certificate manager, KMS, the CBOM in lesson 06 |

For each entry record at least: **owner** (a named role, not "IT"), custodian, classification, location/jurisdiction, business criticality (from the BIA in [module 04](../04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md#23-business-impact-analysis-bia)), personal data yes/no, and last-verified date. An inventory that is not refreshed automatically is wrong within a month.

| Role | Does | DBA-world example |
|---|---|---|
| **Owner** | Classifies, approves access, accepts residual risk | Head of HR owns the payroll schema |
| **Custodian** | Implements and operates controls | DBA runs TDE, backups, audit; cloud team runs bucket policies |
| **User** | Uses data within the rules | Payroll clerk |

### 2.2 Classification schemes

**Government schemes** protect national security, so the levels describe damage to the nation:

| Country | Levels (verify current text) |
|---|---|
| United States | Top Secret, Secret, Confidential (EO 13526); plus Controlled Unclassified Information (CUI) for sensitive unclassified data |
| United Kingdom | OFFICIAL (with an OFFICIAL-SENSITIVE marking), SECRET, TOP SECRET |
| India | Top Secret, Secret, Confidential, Restricted (Manual of Departmental Security Instructions, used by ministries) |

The US also uses **FIPS 199** impact levels (low, moderate, high) for each of confidentiality, integrity and availability. That idea is useful in the private sector too: classify by impact, not by gut feeling.

**Private-sector scheme** (the one the lab uses):

| Class | Meaning | Examples (fictional bank) |
|---|---|---|
| **Public** | Approved for anyone | Press releases, published rates |
| **Internal** | For staff and approved partners; limited harm if leaked | Org charts, internal wiki, project plans |
| **Confidential** | Harm to customers or the company if leaked | Customer lists, contracts, source code, most personal data |
| **Restricted** | Severe harm, legal or regulatory consequences | Card data, KYC documents, Aadhaar-linked data, salary data, encryption keys, credentials |

Indian context to factor in when you set the classes: **DPDP Act** personal data (and children's data) needs Confidential or higher plus purpose and retention rules; **RBI's 2018 direction on storage of payment system data** requires that data to be stored only in India, so it needs a location rule, not just a class; sector regulators (SEBI CSCRF, IRDAI) add their own data-protection requirements. See [08-ai-compliance lesson 02](../../08-ai-compliance/02-privacy-gdpr-and-india-dpdp.md#25-indias-digital-personal-data-protection-act-2023).

Rules that keep a scheme usable: the owner classifies; when data is combined, the result takes the **highest** class of its parts; when in doubt, go one level up and ask.

### 2.3 Labeling

| Kind of label | Example | Who reads it |
|---|---|---|
| Visual | Header/footer "CONFIDENTIAL", watermark, email banner | People |
| Metadata | Microsoft Purview sensitivity label, file property, object tag on an S3 bucket, column comment or data-catalogue tag | Tools (DLP, CASB, AI gateways) |
| Physical | Coloured stickers on tapes and drives, "Restricted" on a printed board pack | People handling media |

Set a **default label** (for example Internal) so nothing is unlabelled, let users raise it, and use auto-labelling for patterns you trust (card numbers, Aadhaar-like numbers, salary files). Downgrading a label should need a reason and is logged.

### 2.4 The handling standard as one matrix

This is the standard the lab encodes (`HANDLING` in [`handling_matrix.py`](lab/handling_matrix.py)); real output of its `matrix_rows()`:

```text
Class | Personal mail | Outside | Public AI | Ent. AI | At rest | Print | Dispose
Public | allowed | plain OK | yes | yes | optional | secure, shared | delete
Internal | never | encrypt | no | yes | optional | secure, shared | clear
Confidential | never | encrypt | no | yes | encrypt | secure | purge
Restricted | never | encrypt | no | no | encrypt | no | purge + certificate
```

Read it as: "Confidential data may go into the **approved enterprise AI service** (contract says no training on our data, our tenant, logging on), but never into a free public chatbot; it must be encrypted at rest and when it leaves the company; it may only be printed on a secure-release printer; and its media must be **purged**, not just deleted."

A full standard usually adds rows for: storage locations allowed (and country), access approval needed, sharing with third parties (NDA or contract), mobile devices, retention, and logging. Disposal methods come from NIST SP 800-88 (clear, purge, destroy), explained in lesson 05.

### 2.5 Reclassification and declassification

Classification is not permanent. Common triggers:

- **Time:** quarterly results are Restricted until announced, then Public.
- **Events:** a product launch, a court filing, a merger closing.
- **Aggregation:** many Internal records combined into one export may become Confidential.
- **Retention end:** data due for deletion is disposed of, not declassified.

Process: the owner (only the owner) approves a downgrade, records the reason and date, and the labels and DLP rules follow. Anyone may request an upgrade at once if they think data is under-protected. Government declassification follows its own legal process and timelines; do not copy it for business data.

### 2.6 DLP technologies

| Where | What it sees | Good at | Weak at |
|---|---|---|---|
| **Endpoint DLP** | Copy to USB, print, upload in the browser, paste, screenshots | Data leaving a managed laptop, offline too | Unmanaged devices; heavy on endpoints |
| **Network DLP** | Traffic through proxies and gateways (needs TLS inspection) | Uploads to web services, unknown destinations | Encrypted traffic you cannot inspect; remote users off-VPN |
| **Email DLP** | Outbound messages and attachments | Wrong recipient, personal mailboxes, unencrypted Confidential mail | Files shared by link instead of attachment |
| **Cloud / CASB / SSE** | SaaS sharing, cloud storage, API scans of data at rest | Public links, external sharing, shadow SaaS | SaaS apps without an API connector |
| **Data at rest discovery (DSPM)** | Content of buckets, shares, databases | Finding Restricted data in the wrong place | Real-time prevention |
| **AI prompt DLP** | Text and files sent to AI services, via a browser control or AI gateway | Shadow-AI paste of customer data | Paraphrased or summarised data |

Detection methods: patterns (regex with checksums, for example Luhn for card numbers), **exact data match** against a hashed copy of real records, document **fingerprints**, trained classifiers, and existing **labels** (the most reliable signal when labelling is good).

Roll out in stages: **monitor** (learn the noise), **warn** (user sees a reason and can justify), **block** (for the clear, high-risk cases). Every block message should tell the user the approved alternative.

For GenAI specifically, the guardrails catalogue has the rules: [GR-DATA-001](../../guardrails/08-rules-catalog.md#gr-data-data) (classification label required before data enters a prompt, RAG index or training set) and GR-DATA-006 (DLP on egress to unapproved AI services). The DBA angle on bulk exports (database activity monitoring) is in [module 11, lesson 03](../11-database-security/03-activity-monitoring-and-siem.md).

### 2.7 Asset end of life and media sanitisation

The inventory does not end when an asset stops being useful. The ISC2 CC outline effective 1 September 2026 asks for asset life-cycle management including end-of-life software and devices (objective 5.4) and sanitisation as part of data handling (objective 5.1). The detailed techniques (clear, purge, destroy by media type) are in [lesson 05](05-physical-and-environmental-security.md#24-secure-disposal-and-media-sanitisation); this section is the inventory and process side.

**End of life vs end of support.** **EOL** (end of life) means the vendor stops selling or developing a product. **EOS** (end of support, also end of service life) means no more security patches. After EOS the asset is a standing vulnerability: record the date in the inventory, plan replacement before it, and if a system must stay (a plant controller, an old database), record an exception with an owner, an expiry and compensating controls (isolation, monitoring, no internet).

**Decommissioning checklist** (one ticket per asset, owned by the asset owner, carried out by the custodian):

1. Confirm no **legal hold** or retention rule requires the data to be kept. If it does, archive it to approved storage first.
2. Migrate or archive what is still needed; get the owner's sign-off.
3. Remove access: accounts, service principals, API keys, certificates, DNS records, firewall rules, monitoring and backup jobs. Orphaned credentials and firewall rules outlive the server.
4. **Sanitise the media** at the level its classification requires, or hand it to an approved disposal vendor under chain of custody.
5. Record a **certificate of sanitisation** for each piece of media.
6. Update the inventory, CMDB and IPAM: status "disposed", date, method, certificate reference.

**What NIST SP 800-88 Rev. 2 changes.** Rev. 2 (*Guidelines for Media Sanitization*, final September 2025, superseding Rev. 1 from December 2014) is written as guidance for running a **sanitisation program**: a policy that maps data categories to a minimum method, a decision framework, verification and documentation. It keeps the three methods (**clear**, **purge**, **destroy**) and points to IEEE 2883 for media-specific techniques instead of listing them itself. Points worth knowing:

- Prefer **purge** over clear when the media allows it. Multi-pass overwrite patterns from old practice give very little protection on flash media with spare cells and wear levelling.
- **Degaussing** works only on magnetic media, often fails on modern high-coercivity drives, and is not treated as a destroy technique.
- **Cryptographic erase (CE)** destroys or makes unreachable the key that encrypted the data. It is fast and counts as purge, but only if the encryption was strong and covered all the data from the start.
- For **logical or virtual storage such as cloud storage**, CE may be the only purge option you have, because you never touch the physical disk. Understand that before you store sensitive data there. Destroy is not an option for that kind of storage.
- **Verify, then validate.** Check that the tool or machine completed without errors (verification), then decide whether the result is good enough for that data (validation). Using the wrong method, such as degaussing an SSD, can "succeed" and sanitise nothing.
- **Document each item.** The certificate records at least the manufacturer, model, serial number, media type and source, method and technique, tool and version, verification method, and who did and checked the work, when and where. Appendix C has a sample form. Paper or a tracking system both count.

**Third-party disposal vendors (ITAD).** Contract for chain of custody from pickup, the method per media class, on-site shredding where policy requires it, a **certificate of destruction or sanitisation per serial number** (not one letter for a pallet), and the right to audit. Reconcile the certificates against the inventory: a disk on the inventory with no certificate is a finding (the lab's F13 case).

**Cloud crypto-erase in practice.** You cannot ask a provider to shred "your" disk, so plan for CE:

- Encrypt sensitive stores with **customer-managed keys** from the start, one key per data set where practical, so deleting one key does not destroy unrelated data.
- At end of life, delete the data **and every copy**: volumes, snapshots, backups, replicas in other regions, exports, logs, caches and AI copies (vector indexes, fine-tuning sets, prompt logs).
- Then delete the key. Providers protect keys with a waiting period or soft delete (for example a 7 to 30 day deletion window for AWS KMS keys, and soft delete with 7 to 90 days retention in Azure Key Vault, at the time of writing; check your provider's documentation). Record the scheduled and the final deletion date; key escrow or backup copies must go too.
- Keep the provider's assurance reports (ISO/IEC 27001, SOC 2) as evidence that their physical media disposal meets the standard, and your own key-deletion records as evidence for yours.

---

## 3. Hands-on: check a data-flow inventory against the standard

```bash
.venv/Scripts/python cybersecurity-track/17-security-program-and-policy/lab/handling_matrix.py
```

Real output (after the matrix above):

```text
15 flows checked, 10 violations
  F02  HM-01  high     Confidential data sent to a personal mailbox
  F03  HM-02  high     Confidential data sent outside the company without encryption
  F04  HM-03  critical Restricted data pasted into a public AI tool
  F06  HM-04  critical Restricted data is above what the enterprise AI service is approved for
  F07  HM-07  high     Confidential media disposed by 'delete'; minimum is 'purge'
  F09  HM-05  critical Restricted data stored without encryption at rest
  F10  HM-06  critical Restricted printed on a shared printer (allowed: no printing)
  F11  HM-08  high     no label; handled as Confidential until the owner classifies it
  F11  HM-03  high     Confidential data pasted into a public AI tool
  F13  HM-09  critical Restricted media disposed without a certificate of sanitisation
```

What to notice:

- **F04 and F06** are both AI flows. F04 (Restricted card-dispute notes into a free chatbot) is shadow AI. F06 is more subtle: the enterprise AI service is approved, but **not for Restricted data**. "Approved tool" is not the same as "approved for every class".
- **F11** has no label. The checker treats it as Confidential, so the same paste is still blocked, and the missing label is its own finding for the owner.
- **F12** (crypto-erase of a Confidential SSD) passes: crypto-erase counts as purge. **F13** used purge on Restricted disks but has no certificate, so there is no evidence it happened.
- **F05, F08, F14, F15** pass: Internal data in the enterprise AI, tapes destroyed with a certificate, an encrypted project plan to a partner, and a board pack printed on a secure-release printer.

**Your turn:** add a flow where Internal data is uploaded to a partner's SFTP without encryption, predict the rule, then run the tests:

```bash
.venv/Scripts/python -m pytest cybersecurity-track/17-security-program-and-policy -p no:cacheprovider -k handling
```

---

## 4. Scenario: the analyst and the support-ticket dump

A support analyst at a fictional fintech exports 20,000 support tickets to a CSV and pastes chunks into a free AI chatbot to "find common complaints". The browser DLP warns but allows, because the file has no label and the rule is in "warn" mode.

- **Triage:** the tickets contain names, phone numbers and partial account numbers: DPDP personal data, Confidential at least.
- **Containment:** block the destination for that user group, ask the user to delete the conversation and request deletion from the provider where its terms allow, preserve evidence.
- **Assessment:** does this count as a personal data breach under DPDP (unauthorised disclosure to a processor without a contract)? Bring in the DPO and legal; the DPDP Rules set breach intimation duties (verify the exact text and timelines).
- **Fix the system, not only the person:** default label "Internal" with auto-labelling for phone and account patterns, move the rule from warn to block for Confidential and above, and give the support team an approved enterprise AI workspace with the right data terms.

---

## 5. Common mistakes

- An inventory with "IT" as owner for everything. Ownership means a business role that can decide.
- Seven classification levels that nobody can tell apart.
- Labels that no tool reads, so DLP falls back to regex and floods the SOC.
- Treating "approved AI tool" as approved for all data classes.
- DLP in block mode on day one, followed by mass exceptions.
- Forgetting copies: backups, test databases cloned from production, exports, AI indexes. The DBA habit of masking test data (see [defense in depth, data masking](../03-security-foundations/07-defense-in-depth-and-control-testing.md#242-data-masking-static-vs-dynamic)) is part of handling.

---

## 6. Interview questions

<details><summary><b>Q1. Data owner vs custodian?</b></summary>The owner is accountable: classifies the data, approves access and accepts residual risk. The custodian implements and runs the controls, for example the DBA running encryption and backups or the cloud team setting bucket policies.</details>

<details><summary><b>Q2. How many classification levels would you recommend?</b></summary>Usually four: Public, Internal, Confidential, Restricted. Fewer levels are easier to apply consistently; each must map to clearly different handling rules.</details>

<details><summary><b>Q3. What is a handling standard?</b></summary>A table that says, for each class, how data may be stored, sent, shared, printed, used with AI tools, retained and disposed of. It turns the classification into actions that people and DLP can follow.</details>

<details><summary><b>Q4. How do you treat unlabelled data?</b></summary>As a sensible default class, usually Confidential, until the owner labels it. The missing label is itself a finding, and auto-labelling reduces how often it happens.</details>

<details><summary><b>Q5. Compare endpoint, network and cloud DLP.</b></summary>Endpoint sees actions on managed devices (USB, print, paste) even offline. Network sees traffic through gateways if TLS is inspected. Cloud/CASB sees SaaS sharing and data at rest via APIs. Most firms need a mix; labels make all of them more accurate.</details>

<details><summary><b>Q6. How would you stop staff pasting customer data into public AI tools?</b></summary>Provide an approved enterprise AI service, define per-class rules in the AUP and handling standard, enforce with browser or gateway DLP (monitor, then warn, then block for Confidential and above), and report shadow-AI trends to the owners.</details>

<details><summary><b>Q7. When can data be declassified?</b></summary>When the owner approves, for a recorded reason such as publication or the end of an embargo. Labels and DLP rules are updated at the same time. Anyone may request an upgrade immediately.</details>

<details><summary><b>Q8. EOL vs EOS, and what do you do with a system past EOS that cannot be replaced yet?</b></summary>EOL is when the vendor stops selling or developing it; EOS is when security patches stop. Past EOS, record a time-limited exception with an owner and compensating controls: isolate it, restrict who and what can reach it, monitor it closely, and fund the replacement.</details>

<details><summary><b>Q9. How do you sanitise data in a cloud service where you never see the disk?</b></summary>Cryptographic erase: the data was encrypted with a customer-managed key, so after deleting the data and every copy (snapshots, backups, replicas, logs, AI indexes) you delete the key and keep the deletion record. NIST SP 800-88 Rev. 2 notes CE may be the only purge option for cloud storage, so plan the keys before storing sensitive data.</details>

<details><summary><b>Q10. What should a certificate of sanitisation contain, and how do you use it?</b></summary>One per item: manufacturer, model, serial number, media type and source, method (clear, purge, destroy) and technique, tool and version, verification method, and who did and verified it, when and where. Reconcile certificates against the inventory: any disposed asset without one is a finding.</details>

---

## 7. Checklist

- [ ] My inventory template has owner, custodian, class, location, criticality and last-verified date.
- [ ] I can explain why the enterprise AI service is not approved for Restricted data in the lab.
- [ ] I added one flow to the fixture and predicted its rule before running.
- [ ] I can name four DLP locations and one weakness of each.
- [ ] I can walk through a decommissioning ticket, from legal hold to the certificate of sanitisation, including cloud crypto-erase.

---

## 8. References

- NIST SP 800-60 and FIPS 199 (security categorisation): https://csrc.nist.gov/
- NIST SP 800-88 Rev. 2, *Guidelines for Media Sanitization* (September 2025): https://csrc.nist.gov/pubs/sp/800/88/r2/final
- ISC2 CC exam outline (effective 1 September 2026; objectives 5.1 and 5.4): https://www.isc2.org/certifications/cc/cc-certification-exam-outline
- ISO/IEC 27001:2022 Annex A 5.9 to 5.14, 8.10, 8.12
- US Controlled Unclassified Information program: https://www.archives.gov/cui
- UK Government Security Classifications: https://www.gov.uk/government/publications/government-security-classifications
- RBI, Storage of Payment System Data (April 2018): https://www.rbi.org.in/
- Microsoft Purview sensitivity labels and DLP: https://learn.microsoft.com/purview/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos, Pearson, 2025), chapter 6 (asset management, classification, labeling and handling, inventory, DLP).
