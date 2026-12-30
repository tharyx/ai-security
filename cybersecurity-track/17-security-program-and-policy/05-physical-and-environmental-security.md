# 05. Physical and environmental security

> **Module:** 17 · Security Program and Policy · **Time:** ~3 hours
> **You will:** design layered facility defences, choose a site with environmental risks in mind, control physical access and connect it to identity data, protect equipment (power, fire, cooling, water), dispose of media with NIST SP 800-88 (clear, purge, destroy, crypto-erase), reduce theft, and weigh sustainability against secure disposal.
> **Certification map:** CISSP Domain 3 (site and facility security) and Domain 2 (media sanitisation); Security+ (physical security controls); ISO/IEC 27001:2022 A.7.1 to A.7.14, A.8.10.
> **Lab:** disposal rules are part of [`lab/handling_matrix.py`](lab/handling_matrix.py) (flows F07, F08, F12, F13).

---

## In one minute

- A person in the server room beats most technical controls. Physical security is layered: **site, perimeter, building, zone, room, rack, device**. Each layer should deter, detect, delay and help you respond.
- Access control is identity again: badges come from HR data, and badge logs should be reconciled with leavers just like accounts (lesson 04).
- Equipment needs clean **power** (UPS plus generator), **fire** detection and data-centre-safe suppression, **cooling**, and **water** detection.
- Media leaving your control must be sanitised to the level its class needs: **clear** (logical overwrite), **purge** (defeats lab recovery; includes **crypto-erase**), **destroy** (shred, disintegrate, incinerate). Keep a certificate.
- In the cloud the provider runs the data-centre layers; your offices, network cupboards, laptops and backups are still yours.

---

## 1. Why it matters in a SOC / cloud-security job

- Badge-system, CCTV and environmental alarms increasingly feed the SIEM. A badge-in at the data centre by a leaver is a SOC alert.
- Lost laptops and disposed disks are data incidents with DPDP consequences. You will be asked "was it encrypted, and can we prove it?".
- As a DBA you have seen what a failed UPS or a cooling failure does to a database: corrupted blocks, long recovery. That is availability, the third leg of CIA.

The defense-in-depth lesson treats facility access as one control among forty ([section 2.8.4](../03-security-foundations/07-defense-in-depth-and-control-testing.md#284-facility-access)). This lesson goes deeper.

---

## 2. Understand it

### 2.1 Layered facility defence

| Layer | Deter | Detect | Delay | Respond |
|---|---|---|---|---|
| **Site and perimeter** | Lighting, signage, no company name on a data-centre building | CCTV with analytics, perimeter intrusion detection | Fences, bollards, vehicle barriers, landscaping that keeps a clear zone | Guard patrols, police liaison |
| **Building entry** | Reception, visible guards | Badge readers with logs, visitor registration | Turnstiles, mantraps (one person per badge) | Guard desk, alarm to SOC |
| **Internal zones** | Zone signage, clean-desk culture | Zone badge readers, alarms on doors held open | Locked doors, separate zones for finance, HR and IT | Security staff, HR |
| **Server or network room** | Two-person rule for Restricted areas | Badge plus PIN or biometric; CCTV covering every door | Locked room, locked racks and cages | Immediate escalation |
| **Device** | Asset tags | EDR tamper alerts, chassis intrusion | Cable locks, full-disk encryption, BIOS/UEFI passwords, Secure Boot | Remote wipe, revoke device certificates |

**Site selection** (for your own facilities and for judging a colocation provider):

| Factor | Questions (India examples) |
|---|---|
| Flood and storms | Flood maps, past events (for example the 2015 Chennai floods), cyclone exposure on the coasts; equipment on raised floors or upper levels |
| Earthquakes | BIS seismic zone (II to V); building design and rack bracing |
| Power and network | Two independent grid feeds? Two or more carriers using separate routes into the building? |
| Neighbours and access | Chemical plants, airports, flight paths; road access for fuel trucks during a disruption |
| Distance from DR site | Far enough that one regional event cannot hit both (see BIA and DR in [module 04](../04-risk-management-and-iso27001/04-third-party-risk-bia-bcdr.md#24-bcp-and-drp)) |

### 2.2 Physical access control

- **Badges from HR data.** Badge creation follows the joiner process; badge revocation follows the leaver process, with the same SLA as privileged access. Reconcile badge holders with HR monthly (the lab's JML logic works for badges too).
- **Visitors:** pre-registration, ID check, escort, visible visitor badge that expires the same day, log kept per retention rules.
- **Tailgating:** mantraps or turnstiles at sensitive zones, door-held-open alarms, and a culture where challenging a stranger is normal.
- **CCTV:** cover entrances, server-room doors and loading bays; keep footage long enough to investigate (often 30 to 90 days; follow legal and privacy rules).
- **Logs to the SIEM:** badge-in by a disabled identity, badge-in at 3 a.m. at the data centre, and impossible combinations (VPN sign-in from abroad while badging in at the office) are useful detections.
- **Clean desk and clear screen:** lock screens automatically, no Restricted printouts left out (the handling matrix forbids printing Restricted at all).

### 2.3 Protecting equipment

**Power**

| Problem | Meaning | Control |
|---|---|---|
| Blackout | Total loss | UPS for ride-through, then generator via automatic transfer switch |
| Brownout / sag | Voltage too low, long or short | Online (double-conversion) UPS, power conditioning |
| Spike / surge | Voltage too high, short or longer | Surge protection, UPS |
| Noise | Interference on the line | Conditioning, proper grounding |

Design for redundancy (N+1 or 2N), dual power supplies on servers fed from separate A and B circuits, fuel stored on site for a defined number of hours plus a refuelling contract, and **tested** generators (run under load on a schedule; a generator that has never carried the load is a hope, not a control).

**Fire**

- **Detection:** early-warning aspirating smoke detection (often called VESDA) in data halls, plus standard detectors.
- **Suppression:** clean agents (for example HFC-227ea, FK-5-1-12) or inert gases (for example IG-541, IG-55) protect equipment and leave no residue; halon is banned for new systems under the Montreal Protocol. Many data centres also use **pre-action** sprinklers, which hold water out of the pipes until detection confirms a fire. Agent availability and environmental rules change (for example around PFAS chemicals), so check with your fire engineer.
- **People first:** gas systems need alarms, discharge delays and abort switches, and staff trained to leave the room.
- Fire class names differ by country (in the US, Class C is electrical; in India and Europe, C usually means gases), so use the local code and label extinguishers clearly.

**Cooling and water**

- Keep inlet temperatures in the vendor's range (ASHRAE's recommended envelope for most IT equipment is roughly 18 to 27 °C); use hot/cold aisle containment.
- Monitor humidity (too dry: static; too wet: condensation).
- Leak detection cables under raised floors and near cooling units; no water pipes above racks.
- Send environmental alarms to a monitored console, not just a local beep.

### 2.4 Secure disposal and media sanitisation

NIST SP 800-88 defines three levels. Rev. 2 (September 2025) supersedes Rev. 1 (2014), which is still widely cited. Rev. 2 focuses on running a sanitisation program and points to other standards (such as IEEE 2883) for media-specific techniques. See [lesson 03 §2.7](03-assets-classification-and-dlp.md) for the end-of-life process.

| Level | What it does | Typical techniques | Good for |
|---|---|---|---|
| **Clear** | Protects against simple, non-invasive recovery | Overwrite with standard commands, factory reset | Internal data, media staying in the organisation |
| **Purge** | Protects against laboratory recovery | Drive sanitize commands (block erase), degaussing magnetic media, **cryptographic erase** | Confidential and Restricted media being reused or leaving |
| **Destroy** | Media cannot be used again | Shred, disintegrate, pulverise, incinerate | Restricted media at end of life; damaged media that cannot be purged |

Notes that matter in practice:

- **SSDs:** overwriting is unreliable because of wear levelling and spare blocks. Use the drive's sanitize or crypto-erase command, or destroy.
- **Cryptographic erase** (destroying the media encryption key) is fast and supports reuse, but only works if the drive encrypted everything from day one and the key is really gone. In the cloud it is often your main option: delete the customer-managed key in KMS (with its waiting period) and the data becomes unreadable.
- **Paper:** cross-cut shredding for Confidential, secure shredding service with a certificate for Restricted.
- **Tapes and backups:** often forgotten. The lab's flow F08 shows the right pattern (destroyed with a certificate), and F13 the gap (purged, but no certificate).
- **Evidence:** chain of custody from desk to shredder, serial numbers on the certificate of sanitisation, and verification sampling. Without evidence, you cannot answer a regulator.
- In India, IT equipment at end of life must go to authorised e-waste handlers under the **E-Waste (Management) Rules, 2022**; sanitise before handover.

In the lab, disposal methods are ranked `delete < clear < purge (= crypto_erase) < destroy`. Real output lines for disposal:

```text
  F07  HM-07  high     Confidential media disposed by 'delete'; minimum is 'purge'
  F13  HM-09  critical Restricted media disposed without a certificate of sanitisation
```

### 2.5 Stop, thief

| Risk | Controls |
|---|---|
| Laptop stolen from a car or a train | Full-disk encryption (BitLocker, FileVault, LUKS), MDM remote lock and wipe, no Restricted data stored locally, quick loss reporting |
| Equipment taken from the office | Asset tags, check-out records, CCTV at exits, locked storage for spares |
| Disks removed from servers | Locked racks, encryption at rest (TDE, volume encryption), drive tracking on RMA (keep failed disks rather than returning them, or get a certificate) |
| Travel to high-risk places | Loaner devices, minimal data, no sensitive work on public Wi-Fi without VPN |

A lost **encrypted** laptop with proof of encryption is usually a lost asset. A lost **unencrypted** laptop with customer data is a possible personal data breach.

### 2.6 Sustainability

- **Energy:** track PUE (power usage effectiveness: total facility power divided by IT power); consolidate and virtualise; use free cooling where the climate allows.
- **Reuse vs destroy:** destroying every drive is simple but wasteful. Purging (especially crypto-erase) lets equipment be reused or resold safely. Use **destroy** where the class or the media's condition requires it.
- **Cloud:** moving to a large provider often improves energy efficiency, and the provider handles physical layers. Your duty becomes checking their assurance reports (ISO/IEC 27001, SOC 2) and understanding the [shared responsibility split](../10-cloud-security/01-cloud-security-fundamentals.md#21-shared-responsibility).

---

## 3. Hands-on

1. In [`lab/fixtures/data_flows.json`](lab/fixtures/data_flows.json), add three disposal flows: an Internal USB stick cleared, a Restricted SSD crypto-erased with a certificate, and a Confidential HDD "formatted" (use method `delete`). Predict the findings, then run `handling_matrix.py`.
2. Walk your own building (or home office) with this checklist and record one finding per layer:

| Layer | Check | Finding |
|---|---|---|
| Entry | Can someone follow you in without a badge? | |
| Zone | Are network cupboards locked and logged? | |
| Room | Is there water above or near the equipment? | |
| Power | When was the UPS battery last tested? | |
| Device | Is full-disk encryption on and is the recovery key escrowed? | |
| Disposal | Where do old drives go, and is there a certificate? | |

Only test physical controls you are authorised to test. A tailgating test needs written approval from the facility owner.

---

## 4. Scenario: the forgotten SAN disks

A fictional bank's DBA team decommissions an old SAN. The disks are "wiped" by a reformat and sent to a reseller. Six months later a researcher buys some on an auction site and recovers customer records.

- **What went wrong:** the class was Restricted (customer data), the method was below clear, there was no certificate and no chain of custody, and nobody checked the vendor.
- **Fix:** a disposal standard by class (the lab matrix), purge or destroy for Confidential and Restricted, certificates with serial numbers, a contract with an audited e-waste partner, and a quarterly sample check. A check like the lab's rule HM-09 would have flagged the missing certificates automatically.
- **Incident duties:** personal data was exposed, so the DPDP breach process applies (verify current rules), and sector regulators may need notification.

---

## 5. Common mistakes

- Strong badge control at the front door, an open loading bay at the back.
- Badges not revoked with accounts; the leaver still gets in.
- Gas suppression with no abort switch or staff training.
- A generator never tested under load.
- "We formatted the disks." Formatting is not sanitisation.
- Returning failed drives under warranty without sanitisation or a certificate.
- Assuming the cloud provider is responsible for your office and laptops.

---

## 6. Interview questions

<details><summary><b>Q1. Clear vs purge vs destroy?</b></summary>Clear protects against simple recovery (logical overwrite). Purge protects against laboratory recovery (sanitize commands, degaussing, crypto-erase). Destroy makes the media unusable (shred, disintegrate). Choose by data class and by whether the media will be reused or leave your control.</details>

<details><summary><b>Q2. Why is overwriting not enough for SSDs?</b></summary>Wear levelling and spare blocks mean the controller may not overwrite every physical cell. Use the drive's sanitize or cryptographic erase function, or destroy the drive.</details>

<details><summary><b>Q3. What is cryptographic erase and when does it work?</b></summary>Destroying the key that encrypts the media so the data is unreadable. It works only if all data was encrypted from the start with that key and the key and its copies are truly destroyed. It is common in the cloud and with self-encrypting drives.</details>

<details><summary><b>Q4. Describe layered physical security.</b></summary>Site and perimeter, building entry, internal zones, server room, rack and device. Each layer deters, detects, delays and supports response, so one failure is not fatal.</details>

<details><summary><b>Q5. How do physical controls connect to the SOC?</b></summary>Badge, CCTV and environmental alarms go to the SIEM. Useful detections include badge use by disabled identities, out-of-hours access to the data centre, and conflicts with VPN locations.</details>

<details><summary><b>Q6. What fire suppression suits a data centre?</b></summary>Early smoke detection plus a clean-agent or inert-gas system for the room, often with pre-action sprinklers as a backup. Gas systems need alarms, delays, abort switches and trained staff.</details>

<details><summary><b>Q7. What is your responsibility for physical security in the cloud?</b></summary>The provider runs the data-centre controls; you verify them through their assurance reports. You still own offices, network cupboards, endpoints, removable media, backups you hold, and key destruction for crypto-erase.</details>

---

## 7. Checklist

- [ ] I can fill a deter/detect/delay/respond table for my building.
- [ ] I can choose clear, purge or destroy for each data class and media type.
- [ ] I added three disposal flows to the lab and predicted the results.
- [ ] I know where certificates of sanitisation are kept in my organisation.

---

## 8. References

- NIST SP 800-88, Guidelines for Media Sanitization (Rev. 2, September 2025, supersedes Rev. 1, 2014): https://csrc.nist.gov/
- IEEE 2883-2022, Standard for Sanitizing Storage
- ISO/IEC 27001:2022 Annex A 7.1 to 7.14 (physical controls) and A.8.10 (information deletion)
- ASHRAE TC 9.9 thermal guidelines for data processing environments
- India E-Waste (Management) Rules, 2022 (Ministry of Environment, Forest and Climate Change): https://cpcb.nic.in/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos, Pearson, 2025), chapter 8 (layered facility defence, equipment protection, power, fire, disposal, theft, sustainability).
