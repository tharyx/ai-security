# 05. Physical and environmental security

> **Module:** 17 · Security Program and Policy · **Time:** ~3 hours
> **You will:** design layered facility defences, choose a site with environmental risks in mind, control physical access and connect it to identity data, protect equipment (power, fire, cooling, water), dispose of media with NIST SP 800-88 (clear, purge, destroy, crypto-erase), reduce theft, weigh sustainability against secure disposal, and plan a facility for AI hardware (rack power density, UPS bridging, liquid cooling and leak detection, thermal telemetry as a security signal, dew-point-based humidity limits).
> **Certification map:** CISSP Domain 3 (site and facility security) and Domain 2 (media sanitisation); Security+ (physical security controls); ISO/IEC 27001:2022 A.7.1 to A.7.14, A.8.10.
> **Lab:** disposal rules are part of [`lab/handling_matrix.py`](lab/handling_matrix.py) (flows F07, F08, F12, F13).

---

## In one minute

- A person in the server room beats most technical controls. Physical security is layered: **site, perimeter, building, zone, room, rack, device**. Each layer should deter, detect, delay and help you respond.
- Access control is identity again: badges come from HR data, and badge logs should be reconciled with leavers just like accounts (lesson 04).
- Equipment needs clean **power** (UPS plus generator), **fire** detection and data-centre-safe suppression, **cooling**, and **water** detection.
- Media leaving your control must be sanitised to the level its class needs: **clear** (logical overwrite), **purge** (defeats lab recovery; includes **crypto-erase**), **destroy** (shred, disintegrate, incinerate). Keep a certificate.
- In the cloud the provider runs the data-centre layers; your offices, network cupboards, laptops and backups are still yours.
- **AI racks change the arithmetic** (§2.7): far more kW per rack, so more cooling, bigger UPS bridging, often liquid cooling with layered leak detection. GPU power and temperature telemetry is also a security signal. Humidity limits are set by dew point today, not "20–80% RH".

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
- Monitor humidity (too dry: static; too wet: condensation). Current ASHRAE guidance sets the moisture limits mainly by **dew point**, not by a relative-humidity band; see [§2.7](#27-ai-hardware-facilities-power-cooling-and-leaks) for the figures and why "keep RH between 20 and 80%" is out of date.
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

### 2.7 AI hardware facilities: power, cooling and leaks

GPU and accelerator clusters change the facility arithmetic. Almost all electrical power a rack draws becomes heat, so a rack that draws five times more power needs five times more cooling, and a room's power and cooling budget decides how many AI racks it can hold before anyone buys a GPU.

**Power density.** Many existing halls were designed for racks in the single-digit to roughly 20 kW range. Liquid-cooled, rack-scale accelerator systems are publicly reported at around 100 kW per rack and more; check the vendor's site-planning guide for the exact model, because the figure changes with each generation. A worked example with invented figures:

| Item | Traditional racks | Accelerator racks |
|---|---|---|
| Power per rack | 8 kW | 40 kW |
| Racks a hall with 800 kW of IT power and cooling can hold | 100 | 20 |
| UPS energy to bridge a 2-minute generator start, per rack (kW × minutes ÷ 60) | 0.27 kWh | 1.33 kWh, plus margin |

**UPS bridging and generator start.** The UPS carries the load for the seconds to minutes until the generator starts and takes the load through the automatic transfer switch; it is sized for that gap, not for hours. Emergency-power standards classify generator systems by how fast they must restore power (for example NFPA 110's "Type 10" means within 10 seconds; check the standard and your local code). For AI racks, ask three questions: is the UPS sized for the **new** load, has the generator been tested **under that load**, and can both handle the fast load swings a large synchronised training job can cause (ask the UPS and accelerator vendors for their guidance)?

**Liquid cooling.** Direct-to-chip cold plates fed by a coolant distribution unit (CDU), rear-door heat exchangers and immersion tanks bring water or coolant into the rack. ASHRAE's liquid-cooling classes (W17, W27, W32, W40, W45 and W+) are named after the facility water supply temperature in °C. Liquid cooling adds a **leak risk**, so leak detection is layered:

| Layer | Sensor | Typical automatic action |
|---|---|---|
| Server tray | Leak sensors read by the baseboard management controller (BMC) | Power off the tray |
| Rack | Drip pans and spot sensors | Power off the rack, isolate it electrically and close its coolant valves |
| Row and room | Leak-sensing cable (rope) along pipes and under floors; CDU pressure and flow | Close facility valves through the building management system (BMS) |

For example, NVIDIA's Mission Control documentation for GB200 and GB300 NVL72 rack systems describes leak policies scoped to device, rack, row, room and building, with actions such as power-off, electrical isolation and liquid isolation, and a BMS integration on the operational-technology side (docs.nvidia.com, checked December 2026). Whatever the vendor, write a runbook that says **who isolates the coolant loop, who powers down the rack, and who tells the service owner**, and test it.

**Thermal and power telemetry as a security signal.** Rack inlet temperature, GPU temperature and throttling, and power per PDU or rack are not only facility data:

| Signal | Possible meaning | Check against |
|---|---|---|
| GPU cluster at full power at 03:00 with no scheduled job | Cryptomining or unauthorised training on stolen access | Job scheduler (Slurm, Kubernetes), identity logs |
| Sudden power drop on several nodes | Failure, or someone powering them off | BMC event log, change tickets, badge and CCTV logs for the hall |
| Rising inlet temperature in one row | Cooling failure, blocked tiles, or a door left open | BMS alarms, badge logs |
| Leak alarm | Equipment risk and, on rare occasions, tampering | CCTV, maintenance schedule |

The management plane is itself attack surface: BMCs (Redfish, IPMI), the BMS and the data-centre infrastructure management (DCIM) tools can power racks off or close valves. Keep them on isolated management networks with MFA, patch them, and send their logs to the SIEM. A cluster that holds model weights concentrates value in a few racks, so cages, a two-person rule for the hall, CCTV and badge reconciliation matter more, not less ([protecting model weights at rest](../../02-llm-security/model-threats/README.md#29-protecting-model-weights-at-rest)).

**Humidity: dew point, not "20 to 80%".** Some study material says relative humidity should be kept between 20 and 80 percent. That matches older guidance and today's typical requirement for **tape media**, not the current recommended envelope. ASHRAE's 2021 thermal guidelines (5th edition, checked against the ASHRAE TC 9.9 reference card, December 2026) give, in summary:

| Envelope | Dry-bulb temperature | Moisture |
|---|---|---|
| **Recommended** (classes A1 to A4: what facilities should design and operate for) | 18 to 27 °C | From −9 °C dew point up to 15 °C dew point and 70% RH (50% RH where corrosion-coupon tests show gaseous pollutants) |
| **Allowable, class A1** (what manufacturers test for function, not a reliability target) | 15 to 32 °C | From the higher of −12 °C dew point and 8% RH, up to 17 °C dew point and 80% RH |
| **High-density class H1**, recommended / allowable | 18 to 22 °C / 15 to 25 °C | Same moisture limits as above |

Why dew point: it measures the actual amount of moisture in the air, while relative humidity changes with temperature, so the same air reads different RH in the cold aisle and the hot aisle. The research ASHRAE cites found that very low humidity raises the risk of static discharge only slightly; ASHRAE pairs the low limit with grounding rules (conductive or static-dissipative furniture bonded to ground, wrist straps during maintenance) and notes that rooms without ESD-safe floors and shoes may need more humidity. Check the current edition before you write a figure into a policy.

**How to check a facility claim** (a colocation provider's, a colleague's or an AI's answer): "We are within ASHRAE guidelines" — which class, recommended or allowable, measured where (rack inlet), and can they show a month of dew-point and temperature logs? "We support AI racks" — what kW per rack, which cooling type, what leak detection and automatic actions, how much UPS autonomy at that load, and when was the generator last tested under load? Ask for the evidence (test records, assurance reports whose scope includes the hall), not the brochure.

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

<details><summary><b>Q8. The business wants to put a GPU cluster in the existing server room. What do you check first?</b></summary>Power and cooling before anything else: kW per rack against what the room and its cooling were designed for, UPS capacity and bridging time at the new load, a generator test under that load, and whether the racks need liquid cooling. If they do: leak detection at tray, rack and room level, automatic isolation actions, and a runbook for who isolates the coolant and powers down. Then physical access (cage, two-person rule, CCTV) because the cluster and its model weights are high-value, and isolation of the BMC and BMS management networks.</details>

<details><summary><b>Q9. How can facility telemetry help the SOC?</b></summary>GPU power and temperature at times with no scheduled job can mean cryptomining or unauthorised training; sudden power drops on several nodes can mean failure or someone switching them off; temperature rises and leak alarms can be correlated with badge and CCTV logs. Join BMC, PDU and BMS data with the job scheduler and identity logs, and treat the BMC and BMS themselves as attack surface whose logs go to the SIEM.</details>

<details><summary><b>Q10. Someone says data-centre humidity should be kept between 20 and 80% RH. Is that right?</b></summary>It is out of date for IT equipment (it matches older guidance and typical tape-media requirements). ASHRAE's 2021 guidelines set moisture limits mainly by dew point: the recommended envelope runs from −9 °C to 15 °C dew point with an RH cap of 70% (50% where gaseous pollutants are present), at 18–27 °C; the allowable A1 envelope is wider. Dew point is used because RH changes with temperature. I would check the current edition before putting a number in a standard.</details>

---

## 7. Checklist

- [ ] I can fill a deter/detect/delay/respond table for my building.
- [ ] I can choose clear, purge or destroy for each data class and media type.
- [ ] I added three disposal flows to the lab and predicted the results.
- [ ] I know where certificates of sanitisation are kept in my organisation.
- [ ] I can do the rack power and UPS bridging arithmetic in §2.7 for a cluster of my choice.
- [ ] I can state the ASHRAE recommended envelope in dew-point terms and explain why "20–80% RH" is out of date.
- [ ] I can name three facility signals the SOC should receive from an AI hardware hall and what each could mean.

---

## 8. References

- NIST SP 800-88, Guidelines for Media Sanitization (Rev. 2, September 2025, supersedes Rev. 1, 2014): https://csrc.nist.gov/
- IEEE 2883-2022, Standard for Sanitizing Storage
- ISO/IEC 27001:2022 Annex A 7.1 to 7.14 (physical controls) and A.8.10 (information deletion)
- ASHRAE TC 9.9 thermal guidelines for data processing environments
- ASHRAE TC 9.9, *2021 Equipment Thermal Guidelines for Data Processing Environments* reference card (5th edition, revised and expanded; recommended and allowable envelopes, class H1, liquid-cooling classes W17–W+), free PDF in the ASHRAE bookstore's supplemental files (search the title on the ASHRAE website)
- ASHRAE TC 9.9 white paper, *Emergence and Expansion of Liquid Cooling in Mainstream Data Centers* (free on the ASHRAE website)
- NVIDIA Mission Control documentation, leak detection and BMS integration for GB200/GB300 NVL72 systems (an example of layered leak response): https://docs.nvidia.com/mission-control/
- NFPA 110, *Standard for Emergency and Standby Power Systems* (generator types by restoration time; National Fire Protection Association, read free online after registration)
- India E-Waste (Management) Rules, 2022 (Ministry of Environment, Forest and Climate Change): https://cpcb.nic.in/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos, Pearson, 2025), chapter 8 (layered facility defence, equipment protection, power, fire, disposal, theft, sustainability).
