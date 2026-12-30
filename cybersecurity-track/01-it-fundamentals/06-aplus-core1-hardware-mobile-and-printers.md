# Lesson 6: A+ Core 1: Hardware, Mobile Devices and Printers

> **Module:** 01 IT Fundamentals · **Week:** 2 · **Time:** ~5 hours
> **You will:** cover the A+ Core 1 hardware, mobile, printer and troubleshooting topics that Lessons 1 to 5 skip: RAM and storage types, RAID with the capacity maths, power, printers and multifunction devices, mobile device management, the extra virtualization and cloud words, and a symptom-by-symptom troubleshooting table. Each topic ends with the security reading: why the SOC cares.
> **Maps to:** CompTIA A+ Core 1 **220-1201 (V15)**: 1.0 Mobile Devices, 3.0 Hardware, 4.0 Virtualization and Cloud Computing, 5.0 Hardware and Network Troubleshooting. Domain 2.0 Networking is in [module 02](../02-networking/README.md).
> **Lab:** [`lab/raid_calc.py`](lab/raid_calc.py) (part a of [`lab/aplus_demo.py`](lab/aplus_demo.py)).

---

## In one minute

- **Core 1 is about the box and the things around it.** 220-1201 has five domains. Troubleshooting (28%) is the largest, so learn the symptoms and what causes them, not only the names of parts.
- **RAID maths is one formula per level.** With *n* equal drives of size *s*: RAID 0 = *n·s*, RAID 1 = *s*, RAID 5 = *(n−1)·s*, RAID 6 = *(n−2)·s*, RAID 10 = *(n/2)·s*. With drives of different sizes, every drive counts only as much as the smallest one. **RAID is not a backup.**
- **A printer is a networked computer.** It has a disk, stored scans, an admin web page and saved credentials. In a SOC it is a place to find data and a way in.
- **Mobile devices are managed with MDM.** Corporate and BYOD devices are enrolled, given policies, and wiped from a distance when they are lost.
- **Every hardware fault can also look like an attack, and every attack can look like a fault.** A wrong clock breaks sign-ins and log timelines. A "slow, hot laptop" can be a crypto-miner. Ask both questions.

---

## 1. Why it matters in a SOC / cloud-security job

- **Lost and stolen devices** are among the most common tickets that reach security. The first questions are hardware questions: was the disk encrypted, is the device enrolled in MDM, can we wipe it?
- **Storage decides what you can recover.** RAID status, SSD behaviour and backup design decide whether a ransomware or disk-failure case ends in hours or in weeks.
- **Multifunction printers (MFPs)** keep scans on disk, send them to email or to file shares with saved credentials, and often still use the default admin password. They show up in pentest reports and in breach timelines.
- **Firmware settings** (boot order, Secure Boot, TPM, USB permissions, BIOS password) are security controls. If they change and nobody approved the change, investigate.
- **An AI triage skill will say "hardware issue, closing" or "malware, isolate".** You need enough hardware knowledge to check which one it is.

---

## 2. Understand it

### 2.1 The exam at a glance

Checked on comptia.org and in the official exam objectives PDF (document version 4.0) on 30 December 2026:

| Item | 220-1201 (Core 1, V15) |
|---|---|
| Domains and weights | 1.0 Mobile Devices **13%**, 2.0 Networking **23%**, 3.0 Hardware **25%**, 4.0 Virtualization and Cloud Computing **11%**, 5.0 Hardware and Network Troubleshooting **28%** |
| Questions / time | Up to 90 questions (multiple choice and performance-based), 90 minutes |
| Passing score | 675 on a scale of 100 to 900 |
| Launched | 25 March 2025. CompTIA estimates retirement around 2028 |
| Rule | Core 1 and Core 2 must come from the same version (V15). You cannot mix with the older 1101/1102 |

**One surprise in the V15 objectives:** the six-step troubleshooting method ([Lesson 5](05-troubleshooting-methodology.md)) is printed in the objectives document as good practice, but CompTIA says it is **not tested** in the 220-1200 series. Learn it anyway. It is how you work every ticket and every alert.

| Domain | Where it is covered in this repo |
|---|---|
| 1.0 Mobile Devices | [2.2](#22-mobile-devices-11-to-13) below |
| 2.0 Networking | [Module 02](../02-networking/README.md) (ports in [lesson 03](../02-networking/03-ports-and-protocols.md), Wi-Fi in [lesson 07](../02-networking/07-wireless-basics.md)) |
| 3.0 Hardware | [Lesson 1](01-hardware-and-os-basics.md) (parts, boot, TPM) and [2.3](#23-motherboards-cpus-and-add-on-cards-35) to [2.8](#28-printers-and-multifunction-devices-37-38) below |
| 4.0 Virtualization and Cloud | [Lesson 4](04-virtualization-containers-cloud-basics.md) and [2.9](#29-virtualization-and-cloud-words-not-in-lesson-4-41-42) below |
| 5.0 Troubleshooting | [2.10](#210-hardware-troubleshooting-by-symptom-51-to-56) below; network symptoms in module 02 |

### 2.2 Mobile devices (1.1 to 1.3)

**Parts you may replace in a laptop or tablet:** battery, keyboard, RAM, HDD/SSD, wireless card, Wi-Fi antenna (usually in the lid, around the screen), camera, microphone, and privacy and security parts (fingerprint reader, NFC reader, camera shutter).

**Connections and accessories:** USB-C (also carries power and video), micro-USB and mini-USB (older), Lightning (older Apple), NFC (a few centimetres: payments, badges, pairing), Bluetooth, tethering and hotspot. Docking stations and port replicators add ports to a laptop. Accessories include a stylus, headset, speakers and webcam.

**Network and app support:** turn cellular data (4G/5G), Wi-Fi and Bluetooth on and off; SIM and eSIM; Bluetooth pairing (enable it, pair, enter the PIN, test); location services (GPS and cellular location); and syncing mail, calendar, contacts and cloud storage. Watch out for **data caps**: large syncs over cellular cost money.

**Mobile device management (MDM)** is the security part:

| MDM idea | What it means | SOC reading |
|---|---|---|
| Enrollment | Device registers with the MDM (Intune is one example) | An unenrolled device signing in to mail is a gap |
| Corporate vs BYOD | Company-owned: full control. BYOD: usually only a work profile or container | You cannot wipe a whole personal phone, only the work data |
| Policy enforcement | PIN length, encryption, OS version, no jailbreak or root | A "non-compliant" device should lose access through conditional access |
| Corporate apps | Pushed and updated by MDM, data kept inside managed apps | Copy and paste from a work app to a personal app can be blocked (app protection) |
| Remote lock and wipe | Lock, locate or wipe a lost device | First action in a lost-phone ticket, after you check the last sign-in |

If you already wrote Intune policies with Terraform, this table is the "why" behind them. Before you trust a generated policy, ask: does it block jailbroken devices, does it require encryption, and what happens to a BYOD phone when it is wiped?

### 2.3 Motherboards, CPUs and add-on cards (3.5)

| Topic | Know this | Security angle |
|---|---|---|
| Form factors | ATX (full size), microATX (smaller), ITX (mini-ITX, very small) | n/a |
| Connectors | PCI (legacy), PCIe (cards: GPU, NIC, NVMe adapters), M.2 (SSD or Wi-Fi card), SATA, eSATA, front-panel and USB headers, power connectors | A rogue PCIe or Thunderbolt device can read memory directly (DMA attack) |
| CPU compatibility | Socket must match (AMD and Intel use different sockets); multisocket servers | n/a |
| CPU architecture | x86/x64 (most PCs and servers) vs ARM (phones, Apple silicon, many new laptops and cloud VMs). Core count matters for virtualization | Malware and tools are built per architecture: an x64 binary does not run natively on ARM |
| BIOS/UEFI settings | Boot options, USB permissions, TPM, Secure Boot, boot password, BIOS (setup) password, fan and temperature monitoring, virtualization support (VT-x/AMD-V) | All of these are controls. A changed boot order or a disabled Secure Boot is a finding |
| Encryption hardware | **TPM**: a chip in the PC that protects keys for that one machine (BitLocker). **HSM**: a separate, tamper-resistant device or cloud service that keeps keys for many systems | DBA link: Oracle TDE master keys can live in an HSM |
| Expansion cards | Sound, video (GPU), capture card, network card | A second NIC can bridge two networks that should be separate |
| Cooling | Fans, heat sink, thermal paste or pads, liquid cooling | Overheating causes random shutdowns, and so does a crypto-miner |

### 2.4 RAM (3.3)

- **Form factors:** DIMM (desktops and servers), SODIMM (laptops, small PCs).
- **DDR generations** (DDR3, DDR4, DDR5) are keyed differently and are **not interchangeable**. The board decides which one you can use.
- **ECC vs non-ECC:** ECC RAM finds and fixes single-bit errors. Servers and database hosts use it. DDR5 has *on-die* ECC inside each chip, but that is **not** the same as an ECC module. A trap question.
- **Channels:** dual-channel or quad-channel needs matched modules in the right slots (the board manual shows which). The wrong slots still work, only slower.

*SOC reading:* RAM holds running processes, keys and passwords. That is why memory is captured **first** in forensics ([order of volatility](../18-incident-forensics-and-regulatory-compliance/02-digital-forensics-and-evidence-handling.md#22-order-of-volatility-rfc-3227-extended-for-cloud)), before anyone reboots.

### 2.5 Storage devices (3.4)

| Type | Know this | Security angle |
|---|---|---|
| HDD | Spinning platters. Common speeds 5,400 and 7,200 rpm (desktops), 10,000 and 15,000 rpm (older enterprise). 2.5-inch and 3.5-inch | Overwriting works on HDDs. Physical destruction for end of life |
| SSD (SATA) | Same interface as HDDs, much faster | **Overwriting does not reliably reach every cell** (wear levelling, spare blocks). Use the drive's secure-erase or crypto-erase |
| SSD (NVMe over PCIe) | Fastest. Usually the M.2 form factor | Same as above |
| SAS | Enterprise interface for HDDs and SSDs in servers and arrays | n/a |
| mSATA, M.2 | Small SSD form factors. M.2 can be SATA *or* NVMe: check the key and what the board supports | n/a |
| Removable | Flash drives, memory cards | Data leaves on USB; malware arrives on USB. BitLocker To Go and USB control policies |
| Optical | CD, DVD, Blu-ray | Rare now. Still used for some archives |

Data destruction and sanitisation are in Core 2 (2.9) and in [module 17, lesson 3](../17-security-program-and-policy/03-assets-classification-and-dlp.md).

### 2.6 RAID: levels and the capacity maths (3.4, 5.2)

| Level | Minimum drives | Usable space with *n* drives of size *s* | Survives | Write penalty | Use |
|---|---|---|---|---|---|
| **RAID 0** (stripe) | 2 | *n·s* | **0** failures | 1 | Speed only, scratch data |
| **RAID 1** (mirror) | 2 | *s* | *n−1* failures | 2 | Boot drives, small servers |
| **RAID 5** (stripe + single parity) | 3 | *(n−1)·s* | 1 | 4 | Read-heavy file storage |
| **RAID 6** (stripe + double parity) | 4 | *(n−2)·s* | 2 | 6 | Large arrays of big drives |
| **RAID 10** (stripe of mirrors) | 4, even count | *(n/2)·s* | 1 for sure, up to *n/2* if each failure hits a different pair | 2 | Databases, heavy write workloads |

Rules that the exam and real life both test:

1. **Different drive sizes:** every member counts as the **smallest** drive. Three drives of 2 TB, 2 TB and 1 TB in RAID 5 give (3−1) × 1 TB = **2 TB**, and 2 TB is wasted.
2. **RAID 10 depends on which drives fail.** Losing one drive from each mirror pair is fine. Losing both drives of one pair loses everything.
3. **Write penalty** is how many disk operations one write costs. RAID 5 reads the old data and the old parity, then writes the new data and the new parity: 4 I/Os. That is why databases avoid RAID 5 for redo and write-heavy data.
4. **A rebuild is the dangerous time.** A degraded RAID 5 that loses a second drive during its rebuild loses the array. Large drives take a long time to rebuild, which is why RAID 6 is used for them.
5. **RAID is not a backup.** It copies deletions, corruption and ransomware encryption to every drive at once.

**DBA analogy:** Oracle ASM *normal redundancy* is a two-way mirror and *high redundancy* is a three-way mirror, across failure groups. RAID 10 is close to normal redundancy with striping.

### 2.7 Power, displays and cables (3.1, 3.2, 3.6)

**Power supply (PSU):**

- **Input:** 110 to 120 V AC (for example the US) or 220 to 240 V AC (India uses 230 V). Most modern PSUs switch automatically; older ones have a switch, and the wrong setting can destroy them.
- **Output rails:** 3.3 V, 5 V and 12 V DC. The motherboard connector is **20+4 pin** (24-pin).
- **Wattage rating** must cover every part at peak, with headroom. **Energy efficiency** ratings say how much power is lost as heat.
- **Modular** PSUs let you attach only the cables you need. **Redundant** PSUs (two units, each able to carry the load) are standard in servers. Lose one, and the server keeps running and raises an alert.

**Displays:** LCD panels (IPS: best colour and viewing angle; TN: fast and cheap; VA: good contrast), OLED (true blacks, can burn in), mini-LED (LCD with many small backlight zones). The attributes are resolution, pixel density, refresh rate and colour gamut. Touch screens use a digitizer. Old LCDs with fluorescent backlights have an **inverter**: if the image is very dim but still there, suspect the backlight or the inverter.

**Cables** (also Network+ ground, see [module 02, lesson 10: cabling and media](../02-networking/10-physical-layer-operations-and-resilience.md#21-cabling-and-media)):

| Group | Examples |
|---|---|
| Network | Copper twisted pair (UTP, STP, categories, T568A/T568B wiring, direct-burial and **plenum-rated** for air spaces), coaxial, fibre (single-mode for long distance, multimode for short) |
| Peripheral | USB 2.0, USB 3.0, USB-C, Thunderbolt, serial |
| Video | HDMI, DisplayPort, DVI, VGA, USB-C |
| Drive | SATA, eSATA |
| Connectors | RJ45, RJ11, F-type, ST, SC, LC, punchdown block, micro-USB, mini-USB, USB-C, Molex, Lightning, DB9 |

*SOC reading:* a USB-C or Thunderbolt port is also a data port. "Charging cables" with hidden electronics exist, and DMA through Thunderbolt is a known attack. Port control and the UEFI USB settings are real controls.

### 2.8 Printers and multifunction devices (3.7, 3.8)

**Deploying a printer or MFP (3.7):**

| Step | What to check | Security angle |
|---|---|---|
| Unbox and place | Weight, ventilation, power, network drop | A device in a public corridor prints confidential pages for anyone |
| Drivers | The right driver for each OS. **PCL** (common, printer-dependent) vs **PostScript** (device-independent, good for graphics) | Drivers run with high privilege. Install them only from the vendor or your software store |
| Firmware | Update before you put it into service | Old firmware has known remote vulnerabilities |
| Connectivity | USB, Ethernet, Wi-Fi | Wi-Fi Direct on an MFP can bypass the network you control |
| Sharing | Shared from a PC, or through a **print server** | The Windows Print Spooler has a history of serious bugs (for example "PrintNightmare", CVE-2021-34527). Do not run the spooler where it is not needed, such as on domain controllers |
| Settings | Duplex, orientation, tray, quality | n/a |
| Security | User authentication, **badge release** (secured print: the job waits until you badge at the device), **audit logs** | Badge release stops confidential pages sitting in the tray. The audit log tells you who printed the payroll file |
| Scanning | Scan to email, to an SMB share, to cloud storage; ADF and flatbed | The SMB or email account saved in the MFP is a credential. Use a dedicated low-privilege account, never a domain admin |

**Maintenance by printer type (3.8):**

| Type | How it prints | Maintenance |
|---|---|---|
| **Laser** | Toner fused onto paper with heat | Replace toner, apply the maintenance kit (fuser, rollers) at the page count, calibrate, clean |
| **Inkjet** | Liquid ink sprayed through a printhead | Clean printheads, replace cartridges, calibrate (align), clear jams |
| **Thermal** | Heat on special heat-sensitive paper (receipts, labels) | Replace paper, clean the heating element, remove debris |
| **Impact** | Pins strike a ribbon onto paper (dot matrix): can print multipart forms | Replace ribbon, printhead and paper |

**The laser printing process**, useful for working out which part causes a fault: *processing* (the page is turned into an image in memory), *charging* (the drum gets a uniform charge), *exposing* (the laser writes the image on the drum), *developing* (toner sticks to the image), *transferring* (toner moves to the paper), *fusing* (heat and pressure melt it in), *cleaning* (the drum is cleaned for the next page). These seven steps were named in the earlier 220-1101 objectives; the 220-1201 V15 list names laser maintenance but not the process steps, so treat this as background.

### 2.9 Virtualization and cloud words not in Lesson 4 (4.1, 4.2)

[Lesson 4](04-virtualization-containers-cloud-basics.md) covers hypervisor types, containers, IaaS/PaaS/SaaS and shared responsibility. Core 1 also uses these words:

| Term | Meaning | Security angle |
|---|---|---|
| Sandbox | A VM where you run untrusted things safely | Malware analysis, opening a suspicious attachment |
| Test and development | Copy of production to try changes | Test copies often hold real data with weaker controls |
| Application virtualization | The app runs packaged or remotely, not installed normally | Legacy apps on an old OS can be kept alive and walled off |
| Legacy software/OS, cross-platform | Run an old OS or another OS in a VM | An end-of-life OS in a VM is still end of life: isolate it |
| VM requirements | Security, network and storage planning (CPU virtualization support in UEFI, enough RAM and disk, virtual switches) | A VM bridged to the corporate LAN is a full network host |
| VDI | Virtual desktops in the data centre or cloud | Data stays in the data centre; the session is the attack surface |
| Community cloud | Cloud shared by organisations with common needs (for example a government or sector cloud) | Shared compliance rules |
| Shared vs dedicated resources | Multitenant hardware vs hardware just for you | Dedicated hosts for licensing or strict isolation |
| Metered utilization, ingress/egress | Pay for what you use; data *out* (egress) is usually charged | A sudden egress spike costs money and can be data theft |
| Elasticity | Scale up and down with demand | Attackers who steal keys scale up miners, so watch for new large instances |
| Availability | Zones and regions for uptime | n/a |
| File synchronization | OneDrive or Dropbox-style sync to every device | Sync spreads ransomware-encrypted files too: keep version history on |
| Multitenancy | Many customers share one platform | Tenant isolation is the provider's job; your tenant settings are yours |

### 2.10 Hardware troubleshooting by symptom (5.1 to 5.6)

| Symptom (objective) | Common hardware cause | First check | Could it be an attack? |
|---|---|---|---|
| POST beeps, blank screen, no power (5.1) | RAM not seated, failed PSU, dead board, wrong power connector | Beep code in the board manual; reseat RAM; test the PSU | Rarely |
| Crash screens (BSOD on Windows, other vendors' crash screens) | Bad RAM, failing driver, overheating | Memory test, driver updates, Event Viewer | A malicious or vulnerable driver can crash the kernel |
| Sluggish performance, overheating, fan noise | Dust, failed fan, dried thermal paste | Clean, check temperatures | **Yes: crypto-miners.** Check the top process before you blame the fan |
| Random shutdowns, burning smell, swollen capacitors | PSU or motherboard failing | Stop using it. Replace the part | No. Safety first |
| Wrong system date and time | Dead CMOS battery (the coin cell on the board) | Replace the battery, check time sync | Clock drift breaks Kerberos sign-ins and TLS, and ruins log timelines. Attackers sometimes change the time to confuse logs |
| Clicking or grinding drive, S.M.A.R.T. warnings (5.2) | HDD failing | Back up **now**, then replace | No, but act fast |
| "Bootable device not found" | Wrong boot order, failed drive, damaged boot sector | Check UEFI boot order, the disk in UEFI, repair the boot loader | **Maybe:** boot-sector malware and wipers destroy the boot record. Check what changed |
| RAID failure, array missing, audible alarm, missing drives in the OS | Failed member, controller fault, loose cable | Controller utility or logs: which drive, degraded or failed? | No, but do not start a rebuild before the backup is checked |
| Slow read/write, low IOPS | Failing drive, degraded RAID, full disk | Disk queue in Resource Monitor, RAID status | **Yes: ransomware** reads and writes every file. Check for mass renames |
| Display: dim, flicker, dead pixels, burn-in, wrong input, fuzzy (5.3) | Backlight or inverter, cable, resolution, panel | Swap cable and input, set the native resolution | No |
| Mobile: poor battery, **swollen battery**, overheating, liquid damage, broken screen, ports (5.4) | Battery age, damage | A swollen battery is a fire risk: power down, do not charge, replace | **Malware** drains battery and data too. Check unknown apps and data usage |
| Mobile: cursor drift, digitizer, stylus | Calibration, screen damage | Recalibrate, replace digitizer | No |
| Lines down the page, speckles, double or echo images, faded print (5.6) | Laser: drum, fuser or toner. Inkjet: clogged heads | Print a test page, swap toner or drum, clean heads | No |
| Garbled print | Wrong driver (PCL vs PostScript), corrupt job | Reinstall the right driver, clear the job | Rarely |
| Frozen queue, many jobs pending | Stuck job, spooler service hung | Clear the queue, restart the Print Spooler service | A spooler that keeps crashing on a patched server is worth a look |
| Jams, misfeeds, tray not recognised, finishing (staple, hole punch) issues | Paper, rollers, tray sensor | Right paper, clean or replace rollers | No |

Network symptoms (5.5: intermittent wireless, slow speeds, limited connectivity, jitter, poor VoIP, port flapping, high latency, interference, authentication failures) are in module 02, see the [Network+ troubleshooting table](../02-networking/10-physical-layer-operations-and-resilience.md#214-network-troubleshooting-table). Note "authentication failures": a burst of 802.1X or Wi-Fi authentication failures can be a password-spraying or evil-twin attempt, not just a typo.

---

## 3. From DBA to security

| You know (Oracle / DevOps) | A+ Core 1 term | Security use |
|---|---|---|
| ASM normal and high redundancy, failure groups | RAID 1 / 10, mirror pairs | Know what one more failure does before you approve a change |
| Redo on RAID 10, not RAID 5 | Write penalty | Explains why the storage team pushes back |
| Exadata or SAN alerts for predictive disk failure | S.M.A.R.T. warnings | Back up first, then replace |
| ECC memory on database servers | ECC vs non-ECC | Silent corruption vs a corrected error in the log |
| TDE master key in a wallet or an HSM | TPM vs HSM | Who holds the keys and where |
| Dual power supplies and UPS in the data centre | Redundant PSU | Availability is part of security (the A in CIA) |

---

## 4. Hands-on

### 4.1 The RAID lab (offline)

From the repo root:

```bash
.venv/Scripts/python cybersecurity-track/01-it-fundamentals/lab/aplus_demo.py
```

Real output, part (a):

```text
=== (a) RAID: six 4 TB drives (4000 GB) ===
level   usable GB  efficiency  survives (any)  best case  write x
RAID 0      24000        100%               0          0        1
RAID 5      20000         83%               1          1        4
RAID 6      16000         67%               2          2        6
RAID 10     12000         50%               1          3        2
RAID 1       4000         17%               5          5        2
RAID 5 on 2000+2000+1000 GB: usable 2000 GB, wasted 2000 GB
RAID 10 (6 drives) loses drives 0 and 2: survives
RAID 10 (6 drives) loses drives 0 and 1: DATA LOST
```

### How to read this

- **Usable space and safety pull in opposite directions.** RAID 0 gives everything and protects nothing. RAID 1 across six drives is a six-way mirror: very safe, one drive of space.
- **"Survives (any)" vs "best case"** is the RAID 10 lesson. Any one failure is safe; up to three can be safe if they hit different pairs. Drives 0 and 1 are one pair, so losing both loses the array.
- **The mixed-size line** is the exam trap: the 1000 GB drive drags the other two down to 1000 GB each.
- **"write x"** is the write penalty from 2.6.

Use it in Python to check an answer (yours, a vendor's, or an AI's):

```python
import sys; sys.path.insert(0, "cybersecurity-track/01-it-fundamentals/lab")
import raid_calc as rc
rc.plan(5, [2000] * 4).usable_gb   # 6000.0, not 8000
rc.survives(6, 5, {0, 1, 2})       # False: RAID 6 survives two failures, not three
```

### 4.2 By hand on your own PC (PowerShell, read-only)

```powershell
Get-CimInstance Win32_PhysicalMemory | Select BankLabel, Capacity, Speed, SMBIOSMemoryType   # RAM modules and slots
Get-PhysicalDisk | Select FriendlyName, MediaType, BusType, HealthStatus                     # SSD or HDD, NVMe or SATA, health
Get-PhysicalDisk | Get-StorageReliabilityCounter | Select Temperature, Wear, ReadErrorsTotal   # drive health counters (run as admin)
powercfg /batteryreport                                                                      # laptop battery health report (HTML file)
Get-Printer | Select Name, DriverName, PortName, Shared                                       # printers, drivers, shared or not
```

Write down: RAM type and channels in use, disk type and bus, battery design capacity vs full-charge capacity. Then work three RAID questions on paper and check them with `raid_calc`.

### Break it yourself

1. Call `rc.plan(10, [1000] * 5)`. Why is it refused? What would a real controller do with the fifth drive (hint: hot spare)?
2. Change the demo to eight 4 TB drives. At what number of drives does RAID 6 give more space than RAID 10?
3. Ask an AI assistant: "usable capacity of RAID 5 with 3 × 4 TB and 1 × 2 TB?" Check its answer with `rc.plan`. If it says 10 TB, it forgot the smallest-drive rule (the right answer is 6 TB).

---

## 5. Practice platforms

- **Professor Messer** (free A+ 220-1201 videos and notes) and the official CompTIA objectives PDF from the comptia.org A+ page.
- **CompTIA CertMaster** (paid) for performance-based practice.
- **TryHackMe** *Cyber Security 101* for the Windows and Linux parts. There are few hands-on hardware labs online, so an old PC to open and rebuild is still the best lab.

---

## 6. Realistic scenarios

1. **Lost phone at the airport.** *Investigate:* last sign-in and location in the identity logs, MDM compliance state, whether it is corporate or BYOD. *Do:* lock, then wipe (full wipe for corporate, work-data wipe for BYOD), revoke sessions and tokens, and record whether encryption was on.
2. **Pentest finding: the MFP scans to a file share with a domain admin account.** *Risk:* anyone who reaches the MFP's admin page (often still the default password) can read that credential. *Do:* change to a dedicated account that can only write to one folder, rotate the old password, set an admin password and update firmware, and put the MFPs on their own VLAN.
3. **RAID 5 on a file server is degraded and a second drive shows S.M.A.R.T. errors.** *Do:* stop and check the backup first (is the last backup complete and restorable?), copy the most important data off, then replace drives one at a time. Recommend RAID 6 or RAID 10 and a real backup.
4. **Sign-ins fail on one laptop and its events are "in the future".** *Cause:* a dead CMOS battery reset the clock, so Kerberos and certificate checks fail. *Security note:* when you build a timeline, correct for that device's clock offset, or you will put events in the wrong order.
5. **"The laptop is hot and slow, probably the fan."** Your AI triage note says hardware. *Check:* the top CPU process and its path, scheduled tasks, outbound connections to mining pools. If it is a miner, it is an incident, not a fan ticket.

---

## 7. Common mistakes

- Using the biggest drive (or the total) in RAID maths, instead of the smallest drive.
- Calling RAID a backup.
- Overwriting an SSD and calling it sanitised.
- Saving a privileged account in a printer or scanner, and never changing the printer's admin password.
- Treating every hardware symptom as only hardware (miners, ransomware and boot-sector wipers all look like hardware faults at first).
- Charging a swollen battery "to see if it still works".
- Wiping a lost BYOD phone completely without the right policy and the owner's agreement.

---

## 8. Interview questions

<details><summary><b>Q1. You have four 2 TB drives. Usable space for RAID 0, 1, 5, 6 and 10?</b></summary>
RAID 0: 8 TB. RAID 1 (four-way mirror): 2 TB. RAID 5: 6 TB. RAID 6: 4 TB. RAID 10: 4 TB. RAID 6 and RAID 10 give the same space; RAID 6 survives any two failures, RAID 10 is faster for writes.
</details>

<details><summary><b>Q2. Why is RAID not a backup?</b></summary>
RAID protects against a failed drive. A deletion, corruption or ransomware encryption is written to every member at once. A backup is a separate copy, ideally offline or immutable, that you can restore to an earlier point in time.
</details>

<details><summary><b>Q3. What is the difference between a TPM and an HSM?</b></summary>
A TPM is a chip in one computer that protects that machine's keys and measures its boot (BitLocker uses it). An HSM is a dedicated, tamper-resistant device or cloud service that generates and stores keys for many systems and applications, such as database encryption keys or a certificate authority's keys.
</details>

<details><summary><b>Q4. A user's laptop clock is wrong after every reboot. Cause and security impact?</b></summary>
A dead CMOS battery. Kerberos and TLS need a correct clock, so sign-ins and websites fail. Logs get wrong timestamps, so incident timelines become unreliable.
</details>

<details><summary><b>Q5. Why is a multifunction printer a security concern?</b></summary>
It is a networked computer with storage. It keeps copies of scans, has an admin web interface (often with a default password), stores credentials for scan-to-email or scan-to-SMB, and often has old firmware. Controls: admin password, firmware updates, badge release, audit logs, a low-privilege scan account and network segmentation.
</details>

<details><summary><b>Q6. What does MDM give you for a lost device?</b></summary>
Locate, lock and remote wipe (full for corporate devices, work data only for BYOD), compliance status (encryption, PIN, OS version, jailbreak), and the link to conditional access so a non-compliant device loses access to company data.
</details>

<details><summary><b>Q7. Why is RAID 5 a poor choice for large drives and write-heavy databases?</b></summary>
Each write costs four disk operations (write penalty 4), and rebuilding a large drive takes long. A second failure, or an unreadable sector, during that time loses the array. RAID 6 or RAID 10 are safer; RAID 10 is better for writes.
</details>

<details><summary><b>Q8. A laptop is slow and very hot. What do you check before you replace the fan?</b></summary>
Task Manager or `top`: which process uses the CPU, its path, signature, parent and start time. Then scheduled tasks and outbound connections. A crypto-miner gives the same symptoms as a dusty fan.
</details>

<details><summary><b>Q9. ECC RAM vs DDR5 on-die ECC?</b></summary>
ECC modules add extra bits so the memory controller can find and fix errors on the way to the CPU; servers use them. DDR5 on-die ECC fixes errors inside each memory chip only. It does not protect the data path and does not make a module "ECC RAM".
</details>

<details><summary><b>Q10. Why should you not overwrite an SSD to sanitise it?</b></summary>
Wear levelling and spare blocks mean the OS cannot reach every cell, so old data can remain. Use the drive's built-in secure erase or cryptographic erase (destroy the encryption key), or physical destruction, and keep a record or certificate.
</details>

---

## 9. Checklist

- [ ] I can name the five Core 1 domains and their weights.
- [ ] I can do the RAID capacity maths for any level, including mixed drive sizes, without notes.
- [ ] I ran `aplus_demo.py` and did the three "break it yourself" tasks.
- [ ] I listed my own PC's RAM type, disk type and battery health.
- [ ] I can explain the laser printing process and the maintenance for each printer type.
- [ ] I can say for five hardware symptoms what else (an attack) could cause them.
- [ ] I answered the questions without looking.

---

## 10. References

- CompTIA A+ Core 1 (220-1201, V15) page: https://www.comptia.org/certifications/a (download the exam objectives PDF from there; this lesson used document version 4.0)
- Microsoft Learn, BitLocker (TPM, device encryption): https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/
- CVE-2021-34527, Windows Print Spooler remote code execution ("PrintNightmare"), NVD entry: https://nvd.nist.gov/vuln/detail/CVE-2021-34527
- NIST SP 800-88 Rev. 2, *Guidelines for Media Sanitization*: https://csrc.nist.gov/pubs/sp/800/88/r2/final
- NIST SP 800-124 Rev. 2, *Guidelines for Managing the Security of Mobile Devices in the Enterprise*: https://csrc.nist.gov/pubs/sp/800/124/r2/final

---

Prev: [Troubleshooting methodology](05-troubleshooting-methodology.md) · Next: [A+ Core 2: OS, tools, SOHO and procedures](07-aplus-core2-os-tools-soho-and-procedures.md) · [Module README](README.md)
