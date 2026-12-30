# Lesson 7: A+ Core 2: OS, Tools, SOHO Security and Procedures

> **Module:** 01 IT Fundamentals · **Week:** 2 · **Time:** ~7.5 hours
> **You will:** cover the A+ Core 2 topics that Lessons 2 and 3 skip: Windows editions, the Windows tools and commands, macOS and Linux desktop basics, Windows security settings (Defender, UAC, BitLocker, NTFS vs share permissions), SOHO router and Wi-Fi hardening, the CompTIA malware-removal steps in order, and the operational procedures (tickets, change management, backups, safety, privacy and licensing, scripting, remote access, AI). You will also check a malware ticket written by an AI agent, work out a user's real access to a file share, decide whether an installer and a browser extension can be trusted, and walk through setting up cloud productivity tools and browser security settings.
> **Maps to:** CompTIA A+ Core 2 **220-1202 (V15)**: 1.0 Operating Systems, 2.0 Security, 3.0 Software Troubleshooting, 4.0 Operational Procedures.
> **Lab:** [`lab/malware_removal.py`](lab/malware_removal.py) and [`lab/share_ntfs_perms.py`](lab/share_ntfs_perms.py) (parts b and c of [`lab/aplus_demo.py`](lab/aplus_demo.py)), and [`lab/app_trust.py`](lab/app_trust.py) (part d: installers and browser extensions).

---

## In one minute

- **Core 2 is the operating system and the job around it.** Operating Systems and Security are 28% each. Software Troubleshooting is 23%, Operational Procedures 21%.
- **Know where the tools live and what attackers do with them.** `whoami`, `net user`, `netstat`, `ipconfig` are help-desk tools and also the first commands an intruder runs. The same tool is "normal" or "suspicious" depending on who ran it, from where, and when.
- **The malware-removal procedure has ten steps in V15, and the order matters.** Isolate before you scan, update the scanner before you scan, and make the new restore point only after the system is clean.
- **Effective permissions:** the user gets what all their groups allow, a deny wins at the same level, an explicit entry beats an inherited one, and over the network the stricter of share and NTFS applies. Locally, only NTFS counts.
- **Before anything is installed, check where it came from, its hash and its signer.** A fake installer from a search ad and a "PDF helper" extension that can read every site are two of the commonest ways information stealers get in. Browser policy (block all, allow a list) does more than any user training.
- **Operational procedures are where AI-run teams fail quietly.** Change management, backups that are tested, tickets that record what was really done, and a person who checks what the AI did.

---

## 1. Why it matters in a SOC / cloud-security job

- Most alerts in Defender, Sentinel or Splunk come from Windows. If you do not know what `msconfig`, `gpresult` or a Task Manager "Startup" entry is, you cannot judge whether the activity was an admin or an attacker.
- Help desks remove malware every day. When they do it in the wrong order, the SOC sees the same host again a week later, or the evidence is gone before anyone looked.
- Ransomware spreads through file shares. "Who can write here?" is a share-plus-NTFS question.
- Home routers are now part of the corporate network (remote work). UPnP, default passwords and old firmware on them are real exposures.
- Change management, backups and documentation are the controls auditors check, and the things that save you during an incident.

---

## 2. Understand it

### 2.1 The exam at a glance

Checked on comptia.org and in the official exam objectives PDF (document version 4.0) on 30 December 2026:

| Item | 220-1202 (Core 2, V15) |
|---|---|
| Domains and weights | 1.0 Operating Systems **28%**, 2.0 Security **28%**, 3.0 Software Troubleshooting **23%**, 4.0 Operational Procedures **21%** |
| Questions / time | Up to 90 questions, 90 minutes |
| Passing score | **700** on a scale of 100 to 900 (Core 1 is 675) |
| Launched | 25 March 2025. CompTIA estimates retirement around 2028 |
| Windows scope | Windows versions that have not reached the end of mainstream support, up to and including Windows 11. Windows 10 reached end of support on 14 October 2025 (Microsoft) |

| Objective group | Where it is covered |
|---|---|
| 1.1 to 1.7 Windows | [Lesson 2](02-windows-for-security-analysts.md) (processes, registry, events, PowerShell) and [2.2](#22-file-systems-and-installs-11-12) to [2.6](#26-windows-settings-and-networking-16-17) below |
| 1.8 macOS, 1.9 Linux | [2.7](#27-macos-and-linux-desktop-18-19) below and [Lesson 3](03-linux-for-security-analysts.md) |
| 1.10 Installing applications | [2.14](#214-installing-applications-110) below, lab part (d1) |
| 1.11 Cloud productivity tools | [2.15](#215-cloud-productivity-tools-a-set-up-walk-through-111) below |
| 2.11 Browser security settings | [2.16](#216-browser-security-settings-a-walk-through-211) below, lab part (d2) |
| 2.2 Windows security settings | [2.8](#28-windows-security-settings-22) below, lab part (c) |
| 2.3 Wireless security | [Module 02, lesson 7](../02-networking/07-wireless-basics.md#22-security-modes) |
| 2.6 Malware removal | [2.10](#210-the-malware-removal-procedure-26) below, lab part (b) |
| 2.10 SOHO network security | [2.11](#211-soho-router-and-wi-fi-hardening-210) below |
| 2.1, 2.4, 2.5, 2.7 to 2.9 | [2.9](#29-the-other-security-objectives-in-one-table) below (one table, with links) |
| 3.1 to 3.4 Software troubleshooting | [2.12](#212-software-troubleshooting-31-to-34) below |
| 4.1 to 4.10 Operational procedures | [2.13](#213-operational-procedures-41-to-410) below |

### 2.2 File systems and installs (1.1, 1.2)

| File system | Where | Security notes |
|---|---|---|
| **NTFS** | Windows system and data drives | Permissions (ACLs), auditing, EFS, BitLocker needs the OS drive on NTFS |
| **ReFS** | Windows Server storage, large volumes | Built for integrity and resilience |
| **FAT32** | Old USB sticks, the UEFI system partition | No permissions. 4 GB maximum file size |
| **exFAT** | Large USB drives and memory cards | No permissions: anyone who holds the stick reads everything. Use BitLocker To Go |
| **ext4, XFS** | Linux | Owner, group and other permissions (Lesson 3) |
| **APFS** | macOS, iOS | Built-in encryption (FileVault uses it) |

Operating systems also include Chrome OS on the desktop and iOS, iPadOS and Android on mobile. **End of life (EOL)** means no more security updates: an EOL system is a vulnerability by itself.

**Installs:** boot from USB, the network (PXE), an internal partition or an external drive. Types are clean install, upgrade (in-place), image deployment, remote network install, zero-touch deployment (the device sets itself up from the cloud on first boot), repair install and recovery partition. **GPT** partitioning goes with UEFI (Secure Boot); **MBR** is legacy BIOS. Before an upgrade, back up files and user settings, and check application, driver and hardware compatibility.

*SOC reading:* the **golden image** used for image deployment is a high-value target: anything planted in it is on every new PC. Protect who can change it, and scan it.

### 2.3 Windows editions (1.3)

| | Home | Pro | Pro for Workstations | Enterprise |
|---|---|---|---|---|
| Join an Active Directory domain | No (workgroup and Microsoft account only) | Yes | Yes | Yes |
| BitLocker (full management) | No; **device encryption** only on supported hardware | Yes | Yes | Yes |
| Group Policy Editor (`gpedit.msc`) | No | Yes | Yes | Yes |
| Host incoming Remote Desktop | No (client only) | Yes | Yes | Yes |
| Maximum RAM, Windows 11 x64 | 128 GB | 2 TB | 6 TB | 6 TB |

- **N editions** are sold mainly in Europe without some built-in media features.
- **Windows 11 minimum hardware:** a compatible 64-bit CPU with 1 GHz or faster and two or more cores, 4 GB RAM, 64 GB storage, UEFI firmware with Secure Boot capability, and **TPM 2.0**.
- **Upgrade paths:** in-place upgrade (keeps apps and files) or clean install (wipes). Edition upgrades (Home to Pro) are done with a licence key.

*SOC reading:* Home is a red flag on a company network. It cannot be domain-joined or managed by Group Policy, so it usually misses your baseline.

### 2.4 Windows tools (1.4)

| Tool | Open with | What it is for | What the SOC looks for |
|---|---|---|---|
| Task Manager | `Ctrl+Shift+Esc` | Processes, Performance, Users, Startup apps, Services | Unknown startup entries, processes from user folders, another user logged on |
| Event Viewer | `eventvwr.msc` | Windows logs | 4624, 4625, 4688, 4720, 7045, 1102 (see [Lesson 2](02-windows-for-security-analysts.md#24-event-logs-and-the-ids-you-must-know)) |
| Disk Management | `diskmgmt.msc` | Partitions, volumes, drive letters | A new volume or a hidden partition |
| Task Scheduler | `taskschd.msc` | Scheduled tasks | Tasks that run scripts from `AppData` or `Temp`: common persistence |
| Device Manager | `devmgmt.msc` | Drivers and hardware | Unknown or unsigned drivers |
| Certificate Manager | `certmgr.msc` | The user's certificates | A new trusted root certificate can mean TLS interception |
| Local Users and Groups | `lusrmgr.msc` | Local accounts and groups | New local admins |
| Performance Monitor | `perfmon.msc` | Counters over time | Baselines for "is this normal?" |
| Group Policy Editor | `gpedit.msc` | Local policy (Pro and up) | Policies that switch off Defender or logging |
| System Information | `msinfo32.exe` | Hardware, drivers, Secure Boot state, device encryption support | Secure Boot "Off" on a managed laptop |
| Resource Monitor | `resmon.exe` | Live CPU, disk, network per process | Which process talks to which IP |
| System Configuration | `msconfig.exe` | Boot options (safe mode), services | Safe-mode boot set by someone else: some ransomware reboots into safe mode to dodge security tools |
| Disk Cleanup, Defragment | `cleanmgr.exe`, `dfrgui.exe` | Free space; optimise drives (SSDs get TRIM, not defrag) | n/a |
| Registry Editor | `regedit.exe` | The registry | Run keys and services (Lesson 2) |

All the `.msc` tools are **MMC snap-ins**: you can add several to one console with `mmc.exe`.

### 2.5 Command-line tools (1.5)

| Command | Use | Example | Attacker use (why it shows up in alerts) |
|---|---|---|---|
| `cd`, `dir` | Move around, list files | `dir /a C:\Users\Public` | Searching for files to steal |
| `ipconfig` | IP settings | `ipconfig /all`, `/flushdns` | Network discovery |
| `ping`, `tracert`, `pathping` | Reachability and path | `pathping 192.0.2.10` | Scanning, rarely |
| `netstat` | Connections and listening ports | `netstat -ano` (PID included) | Finding services to attack; you use it to find the bad connection |
| `nslookup` | DNS lookups | `nslookup app.example.com` | DNS recon |
| `net use` | Map or list network drives | `net use Z: \\fs01.contoso.example\finance` | Lateral movement to admin shares (`C$`) |
| `net user` | Local or domain users | `net user alice /domain` | Account discovery, creating backdoor users |
| `hostname`, `whoami`, `winver` | Identity and version | `whoami /groups` | Usually the first commands after a break-in |
| `chkdsk`, `format`, `diskpart` | Disk check, format, partitions | `chkdsk C: /f` | Wipers use `diskpart` and `format` |
| `md`, `rmdir`, `robocopy` | Make and remove folders, copy | `robocopy src dst /mir` | Bulk copying before exfiltration; note `/mir` also **deletes** |
| `gpupdate`, `gpresult` | Apply and report Group Policy | `gpupdate /force`, `gpresult /r` | You use it to prove which policy applied |
| `sfc` | Check and repair system files | `sfc /scannow` | After malware cleanup |
| `[command] /?` | Help | `robocopy /?` | n/a |

In ATT&CK these map to discovery techniques such as T1033 (System Owner/User Discovery), T1087 (Account Discovery), T1016 (System Network Configuration Discovery) and T1049 (System Network Connections Discovery). One `whoami` is normal; `whoami`, `net user /domain`, `net group "Domain Admins" /domain` and `nltest` from Word's child process within a minute is an incident.

### 2.6 Windows settings and networking (1.6, 1.7)

- **Settings app vs Control Panel:** most tasks exist in both. Know Internet Options, Devices and Printers, Programs and Features, Network and Sharing Center, Windows Defender Firewall, User Accounts, Power Options (sleep, hibernate, fast startup, lid action, USB selective suspend), Ease of Access, Privacy and Update and Security.
- **File Explorer options:** turn on **show hidden files** and **show file extensions** on any PC you investigate. `invoice.pdf.exe` shows as `invoice.pdf` when extensions are hidden.
- **Domain vs workgroup:** a domain has central accounts and Group Policy; a workgroup is a set of PCs with their own local accounts.
- **Network profile: public vs private.** Public blocks discovery and sharing; use it for any network you do not control. Metered connections limit background downloads.
- **Client network settings:** static vs DHCP address, subnet mask, gateway, DNS servers, proxy settings, VPN, Wi-Fi, wired and cellular (WWAN). A changed DNS server or proxy on one PC is a classic sign of malware that wants to see or redirect traffic.

### 2.7 macOS and Linux desktop (1.8, 1.9)

**macOS:**

| Item | Meaning | Security angle |
|---|---|---|
| `.dmg`, `.pkg`, `.app` | Disk image, installer package, the application bundle | `.pkg` installers can run scripts as root |
| App Store, uninstall | Drag the app to Trash; some need the vendor's uninstaller | Leftover launch agents can keep running |
| System folders | `/Applications`, `/Users`, `/Library`, `/System`, `~/Library` | `~/Library/LaunchAgents` is a persistence location |
| System Settings (formerly System Preferences) | Displays, network, printers, privacy, accessibility, Time Machine | Privacy settings control which apps see the camera, files and screen |
| FileVault | Full-disk encryption | The macOS version of BitLocker |
| Keychain | Password and certificate store | A stolen keychain plus the user's password = stolen secrets |
| Time Machine | Backup | Keep it encrypted |
| Rapid Security Response | Fast security fixes between full updates (named in the objectives; check Apple's current name and mechanism) | Patch speed |
| Other | Terminal, Force Quit, Disk Utility, Spotlight, Mission Control, multiple desktops, iCloud, Continuity, Finder, Dock, gestures, Apple ID and corporate (MDM) restrictions | Personal Apple IDs on company Macs can sync company files to a personal iCloud |

**Linux desktop** (most is in [Lesson 3](03-linux-for-security-analysts.md)): file commands (`ls`, `pwd`, `mv`, `cp`, `rm`, `chmod`, `chown`, `grep`, `find`), file systems (`fsck`, `mount`), admin (`su`, `sudo`), packages (`apt` on Debian and Ubuntu, `dnf` on Fedora and RHEL), network (`ip`, `ping`, `curl`, `dig`, `traceroute`), information (`man`, `cat`, `top`, `ps`, `du`, `df`), `nano`. Files to know: `/etc/passwd`, `/etc/shadow` (password hashes, root only), `/etc/hosts` (malware adds lines here to redirect names), `/etc/fstab` (what mounts at boot), `/etc/resolv.conf` (DNS servers). Components: kernel, boot loader, systemd. Do daily work as a normal user and use `sudo`; do not log in as root.

**Applications and cloud tools (1.10, 1.11):** check 32-bit vs 64-bit, RAM, VRAM, CPU, storage, hardware tokens and OS compatibility. Install from physical media, a mounted ISO, a downloaded package or an image. Think about the impact on the device, the network, operations and the business. Cloud productivity tools (email, storage with sync settings, collaboration, identity synchronization, licence assignment): *SOC reading:* identity sync means a compromised on-premises account is also a compromised cloud account, and a third-party app that a user grants mailbox access is a data path you must review. The worked versions are in [2.14 installing applications](#214-installing-applications-110) and [2.15 cloud productivity tools](#215-cloud-productivity-tools-a-set-up-walk-through-111).

### 2.8 Windows security settings (2.2)

| Setting | What to know | SOC reading |
|---|---|---|
| **Microsoft Defender Antivirus** | Turn on, update definitions, scan | "Defender turned off" or exclusions added are top alerts. Tamper protection stops local changes |
| **Windows Defender Firewall** | On for each profile (domain, private, public); allow rules per app or port | A new inbound allow rule on a laptop is suspicious |
| Local vs Microsoft account | Local account on this PC only; Microsoft account syncs to the cloud | Company devices use work (Entra ID or AD) accounts |
| Standard vs administrator, guest, power user | Daily work as a standard user. Guest should stay disabled. "Power Users" is a legacy group | Local admin for everyone is the biggest single endpoint risk |
| **UAC** | Prompts before a program gets admin rights, even for admins | UAC bypass techniques are a common attacker step. Do not lower UAC |
| **Run as administrator** vs standard user | Elevation for one program | Elevated PowerShell from an Office process is an incident |
| Sign-in options | Password, PIN, fingerprint, face, SSO, **Windows Hello** (passwordless) | A Hello PIN is tied to that device and the TPM, so a stolen PIN is useless elsewhere |
| **BitLocker** | Full-volume encryption, with TPM (and optionally a PIN). Pro, Enterprise and Education | Lost laptop: was it encrypted, and is the recovery key escrowed in Entra ID or AD? |
| **BitLocker To Go** | BitLocker for USB drives (Pro and up) | Policy can block writing to unencrypted USB drives |
| **EFS** | Encrypts single files for one user (NTFS) | Lost user certificate = lost files. Rare in practice |
| Active Directory tasks | Join the domain, login scripts, move objects between OUs, home folders, apply Group Policy, security groups, folder redirection | Moving a computer to another OU changes which policies apply: check after moves |

#### NTFS vs share permissions

| | NTFS permissions | Share permissions |
|---|---|---|
| Applies to | Local **and** network access | Network access through the share only |
| Levels | Full control, Modify, Read & execute, List folder contents, Read, Write | Full control, Change, Read |
| Inheritance | Yes: child folders inherit from parents unless inheritance is turned off | No |
| File and folder attributes | Read-only, hidden, archive (separate from permissions) | n/a |

How Windows decides (Microsoft Learn: *Order of ACEs in a DACL*; *Share and NTFS Permissions on a File Server*):

1. Collect every entry for the user, the user's groups and Everyone. Allows **add up** across groups.
2. NTFS checks **explicit** entries first, then inherited ones (parent before grandparent). Within each level, **deny comes before allow**. The first entry that decides a right wins. So an explicit allow beats an inherited deny, and an explicit deny beats everything.
3. **Over the network**, the result is the **more restrictive** of share and NTFS. **Locally** (logged on at the server, or in an RDP session on it) share permissions do not apply.
4. A common design sets the share to Full Control for Everyone (or Authenticated Users) and controls access only with NTFS. That is fine if NTFS is right; if NTFS is also wide open, everyone can change everything.

Use the **Effective Access** tab (folder Properties > Security > Advanced) to check a user, and remember it is an estimate.

### 2.9 The other security objectives in one table

| Objective | Key points | Go deeper |
|---|---|---|
| 2.1 Security measures | Physical (bollards, access control vestibule, badges, cameras, alarms, locks, guards, fences, lighting, magnetometers); physical access (key fobs, smart cards, mobile digital keys, biometrics); logical (least privilege, Zero Trust, ACLs, MFA types such as authenticator app, SMS, voice, TOTP, OTP, hardware token, email; SAML, SSO, just-in-time access, PAM, MDM, DLP, IAM, directory services) | [Module 17, lesson 5](../17-security-program-and-policy/05-physical-and-environmental-security.md), [module 03, lesson 4](../03-security-foundations/04-identity-and-access-management.md) |
| 2.3 Wireless security | WPA2 vs WPA3, TKIP (old, avoid) vs AES; RADIUS, TACACS+, Kerberos, MFA | [Module 02, lesson 7](../02-networking/07-wireless-basics.md) |
| 2.4 Malware and tools | Trojan, rootkit, virus, spyware, ransomware, keylogger, boot sector virus, cryptominer, stalkerware, fileless, adware, PUP; tools: recovery console, EDR, MDR, XDR, email security gateway, software firewalls, user education (anti-phishing training), OS reinstall | [Module 07](../07-edr-xdr-mdr/README.md) |
| 2.5 Social engineering, threats, vulnerabilities | Phishing, vishing, smishing, QR code phishing, spear phishing, whaling, shoulder surfing, tailgating, impersonation, dumpster diving; DoS, DDoS, evil twin, zero-day, spoofing, on-path, brute force, dictionary, insider, SQL injection, XSS, BEC, supply chain; non-compliant, unpatched, unprotected and EOL systems, BYOD | [Module 03, lesson 2](../03-security-foundations/02-threats-vulnerabilities-attacks.md) |
| 2.7 Workstation hardening | Data-at-rest encryption; password length, complexity, uniqueness, expiry; BIOS/UEFI passwords; screen locks and timeouts, log off, protect PII and laptops, password managers; restrict permissions and login times, disable guest, lockout after failed attempts, account expiry; change the default admin account; disable AutoRun and unused services | [Module 03, lesson 5](../03-security-foundations/05-security-architecture-and-operations.md) |
| 2.8 Mobile security | Device encryption, screen locks (face, PIN, fingerprint, pattern, swipe), configuration profiles, OS and app updates, antivirus and content filtering, locator apps, remote wipe, remote backup, failed-attempt limits, MDM, BYOD vs corporate | [Lesson 6, 2.2](06-aplus-core1-hardware-mobile-and-printers.md#22-mobile-devices-11-to-13) |
| 2.9 Data destruction | Drilling, shredding, degaussing (magnetic media only), incineration; erasing and wiping, low-level vs standard format (a standard format does not remove the data); third-party vendors and **certificates of destruction**; regulatory and environmental rules | [Module 17, lesson 3](../17-security-program-and-policy/03-assets-classification-and-dlp.md), NIST SP 800-88 Rev. 2 |
| 2.11 Browser security | Download from trusted sources and check the hash; patch the browser; trusted extensions only; password managers; valid certificates; pop-up blocker, clear data and cache, private browsing, sign-in sync; ad blockers, proxy, secure DNS; turn features on or off | Extensions are a big data-theft path: manage them by policy. Full walk-through in [2.16](#216-browser-security-settings-a-walk-through-211) |

### 2.10 The malware-removal procedure (2.6)

The V15 objectives list ten steps. Short names, in our words:

| # | Step | Why here | In a company (SOC version) |
|---|---|---|---|
| 1 | **Investigate and verify** the symptoms | Not every pop-up is malware; not every quiet PC is clean | Read the EDR alert, the process tree and the user's story |
| 2 | **Quarantine** the system | Stops spread and stops it talking to its controller | EDR "isolate device" keeps the EDR channel open |
| 3 | **Disable System Restore** (Windows Home) | Restore points can hold the malware and bring it back | Managed PCs often have restore turned off already; follow policy |
| 4 | **Remediate**, through steps 5 to 7 | | Decide early: clean, or reimage? |
| 5 | **Update the anti-malware** software | Old signatures miss new samples | Defender platform and definitions current |
| 6 | **Scan and remove** (safe mode, preinstallation environment) | Malware cannot defend itself as well when it is not running | Offline scan, then a full scan |
| 7 | **Reimage or reinstall** if cleaning is not enough | Rootkits and unknown persistence cannot be trusted as "removed" | Most companies reimage by policy. **Collect evidence first** if the SOC needs it ([module 18, lesson 2](../18-incident-forensics-and-regulatory-compliance/02-digital-forensics-and-evidence-handling.md)) |
| 8 | **Schedule scans and run updates** | Close the hole it came through | Patch, and check which control failed |
| 9 | **Enable System Restore and create a restore point** (Windows Home) | A clean restore point for next time | Only after the system is clean |
| 10 | **Educate the end user** | Stop the same click next week | Short, specific, blame-free: "this is what the fake page looked like" |

In the objectives layout, steps 5 to 7 appear right after step 4; our reading is that they are the ways to remediate (the older 220-1102 list had seven steps, with "update" and "scan" as sub-steps of "remediate"). The lab models it that way: a ticket must show at least one of steps 5 to 7, and a reimage replaces steps 5 and 6.

### 2.11 SOHO router and Wi-Fi hardening (2.10)

| Setting | Do this | Why |
|---|---|---|
| Default passwords | Change the admin password (and the default Wi-Fi key) | Default credentials are published online |
| Firmware | Update, and turn on automatic updates if offered | Routers are attacked through old firmware |
| Management access | Admin page over HTTPS, from the LAN only; turn off remote (WAN) management | An internet-facing admin page is a gift |
| UPnP | Turn it off unless something truly needs it | Malware and apps can open inbound ports on their own |
| Port forwarding | Only what you need, to a fixed internal address; remove old rules | Each rule is an internet-facing service |
| Screened subnet (DMZ) | Put internet-facing devices there, not on the home LAN | Limits what a compromised device can reach |
| Encryption | WPA3, or WPA2 with AES. Never WEP or TKIP | Old modes can be cracked |
| Guest network | Separate SSID for guests and IoT devices | Keeps the smart TV away from the work laptop |
| SSID | Change the default name. Disabling SSID broadcast hides it only from casual users; tools still see it | Not a real control |
| IP and content filtering | Block known-bad destinations and categories | Some protection for every device on the network |
| Unused ports, physical placement | Disable unused switch ports; keep the router somewhere people cannot reset it | A reset button undoes all of this |

For remote workers, the home router sits between the company laptop and the internet. The laptop's own controls (VPN, firewall, EDR) must assume the home network is hostile.

### 2.12 Software troubleshooting (3.1 to 3.4)

| Symptom | Usual cause | Security reading |
|---|---|---|
| BSOD, frequent shutdowns, instability (3.1) | Driver, RAM, updates | A vulnerable or malicious driver |
| Degraded performance, low memory warnings | Too many apps, leaks, full disk | Miners, or ransomware encrypting in the background |
| Boot issues, "no OS found" | Boot order, damaged boot files | Boot-sector malware or a wiper |
| Services not starting | Dependency, account password changed | A security service stopped on purpose |
| Applications crashing, slow profile load, USB controller resource warnings | Corrupt profile, app bug, too many USB devices | Usually not security |
| **Time drift** | CMOS battery, bad time sync | Kerberos failures and wrong log times |
| Mobile: apps fail to launch, close, update or install; slow; OS fails to update; battery drain; random reboots; Bluetooth, Wi-Fi or NFC problems; screen does not rotate (3.2) | Storage full, old OS, bad update | Check for unknown apps and profiles |
| Mobile security (3.3): apps from unofficial stores, developer mode, root or jailbreak, spoofed apps; high network traffic, data-usage alerts, slow responses, many ads, fake security warnings, odd app behaviour, leaked files | | **These are compromise signs.** Check MDM compliance, remove the app, and consider a wipe |
| PC security (3.4): can't reach the network, desktop alerts, false antivirus alerts, altered or renamed files, files you can't open, unwanted notifications, OS update failures | | Fake AV alerts are scareware; renamed and unreadable files are ransomware; failed updates can mean malware is blocking them |
| Browser: pop-ups, certificate warnings, redirection, slow browser | Bad extension, adware, changed proxy or DNS | Certificate warnings can mean interception (on-path). Check extensions, proxy and DNS settings |

### 2.13 Operational procedures (4.1 to 4.10)

**Documentation and support systems (4.1):** tickets with user and device information, a clear description, category, severity and escalation level, and written progress and resolution notes. Asset management: inventory, CMDB, asset tags, procurement life cycle, warranty and licences, assigned users. Documents: incident reports, SOPs (for example a software install procedure), onboarding and offboarding checklists, SLAs (internal and with vendors), knowledge base articles.

*SOC reading:* offboarding checklists are an access-review control. A leaver whose accounts stay enabled is an audit finding and an insider risk. A ticket that says "fixed" with no steps cannot be checked; part (b) of the lab shows why.

**Change management (4.2):**

| Element | Meaning |
|---|---|
| Request form, purpose, scope | What changes, why, and what is touched |
| Change type | **Standard** (pre-approved, low risk, repeatable), **normal** (needs review and approval), **emergency** (fix now, review after) |
| Date and time | Maintenance windows; **change freezes** (for example at year end) |
| Affected systems and impact; risk analysis and risk level | What breaks if it goes wrong |
| Rollback plan, backup plan, sandbox testing | How you undo it, and proof you tried it first |
| Responsible staff, change board approval, peer review | Who does it, who approved, who checked |
| Implementation, end-user acceptance | Did it work for the people who use it? |

If AI writes your Terraform, Intune or CSPM changes, change management still applies: the plan output is the change request, a person (not the same AI) does the peer review, and the rollback is tested.

**Backup and recovery (4.3):**

| Term | Meaning | Oracle RMAN analogy |
|---|---|---|
| Full | Everything | Level 0 |
| Incremental | Changes since the **last backup of any kind** | Level 1 differential (RMAN's default incremental) |
| Differential | Changes since the **last full** | Level 1 *cumulative* (careful: the names are swapped between RMAN and general IT) |
| Synthetic full | A new full built from the last full plus incrementals, without reading the source again | Incrementally updated image copies |
| Recovery | In place (overwrite) or to an alternative location | Restore to the same or a different host |
| Testing and frequency | A backup you never restored is a hope, not a backup | `RESTORE VALIDATE`, test restores |
| Rotation | Onsite vs offsite; **grandfather-father-son** (daily, weekly, monthly sets) | Retention policy |
| **3-2-1 rule** | At least 3 copies of the data, on 2 different kinds of media, with 1 copy offsite | For ransomware, keep one copy offline or immutable too |

See also [module 11, lesson 5: backup security](../11-database-security/05-backup-security.md).

**Safety (4.4) and environment (4.5):** ESD straps and mats, antistatic bags, equipment grounding, disconnect power before opening a PC, cable management, lifting with the legs, fire safety (use an extinguisher rated for electrical fires), goggles and an air filter mask. Safety data sheets (the objectives still say MSDS) tell you how to handle and dispose of batteries, toner and other materials; follow local rules for e-waste. Watch temperature, humidity and ventilation; clean dust with compressed air or an ESD-safe vacuum. Protect power with a UPS and surge suppressors (surges, brownouts and blackouts).

**Prohibited content, privacy and licensing (4.6):** if you find prohibited content or evidence of a crime, stop, do not "clean up", inform management (and law enforcement if needed), keep a **chain of custody**, take a **copy of the drive** to preserve integrity, respect the **order of volatility** and document everything ([module 18, lesson 2](../18-incident-forensics-and-regulatory-compliance/02-digital-forensics-and-evidence-handling.md)). Regulated data includes card payment data, government-issued IDs, PII and health data, with retention rules ([module 18, lesson 5](../18-incident-forensics-and-regulatory-compliance/05-privacy-laws-compared.md) covers privacy laws, including India's DPDP Act). Licensing: valid licences, perpetual vs subscription, personal vs corporate use, open source, DRM and EULAs. Also NDAs and mutual NDAs, the acceptable use policy (AUP), and splash screens (login banners) for regulatory and business compliance.

**Communication and professionalism (4.7):** dress for the place, be on time (call if late), avoid jargon, listen without interrupting, be culturally sensitive, use proper titles, keep a positive attitude, avoid distractions (personal calls, social media), do not argue or dismiss, ask open-ended questions and restate the problem, set and meet expectations, offer options, document the work, follow up, and handle the customer's confidential material with discretion. See [module 12](../12-soft-skills/README.md).

**Scripting (4.8):** file types `.bat` (batch), `.ps1` (PowerShell), `.vbs` (VBScript), `.sh` (shell), `.js` (JavaScript), `.py` (Python). Uses: automation, restarting machines, remapping drives, installing apps, backups, collecting information, starting updates. Risks: introducing malware by accident, changing settings you did not mean to, and crashes from scripts that use too many resources. *SOC reading:* `wscript.exe` or `cscript.exe` running a `.js` or `.vbs` from `Downloads` is a classic malware start, which is why many companies block those script hosts for normal users.

**Remote access (4.9):** RDP, VPN, VNC, SSH, RMM (remote monitoring and management) tools, SPICE, WinRM, and third-party screen-sharing, videoconferencing, file-transfer and desktop-management tools. Each needs MFA, least privilege and logging. *SOC reading:* attackers install legitimate RMM and screen-sharing tools for persistence and hands-on access, and "tech support" scams talk users into installing them. An RMM tool your company does not use is an incident.

**AI basics (4.10):** integrating AI into applications; a policy for appropriate use and plagiarism; limits: **bias, hallucinations and accuracy**; private vs public AI: data security, where the data comes from, and data privacy. This is your situation at work. When an AI skill writes the ticket, the KQL or the Terraform, the A+ answer is the right one: it can be wrong in a confident voice, so someone has to check it. See [module 15](../15-ai-for-security-operations/README.md) and [AI governance](../../07-ai-governance/README.md).

### 2.14 Installing applications (1.10)

Every new application is new code with the user's rights, a new update channel and often a new path for data to leave. The A+ objective has three parts: does it fit the device, how is it delivered, and what does it change?

**1. System requirements.** Check them against the device *before* the install, not after the ticket.

| Requirement | What to check | Trap |
|---|---|---|
| 32-bit vs 64-bit | The app's build vs the OS | A 32-bit app runs on 64-bit Windows (through the WOW64 layer). A 64-bit app **never** runs on a 32-bit OS. Windows 11 is 64-bit only |
| Graphics | Dedicated (its own card and memory) vs integrated (shares system RAM) | CAD, video and local AI tools often need a dedicated GPU |
| VRAM | The graphics memory the app needs | Integrated graphics have little or no dedicated VRAM |
| RAM, CPU | Minimum and recommended | "Minimum" is what it starts with, not what it works well with |
| External hardware token | A licence dongle or a security key the app needs | No token, no app. Tokens get lost; record who has them |
| Storage | Free space for the install, updates and data | Updates need space too |
| Application to OS compatibility | Supported OS versions and editions | An app that supports only an end-of-life OS is a reason to say no |

**2. Distribution methods.**

| Method | Examples | Security reading |
|---|---|---|
| Physical media | DVD, USB stick from the vendor | USB is also how malware arrives: scan it, and prefer a download you can verify |
| Mountable ISO file | Double-click mounts it as a drive in Windows | Attackers have used ISO and other container files to deliver malware, partly to dodge the "downloaded from the internet" mark (ATT&CK T1553.005, Mark-of-the-Web Bypass). Many companies block or inspect them in email |
| Downloadable package | `.exe`, `.msi`, `.msix` (Windows); `.pkg`, `.dmg` (macOS); `.deb`, `.rpm` (Linux); package managers such as `winget`, `apt`, `dnf`; app stores | Download only from the vendor or the store. Search ads that copy a vendor's page are a common way to plant fake installers |
| Image deployment | The app is in the golden image or pushed by Intune, Configuration Manager or another tool | One bad package reaches every device at once: test it in a pilot ring first |

**3. Impact.**

| On the | Ask | Example |
|---|---|---|
| Device | Disk, memory, startup entries, drivers, services, new listening ports | An app that installs a kernel driver or a service running as SYSTEM widens the attack surface |
| Network | Download size times number of devices; new outbound destinations; firewall rules | 2.4 GB to 400 PCs is close to a terabyte: stage it, cache it, roll it out in rings |
| Operation | Who patches it, who supports it, training | An app nobody owns is never updated |
| Business | Licence cost and terms, data the app sends to its vendor, compliance | A free tool that uploads documents to its own cloud is a data-protection problem |

**Installer security in five checks** (the lab's `check_install` does the same):

1. **Source:** the vendor's site, the software store or the company's software center. Not an email attachment, a chat link, a search ad or a random file share.
2. **Hash:** compare the file's hash with the one the vendor publishes: `Get-FileHash .\setup.exe -Algorithm SHA256`. A mismatch means the file is not the vendor's.
3. **Signature:** `Get-AuthenticodeSignature .\setup.exe` shows `Status` (should be `Valid`) and the signer. Check the signer is the publisher you expect, not "Fast Downloads Example".
4. **Rights:** install through the software center or an admin. Never "temporarily" make the user a local admin.
5. **Allow-listing:** with application control (App Control for Business, earlier called Windows Defender Application Control, or AppLocker), only approved apps run at all, so a fake installer fails even if a user downloads it.

*SOC reading:* fake installers are a common first step for information stealers. In the EDR timeline it looks like a browser download, a new `.exe` or `.msi` run from `Downloads`, then a child process that reaches out to a new domain. ATT&CK calls the user-run step T1204.002 (User Execution: Malicious File).

### 2.15 Cloud productivity tools: a set-up walk-through (1.11)

The objective lists email, storage with sync and folder settings, collaboration tools (word processing, spreadsheets, presentations, videoconferencing, instant messaging), identity synchronization and licence assignment. Microsoft 365 is the example below; Google Workspace and others work the same way.

**A new joiner, step by step:**

| Step | What IT does | Security setting to get right | What the SOC sees later |
|---|---|---|---|
| 1. Identity | The account is created in on-premises AD and **synchronized** to Microsoft Entra ID (Microsoft Entra Connect Sync or Cloud Sync), or created in the cloud only | How sign-in works: password hash synchronization, pass-through authentication or federation (Microsoft Learn compares the three) | Sign-in logs. With password hash sync, a disabled on-premises account stays usable in the cloud until the next sync |
| 2. Licence | Assign a licence to the user, or better, to a **group** (group-based licensing) so joiners and leavers get or lose it with group membership | Licences also switch on security features (for example Conditional Access needs Entra ID P1) | A user with no licence for a security feature is not covered by it |
| 3. Email | The mailbox appears with the licence. The client finds it through Autodiscover; use modern authentication (OAuth) and MFA | Block legacy authentication; no automatic forwarding to external addresses | Inbox rules that forward or delete mail are a classic BEC sign |
| 4. Storage and sync | The sync client (OneDrive here) signs in; **Files On-Demand** keeps files in the cloud until opened; **Known Folder Move** redirects Desktop, Documents and Pictures to OneDrive | Allow sync only for the company's own tenant, keep version history on, limit external sharing | Mass download or mass delete events; sync spreads ransomware-encrypted files, which version history can roll back |
| 5. Collaboration | Teams or similar for chat, meetings and shared documents | Guest access, anonymous meeting join, "anyone with the link" sharing | External users added to teams, links shared outside the company |
| 6. Apps that ask for access | A third-party app asks the user to consent to read their mail or files | Restrict user consent; require admin approval | OAuth consent grants: an app with `Mail.Read` for one user is a quiet data path |

**Leaver:** disable the account (in the source directory, and make sure the change syncs), revoke sessions, remove the licence through the group, and transfer the files the business needs. A leaver who still syncs files to a personal PC is an insider risk.

*SOC reading:* identity sync means a compromised on-premises account is also a compromised cloud account, and the sync server holds powerful credentials: treat it like a domain controller.

### 2.16 Browser security settings: a walk-through (2.11)

The browser is where users meet phishing, fake downloads, malicious ads and extensions, and where their passwords and session cookies live. Information stealers take browser-saved passwords (ATT&CK T1555.003) and session cookies (T1539); a stolen session cookie lets the attacker skip the password **and** the MFA.

| Objective item | Setting and what to do | Enterprise control (Microsoft Edge policy names as examples) |
|---|---|---|
| Download/installation: trusted vs untrusted sources, hashing | Install the browser itself from the vendor or the store, and verify the hash of anything you download ([2.14](#214-installing-applications-110)) | SmartScreen on (`SmartScreenEnabled`) warns about known-bad downloads and sites |
| Browser patching | Automatic updates on; restart the browser to apply them | Update policies and a maximum version age in your compliance checks |
| Extensions and plug-ins | Install only from the official store and only what you need; check the permissions it asks for (part (d2) of the lab scores them) | Block all with `ExtensionInstallBlocklist` set to `*`, allow approved ones with `ExtensionInstallAllowlist`, push required ones with `ExtensionInstallForcelist`, or use `ExtensionSettings` |
| Password managers | Use one, with a strong master password and MFA. If the company has a dedicated manager, switch off saving in the browser | `PasswordManagerEnabled` |
| Secure connections, valid certificates | HTTPS shows the connection is encrypted and the name matches the certificate, **not** that the site is honest (phishing sites have valid certificates too). Never click through a certificate warning on a site you log in to | A certificate warning on a company site can mean TLS interception (on-path). Report it |
| Pop-up blocker | On; allow pop-ups only for named business sites | `DefaultPopupsSetting`, `PopupsAllowedForUrls` |
| Clearing browsing data, clearing cache | Clears history, cookies and cached files. Fixes many "the page looks wrong" tickets, and signs the user out everywhere | `ClearBrowsingDataOnExit` for shared PCs and kiosks |
| Private-browsing mode | Stores no history or cookies on the device after the window closes. It does **not** hide traffic from the company proxy, the ISP or the website | The SOC still sees private-mode traffic in proxy logs |
| Sign-in and browser data synchronization | Sync copies passwords, history and extensions to every device signed in to the same profile | Signing in to a **personal** profile on a work PC copies company passwords to a personal account: control it with `BrowserSignin` and sync settings |
| Ad blockers | Reduce malvertising (malicious ads, fake download buttons) | Deploy an approved one by policy rather than letting users pick |
| Proxy | Normally set by the company (PAC file or policy) | `ProxySettings`. A proxy changed on one PC to an unknown server is a sign of malware (ATT&CK T1090 is Proxy) |
| Secure DNS | DNS over HTTPS (DoH) encrypts lookups | If the browser uses its own DoH provider, it **bypasses** the company's DNS filtering and DNS logs: set `DnsOverHttpsMode` to the company's resolver or off |
| Browser feature management | Turn plug-ins, extensions and features on or off | Remove what nobody needs; every feature is attack surface |

**Extension permissions, in plain words** (from the browser vendors' developer documentation): `host_permissions` of `<all_urls>` means the extension can read and change data on every website. `cookies` with every site means it can copy signed-in sessions. `webRequest` sees the requests the browser makes. `nativeMessaging` lets it talk to a program installed on the PC. `debugger` gives it the browser's debugging interface, which can read and change any page. `proxy` can send all traffic through a server it chooses. A password manager legitimately needs wide access; a "PDF helper" does not. ATT&CK tracks malicious extensions as T1176.001 (Software Extensions: Browser Extensions).

---

## 3. From DBA to security

| You know (Oracle / DevOps) | A+ Core 2 term | Security use |
|---|---|---|
| Grants through roles, `DBA_ROLE_PRIVS` | Group-based NTFS permissions, effective access | Always compute the *effective* result, not one grant |
| RMAN level 0 / level 1 cumulative | Full, incremental, differential | Know what you can restore and how long it takes |
| `RESTORE VALIDATE`, DR drills | Backup testing | Untested backups fail during ransomware |
| CAB approval for a schema change | Change management, rollback plan | Same process for firewall, IAM and IaC changes |
| OS user `oracle` vs `root`, `sudo` | Standard user vs administrator, UAC | Least privilege on the desktop too |
| Alert log, listener log | Event Viewer, `/var/log` | Where the evidence is |

---

## 4. Hands-on

### 4.1 The lab: an AI-written malware ticket and a file-share audit

From the repo root:

```bash
.venv/Scripts/python cybersecurity-track/01-it-fundamentals/lab/aplus_demo.py
```

Real output, parts (b) and (c):

```text
=== (b) Malware removal: AI-written ticket vs fixed ticket (Windows Home) ===
AI agent's ticket:
  steps found: investigate -> scan_remove -> update_antimalware -> quarantine -> educate
  lines with no step: ['Closed ticket.']
  verdict: 6 problem(s)
   - missing step 3 disable_restore
   - missing step 8 schedule_updates
   - missing step 9 enable_restore
   - scan_remove (step 6) was done before update_antimalware (step 5): scanning with old signatures misses new malware
   - scan_remove (step 6) was done before quarantine (step 2): scanning while still on the network lets the malware spread or keep talking to its C2
   - update_antimalware (step 5) was done before quarantine (step 2)
Fixed ticket:
  steps found: investigate -> quarantine -> disable_restore -> update_antimalware -> scan_remove -> schedule_updates -> enable_restore -> educate
  verdict: OK

=== (c) Effective permissions on \\fs01.contoso.example\finance ===
  alice  groups=interns,domain users   network: modify
  bob    groups=interns,domain users   network: delete+execute+read
  carol  groups=finance,domain users   network: modify
  share=finance:change  bob    network: no access      local (RDP on fs01): delete+execute+read
  share=finance:change  carol  network: modify         local (RDP on fs01): modify
  audit:
   - HIGH broad write: domain users can change files over the network (one phished account can encrypt this whole share)
```

### How to read this

- **Part (b): the AI ticket "sounds" complete.** It verified symptoms, scanned, removed three trojans, updated definitions and educated the user. The checker reads the same lines and finds the order wrong: it scanned while the laptop was still on Wi-Fi, and with old signatures. It also never handled System Restore (this is a Home PC) and never scheduled scans or patched. `classify_ticket` maps each free-text line to a step, so you can run it on any ticket, including one an AI agent wrote.
- **Part (c), alice:** she is in *interns*, which has an inherited **deny write**. An explicit **allow write** on the folder beats an inherited deny, and *domain users* gives her modify, so she ends up with modify.
- **bob:** same groups, no explicit entry. At the inherited level, the deny is checked before the allow, so he loses write but keeps read, execute and delete. That odd mix ("can delete but not write") is exactly what Effective Access would show you.
- **carol:** finance gives modify through NTFS, and the share is Full Control for Everyone, so NTFS decides.
- **Tightened share (finance: change):** bob has **no access over the network** because the share no longer lists any of his groups, but **locally** on the server (an RDP session) he still has NTFS rights. Share permissions do not protect local users.
- **The audit line** is the real problem: *domain users* has NTFS modify **and** the share lets everyone write. Any one phished account can encrypt the whole finance share.

### 4.2 By hand on Windows (read-only commands)

```powershell
whoami /groups                                 # which groups am I in? (the input to effective access)
icacls C:\Users\Public                         # NTFS entries: (I) = inherited, (OI)(CI) = inheritance flags, (DENY) entries
Get-Acl C:\Users\Public | Format-List          # the same in PowerShell
net share                                      # shares on this PC
Get-SmbShare; Get-SmbShareAccess -Name <share> # share permissions (admin)
gpresult /r                                    # which Group Policy objects applied
Get-MpComputerStatus | Select AMServiceEnabled, AntivirusSignatureLastUpdated, RealTimeProtectionEnabled, IsTamperProtected
manage-bde -status C:                          # BitLocker status (admin)
msinfo32                                       # look for Secure Boot State and Device Encryption Support
```

Then pick one folder, open Properties > Security > Advanced > **Effective Access**, choose your user, and compare it with your own calculation from `icacls` and `whoami /groups`.

### 4.3 Checking what an AI (or a technician) did

When a ticket, an AI triage note or a generated script says a PC is "cleaned", check:

1. **Order:** isolated before scanning? Definitions updated before scanning? Restore point made only after cleaning?
2. **Evidence:** does the ticket name the file paths, detections and hashes, or only "removed 3 trojans"? Does the EDR timeline agree?
3. **Root cause:** how did it get in (email, download, USB, RMM tool)? Was that path closed (step 8)?
4. **Policy:** for a company PC, was reimaging required, and was evidence collected first?
5. **Permissions claims:** if the AI says "user had no access to the share", compute effective access yourself, for both network and local paths.

### 4.4 The lab: can we install it? (installers and browser extensions)

From the repo root:

```bash
.venv/Scripts/python cybersecurity-track/01-it-fundamentals/lab/app_trust.py
```

Real output:

```text
=== (d1) Installers: requirements, source, hash, signature, impact ===
NoteTaker 5.2 (software center): OK
NoteTaker 5.2 (search ad): BLOCK
   [BLOCK] untrusted source 'search_ad': get it from the vendor or the software store
   [BLOCK] SHA-256 does not match the published hash: the file was changed or is not the vendor's
   [BLOCK] signed by 'Fast Downloads Example', expected 'Example Software Ltd'
CAD Viewer 3 (vendor site): FAILS REQUIREMENTS
   [FAILS REQUIREMENTS] needs a dedicated graphics card, device has integrated graphics
   [FAILS REQUIREMENTS] needs 4 GB VRAM, device has 0 GB
   [REVIEW] no published hash to compare with: rely on the signature and the source
   [REVIEW] installer needs admin rights: install through the software store or an admin, never by giving the user local admin
NoteTaker 5.2 (software center) on an old 32-bit Windows 10 PC: FAILS REQUIREMENTS
   [FAILS REQUIREMENTS] 64-bit application on a 32-bit OS: it will not run
   [FAILS REQUIREMENTS] OS 'windows10' is not in the supported list ['windows11']
CAD Viewer 3 to 400 engineering PCs: REVIEW
   [REVIEW] no published hash to compare with: rely on the signature and the source
   [REVIEW] installer needs admin rights: install through the software store or an admin, never by giving the user local admin
   [REVIEW] 938 GB across 400 devices: stage it (distribution point, peer caching, off-hours rings)

=== (d2) Browser extensions: permission risk and policy ===
Dark Mode Lite             store      score   0  LOW      policy: allowed
PDF Helper Pro             sideloaded score 200  CRITICAL policy: blocked
   +15 permission 'cookies'
   +15 permission 'webRequest'
   +10 permission 'tabs'
   +30 permission 'nativeMessaging'
   +15 permission 'clipboardRead'
   +30 host access to every site (read and change data on all websites)
   +20 content script runs on every page
   +15 cookies + every site = can copy signed-in sessions (session hijack)
   +10 webRequest + every site = sees every request, including form posts
   +15 updates from its own server (https://updates.pdfhelper.example/crx), not the store
   +25 source 'sideloaded' (not reviewed by a store or by IT)
Company Password Manager   enterprise score  65  HIGH     policy: force-installed
   +10 permission 'scripting'
   +15 permission 'clipboardRead'
   +10 permission 'tabs'
   +30 host access to every site (read and change data on all websites)
```

### How to read this (part d)

- **The search-ad copy fails three ways at once.** Same product name, but the hash does not match the vendor's published hash and the signer is someone else. Any one of these is enough to stop. A user sees only "NoteTaker setup".
- **"FAILS REQUIREMENTS" is not a security verdict.** The CAD viewer is fine; the PC is wrong for it. On the right PC it drops to REVIEW, and the review is about **impact**: admin rights, and almost a terabyte of downloads across 400 PCs.
- **The extension score is a reading of power, not of intent.** The company password manager scores HIGH because it really needs to see every site. It is allowed because IT chose it and force-installs it, not because its score is low. "PDF Helper Pro" has the same kind of power with no reason for it, comes from outside the store and updates from its own server: block it, and search the fleet for it.
- **Policy beats the user.** With the block list set to `*`, only the allow list and the force list get in.

### Break it yourself (part d)

1. In `_demo_installers()`, give the search-ad installer the genuine bytes (`good`). Which BLOCK findings remain, and why is that still enough to stop it?
2. Change `Device()` to `Device(arch=32)` for the software center copy. Why does a 32-bit app work on 64-bit Windows but not the other way round?
3. Remove `"cookies"` from "PDF Helper Pro". How much does the score fall, and why is the combination worth more than the single permission?
4. Call `policy_decision("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")` with no lists. What does that say about a company that has no extension policy?

### Break it yourself

1. In `aplus_demo.py`, move "Disconnected the laptop from Wi-Fi" to the second line of `AI_TICKET`. Which problems disappear, and which remain?
2. Run `mr.check_procedure([...], edition="pro")` on the fixed ticket's steps without the two System Restore steps. Why is it OK now?
3. In part (c), change alice's explicit allow to `depth=1` (inherited). What does she get now, and why?
4. Add `Ace("everyone", "write", allow=False)` to the NTFS list and run `sp.audit`. Why is "deny Everyone" a bad idea on a real server?

---

## 5. Practice platforms

- **Professor Messer** (free A+ 220-1202 videos) and the objectives PDF from the comptia.org A+ page.
- **TryHackMe:** *Windows Fundamentals* rooms (in the *Cyber Security 101* path) for the tools and permissions; *SOC Level 1* for the malware and phishing side.
- **Your own PC or a free Windows evaluation VM:** run every tool in 2.4 and every command in 2.5 once.

---

## 6. Realistic scenarios

1. **The help desk "cleaned" a laptop, and the SOC sees the same beacon three days later.** *Investigate:* the ticket steps vs the ten-step order; was System Restore or a scheduled task the way back? *Do:* reimage by policy, collect the EDR timeline first, and add "isolate first" to the help-desk SOP.
2. **Ransomware encrypted half of a finance share from one user's laptop.** *Investigate:* why could that user write there? Compute effective access: the share was Full Control for Everyone and NTFS gave Domain Users modify. *Do:* restore from backup, fix NTFS to the finance group only, and review other shares for the same pattern.
3. **A remote worker's home router has UPnP on and an old firmware version; the company laptop shows inbound connection attempts.** *Do:* the laptop firewall blocks them (check it), ask the user to update firmware and turn off UPnP, and make sure the VPN and EDR policies assume a hostile home network.
4. **An AI agent proposed an "emergency" change to open a firewall port, citing an outage.** *Check:* is it really an emergency change (is there an incident ticket?), who reviewed it (not the same AI), and what is the rollback? An emergency label is often used to skip review.
5. **A user's PC shows "Your antivirus has expired, call this number".** *Reading:* a scareware pop-up from the browser (3.4), not Defender. If the user called the number, check for a newly installed RMM or screen-sharing tool and treat it as a compromise.
6. **A user searched for a note-taking app, clicked the first (sponsored) result and ran the installer.** The EDR shows `NoteTaker-Setup.exe` from `Downloads`, then a child process connecting to a domain registered last week. *Investigate:* the file's hash and signer against the vendor's, the download URL in the proxy log, and what the child process touched (browser password stores and cookie files). *Do:* isolate, reset the user's passwords **and revoke their sessions** (stolen cookies survive a password change), block the domain, and push the real app through the software center.
7. **An AI agent suggests "allow the PDF Helper Pro extension, users need it".** *Check:* its permissions (every site, cookies, native messaging), its source (sideloaded, own update server) and whether an approved tool already does the job. *Decide:* keep the block-all policy and add only reviewed extensions to the allow list. An agent's suggestion is a change request, not an approval.
8. **A leaver's files are still syncing to a home PC two weeks after they left.** *Cause:* the account was disabled on premises, but the session on the home PC was never revoked, and sync to unmanaged devices was allowed. *Do:* revoke sessions, remote-wipe the work data if the device is enrolled, restrict sync to managed devices and the company's own tenant, and add "revoke sessions" to the offboarding checklist.

---

## 7. Common mistakes

- Scanning before isolating, or scanning with old definitions.
- Making a restore point before the system is clean.
- Reimaging before the SOC has collected the evidence it needs.
- Reading one ACL entry and calling it the user's access, without groups, inheritance, deny and the share layer.
- Assuming share permissions protect data from someone logged on to the server.
- Calling "hide SSID" a security control.
- Calling a backup good without a test restore.
- Letting the same AI that wrote a change also approve it.
- Installing from the first search result, or trusting a file because its name and icon look right, instead of checking the hash and the signer.
- Making a user a local admin "just to install one app".
- Reading the padlock as "this site is safe". It means "this connection is encrypted".
- Thinking private browsing hides activity from the company. It only leaves no history on the device.
- Letting the browser use its own DNS over HTTPS provider, so DNS filtering and DNS logs go blind.
- Resetting a password after an infostealer infection without revoking sessions.
- Assigning licences user by user, so leavers keep them and new joiners miss security features.

---

## 8. Interview questions

<details><summary><b>Q1. List the A+ malware-removal steps in order.</b></summary>
Investigate and verify the symptoms; quarantine the system; disable System Restore (Windows Home); remediate: update the anti-malware software, scan and remove (safe mode or a preinstallation environment), and reimage or reinstall if needed; schedule scans and run updates; enable System Restore and create a restore point (Windows Home); educate the end user.
</details>

<details><summary><b>Q2. Why quarantine before you scan?</b></summary>
While the PC is on the network, the malware can spread to shares and other hosts, steal more data, and receive commands. Isolation (EDR isolation in a company) stops that while you work.
</details>

<details><summary><b>Q3. A user has Read on the share and Modify on NTFS. What can they do over the network? And when logged on locally?</b></summary>
Over the network: read (the more restrictive applies). Locally: modify, because share permissions do not apply to local access.
</details>

<details><summary><b>Q4. An inherited deny and an explicit allow for the same right: which wins?</b></summary>
The explicit allow. Windows checks explicit entries before inherited ones. An explicit deny would beat both.
</details>

<details><summary><b>Q5. What is UAC and why should you not turn it off?</b></summary>
User Account Control asks for consent or credentials before a program gets administrator rights, even when an admin is signed in. Turning it off lets any program, including malware, run with full rights without a prompt.
</details>

<details><summary><b>Q6. Incremental vs differential backup?</b></summary>
Incremental: changes since the last backup of any type (small backups, longer restores that need the full plus every incremental). Differential: changes since the last full (bigger backups, restore needs only the full plus the latest differential).
</details>

<details><summary><b>Q7. What is the 3-2-1 backup rule, and what would you add for ransomware?</b></summary>
Three copies, on two different media types, one offsite. For ransomware, keep one copy offline or immutable and test restores regularly.
</details>

<details><summary><b>Q8. Name five SOHO router hardening steps.</b></summary>
Change default passwords, update firmware, turn off UPnP and remote management, use WPA3 or WPA2-AES, set up a guest network, remove unused port forwards. Hiding the SSID is not real security.
</details>

<details><summary><b>Q9. Why does `whoami` in an alert matter?</b></summary>
Alone, it is normal. As part of a quick run of discovery commands (`whoami`, `net user /domain`, `net group`, `nltest`) started by an Office process or an unknown binary, it is a sign of a hands-on intruder.
</details>

<details><summary><b>Q10. Standard, normal and emergency changes?</b></summary>
Standard: pre-approved, low risk, repeatable (for example a routine patch). Normal: goes through review and change board approval. Emergency: done fast to fix an urgent problem, with approval from an emergency approver and a full review afterwards.
</details>

<details><summary><b>Q11. Which Windows 11 edition cannot join a domain or use gpedit?</b></summary>
Home. It also cannot host incoming Remote Desktop and has device encryption instead of full BitLocker management.
</details>

<details><summary><b>Q12. What does the A+ objective on AI ask you to know, and how does it apply to a SOC?</b></summary>
Application integration, an appropriate-use policy, limits (bias, hallucinations, accuracy) and private vs public AI (data security, data source, privacy). In a SOC: do not paste sensitive data into a public tool, and check AI output (queries, tickets, changes) before you act on it.
</details>

<details><summary><b>Q13. A user needs a 64-bit design tool on an old 32-bit PC with integrated graphics. What do you tell them?</b></summary>
It will not install: a 64-bit app cannot run on a 32-bit OS, and the tool needs a dedicated graphics card and VRAM. Options are new hardware that meets the requirements, a virtual desktop with a GPU, or a lighter tool. Check RAM, storage, OS compatibility and any hardware token at the same time.
</details>

<details><summary><b>Q14. How do you check that an installer is genuine?</b></summary>
Get it from the vendor, the store or the company software center. Compare its SHA-256 hash with the vendor's published hash (`Get-FileHash`). Check the code signature is valid and the signer is the expected publisher (`Get-AuthenticodeSignature`). Install it without giving the user admin rights, and let application control enforce the allow list.
</details>

<details><summary><b>Q15. Name the impact considerations for a new application.</b></summary>
Device (disk, memory, drivers, services, startup entries, attack surface), network (download size times devices, new destinations, firewall rules), operation (who patches and supports it, training) and business (licence cost and terms, data the app sends out, compliance).
</details>

<details><summary><b>Q16. What is identity synchronization, and what is its security risk?</b></summary>
A tool (for Microsoft, Entra Connect Sync or Cloud Sync) copies users and groups from on-premises AD to the cloud directory, so people have one identity. A compromised on-premises account is then a compromised cloud account, the sync server holds powerful credentials and must be protected like a domain controller, and with password hash sync a disabled account can still sign in to the cloud until the next sync.
</details>

<details><summary><b>Q17. Why use group-based licensing?</b></summary>
Licences follow group membership: joiners get them, leavers lose them, and nobody is missed. Licences also turn on security features, so a user without the right licence may not be covered by Conditional Access or other protection.
</details>

<details><summary><b>Q18. Which browser extension permissions worry you most, and why?</b></summary>
Access to all sites (`<all_urls>`), especially with `cookies` (copy signed-in sessions) or `webRequest` (see every request); `nativeMessaging` (talks to a program on the PC); `debugger` (full control of pages); `proxy` (reroutes all traffic); `management` (can turn off other extensions). Also where it came from: sideloaded or updating from its own server.
</details>

<details><summary><b>Q19. Does private browsing hide activity from the company? Does the padlock mean the site is safe?</b></summary>
No to both. Private browsing only stops history and cookies being kept on the device; the proxy, the firewall, the ISP and the site still see the traffic. The padlock means the connection is encrypted and the certificate matches the name; phishing sites have valid certificates too.
</details>

<details><summary><b>Q20. Why might a company turn off the browser's own secure DNS?</b></summary>
DNS over HTTPS to a public provider bypasses the company's DNS filtering and DNS logging, which the SOC relies on to spot malicious domains. Companies either point DoH at their own resolver or switch it off by policy.
</details>

---

## 9. Checklist

- [ ] I can name the four Core 2 domains and their weights.
- [ ] I can open every tool in 2.4 and say what an attacker would hide there.
- [ ] I ran the commands in 2.5 and 4.2 on my own PC.
- [ ] I can list the ten malware-removal steps in order and say why the order matters.
- [ ] I can compute effective access by hand (groups, deny, explicit vs inherited, share vs NTFS, network vs local).
- [ ] I hardened (or listed the changes for) my own home router.
- [ ] I ran `aplus_demo.py` and did the four "break it yourself" tasks.
- [ ] I ran `app_trust.py`, did the part (d) tasks, and checked the hash and signature of one installer on my own PC with `Get-FileHash` and `Get-AuthenticodeSignature`.
- [ ] I can walk through a new joiner's cloud set-up (identity sync, licence, mail, sync client, collaboration, app consent) and the leaver steps.
- [ ] I reviewed my own browser: extensions and their permissions, saved passwords, sync profile, secure DNS and pop-up settings.
- [ ] I answered the questions without looking.

---

## 10. References

- CompTIA A+ Core 2 (220-1202, V15) page: https://www.comptia.org/certifications/a (download the exam objectives PDF from there; this lesson used document version 4.0)
- Microsoft Learn, *Order of ACEs in a DACL*: https://learn.microsoft.com/en-us/windows/win32/secauthz/order-of-aces-in-a-dacl
- Microsoft Learn, *Share and NTFS Permissions on a File Server*: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-r2-and-2008/cc754178(v=ws.10)
- Microsoft Learn, *Windows 11 requirements*: https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements
- Microsoft Learn, *Memory Limits for Windows and Windows Server Releases*: https://learn.microsoft.com/en-us/windows/win32/memory/memory-limits-for-windows-releases
- Microsoft Learn, *BitLocker* (editions, device encryption): https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/
- Microsoft Support, *Windows 10 support has ended on October 14, 2025*: https://support.microsoft.com/en-us/windows/windows-10-support-ends-on-october-14-2025-2ca8b313-1946-43d3-b55c-2b95b107f281
- MITRE ATT&CK, Discovery tactic (TA0007): https://attack.mitre.org/tactics/TA0007/
- CISA, *Home Network Security*: https://www.cisa.gov/news-events/news/home-network-security
- CompTIA A+ Core 2 V15 page (domains and weights): https://www.comptia.org/en-us/certifications/a/core-2-v15/
- Microsoft Learn, *App Control for Business*: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/appcontrol
- Microsoft Learn, *Get-AuthenticodeSignature*: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature
- Microsoft Learn, *Authentication for Microsoft Entra hybrid identity solutions* (password hash sync, pass-through, federation): https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/choose-ad-authn
- Microsoft Learn, *Assign or unassign licenses to a group in the Microsoft 365 admin center* (group-based licensing): https://learn.microsoft.com/en-us/microsoft-365/admin/manage/manage-group-licenses
- Microsoft Learn, *Redirect and move Windows known folders to OneDrive*: https://learn.microsoft.com/en-us/sharepoint/redirect-known-folders
- Microsoft Learn, *Microsoft Edge browser policy documentation* (extension, password manager, DNS over HTTPS, pop-up, proxy and sign-in policies): https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies
- Microsoft Learn, *Declare API permissions in the manifest* (Edge extensions, Manifest V3 `permissions` and `host_permissions`): https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/declare-permissions
- MITRE ATT&CK: T1176.001 Browser Extensions https://attack.mitre.org/techniques/T1176/001/ · T1539 Steal Web Session Cookie https://attack.mitre.org/techniques/T1539/ · T1555.003 Credentials from Web Browsers https://attack.mitre.org/techniques/T1555/003/ · T1553.005 Mark-of-the-Web Bypass https://attack.mitre.org/techniques/T1553/005/ · T1204.002 Malicious File https://attack.mitre.org/techniques/T1204/002/ · T1090 Proxy https://attack.mitre.org/techniques/T1090/ (names checked against Enterprise ATT&CK 20.2 data)

---

Prev: [A+ Core 1: hardware, mobile devices and printers](06-aplus-core1-hardware-mobile-and-printers.md) · Next module: [02 Networking](../02-networking/README.md) · [Module README](README.md)
