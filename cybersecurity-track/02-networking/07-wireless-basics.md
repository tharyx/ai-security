# Lesson 7: Wireless Basics

> **Module:** 02 Networking · **Week:** 4 · **Time:** ~2 hours
> **You will:** explain how Wi-Fi works, which security modes to use, and the attacks that matter for a SOC.
> **Maps to:** CompTIA Network+ N10-009 domain 2 (wireless) and domain 4 (wireless security) · Security+ SY0-701/801 (wireless security settings) · ISC2 CC (outline effective 1 Sep 2026) 4.1 wireless: Wi-Fi and Bluetooth

---

## 1. Why it matters in a SOC / cloud-security job

Wi-Fi is the way most employees reach company systems. A weak wireless setup gives an attacker a path *inside* the firewall without touching it. SOC alerts include "rogue access point detected", "deauthentication flood" and "user connected to unknown SSID". Remote employees at cafes and airports are exposed to evil twin attacks.

## 2. Understand it

![Wi-Fi security and the evil twin](../../images/cyb-02-wireless.svg)

### 2.1 Basics

| Term | Meaning |
|---|---|
| SSID | The network name |
| BSSID | The access point's MAC address |
| Access point (AP) | Device that connects wireless clients to the wired network |
| Bands | 2.4 GHz (longer range, crowded), 5 GHz (faster), 6 GHz (Wi-Fi 6E/7) |
| Standards | 802.11n = Wi-Fi 4, ac = Wi-Fi 5, ax = Wi-Fi 6/6E, be = Wi-Fi 7 |
| Channel | A slice of the band. Neighbours on the same channel interfere |
| Controller | Manages many APs centrally |

### 2.2 Security modes

| Mode | Status | Note |
|---|---|---|
| Open | Bad | No encryption (some use OWE to add it) |
| WEP | **Broken** | Cracked in minutes. Never use |
| WPA (v1, TKIP) | Obsolete | |
| WPA2-Personal (AES-CCMP, shared passphrase) | Acceptable with a long passphrase | Offline passphrase guessing is possible after capturing a handshake |
| WPA2/WPA3-Enterprise (802.1X + RADIUS) | **Best for companies** | Each user has own credentials or certificate |
| WPA3-Personal (SAE) | Better | Resists offline guessing of the passphrase |

**802.1X** has three parts: the *supplicant* (client), the *authenticator* (AP or switch), and the *authentication server* (RADIUS). **EAP** types: EAP-TLS (certificates, the strongest), PEAP (password inside a tunnel). Check that clients verify the server certificate, or an evil twin can steal credentials.

**WPS** (push-button/PIN setup) has known flaws. Turn it off.

### 2.3 Attacks to know

| Attack | What | Defence |
|---|---|---|
| **Evil twin / rogue AP** | Fake AP with a real name or an unauthorised AP on your network | WPA-Enterprise with server cert validation; rogue AP detection; wired port security |
| **Deauthentication** | Forged frames kick clients off | 802.11w (management frame protection), included in WPA3 |
| **Handshake capture and cracking** | Capture the 4-way handshake, guess the passphrase offline | Long random passphrase, WPA3-SAE, Enterprise |
| **WPS PIN attack** | Brute force the WPS PIN | Disable WPS |
| **Eavesdropping on open Wi-Fi** | Sniff unencrypted traffic | VPN, HTTPS, WPA3 or OWE |
| **Bluetooth attacks** | Bluesnarfing, pairing abuse | Turn it off when not used, patch |

Wireless intrusion detection (WIDS/WIPS) in the controller can alert on rogue APs and deauth floods. Those alerts can be sent to the SIEM.

### 2.4 Good practice

Separate SSIDs and VLANs for staff, guests and IoT. Guests get internet only. Strong passphrases or Enterprise. Hide nothing by "hiding the SSID" (it is not a security control). Keep AP firmware updated. Reduce signal reach where possible.

### 2.5 Bluetooth basics and attacks

Bluetooth is short-range radio in the same 2.4 GHz band as Wi-Fi. The ISC2 CC 2026 outline (objective 4.1, wireless) names it next to Wi-Fi. It matters to a SOC because it is a **path around your network controls**: a file sent from a laptop to a phone over Bluetooth never crosses the proxy or the firewall.

| Term | Meaning |
|---|---|
| **Classic (BR/EDR)** | Headsets, car kits, file transfer, keyboards |
| **Bluetooth Low Energy (BLE)** | Since Bluetooth 4.0. Wearables, beacons, smart locks, medical devices, sensors, phone-as-a-key. Small bursts of data, years on a coin battery |
| **Discoverable** | The device answers scans and shows its name. Needed only while pairing |
| **Pairing** | Two devices create a shared key. **Bonding** stores the key to reconnect later |
| **Range** | Often quoted as about 10 m for phones and headsets, but higher-power radios and directional antennas reach much further: do not rely on distance as a control |

**Pairing methods** (Secure Simple Pairing since Bluetooth 2.1; LE Secure Connections, based on elliptic-curve Diffie-Hellman, since 4.2):

| Method | How | Protection against an on-path attacker |
|---|---|---|
| Just Works | No user check (devices with no screen or keypad) | None |
| Numeric Comparison | Both screens show a 6-digit number; the user confirms they match | Yes |
| Passkey Entry | The user types a code shown on one device into the other | Yes |
| Out of Band | Keys exchanged over another channel such as NFC | Yes, if that channel is safe |

**Attacks to know:**

| Attack | What happens | Defence |
|---|---|---|
| **Bluejacking** | Unsolicited messages or contact cards pushed to discoverable devices. A nuisance, sometimes used for phishing | Non-discoverable mode; ignore unknown pairing requests |
| **Bluesnarfing** | Reading data (contacts, messages, files) from a device without permission, through weak or buggy implementations | Patch; non-discoverable; turn Bluetooth off when not needed |
| **Bluebugging** | Taking control of a device's functions (calls, messages, commands) through a flaw | Patch; remove old pairings |
| **Implementation bugs** | For example BlueBorne (disclosed 2017) let an attacker in range compromise unpatched devices without pairing; KNOB (2019) forced weak encryption keys during connection set-up | Patch firmware and OS; replace devices that no longer get updates |
| **On-path during pairing** | Just Works pairing can be intercepted | Prefer Numeric Comparison or Passkey; pair in a private place |
| **Relay attacks** | The signal of a phone-as-key or keyless fob is relayed so a car or door "thinks" the key is near | Proximity checks with distance bounding; motion-sleep fobs; PIN to start |
| **Tracking** | BLE advertisements and lost-item trackers reveal where a person or device goes | Address randomisation; unknown-tracker alerts on phones |

**Controls in a company:** turn Bluetooth off or restrict it by policy on managed endpoints (for Windows, the Bluetooth area of the Policy CSP can be pushed through Intune or another MDM: `AllowDiscoverableMode` = 0, a `ServicesAllowedList` that leaves out the OBEX file-transfer services so files cannot be sent, and `SetMinimumEncryptionKeySize` against KNOB-style weak keys); patch firmware; keep BLE devices (locks, sensors, medical devices) in the asset inventory with an owner and an update path; and, where the data is sensitive, let DLP or endpoint controls block Bluetooth file transfer. NIST SP 800-121 Rev. 2 (*Guide to Bluetooth Security*, updated January 2022) has checklists.

## 3. From DBA to security

| You know | Security use |
|---|---|
| Database access only from known hosts | Only managed, authenticated devices should reach the production network, wired or wireless |
| Shared `SYS` password vs named DBA accounts | Shared Wi-Fi passphrase vs individual 802.1X accounts: accountability |
| DBA connecting from home over VPN | Remote workers on untrusted Wi-Fi must use VPN |

## 4. Hands-on

1. On Windows: `netsh wlan show interfaces` (shows your security mode and band) and `netsh wlan show networks mode=bssid` (nearby APs).
2. Check your **home router**: WPA2/WPA3, long passphrase, WPS off, firmware updated, guest network for visitors.
3. **Optional, read-only:** use a Wi-Fi scanner app to see channels and security of networks around you. **Do not capture or attack networks you do not own.**
4. Lab: there is no code lab for wireless. Use the firewall analyzer from [Lesson 6](06-firewalls-nat-vpn-proxies-ids-ips.md#4-hands-on) to think about what guest-network traffic would look like.

## 5. Practice platforms

- **TryHackMe:** search for "Wi-Fi" or "Aircrack" rooms (pentest-focused; do these later in module 09).
- **HTB Academy:** search "Wi-Fi" or wireless attack modules, in the pentest paths (check the catalogue).
- For defence: vendor docs for your controller (Cisco, Aruba, Ubiquiti) on rogue AP detection.

## 6. Three realistic scenarios

1. **Evil twin at a conference.** Several staff report a certificate warning on Wi-Fi sign-in. *Investigate:* two APs with the same SSID and different BSSIDs, an unknown vendor MAC. *Do:* reset passwords of those who entered credentials, block the BSSID, enforce certificate validation by policy.
2. **Rogue AP under a desk.** The NAC alert shows an unmanaged AP on a wired port. *Do:* disable the port, locate and remove the device, add 802.1X on wired ports.
3. **Deauth flood in the office.** Users drop off Wi-Fi at the same time. *Investigate:* WIDS logs and management frames. *Do:* enable protected management frames, find the source with a wireless survey, involve security and facilities.

## 7. Common mistakes

- Thinking a hidden SSID or MAC filtering is real security.
- Using a shared passphrase for years, and after staff leave.
- Letting guests share the staff VLAN.
- Not validating the RADIUS server certificate on clients.
- Forgetting IoT and printers on Wi-Fi.

## 8. Interview questions

<details><summary><b>Q1. WPA2 vs WPA3?</b></summary>
WPA3 uses SAE for the personal mode, which resists offline passphrase guessing, and requires protected management frames. WPA2 with a weak passphrase can be cracked offline after a handshake capture.
</details>

<details><summary><b>Q2. What is 802.1X?</b></summary>
A port-based network access control standard. A client authenticates (usually through RADIUS and EAP) before it gets network access.
</details>

<details><summary><b>Q3. What is an evil twin?</b></summary>
A rogue access point that copies a real SSID to lure users and capture traffic or credentials.
</details>

<details><summary><b>Q4. Why is WEP unsafe?</b></summary>
Its design (weak IV and RC4 use) allows key recovery in minutes.
</details>

<details><summary><b>Q5. Does hiding the SSID secure a network?</b></summary>
No. The name is still visible in management frames. It adds inconvenience only.
</details>

<details><summary><b>Q6. What is a deauthentication attack?</b></summary>
Forged management frames that disconnect clients. Used for denial of service and to force a handshake. 802.11w protects against it.
</details>

<details><summary><b>Q7. Why use WPA-Enterprise in a company?</b></summary>
Each user has own credentials or certificate, access can be revoked per person, and logs show who connected. A shared passphrase cannot do this.
</details>

<details><summary><b>Q8. What should you do on public Wi-Fi?</b></summary>
Use a VPN, only HTTPS sites, no sensitive work on open networks, and turn off auto-connect.
</details>

<details><summary><b>Q9. Scenario: a rogue AP is found in the office. Steps?</b></summary>
Locate the wired port (switch MAC table), disable the port, remove the device, review traffic from it, check for compromised devices that joined, and add 802.1X and rogue AP detection.
</details>

<details><summary><b>Q10. Which wireless band is better for range and which for speed?</b></summary>
2.4 GHz has longer range and passes walls better. 5 GHz and 6 GHz are faster with less interference but shorter range.
</details>

<details><summary><b>Q11. Bluejacking vs bluesnarfing vs bluebugging?</b></summary>
Bluejacking pushes unsolicited messages to a discoverable device (annoying, sometimes phishing). Bluesnarfing steals data from the device. Bluebugging takes control of its functions. The last two exploit weak or unpatched implementations. Defences: patch, stay non-discoverable, refuse unknown pairing requests, turn Bluetooth off when not needed.
</details>

<details><summary><b>Q12. Why is "Just Works" Bluetooth pairing weaker than Numeric Comparison?</b></summary>
Just Works has no user check, so an attacker in range during pairing can sit in the middle. Numeric Comparison (and Passkey Entry) make the user confirm a code that the attacker cannot match. Devices without a screen or keypad often only support Just Works, so pair them in a private place and treat them as less trusted.
</details>

<details><summary><b>Q13. Why should a SOC care about Bluetooth on company laptops?</b></summary>
It is a data path that bypasses the proxy, firewall and network DLP, and unpatched Bluetooth stacks have allowed attacks without pairing. Restrict it by endpoint policy, log or block file transfer where data is sensitive, and keep the firmware patched.
</details>

## 9. Checklist

- [ ] I can list the Wi-Fi security modes from worst to best.
- [ ] I can explain 802.1X, EAP and RADIUS.
- [ ] I checked my home router settings.
- [ ] I can explain Classic vs BLE, the four pairing methods, and three Bluetooth attacks with defences.
- [ ] I answered the questions without looking.

## 10. References

- NSA/CISA guidance on securing wireless devices in public settings, and the public *Wi-Fi networking and security* notes in the course library
- Wi-Fi Alliance WPA3 specification overview: https://www.wi-fi.org
- NIST SP 800-121 Rev. 2 (Update 1, January 2022), *Guide to Bluetooth Security*: https://csrc.nist.gov/pubs/sp/800/121/r2/upd1/final
- Microsoft Learn, Bluetooth Policy CSP: https://learn.microsoft.com/windows/client-management/mdm/policy-csp-bluetooth
- CompTIA Network+ objectives: https://www.comptia.org/certifications/network
- Next: [Cloud networking](08-cloud-networking.md)
