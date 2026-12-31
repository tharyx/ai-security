# 03 · Cryptography and PKI

> **Module:** 03 Security Foundations · **Week:** 6 · **Time:** ~8 hours
> **You will:** explain hashing, encryption, signatures, certificates and TLS, and prove with a lab why plain, unsalted MD5 and salted PBKDF2 passwords behave very differently. You will also judge key escrow, wildcard vs SAN certificates, pinning and obfuscation, and measure the blast radius of a leaked wildcard key. Finally you will design a two-tier AD CS PKI, explain why an expired root CRL breaks everything, find ESC1 to ESC4 and ESC6 template and CA misconfigurations, and hunt for certificate abuse in Windows events.
> **Certification:** Security+ SY0-701/801 domain 1 (cryptographic solutions) and domain 3 · ISC2 CC domains 1 and 4

---

## 1. Why it matters in a SOC / cloud-security job

- Data breaches become much worse when passwords were stored badly. Weak hashing turns a stolen table into stolen passwords within hours.
- Cloud security is full of crypto choices: KMS keys, customer-managed keys, TLS versions, certificate expiry.
- A certificate that expires on a Sunday can take a service down. This is an availability failure caused by key management.
- In an alert, "SSL/TLS version 1.0 in use" or "self-signed certificate" needs a decision from you.

---

## 2. Understand it

### 2.1 Three tools, three jobs

| Tool | Reversible? | Key? | Used for | Examples |
|---|---|---|---|---|
| **Hashing** | No (one-way) | No | Integrity, password storage, fingerprints | SHA-256, SHA-3, bcrypt/Argon2 (password hashes) |
| **Symmetric encryption** | Yes | One shared key | Fast bulk data encryption | AES-128/256 (GCM mode) |
| **Asymmetric encryption** | Yes | Key pair: public + private | Key exchange, signatures, identity | RSA, ECDSA, Ed25519, ECDH |

Remember: **encryption = secrecy (confidentiality). Hashing = fingerprint (integrity). Signature = origin + integrity (non-repudiation).**

Old and broken for security use: MD5, SHA-1, DES, RC4. Do not use them for new designs.

### 2.2 Hashing and password storage

A good hash is deterministic, fast to compute, impossible to reverse in practice, and tiny changes in input give a totally different output. For *file integrity*, fast is good. For *passwords*, fast is bad, because attackers can try billions of guesses.

| Technique | What it adds |
|---|---|
| **Salt** | A random value per password, stored next to the hash. Same password gives a different hash for each user. Kills precomputed tables (rainbow tables) and hides duplicates. |
| **Slow / stretched hashing** | Many iterations or memory-hard steps. Makes each guess costly. Use Argon2id, bcrypt, scrypt, or PBKDF2 with a high iteration count. |
| **Pepper** | A secret value kept outside the database (e.g. in an HSM or KMS) and mixed into the hash. |
| **HMAC** | A hash with a secret key. Proves a message was made by someone holding the key. |

### 2.3 Symmetric vs asymmetric

- **Symmetric** is fast but both sides need the same secret key. How do you share it safely? That is the key distribution problem.
- **Asymmetric** solves sharing: anyone can use your public key to encrypt to you, and only your private key decrypts. But it is slow.
- **Real systems use both** (hybrid encryption). Asymmetric crypto agrees on a session key; symmetric crypto encrypts the data. That is TLS.

### 2.4 Digital signatures

The sender hashes the message, then signs the hash with their **private** key. Anyone can verify with the **public** key. This gives integrity, authenticity and non-repudiation. Used for code signing, signed emails, certificates and software updates.

### 2.5 Certificates and PKI

A **certificate** (X.509) ties a public key to a name (a domain or person), and it is signed by a **certificate authority (CA)**.

![TLS in one picture](../../images/cyb-03-tls-handshake.svg)

| Part of PKI | Role |
|---|---|
| Root CA | The trust anchor, stored in your OS/browser trust store. Kept offline. |
| Intermediate CA | Signs end certificates. Limits damage if compromised. |
| End-entity certificate | The website or user certificate |
| CSR | Certificate signing request. You send your public key and name to the CA. |
| CRL / OCSP | Ways to check if a certificate was revoked |
| Chain of trust | End cert is signed by an intermediate, which is signed by a root you trust |

A browser checks: the chain leads to a trusted root, the name matches, the dates are valid, and it is not revoked. **Self-signed** certificates have no CA behind them, so clients do not trust them by default.

### 2.6 TLS in practice

- Use **TLS 1.2 or 1.3**. Turn off SSL 2/3 and TLS 1.0/1.1.
- TLS 1.3 removes old weak options and gives forward secrecy by default. **Forward secrecy** means stealing the server's key later does not reveal old recorded traffic.
- **HSTS** tells browsers to always use HTTPS. **mTLS** (mutual TLS) means the client also presents a certificate (common between services).

### 2.7 Key management

Most real crypto failures are key failures, not algorithm failures.

- Generate keys with a good random source. Never hard-code keys in code or git.
- Store in a KMS / HSM / key vault. Limit who can use them. Log every use.
- Rotate on a schedule and after any suspicion. Plan for expiry and revocation.
- Separate keys by purpose and environment.
- Keep key backups protected and tested. Losing a key can mean losing the data (an availability problem).

> **From DBA to security**
> - **TDE (Transparent Data Encryption)** with the Oracle **wallet** is key management. The wallet is the key store. Lose it and the tablespaces are unreadable. Compare it to a cloud KMS.
> - Oracle password verifiers use salted hashing. You already know the user table must never hold passwords in clear text.
> - `DBMS_CRYPTO` and `DBMS_OBFUSCATION_TOOLKIT` (old) are exactly the "do not roll your own" lesson.
> - **Network encryption** for SQL*Net (native encryption or TLS with a wallet) is TLS for databases.
> - **Backup encryption** in RMAN needs the key to restore: key management in the DR plan.

### 2.8 Key escrow and key recovery agents

**Key escrow** means a copy of a key (or what is needed to rebuild it) is held by a trusted third party or a protected internal store, so that data can still be decrypted when the normal key holder cannot do it: the user left, the laptop TPM failed, or a court order needs access. **Key recovery** is the process of getting that copy back out.

| Example | Where the escrowed copy lives | Who can recover it |
|---|---|---|
| BitLocker recovery key | Entra ID or Active Directory (on the device object) | Admins with the right role, and often the device owner in a self-service portal |
| AD CS key archival | The CA database, encrypted to one or more **key recovery agent (KRA)** certificates | A CA manager retrieves the encrypted blob, a KRA decrypts it. Two roles, so one person cannot do it alone |
| Cloud KMS backup / HSM key export | A wrapped key backup in another vault or HSM | Key administrators, usually with quorum approval |
| Password manager admin recovery | An organisation recovery key | Named recovery admins |

Rules that keep escrow from becoming a back door:

- **Escrow encryption keys, never signing keys.** If someone else holds a copy of your signing key, a signature no longer proves that *you* signed: you lose non-repudiation. AD CS only allows archival for certificate templates whose purpose includes encryption, for this reason.
- **Split the roles** (separation of duties, sometimes **M-of-N** quorum): the person who pulls the archived key is not the person who can decrypt it.
- **Protect and audit the recovery agents.** A KRA private key can open every archived key. Keep it offline or in an HSM, issue KRA certificates only with manager approval (not autoenrollment), and log every recovery.
- **Test recovery** like a backup restore. An escrow nobody has ever recovered from is a guess.

**What the SOC sees:** a key recovery is a rare, high-value event, so it deserves an alert, not just a log line.

- AD CS logs a security audit event when an archived key is retrieved (event **4883**, "Certificate Services retrieved an archived key", when Certification Services auditing is on).
- Entra ID records reading a BitLocker recovery key in the audit log (operation name **"Read BitLocker key"**, KeyManagement category). Microsoft's own security-operations guidance calls user key retrieval uncommon and worth investigating. A sketch for Sentinel: `AuditLogs | where OperationName == "Read BitLocker key"` then look at who read it, for which device, and whether that person owns the device or works on its ticket.
- An attacker with admin rights in Entra ID or AD can read escrowed BitLocker keys and unlock stolen disks, so a burst of key reads by one account is an incident lead.

### 2.9 Single-name, SAN and wildcard certificates; DV, OV and EV

A certificate lists the DNS names it is valid for in the **subjectAltName (SAN)** extension. Modern clients look only there: RFC 9525 (which replaced RFC 6125 in 2023) says the Common Name must not be used to identify a service.

| Type | Names in the SAN | Good for | Risk |
|---|---|---|---|
| **Single-name** | `login.shop.example` | One service with its own key | Many certificates to manage (automate with ACME) |
| **SAN / multi-name** | `shop.example`, `www.shop.example` | A few names served by one system | Anyone reading the cert sees every name on it; all names share one key |
| **Wildcard** | `*.shop.example` | Many subdomains, fast to roll out | One key impersonates **every** first-level subdomain |

How a wildcard matches (RFC 9525):

- The `*` must be the **whole left-most label**. `*.shop.example` is valid; `f*.shop.example` and `www.*.example` are not, and clients ignore them.
- It matches **exactly one label**: `www.shop.example` yes, `shop.example` (the apex) no, `api.eu.shop.example` (two levels) no.

**Why a leaked wildcard key is worse:** the private key for `*.shop.example` is usually copied to many servers (web, blog, dev, a load balancer, a vendor's CDN). The weakest of those servers decides its safety. An attacker who steals it from the dev box can run a fake `login.shop.example` or `pay.shop.example` that browsers fully trust, for example behind a DNS hijack or an evil-twin Wi-Fi. Prefer single-name certificates per service for anything sensitive, keep wildcards for low-risk estates, and track where every copy of the key lives.

**Validation levels** (CA/Browser Forum): what the CA checked before issuing.

| Level | The CA checked | Typical use |
|---|---|---|
| **DV** (domain validated) | Only that the applicant controls the domain (DNS record, HTTP file or email to the domain) | Most websites; what ACME CAs issue automatically |
| **OV** (organisation validated) | Domain control **plus** that the organisation exists | Corporate sites and APIs |
| **EV** (extended validation) | The strictest identity checks on the organisation | Some banks and large brands; the EV Guidelines do not allow wildcard names (only a narrow `.onion` exception) |

Encryption strength is the same for DV, OV and EV. Only the identity checking differs, and modern browsers no longer show a special EV indicator in the address bar, so do not treat "it has a padlock" as "this is the real company". Public TLS certificate lifetimes are also shrinking under CA/B Forum ballot SC-081 (maximum 200 days from 15 March 2026, then 100 days in 2027 and 47 days in 2029, per the CA/B Forum schedule; verify the current dates), which makes manual handling of wildcards copied to many servers harder every year.

**What the SOC watches:**

- **Certificate Transparency (CT) logs**: every public certificate is logged. Monitor them for certificates issued for your domains that you did not request (a misissued or phishing certificate, or a team buying its own wildcard).
- **CAA DNS records** limit which CAs may issue for your domain.
- TLS metadata in proxy, firewall or Zeek logs (server name, certificate subject, issuer, fingerprint): the same wildcard fingerprint on an IP you do not own is a strong sign of a leaked key.
- After a key leak: revoke, reissue with a **new key** (renewing with the same key changes nothing), redeploy everywhere the old key lived, and search the logs for the old fingerprint.

### 2.10 Certificate pinning

**Pinning** means a client accepts only a specific key (or a small set of keys) for a host, not any certificate that chains to a trusted root. The usual form pins the SHA-256 hash of the certificate's public key (the SPKI), with at least one backup pin.

| Pin to | Strength | Breaks when |
|---|---|---|
| Leaf public key | Strictest | The server key is rotated without a client update |
| Intermediate / issuing CA key | Middle | You change CA |
| Root CA key (private CA) | Most rotation-tolerant | You change PKI |

- **Why use it:** a mobile or desktop app that talks only to its own back end can refuse a man-in-the-middle even if an attacker (or malware) installs a rogue root certificate on the device (ATT&CK T1553.004, Install Root Certificate).
- **Why not to over-use it:** a wrong or stale pin is a self-inflicted outage for every user. Browsers removed HTTP Public Key Pinning (HPKP) for that reason. Web apps should rely on normal validation plus Certificate Transparency and CAA. OWASP's advice: if you do not control both client and server, do not pin.
- **SOC angle:** pinned apps break behind a TLS-inspection proxy, so they end up on the inspection bypass list. Keep that list short and reviewed, because malware also pins (or uses its own certificates) to stay out of inspection. An app that suddenly fails only on the corporate network is often a pinning plus inspection clash, not an outage.

### 2.11 Obfuscation next to cryptography: steganography, tokenisation, masking

Exam objectives list **obfuscation** with the crypto tools because it also hides data, but it is not encryption and gives weaker or different guarantees.

| Technique | What it does | Reversible? | SOC angle |
|---|---|---|---|
| **Steganography** | Hides data *inside* another file (image pixels, audio, unused fields) so nobody suspects it is there | Yes, if you know the method | Exfiltration or command-and-control hidden in images (ATT&CK T1027.003, Steganography). Hints: image uploads far larger than normal, images sent to odd destinations, a process that reads images and then opens network connections |
| **Tokenisation** | Replaces a value with a random token; the mapping lives in a protected vault | Only through the vault | Payment card and ID data. Audit who calls the detokenise API |
| **Data masking** | Shows part of a value (`XXXX-XXXX-XXXX-1234`) or swaps in realistic fake data for test copies | Static masking is not; display masking hides only the view | Test databases built from production with weak masking are a common leak |
| **Encoding** (Base64, URL, hex) | Changes the format only | Yes, by anyone | Not protection at all. Attackers use it to hide commands (`powershell -enc`) |

The full comparison of tokenisation, masking, obfuscation and pseudonymisation, with the GDPR angle, is in [17.03 §2.10 Tokenisation, masking, obfuscation and pseudonymisation](../17-security-program-and-policy/03-assets-classification-and-dlp.md#210-tokenisation-masking-obfuscation-and-pseudonymisation). Do not re-learn it here; just remember which one is reversible and by whom.

### 2.12 Two-tier PKI with AD CS: offline root, online issuing CAs

Most Windows estates run their own internal PKI on **Active Directory Certificate Services (AD CS)**, a Windows Server role. It issues the certificates behind Wi-Fi and VPN (802.1X), smart-card logon, internal TLS, S/MIME and code signing. Microsoft's own guidance says the most common design has **two tiers**: a root CA at the top that stays offline, and subordinate **issuing CAs** underneath that do the daily work. Deeper than three tiers is not recommended except in complex or highly secure estates.

```text
Tier 1   Example Root CA           standalone CA, not domain-joined, powered OFF
            |  signs only CA certificates and its own CRL, a few times a year
Tier 2   Example Issuing CA 1      Example Issuing CA 2      enterprise subordinate CAs, online
            |  issue user, computer and server certificates from templates (autoenrolment)
Leaves   laptops, users, web servers, Wi-Fi / VPN clients
Publish  http://pki.corp.example/pki/   CRLs and CA certificates (CDP and AIA), plain HTTP
```

| Design decision | What to do | Why |
|---|---|---|
| Root CA type | **Standalone** CA, not joined to the domain, kept powered off | An enterprise CA needs AD and cannot be offline. The root key signs everything below it: if it leaks, every certificate in the PKI is suspect. Offline means no network path to it |
| Issuing CA type | **Enterprise subordinate** CAs | They read templates and enrolment rights from AD, support autoenrolment and publish to AD |
| Redundancy | Two issuing CAs (for example one per site), and the HTTP publication point on two web servers behind one name | Clients trust both issuing CAs through the same root. The root needs no high availability: it is off anyway. Its **key backup** is its disaster recovery |
| CA key protection | A **hardware security module (HSM)** for CA keys where the budget allows; keys non-exportable; key ceremonies with two people present | A key in software on a disk can be copied by anyone who gets admin on the server or its backup |
| CA backup | Back up the CA database and key to encrypted media kept apart from the server, and test a restore | A lost issuing CA key means re-issuing everything; a stolen backup means an attacker can forge certificates |
| Role separation | Separate CA administrator, certificate manager (approves requests), auditor and backup operator roles; AD CS can enforce role separation | One person should not be able to change the CA, approve a request and clear the audit log |
| Build | Server Core; set the computer name and domain before installing (they cannot change after a CA is installed) | Smaller attack surface; renaming later breaks the CA |

**Moving files to and from the offline root.** The root never joins the network, so requests and results travel on **removable media** (physical or a virtual disk), as in Microsoft's two-tier test lab guide:

1. Installing the issuing CA writes a **certificate request** (`.req`) file. Copy it to the media.
2. On the root: `certreq -submit` the request. A standalone CA leaves it **pending**; the root administrator checks it and issues it, then `certreq -retrieve <RequestId>` writes the issuing CA certificate (`.crt`) to the media.
3. Copy the root certificate and the root **CRL** to the same media. Power the root off.
4. On the network: install the issuing CA certificate (`certutil -installcert`), publish the root certificate to AD (`certutil -dspublish -f <root>.crt RootCA`), and copy the root certificate and CRL to the HTTP publication point.
5. Write it down: who was present, which media, the file hashes. Use dedicated media that is scanned and wiped, never a personal USB stick.

**CDP and AIA: where clients fetch revocation data and CA certificates.** Every certificate a CA issues carries two URLs it was configured with at that moment: the **CRL distribution point (CDP)** and **Authority Information Access (AIA)**, where the issuer's certificate can be downloaded. So configure them **before** the root signs the first issuing CA certificate. A standalone root points at itself by default, and once it is offline every revocation check fails or times out. Microsoft's PKI guidance prefers plain **HTTP on port 80** as the main location: every client can fetch it, the CRL is signed so it does not need TLS, and putting HTTPS in front creates a circular dependency (checking the web server's certificate needs the CRL you are trying to fetch). LDAP works only for domain clients, so if you use it, keep HTTP as well. An example for the root, adapted from Microsoft's test lab guide (the number before each URL is a flag set: `1` publishes the file to that path, `2` writes the URL into issued certificates):

```text
certutil -setreg CA\CRLPublicationURLs "1:C:\Windows\system32\CertSrv\CertEnroll\%3%8.crl\n2:http://pki.corp.example/pki/%3%8.crl"
certutil -setreg CA\CACertPublicationURLs "2:http://pki.corp.example/pki/%1_%3%4.crt"
certutil -setreg CA\CRLPeriodUnits 26
certutil -setreg CA\CRLPeriod "Weeks"
certutil -setreg CA\CRLOverlapPeriodUnits 12
certutil -setreg CA\CRLOverlapPeriod "Hours"
certutil -setreg CA\AuditFilter 127
certutil -crl
```

**CRL validity, overlap and the classic outage.** A CRL has a *this update* and a *next update* date. After *next update* a client treats it as unusable. The **root's** CRL is the one that says whether each **issuing CA's certificate** is revoked, so when the root CRL expires, every certificate from every issuing CA fails revocation checking at the same moment: VPN, Wi-Fi, smart-card logon and any TLS client that checks revocation stop working. The issuing CA service itself can fail to start when it cannot find a valid CRL for its parent (Microsoft's test lab guide warns about this, and a 2026 Microsoft PKI blog shows the `CRYPT_E_REVOCATION_OFFLINE` error from a lab where exactly that happened).

| Setting | Offline root | Online issuing CA |
|---|---|---|
| Base CRL lifetime | Long: Microsoft's examples use 26 weeks (test lab guide) to about one year (Learn training module) | Short: about one week to one month |
| Delta CRLs | Off (nothing to publish between visits) | Optional; useful only with frequent revocations, and some non-Windows clients ignore them |
| Overlap | `CRLOverlapPeriod` lets clients fetch the new CRL before the old one is unusable (default 10% of the lifetime). For an offline root the real overlap is human: **republish weeks before *next update***, with a calendar entry and an owner | Automatic: the CA republishes on schedule |
| Monitor | Read *next update* from the published CRL (`certutil -dump <file>.crl`), alert at 30 days, and check `PKIView.msc` | CA events for failed CRL publishing (65, 74) and the security audit event 4872 (CRL published) |

These numbers are Microsoft's examples, not rules. Pick yours from how fast you must be able to revoke.

> **Check the work (yours, a vendor's or an AI's).** "The PKI is healthy" is a claim. The proof is: `certutil -verify -urlfetch <leaf>.cer` run on a normal client, showing every CDP and AIA URL fetched successfully; the *next update* date of the root CRL and who owns the republish; a test restore of the CA backup; and the list of people who hold CA roles. If someone pastes a CDP that ends in the root's own host name, or an `https://` CDP, ask why.

> **From DBA to security.** The offline root key is like the TDE master key in an offline wallet backup: rarely touched, and if it is lost or stolen, the whole estate is affected. The root CRL is like a password file that every standby needs at startup: one stale file, and everything below it fails at once.

### 2.13 AD CS attacks: certificate template misconfigurations (ESC1 to ESC8)

A certificate with an authentication EKU (Client Authentication, Smart Card Logon, PKINIT) **is a logon credential**. Windows accepts it for Kerberos (PKINIT) and TLS client authentication. It stays valid for its whole lifetime (often a year), a password reset does not touch it, and no MFA prompt is involved. ATT&CK files this under **T1649 Steal or Forge Authentication Certificates** (Credential Access).

The standard names for AD CS misconfigurations come from the research paper **"Certified Pre-Owned: Abusing Active Directory Certificate Services"** (SpecterOps, June 2021). It numbered eight escalation paths, ESC1 to ESC8:

| ESC | Misconfiguration (our words) | Where it lives | What an attacker gets | Fix |
|---|---|---|---|---|
| ESC1 | Low-privileged users can enrol; the requester **supplies the subject/SAN**; the EKU allows authentication (or there is no EKU); no manager approval and no authorised signature | Template | A certificate for **any** user, such as a domain admin, then a Kerberos ticket as that user | Turn off *Supply in the request* on authentication templates (build the subject from AD); or remove low-privileged enrolment, or require manager approval |
| ESC2 | Low-privileged users can enrol for an **Any Purpose** or **no-EKU** certificate, unchecked | Template | A certificate valid for anything; with no EKU it can even act like a subordinate CA certificate in some uses | Remove Any Purpose / no-EKU templates, or restrict enrolment and add approval |
| ESC3 | Low-privileged users can get an **enrollment agent** (Certificate Request Agent) certificate, unchecked | Template (plus CA agent restrictions) | They can request certificates **on behalf of** other users | Restrict who can enrol for agent templates; use enrollment agent restrictions on the CA |
| ESC4 | A low-privileged group can **edit the template** (write rights, Write DACL, Full Control, or is the owner) | Template ACL | They change it into ESC1, use it, change it back | Only PKI admins may write; fix owners; review template ACLs |
| ESC5 | Weak permissions on other PKI objects in AD (CA computer object, Public Key Services containers such as NTAuthCertificates) | AD objects | Control over the PKI itself | Treat these objects as Tier 0; review ACLs |
| ESC6 | The CA flag **`EDITF_ATTRIBUTESUBJECTALTNAME2`** is on | CA setting | Any request, on any template, may carry its own SAN | `certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2`, then restart the CA service |
| ESC7 | Low-privileged users hold **ManageCA** or **ManageCertificates** on the CA | CA ACL | ManageCA can switch on ESC6; ManageCertificates can approve pending requests and bypass manager approval | Remove those rights from everyone but the named PKI roles |
| ESC8 | **NTLM relay** to the HTTP enrolment endpoints (Web Enrollment, Certificate Enrollment Service) | CA web role | A coerced machine (even a domain controller) authenticates to the web endpoint and the attacker receives its certificate | Remove web enrolment if unused; otherwise require HTTPS with Extended Protection for Authentication and turn off NTLM there |

**Later numbers.** Research after 2021 kept counting: the wiki of the open-source tool Certipy describes ESC9 to ESC17 (as read in December 2026), for example ESC11 (NTLM relay to the CA's RPC enrolment interface when encryption is not enforced), ESC13 (an issuance policy linked to a privileged group) and ESC15 (arbitrary application policies in schema version 1 templates, CVE-2024-49019). Microsoft Defender for Identity has posture assessments for ESC11 and ESC15 too. Treat any number above ESC8 as "check the current source": names and scope have changed between write-ups.

**Microsoft Defender for Identity checks many of these for you.** Its certificate security posture assessments (shown in Secure Score recommended actions) cover ESC1, ESC2, ESC3, ESC4 (template owner and template ACL), ESC6, ESC7, ESC8, ESC11 and ESC15. The CA-side ones (ESC6, ESC7, ESC8, ESC11, ESC15) only work if the Defender for Identity sensor is installed on the AD CS server. For the learner's job: if your tenant has Defender for Identity but no sensor on the CAs, half of the AD CS checks are silently missing.

**Why templates go wrong.** A web server team needed TLS certificates with their own names, so someone ticked *Supply in the request*, kept the *Client Authentication* EKU from the template they duplicated, and left *Domain Users* with Enroll. Each choice looked harmless. Together they are ESC1. The `WebServer` and `VPNUser-Legacy` templates in the lab show both sides: supplying the subject is normal for a TLS template with only Server Authentication and a small enrolment group, and dangerous on an authentication template that every user can request.

### 2.14 What the SOC sees, hunting ideas and hardening

**Turn the logging on first.** AD CS audit events need **two** switches on each CA: the *Audit Certification Services* subcategory in the advanced audit policy (Object Access), and the CA's own audit filter (`certutil -setreg CA\AuditFilter 127`, then restart the service). With only one of them, the request and issue events do not appear. Forward the CA security logs to Sentinel like a domain controller's: a CA is Tier 0.

| Event (Security log on the CA) | Meaning | Why the SOC cares |
|---|---|---|
| **4886** | Certificate Services received a certificate request (request ID, requester, attributes) | Baseline of who asks for what |
| **4887** | Approved a request and issued a certificate (adds disposition, subject key identifier, subject) | The key event: who got which certificate from which template |
| **4888** | Denied a request | Probing: a user trying templates they may not use |
| 4889 | Set a request to pending (manager approval) | Expected for approval templates; a sudden burst is odd |
| 4898 | Loaded a template | A template appearing on a CA that should not have it |
| **4899** | A template was updated (old and new template content) | ESC4 in action: a template turned vulnerable |
| **4900** | Template security was updated (old and new security descriptor) | ESC4: enrolment or write rights widened |
| 4882 | CA security permissions changed | ESC7 (Microsoft rates it high) |
| 4885 | The CA audit filter changed | Someone switching auditing off before acting (high) |
| 4890 | Certificate manager settings changed | Changes to who may approve or enrol on behalf of others (high) |
| 4896 | Rows deleted from the CA database | Covering tracks after issuing certificates (high) |
| 4657 on the `EditFlags` registry value | Registry auditing on the CA policy key; if *new value* AND 262144 is non-zero, `EDITF_ATTRIBUTESUBJECTALTNAME2` was just turned on | ESC6 |

On the **domain controllers**: event **4768** (TGT requested) fills its certificate fields (*CertIssuerName*, *CertSerialNumber*, *CertThumbprint*) when a certificate was used, with a PKINIT pre-authentication type (15 or 16 in Microsoft's table). The **Kdcsvc** events 39, 40 and 41 in the System log report certificates that cannot be strongly mapped or whose SID does not match (see hardening below). 4899 and 4900 are written by the CA when it loads the changed template, so they tell you *what* changed; *who* changed it is in event 5136 on a domain controller, if directory-service-change auditing and a SACL on the Certificate Templates container are in place.

**A limit to know.** 4886 and 4887 show the requester, the attributes and the subject, but a SAN placed **inside the certificate request** (the usual ESC1 path) has no field of its own. It shows up in *Attributes* (`SAN:upn=...`) only when the client sent it as a request attribute, which is how ESC6 works and how some attack tools send it. Public vendor detections search *Attributes* for `SAN:` and `upn=`; that catches some attacks, not all. When an alert fires, take the request ID to the CA database (`certutil -view -restrict "RequestID=<id>"`, or the *Issued Certificates* view) and read the SAN of the certificate that was actually issued.

**Hunting sketches for Sentinel** (`SecurityEvent` table; the AD CS fields sit in the `EventData` XML, so check the names on one real event first with `| take 1 | project EventData`):

```kql
// 1. Issued certificates that carry a requested SAN, or whose subject does not look like the requester
SecurityEvent
| where EventID == 4887
| extend RequestId  = extract(@'<Data Name="RequestId">([^<]*)<', 1, EventData),
         Requester  = extract(@'<Data Name="Requester">([^<]*)<', 1, EventData),
         Attributes = extract(@'<Data Name="Attributes">([^<]*)<', 1, EventData),
         Subject    = extract(@'<Data Name="Subject">([^<]*)<', 1, EventData)
| extend Template = extract(@'(?i)CertificateTemplate:([^\r\n]+)', 1, Attributes),
         SanUpn   = extract(@'(?i)upn=([^&\r\n]+)', 1, Attributes),
         ReqUser  = tostring(split(Requester, @"\")[1])
| where isnotempty(SanUpn) or (isnotempty(ReqUser) and Subject !has ReqUser)
| project TimeGenerated, Computer, RequestId, Requester, Template, Subject, SanUpn
```

```kql
// 2. Certificate-based Kerberos logons by privileged accounts (feed the list from a watchlist)
let Privileged = dynamic(["admin.alice", "Administrator"]);
SecurityEvent
| where EventID == 4768
| extend CertThumbprint = extract(@'<Data Name="CertThumbprint">([^<]*)<', 1, EventData),
         PreAuthType    = extract(@'<Data Name="PreAuthType">([^<]*)<', 1, EventData)
| where isnotempty(CertThumbprint) and TargetUserName in~ (Privileged)
| project TimeGenerated, Computer, TargetUserName, IpAddress, PreAuthType, CertThumbprint
```

```kql
// 3. Template and CA tampering: rare events, alert on each one
SecurityEvent
| where EventID in (4899, 4900, 4882, 4885, 4890, 4896)
| project TimeGenerated, Computer, EventID, Activity, SubjectUserName
```

Join hunt 1 to hunt 2 on the user: "a low-privileged requester got a certificate whose SAN names an admin, and that admin then logged on with a certificate from an unusual host" is the ESC1 story end to end. Hunt 1 is noisy for computer certificates (`CORP\WS01$` against `CN=ws01.corp.example`): tune it per template. These are sketches; test them on your own data before they become rules.

**Hardening.**

- On every template with an authentication EKU: turn off *Supply in the request* (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` in the template's name flags) and build the subject from AD. Where a template must let the requester name the subject (TLS), keep only Server Authentication, a small enrolment group and manager approval.
- Use **manager approval** (`CT_FLAG_PEND_ALL_REQUESTS`) or authorised signatures on sensitive templates, and keep low-privileged groups (Domain Users, Authenticated Users, Domain Computers, Everyone) off authentication templates unless the subject comes from AD.
- Only PKI admins may write to templates (ESC4), hold CA rights (ESC7) or change PKI objects (ESC5). Unpublish templates nobody uses.
- On the CA: `EDITF_ATTRIBUTESUBJECTALTNAME2` off (ESC6), `IF_ENFORCEENCRYPTICERTREQUEST` on (ESC11), web enrolment removed or protected (ESC8), enrollment agent restrictions set (ESC3).
- **Strong certificate mapping (KB5014754).** Since the May 2022 update, enterprise CAs add a SID extension (OID `1.3.6.1.4.1.311.25.2`) to certificates from online templates, and domain controllers check that the certificate maps strongly to the account (the SID extension, or a strong explicit mapping such as `X509IssuerSerialNumber`; mappings by subject name, UPN or email are weak). Microsoft moved domain controllers to **Full Enforcement** by default with the 11 February 2025 update, and the registry fallback to Compatibility mode stopped being supported with the 9 September 2025 update (dates from the KB's revision history). It closed the CVE-2022-26923 class of account-spoofing bugs. It does **not** make an ESC1 template safe: the KB only promises the SID extension for online templates, and the fix for ESC1 is still the template. Certificates from non-Microsoft CAs carry no SID extension, so they need strong explicit mappings or they fail.
- Treat CA servers, their backups and their HSMs as **Tier 0**, like domain controllers. A stolen CA key lets an attacker forge certificates for anyone without any request in the CA logs (the 2021 paper files this under domain persistence; tools call it a "golden certificate").

**Responding to a malicious certificate.** Find every certificate issued from the template (CA database, filter by template), revoke the bad ones by serial number, publish a new CRL at once (`certutil -crl`), and fix the template. Then keep watching 4768 for the revoked thumbprints: clients may hold a cached CRL until it expires, so revocation is not instant. A password reset does nothing to a certificate.

> **Check the work.** If a scan report, a colleague or an AI triage summary says "no ESC1 in our estate", ask for the evidence per template: the name flags (supply-in-request), the EKUs, the enrolment ACL, approval and signature settings, and whether it is published on a CA. `certutil -v -dstemplate` lists the templates from AD with their attributes; read-only tools such as Certipy's `find` produce the same view. Then spot-check one claimed-safe template by hand. A finding list with no evidence behind it, or one that never mentions the CA settings (ESC6, ESC7, ESC8), is incomplete.

---

## 3. Hands-on

### Lab: password storage wrong vs right

`lab/password_storage.py` stores the same synthetic passwords three ways and then runs a dictionary attack on the "stolen table". Everything is fake.

```bash
.venv/Scripts/python cybersecurity-track/03-security-foundations/lab/demo.py
```

Real output (Parts 1 and 2; salt and PBKDF2 values change on each run, and times depend on your CPU):

```text
=== Part 1: password storage ===
Stored value for user 'asha' (password 'welcome1'):
  plain : welcome1
  md5   : 201f00b5ca5d65a1c118e5e32431514c
  pbkdf2: 72091e4e2e59fd189a7f6c74ab3e3f28...  (salt bf2556ae..., 50000 iterations)
Users with the same stored value (leaks 'same password'):
  md5   : [['asha', 'ben']]
  pbkdf2: []

=== Part 2: dictionary attack (stolen table, 15-word list) ===
scheme   cracked  hashes computed  seconds 
plain      3/4    0                0.00    
md5        3/4    28               0.00    
pbkdf2     3/4    28               0.56    
md5 with a reusable precomputed table: 3/4 cracked, only 15 hashes computed
```

**What to learn from it:**

1. **Plain** and **MD5** show `asha` and `ben` have the same password because the stored values match.
2. **PBKDF2 does not stop a weak password.** `dragon` was still found. Slow hashing only raises the cost per guess. It cannot save `welcome1`. That is why you also need long passwords, a banned-password list, and MFA.
3. The strong password (`chen`) survived all three schemes, because it was not in the wordlist.
4. For MD5, the attacker hashes the wordlist **once** (15 hashes) and checks every user. With salted PBKDF2 they must redo the work for every user and each hash costs 50,000 rounds. In this tiny demo the gap is already about 0.56 seconds vs near zero. With millions of words and real iteration counts the gap becomes days and years.

Key code idea (from `store_pbkdf2`):

```python
digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
```

and the compare uses `hmac.compare_digest` so timing does not leak information.

**Break it yourself:**
1. Raise `DEFAULT_ITERATIONS` to 600,000 and re-run the demo. Predict the time first.
2. Add a user with a password that is in the wordlist plus a digit (`dragon1`). Is it found? Why?
3. Set a fixed salt for all users. Does `duplicate_hashes` start showing duplicates?

Run the tests (they check the attack results and that salts differ):

```bash
.venv/Scripts/python -m pytest cybersecurity-track/03-security-foundations -v
```

### Lab: certificate scope and the leaked-wildcard blast radius

`lab/cert_scope.py` matches certificate names the way RFC 9525 does (SAN only, wildcard = one whole left-most label) and answers the incident question "this key leaked: which of our hosts can the attacker now impersonate?". It also flags four risky patterns (CS-01 to CS-04, listed at the top of the file). The certificates and hosts are fake.

```bash
.venv/Scripts/python cybersecurity-track/03-security-foundations/lab/cert_scope.py
```

Real output:

```text
cert  kind              val  can impersonate
C1    wildcard          OV   blog.shop.example, dev.shop.example, files.shop.example, login.shop.example, pay.shop.example, www.shop.example
C2    single-name       OV   login.shop.example
C3    SAN (multi-name)  DV   shop.example, www.shop.example
C4    SAN (multi-name)  DV   files.shop.example
C5    wildcard          EV   card.pay.shop.example

CS-01  C1  wildcard key on 3 servers: one compromise exposes every name it covers
CS-02  C1  key on low host(s) ['www.shop.example', 'blog.shop.example', 'dev.shop.example'] can impersonate high host(s) ['login.shop.example', 'pay.shop.example']
CS-03  C4  invalid wildcard 'f*.shop.example' is ignored by clients
CS-04  C5  EV certificates may not carry wildcard names
```

Read it like an analyst: the wildcard C1 lives on the dev box, so a dev-box compromise gives a trusted `login.shop.example`. It does **not** cover `shop.example` or `api.eu.shop.example` (one label only). C4 only works for `files.shop.example` because its `f*` name is invalid.

**Break it yourself:**
1. Add `shop.example` to C1's SAN list. Which new host joins the blast radius?
2. Move C1's key to only `www.shop.example`. Which findings disappear, and which one stays? Why is CS-02 still right?
3. Add a cert `*.eu.shop.example` and check that it covers `api.eu.shop.example` but not `pay.shop.example`.

Tests (6): `.venv/Scripts/python -m pytest cybersecurity-track/03-security-foundations -p no:cacheprovider -k cert_scope`

### Lab: AD CS template audit and the root-CRL outage

`lab/adcs_template_audit.py` reads a fake AD CS estate (`lab/samples/adcs_estate.json`: eight templates, two issuing CAs and a two-tier hierarchy) and does two jobs from sections 2.12 to 2.14: it flags ESC1, ESC2, ESC3, ESC4 and ESC6 conditions, and it checks every CRL in the hierarchy against a given date (rules CRL-01 to CRL-05, listed at the top of the file). The date comes from the sample, never from your clock, so the output is always the same.

```bash
.venv/Scripts/python cybersecurity-track/03-security-foundations/lab/adcs_template_audit.py
```

Real output:

```text
== Templates and CA settings ==
ESC1    critical  VPNUser-Legacy           Domain Users can request an authentication certificate for ANY user (requester supplies the SAN)
ESC2    high      AnyPurpose-Test          Authenticated Users can get a certificate with Any Purpose EKU
ESC3    high      EnrollAgent-Helpdesk     Domain Users can become an enrollment agent and request certificates on behalf of others
ESC4    critical  Workstation-Custom       Authenticated Users can edit the template (can make it ESC1 at any time)
ESC6    critical  Example Issuing CA 1     EDITF_ATTRIBUTESUBJECTALTNAME2 is on: any request may add its own SAN, on every template

After harden() on every template (the ESC6 CA flag still needs certutil):
ESC6    critical  Example Issuing CA 1     EDITF_ATTRIBUTESUBJECTALTNAME2 is on: any request may add its own SAN, on every template

== CRLs on 2026-12-31 ==
CRL-02  high      Example Root CA          CRL expires in 10 day(s) (next update 2027-01-10)
CRL-04  medium    Example Root CA          a CDP points at the offline CA host rootca.corp.example
CRL-05  medium    Example Root CA          root republish: only 2 day(s) before expiry (want 14+)
CRL-03  medium    Example Issuing CA 2     no HTTP CDP: only ldap

== CRLs on 2027-01-11 if nobody republishes the root ==
CRL-01  critical  Example Root CA          CRL expired 1 day(s) ago: revocation checks now fail for EVERY certificate in the PKI
CRL-04  medium    Example Root CA          a CDP points at the offline CA host rootca.corp.example
CRL-05  medium    Example Root CA          root republish: only 2 day(s) before expiry (want 14+)
CRL-03  medium    Example Issuing CA 2     no HTTP CDP: only ldap
leaf from Example Issuing CA 1: blocked by ['Example Root CA']
leaf from Example Issuing CA 2: blocked by ['Example Root CA']
```

Read it like an analyst:

1. Three templates have **no** finding on purpose. `WebServer` lets the requester supply the subject, but it only has Server Authentication and only *Web Admins* can enrol. `SmartcardUser-Approved` would be ESC1 without manager approval. `OldUser-Unpublished` is ESC1-shaped but no CA offers it. A scanner that flags all three is noisy; one that misses `VPNUser-Legacy` is wrong.
2. `Workstation-Custom` is safe to request today, but *Authenticated Users* can edit it, so it is one change away from ESC1 (ESC4). Watch 4899/4900 for it.
3. Fixing every template still leaves ESC6: it is a CA flag, not a template setting.
4. On 11 January 2027 the issuing CAs have republished their own CRLs (they are online), yet **every** leaf certificate is blocked, because the one CRL that vouches for both issuing CAs belongs to the offline root. That is the outage from section 2.12.

**Break it yourself:**

1. In the JSON, set `manager_approval` to `true` on `VPNUser-Legacy`. Which finding goes away? Now remove the approval but change its EKU to `Server Authentication` only.
2. Empty the `ekus` list of `VPNUser-Legacy`. Why do you now get both ESC1 and ESC2?
3. Change the root's `crl_next_update` to `2027-06-30` and `planned_republish` to `2027-06-01`. Which root findings disappear, and which one stays (and why)?
4. Set `online` to `false` on Example Issuing CA 2 and move the date to 7 January 2027 in a Python shell (`advance` then `chain_blockers`). Whose leaves fail now?

Tests (16): `.venv/Scripts/python -m pytest cybersecurity-track/03-security-foundations -p no:cacheprovider -k adcs`

### Optional free tools

- `openssl` (in Git Bash or WSL): `echo -n "hello" | openssl dgst -sha256`
- `openssl s_client -connect example.org:443 -showcerts` to see a certificate chain (use a public site you may test, and read the output).
- **hashcat** or **John the Ripper**: only on your own lab hashes, never on others' data.
- Browser lock icon → certificate details. Find the issuer, expiry date and SAN names.

---

## 4. Practice platforms

- **TryHackMe:** Cyber Security 101 has cryptography content; search "Cryptography" and "Hashing" rooms. Also "Public Key Cryptography Basics".
- **HTB Academy:** modules on cryptography and attacking password hashes appear in various paths. Search "hash" and "cryptography".
- **CryptoHack** (free, beginner challenges).

---

## 5. Three realistic scenarios

**1. The leaked user table.** *What happened:* a breach notice says a company's passwords were "hashed with MD5". *Investigate:* ask: salted? Which algorithm? Do users reuse passwords? *Do:* force password reset, move to Argon2id/bcrypt, add MFA, check for credential stuffing on your own login page.

**2. The expired certificate.** *What happened:* at 02:00 an internal API fails with certificate errors. *Investigate:* `openssl s_client`, check `notAfter`. *Do:* renew and deploy; then fix the cause: a certificate inventory, expiry monitoring 30/14/7 days ahead, and automated renewal (ACME).

**3. The private key in git.** *What happened:* a secret scanner finds a TLS private key in a repository. *Investigate:* when was it pushed, who had access, is it in the history, is the certificate in use? *Do:* treat the key as compromised even after deleting the file. Revoke, reissue, rotate, and add a pre-commit scanner.

---

## 6. Common mistakes

- Saying "encrypted" when it is only hashed or encoded. **Base64 is encoding, not encryption.**
- Using a fast hash (SHA-256 alone, MD5) for passwords.
- Reusing one salt for all users, or hard-coding the key next to the data.
- Disabling certificate validation "to make it work".
- Forgetting certificate expiry dates.
- Rolling your own crypto.
- Copying one wildcard key to every server, including dev and vendor boxes, and not tracking where the copies are.
- "Renewing" a leaked certificate with the same key pair. Reissue with a new key.
- Escrowing signing keys, or letting one admin both pull and decrypt an archived key.
- Pinning a leaf key in an app with no backup pin, then rotating the server certificate.
- Calling Base64 or a masked screen "encryption".
- Leaving the offline root's default CDP and AIA (pointing at itself) in place, or publishing them only over LDAP or HTTPS.
- Giving the offline root CRL a long life and no owner or calendar entry for republishing it.
- Ticking *Supply in the request* on a template that still has Client Authentication and lets Domain Users enrol (ESC1).
- Fixing the templates and forgetting the CA settings (`EDITF_ATTRIBUTESUBJECTALTNAME2`, CA ACLs, web enrolment).
- Turning on the audit subcategory but not the CA audit filter (or the other way round), so 4886/4887 never arrive.
- Trusting that "the event shows the SAN": a SAN inside the request is not its own field in 4886/4887. Check the issued certificate.
- Thinking a password reset ends certificate abuse. Revoke the certificate and publish a new CRL.

---

## 7. Interview questions

<details><summary><b>Q1. Hashing vs encryption?</b></summary>
Hashing is one-way and has no key; it proves integrity or checks a password. Encryption is two-way and uses a key; it protects confidentiality.
</details>

<details><summary><b>Q2. Symmetric vs asymmetric?</b></summary>
Symmetric uses one shared key and is fast (AES). Asymmetric uses a public/private pair and is slower (RSA, ECC); it solves key sharing and enables signatures.
</details>

<details><summary><b>Q3. How should passwords be stored?</b></summary>
With a unique random salt and a slow, purpose-built hash (Argon2id, bcrypt, scrypt, or PBKDF2 with a high iteration count), compared in constant time. Optionally add a pepper kept outside the database.
</details>

<details><summary><b>Q4. What is a salt and what does it stop?</b></summary>
A random per-password value stored with the hash. It stops rainbow tables and makes identical passwords produce different hashes.
</details>

<details><summary><b>Q5. Why is MD5 bad for passwords?</b></summary>
It is extremely fast, so attackers test billions of guesses a second. It also has known collision weaknesses. Unsalted, it also allows reusable lookup tables.
</details>

<details><summary><b>Q6. How does a digital signature work?</b></summary>
Hash the message and encrypt the hash with the private key. Anyone verifies with the public key. It proves who signed and that nothing changed.
</details>

<details><summary><b>Q7. What happens in a TLS handshake?</b></summary>
Client and server agree on versions and ciphers, the server shows a certificate, the client validates it, they agree a shared session key, then switch to fast symmetric encryption.
</details>

<details><summary><b>Q8. What does a certificate contain?</b></summary>
The subject name(s), the public key, the issuer, validity dates, key usage, and the CA's signature.
</details>

<details><summary><b>Q9. How does a browser decide to trust a certificate?</b></summary>
It builds a chain from the site cert through intermediates to a root in its trust store, checks the name, the dates and revocation status.
</details>

<details><summary><b>Q10. What is forward secrecy?</b></summary>
Each session uses a temporary key, so a later theft of the server's long-term key does not decrypt old recorded sessions.
</details>

<details><summary><b>Q11. Where should keys be stored?</b></summary>
In a KMS, HSM or vault with access control and logging. Never in code, config files or git.
</details>

<details><summary><b>Q12. Scenario: a service uses a self-signed certificate in production. Is that a problem?</b></summary>
Usually yes. Clients cannot verify identity, so people click through warnings or disable validation. Use an internal CA or a public CA and automate renewal.
</details>

<details><summary><b>Q13. Explain to a manager why "we encrypt everything" is not enough.</b></summary>
Encryption is only as strong as key management and access. If everyone who can read the database can also use the key, or the key sits next to the data, the encryption gives little protection.
</details>

<details><summary><b>Q14. What is key escrow and what is a key recovery agent?</b></summary>
Key escrow keeps a protected copy of an encryption key with a trusted party so data can be recovered when the owner cannot (left the company, broken device, legal request). A key recovery agent is the role, and certificate, that can decrypt archived keys, for example in AD CS. Good designs split the role from the person who retrieves the archived key, protect the KRA key offline, and alert on every recovery.
</details>

<details><summary><b>Q15. Should you escrow a user's signing key? Why or why not?</b></summary>
No. If a copy exists elsewhere, someone else could produce the signature, so it no longer proves who signed (no non-repudiation). Escrow encryption keys only; a lost signing key is simply revoked and replaced.
</details>

<details><summary><b>Q16. Does `*.shop.example` cover `shop.example` and `a.b.shop.example`?</b></summary>
Neither. A wildcard is one whole left-most label and matches exactly one label, so it covers `www.shop.example` but not the apex or deeper names. To cover the apex, add `shop.example` as a separate SAN entry.
</details>

<details><summary><b>Q17. Scenario: the private key of your wildcard certificate was found on a pastebin. What do you do?</b></summary>
Treat every name it covers as impersonable. Revoke the certificate, generate a new key and reissue (preferably split into single-name certificates for sensitive hosts like login and payment), redeploy to every place the old key lived, and find how it leaked. Then hunt: search TLS and proxy logs for the old certificate fingerprint on IPs you do not own, check DNS for changes, and watch CT logs for new certificates for your domains.
</details>

<details><summary><b>Q18. DV vs OV vs EV: which one encrypts better?</b></summary>
None. The cryptography is the same. They differ in how much the CA checked: DV proves domain control only, OV also checks the organisation, EV applies the strictest identity checks and does not allow wildcards. A phishing site can easily have a valid DV certificate, so a padlock is not proof of identity.
</details>

<details><summary><b>Q19. What is certificate pinning and when is it a bad idea?</b></summary>
The client accepts only known keys for a host, not any certificate from a trusted CA, which defeats a rogue root certificate on the device. It is a bad idea when you do not control both ends, cannot ship pin updates quickly, or for normal web apps: a stale pin locks every user out. Pin a CA or public key with a backup pin, not a single leaf certificate.
</details>

<details><summary><b>Q20. Steganography, tokenisation, masking, encoding: which ones protect confidentiality?</b></summary>
Tokenisation does, as long as the token vault is protected. Masking hides values from a viewer or a test copy. Steganography hides that data exists but does not protect it once found (attackers use it to sneak data out). Encoding protects nothing; anyone can decode it.
</details>

<details><summary><b>Q21. Why is the root CA in a two-tier AD CS design standalone and offline?</b></summary>
The root key vouches for every certificate in the PKI, so it should have no network attack path. A standalone CA does not need AD, so it can stay powered off and unjoined; an enterprise CA needs AD and cannot be offline. The root only signs issuing CA certificates and its own CRL, a few times a year, with files moved on removable media.
</details>

<details><summary><b>Q22. Scenario: on Monday morning VPN, Wi-Fi and smart-card logon all fail at once. Certificates are not expired. What do you check first?</b></summary>
Revocation data. The most likely cause is that the offline root's CRL passed its next-update date (or the HTTP CDP is unreachable), so no client can check the issuing CA certificates and every chain fails. Check with `certutil -verify -urlfetch` on a leaf, read the root CRL's next update, and look at PKIView. Fix: bring the root online, publish a new CRL, copy it to the CDP. Then give the republish an owner, a calendar entry well before expiry and a monitor.
</details>

<details><summary><b>Q23. Why should a CDP be plain HTTP and not HTTPS?</b></summary>
A CRL is signed by the CA, so it does not need TLS for integrity. Every client can fetch HTTP, including non-Windows and off-domain devices. HTTPS creates a loop: to trust the web server's certificate the client must check revocation, which needs the CRL it is trying to download.
</details>

<details><summary><b>Q24. Explain ESC1 to a manager in two sentences.</b></summary>
One certificate template lets any employee write whose name goes on the certificate, and the certificate can be used to log on. So any employee can get a logon certificate in the name of a domain administrator, and it keeps working after password resets until it is revoked.
</details>

<details><summary><b>Q25. ESC1 vs ESC4 vs ESC6: where does each live and how do you fix it?</b></summary>
ESC1 is a template setting combination (requester supplies subject, authentication EKU, low-privileged enrolment, no approval): turn off supply-in-request or remove the enrolment or add approval. ESC4 is the template's ACL (a low-privileged group can edit it): clean the ACL and owner. ESC6 is a CA flag (`EDITF_ATTRIBUTESUBJECTALTNAME2`) that lets every request add a SAN on every template: turn it off with certutil and restart the CA.
</details>

<details><summary><b>Q26. Which Windows events would you use to detect certificate template abuse, and what is their limit?</b></summary>
On the CA: 4886 (request), 4887 (issued), 4888 (denied), 4899 and 4900 (template content and security changed), 4882, 4885, 4890 and 4896 for CA tampering. On the DCs: 4768 with certificate fields filled for certificate logons, and Kdcsvc 39/40/41 for mapping problems. Both the audit subcategory and the CA audit filter must be on. The limit: a SAN inside the certificate request is not a separate field in 4886/4887, so confirm in the CA database what was actually issued.
</details>

<details><summary><b>Q27. Did KB5014754 strong mapping fix AD CS template attacks?</b></summary>
It fixed a class of account-spoofing problems (CVE-2022-26923 and related) by adding a SID extension to certificates from online templates and making domain controllers require a strong mapping; Full Enforcement became the default in February 2025. It does not make a badly configured template safe: the fix for ESC1 is still the template, and non-Microsoft CA certificates without the SID extension need strong explicit mappings.
</details>

---

## 8. Checklist

- [ ] I can explain hashing vs encryption vs signing in one sentence each.
- [ ] I ran the password lab and can explain why salting and slow hashing matter, and why they still do not save weak passwords.
- [ ] I can walk through a TLS handshake.
- [ ] I can name three key-management rules.
- [ ] I can explain key escrow, the key recovery agent role, and why signing keys are never escrowed.
- [ ] I can say which hosts a wildcard covers (and does not cover), and what DV, OV and EV each prove.
- [ ] I ran `cert_scope.py` and can explain the blast radius of the leaked C1 key.
- [ ] I can say when pinning helps and when it causes an outage.
- [ ] I can sort steganography, tokenisation, masking and encoding by "reversible by whom".
- [ ] I can draw a two-tier AD CS PKI, say what crosses the air gap on removable media, and where CDP and AIA must point.
- [ ] I can explain why an expired root CRL breaks every certificate, and how to prevent it.
- [ ] I can name ESC1 to ESC8 and say which ones are template, ACL, CA or web-endpoint problems.
- [ ] I ran `adcs_template_audit.py` and can explain why `WebServer` is not ESC1 but `VPNUser-Legacy` is.
- [ ] I can list the CA and DC events for certificate abuse, the two audit switches they need, and the SAN limit of 4886/4887.

## 9. References

- NIST SP 800-63B (digital identity, password guidance) and NIST SP 800-57 (key management).
- OWASP Password Storage Cheat Sheet.
- RFC 8446 (TLS 1.3).
- CompTIA Security+ objectives: cryptographic solutions and PKI.
- Study aid: the library's Security+ notes, section on cryptographic concepts and PKI.
- RFC 9525 (service identity and wildcard matching in TLS; obsoletes RFC 6125): https://www.rfc-editor.org/rfc/rfc9525.html
- CA/Browser Forum Baseline Requirements and EV Guidelines (validation levels, wildcard rules): https://cabforum.org/working-groups/server/baseline-requirements/documents/ and https://cabforum.org/working-groups/server/extended-validation/guidelines/
- OWASP Pinning Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Pinning_Cheat_Sheet.html
- Microsoft, AD CS key archival and key recovery agents (legacy but still the reference): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc726329(v=ws.10); events to monitor on a PKI (includes 4883): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423(v=ws.11)
- Microsoft Entra security operations for devices (BitLocker key reads): https://learn.microsoft.com/entra/architecture/security-operations-devices
- MITRE ATT&CK T1553.004 Install Root Certificate and T1027.003 Steganography: https://attack.mitre.org/techniques/T1553/004/ and https://attack.mitre.org/techniques/T1027/003/
- Microsoft Learn, Design and implement AD CS (two-tier hierarchy, standalone vs enterprise, offline root CDP/AIA and CRL validity): https://learn.microsoft.com/training/modules/implement-manage-active-directory-certificate-services/3-design-implement-ad-cs
- Microsoft, Test Lab Guide: Deploying an AD CS Two-Tier PKI Hierarchy (removable media, certutil CDP/AIA and CRL settings, AuditFilter 127): https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/hh831348(v=ws.11)
- Microsoft Core Infrastructure and Security blog, CRL and AIA publishing guidance, Practical PKI part 2 (2026; HTTP vs LDAP, CRL lifetimes, the expired-root-CRL lab): https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/crl--aia-publishing-guidance-practical-pki-part-2/4485713
- Microsoft, Audit Certification Services (event list): https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services · Securing PKI Appendix A, events to monitor (criticality, 4899/4900, EditFlags registry check): https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786423(v=ws.11) · Event 4768 fields: https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768
- Microsoft Defender for Identity, certificate security posture assessments (ESC1, 2, 3, 4, 6, 7, 8, 11, 15): https://learn.microsoft.com/defender-for-identity/security-posture-assessments/certificates
- Microsoft KB5014754, certificate-based authentication changes on Windows domain controllers (SID extension, strong mapping, enforcement timeline, Kdcsvc events): https://support.microsoft.com/help/5014754
- "Certified Pre-Owned: Abusing Active Directory Certificate Services" (SpecterOps, June 2021), the source of the ESC1 to ESC8 names: on the SpecterOps blog, search for the title · Certipy wiki, privilege escalation (ESC9 onward): https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation
- MITRE ATT&CK T1649 Steal or Forge Authentication Certificates: https://attack.mitre.org/techniques/T1649/

**Next:** [04 · Identity and access management](04-identity-and-access-management.md)
