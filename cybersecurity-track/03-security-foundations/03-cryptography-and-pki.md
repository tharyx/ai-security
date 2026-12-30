# 03 · Cryptography and PKI

> **Module:** 03 Security Foundations · **Week:** 6 · **Time:** ~8 hours
> **You will:** explain hashing, encryption, signatures, certificates and TLS, and prove with a lab why plain, unsalted MD5 and salted PBKDF2 passwords behave very differently. You will also judge key escrow, wildcard vs SAN certificates, pinning and obfuscation, and measure the blast radius of a leaked wildcard key.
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

**Next:** [04 · Identity and access management](04-identity-and-access-management.md)
