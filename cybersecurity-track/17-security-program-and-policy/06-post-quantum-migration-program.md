# 06. Running a post-quantum cryptography migration program

> **Module:** 17 · Security Program and Policy · **Time:** ~4 hours
> **You will:** explain the quantum threat without hype (harvest now, decrypt later vs future forgery), know the NIST PQC standards (FIPS 203, 204, 205), build a cryptographic inventory and CBOM, prioritise by data shelf life with Mosca's inequality, design for crypto agility, question vendors, and plan waves against the published timelines. You will turn a fake crypto inventory into a roadmap in the lab.
> **Certification map:** CISSP Domain 3 (cryptography, key management); Security+ (cryptographic concepts, post-quantum); ISO/IEC 27001:2022 A.8.24; NIST CSF 2.0 ID.AM, PR.DS, GV.SC.
> **Lab:** [`lab/pqc_inventory.py`](lab/pqc_inventory.py) with [`lab/fixtures/crypto_inventory.json`](lab/fixtures/crypto_inventory.json).

---

## In one minute

- A large enough quantum computer (a **CRQC**, cryptographically relevant quantum computer) would break **RSA, Diffie-Hellman and elliptic-curve** cryptography. Symmetric ciphers and hashes are only weakened: **AES-256 and SHA-256 or stronger stay fine**.
- **Harvest now, decrypt later:** an attacker can record encrypted traffic or steal wrapped keys today and decrypt them when a CRQC exists. Data that must stay secret for many years is already at risk.
- Signatures are different: a CRQC lets an attacker **forge** new signatures in the future; it does not reveal past secrets. Long-lived signatures (firmware, roots of trust, signed contracts) still need early action.
- NIST published **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)** and **FIPS 205 (SLH-DSA)** in August 2024. Most early deployments are **hybrid** (classical plus PQC together).
- The work is a **program**, not a patch: inventory, prioritise, make crypto agile, push vendors, migrate in waves, verify. Nobody knows the CRQC date; plan with a stated assumption and revisit it.

---

## 1. Why it matters in a SOC / cloud-security job

- Cryptographic inventory is an asset-management problem (lesson 03) that security operations can help with: TLS scans, certificate data, cloud KMS inventories and EDR software lists are your sources.
- Regulators and large customers are starting to ask "what is your PQC plan?". The answer needs an inventory and a dated roadmap, which is what the lab produces.
- As a DBA you already know the pieces: **Oracle TDE** encrypts data with AES (fine), but the **client connections** (TLS or native network encryption key exchange) and any **RSA-wrapped backup or wallet keys** are the quantum-exposed parts.

The basics of symmetric vs asymmetric encryption, PKI and key management are in [module 03, lesson 03](../03-security-foundations/03-cryptography-and-pki.md#23-symmetric-vs-asymmetric).

---

## 2. Understand it

### 2.1 What a quantum computer changes

| Cryptography | Example uses | Quantum impact | Action |
|---|---|---|---|
| RSA, DH, ECDH (key establishment) | TLS, VPN (IKE), SSH key exchange, key wrapping | Broken by Shor's algorithm | **Replace** with ML-KEM (hybrid first). Highest priority where data lives long (harvest now, decrypt later) |
| RSA, ECDSA, EdDSA (signatures) | Certificates, code and firmware signing, JWTs, document signatures | Forgery becomes possible | **Replace** with ML-DSA or SLH-DSA; priority by how long a signature must stay trusted |
| AES-128 | Disk, database, backup encryption | Weakened by Grover's algorithm; still widely considered acceptable, but many policies move to 256 | Prefer AES-256 for new and long-lived data |
| AES-256 | TDE, backups, cloud storage | Remains strong | Keep |
| SHA-256, SHA-384, SHA-512 | Integrity, hashing | Remain strong (SHA-384 or above for the strictest profiles) | Keep |

### 2.2 The standards

| Standard | Algorithm | Based on | Use | Size note (compare: X25519 key 32 bytes, ECDSA P-256 signature about 64 bytes) |
|---|---|---|---|---|
| **FIPS 203** (Aug 2024) | ML-KEM (512 / 768 / 1024) | CRYSTALS-Kyber (lattice) | Key establishment | ML-KEM-768: public key 1,184 bytes, ciphertext 1,088 bytes |
| **FIPS 204** (Aug 2024) | ML-DSA (44 / 65 / 87) | CRYSTALS-Dilithium (lattice) | General signatures | ML-DSA-65: signature 3,309 bytes |
| **FIPS 205** (Aug 2024) | SLH-DSA | SPHINCS+ (hash-based) | Conservative signatures, long-lived roots | Signatures about 8 to 50 KB depending on parameters; slow to sign |
| FIPS 206 (pending) | FN-DSA | FALCON (lattice) | Compact signatures | Draft; check status |
| Backup KEM (selected Mar 2025) | HQC | Code-based | Alternative to ML-KEM with different maths | Standard in preparation |
| NIST SP 800-208 | LMS, XMSS (stateful hash-based) | Hashes | Firmware and software signing | State must never be reused |

Bigger keys and signatures affect real systems: TLS handshakes grow, certificate chains get heavier, smart cards and HSMs may need new firmware, and some network devices fragment large packets. Test performance early.

**Hybrid** key exchange combines a classical algorithm and ML-KEM, so the session is safe if *either* holds. `X25519MLKEM768` is the hybrid TLS group that major browsers and CDNs have enabled by default, and recent OpenSSL and OpenSSH releases support ML-KEM-based hybrids (verify the versions you run).

### 2.3 Timelines (hedged: verify each at source)

| Source | What it says (summary) |
|---|---|
| **NIST IR 8547** (initial public draft, Nov 2024) | Proposes deprecating quantum-vulnerable algorithms at the 112-bit security level after **2030** and disallowing them after **2035** |
| **NSA CNSA 2.0** (US national security systems) | Prefer PQC soon for software/firmware signing, browsers, servers and cloud services; use exclusively by around **2030 to 2033** depending on category; whole transition by **2035** |
| **UK NCSC** (2025) | Discovery and planning by **2028**, priority migrations by **2031**, complete by **2035** |
| **EU coordinated roadmap** (2025) | Start by end of **2026**, high-risk use cases by **2030**, as much as feasible by **2035** |
| **India** | Watch CERT-In, the Telecommunication Engineering Centre and the National Quantum Mission for guidance, and sector regulators (RBI, SEBI) for dates. If there is no local date, plan to the international ones |

The pattern is consistent: **inventory now, high-priority systems around 2030, finish around 2035**.

### 2.4 The program, step by step

| Step | What to do | Output |
|---|---|---|
| 1. Governance | Name an executive owner and a crypto lead; add PQC to the risk register; fund discovery | Charter line, risk entry |
| 2. Inventory | Find every use of public-key cryptography: TLS endpoints (external scans, load balancers), VPNs, SSH, certificates (CA and CT logs), KMS/HSM keys, code signing, libraries in code (SCA, SBOM), databases, backups, IoT/OT, third-party services | **CBOM** (cryptographic bill of materials), for example in CycloneDX 1.6 format |
| 3. Prioritise | For each item: quantum risk, data shelf life, exposure, migration effort; apply Mosca's inequality | Waves (the lab) |
| 4. Crypto agility | Remove hard-coded algorithms; put crypto behind libraries and configuration; automate certificate life cycle; support algorithm negotiation | Agility findings fixed before migration |
| 5. Vendors | Ask every supplier for their PQC roadmap and add it to contracts and renewals | Vendor tracker |
| 6. Pilot and test | Hybrid TLS on an internal service, measure latency, packet sizes, HSM support | Test report |
| 7. Migrate in waves | Long-lived confidential data and key exchange first, then long-lived signatures, then the rest during normal refresh | Change records |
| 8. Verify and monitor | Re-scan, update the CBOM, track the KRI "long-lived data on quantum-vulnerable key exchange" (lesson 01) | Metrics |

**Mosca's inequality:** let *x* be how long the data must stay secret, *y* how long migration will take, *z* how long until a CRQC exists. If **x + y > z**, you are already late for that data. Nobody knows *z*; the lab uses 10 years as a stated planning assumption and the tests show how the plan changes at 15.

### 2.5 Questions for vendors

| Question | Good answer looks like |
|---|---|
| Which PQC algorithms do you support today, and in which product versions? | Named FIPS 203/204/205 algorithms and versions, not "quantum-safe" marketing |
| Do you support hybrid key exchange? | Yes, with named groups (for example X25519MLKEM768) |
| What is your dated roadmap for full support? | Dates aligned with the timelines above |
| Are the implementations validated (CMVP / FIPS 140-3)? | Validation in progress or complete, with certificate numbers |
| Can algorithms be changed by configuration? | Yes, no code change or re-deployment needed |
| How will certificate and key sizes affect performance and our HSMs? | Measured numbers |
| Can you give us a CBOM or crypto inventory for your product? | Yes, in a standard format |

Avoid: building your own algorithms, treating quantum key distribution as a general replacement (several government agencies advise against relying on it), and ripping out AES-256, which is fine.

### 2.6 Supply chain links

The book this module draws on also covers supply chain security, SBOMs, AI-BOMs and secure development. This repo already has them, so follow the links rather than repeating:

- Supply chain program management, SBOM and Scorecard: [csse-course chapter 7](../../csse-course/ch7-managing-a-secure-software-supply-chain-program/README.md)
- Software component analysis in the pipeline: [devsecops-course 04](../../devsecops-course/04-software-component-analysis/README.md)
- AI-BOM, SBOM, provenance and signatures for AI releases: [06-ai-devsecops CI/CD, section 2.4](../../06-ai-devsecops/cicd/README.md#24-ai-bom-sbom-provenance-and-signatures)

A CBOM is the cryptographic sibling of the SBOM: the same tools and formats, focused on algorithms, keys, certificates and protocols.

---

## 3. Hands-on: from inventory to roadmap

```bash
.venv/Scripts/python cybersecurity-track/17-security-program-and-policy/lab/pqc_inventory.py
```

Score = **Q** (quantum risk 0 to 5) x **S** (shelf-life weight 1 to 5) x **E** (exposure weight 1 or 2). The weights are a teaching model of our own, not from NIST.

Real output:

```text
assumption: CRQC in 10 years (planning input, not a forecast)
ID   wave                              score  Q S E Mosca algorithm       system
C01  Wave 1 (start now)                   40  5 4 2 LATE  ECDHE-P256      customer web TLS (www.bank.example)
C05  Wave 1 (start now)                   40  5 4 2 LATE  RSA-OAEP-2048   backup key wrapping (data keys wrapped by KMS)
      - vendor: ask for PQC roadmap, dates and hybrid support
C02  Wave 1 (start now)                   40  5 4 2 LATE  DH-MODP-2048    site-to-site VPN to DR site (IKEv2)
      - vendor: ask for PQC roadmap, dates and hybrid support
C08  Wave 1 (start now)                   30  3 5 2 LATE  RSA-2048        e-signed loan agreements (PDF signatures)
      - vendor: ask for PQC roadmap, dates and hybrid support
C11  Wave 1 (start now)                   30  5 3 2 LATE  RSA-1024        legacy payments file transfer (hard-coded crypto)
      - weak TODAY: fix now, regardless of quantum
      - hard-coded algorithm: fix crypto agility first
      - vendor: ask for PQC roadmap, dates and hybrid support
C03  Wave 1 (start now)                   24  3 4 2 LATE  RSA-3072        mobile app and firmware code signing
      - vendor: ask for PQC roadmap, dates and hybrid support
C07  Wave 2 (plan, next 12-24 months)     15  5 3 1 -     RSA-2048        internal LDAPS to directory
C09  Wave 3 (with normal refresh)         10  5 2 1 -     X25519          admin SSH to Linux hosts
C06  Wave 3 (with normal refresh)          6  3 1 2 -     RSA-2048        API access tokens (JWT RS256, 15-minute life)
C04  none                                  0  0 4 1 -     AES-256         Oracle TDE tablespace encryption (DB-ORA-02)
C10  none                                  0  0 4 2 -     X25519MLKEM768  CDN edge TLS (cdn.bank.example)
      - already hybrid PQC: monitor
C12  none                                  0  0 3 1 -     SHA-256         log archive integrity hashes
```

How to read it:

- **C01, C05, C02** tie at 40. The tie is broken by effort, so the web TLS (a configuration change on modern platforms) goes first. This is the "quick win with high value" every program needs early.
- **C05** is the surprise: backups use AES-256 (fine), but the data keys are **wrapped with RSA**. Steal the backup and the wrapped key today, and the AES key falls when RSA does. Always inventory the key-wrapping layer, not only the bulk cipher.
- **C08 and C03** are signatures. They are in Wave 1 because they must stay trusted for 15 to 20 years (loan agreements, firmware), not because past data leaks.
- **C11** is weak **today** (RSA-1024) and hard-coded. Fix the agility problem first; it is a current risk regardless of quantum.
- **C06** (JWTs that live 15 minutes) scores low even though RSA is quantum-vulnerable: a forged token in 2035 does not help an attacker today, and the migration can ride a normal upgrade.
- **C04, C10, C12** need no action: AES-256 TDE, an already-hybrid CDN, and SHA-256 hashes.

The module also exports a CBOM-shaped JSON (`pqc_inventory.to_cbom()`), which you can feed to tools that read CycloneDX.

**Your turn:** set `years_to_crqc_assumption` to 15 in a copy of the fixture and predict which items stop being "LATE" (the test `test_mosca_depends_on_the_crqc_assumption` checks two of them). Then add your own items: Oracle Net TLS to the core database, and the HSM that holds the TDE master key.

---

## 4. Scenario: the board asks "are we quantum-ready?"

A fictional bank's board read a news story and asks the CISO for an answer in two weeks.

A strong answer is one page:

1. **What the risk is:** long-lived customer data on quantum-vulnerable key exchange can be recorded now and read later; signatures on long-lived documents and firmware could be forged in future.
2. **Where we are:** inventory covers 12 crypto uses in scope so far (lab output); 6 in Wave 1; one legacy system is weak even today.
3. **What we will do:** hybrid TLS on public sites this quarter; VPN and backup key-wrapping with vendors in the next 12 months; code-signing plan with the release team; fix the legacy RSA-1024 now.
4. **What we need:** budget for discovery tooling and vendor upgrades; PQC clauses in contract renewals; a decision on our planning assumption (we use 10 years and review yearly).

What it does **not** say: "we are quantum-safe", or a date when quantum computers will arrive.

---

## 5. Common mistakes

- Waiting for "the final standards". The main ones were published in 2024.
- Replacing AES-256 or SHA-256 "to be safe", wasting effort where there is no quantum problem.
- Inventorying only the bulk cipher and missing the key exchange or key wrapping (C05).
- Ignoring signatures on long-lived artefacts.
- No crypto agility, so each future change is another multi-year project.
- Vendor answers of "we are quantum-safe" with no algorithms, versions or dates.
- Presenting a CRQC date as fact.

---

## 6. Interview questions

<details><summary><b>Q1. What is "harvest now, decrypt later"?</b></summary>Attackers record encrypted traffic or steal encrypted data and wrapped keys today, and decrypt them once a quantum computer can break the key exchange. It makes long-lived confidential data a present-day risk.</details>

<details><summary><b>Q2. Which algorithms does a quantum computer break, and which survive?</b></summary>Shor's algorithm breaks RSA, DH and elliptic-curve cryptography. Grover's algorithm weakens symmetric ciphers and hashes, but AES-256 and SHA-256 or stronger remain strong.</details>

<details><summary><b>Q3. Name the NIST PQC standards.</b></summary>FIPS 203 ML-KEM for key establishment, FIPS 204 ML-DSA for signatures, FIPS 205 SLH-DSA for hash-based signatures, published August 2024. FN-DSA (FIPS 206) is pending, and HQC was selected as a backup KEM in 2025.</details>

<details><summary><b>Q4. What is Mosca's inequality?</b></summary>If the time data must stay secret (x) plus the time to migrate (y) is greater than the time until a quantum computer can break the crypto (z), you are already late. It helps prioritise by data shelf life.</details>

<details><summary><b>Q5. What is crypto agility?</b></summary>The ability to change algorithms and keys without redesigning systems: crypto behind well-maintained libraries, algorithms chosen by configuration, automated certificate life cycle and protocol negotiation. It turns the next migration into a configuration change.</details>

<details><summary><b>Q6. What is a CBOM?</b></summary>A cryptographic bill of materials: an inventory of algorithms, keys, certificates and protocols used by a system, in a standard format such as CycloneDX 1.6. It is the starting point for PQC planning.</details>

<details><summary><b>Q7. Why use hybrid key exchange?</b></summary>It combines a proven classical algorithm with a new PQC one, so the session stays secure if either one holds. It reduces the risk of trusting new algorithms and implementations alone during the transition.</details>

<details><summary><b>Q8. Our database uses AES-256 TDE. Are we quantum-safe?</b></summary>The data-at-rest cipher is fine. Check the rest of the chain: client connection key exchange, how the master key is wrapped or transported, backup key wrapping, and any certificates used for authentication.</details>

---

## 7. Checklist

- [ ] I can explain why key exchange and signatures have different urgency.
- [ ] I can name FIPS 203, 204 and 205 and what each is for.
- [ ] I explained every Wave 1 item in the lab output.
- [ ] I added two of my own systems to the inventory and predicted their wave.

---

## 8. References

- NIST Post-Quantum Cryptography project (FIPS 203, 204, 205; HQC; FN-DSA): https://csrc.nist.gov/projects/post-quantum-cryptography
- NIST IR 8547 (initial public draft), Transition to Post-Quantum Cryptography Standards: https://csrc.nist.gov/pubs/ir/8547/ipd
- NSA, Commercial National Security Algorithm Suite 2.0 and FAQ: https://www.nsa.gov/
- UK NCSC, timelines for migration to post-quantum cryptography: https://www.ncsc.gov.uk/
- CISA, quantum readiness factsheet: https://www.cisa.gov/quantum
- CycloneDX 1.6 (CBOM): https://cyclonedx.org/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos, Pearson, 2025), chapter 11 (cryptography, PKI, key protection, post-quantum cryptography, SBOM and AI BOM).
