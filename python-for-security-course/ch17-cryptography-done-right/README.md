# Chapter 17: Cryptography Done Right

> **Chapter 17** · ~6 hours · Prerequisites: [ch07](../ch07-regex-hashing-and-secrets/README.md), [ch11](../ch11-web-requests-and-apis/README.md), [ch16](../ch16-cloud-automation-and-misconfig-checks/README.md)

You will not invent cryptography in this chapter. Nobody should. You will learn which building block solves which problem, use the standard library correctly, and recognise the mistakes that turn up in real code reviews and incidents: base64 called "encryption", MD5 passwords, `==` on signatures, `alg: none`, `verify=False`, keys in source code.

| | |
|---|---|
| **Exercises** | [`exercises/`](exercises/) (answers in [`solutions/`](solutions/)) |
| **Check your work** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch17-cryptography-done-right -k ex01` |
| **Demo** | `python python-for-security-course/ch17-cryptography-done-right/demo.py` |
| **Rule** | Every key in this chapter comes from `os.urandom` / `secrets` at runtime. Never paste a real key into code, tests or chat. |

---

## In one minute

- **Encoding** (base64, hex) changes the format. Anyone can reverse it. It is **not** security.
- **Hashing** (SHA-256) gives a fingerprint: integrity against accidents, but anyone can recompute it.
- **HMAC** = hash + secret key: proves the message came from someone with the key and was not changed. Compare with `hmac.compare_digest`, never `==`.
- **Encryption** (AES-GCM, Fernet) gives secrecy. The standard library has **no AES**: use the `cryptography` package. Never write your own cipher.
- **Signatures** (Ed25519, ECDSA, RSA-PSS) prove who signed, with a public key anyone can check.
- **Passwords** need a slow, salted hash: `hashlib.scrypt` or PBKDF2 (or bcrypt/Argon2 through libraries). Never MD5/SHA-1/SHA-256 alone.
- **Randomness for security** comes from `secrets`, never `random`.
- **TLS**: `ssl.create_default_context()` verifies certificates and hostnames. Never `CERT_NONE`, never `verify=False`.
- **Keys** live in a KMS / Key Vault / HSM, not in code, not in git, not in the same place as the data they protect.

---

## Why a security engineer cares

- Code reviews are full of crypto mistakes, and they are easy to find once you know the patterns. Often they matter more than the bug the review was opened for.
- Incidents often turn on integrity: was this log edited? Is this the binary we released? Did this webhook really come from the payment provider?
- Cloud, AI and API work all depend on tokens (JWTs), signed requests, and keys held in KMS. If you understand what is signed, what is encrypted, and where the key lives, you can reason about any of them.

---

## 1. Five tools, five jobs

![Which crypto building block do I need: encoding, hash, HMAC, password hash, encryption, signature](../images/pysec-ch15-17-crypto-building-blocks.svg)

| Tool | Gives you | Needs a key? | Python | Typical misuse |
|---|---|---|---|---|
| Encoding (base64, hex) | A safe format for bytes in text | No | `base64`, `bytes.hex()` | "The password is encrypted (base64)" |
| Hash (SHA-256) | Integrity fingerprint | No | `hashlib.sha256` | Storing passwords with it; MD5/SHA-1 for security |
| HMAC | Integrity + authenticity (shared key) | Secret key | `hmac.new(key, msg, hashlib.sha256)` | Comparing with `==`; `sha256(key + msg)` instead of HMAC |
| Encryption (AEAD: AES-GCM, ChaCha20-Poly1305, Fernet) | Secrecy + integrity | Secret key | `cryptography` package | ECB mode, reused nonces, home-made XOR |
| Signature (Ed25519, ECDSA, RSA-PSS) | Authenticity anyone can verify | Private key signs, public key verifies | `cryptography` package | Trusting the algorithm named in the message |

DBA comparison: `DBMS_CRYPTO.HASH` is the hash row. `DBMS_CRYPTO.MAC` is HMAC. `DBMS_CRYPTO.ENCRYPT` and TDE are encryption. The Oracle wallet is the key store. The same rules apply: the wallet does not belong on the backup tape next to the datafiles.

```python
import base64, hashlib, hmac, secrets
base64.b64encode(b"db_password=FAKE-only-123")
# b'ZGJfcGFzc3dvcmQ9RkFLRS1vbmx5LTEyMw=='      looks scrambled...
base64.b64decode(b"ZGJfcGFzc3dvcmQ9RkFLRS1vbmx5LTEyMw==")
# b'db_password=FAKE-only-123'                 ...but it is not

hashlib.sha256(b"hello").hexdigest()
# '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'

key = secrets.token_bytes(32)                   # 256 random bits from the OS
tag = hmac.new(key, b"amount=100", hashlib.sha256).hexdigest()
hmac.compare_digest(tag, hmac.new(key, b"amount=900", hashlib.sha256).hexdigest())
# False
```

---

## 2. Hashing with `hashlib`

- Use **SHA-256** (or SHA-512, SHA-3, BLAKE2). **MD5 and SHA-1 are broken** for collision resistance. Practical collisions exist, so two different files can share a hash. Using them as a non-security checksum is fine. A security decision must never depend on them.
- Hash **bytes**, in **chunks**, opened in **binary** mode. Then a 20 GB backup file takes 64 KB of memory, and Windows newline conversion cannot change the result. (Python 3.11 also has `hashlib.file_digest(fh, "sha256")`.)
- A plain hash proves nothing about **who** made the file. If an attacker can replace the file, they can replace the `.sha256` next to it. Publish hashes through a separate, trusted channel, or sign them.

---

## 3. HMAC and constant-time comparison

`hmac.compare_digest(a, b)` takes the same time however many characters match. With `==`, the comparison stops at the first wrong character, so an attacker who can measure response times can, in principle, guess a signature byte by byte. It costs nothing to do it right.

**Why not `sha256(key + message)`?** With SHA-256, that construction allows *length extension*: an attacker can append data and compute a valid tag without the key. HMAC is designed to prevent that. Use HMAC.

**Webhooks** (exercise 2) sign `timestamp + "." + body`, so a captured message cannot be replayed later. The receiver checks the signature, the time window and a "seen" set.

---

## 4. `secrets`, not `random`

| Need | Use | Never |
|---|---|---|
| API token, reset link, session ID | `secrets.token_urlsafe(32)` | `random.choice(...)`, `uuid1()`, timestamps |
| Key bytes | `secrets.token_bytes(32)` / `os.urandom(32)` | A password typed by a human, used as the key directly |
| Comparing secrets | `hmac.compare_digest` / `secrets.compare_digest` | `==` |

`random` is a predictable generator (Mersenne Twister) made for simulations. After enough outputs, the next ones can be predicted.

---

## 5. Password storage

| Scheme | Verdict |
|---|---|
| Plain text, base64, reversible encryption | Never |
| `md5(pw)`, `sha1(pw)`, `sha256(pw)` (even with a salt) | Never: GPUs try billions of guesses per second |
| `hashlib.pbkdf2_hmac("sha256", pw, salt, iterations)` | Acceptable with a high iteration count (OWASP has recommended hundreds of thousands for PBKDF2-HMAC-SHA256; check the current number) |
| `hashlib.scrypt(pw, salt=..., n=2**14+, r=8, p=1)` | Good: memory-hard, in the standard library |
| Argon2id (`argon2-cffi`), bcrypt (`bcrypt`) | Good: widely used libraries (verify current parameters with the library docs) |

Store **everything needed to verify** in one string: scheme, parameters, salt and hash (`scrypt$16384$8$1$<salt>$<hash>`). Then you can **upgrade on login**: the moment a user logs in, you know the plain password, so if the stored hash uses an old scheme, rehash it with the current one. That is how a company moves from SHA-1 to scrypt without a password reset for everyone (exercise 3).

**Oracle connection.** In chapter 15 you saw why unsalted Oracle 10g verifiers made default-password lists work. Salting each password separately is the fix, and it is the same fix here.

See the attacker's view in the [password-hash cracking lab](../../appsec-course/10-api-authentication/labs/password-hash-cracking/README.md).

---

## 6. JWT HS256 by hand, and the attacks it must reject

A JWT is `base64url(header).base64url(payload).base64url(signature)`. The header says `{"alg": "HS256"}`, but **the header is attacker-controlled**. The classic attacks:

| Attack | How it works | Defence (exercise 4) |
|---|---|---|
| `alg: none` | Remove the signature, set `alg` to `none`; a careless library accepts it | Allow exactly one algorithm; never read it from the token |
| RS256 → HS256 confusion | The server's **public** RSA key is used as an HMAC secret to forge tokens | Same: fixed algorithm, keys typed by algorithm |
| Edited payload | Change `"role": "user"` to `"admin"` | Verify the signature **before** reading claims |
| Expired / not yet valid | Reuse an old token | Check `exp` (required) and `nbf`, with a small leeway |
| Token for another API | A token issued for service A is replayed at service B | Check `aud` (and `iss`) |
| Weak HS256 key | Short secret brute-forced offline from one token | At least 32 random bytes from `secrets` |

In production use a maintained library with an explicit list: for example PyJWT's `jwt.decode(token, key, algorithms=["HS256"], audience="fake-api")` (verify the API for your version). Writing the verifier once by hand shows you exactly what that `algorithms=[...]` argument protects. Go deeper in [API authentication](../../appsec-course/10-api-authentication/README.md) and its [JWT attacks lab](../../appsec-course/10-api-authentication/labs/jwt-attacks/README.md).

---

## 7. TLS in Python

```python
import ssl
ctx = ssl.create_default_context()        # trusted CAs, CERT_REQUIRED, check_hostname=True
print(ctx.verify_mode.name, ctx.check_hostname, ctx.minimum_version.name)
# CERT_REQUIRED True TLSv1_2              (this Python 3.11 build; defaults depend on your Python/OpenSSL)

# Private CA (for example the company's internal CA): ADD trust, do not remove checks.
ctx = ssl.create_default_context(cafile="internal-ca.pem")
```

| Never | Why | Instead |
|---|---|---|
| `ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE` | Anyone on the path can impersonate the server (man-in-the-middle) | Fix the certificate or add the right CA |
| `requests.get(url, verify=False)` | Same, and it hides the warning in logs | `verify="internal-ca.pem"` |
| `ssl._create_unverified_context()` | Same, with a scarier name | Same |
| `PYTHONHTTPSVERIFY=0`, `CURL_CA_BUNDLE=""` | Turns verification off for the whole process | Remove it from the environment |

A scanner rule for "verification turned off" is a good addition to your chapter 15 `ast` scanner: look for `verify=False` and `CERT_NONE`.

---

## 8. Run the real library: `cryptography`

> **Run the real library.** The standard library has no AES. For encryption, use the `cryptography` package and its high-level APIs. The names below match recent versions; **verify with the docs for your version**.
>
> ```powershell
> python -m pip install cryptography
> ```
>
> ```python
> from cryptography.fernet import Fernet
> key = Fernet.generate_key()                 # store in a vault/KMS; never in code
> f = Fernet(key)
> token = f.encrypt(b"FAKE card note")        # AES-128-CBC + HMAC-SHA256, with a timestamp
> f.decrypt(token, ttl=3600)                  # raises InvalidToken if changed or too old
>
> import os
> from cryptography.hazmat.primitives.ciphers.aead import AESGCM
> key = AESGCM.generate_key(bit_length=256)
> nonce = os.urandom(12)                      # NEVER reuse a nonce with the same key
> ct = AESGCM(key).encrypt(nonce, b"FAKE secret", b"record-id-42")   # the last argument is authenticated, not encrypted
> AESGCM(key).decrypt(nonce, ct, b"record-id-42")
>
> from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
> priv = Ed25519PrivateKey.generate()
> sig = priv.sign(b"release-1.4.2.tar.gz sha256=...")
> priv.public_key().verify(sig, b"release-1.4.2.tar.gz sha256=...")   # raises InvalidSignature if wrong
> ```
>
> The `hazmat` ("hazardous materials") name is a warning: these modules are easy to misuse. Prefer Fernet or AES-GCM with random nonces. Never use ECB mode. Never invent padding or a "custom" algorithm. Then have someone review it.

The exercises use only HMAC, hashing and the KDFs in the standard library. That is deliberate: there is **no hand-rolled cipher** anywhere in this course.

---

## 9. Key management basics

| Question | Good answer |
|---|---|
| Where is the key? | AWS KMS, Azure Key Vault, Google Cloud KMS, an HSM, or HashiCorp Vault. Not in code, `.env` files in git, images or logs |
| Who can use it? | A narrow IAM role / managed identity; key use is logged (CloudTrail, Key Vault diagnostics) |
| How is data encrypted? | **Envelope encryption**: a data key encrypts the data; KMS encrypts the data key. The plaintext key exists only briefly in memory |
| Rotation? | Scheduled rotation in KMS. For HMAC secrets and JWT keys, support two keys at once (`kid`, or the list of secrets in exercise 2) so you can rotate without downtime |
| Separation? | The audit-log HMAC key is **not** on the host that writes the log; backups and their keys are stored apart (the same rule as the Oracle wallet) |

**Post-quantum note.** A large enough quantum computer would break RSA and elliptic-curve signatures and key exchange. Hashes, HMAC and AES-256 stay safe with large enough sizes. Attackers can record encrypted traffic today and decrypt it later ("harvest now, decrypt later"). So organisations are building crypto inventories and moving to NIST's post-quantum standards (ML-KEM, ML-DSA). See [running a PQC migration programme](../../cybersecurity-track/17-security-program-and-policy/06-post-quantum-migration-program.md). The [PQC inventory script](../../cybersecurity-track/17-security-program-and-policy/lab/pqc_inventory.py) in that lab is good Python practice too.

---

## 10. Scenario: the audit trail the attacker tried to clean

**Situation.** At a FAKE company, an attacker got onto a jump host with a DBA's session and ran `GRANT DBA TO RPT_USER` at 23:59. Then they edited the local audit file to make the line look like a harmless `GRANT SELECT`. Their thinking was simple: if the log says nothing happened, nobody investigates.

**What a signed, chained log shows.** The file's entries are hash-chained and HMAC-signed with a key that lives in KMS, not on the host. The attacker edited the entry and even recomputed its SHA-256. Verification still says `entry 2: bad mac`, because they cannot compute the HMAC without the key. Had they deleted the line instead, it would say `chain broken` plus a sequence gap. Had they cut off the end of the file, the **anchor** (the last sequence number and hash, shipped to the SIEM every minute) shows `log truncated or rewritten`.

**Response.** Treat the verification failure as evidence of tampering. Preserve the file and compute its hash for chain of custody (exercise 1). Compare with the copy in the SIEM. Then pivot to the database side: the [database audit lab](../../cybersecurity-track/11-database-security/lab/audit_analyzer.py) flags privileged grants outside the change window.

---

## 11. Exercises

```powershell
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch17-cryptography-done-right -k ex02
Remove-Item Env:PYSEC_ANSWERS
```

| Exercise | What you practise | Hint |
|---|---|---|
| [`ex01_hash_files.py`](exercises/ex01_hash_files.py) | Chunked SHA-256, constant-time verify, a manifest and diff (mini file-integrity monitoring), weak-algorithm check | `iter(lambda: fh.read(n), b"")` |
| [`ex02_webhook_hmac.py`](exercises/ex02_webhook_hmac.py) | HMAC-signed webhooks with timestamp, tolerance window, replay set and secret rotation | Check the signature **before** adding to the replay set |
| [`ex03_password_storage.py`](exercises/ex03_password_storage.py) | scrypt storage format, verifying three schemes, `needs_rehash`, upgrade-on-login, timing-safe unknown users | Store the parameters and salt in the string |
| [`ex04_jwt_verify.py`](exercises/ex04_jwt_verify.py) | base64url, HS256 build and verify, rejecting `alg: none`/other algorithms, bad signatures, `exp`/`nbf`/`aud`/`iss` | Never let the header choose the algorithm |
| **Mini-project:** [`ex05_signed_audit_log.py`](exercises/ex05_signed_audit_log.py) | A hash-chained, HMAC-signed audit log with JSONL storage and tamper detection (edit, delete, reorder, truncate, stolen key + anchor) | `prev` = the previous entry's **stored** hash |

### Demo output (real)

```text
== 1. Encoding is not encryption
  base64: ZGJfcGFzc3dvcmQ9RkFLRS1vbmx5LTEyMw==
  anyone can decode it: b'db_password=FAKE-only-123'

== 2. Hash, HMAC, secrets
  sha256('hello') = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
  HMAC verifies: True | tampered verifies: False
  secrets.token_urlsafe(32) length: 43

== 3. TLS defaults in the ssl module
  verify_mode: CERT_REQUIRED | check_hostname: True | minimum_version: TLSv1_2

== 4. JWT attacks against verify_hs256
  valid token     accepted
  alg none        rejected: alg-not-allowed
  edited payload  rejected: bad-signature
  other key       rejected: bad-signature

== 5. Signed audit log
  intact:           []
  edit + rehash:    ['entry 1: bad mac', 'entry 2: chain broken']
  last entry gone:  ['anchor: log truncated or rewritten']
```

### Now go read and change a real lab

- [JWT attacks lab](../../appsec-course/10-api-authentication/labs/jwt-attacks/README.md): compare its verifier with your exercise 4, and find one check it has that yours does not (or the other way round).
- [Password-hash cracking lab](../../appsec-course/10-api-authentication/labs/password-hash-cracking/README.md): see why your exercise 3 parameters matter.

---

## 12. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| "Encrypted with base64" | Anyone decodes it | Real encryption (Fernet/AES-GCM) or a vault |
| MD5/SHA-1 for integrity or passwords | Collisions; fast cracking | SHA-256 for integrity; scrypt/Argon2/bcrypt for passwords |
| `sig == expected` | Timing side channel | `hmac.compare_digest` |
| `sha256(secret + msg)` | Length extension | `hmac.new(secret, msg, hashlib.sha256)` |
| `random` for tokens | Predictable tokens | `secrets` |
| One global salt, or no salt | One cracked password cracks them all; precomputed tables work | A random salt per password, stored with the hash |
| Trusting the JWT `alg` header | `alg: none`, key confusion | Fixed `algorithms=["HS256"]` |
| Reading claims before verifying | Attacker-controlled data drives decisions | Verify first, then read |
| `verify=False` / `CERT_NONE` "just for testing" | It ships to production | Add the right CA; fail closed |
| Reusing an AES-GCM nonce | Confidentiality and integrity break | Random 96-bit nonce per message, or a library that manages it |
| Key in code or in the same backup as the data | One leak exposes everything | KMS / Key Vault, separate storage, rotation |
| Writing your own cipher | It will be broken | Reviewed libraries, high-level APIs |

---

## 13. Interview questions

<details><summary><b>Q1. Explain encoding, hashing, encryption and signing in one minute.</b></summary>

Encoding changes representation and anyone can reverse it (base64). Hashing makes a fixed-size fingerprint that cannot be reversed, but anyone can compute it. It detects changes but proves nothing about who made them. Encryption hides content from anyone without the key; use authenticated encryption so changes are detected too. Signing proves who produced a message: a private key signs, and anyone with the public key verifies. HMAC is the shared-key version of that integrity and authenticity.
</details>

<details><summary><b>Q2. How should an application store passwords?</b></summary>

With a slow, salted, memory-hard password hash: Argon2id, scrypt or bcrypt (or PBKDF2 with a high iteration count where FIPS requires it). Use a unique random salt per password. Store the scheme and parameters with the hash. Compare in constant time. Upgrade old hashes when users log in. Add rate limiting and MFA, check new passwords against breached-password lists, and never log passwords.
</details>

<details><summary><b>Q3. What is the `alg: none` JWT attack, and how do you prevent it?</b></summary>

The attacker changes the header to `alg: none`, removes the signature, and edits the claims. A library that trusts the header skips verification. Prevent it by passing an explicit allowlist of algorithms to the verifier (`algorithms=["RS256"]`), typing keys by algorithm, and rejecting anything else. The related RS256 → HS256 confusion is blocked the same way.
</details>

<details><summary><b>Q4. Why `hmac.compare_digest` instead of `==`?</b></summary>

`==` on strings or bytes can return as soon as it finds the first different byte, so the time taken leaks how many leading bytes were right. Over many requests, an attacker could recover a valid MAC byte by byte. `compare_digest` takes time that does not depend on where the difference is.
</details>

<details><summary><b>Q5. A developer sets `verify=False` because the internal API has a self-signed certificate. What do you suggest?</b></summary>

Keep verification on and trust the right CA: `verify="internal-ca.pem"` (or `create_default_context(cafile=...)`). Better, issue the service a certificate from the company's internal PKI or a managed certificate service. Disabling verification allows a man-in-the-middle on any network path, and the "temporary" flag usually ships.
</details>

<details><summary><b>Q6. How do you make an audit log tamper-evident?</b></summary>

Chain each entry to the previous one with a hash, so edits, deletions and reordering break the chain. MAC or sign each entry with a key the log host cannot read (KMS), so an attacker cannot recompute valid entries. Regularly ship an anchor (the latest sequence number and hash) to a separate system such as the SIEM or WORM storage, so truncation or a full rewrite is detected too. Then verify automatically and alert on failure.
</details>

<details><summary><b>Q7. What changes with post-quantum cryptography, and what should a security team do now?</b></summary>

Shor's algorithm on a large quantum computer would break RSA and ECC: key exchange and signatures. Symmetric crypto and hashes need at most larger sizes. Because of "harvest now, decrypt later", long-lived secrets are at risk today. Build a crypto inventory (where RSA/ECC is used, by what, with what data lifetime). Ask vendors for roadmaps. Prefer crypto-agile designs. Plan migration to the NIST standards (ML-KEM, ML-DSA), often in hybrid mode first.
</details>

---

## 14. Checklist

- [ ] I can say which of encoding, hash, HMAC, encryption or signature fits a given problem.
- [ ] I use `secrets` for tokens and `hmac.compare_digest` for comparisons.
- [ ] `-k ex01` to `-k ex04` pass against my own files.
- [ ] My signed audit log detects edits, deletions, reordering, truncation, and (with the anchor) a key thief.
- [ ] I know why the stdlib has no AES and which `cryptography` APIs to use instead.
- [ ] I would reject `verify=False`, `CERT_NONE`, `alg: none` and MD5 passwords in a code review, and explain why.
- [ ] I know where keys should live and how envelope encryption works.

---

## 15. References

- [`hashlib`](https://docs.python.org/3/library/hashlib.html), [`hmac`](https://docs.python.org/3/library/hmac.html), [`secrets`](https://docs.python.org/3/library/secrets.html), [`ssl`](https://docs.python.org/3/library/ssl.html) (Python docs)
- [`cryptography` documentation](https://cryptography.io/): Fernet, AEAD, Ed25519 (verify for your version)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html) and [RFC 8725: JWT Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [RFC 2104: HMAC](https://www.rfc-editor.org/rfc/rfc2104) and [RFC 7518: JSON Web Algorithms](https://www.rfc-editor.org/rfc/rfc7518)
- [NIST SP 800-63B: Digital Identity Guidelines (authenticators)](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [NIST post-quantum cryptography standards (FIPS 203, 204, 205)](https://csrc.nist.gov/projects/post-quantum-cryptography)
- In this repo: [authentication defences and token storage](../../appsec-course/10-api-authentication/03-authentication-defenses-and-token-storage.md), [post-quantum migration programme](../../cybersecurity-track/17-security-program-and-policy/06-post-quantum-migration-program.md)

---

[← Chapter 16: Cloud automation and misconfiguration checks](../ch16-cloud-automation-and-misconfig-checks/README.md) · [Course home](../README.md) · [Chapter 18: Python for AI security →](../ch18-python-for-ai-security/README.md)
