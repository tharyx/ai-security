# Chapter 07: Regex, Hashing and Secrets

> **Chapter 07** · ~4.5 hours · Prerequisites: [ch06](../ch06-exceptions-validation-and-safe-sql/README.md) · Part of [Python for Security](../README.md)
> **You will:** find secrets and email addresses in text with regular expressions, fingerprint data with SHA-256, sign and verify it with HMAC, and create tokens with `secrets`, never `random`.

| | |
|---|---|
| **Exercise** | [`exercises/ex07_regex_hashing.py`](exercises/ex07_regex_hashing.py) (answer: [`solutions/ex07_regex_hashing.py`](solutions/ex07_regex_hashing.py)) |
| **Check** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch07-regex-hashing-and-secrets -v` |
| **Mini-project** | [`exercises/ex07_project_repo_secret_scanner.py`](exercises/ex07_project_repo_secret_scanner.py) (answer: [`solutions/ex07_project_repo_secret_scanner.py`](solutions/ex07_project_repo_secret_scanner.py)) |
| **Bash** | `PYSEC_ANSWERS=exercises python -m pytest python-for-security-course/ch07-regex-hashing-and-secrets -v` |

---

## In one minute

- `re.search(pattern, text)` finds a match anywhere; `re.sub(pattern, "[EMAIL]", text)` replaces. Write patterns as **raw strings** `r"..."` so backslashes stay as typed.
- A **hash** (`hashlib.sha256`) is a fingerprint: same bytes in, same 64 hex characters out; change one byte and it is completely different. It proves **integrity**, not who made the data.
- An **HMAC** (`hmac.new(key, msg, sha256)`) is a hash with a secret key. Only someone with the key can make a valid tag, so it proves integrity **and** origin. Compare tags with `hmac.compare_digest`, never `==`.
- **Tokens, API keys, reset links:** `secrets.token_urlsafe(32)`. The `random` module is predictable and must never be used for anything secret.
- **Passwords** are not stored with plain SHA-256. Use a slow password hash (`hashlib.scrypt`, `hashlib.pbkdf2_hmac`, or a library such as argon2).

---

## Why a security engineer cares

- Secret scanning, log redaction, integrity checks, signed approvals and session tokens are daily security work, and all of them are regex, `hashlib`, `hmac` or `secrets`.
- The bugs here are quiet: `random` tokens, `==` on tags, fast hashes for passwords, unanchored validation regexes, ReDoS.
- Model and dataset integrity (is this the model we approved?) is a hashing problem.

---

## 1. The idea, compared with what you know

| Oracle / shell | Python | Note |
|---|---|---|
| `REGEXP_LIKE(s, '^[a-z]+$')` | `re.fullmatch(r"[a-z]+", s)` | `fullmatch` = whole string; `search` = anywhere; `match` = from the start only |
| `REGEXP_REPLACE(s, pat, '[X]')` | `re.sub(pat, "[X]", s)` | |
| `REGEXP_SUBSTR` | `re.findall(pat, s)` | Returns every match as a list |
| `grep -E 'AKIA[0-9A-Z]{16}'` | `re.compile(r"AKIA[0-9A-Z]{16}")` | Compile once, reuse many times |
| `grep -i` | `re.IGNORECASE` | |
| `STANDARD_HASH(x, 'SHA256')` / `DBMS_CRYPTO.HASH` | `hashlib.sha256(b).hexdigest()` | Works on **bytes**: `"text".encode()` first |
| `sha256sum file` | `hashlib.sha256(Path(f).read_bytes()).hexdigest()` | Same output as the shell tool |
| `DBMS_CRYPTO.MAC(..., HMAC_SH256, key)` | `hmac.new(key, msg, hashlib.sha256).hexdigest()` | |
| `DBMS_RANDOM.STRING` | **not** `random.choice` | Neither is cryptographically secure |
| `DBMS_CRYPTO.RANDOMBYTES` | `secrets.token_bytes`, `secrets.token_urlsafe` | Uses the operating system's secure source |
| Oracle password verifiers (salted, slow) | `hashlib.scrypt`, `hashlib.pbkdf2_hmac` | Slow on purpose to resist guessing |

**Str versus bytes.** Hash and HMAC functions take bytes. `"abc".encode("utf-8")` gives `b"abc"`. Mixing them gives `TypeError: Strings must be encoded before hashing`.

---

## 2. Code to type and run

```python
import re, hashlib, hmac, secrets

text = "deploy with password=FAKE-pass-123, key AKIAIOSFODNN7EXAMPLE, mail ops@example.com"

re.search(r"\bAKIA[0-9A-Z]{16}\b", text).group()        # 'AKIAIOSFODNN7EXAMPLE' (AWS's documented example key)
re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", text)       # ['ops@example.com']
re.sub(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", "[EMAIL]", text)

hashlib.sha256(b"approved model v1").hexdigest()[:16]   # '6706fe5877012556'
hashlib.sha256(b"approved model v2").hexdigest()[:16]   # completely different

key = b"FAKE-lab-key"
tag = hmac.new(key, b"model=v1", hashlib.sha256).hexdigest()
hmac.compare_digest(tag, hmac.new(key, b"model=v1", hashlib.sha256).hexdigest())   # True
hmac.compare_digest(tag, hmac.new(key, b"model=v2", hashlib.sha256).hexdigest())   # False

secrets.token_urlsafe(32)          # 43 random URL-safe characters, different every time
```

**Why `random` is wrong for tokens.** Python's `random` uses the Mersenne Twister. It is fast and fine for simulations, but after seeing about 624 outputs an attacker can predict every future value. A password-reset token made with `random` can be guessed. `secrets` reads the operating system's cryptographic random source.

---

## 3. Exercise: a tiny secret scanner and a signed approval

### Exercises at a glance

| Exercise | What you practise | Hint |
|---|---|---|
| `ex07_regex_hashing.py`: `SECRET_PATTERNS`, `EMAIL_RE` | raw-string regexes, `re.IGNORECASE` | Do not match "the password policy" |
| `ex07_regex_hashing.py`: `find_secrets` / `redact_emails` | `search`, `sub` | Sorted labels |
| `ex07_regex_hashing.py`: `sha256_hex`, `sign`, `verify` | `hashlib`, `hmac`, `compare_digest` | Bytes in, hex out |
| `ex07_regex_hashing.py`: `new_token` | `secrets`, never `random` | `token_urlsafe` |
| Mini-project `ex07_project_repo_secret_scanner.py` | `rglob`, `finditer`, stable SHA-256 ids, a baseline | The id must not include the line number |

Work in `exercises/`; the answers in `solutions/` are for comparing **after** you try. How to run the checks: [chapter 00](../ch00-setup-and-how-to-learn/README.md#7-how-to-do-the-exercises).

Open [`exercises/ex07_regex_hashing.py`](exercises/ex07_regex_hashing.py):

| Task | Job |
|---|---|
| Add `PASSWORD_ASSIGNMENT` to `SECRET_PATTERNS` | Matches `password=`, `passwd:`, `PWD: ...` in any case, but **not** the sentence "the password policy is long" |
| Write `EMAIL_RE` | Matches `ops@example.com` and `a.b+tag@mail.example.com` |
| `find_secrets(text)` | Sorted labels of the patterns that match |
| `redact_emails(text)` | Every email becomes `[EMAIL]` |
| `sha256_hex`, `sign`, `verify` | Fingerprint; HMAC tag; constant-time check |
| `new_token()` | `secrets.token_urlsafe` |

Two tests look **inside** your functions: `verify` must call `compare_digest`, and `new_token` must use `secrets`, not `random`. They read the function's compiled list of names (`__code__.co_names`), so a comment mentioning the right function does not fool them.

---

## 4. Scenario: proving the approved model is the one running

An AI team approves a model file after a security review. Two months later, someone swaps the file on the server for a "faster" version that nobody reviewed. How would you know?

1. **Hash** at approval time: record the SHA-256 of the approved file in the model inventory. At deploy and at start-up, hash the file again and refuse to load it if the value differs. This is how the repo's labs pin fixtures and how a model bill of materials works ([AI DevSecOps](../../06-ai-devsecops/README.md)).
2. **HMAC or a signature** on the approval record itself (`model=helpdesk-v3 sha256=...`): otherwise an attacker who can swap the file can also edit the inventory. With an HMAC only holders of the key can produce a valid record; with a public-key signature anyone can verify but only the approver can sign (the real-world choice, for example with Sigstore; verify details at the source).

The demo shows step 2 in miniature: it signs the config, flips `debug` to `False`, and the HMAC check fails.

---

## 5. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| `"\d+"` without `r` | Works by luck, then `"\b"` silently means backspace | Always `r"..."` for patterns |
| `re.match` when you meant "anywhere" | Misses matches not at the start | `re.search`, or `re.fullmatch` for validation |
| Regex validation without anchors | `[a-z]+` "matches" `abc'; DROP` because part of it matches | `re.fullmatch` |
| Patterns that backtrack badly (`(a+)+$`) | ReDoS: one crafted string takes minutes | Simple patterns, length limits before regex |
| `tag == expected` | Timing can leak how many characters matched | `hmac.compare_digest` |
| `random.choice` / `random.randint` for tokens | Predictable tokens | `secrets` |
| `sha256(password)` for storage | Fast to brute force with GPUs; no salt means identical passwords share a hash | `scrypt` / `pbkdf2_hmac` / argon2 with a per-user salt |
| Hashing alone to prove "who sent it" | Anyone can recompute a plain hash after editing | HMAC or a signature |
| Committing the HMAC key next to the code | The key is no longer secret | Load it from a vault or environment at run time |

---

## Mini-project: A folder secret scanner with a baseline

Grow the ex07 scanner into a tool you could run in CI on a repository folder.

| Function | Job |
|---|---|
| `finding_id(source, rule, raw_match)` | First 16 hex characters of SHA-256 over `source:rule:match`. Stable: moving a line does not change it |
| `scan_text(text, source)` | One finding per match with file, line number, rule, **masked** match and id |
| `scan_folder(folder, baseline=frozenset())` | Walk every file with `rglob`, skip binaries, use forward-slash relative paths, drop ids in the baseline |
| `exit_code(findings)` | `1` if anything is left |

A **baseline** is how real scanners handle known false positives (a documented example key, a test fixture): you review the finding once, store its id, and only new findings fail the build. Store ids, never the secrets themselves. In a real repo, run a maintained scanner too ("Run the real library" below).

```powershell
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch07-regex-hashing-and-secrets -k project -v
python python-for-security-course/ch07-regex-hashing-and-secrets/exercises/ex07_project_repo_secret_scanner.py
Remove-Item Env:PYSEC_ANSWERS
```

Expected output of the finished file (real output of `solutions/ex07_project_repo_secret_scanner.py`):

```text
src/settings.txt 2 PASSWORD_ASSIGNMENT ********************-123 e0daed883eb20de8
src/settings.txt 3 AWS_ACCESS_KEY ****************MPLE e1d810be68edec59
```

> **Run the real library (optional).** Maintained secret scanners such as gitleaks, detect-secrets or trufflehog ship hundreds of rules, entropy checks and baselines; for password hashing use a maintained argon2 library (`argon2-cffi`). Install and flags differ by version: verify with the docs for your version. Chapter 17 covers cryptography in depth.

---

## Use it in a repo lab

The point of this course is to read and change the repo's labs. After this chapter, open one of these, run its demo and tests, then make **one** small change, predict the effect, run the tests and undo it.

| Lab | What to look for |
|---|---|
| [AI DevSecOps: CI/CD](../../06-ai-devsecops/cicd/README.md) | Find the secret-scanning step and compare its rules with yours |
| [Password storage](../../appsec-course/14-api-defenses-data-security-and-headers/labs/password-storage/README.md) | Slow, salted password hashes in practice |
| [Vault secrets for APIs](../../appsec-course/15-implementing-api-security-mechanisms/labs/vault-secrets-for-apis/README.md) | Where keys should live instead of in code |

---

## 6. Interview questions

<details><summary><b>Q1. Hash, HMAC, encryption, signature: what does each give you?</b></summary>

A **hash** gives integrity against accidents and lets you compare files (no key; anyone can recompute it). An **HMAC** gives integrity and origin between parties who share a secret key. A **digital signature** gives integrity and origin that anyone can verify with a public key, and the signer cannot easily deny it. **Encryption** gives confidentiality; on its own it does not prove the data was not changed (use authenticated encryption such as AES-GCM for both).
</details>

<details><summary><b>Q2. Why must tokens come from `secrets` and not `random`?</b></summary>

`random` is a deterministic generator designed for simulations; its internal state can be reconstructed from its outputs, so future tokens can be predicted. `secrets` uses the operating system's cryptographically secure generator. This is CWE-338 (use of a weak PRNG). In Oracle terms: `DBMS_RANDOM` is not for secrets, `DBMS_CRYPTO.RANDOMBYTES` is.
</details>

<details><summary><b>Q3. Why use `compare_digest` instead of `==` for tags and tokens?</b></summary>

`==` stops at the first different character, so a response that takes slightly longer means more characters matched. Measured over many tries, that can leak a valid tag one character at a time. `compare_digest` takes the same time whatever the input. It is cheap, so use it for every secret comparison.
</details>

<details><summary><b>Q4. How would you store user passwords in a new Python service?</b></summary>

Never encrypted (reversible) and never with a plain fast hash. Use a slow, salted password-hashing function: argon2id (via a maintained library) or scrypt or PBKDF2 with a high work factor from `hashlib`, with a random per-user salt from `secrets`. Store the algorithm and parameters with the hash so you can raise the cost later. Better still, avoid storing passwords at all by using the company identity provider.
</details>

<details><summary><b>Q5. What are the limits of a regex secret scanner?</b></summary>

It finds only known formats, misses secrets split across lines or encoded (base64), and produces false positives (example keys, test data). Use it as one layer: pre-commit and CI scanning with maintained rule sets, entropy checks, push protection on the git host, and, above all, short-lived credentials from a vault so a leaked secret expires quickly. When a real secret is found, rotate it first; deleting the commit is not enough.
</details>

<details><summary><b>Q6. What is ReDoS?</b></summary>

Regular-expression denial of service: some patterns with nested repetition take exponential time on crafted input, so one request can pin a CPU. Defend with simple patterns, input length limits before matching, timeouts, and tests with long hostile strings. It matters for AI guardrails too: input filters are often regexes running on every prompt.
</details>

---

## 7. Checklist

- [ ] `-k ex07` passes against my own file, including the two "look inside" tests.
- [ ] I computed `sha256sum` (or `Get-FileHash -Algorithm SHA256` in PowerShell) of one data file and matched it with Python.
- [ ] I can explain hash vs HMAC vs signature with the "approved model" scenario.
- [ ] My mini-project passes and I can explain why the finding id leaves out the line number.

## References

- Python docs, `re` (regular expressions) and the Regular Expression HOWTO: https://docs.python.org/3/library/re.html · https://docs.python.org/3/howto/regex.html
- Python docs, `hashlib`, `hmac`, `secrets`: https://docs.python.org/3/library/hashlib.html · https://docs.python.org/3/library/hmac.html · https://docs.python.org/3/library/secrets.html
- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- OWASP Secrets Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
- CWE-338 Use of Cryptographically Weak PRNG: https://cwe.mitre.org/data/definitions/338.html
- AWS documentation example access key `AKIAIOSFODNN7EXAMPLE` (a published fake), AWS IAM user guide: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html

---

[← Chapter 06: Exceptions, validation and safe SQL](../ch06-exceptions-validation-and-safe-sql/README.md) · [Course home](../README.md) · [Chapter 08: Testing with pytest and reading a lab →](../ch08-testing-with-pytest-and-reading-a-lab/README.md)
