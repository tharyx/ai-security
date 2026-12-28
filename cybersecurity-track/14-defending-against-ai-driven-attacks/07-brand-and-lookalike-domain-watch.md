# 07. Brand and look-alike domain watch

> **Module:** 14 · Defending Against AI-Driven Attacks · **Week:** 17 · **Time:** ~4 hours
> **You will:** generate the look-alike domains an attacker would register for your brand; find the ones that are live using certificate transparency, RDAP registration age and reputation feeds; read infostealer exposure counts for your domain; score and rank the results; run the triage, blocking and takedown workflow; and do all of it under a **scoped privacy exception** that lets only public brand data leave the organisation, with API keys from environment variables only.
> **Certification map:** Security+ (social engineering, typosquatting, threat intelligence); CySA+ (threat intelligence, attack surface monitoring); RFC 6962 / RFC 9162 (certificate transparency); RFC 9082 / RFC 9083 (RDAP); Unicode TR39 (confusables).
> **Lab:** [`lab/brand_lookalikes.py`](lab/brand_lookalikes.py), [`lab/brand_watch.py`](lab/brand_watch.py), [`lab/brand_watch_fixtures.py`](lab/brand_watch_fixtures.py), [`lab/brand_watch_demo.py`](lab/brand_watch_demo.py).

The lab is offline. The brand is the made-up `examplebank.example`, every name is under a reserved TLD (`.example`, `.test`, `.invalid`), and every feed response is a FAKE fixture. Do not run look-alike checks against brands you do not own or have permission to monitor.

---

## In one minute

- AI makes phishing pages, lure e-mails and fake support sites cheap to produce ([lesson 01](01-what-ai-changes-for-attackers.md#21-speed-and-scale-at-each-stage)). They still need a **domain** that looks like yours. Watching for those domains is one of the few places you see the attack **before** the first e-mail lands.
- The pipeline: **generate** look-alikes (typos, homoglyphs, IDN/punycode, TLD swaps, added words such as `-login`) → **certificate transparency** (who just got a TLS certificate for a name like yours) → **RDAP** (how old is the registration) → **URL-scan / reputation** (is it serving a phishing kit) → **infostealer exposure counts** (how many of your users' credentials are already circulating).
- Score it: **new + certificate issued + looks like the brand + bad reputation = high**. In the lab, three of five registered look-alikes are high, one is medium, one is low, and 49 unregistered close look-alikes are listed for defensive registration.
- It runs under a **scoped privacy exception**: only the public brand domains and the look-alike names leave the organisation. Never internal hostnames (even under your own domain), e-mail addresses, IPs or user data. The lab's privacy gate refuses everything else and logs what it sent.
- API keys come **only from environment variables**, and are never printed, logged or stored. In the lab the key object redacts itself, and a log filter removes the value from any log line.

---

## 1. Why it matters in a SOC / cloud-security job

You will meet look-alike domains in four kinds of ticket:

1. **Phishing reports:** a user forwards a mail from `examp1ebank.example`. The question is not only "block this one" but "what else did the same actor register?".
2. **Customer fraud:** customers are sent to a fake login or "support" page. Fraud and customer-service teams see it first; the SOC is asked to take it down.
3. **Executive and vendor impersonation:** the look-alike domain carries the deepfake meeting invite or the changed bank details ([lesson 06](06-deepfakes-liveness-and-kyc-fraud.md#25-process-controls-that-work-whatever-the-detector-says)).
4. **Credential exposure:** infostealer logs contain your users' saved passwords and session cookies for your real login page. Counts tell you the size of the problem; your identity team fixes it.

AI-written lures read well, so "spot the bad grammar" is not a control ([module 16, lesson 01](../16-ai-assisted-security-testing/01-how-attackers-use-ai-phishing-vishing-smishing.md#23-what-works-behaviour-and-context)). The **domain** is one of the few hard facts an attacker cannot make perfect.

---

## 2. Understand it

### 2.1 The pipeline

| Stage | Question | Typical source (verify current terms and limits) | Output |
|---|---|---|---|
| 1. Generate | Which names would an attacker register? | A generator such as dnstwist, or your own code | Candidate list with the fuzzer that made each one |
| 2. Certificate transparency | Did anyone get a TLS certificate for a name like ours? | CT log search (crt.sh-style web and JSON interface) or a CT log stream | Names, issue dates, issuers |
| 3. RDAP | Is it registered, and how new is it? | RDAP servers of the registries (bootstrap through IANA) | Registration date, registrar, abuse contact |
| 4. URL scan / reputation | Is it serving something bad? | URL-scan services, safe-browsing and reputation lookups | Verdict and evidence |
| 5. Exposure | Are our users' credentials already stolen? | Credential-exposure / infostealer-log feeds for your domain | **Counts** only |
| 6. Score, triage, act | What do we do first? | Your scoring rules | Ranked list, block, monitor, takedown draft |

Each stage cuts the list. In the lab: 63 generated candidates plus one found only in CT, 5 registered look-alikes after RDAP, 3 high after scoring.

### 2.2 Look-alike generation

| Fuzzer | Example (lab brand `examplebank`) | Why attackers use it |
|---|---|---|
| **Omission** | `exampleban`, `exmplebank` | One missing letter is rarely noticed |
| **Repetition** | `exampplebank` | Looks like a typo the reader's brain corrects |
| **Transposition** | `exampelbank` | Two swapped letters read the same at speed |
| **Homoglyph (ASCII)** | `examp1ebank` (one for l), `exarnplebank` (r n for m) | Looks identical in many fonts, especially in a mail client |
| **Homoglyph (IDN)** | `еxamplebank` with a **Cyrillic** first letter, sent as `xn--xamplebank-jsi` | Can be pixel-identical; the punycode form is what DNS, RDAP and CT logs use |
| **Hyphenation** | `example-bank` | Looks like an official variant |
| **Added words** | `examplebank-login`, `secure-examplebank`, `-support`, `-verify`, `-account` | Matches the lure: "log in to verify your account" |
| **TLD swap** | `examplebank.test` (real life: `.com`, `.net`, `.co`, `.app`, country codes) | Cheap, and many users do not look at the TLD |

Notes:

- **IDN and punycode.** An internationalised domain name (IDN) is stored in DNS as ASCII starting with `xn--` (punycode). Python's standard library converts both ways (`"еxamplebank.example".encode("idna")`; the lab uses `encodings.idna`, which implements IDNA 2003; registries apply IDNA 2008 and their own script rules, so some generated IDNs cannot be registered). Search CT and RDAP with the **ASCII** form, show analysts **both**.
- **Mixed script** (Latin plus Cyrillic in one label) is a strong signal. Browsers often show the punycode form for such names instead of the Unicode one, but the rules differ between browsers and mail clients (verify for yours). The Unicode confusables data (TR39) lists which characters look alike.
- **Generators.** dnstwist is the best-known open-source generator (fuzzers, DNS and WHOIS checks, fuzzy page hashing); check its current features at source. Use any generator only for brands you own or are authorised to protect.
- **Similarity.** Undo the homoglyphs first ("skeleton"), then compare with the brand. In the lab `examp1ebank`, `exarnplebank` and the Cyrillic version all score 1.00.

### 2.3 Certificate transparency (CT)

Public certificate authorities log every TLS certificate they issue in **CT logs** (RFC 6962; version 2 is RFC 9162), and browsers expect certificates to be logged. Phishing sites need HTTPS to look real, so a new certificate for a look-alike name is often the **first public sign** of an attack, sometimes days before the first mail.

- **Keyword search** (crt.sh-style: search the certificate names for `%examplebank%`) finds names you did not predict, such as `secure-examplebank-portal.test` in the lab. It does **not** find `examp1ebank`, because the keyword is not in the name.
- **Exact-name lookup** for each registered candidate catches the homoglyph and IDN names. The lab does both.
- **Your own certificates** show up too (`www.` and `mail.` of the real domain). Exclude them, but keep the list: a certificate for your domain that **you** did not request is its own incident.
- crt.sh is a free community service with rate limits and occasional slowness; for continuous monitoring use a CT log stream or a commercial monitor (verify current options). Free certificate authorities issue in minutes, so check daily or faster.

### 2.4 RDAP: registration age

**RDAP** (Registration Data Access Protocol, RFC 9082 and RFC 9083) is the structured, JSON successor to WHOIS. Find the right server through IANA's bootstrap files, or a bootstrap redirector. ICANN made RDAP the definitive source for generic top-level domains in 2025, when WHOIS obligations for those registries ended (verify the current policy; country-code registries follow their own rules).

| Field | Use |
|---|---|
| **Registration date** | The strongest single signal: most phishing domains are used within days of registration |
| **Registrar** | Where to send the takedown request |
| **Abuse contact** | The address for that request |
| **Registrant** | Usually redacted for privacy. Do not expect a name |
| **Status** | `clientHold` / `serverHold` can mean the registrar already acted |

No RDAP record means "not registered" (or not visible). For very close names, that is a **defensive registration** decision for the brand owner, not a SOC alert.

### 2.5 URL scan and reputation

A URL-scan service loads the page in a sandbox and returns screenshots, the page's requests and a verdict. Reputation and safe-browsing services return what others have already seen.

- **Privacy:** many URL-scan services make submissions **public** unless you choose unlisted or private visibility. A public scan of a URL that contains a token, an e-mail address or an internal path publishes it. Submit only the look-alike domain or its root URL, with non-public visibility where the service offers it (verify each service's options).
- **No verdict is not "clean".** A brand-new domain has no history ([module 15, lesson 03: enrichment without leaking](../15-ai-for-security-operations/03-threat-intel-with-ai.md#26-enrichment-without-leaking)).
- **Parked pages change.** A parked domain with an **MX record** can send and receive mail today and serve a kit tomorrow. Keep monitoring.

### 2.6 Infostealer exposure counts

Infostealer malware (see the [attack taxonomy: infostealers](../../cheat-sheets/03-attacks-and-detection-signals.md#infostealers)) steals saved passwords, cookies and session tokens from infected personal and work devices. The logs are sold and shared. Credential-exposure services index them and let a **verified domain owner** ask "how many records mention our login domain?".

| Do | Do not |
|---|---|
| Query with your **public** brand domain, through a reputable provider, under contract | Buy or download stolen logs yourself |
| Store **counts** and dates (`records_30d`, `unique_accounts`, `first_seen`) | Pull usernames and passwords into tickets, chat or an AI assistant |
| Hand the account list to the identity team through the provider's secure export | Send user identifiers to a feed to "check them" |
| Act: force password reset, **revoke sessions and tokens** ([lesson 03](03-exposure-and-identity-revocation.md)), check for new MFA methods | Assume a password reset ends a stolen session cookie |

The lab's fake feed also returns sample usernames. The pipeline keeps only the three count fields (data minimisation), and a test proves the usernames never reach the report.

### 2.7 The scoped privacy exception

A SOC agent's default rule is: **nothing about the organisation leaves it** (no internal names in web searches, no uploads of internal files). Brand watch needs a narrow exception, written down and enforced in code:

| Allowed to leave | To which feed | Never allowed |
|---|---|---|
| The public brand domains (`examplebank.example`) | Exposure feed, CT search | Internal hostnames, even under the brand domain (`vpn.corp.examplebank.example`) |
| The brand keyword (`examplebank`) | CT keyword search | E-mail addresses, usernames, employee names |
| Look-alike names you generated or read from the public CT log | RDAP, CT exact lookup, URL scan / reputation | IP addresses (internal or customer) |
| | | Ticket text, alert content, anything from a mailbox |

Write the exception like a policy: **what** may leave (the list above), **to whom** (named services under contract), **why** (brand protection), **who approved it**, and **how it is enforced** (an allow-list gate in front of every call, an outbound log, a test). The lab's `PrivacyGate` is that allow-list. It is an allow-list on purpose: a deny-list of "internal-looking" names would miss the one you did not think of.

**API keys.** Feed keys are secrets. Read them **only** from environment variables (or a secret manager that sets them), never from a file in the repo, never as a command-line argument (it shows up in the process list and shell history). The lab's `ApiKey` object prints as `ApiKey(BRANDWATCH_URLSCAN_KEY=<redacted, 37 chars>)`, refuses to be pickled or turned into JSON, and a `RedactingFilter` on the log handler replaces the value with `<redacted>`. If a key is missing, the keyed feed is **skipped and reported**, not called without a key and not "temporarily" hard-coded.

### 2.8 Triage, blocking and takedown

| Tier (lab rule) | Typical signals | Do now | Owner |
|---|---|---|---|
| **High** (score 70 or more) | Registered in the last 30 days, a fresh certificate, looks like the brand, malicious or suspicious verdict | **Block** in mail filtering, web proxy and protective DNS. **Hunt** for clicks, sign-ins and replies in the last 30 days ([detection signals: AI-generated phishing](../../cheat-sheets/03-attacks-and-detection-signals.md#61-ai-generated-phishing)). **Draft** a takedown request to the registrar abuse contact and the host, with evidence (screenshot, CT entry, RDAP record). A person approves and sends it | SOC + brand / legal |
| **Medium** (40 to 69) | Lure-word domain with a certificate, no verdict yet | Monitor daily: DNS records (A, MX), content, new certificates. Pre-emptive block if your policy allows | SOC |
| **Low** | Old, parked, no signals | Watch list; re-check weekly | Automation |
| **Unregistered, very close** | Similarity 0.9 or more, or an IDN homoglyph | Consider **defensive registration** of the top few | Brand owner |

- **Takedown is a message to a third party**, so the pipeline only drafts it. Some registrars and hosts act within hours, some never; report the phishing to browser safe-browsing programmes and industry anti-phishing groups as well (verify current reporting channels). In India, also check whether CERT-In reporting applies ([lesson 06, section 2.6](06-deepfakes-liveness-and-kyc-fraud.md#26-india-bfsi-and-video-kyc-v-cip)).
- **Blocking is fast and reversible**; takedown is slow and not in your control. Do both.
- **Feed the detections.** Add the high domains to the watch lists your mail and proxy rules use, and test the rule with the [detection-signals lab](../../cheat-sheets/labs/detection-signals/README.md) (its AI-generated phishing and quishing rules work on the result: a new sender domain, a credential page, a sign-in after a click).

---

## 3. From DBA to security

| DBA habit | Security version in this lesson |
|---|---|
| A `LIKE '%name%'` search misses rows with a different spelling; you add `SOUNDEX` or a normalised column | A CT keyword search misses `examp1ebank`; you normalise homoglyphs to a skeleton and look up each candidate |
| You store `NLS` and character-set conversions carefully, because two strings can look equal and not be | `еxamplebank` and `examplebank` look equal and are not; DNS stores the punycode form |
| You never put the `SYS` password in a script; it comes from a wallet | Feed API keys come from environment variables, and the key object redacts itself |
| A database link sends only the columns the remote query needs | The privacy gate sends only the public brand values each feed needs |
| You keep row counts in the monitoring table, not copies of customer rows | The exposure report keeps counts, not usernames |

---

## 4. Hands-on

```bash
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/brand_watch_demo.py
.venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider -k brand
```

The demo switches its output to UTF-8 because the IDN example prints a Cyrillic letter (if your console still shows `?`, use Windows Terminal or set `PYTHONIOENCODING=utf-8`). Real output:

```text
=== (g) BRAND / LOOK-ALIKE WATCH for examplebank.example (FAKE feeds, 2026-12-20) ===

1. generated 63 look-alikes: added-word 10, homoglyph 3, hyphenation 10, idn-homoglyph 6, omission 11, repetition 11, tld-swap 2, transposition 10
   idn example: shown as 'еxamplebank.example' -> sent as xn--xamplebank-jsi.example (mixed script: True)
   homoglyph examples: examp1ebank.example, exampiebank.example, exarnplebank.example

2. keys from environment: ApiKey(BRANDWATCH_URLSCAN_KEY=<redacted, 37 chars>), ApiKey(BRANDWATCH_EXPOSURE_KEY=<redacted, 37 chars>) | missing: none
   log line written: calling reputation feed with header API-Key=<redacted>

3. ranked findings (registered look-alikes only)
   score tier   origin         domain
     100 high   homoglyph      examp1ebank.example
         why: registered 3 days ago; certificate issued 2 days ago; looks like the brand (similarity 1.00); reputation: malicious
         do : block now (mail, proxy, DNS filter); hunt for clicks and sign-ins; draft takedown to the registrar abuse contact for human approval
     100 high   ct-keyword     secure-examplebank-portal.test
         why: registered 2 days ago; certificate issued 1 day ago; looks like the brand (similarity 1.00); brand + lure word 'secure'; reputation: malicious
         do : block now (mail, proxy, DNS filter); hunt for clicks and sign-ins; draft takedown to the registrar abuse contact for human approval
      85 high   idn-homoglyph  xn--xamplebank-jsi.example (shown as еxamplebank.example)
         why: registered 10 days ago; certificate issued 9 days ago; looks like the brand (similarity 1.00, IDN homoglyph); reputation: suspicious
         do : block now (mail, proxy, DNS filter); hunt for clicks and sign-ins; draft takedown to the registrar abuse contact for human approval
      60 medium added-word     examplebank-login.example
         why: registered 49 days ago; certificate issued 5 days ago; similar to the brand (0.81); brand + lure word 'login'
         do : monitor daily (DNS records, content, new certificates); pre-emptive block if it starts serving content
      20 low    transposition  exampelbank.example
         why: looks like the brand (similarity 0.91)
         do : watch list
   defensive registrations skipped: ['examplebank.test']
   unregistered close look-alikes: 49 (candidates for defensive registration), e.g. ['e-xamplebank.example', 'eamplebank.example', 'eaxmplebank.example']

4. infostealer exposure (counts only)
   examplebank.example: {'records_30d': 37, 'unique_accounts': 21, 'first_seen': '2026-11-22'}

5. privacy gate
   sent per feed: {'ct': 6, 'exposure': 1, 'rdap': 63, 'reputation': 5}
   values sent to the exposure feed: ['examplebank.example']
   CT keyword searches: ['examplebank']
   REFUSED reputation vpn.corp.examplebank.example: own hostnames (internal or not) are never sent
   REFUSED exposure   analyst@examplebank.example: e-mail addresses never leave the organisation
   REFUSED rdap       198.51.100.23: IP addresses never leave the organisation
   REFUSED exposure   examp1ebank.example: exposure feed accepts only the public brand domains
   REFUSED ct         examplebank internal-wiki: CT search accepts only the public brand keyword or a look-alike name
   any key value in the report or the log? False
```

How to read it:

- **The headline rule holds.** `examp1ebank.example` is new, has a fresh certificate, looks exactly like the brand once the "1" is undone, and is malicious: 100, high, first (`test_new_plus_cert_plus_similar_plus_reputation_is_high_and_ranks_first`).
- **CT finds what the generator did not.** `secure-examplebank-portal.test` is not in any fuzzer's output; only the CT keyword search found it (`test_ct_keyword_search_finds_a_name_the_generator_did_not_predict`).
- **The keyword search alone would have missed the top finding.** `examp1ebank` does not contain "examplebank", so the pipeline also looks up each registered candidate by exact name (`ct: 6` = one keyword search plus five lookups).
- **The IDN is high on a "suspicious" verdict**, because it is new, certified and pixel-identical (`test_idn_lookalike_is_high_even_with_only_a_suspicious_verdict`).
- **Old and quiet is low.** `exampelbank.example` was registered in 2019 and is parked: watch list, not an alert (`test_old_parked_lookalike_with_no_signals_is_low`).
- **Your own names are not findings.** The brand's `www.` and `mail.` certificates and the defensive registration `examplebank.test` are excluded (`test_own_and_defensive_domains_are_not_findings`).
- **Only public brand values left.** The exposure feed saw one value, the brand domain; the CT keyword search saw one value, the brand keyword; no subdomain of the brand was sent anywhere (`test_only_public_brand_values_reach_ct_keyword_and_exposure`). The five refusals are the exception's boundary (`test_gate_refuses_anything_but_allowed_public_values`).
- **Counts, not people.** The fake exposure feed returned usernames; the report has three count fields (`test_exposure_result_is_counts_only`).
- **Keys are used, not shown.** The log line has `<redacted>` where the header value was (`test_redacting_filter_removes_the_key_from_log_lines`). Without keys, the two keyed feeds are skipped and reported (`test_without_keys_the_keyed_feeds_are_skipped_not_called`).

### Break it yourself

1. Remove the exact-name CT lookup (stage 2b in `brand_watch.run`). Which finding drops a tier? Which test fails? What does that tell you about keyword-only CT monitoring?
2. Find one more Cyrillic or Greek letter that looks like a Latin **lower-case** letter in the brand (use the Unicode TR39 confusables list; careful, some only match in upper case). Add it to `IDN_HOMOGLYPHS`, predict how many new candidates you get, then run the generator.
3. Change the gate to a deny-list ("refuse names containing `corp` or `internal`"). Write the test that the deny-list fails and the allow-list passes (hint: `hr-portal.examplebank.example`).
4. Add a `"dns": {"mx": True}` field to the fixtures and a `+10` for look-alikes that can receive mail. Which medium becomes high? Is that the right call?

---

## 5. Practice platforms

- Run dnstwist (or a similar generator) against a domain **you own**, and compare its fuzzers with the lab's.
- Search a CT log interface for your own domain: list every certificate issued for it in the last 90 days. Were they all requested by your team?
- Query RDAP for your own domain through a bootstrap service, and read the JSON: dates, registrar, status, redacted fields.
- TryHackMe / HTB: phishing-analysis rooms; practise writing the block, hunt and takedown steps for a look-alike sender domain.
- In the [detection-signals lab](../../cheat-sheets/labs/detection-signals/README.md), find the rules that would fire after a user clicks a link to a high finding.

---

## 6. Three realistic scenarios

1. **The Friday certificate.** A CT monitor shows a certificate issued at 17:40 on Friday for `examplebank-support.example`, registered the same afternoon. No reputation verdict yet. *Response:* it is new, certified and carries a lure word, so it scores medium to high. Block it in mail and proxy now (reversible), check whether any mail from that domain was delivered, and recheck the page every few hours over the weekend. Draft the takedown for Monday with the CT and RDAP evidence.
2. **"Is that our domain?"** Customers report an SMS with a link to a site that looks exactly like the bank. The address bar shows `xn--xamplebank-jsi.example` on one phone and the Unicode form on another. *Response:* it is an IDN homoglyph; search CT and RDAP with the ASCII form, block it, hunt for sign-ins from the reported time onwards, and ask the brand owner whether to register the other very close IDNs defensively.
3. **The helpful analyst.** To check exposure faster, an analyst pastes 500 employee e-mail addresses into a public breach-check website and the internal hostname list into a URL scanner. *Response:* that breaks the privacy exception: user identifiers and internal names have left the organisation, and a public scan may have published them. Treat it as a data incident (what was sent, to whom, visibility), then put the allow-list gate and the counts-only rule in the tool so the next person cannot do it.

---

## 7. Common mistakes

- Watching only the exact brand name, so homoglyph and IDN look-alikes never match.
- Keyword-only CT search: it misses `examp1ebank`.
- Treating "no reputation verdict" as clean, especially for a domain registered yesterday.
- Submitting URLs to a public scan with tokens, e-mail addresses or internal paths in them.
- Sending internal hostnames or user lists to outside services "just to check".
- Putting API keys in a config file in the repo, a command-line argument or a log line.
- Downloading infostealer logs into tickets or chats instead of storing counts.
- Sending takedown requests automatically, without a person checking the evidence.
- Only taking down, never blocking: takedown can take days.

---

## 8. Interview questions

<details><summary><b>Q1. How would you find look-alike domains of our brand before they are used?</b></summary>Generate candidates (omission, repetition, transposition, ASCII and IDN homoglyphs, hyphenation, added words such as -login, TLD swaps), then check which are live: certificate transparency for new certificates (keyword search plus exact-name lookups), RDAP for registration age, and URL-scan and reputation feeds for content. Score by newness, certificate, similarity and reputation, and act on the top of the list.</details>

<details><summary><b>Q2. What is certificate transparency and why does it help defenders?</b></summary>Public CAs log every certificate they issue in append-only CT logs that anyone can search (RFC 6962 / 9162). Phishing sites need HTTPS, so a certificate for a name like ours often appears before the first phishing mail. It also shows certificates for our own domain that we did not request.</details>

<details><summary><b>Q3. What is punycode and why does it matter here?</b></summary>DNS stores internationalised names as ASCII starting with xn--. A name with a Cyrillic letter can look identical to the brand but is a different domain, such as xn--xamplebank-jsi. Search CT and RDAP with the ASCII form, show analysts both forms, and treat mixed-script labels as a strong signal.</details>

<details><summary><b>Q4. Why RDAP and not WHOIS?</b></summary>RDAP returns structured JSON over HTTPS with standard fields (RFC 9082/9083) and a bootstrap to find the right server. For generic TLDs ICANN made it the definitive registration data service, replacing WHOIS. The registration date is the key field; registrant details are usually redacted.</details>

<details><summary><b>Q5. Brand watch sends data to outside services. How do you keep that safe?</b></summary>With a scoped, written privacy exception enforced in code: an allow-list gate per feed that lets out only the public brand domains, the brand keyword and look-alike names, never internal hostnames, e-mail addresses, IPs or user data; an outbound log; non-public visibility for scans; counts only from exposure feeds; and API keys only from environment variables, redacted in logs and output.</details>

<details><summary><b>Q6. An infostealer feed shows 37 records for our login domain. What do you do?</b></summary>Get the affected accounts from the provider through its secure channel to the identity team, not into a ticket. Force password resets, revoke sessions and refresh tokens, check for new MFA methods and devices, and look for sign-ins with the stolen sessions. Find the infected devices if they are corporate. Report the count and the trend, not the usernames.</details>

<details><summary><b>Q7. A high-scoring look-alike is serving a phishing kit. What are your first steps?</b></summary>Block it in mail filtering, web proxy and protective DNS; hunt for delivered mails, clicks, sign-ins and replies; preserve evidence (screenshot, CT entry, RDAP record, scan result); and send a takedown request, approved by a person, to the registrar abuse contact and the host, plus reports to safe-browsing programmes. Warn customers or staff if it is live and being used.</details>

---

## 9. Checklist

- [ ] I can name eight look-alike fuzzers and give an example of each for a brand.
- [ ] I can convert an IDN to punycode and back with the standard library.
- [ ] I can explain why keyword-only CT search misses homoglyphs.
- [ ] I ran the demo and can explain why each of the five findings got its tier.
- [ ] I can state the scoped privacy exception: what may leave, to which feed, and what never may.
- [ ] I can explain how the lab keeps API keys out of output, logs and caches.
- [ ] I know the difference between blocking and takedown, and who approves a takedown.

---

## 10. References

- RFC 6962, Certificate Transparency; RFC 9162, Certificate Transparency Version 2.0: https://www.rfc-editor.org/rfc/rfc6962 · https://www.rfc-editor.org/rfc/rfc9162
- crt.sh certificate search (community service; verify current interface and limits): https://crt.sh/
- RFC 9082 and RFC 9083, RDAP query format and JSON responses; IANA RDAP bootstrap: https://www.rfc-editor.org/rfc/rfc9083 · https://www.iana.org/
- ICANN registration data and RDAP (verify current policy and dates): https://www.icann.org/
- RFC 3492 (Punycode) and RFC 5890 (IDNA 2008): https://www.rfc-editor.org/rfc/rfc3492 · https://www.rfc-editor.org/rfc/rfc5890
- Unicode Technical Standard #39, Unicode Security Mechanisms (confusables): https://www.unicode.org/reports/tr39/
- dnstwist (domain name permutation engine; verify current features): https://github.com/elceef/dnstwist
- urlscan.io (URL scanning; check visibility options before submitting): https://urlscan.io/
- Have I Been Pwned domain search (verified domain owners; one example of a credential-exposure service): https://haveibeenpwned.com/
- Module 15, lesson 03: [enrichment without leaking](../15-ai-for-security-operations/03-threat-intel-with-ai.md#26-enrichment-without-leaking) · Module 08: [the CVE register and threat-intel flags](../08-vulnerability-management/03-scoring-and-prioritization.md#28-new-threat-intel-re-prioritises-it-does-not-re-analyse) · Repo [leak scan](../../tools/README.md) (the same "only reserved values leave" idea, for this repository)

---

**Previous:** [06. Deepfakes, liveness and KYC fraud](06-deepfakes-liveness-and-kyc-fraud.md) · **Up:** [Module 14 README](README.md) · **Next module:** [15. AI for security operations](../15-ai-for-security-operations/)
