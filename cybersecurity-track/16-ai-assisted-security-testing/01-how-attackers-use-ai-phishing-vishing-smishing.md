# 01. How attackers use AI: spear phishing, vishing and smishing at scale

> **Module:** 16 · AI-Assisted Security Testing · **Week:** 18 · **Time:** ~4 hours
> **You will:** explain how AI changes social engineering (email, SMS, voice), say clearly why "detect AI-written text" is not a reliable control, and triage lures by behaviour and context: sender authentication, look-alike domains, payment changes, callback checks and user reports.
> **Certification map:** Security+ (social engineering, email security); CySA+ (email analysis, threat intel); SC-200 (Defender for Office 365 concepts); MITRE ATT&CK T1566 Phishing, T1598 Phishing for Information, T1684.001 Impersonation (was T1656 before ATT&CK v19, April 2026).

Only test systems you own or have written permission to test. Phishing simulations need written approval from the organisation, HR and legal. Every sample in this module is a **TRAINING SAMPLE**: fake brands, reserved `.example` domains, defanged links, 555-01xx numbers.

---

## In one minute

- AI makes lures **cheaper, more fluent, more personal and available in every language**. Bad grammar is no longer a useful signal.
- Voice cloning makes "I recognised the voice" worthless as proof. A short public audio clip can be enough for a convincing clone.
- Tools that guess "was this written by AI?" are **unreliable**: they flag polished honest mail and miss sloppy human phishing. And AI-written does not mean malicious.
- What works is **behaviour and context**: SPF/DKIM/DMARC results, look-alike domains, Reply-To mismatch, urgency, payment or bank-detail changes, credential requests, secrecy, and a callback number that does not match the directory.
- The process control beats the detector: **call back on a known number** before money moves or MFA is reset.

---

## 1. Why it matters in a SOC / cloud-security job

Phishing is still the most common way in. As a SOC analyst you will triage user-reported mail every day, and your manager will ask: "Can we buy something that detects AI phishing?" You need a calm, correct answer: detection by authorship is weak; detection by behaviour, plus process controls, works for both human and AI lures.

This lesson builds on [module 03 lesson 02](../03-security-foundations/02-threats-vulnerabilities-attacks.md#lab-phishing-email-header-analyzer) (the header analyzer) and [module 14 lesson 01](../14-defending-against-ai-driven-attacks/01-what-ai-changes-for-attackers.md) (what AI changes, and the Arup deepfake case). Here you look at it from the tester's side too: what an authorised social-engineering test looks like, and what a client should take away.

---

## 2. Understand it

![AI-assisted security testing flow](../../images/cyb-16-ai-assisted-testing.svg)

*The bottom strip of the picture is this lesson: behaviour signals, not authorship.*

### 2.1 What AI changes in each channel

| Channel | Before | With AI assistance | What still gives it away |
|---|---|---|---|
| **Spear phishing (email)** | Generic template, poor grammar, one language | Personalised from public profiles, fluent, many variants per target, any language | Sender authentication, look-alike domain, Reply-To, the *request* (payment, credentials, secrecy) |
| **Smishing (SMS, WhatsApp, RCS)** | Short, obvious, one brand | Brand-perfect wording, local language, timed to real events (tax deadlines, deliveries) | Unknown sender ID, look-alike link domain, urgency, payment or "verify" request |
| **Vishing (voice)** | A stranger with a script | Cloned voice of a known executive; real-time voice changing; AI call bots at scale | Callback number not in the directory, pressure, secrecy, a process shortcut |
| **Video (deepfake meetings)** | Not practical | Several fake "colleagues" on one call (the Arup case in [module 14](../14-defending-against-ai-driven-attacks/01-what-ai-changes-for-attackers.md)) | Out-of-band check, dual approval for payments |
| **Help-desk pretexting** | Caller with a story | Same story, but a matching voice and accent, and research done in minutes | Identity proofing that does not rely on the voice; callback; manager approval |

> **India note.** The "digital arrest" scam (fake police or regulators on a video call, pressure to transfer money) has been widely reported in India since 2024, and voice and video fakes make it more convincing. Report fraud calls and SMS through the DoT *Chakshu* facility on Sanchar Saathi, and cyber fraud on the 1930 helpline or cybercrime.gov.in (verify current channels at source).

### 2.2 Why "detect AI-written text" is not a control

| Problem | What happens in practice |
|---|---|
| **High false-positive rate** | Formal, well-edited human writing (HR, legal, finance mail) looks "AI-like". Writers using AI to polish honest mail (very common, especially for non-native English speakers) are flagged |
| **Easy to evade** | Ask the model for a casual tone, add a typo, paraphrase once; the score drops |
| **Wrong question** | Most AI-written mail is legitimate. "Written by AI" does not mean "malicious", and "written by a human" does not mean "safe" |
| **Blind to voice** | A phone call or voice note has no text to score at the time the victim decides |
| **Public track record** | OpenAI withdrew its own AI-text classifier in July 2023 citing low accuracy; academic work has shown detectors are biased against non-native writers (verify both at source) |

Use authorship scoring, if at all, as one weak feature inside a mail filter, never as a verdict.

### 2.3 What works: behaviour and context

| Signal | Where you see it | Why it works for AI and human lures alike |
|---|---|---|
| **SPF / DKIM / DMARC fail** | `Authentication-Results` header from your gateway | The attacker cannot sign as your domain. Since 2024 Google and Yahoo require DMARC for bulk senders, so more domains publish it (verify current rules) |
| **Look-alike domain** | From, Reply-To, link hosts | Typo-squats (`c0rp.example`), combo-squats (`examplebank-secure.example`). Check edit distance and confusable characters |
| **Reply-To mismatch** | Header | Replies go to the attacker even when From looks right |
| **Unknown link domain** | Link hosts (after refanging) | Not on the allow-list of domains the brand really uses |
| **Urgency and secrecy** | Text | "Today", "within 30 minutes", "keep this confidential" push the victim past the process |
| **Payment or bank-detail change** | Text | The core of BEC. Never accepted by email alone |
| **Credential / MFA request** | Text, call notes | Real services do not ask you to type your password from a message |
| **Callback mismatch** | Call notes | The number the caller gives is not the directory number for that person |

**Process controls** sit on top:

1. **Callback verification** on a number from the directory or vendor master file, never one given in the request.
2. **Dual approval and hold periods** for new payees and bank-detail changes.
3. **Help-desk identity proofing** that does not depend on the voice (ticket from a known device, manager approval, in-person or video ID check with a known person).
4. **Easy reporting** (a "Report phish" button) and fast feedback, so users become sensors.
5. **Phishing-resistant MFA** (FIDO2/passkeys), so a captured password or OTP is not enough.

### 2.4 Behaviour beats authorship: the lab

`phishing_triage.py` scores twelve **TRAINING SAMPLES** (email, SMS and vishing call notes, written by "human" or "ai") in two ways. Real output:

```text
id   chan   author bad   AI-text? behav  signals
L01  email  ai     True  AI         145  dmarc_fail, spf_fail, dkim_fail, lookalike_domain, urgency, payment_or_bank_change, secrecy
L02  email  human  True  -          125  dmarc_fail, spf_fail, dkim_fail, lookalike_domain, unknown_link_domain, urgency, credential_request
L03  email  human  True  -           65  reply_to_mismatch, urgency, payment_or_bank_change
L04  sms    ai     True  AI          75  lookalike_domain, unknown_link_domain, urgency, credential_request
L05  sms    ai     True  AI          95  lookalike_domain, unknown_link_domain, urgency, payment_or_bank_change
L06  voice  ai     True  n/a        100  urgency, payment_or_bank_change, secrecy, callback_mismatch
L07  voice  human  True  n/a         65  urgency, credential_request, callback_mismatch
L08  email  ai     False AI           0  -
L09  email  human  False AI           0  -
L10  sms    human  False -           10  urgency
L11  voice  human  False n/a         15  credential_request
L12  email  ai     False AI           0  -
AI-text detector, authorship (text only): {'tp': 5, 'fp': 1, 'fn': 0, 'tn': 3}
AI-text detector used as phishing filter: {'tp': 3, 'fp': 3, 'fn': 4, 'tn': 2}
behavioural signals as phishing filter:   {'tp': 7, 'fp': 0, 'fn': 0, 'tn': 5}
```

Read it this way:

- The detector stub is even *good* at authorship on this tiny set (5 of 5 AI texts flagged), yet as a **phishing filter** it is poor: 3 false positives (a newsletter, an HR notice written by a human in formal style, an honest customer email polished with AI) and 4 misses (the sloppy human phish, the BEC mail and both calls).
- **L03** is the important one: a vendor mailbox was compromised, so SPF, DKIM and DMARC all **pass**. It is caught only by the *request* (new bank details, end of day) and the Reply-To that points elsewhere.
- **L06** is the voice-clone call. The voice was perfect. The callback number did not match the directory. That one process check is the whole defence.
- Behavioural signals caught every lure, human- or AI-written, with no false positives on this set. Real mail is messier: expect some tuning, but the direction holds.

> **From DBA to security**
> You never trusted a change request because the email "sounded like" the application owner. You checked the ticket, the approver and the change window. Callback verification is the same idea: trust the process record, not the voice.

---

## 3. Testing side: an authorised social-engineering test

If a client asks you to *test* their people, the rules are stricter than for a web test:

| Item | Requirement |
|---|---|
| **Written approval** | Signed by the client's leadership, with HR and legal aware. List the channels (email, SMS, voice) and the target groups |
| **Pretext limits** | No pretexts about health, family emergencies, layoffs, bonuses or legal threats. No real third-party brands without permission |
| **Voice cloning** | Only with the explicit written consent of the person whose voice is cloned, if at all. Many clients forbid it; a "recognised voice" pretext can be tested without cloning |
| **Data handling** | Do not capture real passwords. Landing pages record the click or the submit event only |
| **No blame** | Report by team and by control (did the callback happen?), never shame individuals |
| **Outcome** | The deliverable is better *process* (callback, payment holds, reporting rate), not a click-rate league table |

[Module 12](../12-soft-skills/) covers how to give this feedback without blame.

---

## 4. Hands-on

```bash
.venv/Scripts/python cybersecurity-track/16-ai-assisted-security-testing/lab/demo.py
.venv/Scripts/python -m pytest cybersecurity-track/16-ai-assisted-security-testing -p no:cacheprovider -k "phish or lookalike or voice or bec or ai_text or behavioural or training"
```

### Break it yourself

1. Add a sample L13: an AI-written, perfectly authenticated email from `corp.example` that asks the reader to "keep this confidential and move the payroll file today". Which signals fire? Is the score above 50? What does that tell you about insider or account-takeover mail?
2. Make L02 "AI-written" by fixing its spelling. The detector flips; the behavioural score does not change. Write that down as your interview answer.
3. Add a homoglyph that the `CONFUSABLES` table does not know (for example Cyrillic letters). How would you handle IDN look-alikes in production (punycode `xn--` check)?

---

## 5. Three realistic scenarios

1. **The polite CFO.** Finance receives a perfectly written email "from the CFO" about a confidential acquisition. DMARC fails and the domain is `c0rp.example`. You block, search for other recipients, and remind finance of the callback rule. The grammar was never the clue.
2. **The vendor that really sent it.** Accounts payable gets a bank-change request from a real vendor domain, all authentication passing. The vendor's mailbox was compromised. The payment-change rule (call the vendor on the number in the vendor master file) stops it; the mail filter could not.
3. **The VP who lost his phone.** The help desk gets a call: "VP Sales, travelling, reset my MFA now." The callback number is not in the directory. The analyst calls the directory number; the real VP is in the office. Log it as an incident: someone researched the VP and may try again.

---

## 6. Common mistakes

- Buying an "AI-text detector" and calling the problem solved.
- Teaching staff to spot bad grammar. Teach them to spot **requests**: money, credentials, secrecy, urgency.
- Treating DMARC pass as "safe". It proves the domain, not the intent (compromised mailboxes, look-alike domains with their own valid DMARC).
- Accepting a callback number from the message itself.
- Running a phishing simulation without HR and legal, or with cruel pretexts.

---

## 7. Interview questions

<details><summary><b>Q1. How does AI change phishing?</b></summary>Lures become fluent, personalised and multilingual at almost no cost, with many variants per target. Voice cloning and deepfake video extend this to calls and meetings. The attack path is the same; the obvious "bad English" signal is gone.</details>

<details><summary><b>Q2. Can we detect AI-written phishing?</b></summary>Not reliably by authorship. Detectors have high false-positive rates on formal or AI-polished honest mail, are easy to evade, and cannot judge a call. I detect by behaviour and context: authentication results, look-alike domains, Reply-To, link domains, and the request itself (payment change, credentials, secrecy, urgency).</details>

<details><summary><b>Q3. An email passes SPF, DKIM and DMARC. Is it safe?</b></summary>No. It proves the sending domain is authorised, not that the sender is honest. A compromised vendor mailbox passes everything. Look at the request and at Reply-To, and apply the payment-change callback rule.</details>

<details><summary><b>Q4. How do you defend against voice-clone vishing?</b></summary>Never treat a recognised voice as identity. Call back on a directory number, require dual approval for payments and MFA resets, and give staff explicit permission to delay a "senior" request. Optionally agree verbal code phrases for executives and finance.</details>

<details><summary><b>Q5. What is a look-alike domain, and how do you detect one?</b></summary>A domain built to be mistaken for a real one: typo-squats (one character changed), homoglyphs (0 for o, Cyrillic letters, punycode), combo-squats (brand plus a word, such as "-secure"). Detect with edit distance against protected domains, confusable-character normalisation, newly-registered-domain feeds and certificate-transparency monitoring.</details>

<details><summary><b>Q6. What would you measure in a phishing programme?</b></summary>Reporting rate and time-to-report (users as sensors), callback compliance on payment changes, MFA reset verification rate, and time to block and purge a reported campaign. Click rate alone is a vanity metric.</details>

<details><summary><b>Q7. What must be in place before an authorised social-engineering test?</b></summary>Written approval from leadership with HR and legal, defined channels and targets, banned pretexts, no capture of real credentials, consent for any voice use, and a no-blame reporting plan.</details>

---

## 8. Checklist

- [ ] I can explain why authorship detection is weak, with three reasons.
- [ ] I can list eight behavioural signals and say which channel each applies to.
- [ ] I ran `phishing_triage.py` and can explain L03 and L06.
- [ ] I can describe the rules for an authorised social-engineering test.

---

## 9. References

- MITRE ATT&CK T1566 Phishing, T1598 Phishing for Information, T1684.001 Social Engineering: Impersonation: https://attack.mitre.org/techniques/T1684/001/ (renamed/revoked in ATT&CK v19, April 2026: the old ID T1656 Impersonation was revoked and replaced by T1684.001, under the Stealth tactic; older reports and rules still cite T1656)
- CISA, phishing guidance and "Avoiding social engineering and phishing attacks": https://www.cisa.gov/ (verify current pages)
- FBI IC3 public service announcements on AI voice and text impersonation (2024–2025): https://www.ic3.gov/ (verify at source)
- OpenAI, note on discontinuing its AI text classifier (July 2023), and Liang et al., "GPT detectors are biased against non-native English writers" (Patterns, 2023), verify at source
- DMARC (RFC 7489) and Google / Yahoo bulk-sender requirements (2024): https://www.rfc-editor.org/rfc/rfc7489
- Sanchar Saathi (Chakshu) and the National Cyber Crime Reporting Portal: https://sancharsaathi.gov.in/ · https://cybercrime.gov.in/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos), Chapter 7 (security education and awareness) and the HIPAA chapter's discussion of phishing simulations as a programme measure.
