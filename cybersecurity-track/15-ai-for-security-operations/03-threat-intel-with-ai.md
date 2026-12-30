# 03. Threat intelligence with AI: sector briefs, ATT&CK layers, IOCs and STIX

> **Module:** 15 · AI for Security Operations · **Week:** 18 · **Time:** ~6 hours
> **You will:** turn a sector's incidents into an ATT&CK-mapped executive brief and a Navigator layer, reject invented technique IDs, extract and validate IOCs from messy text, publish them as a STIX 2.1 bundle, and enrich them without leaking data.
> **Certification map:** CySA+ (threat intelligence and IOCs); SC-200 (threat intelligence in Sentinel); MITRE ATT&CK (technique mapping, Navigator); OASIS STIX 2.1 / TAXII 2.1.
> **Lab:** [`lab/threat_brief.py`](lab/threat_brief.py), [`lab/ioc_extract.py`](lab/ioc_extract.py) and [`lab/mitre_ids.py`](lab/mitre_ids.py) (ATT&CK ids checked against STIX data).

---

## In one minute

- A **sector threat brief** answers: which techniques hit organisations like ours, how often, and what we do about each. The model drafts; validation decides what reaches the brief.
- Validate every ATT&CK mapping: **ID format, ID exists in the official data, name matches, evidence exists and mentions it**. The lab rejects 3 of 12 AI claims this way.
- Check ids against **MITRE's own STIX data**, cached as id -> name / revoked / deprecated. Unknown, revoked or deprecated = error, and the official name is printed next to every id (`mitre_ids.py`).
- An **ATT&CK Navigator layer** is a JSON file. Score = how often a technique was seen. Compare it with your detection coverage layer to find gaps.
- **IOC extraction** is code, not a chat answer: refang, extract, filter private/documentation/internal values and file names, dedupe, then defang for humans.
- **STIX 2.1** carries indicators as patterns like `[domain-name:value = 'x']`. A defanged value inside a pattern never matches. **TAXII 2.1** is the transport.
- **Enrichment** (VirusTotal-style): "no data" is not "clean", and internal files never go to public scanners.

---

## 1. Why it matters in a SOC / cloud-security job

Leadership asks "what threatens us this quarter?" and the SOC asks "what should we block and hunt for today?". Both answers come from the same intel, at two levels: **strategic** (a brief for executives) and **tactical** (IOCs and techniques for tools). AI saves hours on reading advisories, sector bulletins and incident notes. It also invents technique IDs, mixes up names, and garbles indicators. This lesson builds the checks that let you use the speed safely.

Basics first: intel types, sources and STIX/TAXII at high level are in [module 05, lesson 04](../05-soc-fundamentals/04-threat-intelligence-basics.md). ATT&CK, the kill chain and the Pyramid of Pain are in [module 05, lesson 03](../05-soc-fundamentals/03-frameworks-attack-killchain-pyramid.md).

---

## 2. Understand it

### 2.1 The sector threat brief workflow

| Step | Who | Output |
|---|---|---|
| 1. Collect sources | Analyst | Internal cases, CERT-In advisories, sector regulator circulars (RBI, SEBI, IRDAI), sector ISAC bulletins you belong to, vendor reports |
| 2. Draft mappings | Model | Techniques per incident, each with evidence IDs |
| 3. Validate | Code | Rejected claims with reasons; accepted mappings ranked by frequency |
| 4. Write the brief | Code template + analyst | Top techniques, what to do, confidence from evidence |
| 5. Layer | Code | Navigator JSON, scored |
| 6. Act | Detection engineering | Gaps = techniques in the threat layer with no detection ([lesson 04](04-detection-engineering-with-ai.md)) |
| 7. Sign off | Named analyst | "DRAFT" removed only after review |

For an Indian bank, a useful brief maps what you see to what regulators expect: for example RBI's cyber security framework for banks and SEBI's CSCRF for market entities both expect threat-informed monitoring (verify current circulars; see [module 04](../04-risk-management-and-iso27001/) for the frameworks).

### 2.2 How AI gets ATT&CK wrong, and the check for each

| Mistake | Example | Check |
|---|---|---|
| Invented ID that looks right | `T1566.099 Spearphishing via QR Code` | ID must exist in the official ATT&CK data for your pinned version |
| Real ID, wrong name | `T1078` called "Drive-by Compromise" (that is T1189) | Name must match the catalog |
| Wrong sub-technique | LSASS dump labelled `T1003.002` (that is SAM) | Name match catches it; also check evidence text |
| Revoked or deprecated technique | IDs merged or retired between ATT&CK versions, e.g. `T1562.001 Disable or Modify Tools`, revoked in v19 in favour of `T1685` | Load `revoked` and `x_mitre_deprecated` flags from the STIX data and reject them |
| Mapping with no evidence | `T1027` "because attackers usually obfuscate" | Every mapping cites an input record that mentions it |
| Keyword mapping | Any "PowerShell" word becomes T1059.001 | Map **behaviour**, not words; a human reviews |

ATT&CK is versioned (v18 when this lesson was first written; the lab fixtures were last re-checked against Enterprise v20.2, released 23 December 2026; verify the current release at attack.mitre.org). Pin the version in your brief and in the layer file. v19 (April 2026) shows why: it renamed TA0005 *Defense Evasion* to **Stealth**, added **Defense Impairment** (TA0112) and revoked the T1562 *Impair Defenses* family, so an AI model trained on older data will happily write "defense-evasion" and T1562.001. The lab's sample catalog uses the new tactic names.

The lab uses a hand-picked **sample** catalog (`fixtures/attack_techniques_sample.json`) so tests run offline. In real work load the official STIX bundle from the `mitre-attack/attack-stix-data` repository, filter out revoked and deprecated objects, and build the lookup from that.

#### Validating ids from MITRE's own STIX data

Advice is not a control. "Check the ID at attack.mitre.org" works for one brief; it does not work for an AI agent that writes forty reports a day. Make it a script that every report passes through.

MITRE publishes ATT&CK as STIX 2.1 bundles (the `mitre-attack/attack-stix-data` repository on GitHub). In the bundle:

| Thing you need | Where it is in the STIX data |
|---|---|
| Technique objects | `"type": "attack-pattern"` (skip `course-of-action`, `intrusion-set`, `malware` and so on) |
| The T-id | `external_references[]` entry with `"source_name": "mitre-attack"`, field `external_id` |
| Official name | `name` |
| Revoked | `"revoked": true`; a `relationship` of type `revoked-by` points to the replacement |
| Deprecated | `"x_mitre_deprecated": true` (retired, no replacement) |
| ATT&CK version | the `x-mitre-collection` object's `x_mitre_version` |

Build a cache once per ATT&CK release (`id -> {name, revoked, deprecated, replaced_by}`), store it with the source file's SHA-256 and the version, and check every id in every report against it:

| Result | Level | Example from the lab |
|---|---|---|
| Unknown id | **error** | `T1566.099` "Spearphishing via QR Code": not in the data, invented |
| Revoked | **error**, with the replacement | `T1086` PowerShell: revoked, use `T1059.001` |
| Deprecated | **error** | `T1064` Scripting: retired; map the behaviour again |
| Name in brackets differs from MITRE's | warning | `T1021.001 (Remote Desktop Services)`: official name "Remote Desktop Protocol" |
| Known and live | ok, **official name printed** | `T1078 Valid Accounts` |

Why print the name even when the id is valid: a real id with the wrong meaning passes every existence check. `T1078` is a real id; if the writer meant "Drive-by Compromise" (T1189), only a human reading "T1078 Valid Accounts" next to the sentence notices. Printing the name puts that check in front of the reviewer instead of relying on memory.

Why revoked and deprecated ids are errors, not warnings: old reports, vendor blogs and model training data are full of them, so AI drafts reproduce them. A revoked id in a coverage layer or detection tag makes your coverage numbers wrong in a way nobody sees.

**Exam version (no code).** Validate technique ids against the official ATT&CK data for a pinned version, not from memory. Reject ids that do not exist, ids that MITRE has revoked (and use the replacement), and ids that are deprecated. Show the official technique name next to each id so the reviewer can confirm it describes the behaviour in the evidence.

### 2.3 ATT&CK Navigator layer JSON

The Navigator (mitre-attack.github.io/attack-navigator) opens a JSON "layer" and colours techniques by score. The lab writes one. Real output, first entry:

```text
Navigator layer: 9 techniques, layer format 4.5, validation errors: none
  first entry: {"techniqueID": "T1078", "score": 2, "enabled": true, "comment": "Evidence: BFSI-26-001, BFSI-26-005"}
```

Key fields:

| Field | Meaning |
|---|---|
| `versions` | ATT&CK, Navigator and layer-format versions (lab: 18 / 5.1.0 / 4.5; verify current) |
| `domain` | `enterprise-attack` for the enterprise matrix |
| `techniques[]` | `techniqueID`, `score`, optional `tactic`, `comment`, `color`, `enabled` |
| `gradient` | Colours from `minValue` to `maxValue` |
| `metadata` | Free key/value pairs: who generated it, status |

**Threat vs coverage.** Build a second layer from your detection rules' ATT&CK tags (score 1 = covered). In the Navigator, combine layers with a score expression such as `a - b` to show techniques that threaten you but are not detected. That list is your detection backlog.

### 2.4 IOC extraction: refang, extract, filter, dedupe, defang

**Defanging** makes indicators unclickable for humans (`hxxp://bad[.]example`, `user[@]bad[.]example`, `203[.]0[.]113[.]45`). **Refanging** turns them back so tools can use them. Tools need refanged values; tickets, chat and email need defanged ones.

| Pitfall in messy text | Lab example | Rule in `ioc_extract.py` |
|---|---|---|
| File names look like domains | `powershell.exe`, `invoice.pdf`, `pdf.exe` | Drop if the "TLD" is a file extension (note: `.zip` and `.mov` are also real TLDs; document the trade-off) |
| Version strings look like IPs | `10.0.19045.1` | IPv4 regex must not be inside a longer dotted number |
| Invalid octets | `300.12.1.9` | Parse with `ipaddress`; drop invalid |
| Private, loopback, link-local | `10.20.30.40`, `192.168.1.15`, `127.0.0.1` | Never external IOCs (they are *your* assets, useful as context) |
| Documentation ranges | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | Dropped by default; the lab keeps them on purpose because all its fake attackers live there |
| Your own scanner | `192.0.2.10` | Allowlist |
| Internal domains | `dc01.corp.example` | Allowlist by suffix |
| Hash of an empty file | MD5 `d41d8cd98f00b204e9800998ecf8427e` | Junk-hash list |
| Same IOC, different case or fang style | `LOGIN-KYC-VERIFY[.]EXAMPLE` | Normalise and count occurrences |
| Unknown TLD tokens | `smtp.mailfrom` | Check against a suffix list (real tools use the Public Suffix List) |

Why not just ask the model for the IOCs? It may drop a character from a 64-character hash, "fix" a defanged domain, or invent a plausible IP. Let the model point at interesting text if you like; extraction and validation stay deterministic.

### 2.5 STIX 2.1 bundles and TAXII 2.1

A STIX **bundle** is a container (`"type": "bundle"`, `id`, `objects`). In STIX 2.1 a bundle has no `spec_version`; each object has `"spec_version": "2.1"`. An **indicator** needs `type`, `spec_version`, `id` (`indicator--<UUID>`), `created`, `modified`, `pattern`, `pattern_type` and `valid_from`.

Pattern paths used in the lab:

| IOC | STIX pattern |
|---|---|
| IPv4 | `[ipv4-addr:value = '203.0.113.45']` |
| Domain | `[domain-name:value = 'login-kyc-verify.example']` |
| URL | `[url:value = 'https://login-kyc-verify.example/session?id=7781']` |
| Email | `[email-addr:value = 'billing@invoice-update.example']` |
| SHA-256 | `[file:hashes.'SHA-256' = '7e26...c0c9']` |
| MD5 | `[file:hashes.MD5 = '7846...f80b']` |

Production habits:

- Set `valid_until` (or an expiry in your TIP). IPs and domains go stale fast.
- Use your team's confidence scale in `confidence`, from evidence, not from the model.
- Real producers use random UUIDv4 IDs. The lab derives v4-shaped IDs from a hash so tests are repeatable.

**TAXII 2.1** moves STIX over HTTPS: a server exposes **API roots**, each with **collections**; clients `GET .../collections/{id}/objects/` (with `added_after` for incremental polling) or `POST` to add objects. Where you meet it: Sentinel's TAXII data connector, MISP, OpenCTI. Check your platform's docs for exact endpoints and authentication.

### 2.6 Enrichment, without leaking

The lab's `enrich()` reads a **mocked** multi-engine lookup (`fixtures/enrichment_mock.json`) shaped loosely like VirusTotal results. In real work you would call a reputation API with a key from a vault.

| Rule | Why |
|---|---|
| No data is **not** clean | New infrastructure has no history; the lab prints `unknown (no data; not 'clean')` |
| One or two engine hits is **suspicious**, not malicious | Engines disagree; check context |
| Look up hashes and domains, do not **upload** internal files | Uploads to public services can be seen by others, including the attacker |
| Respect API quotas and terms | Free tiers are rate-limited; commercial use needs a licence |
| Hashes are cheap to change | Pyramid of Pain: prefer behaviours (techniques) for durable detection |

---

## 3. From DBA to security

| DBA practice | Threat-intel practice |
|---|---|
| Foreign key: a child row must point at a real parent | Every ATT&CK mapping must point at a real incident and a real technique |
| Check constraints on a column | Pattern and timestamp checks on STIX objects |
| Data cleansing before a warehouse load | Refang, filter, dedupe before a TIP load |
| Masking data in exports | Defanging indicators in tickets and emails |
| Pinning the client version | Pinning the ATT&CK version in the brief |

---

## 4. Hands-on

### 4.1 Sector brief and Navigator layer

```bash
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/demo.py            # bfsi
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/demo.py healthcare
```

Real output for `bfsi` (part a):

```text
EXECUTIVE THREAT BRIEF (TRAINING, FAKE DATA): Banking, financial services and insurance (India)
Period 2026-09-04 to 2026-11-09 | incidents reviewed: 5 | techniques confirmed: 9 | AI claims rejected: 3
Top techniques and what to do:
 1. T1078 Valid Accounts (stealth, persistence, privilege-escalation, initial-access) - 2 incident(s) [BFSI-26-001, BFSI-26-005]
    Do: Phishing-resistant MFA, conditional access, impossible-travel and new-device alerts
 2. T1566.002 Spearphishing Link (initial-access) - 2 incident(s) [BFSI-26-001, BFSI-26-005]
    Do: Time-of-click URL checks, lookalike-domain monitoring
 3. T1003.001 LSASS Memory (credential-access) - 1 incident(s) [BFSI-26-004]
    Do: Credential Guard / LSA protection; alert on handles to lsass.exe
 4. T1021.001 Remote Desktop Protocol (lateral-movement) - 1 incident(s) [BFSI-26-004]
    Do: Restrict RDP to jump hosts; alert on workstation-to-workstation RDP
 5. T1110.003 Password Spraying (credential-access) - 1 incident(s) [BFSI-26-003]
    Do: Alert on one source failing against many accounts; ban common passwords
Confidence: medium - based on 5 cases only; the model's own 'high' is ignored.
Status: DRAFT - a named analyst must review before distribution.
```

To view the layer: save `tb.run("bfsi").layer` to a file with `json.dump`, open the ATT&CK Navigator, choose "Open Existing Layer", and upload it.

### 4.2 IOCs to STIX

Real output (part b), shortened:

```text
production defaults (drop documentation ranges): 14 IOCs
LAB mode (our fake attackers live in TEST-NET ranges): 17 IOCs

  ipv4    198[.]51[.]100[.]23                                        x2  suspicious (1 malicious / 0 suspicious; needs analyst)
  ipv4    203[.]0[.]113[.]45                                         x2  malicious (9 engines, first seen 2026-11-02)
  domain  cdn[.]files-share[.]example                                x2  suspicious (0 malicious / 1 suspicious; needs analyst)
  domain  invoice-update[.]example                                   x1  unknown (no data; not 'clean')
  domain  kyc-verify-notice[.]example                                x3  unknown (no data; not 'clean')
  domain  login-kyc-verify[.]example                                 x4  malicious (12 engines, first seen 2026-11-10)
  ... (urls, emails and hashes)
  dropped:
    priya.n@corp.example     internal domain (allowlisted)
    10.20.30.40              private/internal range
    192.168.1.15             private/internal range
    127.0.0.1                loopback
    300.12.1.9               invalid IPv4 (octet > 255)
    192.0.2.10               allowlisted (own scanner)
    ... (internal domains and file names)
    d41d8cd98f00b204e9800998ecf8427e hash of empty input

STIX bundle: 17 indicators, validation errors: none
  example pattern: [ipv4-addr:value = '198.51.100.23']
  broken copy errors:
   - bundle must not carry spec_version in STIX 2.1
   - indicator--cffa1a8b-2ff4-41c2-b46e-c3141de110fc: pattern contains a DEFANGED value; it will never match
```

The "broken copy" shows two mistakes AI tools and humans both make: copying the 2.0-style bundle `spec_version`, and pasting a defanged value into a pattern.

### 4.3 Break it yourself

1. Add `T1189` ("Drive-by Compromise") to the sample catalog. Predict: does any rejection change? Run the tests. (No: the claim was "T1078 is Drive-by Compromise", and the name check compares against T1078's own name.)
2. Add `hxxp://update[.]zip` to `alert_messy.txt`. Is the URL kept? Is `update.zip` kept as a domain? Decide and document your `.zip` policy.
3. Remove `keep_documentation=True` from the demo. Count what disappears. Why is that the right production default?
4. Write `valid_until` into each indicator (30 days after `valid_from`) and extend `validate_bundle` to check `valid_until > valid_from`.

### 4.4 Validate technique ids against STIX data

```bash
.venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/mitre_ids.py
```

It loads the lab's small STIX sample ([`lab/fixtures/mitre_attack_stix_sample.json`](lab/fixtures/mitre_attack_stix_sample.json): 14 attack-patterns, one revoked with a `revoked-by` relationship, one deprecated, one mitigation that must be ignored) and checks an AI-drafted mapping ([`attack_mapping_report.md`](lab/fixtures/evidence_reports/attack_mapping_report.md)). Real output:

```text
ATT&CK data: mitre_attack_stix_sample.json, version 18.0, 14 technique ids, sha256 532763c6828f
report: attack_mapping_report.md: FAIL (3 error(s), 1 warning(s))
  OK      line 3   T1566.002  Spearphishing Link
  OK      line 4   T1078      Valid Accounts
  OK      line 5   T1114.003  Email Forwarding Rule
  ERROR   line 6   T1566.099  unknown id: not in the ATT&CK data (invented?)
  ERROR   line 7   T1086      REVOKED (official name: 'PowerShell'); use T1059.001 'PowerShell'
  ERROR   line 8   T1064      DEPRECATED (official name: 'Scripting'); map the behaviour again
  WARNING line 9   T1021.001  written as 'Remote Desktop Services', official name: 'Remote Desktop Protocol'
```

Exit code 1, so it can block a pipeline. `--cache attack_cache.json` writes the id cache so later runs do not reparse the bundle.

> **Run the real data**
>
> The sample is hand-made and tiny. To check against the real thing, download the enterprise bundle from MITRE's repository and point the script at it:
>
> ```bash
> curl -L -o enterprise-attack.json \
>   https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
> .venv/Scripts/python cybersecurity-track/15-ai-for-security-operations/lab/mitre_ids.py \
>   --stix enterprise-attack.json --cache attack_cache.json my_report.md
> ```
>
> Verify the URL first: open https://github.com/mitre-attack/attack-stix-data and check the branch name and file path (checked 30 December 2026: the default branch is `master`, the latest enterprise file is `enterprise-attack/enterprise-attack.json`, versioned files such as `enterprise-attack-20.2.json` sit next to it, and `index.json` at the top lists every release with its date). The file is large (about 56 MB for v20.2).
>
> Real output with the same AI-drafted report against `enterprise-attack-20.2.json` (run 30 December 2026):
>
> ```text
> ATT&CK data: enterprise-attack-20.2.json, version 20.2, 867 technique ids, sha256 f9a32856aa67
> report: attack_mapping_report.md: FAIL (3 error(s), 1 warning(s))
>   OK      line 3   T1566.002  Spearphishing Link
>   OK      line 4   T1078      Valid Accounts
>   OK      line 5   T1114.003  Email Forwarding Rule
>   ERROR   line 6   T1566.099  unknown id: not in the ATT&CK data (invented?)
>   ERROR   line 7   T1086      REVOKED (official name: 'PowerShell'); use T1059.001 'PowerShell'
>   ERROR   line 8   T1064      DEPRECATED (official name: 'Scripting'); map the behaviour again
>   WARNING line 9   T1021.001  written as 'Remote Desktop Services', official name: 'Remote Desktop Protocol'
> ```
>
> Same verdicts as the sample, which is the point of the sample. "867 technique ids" counts every attack-pattern in the file, revoked and deprecated ones included: in v20.2 that is 706 live ids (227 techniques and 479 sub-techniques), 149 revoked and 12 deprecated.
> Pin the version you used in the brief, keep the SHA-256 the script prints, and do not commit the file to this repo. Expect the real data to contain many more revoked and deprecated objects than the sample, and check whether a technique you rely on changed in the latest release.

Break it yourself:

1. Add `T1189 (Drive-by Compromise)` to the report. Predict the line. (OK: it exists in the sample.) Then write `T1078 (Drive-by Compromise)`. What changes? (A name warning. That is the "real id, wrong meaning" case.)
2. In the sample bundle, delete the `revoked-by` relationship. What does the T1086 error say now? Why is the relationship worth loading?
3. Run the script against the real `enterprise-attack.json` and count how many ids your last three real briefs would have failed.

---

## 5. Practice platforms

- MITRE ATT&CK Navigator (web): load the lab layer, then build a coverage layer from [module 06's](../06-siem-sentinel-splunk/) rule tags and compare.
- TryHackMe **Cyber Threat Intelligence** module rooms (for example MITRE, OpenCTI, MISP, YARA); check current room names.
- CyberDefenders or Blue Team Labs Online threat-intel challenges (free tiers).

---

## 6. Three realistic scenarios

1. **The AI brief says "APT-X uses T1566.099 against Indian banks".** *Response:* the ID does not exist and no source names APT-X. Reject the claim, keep the behaviour (QR-code phishing) as a candidate, and look it up properly (it may map to an existing technique).
2. **A partner shares a STIX bundle; nothing in Sentinel ever matches.** *Response:* inspect patterns. Defanged values (`[.]`) and wrong hash paths (`file:hashes.sha256` instead of `'SHA-256'`) are common causes. Validate before import.
3. **An analyst uploads a suspicious internal PDF to a public multi-engine scanner.** *Response:* treat it as a possible data leak; the document may now be visible to others. Use hash lookups and an internal sandbox.

---

## 7. Common mistakes

- Pasting the model's technique list into a board pack without checking IDs.
- Mapping by keyword instead of behaviour.
- Feeding defanged values to tools, or refanged values into emails.
- IOCs with no expiry, so the blocklist grows forever.
- Treating "unknown" enrichment as "clean".
- No version pin on ATT&CK, so last year's brief and this year's layer do not compare.

---

## 8. Interview questions

<details><summary><b>Q1. How do you validate an AI-generated ATT&CK mapping?</b></summary>Check the ID format, that it exists in the official ATT&CK STIX data for the pinned version, that it is not revoked or deprecated, that the name matches, and that each mapping cites evidence that actually mentions the behaviour. A human reviews the result.</details>

<details><summary><b>Q2. What is an ATT&CK Navigator layer and how do you use it?</b></summary>A JSON file with technique IDs, scores, comments and colours that the Navigator displays on the matrix. Build a threat layer (how often each technique is seen) and a coverage layer (what you detect), then compare them to find detection gaps.</details>

<details><summary><b>Q3. Why defang IOCs, and when do you refang them?</b></summary>Defang so nobody clicks or auto-links them in tickets, chat and email. Refang before feeding them to tools (SIEM, TIP, STIX patterns), because a defanged value never matches real traffic.</details>

<details><summary><b>Q4. Name five false positives in naive IOC extraction.</b></summary>File names as domains, version strings as IPs, invalid octets, private or documentation IP ranges, internal domains, your own scanner IPs, and hashes of empty files.</details>

<details><summary><b>Q5. What are the required properties of a STIX 2.1 indicator?</b></summary>`type`, `spec_version` ("2.1"), `id`, `created`, `modified`, `pattern`, `pattern_type` and `valid_from`. Good practice adds `valid_until`, `name`, `indicator_types` and `confidence`.</details>

<details><summary><b>Q6. What is TAXII?</b></summary>The HTTPS protocol for exchanging STIX. Servers expose API roots and collections; clients poll a collection's objects (optionally since a time) or post new objects.</details>

<details><summary><b>Q7. An enrichment lookup returns no results for a domain. Is it safe?</b></summary>No. New attacker infrastructure has no history. Record "unknown", look at context (age of the domain, lookalike name, where it appeared), and decide with the rest of the evidence.</details>

<details><summary><b>Q8. How would you build a sector threat brief for an Indian bank?</b></summary>Collect internal cases, CERT-In advisories, regulator circulars and ISAC bulletins; let AI draft mappings with evidence; validate IDs and evidence in code; rank by frequency; add actions per technique; pin the ATT&CK version; mark confidence from evidence; and have a named analyst sign it. Produce a Navigator layer and compare it with detection coverage.</details>

<details><summary><b>Q9. How do you stop revoked or invented ATT&CK ids getting into reports?</b></summary>Build a cache from MITRE's STIX bundle for a pinned release: attack-pattern objects only, id from the mitre-attack external reference, with revoked, deprecated and revoked-by replacement. Every report runs through a checker that errors on unknown, revoked or deprecated ids and prints the official name next to each id. The checker runs in the pipeline, not as advice.</details>

<details><summary><b>Q10. What is the difference between a revoked and a deprecated ATT&CK technique?</b></summary>Revoked means MITRE replaced it with another object, linked by a revoked-by relationship (for example the old PowerShell technique T1086 now points to T1059.001). Deprecated means it was retired with no direct replacement, so you must map the behaviour again. Both stay in the STIX data with their old ids, which is why you check the flags instead of just checking that the id exists.</details>

<details><summary><b>Q11. An id is valid and not revoked. Why print its official name as well?</b></summary>Because a real id with the wrong meaning passes every existence check. Printing "T1078 Valid Accounts" next to a sentence about a drive-by download lets the reviewer see the mismatch at a glance. Existence checks catch invention; names catch confusion.</details>

---

## 9. Checklist

- [ ] I can list four ways an AI gets ATT&CK mappings wrong, with a check for each.
- [ ] I opened the lab layer in the ATT&CK Navigator.
- [ ] I can explain every "dropped" line in part (b).
- [ ] I can write a STIX 2.1 indicator for a domain and a SHA-256 by hand.
- [ ] I did "break it yourself" steps 2 and 4.
- [ ] I ran `mitre_ids.py` and can explain the three errors and the warning.
- [ ] I can say where the T-id, revoked flag and deprecated flag live in MITRE's STIX data.

---

## 10. References

- MITRE ATT&CK: https://attack.mitre.org · ATT&CK STIX data: https://github.com/mitre-attack/attack-stix-data
- ATT&CK Navigator and layer format docs: https://github.com/mitre-attack/attack-navigator (verify current layer format version)
- OASIS STIX 2.1 and TAXII 2.1 specifications: https://oasis-open.github.io/cti-documentation/
- RFC 5737 (IPv4 documentation address blocks): https://www.rfc-editor.org/rfc/rfc5737
- Public Suffix List: https://publicsuffix.org
- VirusTotal API documentation (for real lookups; check terms of use): https://docs.virustotal.com
- CERT-In advisories: https://www.cert-in.org.in
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos, Pearson, 2025), chapter 9 (threat hunting with ATT&CK and threat intelligence).
