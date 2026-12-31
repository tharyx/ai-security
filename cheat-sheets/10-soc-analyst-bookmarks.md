# Cheat Sheet: SOC Analyst Bookmarks (34 Sites, What Each Is For, and the OPSEC Rule)

[← 09 MITRE ATLAS map](09-mitre-atlas-map.md) · [Cheat sheets home](README.md)

> **You will:** know which public site to open at each step of an investigation (scope a CVE, enrich an indicator, decode a blob, check a domain, write a detection, practise), what each site is good and bad at, and the one rule that keeps you from leaking company data while you look things up.
> **Maps to:** CySA+ CS0-004 domain 1 (tools and threat intelligence) and domain 2 (vulnerability prioritisation) · Security+ SY0-801 4.x (security operations, threat feeds) · SC-200 (enrichment in Sentinel and Defender), using the exam versions already checked in this repo

A SOC analyst spends a lot of the day in other people's websites. Most of them are free, very good, and **public**. That last word is the point of this sheet: a lookup is usually safe, an upload often is not. Every row below says what the site is for, when you would open it during an investigation, the OPSEC rule for it, and the lesson in this repo that uses it.

> **How to use it.** Bookmark the groups you need in your job, read the OPSEC column once, and check your company's tool policy: many organisations allow only an enterprise (private) tier of some of these services, or none at all. Where this sheet gives no link, the site is named in plain text: type the name into your search engine and check that you landed on the official site.

## In one minute

- **Look up the identifier, do not send the object.** A hash, an IP address or a domain is usually safe to look up. A file, a full URL with a token in it, or a log line with names in it is not. The full do and do-not table is in [05.04 §2.5 Do not leak data to public sandboxes](../cybersecurity-track/05-soc-fundamentals/04-threat-intelligence-basics.md#25-do-not-leak-data-to-public-sandboxes).
- **Public means shared.** A file uploaded to public VirusTotal is shared with its partners and can be reached by premium customers; a public urlscan.io scan is visible to everyone, and an *unlisted* one is still visible to vetted paying subscribers.
- **A reputation score is a lead, not a verdict.** Two sources that agree beat one, and the time of the lookup goes in the ticket, because reputations change.
- **Prioritise with three sites, not one.** CVSS from NVD says how bad, EPSS says how likely, CISA KEV says "already exploited". Lesson [08.03](../cybersecurity-track/08-vulnerability-management/03-scoring-and-prioritization.md) combines them.
- **Your AI triage skill is a user of these sites too.** If it calls public APIs, it follows the same OPSEC rule, and you check its tool settings (which endpoints, which visibility, what it sends).

> **SOC analogy.** These bookmarks are the analyst's version of a DBA's runbook links: My Oracle Support notes, the patch matrix, the error lookup. You trust them, you use them daily, and you still never paste a customer table into a public forum to ask a question.

---

## 1. The bookmarks

### Frameworks and GRC

| Site | What it is for | When you open it | OPSEC rule | Repo lesson |
|---|---|---|---|---|
| **NIST Cybersecurity Framework (CSF 2.0)** <https://www.nist.gov/cyberframework> | Six functions (Govern, Identify, Protect, Detect, Respond, Recover) and their outcomes | Mapping a control gap or a post-incident action to a function for a report | None (reading only) | [04.02 NIST CSF 2.0](../cybersecurity-track/04-risk-management-and-iso27001/02-nist-csf-2.md) |
| **CIS Benchmarks** <https://www.cisecurity.org/cis-benchmarks> | Consensus hardening baselines for operating systems, cloud accounts, databases and more | "Is this setting a finding?" during a config review or CSPM triage | Download benchmarks only from the official site | [10.05 CSPM, CNAPP and IaC scanning](../cybersecurity-track/10-cloud-security/05-cspm-cnapp-iac-scanning.md) |
| **CSA Cloud Controls Matrix** <https://cloudsecurityalliance.org/research/cloud-controls-matrix> | Cloud control framework with mappings to other standards | Comparing a cloud provider's responsibilities with yours | None | [Multi-cloud control matrix](../09-enterprise-architecture/05-multi-cloud-control-matrix-and-shared-responsibility.md) |
| **CERT-In** <https://www.cert-in.org.in/> | India's national CERT: advisories, vulnerability notes and the incident-reporting directions | An advisory names a product you run; an incident may need reporting in India | Report through the official channels only; the reporting decision is the DPO's and legal's, not the analyst's | [05.05 §2.12 Regulatory flag, not decision](../cybersecurity-track/05-soc-fundamentals/05-incident-response-nist-800-61.md#212-regulatory-flag-not-decision) |

### AppSec and software supply chain

| Site | What it is for | When you open it | OPSEC rule | Repo lesson |
|---|---|---|---|---|
| **OWASP** <https://owasp.org/> | Top 10 lists (web, API, LLM, agentic), cheat sheets, ASVS, testing guides | A web, API or LLM finding needs a standard name and a fix | None | [03.02 §2.5 Web and application attacks](../cybersecurity-track/03-security-foundations/02-threats-vulnerabilities-attacks.md#25-web-and-application-attacks) |
| **OpenSSF** (Scorecard and best-practice guides) <https://openssf.org/> | Security health checks for open-source projects | Deciding whether a new dependency or AI library is maintained safely | Run Scorecard on public repositories; do not paste private code into public tools | [CI/CD security](../06-ai-devsecops/cicd/README.md) |
| **GitHub Advisory Database** <https://github.com/advisories> | Advisories per package and version (the data behind Dependabot alerts) | A scanner flags a package: which versions are affected, is there a fix | Searching is safe; do not open public issues about unpatched internal findings | [Software component analysis basics](../devsecops-course/04-software-component-analysis/01-software-component-analysis-basics.md) |
| **OSV** <https://osv.dev/> | Open-source vulnerability database with exact affected versions across ecosystems | Cross-checking a package version range when two scanners disagree | Query by package and version, not by uploading lock files with internal names | [Supply-chain attacks on package managers](../csse-course/ch2-attacking-code-and-application-supply-chain/03-supply-chain-attacks-on-package-managers.md) |

### Vulnerabilities and patching

| Site | What it is for | When you open it | OPSEC rule | Repo lesson |
|---|---|---|---|---|
| **CISA KEV catalog** <https://www.cisa.gov/known-exploited-vulnerabilities-catalog> | CVEs known to be exploited in the wild, with due dates for US federal agencies | First question for any new CVE: "is it already being exploited?" | None | [08.03 §2.4 CISA KEV](../cybersecurity-track/08-vulnerability-management/03-scoring-and-prioritization.md#24-cisa-kev) |
| **NVD** <https://nvd.nist.gov/> | NIST's CVE records with CVSS scores and affected-product (CPE) data | Severity and affected versions for a CVE | None. NVD analysis can lag behind new CVEs, so also read the vendor advisory | [08.03 §2.1 CVE and CWE](../cybersecurity-track/08-vulnerability-management/03-scoring-and-prioritization.md#21-cve-and-cwe) |
| **FIRST EPSS** <https://www.first.org/epss/> | A daily, free score: the probability that a CVE is exploited in the next 30 days | Ordering a long patch list | None | [08.03 §2.3 EPSS](../cybersecurity-track/08-vulnerability-management/03-scoring-and-prioritization.md#23-epss) |
| **MSRC Security Update Guide** <https://msrc.microsoft.com/update-guide> | Microsoft's CVEs, affected products, KB numbers, exploitation status | Patch Tuesday triage; "which KB fixes this on our Windows Server version?" | None | [08.01 VM lifecycle](../cybersecurity-track/08-vulnerability-management/01-vm-lifecycle.md) |

### Threat intelligence

| Site | What it is for | When you open it | OPSEC rule | Repo lesson |
|---|---|---|---|---|
| **MITRE ATT&CK** <https://attack.mitre.org/> | Adversary tactics and techniques, with detections and mitigations | Tagging an alert or a detection with a technique ID | None. Write down the ATT&CK version you used | [05.03 Frameworks: ATT&CK, kill chain, pyramid](../cybersecurity-track/05-soc-fundamentals/03-frameworks-attack-killchain-pyramid.md) |
| **MITRE ATLAS** <https://atlas.mitre.org/> | The ATT&CK-style matrix for attacks on AI systems | The AI half of an incident (prompt injection, poisoned tool) | None | [Sheet 09 MITRE ATLAS map](09-mitre-atlas-map.md) |
| **ThreatFox** (abuse.ch) <https://threatfox.abuse.ch/> | Community-shared indicators of compromise tied to malware families | Pivoting from an IP, domain or hash to a malware family | Search freely; **submissions are public**, so share only what your policy and TLP allow | [05.04 §2.2 Where intel comes from](../cybersecurity-track/05-soc-fundamentals/04-threat-intelligence-basics.md#22-where-intel-comes-from) |
| **MalwareBazaar** (abuse.ch) <https://bazaar.abuse.ch/> | Public malware sample sharing and hash lookup | "Is this hash a known malware sample, and which family?" | Look up by hash. Uploaded samples are public: never upload a file that may hold company data | [05.04 §2.3 Reputation lookups](../cybersecurity-track/05-soc-fundamentals/04-threat-intelligence-basics.md#23-reputation-lookups) |
| **URLhaus** (abuse.ch) <https://urlhaus.abuse.ch/> | Database of URLs that distribute malware | A proxy log shows a download from an odd URL | Submissions are public; defang URLs in tickets | [05.04 §2.3 Reputation lookups](../cybersecurity-track/05-soc-fundamentals/04-threat-intelligence-basics.md#23-reputation-lookups) |
| **The DFIR Report** <https://thedfirreport.com/> | Long, real intrusion write-ups with timelines, techniques and detection ideas | Learning what a ransomware intrusion looks like hour by hour; building hunts | Reading only | [05.05 Incident response](../cybersecurity-track/05-soc-fundamentals/05-incident-response-nist-800-61.md) |

### Triage and enrichment

| Site | What it is for | When you open it | OPSEC rule | Repo lesson |
|---|---|---|---|---|
| **VirusTotal** <https://www.virustotal.com/> | Multi-engine reputation for files, URLs, domains and IPs, with relations | A hash, domain or IP from an alert | **Search by hash. Do not upload company files**: uploads to the public service are shared with VirusTotal's partners and can be reached by premium customers, and reports are public. Use Private Scanning or an internal sandbox if policy allows | [05.04 §2.5](../cybersecurity-track/05-soc-fundamentals/04-threat-intelligence-basics.md#25-do-not-leak-data-to-public-sandboxes) |
| **urlscan.io** <https://urlscan.io/> | Visits a URL from its own browser and records what loaded (screenshot, requests, redirects) | A phishing URL: where does it lead, what does the page copy? | Scans are **public by default**; *unlisted* hides them from search but vetted Pro subscribers can still see them; *private* needs the scan ID. Never scan URLs with tokens, password-reset links or internal hosts. Set a maximum visibility on your account | [05.04 §2.5](../cybersecurity-track/05-soc-fundamentals/04-threat-intelligence-basics.md#25-do-not-leak-data-to-public-sandboxes) |
| **CyberChef** <https://github.com/gchq/CyberChef> | Decode, decompress, deobfuscate (Base64, XOR, gzip, timestamps) with chained "recipes" | An encoded PowerShell command or a weird blob in a log | The project says it runs entirely in your browser and sends nothing to its server. For sensitive data use a local copy (it can be downloaded and run offline) | [03.02 Optional free tools](../cybersecurity-track/03-security-foundations/02-threats-vulnerabilities-attacks.md#optional-free-tools) |
| **AbuseIPDB** <https://www.abuseipdb.com/> | Community reports of abusive IP addresses with a confidence score | An IP from a brute-force or scan alert | Look-ups are fine; **reports and comments you submit are public**, so no internal host names, users or ticket details | [05.04 §2.3 Reputation lookups](../cybersecurity-track/05-soc-fundamentals/04-threat-intelligence-basics.md#23-reputation-lookups) |
| **crt.sh** <https://crt.sh/> | Search of Certificate Transparency logs | Lookalike or unexpected certificates for your domains; subdomain discovery | Reading only. Remember the reverse: your own internal names leak through public certificates | [14.07 Brand and lookalike domain watch](../cybersecurity-track/14-defending-against-ai-driven-attacks/07-brand-and-lookalike-domain-watch.md) |

### Detection engineering

| Site | What it is for | When you open it | OPSEC rule | Repo lesson |
|---|---|---|---|---|
| **SigmaHQ** <https://github.com/SigmaHQ/sigma> | The vendor-neutral detection rule format and its public rule repository | Starting a detection from a community rule, then converting it to KQL or SPL | Test rules on your data before deploying; do not publish rules that name your internal hosts | [06.02 Detection engineering](../cybersecurity-track/06-siem-sentinel-splunk/02-detection-engineering.md) |
| **Splunk Security Research** <https://research.splunk.com/> | Splunk's published detections and analytic stories, each with data sources and known false positives | A ready-made search idea (it has AD CS ESC1 searches, for example) to adapt to KQL | Reading only | [06.04 Splunk](../cybersecurity-track/06-siem-sentinel-splunk/04-splunk.md) |
| **LOLBAS** <https://lolbas-project.github.io/> | Windows binaries, scripts and libraries that attackers abuse (living off the land) | An EDR alert on `certutil`, `mshta` or `rundll32`: what can it be abused for? | Reading only | [07.04 Investigating an EDR alert](../cybersecurity-track/07-edr-xdr-mdr/04-investigating-an-edr-alert.md) |

### DFIR, exposure, email and identity

| Site | What it is for | When you open it | OPSEC rule | Repo lesson |
|---|---|---|---|---|
| **Volatility 3** <https://github.com/volatilityfoundation/volatility3> | Open-source memory forensics framework | Analysing a memory image from a suspected compromise | Run it on a forensic workstation; memory images hold passwords and personal data, so they never leave controlled storage | [18.02 Digital forensics and evidence handling](../cybersecurity-track/18-incident-forensics-and-regulatory-compliance/02-digital-forensics-and-evidence-handling.md) |
| **Shodan** <https://www.shodan.io/> | Search engine for internet-facing services and their banners | "What of ours does the internet see?" and checking an attacker IP's exposed services | Searching does not touch the target, but your queries are visible to the service: do not search internal-only names. Only scan what you are authorised to scan | [02.08 Cloud networking](../cybersecurity-track/02-networking/08-cloud-networking.md) |
| **MXToolbox** <https://mxtoolbox.com/> | DNS, MX, SPF, DKIM, DMARC and blocklist checks | A phishing or spoofing case, or "why is our mail going to spam?" | Lookups reveal the domain you are investigating to the service; fine for public domains | [03.02 Lab: phishing email header analyzer](../cybersecurity-track/03-security-foundations/02-threats-vulnerabilities-attacks.md#lab-phishing-email-header-analyzer) |
| **Have I Been Pwned** <https://haveibeenpwned.com/> | Which breaches an email address or a whole domain appears in; Pwned Passwords | After a breach announcement; checking company exposure | **Domain search only works after you verify you control the domain**, and large domains need a subscription. Do not look up colleagues one by one without a reason and a policy (personal data, including under India's DPDP Act). Pwned Passwords checks a password by sending only the first characters of its hash | [14.07 Brand and lookalike domain watch](../cybersecurity-track/14-defending-against-ai-driven-attacks/07-brand-and-lookalike-domain-watch.md) |

### Training and practice

| Site | What it is for | When you open it | OPSEC rule | Repo lesson |
|---|---|---|---|---|
| **PortSwigger Web Security Academy** <https://portswigger.net/web-security> | Free web-security lessons with live labs | Learning a web attack class before you triage it | Attack only the labs, never real sites | [09.03 Web app testing and Burp](../cybersecurity-track/09-pentesting-fundamentals/03-web-app-testing-and-burp.md) |
| **CyberDefenders** <https://cyberdefenders.org/> | Blue-team labs: packet captures, logs and disk images to investigate | Practising DFIR and SOC investigations with real-looking evidence | Use lab data only; do not upload work evidence | [15.03 Threat intel with AI](../cybersecurity-track/15-ai-for-security-operations/03-threat-intel-with-ai.md) |
| **TryHackMe** <https://tryhackme.com/> | Guided rooms and paths, including SOC Level 1 | Structured practice alongside this track | Use the provided lab machines and VPN only | [Module 03 practice](../cybersecurity-track/03-security-foundations/README.md#practice-on-tryhackme--htb) |
| **Hack The Box** <https://www.hackthebox.com/> | Academy modules and hands-on labs, including defensive investigation challenges | Harder practice once the basics are solid | Same: only the platform's targets | [Module 03 practice](../cybersecurity-track/03-security-foundations/README.md#practice-on-tryhackme--htb) |

---

## 2. The OPSEC rules in one place

| Rule | Why | Example of getting it wrong |
|---|---|---|
| Look up identifiers; do not send objects | Uploads are shared; lookups mostly are not | Uploading a supplier's invoice PDF "to check it" puts the supplier's and your company's data in a public corpus |
| Read the visibility setting before you scan | Public is often the default | A public urlscan of a password-reset link lets anyone who finds the scan use or study it |
| Unlisted is not private | Paying subscribers and the vendor can still see it | Assuming an unlisted scan of an internal SharePoint link is safe |
| Your submissions and comments are public | Community sites publish reports | An AbuseIPDB comment naming the internal server that was attacked |
| A scan visits the attacker's site | The attacker may see the visit | Scanning a URL that was made for one target tells the attacker their phish was reported |
| API keys are credentials | A key in a script or an AI prompt leaks | A VirusTotal key pasted into a shared notebook or a chat with an AI assistant |
| Follow TLP and company policy | Intel sharing has rules | Re-posting TLP:AMBER indicators into a public feed |
| Defang in tickets and chat | Avoid accidental clicks | `hxxp://login-update[.]example` rather than a live link |

---

## 3. Check the work: an AI triage summary, a vendor report or a colleague's note

An AI skill that enriches alerts calls the same services, and it can be wrong in the same ways a person can. When a summary says "IP is malicious (VirusTotal 12/90)" or "CVE is low priority":

1. **Is the source named, with the time of the lookup?** A score with no source or time is not evidence. Reputations change by the hour.
2. **Do two independent sources agree?** One engine, or one community report, is a lead.
3. **Did it upload anything?** Read the tool configuration of the skill or playbook: which endpoints, which visibility (public, unlisted, private), and what it sends (hash only, or the file or URL). An enrichment playbook that submits every URL publicly is an automated data leak.
4. **For CVEs, did it use all three signals?** CVSS alone is not a priority. Ask for EPSS and KEV status, and for whether the asset is exposed ([08.03](../cybersecurity-track/08-vulnerability-management/03-scoring-and-prioritization.md)).
5. **Can you reproduce one row?** Re-run one lookup by hand. If it does not match, distrust the rest until you know why.

For how a guarded SOC agent should be built so that it cannot do step 3 by mistake, see [15.07 Building a guarded SOC agent](../cybersecurity-track/15-ai-for-security-operations/07-building-a-guarded-soc-agent.md).

---

## 4. Interview questions

<details><summary><b>You have a suspicious attachment from a phishing email. What do you do with VirusTotal?</b></summary>

Hash it first (SHA-256) and search the hash. If it is known, I have my answer without sharing anything. I do not upload the file to the public service, because uploads are shared with partners and premium customers and the file may contain company or customer data. If I need dynamic analysis, I use our private sandbox or an enterprise private-scanning option, following policy.
</details>

<details><summary><b>Public, unlisted and private scans on urlscan.io: what is the difference?</b></summary>

Public scans show up in search for everyone (and public is the default). Unlisted scans are hidden from public search but vetted paying subscribers can still find them. Private scans can only be opened with their ID. So I never scan URLs with tokens, reset links or internal hosts at all, and I set my account's maximum visibility.
</details>

<details><summary><b>How do you decide which of 200 open CVEs to patch first?</b></summary>

KEV first (already exploited), then EPSS (likely to be exploited soon), then CVSS and asset context: internet-facing, holding sensitive data, or a Tier 0 system. A high CVSS on an unreachable test box can wait; a medium CVSS in KEV on the VPN appliance cannot.
</details>

<details><summary><b>Why would an attacker care that you scanned their phishing URL?</b></summary>

The scan visits their server, and targeted phishing pages are often built for one victim. A visit from a scanning service tells them the phish was reported, so they may move infrastructure or change the lure. That is a reason to look up the domain's reputation and existing scans before submitting a new one, and to follow the playbook.
</details>

<details><summary><b>What does Have I Been Pwned's domain search need, and what is the privacy angle?</b></summary>

You must prove you control the domain before it shows the breached addresses on it, and large domains need a subscription. The results are personal data about employees, so they go to the people who need them (identity team, awareness) under a policy, not into a shared channel.
</details>

<details><summary><b>An AI enrichment step says an IP is "clean". Do you close the alert?</b></summary>

Not on that alone. I check which source it used and when, look at a second source, and look at what the IP actually did in our logs (which accounts, which ports, success or failure). A clean reputation is common for new attacker infrastructure, so behaviour in our telemetry decides, not the score.
</details>

## Checklist

- [ ] I can name a site for each step: CVE priority, indicator enrichment, decoding, certificate search, detection rules, memory forensics, mail checks, breach exposure.
- [ ] I can explain why a hash lookup is fine and a file upload is not, with the VirusTotal and urlscan.io visibility facts.
- [ ] I know which of these services my company allows, and in which tier (public, private, enterprise).
- [ ] I can check an AI or playbook enrichment step: source, time, second source, what it sent, and one reproduced row.

## References

- Official sites are linked in the tables. Before you sign in or paste anything, check the address bar: lookalike domains of popular security tools are a known phishing lure.
- VirusTotal, "How it works", Terms of Service and Private Scanning (sharing with partners and premium customers; private scanning not shared): <https://docs.virustotal.com/docs> · <https://docs.virustotal.com/docs/terms-of-service> · <https://docs.virustotal.com/docs/private-scanning>
- urlscan.io FAQ and scan-visibility best practices (public, unlisted, private): <https://urlscan.io/docs/faq/> · <https://urlscan.io/blog/2022/07/27/scan-visibility-best-practices/>
- Have I Been Pwned FAQs (domain search after verifying control; subscription for large domains): <https://haveibeenpwned.com/FAQs>
- CyberChef README (client-side processing, offline copy): <https://github.com/gchq/CyberChef>
- FIRST EPSS (probability of exploitation in the next 30 days, daily scores): <https://www.first.org/epss/>
- Repo pages this sheet links instead of repeating: [05.04 threat intelligence basics](../cybersecurity-track/05-soc-fundamentals/04-threat-intelligence-basics.md) · [08.03 scoring and prioritisation](../cybersecurity-track/08-vulnerability-management/03-scoring-and-prioritization.md) · [sheet 03 attacks and detection signals](03-attacks-and-detection-signals.md)

[← 09 MITRE ATLAS map](09-mitre-atlas-map.md) · [Cheat sheets home](README.md) · [11 Standards and regulations directory →](11-standards-and-regulations-directory.md)
