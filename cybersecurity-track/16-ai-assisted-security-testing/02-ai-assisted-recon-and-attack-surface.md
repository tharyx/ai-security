# 02. AI-assisted recon and attack-surface mapping

> **Module:** 16 · AI-Assisted Security Testing · **Week:** 18 · **Time:** ~5 hours
> **You will:** design a continuous recon pipeline (discover, scope-check, resolve, probe, classify, prioritise, diff), use AI where it helps (classifying, prioritising, suggesting names) and keep it away from the one decision it must never make: what is in scope.
> **Certification map:** PenTest+ (planning and scoping, information gathering); CEH (footprinting, enumeration); CySA+ (attack-surface management); bug bounty platform rules of engagement.

Only test systems you own or have written permission to test. In this lab every host is fake (`example.com`, `.example`, documentation IP ranges) and every "probe" is a fixture lookup.

---

## In one minute

- Recon answers: **what does the client expose, and which of it matters most?** AI speeds up the boring parts: sorting hundreds of hosts, reading page titles and headers, suggesting likely names, drafting the summary.
- **Scope is a hard gate, not a suggestion.** Every name, from any source (certificate logs, DNS, a colleague, an AI), passes the scope check *before* it is resolved or probed. Exclusions win.
- **Rate limits** protect the client and your authorisation. A polite pipeline has per-host and per-run budgets.
- Prioritise by exposure: **forgotten admin panels, exposed staging APIs, dangling DNS records and CI servers** come before the main website.
- Run it **continuously** and alert on the **diff**: a new P1 asset this week matters more than the 200 you already knew.

---

## 1. Why it matters in a SOC / cloud-security job

Attackers run the same pipeline against your employer, with AI help, every day. If your own attack-surface inventory is worse than theirs, you lose ([module 14](../14-defending-against-ai-driven-attacks/01-what-ai-changes-for-attackers.md)). As a defender you use this lesson for external attack-surface management (EASM); as a tester or bug-bounty hunter you use it to find where to look first. The method is the same; only the authorisation differs.

[Module 09 lesson 02](../09-pentesting-fundamentals/02-recon-and-scanning.md) covered passive vs active recon and nmap. [Module 09 lesson 01](../09-pentesting-fundamentals/01-ethics-scope-and-methodology.md) covered rules of engagement and a scope guard. This lesson builds the continuous, AI-assisted version.

---

## 2. Understand it

### 2.1 The pipeline

| Stage | What it does | Typical tools (verify current versions and licences) | Where AI helps | Where AI must NOT decide |
|---|---|---|---|---|
| **Discover** | Collect candidate names | Certificate transparency (crt.sh), passive DNS, `subfinder`, `amass`, search engines | Suggest likely names and permutations from patterns it sees | Whether a suggested name belongs to the client |
| **Scope gate** | Keep only authorised names | Your own code against the written scope | None | Everything here is rule-based |
| **Resolve** | DNS lookups | `dnsx`, `massdns` | None needed | |
| **Probe** | Light HTTP/TLS fingerprint | `httpx`, `nmap` (gentle), screenshots | Read titles, headers, screenshots and say "this looks like an admin panel" | How hard to probe (rate limit is config) |
| **Classify** | Tag each asset | Your rules + AI labels | Labelling at scale, spotting unusual pages | Final severity |
| **Prioritise** | Rank P1/P2/P3 | Your scoring | Explaining the ranking in plain words | Accepting risk |
| **Scan selectively** | Templates on P1/P2 only | `Nuclei` (templates), Burp Suite / OWASP ZAP for web | Choosing which templates fit the stack | Running intrusive checks without approval |
| **Diff and alert** | What changed since last run | Your pipeline, a ticket or SIEM alert | Summarising the change for a human | |

### 2.2 Scope discipline: the rules

| Rule | Example from the lab |
|---|---|
| **Dot-boundary suffix match**, never `contains` | `login.example.com.attacker.example` contains "example.com" but is **not** in scope |
| **Exclusions win** over inclusions | `payments.example.com` is under `example.com` but run by a third-party processor, so excluded |
| **Look-alikes are not the client** | `examp1e.example` may be a phishing domain *aimed at* the client. Report it to them; do not test it |
| **Other TLDs are other owners** | `example.org` is not `example.com` unless the scope says so |
| **AI suggestions get no special treatment** | The AI suggested `payments.example.com` and `partner-portal.example.org`. Both rejected |
| **Unresolved suggestions are dropped** | The AI suggested `vpn.example.com`; it does not resolve, so it is not an asset and not a finding |
| **Normalise first** | `WWW.Example.com.` becomes `www.example.com` before any check |
| **Private IPs in public DNS: record, do not chase** | `dev.example.com` points to `10.20.0.15`. That is an information finding; you do not try to reach it |

**Bug bounty note:** each programme has its own scope page, out-of-scope list, rate limits, banned test types (often denial of service, social engineering, physical) and safe-harbour wording. Read it every time; it changes.

### 2.3 Rate limits and being a good guest

- Per-host and per-run budgets, and a requests-per-second cap. If the budget runs out, **defer** the rest to the next run; never burst.
- Identify yourself if the programme asks (a header such as `X-Bug-Bounty: <handle>`), and test from documented source IPs for client work.
- Back off on errors (429, 503). A recon run that takes down a fragile staging server ends the engagement.

### 2.4 What to prioritise

| Asset type | Why it is high priority |
|---|---|
| **Forgotten admin panel** | Old software, default or reused credentials, often outside MFA |
| **Exposed staging / dev API** | Weaker auth, debug features, Swagger/OpenAPI published, sometimes real data |
| **Dangling CNAME** | Points to a deleted cloud resource. Whoever claims that resource can serve content on the client's name (subdomain takeover) |
| **CI/CD server** | Build secrets, deploy keys, pipeline control ([devsecops-course](../../devsecops-course/)) |
| **Version disclosure** | Small on its own; feeds CVE matching (lesson 03) |
| **Main website** | Usually the best-defended asset; lower priority for discovery work |

### 2.5 The lab: a continuous recon pipeline over a fake scope

`recon_pipeline.py` runs twice, a week apart, over `fixtures/recon_run1.json` and `recon_run2.json`. The "AI" is `StubReconAI`, a deterministic stand-in that suggests names the way an LLM would. Real output:

```text
run run-2026-12-01: 9 in-scope names, 5 rejected, 6 probes, virtual duration 3.0s
rejected by the scope gate (never resolved, never probed):
  examp1e.example                      ct+ai_suggestion  not under an in-scope domain
  login.example.com.attacker.example   ct                not under an in-scope domain
  partner-portal.example.org           ai_suggestion     not under an in-scope domain
  payments.example.com                 ai_suggestion     explicitly excluded: run by a third-party payment processor; not ours to test
  shop.example.org                     ct                not under an in-scope domain
AI suggestions in scope but not resolving (dropped): ['vpn.example.com']
tier score  host                       status     tags
P1      80  legacy.example.com         not_probed dangling_cname, internet_facing, stale
P1      80  staging-api.example.com    active     internet_facing, no_auth, api_docs_exposed, non_production, version_disclosed
P1      75  admin-old.example.com      active     internet_facing, admin_panel, version_disclosed
P3      20  dev.example.com            not_probed internal_ip_in_public_dns, non_production
P3      15  api.example.com            active     internet_facing, version_disclosed
P3      15  portal.example.com         active     internet_facing, version_disclosed
P3      15  www.example.com            active     internet_facing, version_disclosed
P3      10  mail.example.com           active     internet_facing

diff run-2026-12-01 -> run-2026-12-08: new=['beta.example.com', 'ci.example.com'] gone=['legacy.example.com']
  changed staging-api.example.com: tags +[] -['api_docs_exposed', 'no_auth']; P1->P3
  ALERT NEW P1 asset ci.example.com: internet_facing, ci_cd_exposed, no_auth, version_disclosed
```

What to notice:

- **Five names never left the scope gate**, three of them suggested by the AI. The tests assert that no out-of-scope name ever appears in the probe log.
- The three P1s are exactly the "forgotten" things: a stale dangling CNAME, an open staging API with Swagger, an old admin console. The main site is P3.
- The second run shows **why continuous recon matters**: a CI server appeared without authentication (alert), the staging API was fixed (P1 to P3, which is evidence for the client's remediation tracking), and the dangling record was removed.
- Scores are simple sums of tag points (`TAG_POINTS`). That is deliberate: you must be able to defend every number to the client.

> **From DBA to security**
> Think of `tnsnames.ora` files and listener registrations left behind after a migration: an old service name still points somewhere, an old test database still listens on a port nobody monitors. A forgotten admin panel or a dangling CNAME is the same problem on the internet. The weekly diff is your "what changed in `DBA_OBJECTS` since last week" report.

### 2.6 Keeping client data out of the AI tool

Recon output is client data. Before you paste it into any AI service, check the contract and the tool's data terms. Prefer an enterprise tool with no training on your data, or a local model; redact tokens, cookies and personal data. [Guardrails 04](../../guardrails/04-ai-coding-assistant-guardrails.md) covers the same rules for coding assistants.

---

## 3. Hands-on

```bash
.venv/Scripts/python cybersecurity-track/16-ai-assisted-security-testing/lab/demo.py
.venv/Scripts/python -m pytest cybersecurity-track/16-ai-assisted-security-testing -p no:cacheprovider -k "scope or probe or rate or diff or p1 or normalised or unresolved or private"
```

### Break it yourself

1. Change `in_scope` to use `"example.com" in host`. Which test fails, and which host would you have attacked by mistake?
2. Set `max_probes_per_run` to 3 in a copy of the scope. Which assets become `deferred`? Why is deferring better than bursting?
3. Add a third run where `admin-old.example.com` disappears and `admin.example.com` appears with the same title. Should the diff treat it as "new" or "moved"? Add a rule.
4. Optional, own lab only: run `subfinder`, `httpx` and `nuclei` against a domain you own (or OWASP Juice Shop on localhost). Compare their output with the lab fields.

---

## 4. Practice platforms

- TryHackMe: "Passive Reconnaissance", "Active Reconnaissance", "Subdomain Enumeration" rooms.
- PortSwigger Web Security Academy (free) for the web testing that follows recon.
- Public bug bounty programmes (HackerOne, Bugcrowd, Intigriti, and Indian programmes): read three scope pages and list their exclusions before you test anything.

---

## 5. Three realistic scenarios

1. **The helpful suggestion.** Your AI assistant says "the payment page is probably vulnerable, try `payments.example.com`". The scope lists it as excluded (third party). You do not touch it, and you note in the report that the AI suggested it. If you believe it matters, you tell the client so they can ask the third party.
2. **Monday's alert.** The weekly diff shows `ci.example.com` with no authentication. In a client engagement you report it immediately (critical exposure, do not wait for the final report). In an EASM role you open a P1 ticket with the platform team the same morning.
3. **The takeover risk.** `legacy.example.com` is a CNAME to a deleted cloud app. You do **not** claim the resource to prove it unless the programme explicitly allows takeover proof; you report it with the DNS evidence.

---

## 6. Common mistakes

- Substring scope checks, or no scope check before DNS resolution.
- Treating AI suggestions as discoveries. An unresolved name is not an asset.
- Running Nuclei with every template against every host at full speed.
- Reporting 400 hosts with no ranking. The client needs the top ten and why.
- Sending raw recon output (with tokens or personal data) to a public AI tool.

---

## 7. Interview questions

<details><summary><b>Q1. Walk me through a recon pipeline.</b></summary>Discover names (certificate transparency, passive DNS, wordlists, AI suggestions), pass every name through a scope gate, resolve, probe gently with rate limits, classify and prioritise, scan only the high-priority assets, then diff against the last run and alert on new high-risk assets.</details>

<details><summary><b>Q2. Where does AI help in recon, and where not?</b></summary>It helps classify pages and headers at scale, suggest likely names, explain priorities and summarise changes. It must not decide scope, rate limits or whether an intrusive test is allowed. Its suggestions go through the same gate as everything else.</details>

<details><summary><b>Q3. How do you implement a scope check correctly?</b></summary>Normalise the name (lowercase, strip the trailing dot), reject wildcards, apply exclusions first, then match the in-scope domain exactly or as a dot-boundary suffix. Never use a substring match: `example.com.attacker.example` contains the string.</details>

<details><summary><b>Q4. What is a dangling CNAME and why is it serious?</b></summary>A DNS alias pointing to a cloud resource that no longer exists. Someone else can create that resource and serve content, cookies or phishing pages under the client's domain. Fix by removing the record or reclaiming the resource; monitor DNS for new ones.</details>

<details><summary><b>Q5. Why run recon continuously?</b></summary>The surface changes weekly: new services, forgotten test systems, fixes. The diff turns a long list into a few actionable alerts and also proves remediation happened.</details>

<details><summary><b>Q6. The AI suggests a look-alike domain of your client. What do you do?</b></summary>Do not test it; it is not the client's. Report it as a possible phishing or brand-abuse domain so the client can monitor it or start a takedown.</details>

---

## 8. Checklist

- [ ] I can draw the eight pipeline stages and name a tool for each (with "verify").
- [ ] I can explain each scope rule with a lab example.
- [ ] I ran the pipeline and can explain the P1 list and the diff alert.
- [ ] I know what client data I may and may not send to an AI tool.

---

## 9. References

- OWASP Web Security Testing Guide (information gathering): https://owasp.org/www-project-web-security-testing-guide/
- ProjectDiscovery tools (subfinder, httpx, dnsx, Nuclei): https://docs.projectdiscovery.io/ (verify current docs and licences)
- OWASP Amass: https://github.com/owasp-amass/amass
- Certificate transparency search: https://crt.sh/
- HackerOne and Bugcrowd programme policy and safe-harbour guidance (read each programme's page)
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos), Chapter 6 (asset management: you cannot protect what you have not inventoried).
