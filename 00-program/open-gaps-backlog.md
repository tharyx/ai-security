# Open gaps backlog

> **What this is:** the gaps that framework and exam audits found but that are not built yet. The first backlog (2026-12-30, items 1–14) was built on 2026-12-31: the cybersecurity-track [syllabus map](../cybersecurity-track/SYLLABUS-MAP.md), SC-200 and CySA+ depth, Splunk User and Power User, Network+, A+, ISC2 CC 2026 topics, the ATT&CK v19 rename, ATLAS mitigation labs, SecAI+ gaps, the notebook run, and the broken syllabus anchors (see the git log). Each item below names its source, where it should live, and its size (S = an hour or two, M = half a day, L = a day or more).
> **How to use it:** pick an item, build it the way the rest of the repo is built (lesson + offline lab + tests), then delete its line here.

## Exam objectives the syllabus map still marks GAP or PARTIAL

| # | Gap | Source | Suggested home | Size |
|---|---|---|---|---|
| 1 | Diamond Model of Intrusion Analysis (adversary, capability, infrastructure, victim) next to the kill chain and ATT&CK | Security+ SY0-801 5.5, CySA+ CS0-004 3.1 | `cybersecurity-track/05-soc-fundamentals/03-…` | S |
| 2 | Internet connection and network types (fibre, cable, DSL, satellite, cellular, WISP; LAN/WAN/PAN/MAN/SAN/WLAN) | A+ 220-1201 2.7 | `cybersecurity-track/01-it-fundamentals/06-…` | S |
| 3 | Governance extras: AML/CTF and anti-bribery, RFP/RFI/RFQ/EOI, SCAP, geofencing, gMSAs, fail-open vs fail-closed | Security+ SY0-801 3.2, 3.3, 4.4, 5.3, 5.4 | modules 03, 04, 17 | S |
| 4 | Modern network topics: SDN, SD-WAN, VXLAN, SLAAC, PTP/NTS, link aggregation, out-of-band management | Network+ N10-009 | `cybersecurity-track/02-networking/` | M |
| 5 | Reading tool output: Masscan, Maltego, Metasploit, Nuclei (what an analyst sees and how to judge it); OWASP SAMM | CySA+ CS0-004 2.2, 2.4 | `08-vulnerability-management/02-…`, `09-pentesting-fundamentals/` | M |
| 6 | Splunk UI topics: timeline, job control, fields sidebar, `rename` | Splunk Core Certified User | `06-siem-sentinel-splunk/04-splunk.md` | S |
| 7 | Any further PARTIAL rows in the [syllabus map](../cybersecurity-track/SYLLABUS-MAP.md) summary | the map itself | per row | — |

## Checks that need a primary source

| # | Gap | Where | Size |
|---|---|---|---|
| 8 | Whether SigmaHQ rules now tag `attack.stealth` / `attack.defense-impairment` after ATT&CK v19 (the spec page returned 404) | `06-siem-sentinel-splunk/lab/rules/encoded_powershell.yml` comment | S |
| 9 | `Timestamp` vs `TimeGenerated` on Defender email tables streamed into Sentinel: the pitfalls lesson says never use `Timestamp`; one Microsoft page discusses both for Defender tables in the Defender portal | `06-siem-sentinel-splunk/06-real-world-pitfalls.md` §5 | S |
| 10 | Re-check the other ATT&CK entries in the module 15 and appsec fixtures against ATT&CK v20 (only the Defense Evasion split was applied) | `15-ai-for-security-operations/lab/fixtures/`, `appsec-course` ch04 personas | S |
| 11 | Exam codes SPLK-1001/1002 are not printed on the Splunk blueprints | `06-siem-sentinel-splunk/07-…` | S |

## Known link note

| # | Gap | Where | Size |
|---|---|---|---|
| 12 | Placeholder image link in the authoring guide (intentional example) | `00-program/AUTHORING-GUIDE.md` | — |
