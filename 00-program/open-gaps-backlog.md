# Open gaps backlog

> **What this is:** the gaps that framework and exam audits found on 2026-12-30 but that were not built yet. Everything else those audits found has been built (see the git log for 2026-12-30). Each item names its source, where it should live, and its size (S = an hour or two, M = half a day, L = a day or more).
> **How to use it:** pick an item, build it the way the rest of the repo is built (lesson + offline lab + tests), then delete its line here.

## Exam objective coverage (cybersecurity track)

| # | Gap | Source | Suggested home | Size |
|---|---|---|---|---|
| 1 | Per-objective study map for the cybersecurity track (objective → lesson), like `certification-maps/` | Security+ SY0-801, CySA+ CS0-004, ISC2 CC (Sep 2026 outline), SC-200 (Jan 2027), Network+, A+, Splunk | `cybersecurity-track/SYLLABUS-MAP.md` | L |
| 2 | SC-200 skills still marked GAP in the Sentinel map: Defender XDR email notifications, MDE rules settings and custom data collection, Syslog/CEF via AMA setup steps, Defender case management | SC-200 study guide (19 Jan 2027) | `cybersecurity-track/06-siem-sentinel-splunk/03-microsoft-sentinel.md` §2.9, `07-edr-xdr-mdr/` | M |
| 3 | Splunk Power User knowledge objects: field aliases, calculated fields, event types, tags, macros, workflow actions, data models and CIM | Splunk Core Certified Power User | `cybersecurity-track/06-siem-sentinel-splunk/04-splunk.md` | M |
| 4 | Splunk User: lookups, scheduled reports, Dashboard Studio, alert actions | Splunk Core Certified User | same file | S |
| 5 | Network+ physical layer and operations: media, transceivers, topologies, FHRP/VRRP, MTU, STP detail, SNMP, NetFlow, documentation, DR metrics, deception tech | Network+ N10-009 | `cybersecurity-track/02-networking/` | M |
| 6 | A+ Core 1 and 2: mobile devices, printers, RAID, hardware troubleshooting, Windows editions and tools, macOS, SOHO hardening, malware-removal steps, operational procedures | A+ 220-1201/1202 | `cybersecurity-track/01-it-fundamentals/` | L |
| 7 | ISC2 CC 2026: Code of Ethics, due care vs due diligence, KRIs; ICS/OT/IoT and Bluetooth basics; asset end-of-life and media sanitisation (NIST SP 800-88) | ISC2 CC (Sep 2026), Security+ SY0-801 | `cybersecurity-track/04-…`, `03-security-foundations/05-…`, `17-…/03-…` | S |
| 8 | CySA+ Domain 4 reporting: vulnerability-management reports and dashboards, IR metrics, post-incident review as one exam-shaped lesson | CySA+ CS0-004 | `cybersecurity-track/08-vulnerability-management/` | M |

## Terminology that changed upstream and needs checking

| # | Gap | Source | Where | Size |
|---|---|---|---|---|
| 9 | MITRE ATT&CK reportedly renamed TA0005 Defense Evasion to Stealth and added a Defense Impairment tactic (reported April 2026; **verify on attack.mitre.org first**). If confirmed, update the ATT&CK (not ATLAS) wording | attack.mitre.org | `cybersecurity-track/05-soc-fundamentals/03-…` and lab `triage.py`, `06/02`, `11/01`, `csse-course` ch4/ch5 and SVGs, `devsecops-course` ch10 lesson, `matrix.py` and SVG, `appsec-course` ch04 personas | M |
| 10 | caase ch4 harness-security-audit still says "Defense Evasion (log tampering)"; the ATLAS name is Tamper with AI Agent Monitoring (AML.T0154) | ATLAS 2026.12 | `caase-course/ch4-…/labs/` harness audit (`audit_plugin.py`, README) | S |

## AI security content

| # | Gap | Source | Suggested home | Size |
|---|---|---|---|---|
| 11 | ATLAS mitigations with no lab: AML.M0009, M0040, M0043; concept only: M0000, M0001, M0017, M0022; partial: M0039 (canaries but no decoy service) | ATLAS 2026.12, see [cheat sheet 09](../cheat-sheets/09-mitre-atlas-map.md) | the labs named in sheet 09 | M |
| 12 | SecAI+ objectives still marked GAP: data types (structured, semi-structured, unstructured), AI honeypots and AI-driven DDoS, translation as a use case, IP risk, "transfer learning attack" as a named term | CompTIA SecAI+ CY0-001 | see [`certification-maps/SECAI-PLUS-MAP.md`](../certification-maps/SECAI-PLUS-MAP.md) | S |
| 13 | Run the Colab notebooks (days 8–16) once in Colab and record that they work; they are written but not executed, because scikit-learn and transformers are not installed locally | — | `01-ai-security-fundamentals/00b-machine-learning-from-zero/notebooks/`, `01-ai-security-fundamentals/notebooks/` | S |

## Known pre-existing link problems

| # | Gap | Where | Size |
|---|---|---|---|
| 14 | 28 in-page anchors in the course syllabus maps point to headings that do not exist (`#lab-index`, `#labs` and lesson anchors) | `caase-course`, `cmcpse-course`, `csse-course`, `devsecops-course` `SYLLABUS-MAP.md`; one in `devsecops-course/05-…/README.md` | S |
| 15 | Placeholder image link in the authoring guide (intentional example) | `00-program/AUTHORING-GUIDE.md` | — |
