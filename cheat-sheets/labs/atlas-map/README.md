# Lab: the MITRE ATLAS map (look up IDs, find mitigations, catch stale IDs in a repo)

> **Cheat sheet:** [09 MITRE ATLAS map](../../09-mitre-atlas-map.md). This lab is the sheet's guard: it loads a pinned, trimmed extract of **ATLAS 2026.12** (released 23 December 2026) and fails if any `AML.` ID anywhere in this repository is unknown in that release, or is a retired ID with no replacement on the same line.

Offline, standard library + `aisec_lab` only. The data is real ATLAS data (IDs, names and links only, no descriptions); the "old report" in the demo is FAKE.

## Files

| File | Purpose |
|---|---|
| `atlas-extract.json` | Pinned extract of ATLAS 2026.12: 17 tactics, 141 techniques, 99 sub-techniques, 44 mitigations, 85 case studies, plus the retired IDs and their replacements |
| `atlas_map.py` | `load`, `Atlas.lookup / full_name / tactics_of / techniques_in / mitigations_for / case_studies_using / replacement / current_tactic / check_text / check_repo / check_markdown_links` |
| `demo.py` | Five steps: counts, tactics, an old report checked, mitigations for indirect prompt injection, the whole repo checked |
| `test_cs_atlas_map.py` | Tests for the extract, the lookups, the repo-wide check (a) and every link and table in sheet 09 (b) |
| `build_extract.py` | Maintainer tool, not part of the lab: rebuilds the extract from a new official release (needs PyYAML) |

## Run

```text
.venv/Scripts/python cheat-sheets/labs/atlas-map/demo.py
.venv/Scripts/python -m pytest cheat-sheets/labs/atlas-map -q -p no:cacheprovider
```

## Real demo output

```text
== 1. ATLAS 2026.12 (2026-12-23) ==
  17 tactics, 141 techniques, 99 sub-techniques, 44 mitigations, 85 case studies

== 2. Tactics and how many techniques each has (sub-techniques not counted) ==
  AML.TA0000  AI Model Access          4
  AML.TA0001  AI Attack Adaptation    16
  AML.TA0002  Reconnaissance           9
  AML.TA0003  Resource Development    11
  AML.TA0004  Initial Access          10
  AML.TA0005  Execution                8
  AML.TA0006  Persistence             16
  AML.TA0007  Stealth                 17
  AML.TA0008  Discovery               12
  AML.TA0009  Collection              11
  AML.TA0010  Exfiltration             5
  AML.TA0011  Impact                  11
  AML.TA0012  Privilege Escalation     4
  AML.TA0013  Credential Access        7
  AML.TA0014  Command and Control      5
  AML.TA0015  Lateral Movement         6
  AML.TA0016  Defense Impairment       6

== 3. An old report, checked against today's IDs ==
  old-report.txt:1: AML.T0056 was retired in 2026.10; use AML.T0085.003 (or name it on the same line)
  old-report.txt:2: AML.T0057 was retired in 2026.10; use AML.T0085.002 (or name it on the same line)
  old-report.txt:3: AML.T0024.002 was retired in 2026.10; use AML.T0005.001, AML.T0144 (or name it on the same line)
  [one line left out here: the made-up ID in F-11 is reported as "is not in ATLAS 2026.12"; it is not pasted so this README does not trip the repo check]
  AML.T0056 -> AML.T0085.003 Data from AI Services: System Instructions
  AML.T0057 -> AML.T0085.002 Data from AI Services: Conversation Context and Memory
  AML.T0024.002 -> AML.T0005.001 Replicate AI Model Behavior: Replicate Behavior from Model Outputs; AML.T0144 Recover AI Model Internals
  tactic 'Defense Evasion' -> 'Stealth'; AML.T0054 now sits in ['Defense Impairment']

== 4. Indirect prompt injection: which mitigations, which case studies ==
  AML.T0051.001 LLM Prompt Injection: Indirect  tactics=['Execution']
    AML.M0008  Validate AI Model
    AML.M0019  Control Access to AI Models and Data in Production
    AML.M0020  Generative AI Guardrails
    AML.M0021  Generative AI Guidelines
    AML.M0022  Generative AI Model Alignment
    AML.M0024  AI Telemetry Logging and Monitoring
    AML.M0033  Input and Output Validation for AI Agent Components
    AML.M0035  AI Red Team
  used in 19 case studies, for example AML.CS0020 Indirect Prompt Injection Threats: Bing Chat Data Pirate

== 5. This repository, every AML. ID checked ==
  distinct IDs cited: 229; problems: 0
```

The number of distinct IDs grows as lessons cite more of them; `problems: 0` is the part that must stay.

## How the repo check works

1. Every text file (Markdown, Python, JSON, YAML, SVG, ...) outside `.venv`, `.git` and caches is scanned for `AML.TA0000`, `AML.T0000`, `AML.T0000.000`, `AML.M0000` and `AML.CS0000` shaped IDs.
2. An ID that is not in the extract fails the test, with file and line.
3. A **retired** ID (for example the old system-prompt technique) passes only if the same line also names its replacement or the replacement's parent technique. That lets a lesson say "AML.T0056 is now AML.T0085.003" without leaving a dead ID to copy.
4. Four files are skipped because they quote retired IDs on purpose: the extract, `build_extract.py`, `demo.py` and the test file.

## Break it yourself

1. Add `ATLAS: AML.T0056` to any lesson and run the tests: the repo test names the file and line. Add `(now AML.T0085.003)` on the same line: it passes.
2. In sheet 09, rename one technique in a section 2 table, or move AML.T0054 into the Stealth table. The sheet tests fail.
3. Delete a mitigation row from sheet 09 section 3. The "all 44 mitigations" test fails.

## Updating to a new ATLAS release

Download the new `dist/v6/ATLAS-YYYY.MM.yaml` from <https://github.com/mitre-atlas/atlas-data> (it is data, not code), read its CHANGELOG, update `RETIRED` in `build_extract.py`, run the builder, then run the tests and fix every reported line in the repo.

[← Cheat sheet 09](../../09-mitre-atlas-map.md) · [Cheat sheets home](../../README.md)
