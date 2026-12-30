# 04 · Splunk and SPL

> **Module:** 06 · SIEM, Sentinel and Splunk · **Weeks:** 8-10 · **Time:** ~12 hours
> **You will:** explain Splunk's building blocks (indexes, sourcetypes, forwarders), write SPL (search, stats, eval, rex, table, timechart, transaction), create saved searches and alerts, use the Search app itself (user settings and roles, search modes, the fields sidebar, the timeline, search job control, saving and exporting, `rename`), and practice with free options and the Boss of the SOC (BOTS) datasets.

| | |
|---|---|
| **Prerequisites** | Lessons 01-03 |
| **Lab** | [`lab/queries/events.csv`](lab/queries/events.csv) and the SPL exercises; [`lab/splunk_ui.py`](lab/splunk_ui.py) (Search app rules, offline) |
| **Maps to** | Splunk Core Certified User blueprint 1.0-5.0 (incl. 1.4 user settings, 1.5 navigation, 2.5 timeline, 2.7 search jobs, 2.8 saving results, 3.3 fields sidebar, 4.4 `rename`; blueprint checked 30 Dec 2026) and Power User basics; Security+ domain 4; TryHackMe and HTB SOC paths |

---

## 1. Why it matters in a SOC / cloud-security job

Splunk is one of the most common SIEMs in large companies, banks and telecoms. Even if your main tool is Sentinel, interviews and some teams use Splunk. SPL (Search Processing Language) is a very good tool for ad-hoc investigation. Learning KQL and SPL together (lesson 05) makes you flexible.

---

## 2. Understand it

![Splunk at a glance](../../images/cyb-06-splunk-architecture.svg)

### 2.1 Architecture in one minute

| Component | Role |
|---|---|
| **Universal Forwarder (UF)** | Small agent on servers; reads files and Windows event logs, sends data to indexers |
| **Heavy Forwarder** | Full Splunk instance that can parse, filter and route before indexing |
| **HTTP Event Collector (HEC)** | HTTPS endpoint for apps and cloud services to push events |
| **Indexer** | Parses and stores events in **indexes**, and answers search requests |
| **Search head** | The web UI and the place where searches, dashboards and alerts run |
| **Deployment server** | Manages forwarder configuration |
| **Apps and add-ons** | Packaged parsers, dashboards, knowledge. Example: Splunk Add-on for Microsoft Windows; Splunk Enterprise Security (ES) is the SIEM app |

Splunk Cloud is the same idea managed by Splunk.

### 2.2 Data basics

| Term | Meaning |
|---|---|
| **Event** | One log record (with `_time` and `_raw`) |
| **Index** | A store of events with its own retention and access control (for example `windows`, `firewall`, `main`) |
| **Sourcetype** | The **format type** of the data (it tells Splunk how to split lines and find timestamps and fields), for example `WinEventLog:Security`, `linux_secure`, `cisco:asa`, `csv` |
| **Source** | Where it came from (file path, URL) |
| **Host** | The machine that produced it |
| **Fields** | Mostly extracted **at search time** from the raw text (not at index time), by the sourcetype's rules or by `rex` |
| **CIM** | Common Information Model: normalized field names and data models (Authentication, Network Traffic, Endpoint, Web...) so one search works across vendors |
| **Lookup** | A CSV table you can join (VIP users, asset list, threat intel) |
| **Macro** | A reusable piece of SPL |

Index and sourcetype are the two most important ideas. Always start a search with them: `index=windows sourcetype="WinEventLog:Security" ...`. This is the biggest speed gain.

### 2.3 SPL fundamentals

An SPL search is a **pipeline**: `<search terms> | command | command`. Each command takes the results of the previous one.

| Command | Purpose | Example |
|---|---|---|
| (search terms) | Initial filter, very fast | `index=main sourcetype=lab_events action=logon_failure` |
| `where` | Filter with expressions | `where count > 10` |
| `stats` | Aggregate: `count`, `dc` (distinct count), `sum`, `values`, `list`, `min`, `max`, `latest` | `stats count by src_ip` |
| `eval` | Compute a field (`if`, `case`, `strftime`, `len`, `lower`, `match`) | `eval MB = bytes/1000000` |
| `rex` | Extract fields with a regular expression | `rex field=_raw "user=(?<user>\S+)"` |
| `table`, `fields` | Choose columns | `table _time user src_ip` |
| `sort` | Order. `sort - count` = descending | `sort 0 - count` (0 means no limit) |
| `head`, `tail`, `dedup` | First rows, last rows, remove duplicates | `dedup user` |
| `top`, `rare` | Most/least common values | `top limit=5 src_ip` |
| `timechart` | Aggregate over time buckets | `timechart span=10m count by action` |
| `bin` | Round time or numbers | `bin _time span=1h` |
| `transaction` | Group events into a "session" by fields and time | `transaction user maxspan=30m` |
| `streamstats` | Running statistics (previous row, rolling count) | `streamstats current=f last(country) as prev by user` |
| `eventstats` | Add a statistic to every event | `eventstats avg(bytes) as avg_bytes by user` |
| `lookup`, `inputlookup` | Enrich from a lookup / read a lookup | `lookup vip_users user OUTPUT is_vip` |
| `join`, `append` | Combine searches (use sparingly, they are slow and limited) | |
| `tstats` | Very fast search over indexed fields / accelerated data models | `tstats count where index=main by host` |
| `spath` | Parse JSON | `spath input=_raw` |
| `iplocation` | Add country/city to an IP | |

Practical rules:
- Put time range and `index`/`sourcetype` first. Use `earliest=-24h`.
- Wildcards at the **start** of a term (`*abc`) are slow.
- `stats` is usually better than `transaction`. Use `transaction` only when you need the raw grouped events, for a small result.
- Time zones: Splunk shows `_time` in the user's time zone (set it to UTC for the SOC).

Examples:

```text
index=main sourcetype=lab_events log_source=entra action=logon_failure
| stats dc(user) as users count as attempts by src_ip
| where users >= 8
```

```text
index=main sourcetype=lab_events action=network_allow
| stats sum(bytes_out) as bytes by dst_ip
| eval MB = round(bytes/1000000, 1)
| sort - MB
```

```text
index=main sourcetype=lab_events log_source=windows action=logon_failure
| timechart span=10m count by hostname
```

```text
index=main sourcetype=lab_events log_source=windows action=logon_failure
| transaction user src_ip maxspan=5m
| where eventcount >= 10
```

### 2.4 Saved searches, alerts, dashboards

| Object | Detail |
|---|---|
| **Report / saved search** | A search saved with a name; can be scheduled (cron). |
| **Alert** | A saved search with a schedule (or real-time) and a **trigger condition** (number of results > 0, per result, custom), **throttling** (do not alert again for N minutes), and **actions** (email, webhook, add to Triggered Alerts). |
| **Dashboard** | Panels from searches: Classic or Dashboard Studio. Base searches and post-process searches save resources. |
| **ES correlation search** | In Splunk Enterprise Security, a search that creates a **notable event** (with risk score and urgency) for analysts. Risk-based alerting (RBA) adds risk scores to entities and alerts when the sum passes a threshold. |

Important alert settings: search time range vs schedule (avoid gaps), throttle by a field (for example by `src_ip`), severity, and the ATT&CK annotation in ES.

> **Next step:** lookups (files, definitions, automatic lookups), field extractions, aliases, calculated fields, event types, tags, macros, workflow actions, data models, pivot, the CIM, alert trigger and throttle details, and Dashboard Studio are in [lesson 07](07-splunk-knowledge-objects-lookups-and-dashboards.md). It also has the search-time order that explains most empty fields, and an offline lab.

### 2.5 Free and trial options

Always check the current terms on the Splunk website, they change.

| Option | What you get | Notes |
|---|---|---|
| **Splunk Enterprise free trial** | Full features for a limited time, a daily indexing cap | Good for alerts and dashboards |
| **Splunk Free license** (after the trial) | Small daily indexing cap, reduced features (for example, no scheduled alerting and no multi-user authentication) | OK for searching and learning SPL |
| **Splunk Cloud trial** | A short trial of the cloud service | No local install |
| **Splunk Docker image** | `docker run` a Splunk Enterprise container | Good on your laptop (needs about 2-4 GB RAM); accept the license terms |
| **Free training** | Splunk "Fundamentals" e-learning and Splunk lab environments | Check Splunk Education |

### 2.6 Boss of the SOC (BOTS)

**Boss of the SOC (BOTS)** is Splunk's blue-team "capture the flag" and its public datasets. The datasets (BOTS v1, v2, v3; check the `splunk` GitHub organization for the current list) contain realistic logs (Windows, Sysmon, network, web, cloud) with an attack story and a list of questions.

How to use it: install a Splunk Enterprise instance, download one dataset (start with the smallest, v1), install the required add-ons from the dataset README, search the `botsv1` index, and answer the questions in the guide. Expect several GB of disk and some patience on a laptop. Verify the download and license terms on the repository page first, and use only the official repository.

### 2.7 From DBA to security

> **From DBA to security**
> - **SPL pipeline = SQL with pipes.** `stats count by x` is `SELECT x, COUNT(*) ... GROUP BY x`; `where` after `stats` is `HAVING`; `eval` is a computed column.
> - **Index = tablespace/partition; sourcetype = table definition.** Choosing `index` first is like partition pruning.
> - **Search-time fields = schema on read.** Unlike a relational table with a fixed schema, Splunk extracts fields when you search. It is flexible but you must check the extraction.
> - **Lookups = reference tables**, `lookup` = a join.
> - **License by GB/day** is like database licensing by core or size: control the volume.
> - **Splunk admin tasks** (retention per index, roles, forwarders, backups of configs) feel like DBA admin tasks.

### 2.8 The Search app tour: apps, roles and your user settings

Splunk Core Certified User blueprint topics 1.3 to 1.5 (apps, user settings, navigation). Checked on help.splunk.com on 30 Dec 2026 (Search Manual 10.x pages, `user-prefs.conf` reference); menu labels move between versions, so compare with the instance you use.

**Apps.** An app is a bundle of views, searches and knowledge objects. After login you land in the **Home** app (the launcher) unless a default app is set. **Search & Reporting** is the app you will live in. Its **app bar** has Search, Datasets, Reports, Alerts and Dashboards. Security teams add apps such as Splunk Enterprise Security; add-ons (no UI) bring the parsers.

**The search page, top to bottom.** Search bar; **time range picker** (default **Last 24 hours**); search mode selector (2.9); job controls and search actions (2.12, 2.13); the **timeline** (2.11); the **fields sidebar** on the left (2.10); and result tabs: **Events** for event searches, **Statistics** and **Visualization** for transforming searches, and **Patterns**.

**Roles (what you can do).** Splunk ships predefined roles: **user** (run searches, edit own saved searches and preferences, create event types), **power** (adds editing shared objects and alerts, tagging), **admin** (most capabilities), and **can_delete** (the only role that allows the `delete` command). Splunk Cloud adds **sc_admin**. Splunk advises not to edit the built-in roles but to create custom roles that inherit from them. Roles also decide which **indexes** you can search, so "no results" can mean "no permission on that index".

**Your user settings** (account menu > Preferences; stored per user in `user-prefs.conf`):

| Setting | Why the SOC cares |
|---|---|
| **Time zone** (`tz`) | If unset you see the server's zone. Set **UTC** so your times match Sentinel, EDR and the incident ticket; write the zone in every timeline |
| **Default application** (`default_namespace`) | The app you land in; its default is the launcher. Set Search & Reporting (or ES) |
| **SPL editor** (search assistant full/compact/none, line numbers, auto-format, syntax highlighting) | Line numbers and auto-format make long searches reviewable, the same way you review an AI-written query |
| Account settings (full name, email, password) | Your email is where alert actions and shared reports go |

**Attacker and insider angle.** A stolen account with **can_delete** can run `| delete` to make events unsearchable, and a **power** user can edit shared searches and alerts so a detection quietly stops matching. Splunk records searches in the `_audit` index, so review who ran what:

```text
index=_audit action=search info=granted search="*| delete*"
| table _time user search
```

**Sentinel equivalent.** Apps ≈ Content hub solutions; roles ≈ Sentinel Reader/Responder/Contributor (lesson 03, [2.11.10](03-microsoft-sentinel.md#21110-roles-and-scope-who-can-see-and-change-what)); the time zone setting ≈ the display time zone choice in the Logs query experience (Sentinel stores `TimeGenerated` in UTC; Splunk stores `_time` as epoch time and shows it in your zone).

### 2.9 Search modes: Fast, Smart, Verbose

| Mode | Field discovery | Use it for |
|---|---|---|
| **Fast** | Off: default fields, index-time fields, and fields you name in the search | Big transforming searches, dashboards |
| **Smart** (default) | Behaves like **Verbose** for event searches and like **Fast** for transforming searches (`stats`, `timechart`, ...) | Everyday work |
| **Verbose** | Everything it can find; Events tab and timeline even for transforming searches | Investigations, learning a new sourcetype |

**Trap.** In Fast mode (or Smart with `stats`) the fields sidebar shows only a few fields. An analyst, or an AI assistant reading a screenshot, concludes "there is no `src_ip` field". Switch to Verbose before you say a field does not exist. KQL has no modes: the query returns what you `project`; `getschema` lists the columns.

### 2.10 The fields sidebar: selected and interesting fields

- **Selected fields** appear under every event and at the top of the sidebar. By default: `host`, `source`, `sourcetype`. Click a field and choose *Selected: Yes* to add it (for an investigation, add `user`, `src_ip`).
- **Interesting fields** are other fields that appear in **at least 20% of the events** in your results. Each shows its distinct-value count, and an icon shows whether it is text or a number (`a` / `#` in the versions we have seen).
- **All Fields** opens the full list, including the fields under 20%.
- Clicking a field opens the **field summary**: how many events have it, the top values with count and percent, and links to quick reports such as top values over time and rare values (labels vary by version). Numeric fields also offer statistics such as min, max and average. The SPL command `fieldsummary` gives the same kind of table in a search.

**Why it matters.** The lab data has `country` in 34 of 173 events (19.7%), so it is **not** an interesting field. That is exactly the field the impossible-travel question needs. Rare fields are often the evidence: `command_line` (5.2%) holds the encoded PowerShell. Use **All Fields** or name the field in the search; never decide from the sidebar alone.

**What it looks like in KQL.** `Table | getschema` (columns), `| summarize count(), dcount(Col) by Col` (field summary), and the column chooser in the results grid.

### 2.11 The timeline

The bar chart above the events shows event counts over the search's time range.

- **Click or drag** across bars and choose **Zoom to selection** to narrow to that period. The time range picker updates. This **filters the existing results; it does not run a new search**. To widen again, change the time range picker (or Zoom out).
- **Format Timeline**: hide it, Compact (default) or Full view, **linear** (default) or **log** scale. Use log scale when one spike hides everything else.
- SOC reading: a **tall spike** (spray, brute force, mass delete); a **gap** (a forwarder or the network went silent: lesson 04 scenario 3); a **regular comb** (beaconing).

KQL equivalent: `| summarize count() by bin(TimeGenerated, 1h) | render timechart`.

### 2.12 Controlling a search job

Every search runs as a **job** with a search ID (SID).

| Control | What it does |
|---|---|
| **Pause / Resume** | Holds the job (pausing can take a moment while indexers stop) |
| **Stop (finalize)** | Ends the search early and **keeps the results found so far**. Fine for a quick look; wrong for a count you will report |
| **Job > Edit job settings** | Read permission (Private / Everyone), **lifetime 10 minutes or 7 days**, and a job link |
| **Job > Send to background** | Keeps running while you do other work |
| **Job > Inspect job** | The **Search Job Inspector**: execution costs per component, the SID, job properties. Use it for slow searches |
| **Job > Delete job** | Removes a running, paused or finalized job (you can still save the search as a report) |
| **Activity > Jobs** | The Jobs page: your own jobs (admins see everyone's): status, expiry, owner; extend, share, export, delete |

**Lifetime rules.** An ad hoc search job lives **10 minutes**; opening an active job resets its lifetime; you can extend it to **7 days**; an **expired job cannot be extended** (rerun it). Jobs are **Private** by default. **Share** sets read permission to **Everyone** and the lifetime to 7 days. Scheduled searches use their own `dispatch.ttl`.

**Security angle.** A shared job is a copy of the results (user names, IPs, maybe PII) that anyone with access to the app can open for a week. Share investigation jobs only with the case team and delete them when the case closes. KQL equivalent: Log Analytics shares the **query** (a link), not the results; large background queries are **search jobs** that write a results table (lesson 03, [2.11.2](03-microsoft-sentinel.md#2112-kql-jobs-and-summary-rules)).

### 2.13 Saving and exporting results

- **Save As**: **Report**, **Alert**, **Dashboard Panel**, or **Event Type** (event type only if the search has no pipe and no subsearch). Reports and dashboards are in [lesson 07](07-splunk-knowledge-objects-lookups-and-dashboards.md#212-reports-and-dashboards-classic-simple-xml-vs-dashboard-studio).
- **Export**: **CSV, raw events, XML or JSON**, and you choose how many results. Exports come from the job artifact; if the artifact does not hold the full result set, Splunk reruns the search before it exports. **Print** and **Share** are next to it.
- For evidence, export the **raw events plus the exact search and time range**, and record the time zone. A CSV of a `stats` table is a summary, not evidence.
- **Insider angle:** export is a quick way to take data out. Watch `_audit` for large searches over sensitive indexes and limit who can search them (roles, 2.8).

KQL equivalent: Log Analytics **Export** to CSV, or save as a function, query or workbook.

### 2.14 `rename`

`rename <field> AS <new name>` changes field names for the rest of the pipeline (blueprint 4.4 lists it with `table`, `fields`, `dedup`, `sort`).

```text
index=main sourcetype=lab_events action=network_allow
| stats sum(bytes_out) as bytes by src_ip, dst_ip
| rename src_ip AS "Source IP", dst_ip AS "Destination IP", bytes AS "Bytes sent"
```

- Names with spaces need **quotes**. After the rename, later commands must use the **new** name (`sort - "Bytes sent"`).
- Wildcards: `rename dst_* AS destination_*`. Both sides need the **same number** of `*`, or the search fails.
- You cannot rename one field to two names in one command.
- **Rename does not merge.** If the source field is missing in an event and the target exists, the target becomes null. To merge two fields use `eval user=coalesce(user, src_user)`.
- Rename **last**, for display. Renaming early to friendly names breaks CIM field names that dashboards, macros and ES content expect (lesson 07).

KQL equivalent: `project-rename ['Source IP'] = SrcIp`, or `extend` plus `project-away`.

---

## 3. Hands-on

### 3.1 Repo lab: SPL exercises on the lab data

1. Install Splunk Enterprise (trial) or run the Docker image. Optional and local only; use a throwaway admin password that is not reused anywhere.
2. Settings > Add Data > Upload > `lab/queries/events.csv`. Source type: **new** `lab_events`. Timestamp field `ts`. Index `main`.
3. Set your user time zone to UTC (account menu > Preferences).
4. Test: `index=main sourcetype=lab_events | stats count` should show **173**.
5. Do the 12 questions in `lab/queries/exercises.md` with SPL. Use `solutions.spl` when stuck. Remember the field names: `log_source`, `hostname`, `group_name` (because `source`, `host` and `group` are special in Splunk).
6. Check your answers with `check_answers.py` (as in lesson 03).

Expected answers (real output of `python check_answers.py --show`; this is a spoiler, try first):

```text
Q1: 25   (How many failed Windows logons are there in total?)
Q2: 203.0.113.50   (Which source IP has the most failed Windows logons?)
Q3: 10   (How many different accounts failed to sign in to Entra ID from 198.51.100.66?)
Q4: alice   (Which user signed in successfully (Entra) from two different countries within 60 minutes?)
Q5: tmp-contractor   (Which member was added to the Domain Admins group?)
Q6: 2   (How many Windows process-creation events run PowerShell with an encoded command (-enc or -EncodedCommand)?)
Q7: HR-WS-12   (On which host did an encoded PowerShell command run with WINWORD.EXE as the parent process?)
Q8: 4444   (Which allowed outbound destination port is NOT in the common list (53, 80, 123, 443, 8080, 8443)?)
Q9: 1350   (How many MB (1 MB = 1,000,000 bytes) did the firewall allow to be sent to 203.0.113.80?)
Q10: 2   (How many different source IPs have failed SSH logons on Linux?)
Q11: 2   (Which UTC hour (0-23) has the most failed logons across all sources?)
Q12: bob   (Which account had a SUCCESSFUL Entra sign-in from the spraying IP 198.51.100.66?)
```

Honest note: the SPL in `solutions.spl` was written carefully and the answers were computed independently in Python, but the queries were not executed in a live Splunk. If a search does not behave as expected, debug it. That is part of learning.

7. **Make a real alert** (needs the trial license, not Splunk Free): save the spray search as an alert, schedule it every 10 minutes over the last 10 minutes, trigger when results > 0, throttle by `src_ip` for 60 minutes.
8. **Make a dashboard** with: failed logons over time (`timechart`), top source IPs, countries per user.

### 3.2 Optional: BOTS

Download BOTS v1 (see 2.6). Answer the first 10 questions. Write case notes for them in the format from Module 05.

### 3.3 Practice platforms
- **TryHackMe:** search for the Splunk rooms (basics, exploring SPL, and investigation rooms) and the SOC Level 1 path.
- **HTB Academy:** SOC Analyst path (search the catalog for Splunk-related modules).
- **Splunk Education:** free fundamentals e-learning (check availability).

### 3.4 Repo lab: predict the Search app before you click (sections 2.8 to 2.14)

[`lab/splunk_ui.py`](lab/splunk_ui.py) models the fields sidebar (20% rule), the field summary, Fast/Smart/Verbose field discovery, the timeline and zoom, `rename` rules and search job lifetimes, on the same 173 events you upload in 3.1. It is a model of the documented rules, not Splunk: real Splunk also shows default fields such as `index`, `linecount` and `punct`, which the model leaves out.

```bash
.venv/Scripts/python cybersecurity-track/06-siem-sentinel-splunk/lab/splunk_ui.py
.venv/Scripts/python -m pytest cybersecurity-track/06-siem-sentinel-splunk/lab/test_splunk_ui.py -p no:cacheprovider
```

Real output (shortened: the timeline rows after 08:00 are cut):

```text
Loaded 173 events from queries/events.csv

Fields sidebar (field (distinct values))
----------------------------------------
selected     host (1), source (1), sourcetype (1)
interesting  action (6), bytes_out (46), dst_ip (7), dst_port (7), hostname (14), log_source (4), src_ip (19), user (17)
other        command_line (9), country (4), group_name (3), member (3), parent_process (4), process (7)

country: in 34 of 173 events (19.7%), below the 20% line, so it is NOT an interesting field.
Top values: US 21 (61.8%), NL 11 (32.4%), JP 1 (2.9%), RO 1 (2.9%)
bytes_out is numeric: min 0, max 600000000, avg 7815956.52

Search: index=main sourcetype=lab_events action=logon_failure | stats count by src_ip
  fast      5 fields: action, host, source, sourcetype, src_ip
  smart     5 fields: action, host, source, sourcetype, src_ip
  verbose  17 fields: action, bytes_out, command_line, country, dst_ip, dst_port, group_name, ...

Firewall event after: rename src_ip AS "Source IP", dst_* AS destination_*
   ['Source IP', 'action', 'bytes_out', 'destination_ip', 'destination_port', 'log_source']
rename dst_* AS destination  -> wildcard mismatch: 'dst_*' AS 'destination'

Timeline (2-hour buckets):
  2026-11-10T00:00Z   1
  2026-11-10T02:00Z  ##################### 43
  2026-11-10T04:00Z  ## 4
  2026-11-10T06:00Z  ## 4
  2026-11-10T08:00Z  ################### 39
...
Zoom to 02:00-04:00 keeps 43 events (no new search runs)

Job lab-0001: finalized, read=private, expires at +10 min
After Share at +5 min: read=everyone, expires at +168 h
Job lab-0002 at +10 min 1 s: job has expired; you cannot extend or reopen an expired job
```

Tests: `test_splunk_ui.py` (21 tests: the 20% boundary, field summary numbers, the four `rename` rules, the three search modes, timeline totals, job pause/finalize/share/expiry).

**Then check the model in a real instance** (trial or Docker, after 3.1):

1. Account menu > Preferences: set time zone UTC and default app Search & Reporting. Turn on line numbers in the SPL editor.
2. Run `index=main sourcetype=lab_events` over All time in **Verbose** mode. Is `country` under Interesting Fields? Open **All Fields**. Click `country` and compare the field summary with the lab output.
3. Make `user` and `src_ip` Selected fields. Run `| fieldsummary` after the search and compare.
4. Run `... action=logon_failure | stats count by src_ip` in **Fast**, then **Verbose**. Count the sidebar fields each time.
5. On the timeline, drag across the 02:00 to 04:00 spike and **Zoom to selection**. Note that the time range picker changed and no new job ran. Switch Format Timeline to log scale.
6. Start an All-time search, **Pause**, then **Stop**. Open **Job > Inspect job** and find the SID. Then **Job > Edit job settings**: set 7 days. Check **Activity > Jobs** for its expiry. Delete it.
7. Export the spray events as CSV and as raw events. Which one would you attach to a case, and what else must go with it (search, time range, time zone)?

**Break it yourself.** In the lab, change `INTERESTING_THRESHOLD` to 0.19 and predict which field joins the interesting list; call `rename` with `[("user", "account"), ("user", "login")]`; call `job.extend()` 601 seconds after creating a job. Then explain each result in one sentence.

---

## 4. Real-world scenarios

**Scenario 1: "Find all users who logged in from a new country this week."** *Investigate:* build the baseline with `stats values(country)` over 30 days, then `where` for new values in the last 7 days. *Do:* verify with the user, exclude VPN IPs, report.

**Scenario 2: A dashboard that is slow.** *What happened:* 20 panels, each running its own heavy search on "All time". *Fix:* restrict the time range, use base searches, use `tstats` on accelerated data models, schedule reports and use their results.

**Scenario 3: Windows logs "disappeared".** *What happened:* events from one server stopped. *Investigate:* `| tstats count where index=windows by host, _time span=1h`, forwarder status on the server, deployment server config, license or index full. *Do:* fix, add an alert for hosts that stop sending.

---

## 5. Common mistakes

- Searching `index=*` over all time.
- Leading wildcards, `join` on large data, `transaction` where `stats` would work.
- Forgetting that the field `source` is a reserved word when you create your own field.
- Mixing time zones in dashboards.
- Not limiting sort (`sort` default is 10,000 results; use `sort 0` when you want all).
- No throttling on alerts.
- Using Splunk Free and expecting scheduled alerts to work.
- Deciding a field "does not exist" from the sidebar in Fast mode, or because it sits under the 20% line.
- Reporting a count from a search you **stopped** early (finalized results are partial).
- Sharing an investigation job (Everyone, 7 days) and forgetting it holds user and IP data.
- Renaming early to friendly names, then wondering why CIM macros and dashboards break; using `rename` to merge two fields.

---

## 6. Interview questions

<details><summary><b>Q1. Explain index, sourcetype, source and host.</b></summary>
Index is the store of events; sourcetype tells Splunk the data format; source is where it came from (file or URL); host is the machine that generated it.
</details>

<details><summary><b>Q2. What is the Universal Forwarder?</b></summary>
A lightweight agent that collects logs and forwards them to indexers. It does little parsing; the heavy forwarder can parse and route.
</details>

<details><summary><b>Q3. `stats` vs `transaction`?</b></summary>
`stats` aggregates and is fast and scalable. `transaction` groups raw events into sessions by field and time, which is slower; use it for small results when you need the grouped events.
</details>

<details><summary><b>Q4. Write SPL for 10+ failed logins per user and IP.</b></summary>
`index=windows EventCode=4625 | stats count by user, src_ip | where count >= 10` (field names depend on the add-on and CIM mapping).
</details>

<details><summary><b>Q5. What does `rex` do?</b></summary>
Extracts fields from text with a regular expression and named groups, for example `rex field=_raw "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"`.
</details>

<details><summary><b>Q6. What is CIM?</b></summary>
Common Information Model: standard field names and data models so searches and dashboards work across data sources.
</details>

<details><summary><b>Q7. Alert vs report?</b></summary>
A report is a saved (optionally scheduled) search. An alert adds a trigger condition, throttling and actions (email, webhook, ticket).
</details>

<details><summary><b>Q8. How do you make Splunk searches fast?</b></summary>
Specify index, sourcetype and a narrow time range; filter early; avoid leading wildcards and `join`; use `tstats` and accelerated data models; summarize with reports.
</details>

<details><summary><b>Q9. What is a notable event in Splunk ES?</b></summary>
The alert object created by a correlation search, with urgency and risk information, which analysts triage in the Incident Review.
</details>

<details><summary><b>Q10. What is Boss of the SOC?</b></summary>
Splunk's blue-team competition format, whose public datasets give realistic logs and questions for practice.
</details>

<details><summary><b>Q11. You get a slow dashboard complaint. What do you check?</b></summary>
Panel searches, time ranges, base search reuse, use of `tstats` and data model acceleration, number of concurrent searches, and scheduled reports instead of live searches.
</details>

<details><summary><b>Q12. What are the three search modes and which is the default?</b></summary>
Fast (field discovery off: default fields, index-time fields and fields named in the search), Smart (the default: Verbose for event searches, Fast for transforming searches) and Verbose (all fields, events and timeline even for transforming searches).
</details>

<details><summary><b>Q13. What is an interesting field?</b></summary>
A field that is not selected but appears in at least 20% of the events in the results. Fields below that line are only under All Fields. host, source and sourcetype are the default selected fields.
</details>

<details><summary><b>Q14. Pause vs Stop on a running search?</b></summary>
Pause holds the job so you can resume it. Stop finalizes it: the search ends and you keep the results found so far, so any count is partial.
</details>

<details><summary><b>Q15. How long does a search job live, and what does Share change?</b></summary>
An ad hoc job lives 10 minutes (opening it resets the timer); you can extend it to 7 days in Edit job settings. Share sets read permission to Everyone and the lifetime to 7 days. An expired job cannot be extended; rerun the search.
</details>

<details><summary><b>Q16. You zoom into a timeline spike. Did Splunk run a new search?</b></summary>
No. Zoom to selection filters the existing results and updates the time range picker. Changing the time range picker yourself runs a new search.
</details>

<details><summary><b>Q17. What happens with `rename pid AS product_id` when some events have no pid?</b></summary>
In those events product_id becomes null even if it had a value: rename does not merge. Use `eval product_id=coalesce(pid, product_id)`. Also, wildcards need the same number of asterisks on both sides, and names with spaces need quotes.
</details>

<details><summary><b>Q18. Which export formats does the Search app offer, and what do you attach to a case?</b></summary>
CSV, raw events, XML and JSON, with a result count. For evidence: the raw events plus the exact search, time range and time zone, not only a stats table.
</details>

<details><summary><b>Q19. Which built-in role can delete events, and how do you check whether someone used it?</b></summary>
can_delete (the `delete` command makes events unsearchable). Search `index=_audit action=search` for searches containing `| delete`, and keep the role off day-to-day accounts.
</details>

---

## 7. Checklist

- [ ] I can explain index, sourcetype, forwarder, indexer and search head.
- [ ] I loaded `events.csv` into Splunk and got 173 events.
- [ ] I solved the 12 SPL questions and checked them.
- [ ] I created a saved search and an alert (or designed one).
- [ ] I know the Splunk Free and trial options and their limits (verified on the website).
- [ ] I set my time zone (UTC) and default app, and I can name the built-in roles.
- [ ] I can explain Fast/Smart/Verbose, selected vs interesting fields (20%), and read a field summary.
- [ ] I can zoom the timeline, pause/stop/inspect/extend/share/delete a job, and export results.
- [ ] I can use `rename` (quotes, wildcards, no merge) and I ran `splunk_ui.py` and its tests.

## 8. References

- Splunk Docs, Search Manual and SPL2/SPL reference: https://docs.splunk.com
- Splunk Education (free fundamentals): https://www.splunk.com/en_us/training.html
- Splunk Common Information Model docs.
- Boss of the SOC datasets: search GitHub for the official `splunk/botsv1` repository (use the Splunk organization only).
- Splunk Enterprise free trial and Splunk Free license terms (official download page).
- Splunk Core Certified User [certification page](https://www.splunk.com/en_us/training/certification-track/splunk-core-certified-user.html) and [blueprint PDF](https://www.splunk.com/content/dam/splunk2/en_us/pdfs/training/splunk-test-blueprint-user.pdf) (topics 1.0 to 8.0; checked 30 Dec 2026).
- Splunk Search Manual (help.splunk.com, 10.x): [About the Search app](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.2/use-the-search-app/about-the-search-app), [Search actions](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.4/use-the-search-app/search-actions), [Search modes](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.0/using-the-search-app/search-modes), [Use the timeline](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.2/retrieve-events/use-the-timeline-to-investigate-events), [About jobs and job management](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.4/manage-jobs/about-jobs-and-job-management), [Manage search jobs](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.0/manage-jobs/manage-search-jobs).
- SPL reference: [rename](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.2/search-commands/rename), [fieldsummary](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.4/search-commands/fieldsummary); [user-prefs.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.4/configuration-file-reference/10.4.0-configuration-file-reference/user-prefs.conf); [About users and roles](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.2/manage-users/about-users-and-roles).
