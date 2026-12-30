# 07 · Splunk knowledge objects, lookups, alerts and dashboards

> **Module:** 06 · SIEM, Sentinel and Splunk · **Weeks:** 10 · **Time:** ~10 hours
> **You will:** build and debug the Splunk knowledge objects that the Core Certified User and Power User exams test: field extractions, field aliases, calculated fields, lookups, event types, tags, macros, workflow actions, data models, pivot and the CIM. You will also set up scheduled reports and alerts, choose between Classic and Dashboard Studio dashboards, and map each object to its Sentinel / KQL equivalent. And you will learn to check a Splunk config that someone else (or an AI) wrote.

| | |
|---|---|
| **Prerequisites** | Lesson 04 (Splunk and SPL), lesson 05 (KQL and SPL cheat sheet) |
| **Lab** | [`lab/splunk_ko.py`](lab/splunk_ko.py) + [`lab/test_splunk_knowledge_objects.py`](lab/test_splunk_knowledge_objects.py): an offline simulator of Splunk's search-time order, macro expansion, workflow actions and a CIM checker (33 tests) |
| **Maps to** | Splunk Core Certified User (blueprint topics 6.0-8.0) and Splunk Core Certified Power User (all 10 topics), from the official test blueprint PDFs on splunk.com (checked December 2026); Splunk ES and CIM basics for SOC jobs; SC-200 (ASIM and watchlists, as the Sentinel equivalents) |

## In one minute

- **A knowledge object is a saved piece of meaning.** Extractions, aliases, calculated fields, lookups, event types, tags, macros, workflow actions and data models change no data. They are applied **at search time**, every time a search runs.
- **The order is fixed:** extraction → field alias → calculated field → lookup → event type → tag. **Each step sees only what earlier steps made.** A calculated field cannot read a lookup field. An event type cannot search a tag. Most "my field is empty" tickets come from this rule.
- **Nothing warns you.** An alias of a field that does not exist, a lookup that misses because of `ALICE` vs `alice`, or a calculated field that reads a field from its own stanza all **fail silently**. The search still runs, with fewer rows.
- **The CIM is why this matters for detection.** Splunk ES and most shared detection content search data models (`tag=authentication`, `action`, `src`, `user`), not vendor fields. If a source is not normalized, every CIM detection is **blind to it**, and "no results" looks like "no attack".
- **Sentinel solves the same problem with ASIM** (`_Im_Authentication`), watchlists, functions and workbooks. The table in 2.13 maps each Splunk object to its Sentinel equivalent.
- **If an AI writes your `props.conf`, check it in this order:** does each field exist at that stage? Is case handled? Do the tags reach the data model? Run the CIM check and the linter in the lab on the AI's config.

---

## 1. Why it matters in a SOC / cloud-security job

Lesson 04 taught you to *search*. In a real Splunk deployment most of the value sits in the knowledge objects around the search. The `tag=authentication` your detection uses only works because someone created event types and tags. `user` exists on five vendors' logs only because someone wrote aliases. Your alert runs every 10 minutes because someone scheduled it with a throttle. When one of those objects breaks, detections go quiet without any error.

This is also the part of Splunk that an AI assistant can now write for you: "write me props.conf to map these VPN logs to CIM" gives a confident, plausible config in seconds. Sometimes it is right. Often it has exactly the ordering mistakes in this lesson, and they are invisible until an incident review asks "why did we not see the VPN failures?". The skill you need is to **read the config and predict what each stage will produce**. The lab gives you a model to practise that on.

---

## 2. Understand it

### 2.1 The two exams and where each topic is covered

Splunk publishes a test blueprint for each exam (see References). These are the topic names and weights from the PDFs on splunk.com, read December 2026. The blueprint says topics may change without notice, so check again before you book.

**Splunk Core Certified User** (60 questions, 60 minutes including 3 minutes for the exam agreement, no prerequisite exam):

| # | Topic (weight) | Where in this repo |
|---|---|---|
| 1.0 | Splunk basics (5%) | [04 §2.1](04-splunk.md#21-architecture-in-one-minute) |
| 2.0 | Basic searching (22%) | [04 §2.3](04-splunk.md#23-spl-fundamentals) |
| 3.0 | Using fields in searches (20%) | [04 §2.2](04-splunk.md#22-data-basics), §2.2 here |
| 4.0 | Search language fundamentals (15%) | [04 §2.3](04-splunk.md#23-spl-fundamentals) |
| 5.0 | Basic transforming commands: top, rare, stats (15%) | [04 §2.3](04-splunk.md#23-spl-fundamentals), [05](05-kql-spl-cheat-sheet.md) |
| 6.0 | Creating reports and dashboards (12%) | [§2.12](#212-reports-and-dashboards-classic-simple-xml-vs-dashboard-studio) |
| 7.0 | Creating and using lookups (6%) | [§2.5](#25-lookups) |
| 8.0 | Scheduled reports and alerts (5%) | [§2.11](#211-scheduled-reports-and-alerts) |

**Splunk Core Certified Power User** (65 questions, 60 minutes including 3 minutes for the agreement, no prerequisite exam):

| # | Topic (weight) | Where in this repo |
|---|---|---|
| 1.0 | Transforming commands for visualizations: chart, timechart (5%) | [§2.14](#214-power-user-search-commands-chart-fillnull-transaction-vs-stats) |
| 2.0 | Filtering and formatting results: eval, search/where, fillnull (10%) | [§2.14](#214-power-user-search-commands-chart-fillnull-transaction-vs-stats) |
| 3.0 | Correlating events: transactions vs stats (15%) | [§2.14](#214-power-user-search-commands-chart-fillnull-transaction-vs-stats), [04 §2.3](04-splunk.md#23-spl-fundamentals) |
| 4.0 | Creating and managing fields: Field Extractor, regex and delimiter (10%) | [§2.2](#22-field-extractions-and-the-field-extractor) |
| 5.0 | Field aliases and calculated fields (10%) | [§2.3](#23-field-aliases), [§2.4](#24-calculated-fields) |
| 6.0 | Tags and event types (10%) | [§2.6](#26-event-types), [§2.7](#27-tags) |
| 7.0 | Macros, with arguments (10%) | [§2.8](#28-search-macros) |
| 8.0 | Workflow actions: GET, POST, Search (10%) | [§2.9](#29-workflow-actions) |
| 9.0 | Data models and pivot (10%) | [§2.10](#210-data-models-and-pivot) |
| 10.0 | The CIM add-on (10%) | [§2.10](#210-data-models-and-pivot) and [§2.13](#213-splunk-to-sentinel-map-and-how-asim-solves-the-same-problem) |

The exam codes are not printed on any official page we could find. On 30 Dec 2026 we checked the two blueprints, the User and Power User certification pages, the Splunk certification candidate handbook (October 2026), the exam registration tutorial, Splunk's Pearson VUE registration form page, and Pearson VUE's own Splunk page (last updated 2 Nov 2026): all name the exams by title only ("Splunk Core Certified User", "Splunk Core Certified Power User"). Training sites and Splunk Community forum posts call them SPLK-1001 (User) and SPLK-1002 (Power User) (reported by Splunk Community and training providers, 2026; not confirmed on an official page). Search for the exam **by its title** when you register in Pearson VUE. The User certification page lists 60 questions, 60 minutes and USD 130 per attempt, delivered by Pearson VUE; the Power User page also listed USD 130 when checked. Prices change, so check before you book.

### 2.2 Field extractions and the Field Extractor

Search-time fields come from (in order) inline regex extractions, transform-based extractions, then automatic key=value extraction. Lesson 04 showed `rex` inside one search. A **saved** field extraction does the same for everyone, every time, for one sourcetype (or host or source).

| Method | How | Config it writes |
|---|---|---|
| **Field Extractor (FX), regular expression** | In Splunk Web: an event's **Event Actions > Extract Fields**, or Settings > Fields > Field extractions. Highlight a value, FX writes the regex, you check it on more events | `EXTRACT-<class> = <regex with named groups>` in `props.conf` |
| **FX, delimiters** | Choose a delimiter (comma, space, tab, pipe) and name the columns | `REPORT-<class> = <transform>` in `props.conf`, plus `DELIMS` and `FIELDS` in `transforms.conf` |
| **Automatic key=value** | Nothing to do: `user=alice src=203.0.113.5` becomes fields | `KV_MODE` (default `auto`; `none` turns it off; `json` and `xml` exist) |

```ini
# props.conf (FAKE sourcetype)
[fake:sshd]
KV_MODE = none
EXTRACT-a_ssh = (?<ssh_status>Failed|Accepted) password for (?:invalid user )?(?<ssh_user>\S+) from (?<ssh_src>\S+)

[fake:portal]
KV_MODE = none
REPORT-csv = portal_csv

# transforms.conf
[portal_csv]
DELIMS = ","
FIELDS = ts, src_addr, account, result, app_name
```

Test an extraction before you save it: `index=linux sourcetype=fake:sshd | rex "(?<ssh_status>Failed|Accepted) password for ..." | stats count by ssh_status`. FX writes a regex that fits the events you highlighted, not every event. Check rare formats too, like `invalid user` or IPv6.

Two ordering facts from the docs. `EXTRACT-` settings run in **lexicographic order of the class name**, so an extraction that reads a field made by another extraction must sort after it. And `REPORT-` runs after `EXTRACT-`.

### 2.3 Field aliases

An alias gives an existing field a second name. **The original stays.** It is how you make `login`, `ssh_user` and `account` all answer to `user`.

```ini
[fake:vpn]
FIELDALIAS-cim = login AS user client_ip AS src gw AS dest
```

- `AS` overwrites `user` if the event already has one. `ASNEW` keeps an existing value.
- An alias of a field that does not exist **does nothing, silently**. A typo (`src_ip` instead of `src_addr`) leaves `src` empty and gives no error.
- Aliases run **before** calculated fields and lookups, so they cannot alias a field made by `EVAL-` or a lookup.
- Splunk Web: Settings > Fields > Field aliases.

KQL: `project-rename user = login`, or `extend user = login` inside a parser function.

### 2.4 Calculated fields

A calculated field is an `eval` expression saved as a knowledge object. Every search on that sourcetype gets the field automatically.

```ini
[fake:vpn]
EVAL-user   = lower(user)
EVAL-action = case(vendor_action=="deny","failure", vendor_action=="allow","success")
EVAL-app    = "vpn"
```

- It **can** read extracted fields and aliases (`EVAL-user = lower(user)` reads the alias and replaces it).
- It **cannot** read lookup output, event types or tags. They come later. The docs say you get an error in that case. In the lab the field just comes out null, with a trace line.
- All `EVAL-` settings in one stanza run **in parallel**: `EVAL-is_failure = if(action=="failure",...)` cannot see the `action` computed by `EVAL-action` next to it. It reads the old value, or null. This is the nastiest one: the result is a **wrong value, not an empty one**.
- A calculated field with the same name as an extracted field replaces it.
- Splunk Web: Settings > Fields > Calculated fields.

SPL in one search: `| eval action=case(...)`. KQL: `extend action = case(vendor_action == "deny", "failure", vendor_action == "allow", "success", "")`.

### 2.5 Lookups

A lookup adds fields to events from a table: asset owner, VIP flag, department, known-bad IPs.

| Part | What it is | Splunk Web |
|---|---|---|
| **Lookup table file** | The CSV itself (first row = field names) | Settings > Lookups > Lookup table files |
| **Lookup definition** | A name for the file plus options (case sensitivity, matching rules, time-based) in `transforms.conf` | Settings > Lookups > Lookup definitions |
| **Automatic lookup** | Applies the definition to a sourcetype on every search (`LOOKUP-` in `props.conf`) | Settings > Lookups > Automatic lookups |
| Other types | KV Store lookups (a collection that apps can update), external (script) lookups, geospatial lookups | Same menus |

```text
| inputlookup identities.csv                          read the table itself (it is the first command)
| lookup identities user OUTPUT priority department   enrich events in this search
| lookup identities user AS account OUTPUTNEW priority
... | stats count by src | outputlookup bad_src.csv   write results to a lookup (overwrite)
... | outputlookup append=true bad_src.csv            add rows instead
```

```ini
# transforms.conf
[identities]
filename = identities.csv
# case_sensitive_match defaults to true: "ALICE" does not match "alice"

# props.conf
[fake:vpn]
LOOKUP-id = identities user OUTPUTNEW priority department
```

- `OUTPUT` overwrites existing fields. `OUTPUTNEW` only fills fields that are empty.
- **Case.** A CSV lookup matches case-sensitively unless the definition says otherwise. Normalize the key first (`EVAL-user = lower(user)`) or set `case_sensitive_match = false`.
- Lookup files have permissions (private, app, global) like other objects. "It works for me but not for the scheduled search" is often a sharing problem.
- `outputlookup` from a scheduled search is a simple way to maintain a list (for example new admin accounts seen this week). Keep the file small.

KQL: a **watchlist** (`_GetWatchlist('identities')`) or `externaldata`, joined with the `lookup` operator:

```kql
let Ids = _GetWatchlist('identities') | project user = tolower(SearchKey), priority;
SigninLogs
| extend user = tolower(UserPrincipalName)
| lookup kind=leftouter Ids on user
```

### 2.6 Event types

An event type is a **saved search string with a name**, a way to categorize events (`failed_login`, `vpn_session`, `admin_change`). Any event that matches gets the field `eventtype=<name>`.

```ini
# eventtypes.conf
[failed_login]
search = action=failure app=*
priority = 1
```

- The search string is filter terms only. It cannot contain pipes or subsearches.
- It **can** use lookup fields (event types run after lookups). It **cannot** use tags, which run after event types. `search = tag=failure priority=critical` is accepted and **never matches**.
- Priority (1 is first) controls the order when several event types match.
- Create one from a search with **Save As > Event Type**, or in Settings > Event types. Use `| search eventtype=failed_login`.

DBA view: an event type is a **view with only a WHERE clause**.

### 2.7 Tags

A tag is a label on a **field=value pair**: `eventtype=failed_login` → `authentication`, `failure`; `host=web01.example.com` → `prod`, `pci`.

```ini
# tags.conf
[eventtype=failed_login]
authentication = enabled
failure = enabled
```

Search: `tag=authentication`, or for one field `tag::host=pci`. Tags are applied **last**, so they can label any field, including event types, lookup fields and aliases. The CIM uses this chain: **event type → tag → data model**. The Authentication data model finds its events by `tag=authentication`. No tag means not in the data model, whatever the fields look like.

### 2.8 Search macros

A macro is a **reusable piece of SPL** with a name. You call it with backticks.

```ini
# macros.conf
[auth_indexes]
definition = (index=linux OR index=vpn OR index=portal)

[failed_logins(2)]
args = window, threshold
definition = `auth_indexes` tag=authentication action=failure earliest=-$window$ | stats count by src | where count >= $threshold$
validation = isint($threshold$)
errormsg = threshold must be a whole number
```

```text
`failed_logins(15m,3)`
```

- With arguments, the **name includes the argument count**: `failed_logins(2)`. Calling `failed_logins(15m)` looks for `failed_logins(1)` and fails.
- Each `$arg$` is replaced **everywhere in the definition, also inside quotes**. Do not quote the value in both places.
- A validation expression (an eval expression such as `isint($threshold$)`) rejects bad arguments with your error message.
- Macros can call macros. In the search bar, the macro-expand keyboard shortcut (Ctrl+Shift+E on Windows/Linux, Cmd+Shift+E on macOS) shows the full search. **Always expand before you trust a macro**, especially one written by someone else.
- Splunk Web: Settings > Advanced search > Search macros. ES and the CIM use macros for index lists, so changing one macro changes many detections.

KQL: a **saved function** with parameters, or `let` with a lambda:

```kql
let failed_logins = (window:timespan, threshold:int) {
    SigninLogs | where TimeGenerated > ago(window) and ResultType != "0"
    | summarize count() by IPAddress | where count_ >= threshold
};
failed_logins(15m, 3)
```

### 2.9 Workflow actions

A workflow action adds an item to an event's or a field's **Event Actions** menu. It uses the event's field values.

| Type | Does | Example |
|---|---|---|
| **GET** link | Opens a URL with field values in it | Threat-intel lookup for `$src$` |
| **POST** link | Sends field values in a form body to a URL | Open a ticket with `$user$` and `$src$` |
| **Search** | Runs a new Splunk search with field values in it | All auth events from `$src$` in the last 24 h |

```ini
# workflow_actions.conf (FAKE URLs)
[ip_reputation_get]
type = link
label = Check $src$ reputation
fields = src
display_location = both
link.method = get
link.uri = https://ti.example.com/ip?q=$src$
link.target = blank

[pivot_search]
type = search
label = All auth events from $src$
fields = src
search.search_string = tag=authentication src="$src$" earliest=-24h
```

- `fields` lists what an event must have for the action to appear.
- The docs say inserted values in link actions are URI-encoded.
- **Security angle.** A GET workflow action sends field values (IPs, users, sometimes hashes) to an outside site. That can leak internal data or tip off an attacker who watches their own infrastructure. Point workflow actions at approved internal tools. In search actions, quote the token (`src="$src$"`) so a value with spaces cannot change the search.

Sentinel equivalent: entity actions, and running a playbook on an entity or incident. Defender XDR has "Go hunt" for a similar pivot.

### 2.10 Data models and pivot

A **data model** is a hierarchy of **datasets** that describes one kind of data with standard fields. The blueprint uses the older word "attributes" for those fields.

| Piece | Meaning |
|---|---|
| **Root event dataset** | Defined by a **constraint** (a search with no pipes), for example `tag=authentication` |
| **Root search dataset** | Defined by any search, including transforming commands. Limited acceleration options |
| **Child dataset** | Adds a constraint to its parent (`action=failure`) and inherits the parent's fields |
| **Fields** | Auto-extracted, eval expression, lookup, regular expression, geo IP |
| **Acceleration** | Splunk pre-builds summaries so `tstats` is very fast. Needs at least one root event dataset (or a root search dataset with streaming commands only) |

**Pivot** is the drag-and-drop report builder on top of a data model. Users get tables and charts without writing SPL. The **Power User link**: pivot depends on the data model, and the data model depends on the tags and fields underneath.

```text
| tstats summariesonly=true count from datamodel=Authentication where Authentication.action="failure" by Authentication.src
| datamodel Authentication Failed_Authentication search | stats count by user
```

**The Common Information Model (CIM) add-on** (`Splunk_SA_CIM` on Splunkbase) ships a set of these data models (Authentication, Network Traffic, Endpoint, Web, Change and more), their documentation, and tools such as a CIM validation command. Index-constraint macros are set on the add-on's setup page (check the macro names in your version). The CIM Authentication docs list, for example:

| CIM Authentication | Value |
|---|---|
| Root tag | `authentication` (child datasets: `default`, `cleartext`/`insecure`, `privileged`) |
| `action` | `success`, `failure`, `pending`, `error` |
| `app`, `src`, `dest`, `user` | Recommended fields (application, source host or IP, target host, login identity) |

**How you normalize a new source to the CIM** (this is what blueprint 10.3 asks):

1. Find the data model (a VPN login belongs in **Authentication**) and read its required tags and fields.
2. Extract the raw fields (2.2).
3. Alias vendor names to CIM names (2.3).
4. Calculate the CIM values the vendor does not have. Vendor `deny` becomes CIM `action=failure` (2.4).
5. Create event types for the categories (2.6) and tag them with the data model's tags (2.7).
6. Validate: `| datamodel Authentication search | search sourcetype=fake:vpn | table action app src dest user`, or the CIM validation tooling. Every field filled, every value from the allowed list.

Many vendors' **Technology Add-ons (TAs)** on Splunkbase already do steps 2-5. Write your own only for custom logs. And check the TA's mapping before you trust it.

**Why the CIM matters for detection.** Splunk ES correlation searches and most shared detection content query data models, not vendor fields. In the lab, the naive config leaves the portal events without `src`. The data-model detection then reports `(no src)` and **loses 203.0.113.77 completely**. Nothing errors. The detection is simply blind to that source.

### 2.11 Scheduled reports and alerts

Lesson 04 [§2.4](04-splunk.md#24-saved-searches-alerts-dashboards) introduced these objects. These are the details the exams ask about and the ones that break in production.

**Scheduled report:** a saved search with a schedule (simple or cron) and a time range. Options include the schedule window (it may start late when the scheduler is busy) and schedule priority. Results can be emailed or used by dashboards. A dashboard panel that uses a scheduled report's results is much cheaper than one live search per viewer.

**Alert:** a saved search with a trigger.

| Setting | Choices | Watch out |
|---|---|---|
| Type | **Scheduled** (runs on a schedule over a time range) or **real-time** | Real-time alerts cost search capacity. Prefer scheduled |
| Trigger condition | Number of results, number of hosts, number of sources, or a **custom** condition (for example `search count > 10`) | The custom condition is a second search over the results. Put the threshold there, not in the base search, if you want the counts in the email |
| Trigger | **Once** per run, or **for each result** | For each result + no throttle = an alert storm |
| Throttle | Suppress for a period, optionally **per field value** (for example per `src`) | Without throttling, the same attacker IP alerts every 10 minutes |
| Actions | Add to Triggered Alerts, send email, webhook (the URL must be on the allow list in recent versions), log an event, output results to a lookup, plus app-provided actions | A webhook to chat or ticketing is how many SOCs get alerts |

```text
Spray alert: run every 10 min over earliest=-10m@m latest=@m
index=vpn sourcetype=fake:vpn action=failure | stats dc(user) as users count by src | where users >= 8
Trigger: number of results > 0, for each result. Throttle 60 min by src. Action: webhook to the SOC queue.
```

- **Time range = schedule.** Every 10 minutes over the last 10 minutes, snapped (`@m`), leaves no gaps. Every 10 minutes over the last 5 has gaps. Every 10 over the last 60 gives duplicates, which the throttle must absorb. Leave room for late data with an offset (`earliest=-15m@m latest=-5m@m`).
- **Fired alerts:** Activity > Triggered Alerts shows alerts that used the Add to Triggered Alerts action.
- **Alert on silence:** to alert when **no** events arrive, count over the window and trigger on `count=0`.

Sentinel: a **scheduled analytics rule** with its frequency and lookback, alert threshold, event grouping, **suppression** (the throttle), and automation rules or playbooks (the actions). See [03 §2.5](03-microsoft-sentinel.md#25-analytics-rules).

### 2.12 Reports and dashboards: Classic (Simple XML) vs Dashboard Studio

| | Classic dashboards | Dashboard Studio |
|---|---|---|
| Source | **Simple XML** | **JSON** definition (data sources, visualizations, inputs, layout as separate stanzas) |
| Layout | Rows and panels | Absolute (free placement, images, shapes) or grid |
| Searches | Base searches + post-process searches | Data sources, including chained searches (`ds.chain`) on a base search |
| Custom JavaScript / CSS | Supported (with platform restrictions) | Not supported |
| Use it for | Older apps, dashboards that need custom JS | New dashboards (the newer framework) |

From a search: **Save As > Report**, then **Add to dashboard**. Or **Save As > Dashboard panel**. You can open a Classic dashboard in Dashboard Studio, but some elements do not convert. Test, and keep the old one until the new one works.

Rules for a SOC dashboard: every panel has a fixed time range or uses the shared time picker. Heavy panels use a base search, a chain or a scheduled report. Panels use `tstats` on accelerated data models where possible. One panel shows **data health** (events per source per hour), so a quiet source is visible.

Sentinel equivalent: **workbooks** (Azure Monitor workbooks), plus Defender XDR and Power BI reports for management.

### 2.13 Splunk-to-Sentinel map and how ASIM solves the same problem

| Splunk object | Sentinel / KQL equivalent | DBA analogy |
|---|---|---|
| Field extraction (`EXTRACT-`, `REPORT-`, `rex`) | `parse`, `extract()`, `parse_json()`, `parse-kv`; or a DCR transformation at ingest | Parsing a flat file with SQL*Loader control files |
| Field alias | `project-rename`, `extend new = old` in a parser function | A **synonym**, or a column alias in a view |
| Calculated field | `extend` in a function or parser | A **virtual column** |
| Lookup / automatic lookup | Watchlist + `lookup` operator, `externaldata` | A **reference (dimension) table** and a join |
| `outputlookup` | Watchlist update via API, or KQL jobs / summary rules writing a table ([03 §2.11.2](03-microsoft-sentinel.md#2112-kql-jobs-and-summary-rules)) | `INSERT ... SELECT` into a small table |
| Event type | A saved function that returns filtered rows. ASIM's `EventType` / `EventResult` fields | A **view with a WHERE clause** |
| Tag | No direct twin. Watchlist labels, ASIM schema membership, incident tags | A category column |
| Macro (with args) | Saved **function** with parameters, `let` lambda | A **stored procedure** or SQL*Plus `&1` substitution |
| Workflow action | Entity actions, playbook on entity, "Go hunt" | A report drill-through link |
| Data model (accelerated) | ASIM schema; ingest-time normalized `ASim*Logs` tables; summary rules | A **materialized view** with query rewrite |
| CIM add-on | **ASIM** (schemas + parsers + content) | A canonical data model / enterprise data dictionary |
| Pivot | Workbook query builder (no exact twin) | A BI tool on top of a view |
| Scheduled alert + throttle | Scheduled analytics rule + suppression | A scheduled job with a "don't re-notify" flag |
| Dashboard (Studio / Classic) | Workbook | An APEX / BI dashboard |

**ASIM in one paragraph** (from Microsoft Learn, checked December 2026). ASIM defines normalized **schemas** (Authentication, Network Session, DNS, Process Event, File, Registry, Web Session, Audit, User Management and more). **Unifying parsers** named `_Im_<schema>` call **source-specific parsers** (`_Im_<schema>_<source>V<version>`). They accept filtering parameters, and an older `_ASim_<schema>` set without parameters is kept for backward compatibility. Normalization can be at **query time** (parsers are KQL functions over stored data) or **ingest time** (into tables such as `ASimAuthenticationEventLogs`). One rule then covers every source, the same promise as the CIM. Lesson 01 [§2.4](01-siem-concepts.md#24-parsing-and-normalization) has the comparison of CIM, ASIM, ECS and OCSF.

```kql
// ASIM: failed logins by source across every source that has an Authentication parser
_Im_Authentication(starttime=ago(1h), endtime=now())
| where EventResult == "Failure"
| summarize Failures = count(), Users = dcount(TargetUsername) by SrcIpAddr
| where Failures >= 10
```

```text
SPL / CIM: the same question
| tstats summariesonly=true count dc(Authentication.user) as users from datamodel=Authentication
  where Authentication.action="failure" earliest=-1h by Authentication.src
| where count >= 10
```

Same trap on both sides: **a source with no parser or no tags is invisible to the normalized query.** Before you say "no failures", check that the source appears in the normalized view at all (`| tstats count from datamodel=Authentication by sourcetype`, or `_Im_Authentication | summarize count() by EventProduct`).

### 2.14 Power User search commands: chart, fillnull, transaction vs stats

Lesson 04 covers `timechart`, `eval`, `where` and `transaction`. These three complete Power User topics 1-3.

```text
| chart count over src by action                  rows = src, columns = action values (one row per src)
| timechart span=1h count by app limit=5 useother=f
| chart count by src action | fillnull value=0   empty cells become 0, so you can sort and compare
| search action=failure                            search syntax after a pipe (case-insensitive values)
| where action="failure"                           eval syntax (case-sensitive, functions allowed)
```

- `chart ... over X by Y` gives a 2-D table. `timechart` is `chart` with `_time` as X.
- `fillnull` (default value `0`) matters before math. A null in `failures/total` gives a null, not 0.
- **transaction vs stats:** use `stats` (with `values()`, `range(_time)`, `earliest()`, `latest()`) to group by fields. It is fast and has no limits on large data. Use `transaction` when you need `maxspan`/`maxpause` sessions, start and end events (`startswith`/`endswith`), or the grouped raw events, and only on a small result. Example: `transaction user startswith="action=failure" endswith="action=success" maxspan=10m` finds failures followed by a success.

> **From DBA to security**
> - **The search-time order is SQL's logical query order.** In SQL you cannot use a SELECT alias in WHERE, because WHERE is evaluated first. In Splunk you cannot use a lookup field in `EVAL-`, because EVAL runs first. Same rule, different list.
> - **`EVAL-` fields in one stanza are like expressions in one SELECT list:** `SELECT a+1 AS b, b*2 AS c` does not see the new `b`.
> - **The CIM is your enterprise data dictionary.** A source that is not mapped is like a table missing from the reporting views: the reports run, but without it.
> - **Accelerated data models are materialized views:** fast, but only as fresh as their last refresh (watch the acceleration status).
> - **Case-sensitive lookups** behave like a `VARCHAR` join with a binary collation: `'ALICE' <> 'alice'`.

### 2.15 Checking a Splunk config that an AI wrote

Use this whenever an assistant, a TA or a colleague hands you knowledge objects.

| # | Check | How |
|---|---|---|
| 1 | Every field an `EVAL-` reads exists **before** EVAL: extracted or aliased, not from a lookup | Read the expression. Run `python lab/splunk_ko.py`-style lint, or test with `\| table` |
| 2 | No `EVAL-` reads another `EVAL-` in the same stanza | Same. Look for a field that is both defined and read |
| 3 | Every alias source really exists in the data | `index=... sourcetype=... \| fieldsummary \| table field count` |
| 4 | Lookup keys match in **case and format** (`ALICE` vs `alice`, `CONTOSO\alice` vs `alice@contoso.example`) | `\| lookup ... \| stats count(priority) as hit count` |
| 5 | Event types use fields, not tags | `eventtypes.conf`: no `tag=` |
| 6 | The source shows up in the data model with every required field filled | `\| datamodel Authentication search \| search sourcetype=X \| fieldsummary` |
| 7 | CIM values come from the allowed list (`action=failure`, not `deny` or `FAIL`) | `\| stats count by action` on the data model |
| 8 | Macros expand to what you expect | Expand them in the search bar before you trust a detection |
| 9 | Alerts: time range matches schedule, throttle set, action tested | Run once by hand. Check Triggered Alerts |
| 10 | Workflow actions only send data to approved tools | Read `link.uri` |

---

## 3. Hands-on

### 3.1 Run the lab

```bash
python cybersecurity-track/06-siem-sentinel-splunk/lab/splunk_ko.py
```

The lab applies two configs to the same 7 fake login events from three products (sshd text, VPN key=value, a CSV portal log). The **naive** config is the kind a quick human or AI draft produces. The **fixed** config is the reviewed version. Real output:

```text
search-time order: extract -> report -> kv -> fieldalias -> eval -> lookup -> eventtype -> tag

== NAIVE config (looks fine, hides data) ==
CIM Authentication: 5/7 events compliant
  fake:portal  2026-12-01T09:01:00Z  missing src; missing dest
  fake:portal  2026-12-01T09:01:02Z  missing src; missing dest
failed logins by src (data model view): {'(no src)': 2, '198.51.100.66': 1, '203.0.113.50': 2}
tag=vip events: ['alice@fake:sshd', 'alice@fake:sshd', 'alice@fake:sshd']
EVAL-is_failure on sshd (wrong, no warning): ['Failed->no', 'Failed->no', 'Accepted->no']
silent failures in the trace:
  - alias src_ip->src: 'src_ip' does not exist, alias did nothing
  - eval priority_label: null (missing at this stage: priority)
  - lookup identities: no row for user='ALICE'
lint:
  - fake:sshd: EVAL-is_failure reads 'action', another calculated field in the same stanza (they are computed in parallel)
  - fake:sshd: EVAL-priority_label reads 'priority', which a lookup adds later (lookups run after calculated fields)
  - eventtype vip_failure: searches 'tag=failure', but tags are applied after event types, so it never matches

== FIXED config ==
CIM Authentication: 7/7 events compliant
failed logins by src (data model view): {'198.51.100.66': 1, '203.0.113.50': 2, '203.0.113.77': 2}
tag=vip events: ['alice@fake:sshd', 'alice@fake:sshd', 'alice@fake:sshd', 'alice@fake:vpn']
lint: no problems

== macro expansion ==
(index=linux OR index=vpn OR index=portal) tag=authentication action=failure earliest=-15m | stats count by src | where count >= 3
rejected: threshold must be a whole number and window like 15m

== workflow actions on the first VPN failure ==
ip_reputation_get: {'label': 'Check 198.51.100.66 reputation', 'method': 'GET', 'url': 'https://ti.example.com/ip?q=198.51.100.66'}
open_ticket_post: {'label': 'Open ticket for alice', 'method': 'POST', 'url': 'https://tickets.example.com/new', 'body': {'summary': 'Login failures for alice from 198.51.100.66', 'queue': 'soc'}}
pivot_search: {'label': 'All auth events from 198.51.100.66', 'search': 'tag=authentication src="198.51.100.66" earliest=-24h'}
```

Read it as an incident review. With the naive config, the CIM check says 5 of 7 events are fine. Yet the brute-force source 203.0.113.77 is missing from the detection. `is_failure` says "no" for real failures. The VIP's VPN failure is not tagged `vip`, because the lookup missed `ALICE`. The CIM check alone did not catch the last two problems: the data was "compliant" but wrong. The linter found the ordering bugs, and the trace found the silent misses. You need both, plus your own eyes.

Run the tests (33 for this lab):

```bash
python -m pytest cybersecurity-track/06-siem-sentinel-splunk -p no:cacheprovider
```

### 3.2 By hand in Splunk (trial or Docker, from lesson 04)

Use the lesson 04 lab data (`lab/queries/events.csv`, sourcetype `lab_events`) or paste the 7 `_raw` lines from `RAW_EVENTS` in `splunk_ko.py` into a test index with the three sourcetypes.

1. **Lookup.** Create `identities.csv` (`user,priority,department` with alice, bob, carol), upload it (Settings > Lookups > Lookup table files), add a definition, and run `| inputlookup identities.csv`. Then make it an **automatic lookup** on `fake:vpn` and search `sourcetype=fake:vpn | table user priority`. Is ALICE enriched? Fix it two ways: `EVAL-user = lower(user)`, then (separately) case-insensitive matching on the definition.
2. **Field extraction.** Use the Field Extractor on a `fake:sshd` event (regex) and on a `fake:portal` event (delimiter: comma). Compare the regex FX wrote with the one in `splunk_ko.py`.
3. **Alias + calculated field.** Create the aliases and `EVAL-action` from 2.3 and 2.4. Then create the naive `EVAL-is_failure` and see it come out wrong. Move the logic into `if(vendor_action=="deny",...)` (a field that exists earlier) to fix it.
4. **Event type + tags.** Save `action=failure app=*` as event type `failed_login` and tag it `authentication` and `failure`. Search `tag=authentication`.
5. **Macro.** Create `failed_logins(2)` with validation. Call it, expand it, and call it with `three` to see the error.
6. **Workflow actions.** Create the three from 2.9, with an internal or `example.com` URL. Open an event's Event Actions menu and check which actions appear for events without `src`.
7. **CIM.** Install the CIM add-on from Splunkbase (on a lab instance only), set the index constraint for Authentication to your test index, and run `| datamodel Authentication search | table sourcetype action app src dest user`. Every column filled?
8. **Pivot.** Build a pivot on Authentication: failures by `src`, split by `app`. Save it as a report and add it to a new **Dashboard Studio** dashboard.
9. **Alert.** Schedule the spray alert from 2.11 with a throttle by `src`, trigger it with test events, and find it in Triggered Alerts.

### 3.3 Break it yourself

1. In `PROPS_FIXED["fake:vpn"]`, rename `EVAL-user` to `EVAL-zuser` with `lower(user)`. Does the lookup still hit `ALICE`? Why? (Hint: which field does the lookup read?)
2. Change `FIELDALIAS-cim` for `fake:sshd` from `AS` to `ASNEW` and add a key=value pair `user=root` to the raw line (and turn `KV_MODE` back on). Which `user` wins?
3. Change the lookup's `OUTPUTNEW` to `OUTPUT` and give one raw event a `priority=low` pair. What happens to the VIP tag?
4. Add an event type `brute_force` with `search = action=failure | stats count`. What should a linter say? (Splunk does not accept pipes in event types.) Extend `lint_knowledge_objects()` to catch it, and add a test.
5. Make `failed_logins(2)` call itself. What does `expand_macros` raise, and why does Splunk need the same guard?
6. Give a workflow action `link.uri = https://ti.example.com/?q=$_raw$`. What leaves your network when an analyst clicks it?

---

## 4. Real-world scenarios

**Scenario 1: "The VPN brute-force detection never fires."** The ES correlation search uses `datamodel=Authentication`. *Investigate:* `| tstats count from datamodel=Authentication by sourcetype` shows no VPN sourcetype. The VPN TA was installed on the indexers but not the search head, so its aliases, event types and tags (all search-time) never apply. *Do:* install the TA on the search head, re-check the data model, and add a data-health panel per sourcetype.

**Scenario 2: "VIP alerts stopped after the identity team changed the export."** The identities CSV now has `ALICE@CONTOSO.EXAMPLE` instead of `alice`. *Investigate:* `| lookup identities user | stats count(priority) as hits count` shows 0 hits. *Do:* normalize both sides (`lower()`, split the UPN), set matching explicitly, and add a scheduled search that alerts when the hit rate drops.

**Scenario 3: "An AI assistant generated props.conf for a new SaaS log."** It looks clean. *Investigate:* run the checklist in 2.15. One `EVAL-` reads a lookup field, and `action` values are `Deny`/`Allow` (not CIM). *Do:* fix the order and the value mapping, validate in the data model, and keep the config in version control with a review. The AI wrote a draft. You own what goes live.

**Scenario 4: "Alert storm: 400 emails in an hour."** The alert triggers for each result with no throttle, every 5 minutes over the last 60 minutes. *Do:* match the time range to the schedule, throttle by `src`, and send to the queue (webhook) instead of email.

---

## 5. Common mistakes

- A calculated field that reads a lookup field, or another calculated field in the same stanza.
- An event type that searches `tag=...`.
- Alias typos. A missing source field gives no error.
- Case or format mismatches in lookup keys.
- Normalizing fields but forgetting the **tags**, so the source is not in the data model.
- CIM values copied from the vendor (`deny`, `FAIL`) instead of the allowed list (`failure`).
- Workflow actions that send internal data to public websites.
- Macros nobody expands, so a changed index macro silently drops a source from many detections.
- Alerts with a time range that does not match the schedule (gaps or duplicates), no throttle, or "for each result" by accident.
- Dashboards with many live, all-time searches instead of base searches or scheduled reports.
- Knowledge objects left **private** to their creator, so scheduled searches owned by others do not see them.

---

## 6. Interview questions

<details><summary><b>Q1. What is a knowledge object? Give five examples.</b></summary>
A saved object that adds meaning to data at search time without changing the indexed data: field extractions, field aliases, calculated fields, lookups, event types, tags, macros, workflow actions, data models, saved searches.
</details>

<details><summary><b>Q2. In what order does Splunk apply search-time knowledge objects, and why does it matter?</b></summary>
Field extractions (inline, then transform-based, then automatic key=value), field aliases, calculated fields, lookups, event types, tags. Each can only use fields from earlier steps: a calculated field cannot use lookup output, and an event type cannot use tags. Getting this wrong gives empty or wrong fields without an error.
</details>

<details><summary><b>Q3. Field alias vs calculated field?</b></summary>
An alias gives an existing field a second name (the original stays). A calculated field computes a new value with an eval expression (`case`, `lower`, `if`). Use an alias to rename `login` to `user`. Use a calculated field to turn `deny` into `action=failure`.
</details>

<details><summary><b>Q4. Explain lookup file, lookup definition and automatic lookup.</b></summary>
The file is the CSV. The definition names it and sets options such as case sensitivity. The automatic lookup applies the definition to a sourcetype on every search, so users do not need `| lookup`. `inputlookup` reads the table, `outputlookup` writes search results to it.
</details>

<details><summary><b>Q5. OUTPUT vs OUTPUTNEW?</b></summary>
OUTPUT overwrites the fields in the event. OUTPUTNEW only fills fields that are empty.
</details>

<details><summary><b>Q6. Event type vs tag?</b></summary>
An event type is a named search that categorizes matching events (`eventtype=failed_login`). A tag is a label on any field=value pair, often on event types (`authentication`). The CIM finds events through tags. Event types cannot reference tags, because tags are applied after event types.
</details>

<details><summary><b>Q7. How do macro arguments work?</b></summary>
The macro name includes the argument count, for example `failed_logins(2)`. `args` lists the names, and each `$name$` in the definition is replaced by the value (everywhere, including inside quotes). A validation expression can reject bad values with an error message. You call it with backticks.
</details>

<details><summary><b>Q8. Name the three workflow action types.</b></summary>
GET (open a URL with field values), POST (send field values in a request body), and Search (run a new Splunk search with field values). They appear in the event or field menu when the required fields exist.
</details>

<details><summary><b>Q9. What is the relationship between a data model and pivot?</b></summary>
A data model defines datasets (constraints) and fields over the data. Pivot is the UI that builds reports and charts from a data model without SPL. Pivot can only show what the data model, and the tags and fields under it, provide.
</details>

<details><summary><b>Q10. What is the CIM and why does a SOC care?</b></summary>
The Common Information Model add-on provides standard data models (Authentication, Network Traffic, Endpoint, Web...) with standard tags, field names and values. Detections and ES content written once against the CIM work for every normalized source. A source that is not normalized is invisible to those detections.
</details>

<details><summary><b>Q11. How would you onboard a new VPN log to the CIM?</b></summary>
Choose the Authentication data model, extract fields, alias vendor names to CIM names, calculate CIM values (`action`), create event types and tag them `authentication`, then validate in the data model that every required field is filled with allowed values. Use the vendor TA if one exists, and review its mapping.
</details>

<details><summary><b>Q12. What is the Sentinel equivalent of the CIM, a lookup and a macro?</b></summary>
ASIM (schemas and `_Im_` parsers), watchlists (`_GetWatchlist` with the `lookup` operator), and saved KQL functions with parameters.
</details>

<details><summary><b>Q13. An alert runs every 15 minutes over the last 60 minutes and triggers for each result. What is wrong?</b></summary>
Each event is seen four times. Either match the window to the schedule (last 15 minutes, snapped, with an offset for late data) or throttle by the entity field for at least the overlap.
</details>

<details><summary><b>Q14. Classic dashboards vs Dashboard Studio?</b></summary>
Classic uses Simple XML and supports custom JS/CSS. Dashboard Studio uses a JSON definition, flexible layouts and typed data sources (including chained searches), but no custom JS/CSS. New dashboards usually go in Studio.
</details>

<details><summary><b>Q15. When do you use transaction instead of stats?</b></summary>
When you need sessions defined by time limits (`maxspan`, `maxpause`), start and end events, or the grouped raw events, on a small result set. Otherwise `stats` is faster and scales.
</details>

---

## 7. Checklist

- [ ] I can recite the search-time order and give one bug that each step boundary causes.
- [ ] I created a lookup file, definition and automatic lookup, and fixed a case mismatch.
- [ ] I can write an alias, a calculated field, an event type, tags and a macro with arguments, and say where each one lives in the config.
- [ ] I can describe GET, POST and Search workflow actions and their data-leak risk.
- [ ] I can explain data model → pivot, and normalize a source to CIM Authentication.
- [ ] I can map each Splunk object to its Sentinel equivalent, including ASIM.
- [ ] I set up a scheduled alert with a matching time range and a throttle.
- [ ] I ran the 2.15 checklist on a config I did not write.
- [ ] `python -m pytest cybersecurity-track/06-siem-sentinel-splunk -p no:cacheprovider` passes.

## 8. References

- Splunk, Core Certified User test blueprint (PDF): https://www.splunk.com/en_us/pdfs/training/splunk-test-blueprint-user.pdf
- Splunk, Core Certified Power User test blueprint (PDF): https://www.splunk.com/en_us/pdfs/training/splunk-test-blueprint-power-user.pdf
- Splunk, Core Certified Power User certification page: https://www.splunk.com/en_us/training/certification-track/splunk-core-certified-power-user.html
- Splunk Docs, The sequence of search-time operations (Knowledge Manager Manual): https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.9/get-started-with-knowledge-objects/the-sequence-of-search-time-operations
- Splunk Docs, Design data models: https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.2/build-a-data-model/design-data-models
- Splunk Docs, Overview of the Splunk Common Information Model: https://help.splunk.com/en/data-management/common-information-model/6.0/introduction/overview-of-the-splunk-common-information-model
- Splunk Docs, CIM Authentication data model: https://help.splunk.com/en/splunk-enterprise/common-information-model/8.8/data-models/authentication
- Splunk Docs, Configure alert trigger conditions: https://help.splunk.com/en/splunk-cloud-platform/alert-and-respond/alerting-manual/10.7/manage-alert-trigger-conditions-and-throttling
- Splunk Docs, Use a webhook alert action: https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.9/configure-alert-actions/use-a-webhook-alert-action
- Splunk Docs, workflow_actions.conf: https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.4/configuration-file-reference/10.4.6-configuration-file-reference/workflow_actions.conf
- Splunk Docs, What is Splunk Dashboard Studio?: https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/dashboard-studio/10.0/introduction-to-splunk-dashboard-studio
- Microsoft Learn, Normalization and ASIM: https://learn.microsoft.com/azure/sentinel/normalization
- Microsoft Learn, ASIM parsers overview: https://learn.microsoft.com/azure/sentinel/normalization-parsers-overview
- Microsoft Learn, Watchlists in Microsoft Sentinel: https://learn.microsoft.com/azure/sentinel/watchlists

---

← [06 · Real-world Sentinel and Defender pitfalls](06-real-world-pitfalls.md) · [Module 06 README](README.md) · [08 · Sentinel tables, and checking the KQL your AI wrote](08-sentinel-tables-and-checking-ai-written-kql.md) →
