# Lab: Variant analysis, from one fixed bug to a hunt across sibling repos

**Topic:** variant analysis and custom rules (one confirmed bug → a rule → a hunt → fix the class → track recurrence). Lesson: [04 variant analysis and custom rules](../../04-variant-analysis-and-custom-rules.md). Related: [custom-rules-regex-ast-graph](../custom-rules-regex-ast-graph/README.md) (the three rule styles), [bandit-custom-checks](../bandit-custom-checks/README.md), [real-tools/semgrep-codeql.md](../../real-tools/semgrep-codeql.md).

**Time:** 90 minutes. **Tests:** 19, all offline. **Safety:** every file under [fixtures/](fixtures/) is only **parsed** with Python's `ast`; nothing is imported or executed. Repos, bug ids and history are FAKE.

## The story

A pen-test confirmed SQL injection in `payments-api` (`BUG-152`). The developer fixed one line: string concatenation became a bind parameter ([before.py](fixtures/fix_commit/before.py) → [after.py](fixtures/fix_commit/after.py)). The same team style is used in three sibling repos: `orders-api`, `reports-batch` and `loyalty-web`. Your job is to find out whether the bug was a one-off or a **class**, and what to build so it stops coming back.

## What it does

| Step | Function in [variant_hunt.py](variant_hunt.py) | What it teaches |
|---|---|---|
| 1. Derive | `derive_rule(before, after, ...)` | Compare the sink calls in the fix commit: which call, which bad argument shape, which safe shape. This is the **exact** rule |
| 2. Generalise | `generalise(rule)` | From the instance to the **class**: the sink family (`execute`, `executemany`), every way to build a SQL string (concatenation, f-string, `.format`, `%`), and one-hop variables (`q = "..." + x; cur.execute(q)`) |
| 3. Self-test | `self_test(rule, before, after)` | The rule must **flag the before file and stay quiet on the after file**. The same idea as `semgrep --test` with `ruleid:` and `ok:` annotations |
| 4. Hunt | `scan_repos(rule, fixtures/repos)` | Scan the siblings. Module-level string constants and folded literals are treated as safe. `# variant-ok: <reason>` suppresses a line **only with a reason** |
| 5. Recurrence | `recurrence_report(history, controls, findings, today)` | Per bug class: confirmed bugs in the window, whether the class recurred (and in the same repo), open variants now, and the **next rung** of the ladder event → bug → gate → secure default → template |
| 6. Export | `to_semgrep(rule)` | Print the rule as a Semgrep-style YAML **sketch** (untested; run `semgrep --test` before you trust it) |

## Run

```text
.venv/Scripts/python devsecops-course/05-static-analysis-and-secrets/labs/variant-analysis/demo.py
.venv/Scripts/python -m pytest devsecops-course/05-static-analysis-and-secrets/labs/variant-analysis -q -p no:cacheprovider
```

## Expected output (real run)

```text
== 1. rule derived from the fix commit (exact)
sinks=('execute',) shapes=('concat',) follow_variables=False
self-test: {'flags_before': True, 'quiet_after': True, 'passed': True}

== 2. generalised to the bug class
sinks=('execute', 'executemany') shapes=('concat', 'fstring', 'format', 'percent') follow_variables=True
self-test: {'flags_before': True, 'quiet_after': True, 'passed': True}

== 3. hunt across three sibling repos
exact rule: 1 open   generalised rule: 6 open, 1 suppressed
  loyalty-web/web/views.py:20        search_members    execute() concat                OPEN  ! suppression has no reason: still counted as open
  orders-api/app/db.py:9             order_by_id       execute() fstring               OPEN
  orders-api/app/db.py:26            orders_by_status  execute() format                OPEN
  reports-batch/jobs/report.py:10    regional_report   execute() concat via variable   OPEN
  reports-batch/jobs/report.py:15    monthly_report    execute() percent               OPEN
  reports-batch/jobs/report.py:26    region_summary    execute() concat                SUPPRESSED (region checked against the fixed REGIONS allow-list above)
  reports-batch/jobs/report.py:31    purge_month       executemany() concat            OPEN

== 4. recurrence by bug class (window: 365 days to 2026-12-15 )
bug class                        confirmed recurred open variants  next rung
----------------------------------------------------------------------------
CWE-89 SQL injection                     2      yes             6  gate
CWE-798 hard-coded credential            2      yes             0  template
CWE-639 IDOR                             1       no             0  gate
CWE-78 OS command injection              1       no             0  gate
* = the same repo had this class twice in the window

== 5. the same rule as a Semgrep-style sketch (test it with `semgrep --test` before use)
rules:
  - id: sqli-string-built-query
    languages: [python]
    severity: ERROR
    message: SQL text built from a value (CWE-89 SQL injection); use constant SQL text + bind parameters.
    metadata: {bug_class: "CWE-89 SQL injection", derived_from: "payments-api BUG-152 fix"}
    pattern-either:
      - pattern: $CUR.execute("..." + $X, ...)
      - pattern: $CUR.execute(f"...", ...)
      - pattern: $CUR.execute("...".format(...), ...)
      - pattern: $CUR.execute("..." % $X, ...)
      - pattern: $CUR.executemany("..." + $X, ...)
      - pattern: $CUR.executemany(f"...", ...)
      - pattern: $CUR.executemany("...".format(...), ...)
      - pattern: $CUR.executemany("..." % $X, ...)
    # one-hop variables (q = '...' + x; cur.execute(q)) need patterns with `$Q = ...` or taint mode
```

## Steps

1. Read [before.py](fixtures/fix_commit/before.py) and [after.py](fixtures/fix_commit/after.py). Write down in one sentence what the fix changed. Compare it with step 1 of the output.
2. Look at the gap between **1 open** (exact rule) and **6 open** (generalised rule). The exact rule only knows "concatenation inside `execute()`". The siblings use f-strings, `.format`, `%`, a variable and `executemany()`. Grepping for the fixed line finds almost nothing; that is why you generalise.
3. Open [report.py](fixtures/repos/reports-batch/jobs/report.py). `region_summary` is suppressed with a reason you can check (an allow-list two lines above). Do you agree? A reviewer should be able to say yes or no from the reason alone.
4. Open [views.py](fixtures/repos/loyalty-web/web/views.py). `# variant-ok:` with no reason does **not** suppress. Why is an empty reason worse than no comment?
5. Read the recurrence table. SQL injection recurred **and** has six open variants, and the class has no gate yet: the next thing to build is a **blocking rule in CI** for this class, then a **secure default** (a database helper that only accepts SQL text plus parameters), then the **service template**. Hard-coded credentials already have a gate and a secure default (a secrets manager); the template is missing.
6. Change the window: run `recurrence_report(..., window_days=450)` in a Python shell. `payments-api` now has SQL injection twice (2025 and 2026): the strongest sign that only a line was fixed last time.
7. Stretch: add `cur.execute(" ".join(parts))` to a sibling. Which shape is it? Add a `join` shape and a test. Then add a second bug class (for example `subprocess.run(..., shell=True)` for CWE-78) with its own fix commit.

## How to check an AI's (or a colleague's) variant hunt

- **Ask for the self-test.** A rule that has never flagged the original bug, or that still flags the fix, is not a rule.
- **Ask for the search scope.** Which repos and branches were scanned, at which commit? "No variants found" over two repos out of forty is not a result.
- **Ask what the rule cannot see.** This lab cannot follow a value through a helper function in another file, and treats unknown names as "do not guess". Real engines (CodeQL, Semgrep taint mode) go further, but every engine has a horizon.
- **Read every suppression reason** as if you were the auditor. "False positive" is not a reason; "value checked against a fixed allow-list on line 24" is.
- **Check the metric.** Recurrence is counted per **bug class**, not per finding. Fewer findings this month can just mean fewer scans.

## Run the real tool (hedged, verify at source)

- **Semgrep:** put the exported rule in `rules/sqli-string-built-query.yaml` and a test file `rules/sqli-string-built-query.py` with `# ruleid: sqli-string-built-query` above lines that must match and `# ok: sqli-string-built-query` above lines that must not. Run `semgrep --test rules/`, then `semgrep --config rules/ <repo>` on each sibling you own. Expect to adjust the concatenation pattern: test it on `"..." + x + "'"`, which is how the original bug was written.
- **CodeQL:** a taint-tracking query (a `DataFlow::ConfigSig` module with `isSource`, `isSink`, optional `isBarrier`, used through `TaintTracking::Global<...>`) can follow the value across functions. GitHub's **multi-repository variant analysis** in the CodeQL extension for VS Code runs one query over a list of repositories (up to 1,000 per run; only repos with a CodeQL database). See [real-tools/semgrep-codeql.md](../../real-tools/semgrep-codeql.md) and the [lesson](../../04-variant-analysis-and-custom-rules.md#5-real-tools-semgrep-and-codeql-for-the-hunt).
