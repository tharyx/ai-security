# Chapter 10: CLI Tools, Logging and Config

> **Chapter 10** · ~5 hours · Prerequisites: [ch09](../ch09-classes-and-dataclasses/README.md) (and [ch05](../ch05-files-json-and-csv/README.md) for JSON files)

| | |
|---|---|
| **Exercises** | [`exercises/`](exercises/) (answers in [`solutions/`](solutions/)) |
| **Fake data** | [`data/configs/`](data/configs/): six planted config files (JSON, INI, `.env`, one broken) |
| **Tests** | [`test_pysec_ch10.py`](test_pysec_ch10.py), 29 tests |
| **Check your work** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch10-cli-tools-logging-and-config -k ex01` |
| **Demo** | `python python-for-security-course/ch10-cli-tools-logging-and-config/demo.py` |

---

## In one minute

- **`argparse`** turns `secscan check-config app.json --fail-on medium` into a Python object with `.command`, `.path` and `.fail_on`. It writes `--help` for you and rejects bad input.
- The **exit code** is how a CLI talks to CI: `0` means pass, anything else fails the pipeline step. Choose a contract, document it, test it.
- **`pathlib.Path`** is the modern way to handle file paths on Windows and Linux alike: `Path("data") / "configs" / "app.json"`.
- The **`logging`** module has levels (`DEBUG` < `INFO` < `WARNING` < `ERROR` < `CRITICAL`), **handlers** (where lines go), **formatters** (what a line looks like) and **filters** (a last check on every line). Use it instead of `print` for anything that is not the tool's main output.
- **Never log secrets.** Add a redacting filter so a careless `log.info(f"cfg={cfg}")` cannot leak a password. Write logs as **JSON lines** so a SIEM can parse them.
- **Config precedence:** defaults < config file < environment variables < command-line flags. Secrets come from the environment or a secret store, never from a file in the repo.
- `if __name__ == "__main__": sys.exit(main())` and a `main(argv=None) -> int` function make a script both a CLI and something tests can call directly.

---

## Why a security engineer cares

Most security work ends up as a small tool that runs in a pipeline or on a schedule: a config linter, a release gate, a log exporter, a scanner. The repo is full of them:

- [`release_gate.py`](../../06-ai-devsecops/cicd/lab/release_gate.py) (CI/CD lab): `argparse` with `required=True`, `main(argv) -> int`, returns `0` (approved) or `1` (blocked).
- [`redteam_cli.py`](../../02-llm-security/security-testing/lab/redteam_cli.py) (LLM security testing lab): a red-team gate that fails the build when attacks get through.
- [`mini_checkov.py`](../../06-ai-devsecops/ai-assisted-remediation/lab/mini_checkov.py) (AI-assisted remediation lab): an infrastructure-as-code scanner with a CLI.
- [`serving_config_check.py`](../../06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/serving_config_check.py) (AI infrastructure lab): checks model-serving configs for insecure settings, the same job as this chapter's mini-project.
- [`minisiem.py`](../../cybersecurity-track/06-siem-sentinel-splunk/lab/minisiem.py) (SIEM lab): the receiving end of your structured logs.

A tool with the wrong exit code passes a broken build. A tool that logs a token puts the token in every log store, backup and SIEM it reaches. This chapter gets both right.

---

## 1. Compared with what you know

| Shell / Oracle | Python | Note |
|---|---|---|
| `$1`, `$2`, `getopts` | `argparse` | Types, choices, `--help` for free |
| `exit 2` / `$?` | `sys.exit(main())`, `main()` returns an `int` | `0` = success |
| `sqlplus -s` returning `WHENEVER SQLERROR EXIT 1` | `return EXIT_ERROR` | Same idea: the caller decides by code |
| `echo "..." >&2` | `print(..., file=sys.stderr)` or `logging` | Keep stdout for the real output (pipes, JSON) |
| `export DB_TIMEOUT=30` | `os.environ.get("SECSCAN_TIMEOUT")` | Always a string: convert and validate |
| `tnsnames.ora`, `sqlnet.ora`, `init.ora` | JSON / INI / `.env` config files | `configparser` reads INI |
| Oracle audit trail / `alert.log` | `logging` with a handler to a file or stdout | Levels decide what is written |
| `${DIR}/${FILE}` | `Path(dir) / file` | Works on Windows too |
| `source script.sh` vs `./script.sh` | `import module` vs `python module.py` | `__name__ == "__main__"` tells them apart |

---

## 2. Code to type and run

### argparse with subcommands

```python
import argparse
from pathlib import Path

parser = argparse.ArgumentParser(prog="secscan")
sub = parser.add_subparsers(dest="command", required=True)

check = sub.add_parser("check-config", help="check a JSON config")
check.add_argument("path", type=Path)                                # positional, required
check.add_argument("--fail-on", choices=["low", "medium", "high"], default="high")

h = sub.add_parser("hash", help="print a file digest")
h.add_argument("path", type=Path)
h.add_argument("--algorithm", choices=["sha256", "sha512", "blake2b"], default="sha256")

args = parser.parse_args(["check-config", "app.json", "--fail-on", "medium"])
args.command, args.path, args.fail_on        # ('check-config', WindowsPath('app.json'), 'medium')
parser.parse_args(["hash", "x", "--algorithm", "md5"])   # error + SystemExit(2)
```

`--fail-on` becomes `args.fail_on` (dashes turn into underscores). For an option that must be given, use `required=True` (as `release_gate.py` does with `--bom`).

### main(argv) and exit codes

```python
import sys

def main(argv=None) -> int:
    args = build_parser().parse_args(argv)   # argv=None means "use sys.argv[1:]"
    ...
    return 2 if findings else 0

if __name__ == "__main__":
    sys.exit(main())
```

Tests call `main(["check-config", "x.json"])` and check the number. No subprocess needed, though the mini-project test also runs a real process to prove it works end to end.

**This chapter's exit-code contract:**

| Code | Meaning |
|---|---|
| 0 | Clean: no finding at or above `--fail-on` |
| 1 | The tool failed (file missing, bad JSON). The result is unknown, not "clean" |
| 2 | Findings at or above `--fail-on` |
| 64 | Usage error (bad arguments). `argparse` itself exits with 2, so `main` catches `SystemExit` and maps it, keeping 2 for findings. 64 is `EX_USAGE` from the BSD `sysexits.h` convention |

Tools disagree: `grep` uses 0/1/2, Checkov and the repo's `release_gate.py` use 1 for "failed checks". None is wrong. What is wrong is a tool that returns 0 when it **crashed**, because CI then reads "error" as "pass".

### pathlib

```python
from pathlib import Path
root = Path("python-for-security-course") / "ch10-cli-tools-logging-and-config" / "data" / "configs"
for p in sorted(root.rglob("*.json")):       # recursive, like find -name '*.json'
    print(p.name, p.suffix, p.stat().st_size)
text = (root / "clean.json").read_text(encoding="utf-8")
```

Always pass `encoding="utf-8"`. On Windows the default may be a legacy code page.

### logging: levels, handlers, formatters, filters

```python
import logging, sys

log = logging.getLogger("secscan")             # one named logger per tool or module
log.setLevel(logging.INFO)
handler = logging.StreamHandler(sys.stderr)     # where: stderr, a file, a syslog server
handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
log.addHandler(handler)

log.debug("not shown")                          # below INFO
log.info("scan started path=%s", "data/configs")   # %s args: formatted only if the line is written
log.warning("file skipped: %s", "broken.json")
try:
    1 / 0
except ZeroDivisionError:
    log.exception("scan crashed")               # ERROR level + the traceback
```

A **filter** sees every record before it is written and can change or drop it. Exercise 02 uses one to redact secrets, and a custom **formatter** to write JSON:

```text
{"level": "INFO", "logger": "secscan.demo", "message": "login ok user=asha password=[REDACTED]", "time": "..."}
```

### Never log secrets

| Do | Do not |
|---|---|
| `log.info("token loaded fingerprint=%s", fp)` | `log.info("token=%s", token)` |
| Log the user id and the decision | Log the request body or all headers |
| A redacting filter on the handler, as a safety net | Rely on the filter instead of not logging secrets |
| `safe_view(cfg)` before printing config | `print(cfg)` or `log.debug(cfg)` |

The filter is a **net**, not a fix. Regexes miss new formats; the first line of defence is not passing secrets to `log` at all.

### Config from env and files, with precedence

```python
import os
timeout = int(os.environ.get("SECSCAN_TIMEOUT", "10"))   # env vars are always text
os.environ.get("SECSCAN_API_TOKEN")                      # None if not set: handle it
```

Exercise 03 builds the full loader: defaults, then a JSON file, then `SECSCAN_*` env vars; unknown keys rejected; an API token **in the file** rejected; values converted and range-checked. `bool("false")` is `True` in Python, so booleans need a real parser.

---

## 3. Packaging a script with a console entry point (taught, not tested)

When a tool is ready to share, make it installable so people type `secscan` instead of `python path/to/ex01_secscan_cli.py`. In a project's `pyproject.toml` (a new project, not this repo's root file):

```toml
[project]
name = "secscan"
version = "0.1.0"
requires-python = ">=3.11"

[project.scripts]
secscan = "secscan.cli:main"     # module secscan/cli.py, function main
```

Then `python -m pip install -e .` creates a `secscan` command in the virtual environment that calls `main()` and uses its return value as the exit code. Build backends and their options vary (setuptools, hatchling, flit); verify with the Python Packaging User Guide for your tool and version.

**Security notes for packaged tools:** pin your dependencies, and publish under a name you own. Attackers register look-alike package names (typosquatting) hoping someone types `pip install secscna`. The [supply-chain course](../../csse-course/README.md) covers this.

---

## 4. Exercises

| Exercise | What you practise | Hint |
|---|---|---|
| [`ex01_secscan_cli.py`](exercises/ex01_secscan_cli.py) | `argparse` subcommands, `choices`, `type=Path`; exit codes 0/1/2/64; chunked file hashing | Catch `SystemExit` around `parse_args` |
| [`ex02_redacting_log_filter.py`](exercises/ex02_redacting_log_filter.py) | A `logging.Filter` that redacts; a JSON `Formatter`; a logger that does not double its handlers | `record.getMessage()` merges `%s` args before you redact |
| [`ex03_config_loader.py`](exercises/ex03_config_loader.py) | Defaults < file < env precedence; validation; secrets only from env; a safe view for printing | Pass `env` as a dict in tests, `os.environ` in real use |
| **Mini-project** [`ex04_config_folder_scanner.py`](exercises/ex04_config_folder_scanner.py) | Scan a folder of JSON/INI/`.env` configs; table + JSON report + exit code; never print secret values | Rules are small functions in a list (ch04 idea) |

### Mini-project: a config folder scanner

`python ex04_config_folder_scanner.py data/configs --fail-on high --json report.json`

The six files in [`data/configs/`](data/configs/) have 12 planted issues. [`clean.json`](data/configs/clean.json) has none: its password is a reference (`${DB_PASSWORD}`), which is the **good** pattern, and the scanner must not flag it. [`broken.json`](data/configs/broken.json) is half-written; the scanner must report it and carry on, not crash. The tests run your scanner as a real process with `sys.executable`, exactly as CI would.

When it passes, open [`serving_config_check.py`](../../06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/serving_config_check.py) and add one of its checks to your scanner as a new rule function, with a test and a planted file.

---

## 5. Demo output (real)

`python python-for-security-course/ch10-cli-tools-logging-and-config/demo.py` prints (timestamps will differ):

```text
== secscan check-config app.json ==
MEDIUM  DEBUG_ENABLED            debug mode exposes stack traces
MEDIUM  WILDCARD_CORS            any website can call this API from a browser
2 finding(s) in app.json
exit code: 0

== secscan check-config app.json --fail-on medium ==
MEDIUM  DEBUG_ENABLED            debug mode exposes stack traces
MEDIUM  WILDCARD_CORS            any website can call this API from a browser
2 finding(s) in app.json
exit code: 2

== secscan check-config missing.json ==
secscan: error: file not found: missing.json
exit code: 1

== ex02: JSON logs with redaction ==
{"level": "INFO", "logger": "secscan.demo", "message": "login ok user=asha password=[REDACTED]", "time": "2026-12-27T14:59:44+00:00"}
{"api_token": "[REDACTED]", "event": "api_call", "header": "Authorization: Bearer [REDACTED]", "level": "WARNING", "logger": "secscan.demo", "message": "calling intel API", "time": "2026-12-27T14:59:44+00:00"}

== ex03: config precedence (defaults < file < env) ==
config : {'log_level': 'INFO', 'timeout': 30, 'verify_tls': True, 'api_url': 'https://intel.example.com', 'api_token': '***set***'}
sources: {'log_level': 'default', 'timeout': 'env', 'verify_tls': 'default', 'api_url': 'default', 'api_token': 'env'}
error  : api_url must be an https:// URL

== ex04: config-scan data/configs --fail-on high ==
SEVERITY  FILE           KEY                     RULE                 EVIDENCE
--------  -------------  ----------------------  -------------------  ------------------------------------------------------------------------
CRITICAL  app_prod.json  database.password       DEFAULT_CREDENTIAL   [hidden]
CRITICAL  worker.env     smtp_password           DEFAULT_CREDENTIAL   [hidden]
HIGH      app_prod.json  http_client.verify_tls  TLS_VERIFY_DISABLED  False
HIGH      legacy.ini     ldap.bind_password      PLAINTEXT_SECRET     [hidden]
HIGH      legacy.ini     ldap.ssl_verify         TLS_VERIFY_DISABLED  false
MEDIUM    app_dev.json   cors_origins            WILDCARD_CORS        *
MEDIUM    app_dev.json   debug                   DEBUG_ENABLED        True
MEDIUM    app_prod.json  server.bind             BIND_ALL_INTERFACES  0.0.0.0
MEDIUM    broken.json    -                       PARSE_ERROR          invalid JSON: Expecting property name enclosed in double quotes (line 2)
MEDIUM    legacy.ini     server.debug            DEBUG_ENABLED        yes
MEDIUM    legacy.ini     server.listen           BIND_ALL_INTERFACES  0.0.0.0
LOW       app_prod.json  http_client.upstream    INSECURE_HTTP_URL    http://partner.example.com/api

6 file(s) scanned, 12 finding(s): critical=2, high=3, medium=6, low=1
exit code: 2
```

---

## 6. Scenario: the scanner that always passed

A team added a secrets scanner to CI. For three months every build was green. Then an incident review found a cloud key committed in month two. The cause: the scanner crashed on a binary file in the repo, printed a traceback, and the wrapper script ended with `scanner ... ; echo "scan done"`. The script's exit code was the `echo`'s, so 0.

What would have caught it:

1. A distinct exit code for "tool error" (1 here) and a pipeline that fails on **any** non-zero code. In shell, `set -euo pipefail`.
2. Treating unreadable files as findings (`PARSE_ERROR`), not as reasons to stop.
3. A test that runs the tool on a planted bad file and asserts the exit code, like `test_ex04_runs_as_a_real_cli_process`.
4. A "canary": a planted fake secret in a test fixture that the scanner **must** find. If it stops finding it, the scanner is broken.

---

## 7. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| `sys.exit()` deep inside helper functions | Tests cannot call the code; one bad file kills the run | Return codes from `main`; raise exceptions in helpers |
| Exit 0 after an exception | CI treats a crash as a pass | Distinct error code; catch only what you handle |
| `print` for diagnostics mixed with JSON output on stdout | `secscan ... --format json \| jq` breaks | Diagnostics to stderr or `logging` |
| `log.info(f"user={u} pw={pw}")` | Secret in every log store; also formats even when the level is off | Do not log it; use `%s` args; redacting filter as a net |
| `logging.basicConfig()` inside a library | Hijacks the application's logging setup | Libraries call `getLogger(__name__)` only; the app configures handlers |
| Adding a handler every time a function runs | Every line printed 2, 3, 4 times | Clear old handlers or configure once |
| `bool(os.environ["VERIFY_TLS"])` | `"false"` is `True` | Parse the text explicitly |
| Secrets in a committed config file | In git history forever | Env vars or a secret manager; scanner rule; rotate if it happened |
| Ignoring unknown config keys | A typo like `verify_tsl` silently keeps the insecure default | Reject unknown keys |

---

## 8. Interview questions

<details><summary><b>Q1. Why should a security CLI distinguish "findings" from "tool error" in its exit code?</b></summary>

Because they need different responses. Findings mean "the code is insecure, block it". A tool error means "we do not know", which must also block, but goes to whoever maintains the tool. If both are the same code, people learn to ignore failures as "the scanner is flaky". If an error returns 0, insecure code ships.
</details>

<details><summary><b>Q2. Which configuration source should win: file, environment or command line?</b></summary>

The common order is defaults < config file < environment < command-line flags: the more specific and the closer to the run, the higher it wins. It lets one file serve many environments, with per-environment overrides injected by the platform. Whatever the order, document it and give a way to see where each value came from (`sources()` in exercise 03), because "which setting is actually live?" is a classic incident question.
</details>

<details><summary><b>Q3. Are environment variables a safe place for secrets?</b></summary>

Safer than a committed file, not perfect. They can leak through `/proc/<pid>/environ` to the same user, crash dumps, child processes that inherit them, and debug pages that print the environment. Better: a secret manager (Vault, AWS Secrets Manager, Azure Key Vault) with short-lived credentials, or a mounted file readable only by the service. Env vars remain the common delivery mechanism from those systems into a process.
</details>

<details><summary><b>Q4. Why structured (JSON) logs for security events?</b></summary>

A SIEM can index fields (`user`, `src_ip`, `event`, `decision`) without fragile regex parsing, so detections and investigations are faster and correct. Free text breaks when someone changes a message's wording. Include a stable event name, the actor, the target, the outcome and a correlation id; leave out secrets and unnecessary personal data.
</details>

<details><summary><b>Q5. How do you stop secrets reaching logs?</b></summary>

In layers: do not pass secrets to the logger (code review, linters); wrap them in types whose `repr` is masked (chapter 09); add a redacting filter on handlers as a net; restrict who can read logs; scan log stores for secret patterns; and rotate any secret that does leak. A filter alone is not enough because patterns miss new formats.
</details>

<details><summary><b>Q6. What does <code>if __name__ == "__main__":</code> give a CLI tool?</b></summary>

The file can be imported without running anything (tests import `main`, other tools reuse `check_config`), and still runs as a program when executed directly. Combined with `main(argv=None) -> int`, it makes the CLI fully testable in-process.
</details>

<details><summary><b>Q7. A tool reads a config file path from the user. What could go wrong?</b></summary>

Path traversal or reading files the user should not see (if the tool runs with more privilege than the user, for example in a CI runner with secrets), symlinks pointing elsewhere, very large files exhausting memory, and parser bugs on hostile input (for example YAML loaders that construct objects: use `yaml.safe_load`). Validate the path against an allowed root, cap file size, use safe parsers, and do not echo file contents into logs.
</details>

---

## 9. Checklist

- [ ] All 29 tests pass against my own `exercises/` files.
- [ ] I can write `main(argv=None) -> int` with subcommands and test it without a subprocess.
- [ ] I can explain my tool's exit-code contract and why "error" is not "pass".
- [ ] My loggers write JSON lines and a test proves a fake password is redacted.
- [ ] I can name the precedence order of my config sources and show where each value came from.
- [ ] I read [`release_gate.py`](../../06-ai-devsecops/cicd/lab/release_gate.py)'s `main` and can say what each exit code means.
- [ ] I added one rule from [`serving_config_check.py`](../../06-ai-devsecops/ai-infrastructure-and-mlops-security/lab/serving_config_check.py) to my scanner.

## References

- `argparse` tutorial and reference: https://docs.python.org/3/howto/argparse.html · https://docs.python.org/3/library/argparse.html
- `logging` HOWTO and cookbook: https://docs.python.org/3/howto/logging.html · https://docs.python.org/3/howto/logging-cookbook.html
- `pathlib`: https://docs.python.org/3/library/pathlib.html · `configparser`: https://docs.python.org/3/library/configparser.html
- Python Packaging User Guide, entry points (verify for your build backend): https://packaging.python.org/en/latest/specifications/entry-points/
- The Twelve-Factor App, "Config": https://12factor.net/config
- OWASP Logging Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- OWASP Secrets Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
- BSD `sysexits(3)` (exit code 64 = `EX_USAGE`): https://man.freebsd.org/cgi/man.cgi?query=sysexits

---

← [Chapter 09: Classes and dataclasses](../ch09-classes-and-dataclasses/README.md) · [Course home](../README.md) · [Chapter 11: Web requests and APIs](../ch11-web-requests-and-apis/README.md) →
