# Chapter 19: Secure Coding in Python

> **Chapter 19** · ~6 hours · Prerequisites: [ch06](../ch06-exceptions-validation-and-safe-sql/README.md), [ch07](../ch07-regex-hashing-and-secrets/README.md), [ch11](../ch11-web-requests-and-apis/README.md), [ch13](../ch13-os-automation-and-subprocess/README.md)

| | |
|---|---|
| **Exercises** | [`exercises/`](exercises/) (answers in [`solutions/`](solutions/)) |
| **Tests** | [`test_pysec_ch19.py`](test_pysec_ch19.py), 35 tests (every vulnerable/secure pair is tested by **impact**) |
| **Check your work** | `$env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch19-secure-coding-in-python -k ex01` |
| **Demo** | `python python-for-security-course/ch19-secure-coding-in-python/demo.py` |
| **Samples** | [`data/samples/`](data/samples/): **inert** vulnerable files for the linter. They are parsed, never imported or run. |

---

## In one minute

- Python has its own set of "one line = remote code execution" functions: `eval`, `exec`, `pickle.loads`, `yaml.load`, `subprocess(..., shell=True)`, `os.system`. Learn to spot them on sight.
- Most fixes are a **safer function with the same job**: `ast.literal_eval` or a small AST evaluator for `eval`, JSON + a schema for `pickle`, `yaml.safe_load` for `yaml.load`, an argument list for `shell=True`, `secrets` for `random`, `tempfile.mkstemp` for hand-made temp names.
- File paths from users: `Path(base, name).resolve()` and then `is_relative_to(base)`. `os.path.join` does **not** protect you.
- `assert` is removed by `python -O`. Never use it for security checks.
- `str.format` on a **user-supplied template** can read your globals (`{user.__init__.__globals__}`).
- Tooling finds the rest: **Bandit** and **ruff `S` rules** (SAST), **Semgrep** (custom rules), **pip-audit** (vulnerable dependencies), pinned versions with **hashes**, a **virtualenv** per project, an **SBOM**.
- You will build **bandit-lite**: an AST linter with rule IDs, severities, line numbers, `# nosec`, JSON output and a CI exit code.

---

## Why a security engineer cares

Every scanner, detection script and lab you write in this course is itself software that reads untrusted input: log files, model output, JSON from APIs, file names from users. One `eval` or one `pickle.loads` in a "quick security tool" can turn your tool into the attacker's entry point. AI code is especially exposed: model files are often pickles (`torch.load`), agent tools run shell commands, and LLM-generated code loves `shell=True`.

In code review and in pipelines you will be asked to: read a Python pull request and spot the dangerous line; explain the fix to the developer; tune a SAST tool so it finds real problems without drowning the team in noise. This chapter gives you all three. For the wider process, see the AppSec course on [secure code review](../../appsec-course/02-secure-code-review-and-asvs/README.md) and [input validation and injection](../../appsec-course/12-input-validation-and-injection/README.md), and the DevSecOps course on [static analysis and secrets](../../devsecops-course/05-static-analysis-and-secrets/README.md) and [software component analysis](../../devsecops-course/04-software-component-analysis/README.md).

> **Ethics.** Only test systems you own or have written permission to test. The "attacks" in this chapter echo a word, read a fake secret from a module, or call a harmless canary function. No real payloads.

---

## 1. The idea, compared with what you know

| Oracle / shell | Python | Note |
|---|---|---|
| `EXECUTE IMMEDIATE 'BEGIN ' \|\| p_input \|\| ' END;'` | `eval(user_input)` / `exec(...)` | Dynamic code from input = injection. Same fix: do not build code from data |
| `DBMS_ASSERT.SIMPLE_SQL_NAME` | `re.fullmatch(...)`, an allowlist, a tiny AST evaluator | Validate the *shape*, reject everything else |
| `sh -c "ping $host"` | `subprocess.run("ping " + host, shell=True)` | `host = "x; rm -rf ~"`. Fix: `subprocess.run(["ping", "-c", "1", host])` |
| `UTL_FILE` with a directory object | `safe_join(base, name)` | The DIRECTORY object is Oracle's "base folder" check; in Python you write it |
| Importing a dump from an untrusted source (`impdp`) | `pickle.loads(blob)` | The dump can contain code (triggers, procedures). Pickle can too, and it runs on load |
| `DBMS_RANDOM` | `random` | Neither is for secrets. Use `DBMS_CRYPTO.RANDOMBYTES` / `secrets` |
| Passwords in a `.sql` script in git | `PASSWORD = "..."` in a `.py` file | Use a wallet / vault / environment variable |
| `mktemp` in shell | `tempfile.mktemp` | Both race-prone. `mktemp -d` / `tempfile.mkstemp` create the file safely |
| DBSAT, `ORAchk` | Bandit, ruff `S`, Semgrep | Automated checks of known-bad patterns |
| `opatch lsinventory` + CPU advisories | `pip-audit`, an SBOM | What versions do I run, and are any vulnerable? |

---

## 2. The vulnerabilities, one by one

Each block shows the bug, the impact and the fix. Exercise 1 makes you write seven of the fixes.

### 2.1 `eval` and `exec`

```python
def calc(expr):
    return eval(expr)                       # BAD
calc("__import__('math').pi")               # 3.14159...  it imported a module: it can import os too
```

Fix: `ast.literal_eval` for Python literals (numbers, strings, lists, dicts), or parse with `ast.parse(expr, mode="eval")` and **walk the tree, allowing only the node types you expect** (exercise 1, `secure_calc`). Removing `__builtins__` from `eval`'s globals is **not** a sandbox: attribute tricks such as `().__class__.__mro__` get them back.

### 2.2 `pickle`, `marshal`, `shelve` (and `torch.load`, `joblib.load`)

Pickle stores **which function to call** to rebuild an object (`__reduce__`). Whoever writes the bytes chooses the function, and it runs *during* `pickle.loads`. The demo uses a harmless canary:

```python
class Evil:
    def __reduce__(self):
        return (canary_hit, ("attacker-chosen function ran",))   # real attacks use os.system

pickle.loads(pickle.dumps(Evil()))   # canary_hit() runs. You did not call it.
```

`marshal` (code objects) and `shelve` (pickle in a key-value file) have the same problem. Many ML model formats are pickles: prefer `safetensors` for weights, and load untrusted models only in a sandbox (verify the current `torch.load(weights_only=...)` behaviour for your version). See [AI DevSecOps](../../06-ai-devsecops/README.md).

Fix: a **data-only format** (JSON) plus a **schema check** (exercise 3). If you cannot change the format yet: a restricted `Unpickler.find_class` allowlist, HMAC-signed blobs, and a sandbox, as in the AppSec [insecure deserialization lab](../../appsec-course/12-input-validation-and-injection/labs/insecure-deserialization/README.md) and [lesson section 7](../../appsec-course/12-input-validation-and-injection/02-injection-vulnerabilities.md#7-deserialization-issues).

### 2.3 `yaml.load` versus `yaml.safe_load`

PyYAML (a third-party library) can build arbitrary Python objects from tags such as `!!python/object/apply:`. The rule:

```python
import yaml                          # python -m pip install pyyaml (verify current version)
yaml.safe_load(text)                 # GOOD: only plain data (dict, list, str, int...)
yaml.load(text, Loader=yaml.SafeLoader)   # also fine
yaml.load(text)                      # BAD in old versions; newer versions require a Loader (check your version)
yaml.unsafe_load(text)               # BAD: the name says it
```

The exercises use JSON only (standard library), and bandit-lite flags `yaml.load` without a `Safe` loader.

### 2.4 `subprocess` with `shell=True`, `os.system`, `os.popen`

```python
subprocess.run("echo Hello " + name, shell=True)            # BAD: name = "ann & echo PWNED" runs 2 commands
subprocess.run([sys.executable, "-c", SCRIPT, name])        # GOOD: name is ONE argument, never parsed by a shell
```

The demo output shows it on Windows (`cmd.exe`) and the same test passes on Linux (`/bin/sh`). Also: validate arguments anyway (an argument that starts with `-` can be read as an option: use `--` where the tool supports it), set `timeout=`, and use `check=True`. More in [ch13](../ch13-os-automation-and-subprocess/README.md).

### 2.5 Path traversal

```python
os.path.join("/srv/reports", "../../etc/passwd")   # '/srv/reports/../../etc/passwd'  -> /etc/passwd
os.path.join("/srv/reports", "/etc/passwd")        # '/etc/passwd'  (an absolute part wins)
os.path.join("C:\\reports", "D:\\secret.txt")      # 'D:\\secret.txt' on Windows

root = Path(base).resolve()
p = (root / name).resolve()                         # follows '..' and symlinks
if not p.is_relative_to(root):                      # Python 3.9+
    raise ValueError("path escapes the base folder")
```

Do not use `str(p).startswith(str(root))`: `/srv/reports-old` starts with `/srv/reports`. Exercise 2 also rejects NUL bytes, drive letters and UNC paths.

### 2.6 SSRF in "fetch this URL" features

A fetcher that takes a URL from the user (or from an LLM tool call) can be pointed at `http://169.254.169.254/` (cloud metadata credentials), `http://127.0.0.1:8080/admin` or internal hosts. Fix: allowlist schemes and hosts; resolve the name and reject private, loopback and link-local addresses; re-check after every redirect (or disable redirects); set timeouts and size limits.

```python
import ipaddress, socket
def is_public(host: str) -> bool:
    for info in socket.getaddrinfo(host, None):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    return True
```

Watch for DNS rebinding (the name resolves differently on the second lookup): connect to the IP you checked. Full treatment with a local test server in [ch11](../ch11-web-requests-and-apis/README.md) and the AppSec [SSRF section](../../appsec-course/12-input-validation-and-injection/02-injection-vulnerabilities.md#6-server-side-request-forgery).

### 2.7 XML external entities (XXE) and entity expansion

The standard library's `xml.etree.ElementTree` does not fetch external entities, and recent expat versions limit "billion laughs" entity expansion. But the protection depends on your Python and expat versions and on which XML module you use. Check the "XML vulnerabilities" table in the Python docs for your version. For **untrusted XML**, the usual advice is the third-party `defusedxml` package (`defusedxml.ElementTree.fromstring`), which refuses DTDs and entities (verify its current status and API). With `lxml`, turn off entity resolution and network access (`resolve_entities=False`, `no_network=True`; verify for your version). Better still: accept JSON.

### 2.8 Template injection

Python-specific and surprising: `str.format` can walk attributes.

```python
SECRET_KEY = "FAKE-..."
class User: ...
"{user.__init__.__globals__[SECRET_KEY]}".format(user=User())     # returns SECRET_KEY
```

So a "custom email template" feature that runs `template.format(user=user)` on a user-supplied template leaks module globals. Fix: `string.Template(template).safe_substitute({"name": ..., "role": ...})` with an explicit dict of plain values (exercise 1). The web version is **server-side template injection** (SSTI): `jinja2.Template(user_input).render()` can lead to code execution. Rule: templates are **code** and come from developers; users supply **data** to fixed templates. If users must write templates, use Jinja2's `SandboxedEnvironment` and still treat it as risky (verify for your version). Keep autoescaping on for HTML.

### 2.9 Regular-expression DoS (ReDoS)

```python
import re
re.fullmatch(r"(a+)+$", "a" * 30 + "!")       # can take a very long time: nested repetition backtracks
```

Python's `re` has no timeout. Defend: **limit input length before matching**, avoid nested quantifiers on the same characters, prefer simple patterns; Python 3.11+ supports atomic groups `(?>...)` and possessive quantifiers `a++` that stop backtracking. Guardrail input filters run regexes on every prompt, so this matters for AI apps too. See the AppSec [regex validation lab](../../appsec-course/12-input-validation-and-injection/labs/regex-validation/README.md).

### 2.10 Insecure randomness

`random` is predictable. Seeded with the time, it is *trivially* predictable: exercise 1 rebuilds a "reset token" from the second it was made. Use `secrets.token_urlsafe(32)`, `secrets.token_hex`, `secrets.choice`, `secrets.compare_digest`. More in [ch07](../ch07-regex-hashing-and-secrets/README.md) and [ch17](../ch17-cryptography-done-right/README.md).

### 2.11 Temporary-file races

A fixed or guessable name in a shared folder (`/tmp/report.tmp`, `tempfile.mktemp()`) lets another local user create the file (or a symlink) first. Your program then writes your data **into the attacker's file**. Exercise 1 proves it. Fix: `tempfile.mkstemp()` (random name, created with `O_EXCL`, owner-only permissions on POSIX), `tempfile.NamedTemporaryFile()`, or `tempfile.TemporaryDirectory()`.

### 2.12 Hard-coded secrets and secrets in logs

```python
DB_PASSWORD = "FAKE-db-pass-123"                         # BAD: in git forever, in every copy of the code
password = os.environ["APP_DB_PASSWORD"]                 # GOOD: injected at run time from a vault
logger.info("login user=%s password=%s", user, pw)       # BAD: now in the SIEM, the backups, the screen share
logger.info("login user=%s ok=%s", user, ok)             # GOOD
```

If a real secret ever reaches git: **rotate it first**, then clean history. See [DevSecOps secrets scanning](../../devsecops-course/05-static-analysis-and-secrets/02-secrets-scanning-and-pre-commit.md) and [secrets management](../../devsecops-course/13-secrets-management/README.md).

### 2.13 Insecure defaults and `assert`

- `app.run(debug=True)` (Flask/Werkzeug) exposes an interactive debugger: code execution for anyone who reaches it. `DEBUG = True` in Django shows settings and stack traces. Default to off; turn on only locally.
- `requests.get(url, verify=False)` turns off TLS certificate checks: anyone in the middle reads and changes the traffic.
- `assert user.is_admin` disappears under `python -O`. Exercise 1 recompiles the function with `optimize=2` and an intern deletes a user. Use `if not ...: raise PermissionError(...)`.
- `hashlib.md5` / `sha1` for passwords or signatures: broken for security use. SHA-256 for integrity, a slow KDF for passwords ([ch17](../ch17-cryptography-done-right/README.md)).

---

## 3. Tooling

### 3.1 How an AST linter works

`ast.parse(source)` turns code into a tree of nodes **without running it**. A security rule is "find nodes of this shape":

```python
import ast
tree = ast.parse("import subprocess\nsubprocess.run(cmd, shell=True)\n")
for node in ast.walk(tree):
    if isinstance(node, ast.Call):
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                print("shell=True on line", node.lineno)          # shell=True on line 2
```

That is exactly what Bandit does, with many more rules. Text search (`grep shell=True`) misses `shell = True` with spaces and flags comments; the AST does neither. Limits: an AST linter does not follow data flow (is `cmd` user-controlled?), which is what Semgrep taint mode and CodeQL add. Compare the [custom rules: regex vs AST vs graph lab](../../devsecops-course/05-static-analysis-and-secrets/03-custom-rules-regex-ast-graph.md).

### 3.2 Run the real tools

> **Run the real library.** Install in a virtualenv; commands and rule IDs change between versions, so **verify with the docs for your version**.

```powershell
python -m venv .venv; .venv\Scripts\Activate.ps1          # Linux: source .venv/bin/activate
python -m pip install bandit pip-audit ruff semgrep        # semgrep may not support every OS/Python: check

bandit -r src -f json -o bandit.json                       # SAST; -ll = medium and above
bandit -r src -s B101                                      # skip a test ID (assert) where agreed
ruff check --select S src                                  # flake8-bandit rules in ruff (S1xx, S3xx, S6xx...)
semgrep scan --config p/python src                         # community rules; write your own YAML rules too
pip-audit -r requirements.txt                              # known-vulnerable dependencies (PyPI advisory data / OSV)
pip-audit --strict                                         # the current environment; fail on any problem
```

| bandit-lite rule | Similar Bandit test (verify) | Similar ruff rule (verify) |
|---|---|---|
| PYS001 eval/exec | B307 eval, B102 exec_used | S307, S102 |
| PYS002 deserialisation | B301 pickle, B302 marshal, B506 yaml_load | S301, S302, S506 |
| PYS003 shell | B602 shell=True, B605 os.system | S602, S605 |
| PYS004 hard-coded secret | B105 / B106 | S105, S106 |
| PYS005 debug | B201 flask_debug_true | S201 |
| PYS006 mktemp | B306 | S306 |
| PYS007 verify=False | B501 | S501 |
| PYS008 random | B311 | S311 |
| PYS009 md5/sha1 | B303 / B324 | S324 |
| PYS010 assert | B101 | S101 |

### 3.3 Dependencies: pin, hash, audit, list

- **A virtualenv per project.** Never `pip install` into the system Python; you will not know what your tool depends on.
- **Pin exact versions** (`requests==2.x.y`) in a lock file, and update them on purpose (Dependabot/Renovate).
- **Hashes:** `pip install --require-hashes -r requirements.txt` refuses any file whose hash is not listed, so a swapped package on the index cannot install. Generate them with `pip-compile --generate-hashes` (pip-tools) or `uv pip compile --generate-hashes` (verify flags for your version).
- **Audit:** `pip-audit` in CI, failing the build on known-vulnerable versions. See the DevSecOps [safety/pip lab](../../devsecops-course/04-software-component-analysis/labs/safety-pip-python/README.md).
- **SBOM:** a machine-readable list of components (CycloneDX or SPDX), for example with the `cyclonedx-py` tool from the `cyclonedx-bom` package (`cyclonedx-py environment -o sbom.json`; verify the command). The SBOM is what you search when the next big library CVE lands.
- **Typosquatting:** `reqeusts` is not `requests`. Check names before you install, especially when an AI assistant suggests a package.

---

## 4. Exercises

| Exercise | What you practise | Hint |
|---|---|---|
| [`ex01_fix_vulnerable.py`](exercises/ex01_fix_vulnerable.py) | Seven pairs: `eval`, `shell=True`, `str.format` template, `random` token, temp-file race, secret in logs, `assert` check | Each test proves the bug first. Read the `vulnerable_` function, then write `secure_` |
| [`ex02_safe_path_join.py`](exercises/ex02_safe_path_join.py) | Safe path join with `resolve()` + `is_relative_to()`, NUL/drive/UNC rejection, size-limited read | `PureWindowsPath(name).drive` catches `C:` even on Linux |
| [`ex03_safe_deserialise.py`](exercises/ex03_safe_deserialise.py) | Replace `pickle` with JSON + a strict schema | `type(x) is int` rejects `True`; check keys with `set(data) == {...}` |
| [`ex04_ast_checks.py`](exercises/ex04_ast_checks.py) | Write AST checks: `eval`/`exec`, deserialisation, `shell=True`, hard-coded secrets | `call_name()` first: everything else uses it |

```powershell
$env:PYSEC_ANSWERS = "exercises"
python -m pytest python-for-security-course/ch19-secure-coding-in-python -k ex02
```

### Mini-project: bandit-lite

[`exercises/ex05_bandit_lite.py`](exercises/ex05_bandit_lite.py) gives you the rule table (PYS000-PYS010), the `Checker` visitor (except `visit_Assert`, which you write) and the CLI. You write:

1. `suppressed()`: `# nosec` hides every rule on that line; `# nosec PYS009` hides only that rule.
2. `scan_source()`: parse (a syntax error becomes one PYS000 finding, never a crash), visit, apply suppression, de-duplicate, sort.
3. `scan_path()`: every `.py` under a folder, relative POSIX file names, **read as text and never imported**.
4. `to_json()`, `to_text()`, `exit_code()`: the CI contract (0 = clean at the chosen level, 1 = findings, 2 = usage error).

Run it over the inert samples. They contain 16 real findings, one suppressed line and a clean file that must stay clean:

```powershell
python python-for-security-course/ch19-secure-coding-in-python/exercises/ex05_bandit_lite.py python-for-security-course/ch19-secure-coding-in-python/data/samples --fail-on high
```

The clean sample first produced a false positive (`PASSWORD_ENV = "APP_DB_PASSWORD"` looks like a secret). The fix, ignoring values that look like environment-variable **names**, is the same tuning you do with real SAST tools. Then compare with the DevSecOps [Bandit custom checks lab](../../devsecops-course/05-static-analysis-and-secrets/labs/bandit-custom-checks/README.md), which writes real-Bandit-style plugins.

Stretch goals: add PYS011 for `jinja2.Template(...)` built from a variable and PYS012 for `requests.get` without `timeout=`; add SARIF output so GitHub code scanning can show the findings; run bandit-lite over this course's own `solutions/` folders and explain each finding (several are the deliberate `vulnerable_` functions).

---

## 5. Demo output (real)

```text
== 1. eval vs AST calculator ==
vulnerable: 3.141592653589793
secure    : ValueError: not allowed: Attribute
secure    : -20

== 2. shell=True vs argument list ==
vulnerable: ['Hello', 'ann', 'PWNED']
secure    : ['Hello', 'ann', '&', 'echo', 'PWNED']

== 3. str.format on a user template ==
vulnerable leaks SECRET_KEY: True
secure    : Hi ann {user.__init__.__globals__[SECRET_KEY]}

== 4. random seeded by time vs secrets ==
same token twice for the same second: True
secrets tokens differ: True

== 5. assert as an access check, under python -O ==
intern deleted: ['bob']

== 6. path traversal ==
q1.txt               -> 'q1.txt'
../secret.txt        -> ValueError: path escapes the base folder
/etc/passwd          -> ValueError: absolute paths are not allowed
C:/Windows/win.ini   -> ValueError: absolute paths are not allowed

== 7. pickle vs JSON + schema ==
canary after pickle.loads: ['CANARY: attacker-chosen function ran during unpickling']
load_session(same bytes) : ValueError: not JSON

== 8. AST checks ==
eval/exec lines: [2, 3]

== 9. bandit-lite over data/samples ==
loaders.py:13: PYS002 [HIGH] unsafe deserialisation (pickle/marshal/shelve/yaml.load)
loaders.py:17: PYS002 [HIGH] unsafe deserialisation (pickle/marshal/shelve/yaml.load)
loaders.py:21: PYS002 [HIGH] unsafe deserialisation (pickle/marshal/shelve/yaml.load)
loaders.py:29: PYS002 [HIGH] unsafe deserialisation (pickle/marshal/shelve/yaml.load)
loaders.py:33: PYS001 [HIGH] eval/exec runs arbitrary code
tokens.py:12: PYS008 [LOW] random module is not for secrets; use secrets
tokens.py:16: PYS009 [LOW] weak hash (md5/sha1) for security use
tokens.py:20: PYS006 [MEDIUM] tempfile.mktemp is race-prone; use mkstemp/NamedTemporaryFile
tokens.py:24: PYS010 [LOW] assert is removed by python -O; do not use it for checks
web_app.py:8: PYS005 [MEDIUM] debug mode enabled
web_app.py:9: PYS004 [MEDIUM] hard-coded secret
web_app.py:14: PYS003 [HIGH] shell command built from a string (shell=True, os.system, os.popen)
web_app.py:18: PYS003 [HIGH] shell command built from a string (shell=True, os.system, os.popen)
web_app.py:22: PYS007 [MEDIUM] TLS certificate verification disabled (verify=False)
web_app.py:26: PYS004 [MEDIUM] hard-coded secret
web_app.py:30: PYS005 [MEDIUM] debug mode enabled
4 files, 16 findings (HIGH 7, MEDIUM 6, LOW 3)
exit code with --fail-on high: 1
```

Note `loaders.py:17`: `quick_load(blob)` was imported as `from pickle import loads as quick_load`. A text search for `pickle.loads` misses it; the alias-aware AST visitor does not. And `loaders.py:25` (`yaml.load(..., Loader=yaml.SafeLoader)`) is correctly **not** reported.

---

## 6. Scenario: reviewing an "AI helper" pull request

A developer opens a PR for an internal tool that lets analysts ask an LLM to "run a diagnostic" on a host. You see:

```python
cmd = llm_output["command"]                               # e.g. "ping -c 1 web-01"
result = subprocess.run(cmd, shell=True, capture_output=True)
cache = pickle.loads(redis.get("diag:" + host))
log.info("ran %s with token %s", cmd, API_TOKEN)
```

Your review comments, in priority order:

1. **Command injection via the model (HIGH).** Model output is attacker-influenced (prompt injection through a ticket or a log line). Replace free-form commands with an allowlist of actions (`{"action": "ping", "host": "web-01"}`), validate `host` with `re.fullmatch`, build the argument list in code, no shell. See the [tool allowlist in ch18](../ch18-python-for-ai-security/README.md#28-tool-call-allowlist-and-argument-validation).
2. **Pickle from a shared cache (HIGH).** Anyone who can write to that Redis key gets code execution in the tool. Store JSON and validate it.
3. **Token in logs (MEDIUM).** Remove it; rotate the token if this ever ran.
4. **Pipeline:** add `bandit`/`ruff --select S` and `pip-audit` to CI so these patterns block the next PR automatically.

---

## 7. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| `eval(x, {"__builtins__": {}})` "sandbox" | Escaped via `().__class__...` | Do not `eval` input; parse with `ast` and allow only expected nodes |
| `pickle` for caches, sessions, queues, model files from others | Code execution on load | JSON + schema; `safetensors` for weights; sandbox untrusted models |
| `yaml.load(f)` | Object construction from tags | `yaml.safe_load` |
| `shell=True` "because pipes are easier" | Command injection | Argument lists; do the piping in Python |
| `startswith()` path checks | `/srv/reports-old` passes | `resolve()` + `is_relative_to()` |
| Checking the path, then opening it later | A symlink swap in between (TOCTOU) | Resolve and open in one step; avoid shared writable folders |
| `str.format` / `Template(...)` on user templates | Globals leak / SSTI | `string.Template.safe_substitute` with a dict of plain values |
| Unbounded regex on user input | ReDoS | Length limit first, simple patterns |
| `random` for tokens | Predictable tokens | `secrets` |
| `assert` for permissions | Gone under `-O` | `if ...: raise PermissionError` |
| Turning a SAST rule off globally because of one false positive | The real bugs get through too | `# nosec RULE` on that line, with a reason, reviewed |
| `pip install` without pins or hashes | A new malicious or broken version installs silently | Lock file with hashes, `pip-audit`, SBOM |

---

## 8. Interview questions

<details><summary><b>Q1. Why is <code>pickle.loads</code> on untrusted data remote code execution?</b></summary>

Pickle is a small stack-based program, not just data. Its opcodes can import any importable callable (`GLOBAL`/`STACK_GLOBAL`) and call it with arguments (`REDUCE`). An object's `__reduce__` decides that callable, so whoever writes the bytes decides what runs during loading, before your code sees any object. The fix is a data-only format plus validation; signing helps only if the key stays secret and every writer is trusted.
</details>

<details><summary><b>Q2. What is wrong with <code>subprocess.run(cmd, shell=True)</code>, and what do you use instead?</b></summary>

The string is passed to `/bin/sh -c` (or `cmd.exe /c`), so shell metacharacters in any input part (`;`, `&`, `|`, `$()`, backticks) start new commands. Use an argument list without a shell: `subprocess.run(["ping", "-c", "1", host], timeout=10, check=True)`. Each list item reaches the program as one argument. Still validate inputs (options injection via a leading `-`), and never let a model or a user choose the program.
</details>

<details><summary><b>Q3. How do you safely open a file whose name comes from a user?</b></summary>

Reject empty names, NUL bytes, absolute paths and drive/UNC prefixes. Join to a fixed base, `resolve()` it (which collapses `..` and follows symlinks), and check `is_relative_to(base.resolve())`. Better still, do not use user-supplied names at all: map an ID to a server-side path. Apply a size limit and open read-only.
</details>

<details><summary><b>Q4. Why can't you rely on <code>assert</code> for security checks?</b></summary>

Python removes `assert` statements when run with `-O` or `PYTHONOPTIMIZE`, which some deployments set. The check silently disappears and the code below it runs for everyone. Use an explicit `if` and raise an exception such as `PermissionError`. Bandit reports this as B101.
</details>

<details><summary><b>Q5. Bandit reports 400 findings on a legacy repo. What do you do?</b></summary>

Triage by severity and confidence and fix or accept the HIGHs first (eval, pickle, shell, yaml.load, debug, verify=False). Agree with the team which rules do not apply (for example B101 in test folders) and configure that centrally. Use line-level `# nosec <id>` with a justification for reviewed false positives. Record a **baseline** so CI fails only on **new** findings, and burn the backlog down over time. Track the trend, not only the count.
</details>

<details><summary><b>Q6. What do pinning, hashes, pip-audit and an SBOM each protect against?</b></summary>

Pinning stops unplanned upgrades (a compromised or broken new release installing silently). Hashes stop a different file being installed under the same name and version. `pip-audit` finds known-vulnerable versions you already depend on. An SBOM is the inventory you search when a new CVE lands ("do we run library X anywhere?"), and it is increasingly a customer and regulatory requirement. None of them stops a malicious package you chose on purpose: review new dependencies too.
</details>

<details><summary><b>Q7. How does an AST-based linter differ from grep and from taint analysis?</b></summary>

grep matches text: it finds comments and strings and misses formatting variants and aliases. An AST linter matches code structure (a `Call` with keyword `shell=True`) without running anything, and can track import aliases, but it does not know where data comes from. Taint analysis (Semgrep taint mode, CodeQL) follows data from sources (request parameters, model output) to sinks (`subprocess`, `eval`), which cuts false positives and finds indirect flows, at higher cost.
</details>

<details><summary><b>Q8. Is <code>xml.etree.ElementTree</code> safe for untrusted XML?</b></summary>

Safer than it used to be: it does not fetch external entities, and newer expat versions limit entity expansion. But behaviour depends on the Python and expat versions and the module you use, so check the Python docs' XML vulnerabilities table. For untrusted input many teams standardise on `defusedxml` or switch the interface to JSON. With lxml, disable entity resolution and network access explicitly.
</details>

---

## 9. Checklist

- [ ] All exercises and bandit-lite pass with `$env:PYSEC_ANSWERS = "exercises"`.
- [ ] I can name the safe replacement for `eval`, `pickle`, `yaml.load`, `shell=True`, `random`, `mktemp`, `assert`.
- [ ] I ran the real `bandit -r` and `ruff check --select S` on one of my own scripts and fixed or justified every finding.
- [ ] I ran `pip-audit` on this repo's virtualenv.
- [ ] I read the [insecure deserialization lab](../../appsec-course/12-input-validation-and-injection/labs/insecure-deserialization/README.md) and the [Bandit custom checks lab](../../devsecops-course/05-static-analysis-and-secrets/labs/bandit-custom-checks/README.md).
- [ ] I can review the PR in the scenario and order the comments by risk.

## References

- Python docs, security considerations: https://docs.python.org/3/library/security_warnings.html
- Python docs, `pickle` (the warning box), `subprocess` (security considerations), `tempfile`, `ast`, `xml` (XML vulnerabilities): https://docs.python.org/3/library/pickle.html · https://docs.python.org/3/library/subprocess.html#security-considerations · https://docs.python.org/3/library/tempfile.html · https://docs.python.org/3/library/ast.html · https://docs.python.org/3/library/xml.html#xml-vulnerabilities
- Bandit (verify test IDs for your version): https://bandit.readthedocs.io/
- Ruff flake8-bandit rules: https://docs.astral.sh/ruff/rules/#flake8-bandit-s
- Semgrep: https://semgrep.dev/docs/ · pip-audit: https://pypi.org/project/pip-audit/ · pip secure installs (hash-checking mode): https://pip.pypa.io/en/stable/topics/secure-installs/
- CycloneDX Python SBOM tool: https://github.com/CycloneDX/cyclonedx-python · defusedxml: https://pypi.org/project/defusedxml/
- OWASP Deserialization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html
- OWASP OS Command Injection Defense Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
- CWE-78, CWE-22, CWE-502, CWE-94, CWE-330, CWE-377, CWE-798, CWE-1333: https://cwe.mitre.org/
- Repo: [DevSecOps SAST basics and tools](../../devsecops-course/05-static-analysis-and-secrets/01-sast-basics-and-tools.md) · [SAST tools guide](../../devsecops-course/05-static-analysis-and-secrets/real-tools/sast-tools.md) · [AppSec secure code review basics](../../appsec-course/02-secure-code-review-and-asvs/01-secure-code-review-basics.md)

---

← [Chapter 18: Python for AI security](../ch18-python-for-ai-security/README.md) · [Course home](../README.md) · [Chapter 20: Capstone projects](../ch20-capstone-projects/README.md) →
