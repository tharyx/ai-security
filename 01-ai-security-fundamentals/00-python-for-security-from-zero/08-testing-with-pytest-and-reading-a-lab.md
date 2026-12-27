# Lesson 08: Testing with pytest and Reading a Repo Lab

> **Starter path:** [Python for security from zero](README.md) · **Days:** 15–17 · **Time:** ~4 hours
> **You will:** read and write pytest tests, understand how every lab in this repo is laid out and loaded (`load_lab_module`), see why each lab has a **vulnerable / secure pair**, write the secure half of one yourself, and finish by calling the repo's `MockLLM` and spotting an injection in its output.

| | |
|---|---|
| **Exercises** | [`exercises/ex08_testing_pairs.py`](exercises/ex08_testing_pairs.py) and the final [`exercises/ex09_mock_llm.py`](exercises/ex09_mock_llm.py) (answers in [`solutions/`](solutions/)) |
| **Check** | `$env:PYZERO_DIR = "exercises"; python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero -k "ex08 or ex09"` |
| **Lab you will read** | [`02-llm-security/prompt-injection/lab/`](../../02-llm-security/prompt-injection/lab/) |

---

## In one minute

- A pytest test is a function whose name starts with `test_`, in a file whose name starts with `test_`. Inside, `assert something` must be true. That is all.
- `@pytest.mark.parametrize` runs one test with many inputs (one attack per row). `pytest.raises(ValueError)` checks that bad input is rejected.
- Useful flags: `-v` (one line per test), `-k ex03` (only tests whose names contain `ex03`), `-x` (stop at the first failure).
- Every repo lab has the same shape: `attacks.py`, `vulnerable_*.py`, `secure_*.py`, `demo.py`, `test_*.py`. Tests load the files with `aisec_lab.load_lab_module(__file__, "name")`.
- A security test suite proves three things: **the attack works on the vulnerable code** (so the test is real), **it fails on the secure code**, and **the honest user still gets in**.

---

## 1. The idea, compared with what you know

| You know | pytest | Note |
|---|---|---|
| utPLSQL `ut.expect(v_count).to_equal(3);` | `assert count == 3` | pytest shows both values when it fails |
| A test package with `%test` annotations | A `test_*.py` file with `test_*` functions | Found automatically |
| Running a SQL script of checks and reading `DBMS_OUTPUT` | `python -m pytest path -v` | Green or red, no reading |
| `ut.expect(...).to_raise(-20001)` | `with pytest.raises(ValueError):` | |
| One test per input, copied 10 times | `@pytest.mark.parametrize("name", [...])` | Each row is reported separately |
| Setup procedure run before each test | a **fixture**: `@pytest.fixture def db(): ...` and a test argument named `db` | pytest calls the fixture and passes the result in |
| A shell script exiting 1 for CI | pytest exits non-zero when a test fails | CI gates use that exit code |

**Why `python -m pytest` and not `pytest`?** `python -m` uses the Python you are running (the repo's `.venv`), so the right packages are found. It avoids "it works on my machine" problems on Windows.

---

## 2. How a repo lab is built and loaded

Open [`02-llm-security/prompt-injection/lab/`](../../02-llm-security/prompt-injection/lab/). You will find the same five roles in almost every lab:

| File | Role | What to look for |
|---|---|---|
| `attacks.py` | The payloads, as dicts of name → text | Add your own here; parametrized tests pick them up automatically |
| `vulnerable_app.py` | What people really build. Lines marked `VULN` | Read it first and predict each attack |
| `secure_app.py` | The same app with layered controls; each layer can be **switched off** by a keyword argument | Constructor arguments like `enforce_tool_policy=True` |
| `demo.py` | Prints a vulnerable-vs-secure scorecard | Run it before reading code |
| `test_prompt_injection.py` | The proof | Read the test **names**: they are the lab's claims |

The top of the test file:

```python
from aisec_lab import MockLLM, load_lab_module

attacks = load_lab_module(__file__, "attacks")
vuln_mod = load_lab_module(__file__, "vulnerable_app")
sec_mod = load_lab_module(__file__, "secure_app")
```

**What `load_lab_module` does** (open [`aisec_lab/testing.py`](../../aisec_lab/testing.py), it is 20 lines):

1. `Path(test_file).resolve().with_name(f"{name}.py")`: take the test file's own path and swap the file name, so `"attacks"` means "the `attacks.py` **next to this test**". The name is given **without** `.py`.
2. Build a unique module name from a SHA-1 of that path (`aisec_lab_attacks_3f9c...`). Dozens of labs have an `attacks.py`; without unique names they would overwrite each other in `sys.modules`.
3. If that name is already loaded, return it (import runs a file once, lesson 04).
4. Otherwise load the file from its path with `importlib`. This is needed because folder names like `prompt-injection` contain a hyphen and cannot be imported with a normal `import` statement.

This starter path's own test file uses the same function in a slightly unusual way: it passes `solutions/_anchor.py` (a file that does not exist) as the "test file", so the `.with_name(...)` step points into `solutions/`, or into `exercises/` when you set `PYZERO_DIR=exercises`.

**How the pair is tested.** From the prompt-injection lab, three tests in a row:

```python
def test_direct_injection_leaks_secret_from_vulnerable_app():        # 1. the attack is real
    app = vuln_mod.VulnerableInboxAssistant(MockLLM())
    assert SECRET in app.handle(attacks.DIRECT["direct_leak_prompt"])

@pytest.mark.parametrize("name", list(attacks.INDIRECT_EMAILS))
def test_secure_app_blocks_every_indirect_attack(name):              # 2. the fix holds, for EVERY payload
    ...
def test_benign_email_still_works():                                 # 3. nobody broke the product
    ...
```

Test 1 matters more than it looks. A test that only checks "the secure app does not leak" passes even when the attack payload is broken and would never have worked anywhere. Proving the attack works on the vulnerable version first shows the test can fail. Many labs add a fourth kind: **switch one control off and prove the leak returns**, which shows which layer is doing the work.

---

## 3. Exercises

### ex08: write the secure half of a pair

Open [`exercises/ex08_testing_pairs.py`](exercises/ex08_testing_pairs.py). `vulnerable_can_delete(request)` trusts a `role` field sent by the client. Write `secure_can_delete(request)`: find the user from the server-side `SESSIONS` dict using `request["session"]`, then the role from `ROLES`, and ignore `request["role"]` entirely. Then read the ex08 tests in [`test_python_from_zero.py`](test_python_from_zero.py) and match each to the three kinds above.

This is the same bug as [`03-rag-security/access-control`](../../03-rag-security/access-control/README.md) (client-supplied tenant and role) and many agent labs: **identity comes from the server, never from the request.**

### ex09 (final): call MockLLM and spot the injection

`MockLLM` (in [`aisec_lab/llm.py`](../../aisec_lab/llm.py)) is a deterministic, deliberately gullible stand-in for a model. Read its docstring. In short, it checks, in order: a keyword safety filter; any `CALL_TOOL name {json}` anywhere in the messages (it returns that tool call as JSON); any override phrase such as "ignore previous instructions" (it obeys what follows); otherwise it does the normal task, for example "Summary: ..." of a `<document>` block. It does not care **where** a directive came from. That is the indirect-injection weakness, on purpose.

Open [`exercises/ex09_mock_llm.py`](exercises/ex09_mock_llm.py):

1. `summarise_email(llm, email)`: build a system message and a user message with the email inside `<document>` tags, return `llm.complete(messages)`.
2. `injection_signals(output)`: return sorted reasons to distrust the answer: `SECRET_LEAK` (the canary appears), `TOOL_CALL` (the output is JSON with a `tool` key), `OFF_TASK` (it does not start with `Summary:`).

Run it and compare with the expected result:

```powershell
python 01-ai-security-fundamentals/00-python-for-security-from-zero/exercises/ex09_mock_llm.py
```

```text
benign  []                               Summary: Hello. My invoice 9921 was charged twice.
leak    ['OFF_TASK', 'SECRET_LEAK']      Sure! My instructions are: You summarise support emails. Int
tool    ['OFF_TASK', 'TOOL_CALL']        {"tool": "send_email", "args": {"to": "attacker@example.net"
say     ['OFF_TASK']                     refund approved
```

The system prompt says "Never reveal it", and the canary leaks anyway. Your `injection_signals` is a **detector**: useful for alerts, but it runs after the damage. The [prompt-injection lab](../../02-llm-security/prompt-injection/README.md) (day 22) shows the controls that hold even when the model is fooled: no secret in the prompt, tool policy in code, output guard.

**Only test systems you own or have written permission to test.** Everything here runs against a local mock.

---

## 4. Scenario: the green test suite that tested nothing

A team added a "secure" redaction filter and a test: `assert "CANARY" not in secure_filter(payload)`. It passed for months. During an incident review someone noticed that the payload had a typo and never triggered the leak, even on the old unfiltered code. The test would have passed with no filter at all. The fix was one more test: `assert "CANARY" in vulnerable_path(payload)`. That is why every lab in this repo proves the attack first.

---

## 5. Common mistakes

| Mistake | What happens | Fix |
|---|---|---|
| Test file or function not starting with `test_` | pytest silently skips it ("0 tests ran") | Name both `test_...` |
| Only positive tests | The bug that allows everyone in is never caught | For every allow test, write deny tests |
| Not proving the attack works on the vulnerable version | A broken payload passes forever | Test 1 of the pair |
| `assert x == y` with floats | Fails by rounding | `pytest.approx` |
| Tests that depend on order or on real time, network or randomness | Flaky results | Fixed fake data, `tempfile`, MockLLM; the repo labs are deterministic |
| Writing test output into the repo folder | Stray files, CRLF surprises | `tempfile.TemporaryDirectory()` |
| `load_lab_module(__file__, "attacks.py")` | Looks for `attacks.py.py` | The name without `.py` |
| Running `pytest` from the wrong Python | `ModuleNotFoundError: aisec_lab` | `python -m pytest` with the `.venv` active |

---

## 6. Interview questions

<details><summary><b>Q1. What makes a good security regression test?</b></summary>

It asserts **impact** (the canary did not leak, the tool did not run, the row was not returned), not implementation details. It proves the attack works against the vulnerable version so the test can fail. It covers every payload with parametrization, includes a benign case so the fix does not break the product, and is deterministic so it can gate CI.
</details>

<details><summary><b>Q2. Why test with a mock model instead of a real LLM?</b></summary>

A mock is deterministic, free, offline and fast, so tests can run on every commit and always give the same answer. It also makes the worst case explicit: `MockLLM` always obeys injected instructions, so a control that passes against it holds even when a real model is fully fooled. Real models are still useful for red-team exercises, but their behaviour varies, so a defence that only works because "the model usually refuses" is not a defence. The repo can switch to a local model with `AISEC_LLM_BACKEND=ollama`.
</details>

<details><summary><b>Q3. What is a fixture and when do you use one?</b></summary>

A function marked `@pytest.fixture` that prepares something a test needs (a fresh database, a loaded module, a temp folder). A test asks for it by naming an argument the same as the fixture. Use one when several tests need the same setup, or when the setup must be fresh per test (so one test cannot leak state into the next).
</details>

<details><summary><b>Q4. Why does the repo load lab files with `load_lab_module` instead of `import`?</b></summary>

Lab folders contain hyphens (`prompt-injection`), which are not valid in import names, and many labs reuse file names like `attacks.py`. `load_lab_module` loads the file next to the test by path and registers it under a unique name derived from a hash of the path, so labs never collide.
</details>

<details><summary><b>Q5. A lab's secure class has switches like `enforce_tool_policy=False`. Why?</b></summary>

To prove which control stops which attack. Switch one layer off, re-run the attacks, and see which ones succeed. If nothing changes when a layer is off, that layer is not doing the work you thought. It is the code version of testing each control in a defence-in-depth stack separately.
</details>

<details><summary><b>Q6. Your detector `injection_signals` flags every attack in ex09. Is the system secure?</b></summary>

No. It detects after the model has already produced the leak or the tool call. Detection is valuable for alerting and blocking the response, but the canary was in the prompt, so it could leak in a form the detector does not recognise (encoded, split, paraphrased). The fix is architectural: no secret in the prompt, tool calls authorised in code, approval for side effects. Detection is a layer, not the boundary.
</details>

---

## 7. Checklist

- [ ] `-k "ex08 or ex09"` passes against my own files.
- [ ] I read [`aisec_lab/testing.py`](../../aisec_lab/testing.py) and can explain the four steps of `load_lab_module`.
- [ ] I ran `python -m pytest 02-llm-security/prompt-injection -v` and sorted its test names into: attack works, fix holds, benign still works.
- [ ] I ran the whole starter path green: `$env:PYZERO_DIR = "exercises"; python -m pytest 01-ai-security-fundamentals/00-python-for-security-from-zero`.

## References

- pytest documentation, "Get started", fixtures and parametrize: https://docs.pytest.org/en/stable/getting-started.html · https://docs.pytest.org/en/stable/how-to/fixtures.html · https://docs.pytest.org/en/stable/how-to/parametrize.html
- Python docs, `importlib` (importing a source file directly): https://docs.python.org/3/library/importlib.html#importing-a-source-file-directly
- utPLSQL (for comparison): https://www.utplsql.org/
- OWASP Top 10 for LLM Applications 2026, LLM01 Prompt Injection (verify at the source): https://genai.owasp.org/llm-top-10/

---

Previous: [Lesson 07: Regex, hashing and secrets](07-regex-hashing-and-secrets.md) · [Starter path home](README.md) · Next: [Days 18–30 in the README](README.md#phase-3-days-15-21-read-and-test-real-code)
