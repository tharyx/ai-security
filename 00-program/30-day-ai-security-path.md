# The 30-Day AI Security Path: from your first Python line to a security-controlled AI app

> **Format:** 30 days, 60–90 minutes a day · **Runs:** offline from the repo root (standard library + pytest) · **Optional:** two Google Colab notebooks for the only two days that need a real model
> **You will:** learn just enough Python, machine learning and LLM internals to understand how AI systems fail, then break and fix RAG apps, agents and MCP tools, investigate an AI incident, write a risk register, and finish with a small AI app whose every security control is proven by a test.

This page puts the repo's lessons and labs in a **daily order**. It follows the shape of the beginner roadmap "30 Days of AI Security (from Python zero)" listed in the [reference library](reference-library.md), but the explanations, commands and assignments here are our own and point at material in this repo. Every day has one thing to read, one command to run, one small assignment and a "done when" check.

---

## In one minute

- **Who it is for:** someone who is new to Python, new to AI, or both, and wants a first, practical month before the [36-week plan](36-week-plan.md). An ex-DBA or SOC analyst is the typical reader; no maths beyond school level.
- **How to use it:** one day per sitting. Read (20–30 min), run the command and read its output (10–20 min), do the assignment (20–30 min), then write one line in your [journal](../journal/). Fall behind? Carry on in order; the order matters more than the dates.
- **Offline first:** every "Do" command runs from the repository root with the repo's virtual environment, with no network, no API key and no GPU. Days 15 and 16 have an **optional** Colab notebook that loads a real small model; the offline twin teaches the same lesson.
- **The thread:** each phase ends in something security-shaped: an insecure-config checker (day 7), a poisoned classifier (day 14), a retriever that respects permissions (day 21), and a controlled AI app (day 30).

### Setup (once)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
.venv/Scripts/python -m pytest python-for-security-course/ch00-setup-and-how-to-learn -q
```

The commands on this page are written as `.venv/Scripts/python ...`, which works unchanged in PowerShell and Git Bash on Windows. On macOS or Linux use `.venv/bin/python` instead. Python chapters' tests check the reference answers by default; to test **your** files, set `PYSEC_ANSWERS=exercises` as the [Python course README](../python-for-security-course/README.md#how-the-tests-work) explains.

---

## The four phases

| Phase | Days | You learn | Main repo material | Proof at the end |
|---|---|---|---|---|
| 1 · Python for security | [1–7](#day-1-a-program-runs-top-to-bottom) | Run code, variables, types, input, conditions, loops, functions | [Python for Security course](../python-for-security-course/README.md), chapters 00–06 | Your own insecure-config checker with tests |
| 2 · How AI works | [8–14](#day-8-rules-vs-machine-learning-for-spam) | Rules vs ML, data, training, evaluation, neurons, loss, poisoning | [Machine learning from zero](../01-ai-security-fundamentals/00b-machine-learning-from-zero/README.md) | A classifier you poisoned and then defended |
| 3 · GenAI, LLMs and RAG | [15–21](#day-15-generate-text-with-a-small-model) | Generation, tokens, embeddings, attention, LLM APIs, retrieval, retrieval authorization | [Module 01 lessons 01 and 01b](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md), [RAG security](../03-rag-security/README.md) | A retriever that never returns a document the user may not read |
| 4 · Agents and security engineering | [22–30](#day-22-prompt-injection-is-sql-injection-without-bind-variables) | Prompt injection, leakage, agents, MCP, agent identity, limits, incidents, risk, a secure build | [LLM](../02-llm-security/README.md), [MCP](../04-mcp-security/README.md) and [agent security](../05-agent-security/README.md), [governance](../07-ai-governance/README.md), [capstone](../10-capstone-project/README.md) | A controlled AI app with repeatable security tests |

---

## Phase 1: Python for security (days 1–7)

### Day 1: A program runs top to bottom

- **Goal:** run a Python file and the REPL, and read an error message without panic.
- **Read:** [Chapter 00 §4 Run a file](../python-for-security-course/ch00-setup-and-how-to-learn/README.md#4-run-a-file), [§5 The REPL](../python-for-security-course/ch00-setup-and-how-to-learn/README.md#5-the-repl-interactive-prompt) and [§8 How to read a traceback](../python-for-security-course/ch00-setup-and-how-to-learn/README.md#8-how-to-read-an-error-traceback).

**Do** (from the repo root):

```powershell
.venv/Scripts/python python-for-security-course/ch00-setup-and-how-to-learn/solutions/ex00_first_steps.py
.venv/Scripts/python -m pytest python-for-security-course/ch00-setup-and-how-to-learn -v
```

- **Security point:** running a script means giving it **your** permissions: your files, your network, your tokens. Only run code you have read or that comes from a source you trust. A traceback can also print secrets that sat in a variable, so read it before you paste it anywhere.
- **Assignment:** write `day01_banner.py` that prints three lines: a title, today's date (`import datetime`) and "Authorised use only". Then delete one closing quote, run it again, and write down the file name, line number and error type the traceback shows.
- **Done when:** the chapter 00 tests are green and you can point to the line in a traceback that tells you where the error happened.

### Day 2: Variables hold values, including secrets

- **Goal:** create variables, combine them in f-strings, and never print a secret in full.
- **Read:** [Chapter 01 §1 The idea](../python-for-security-course/ch01-values-types-and-strings/README.md#1-the-idea-compared-with-what-you-know) and [§2 Code to type and run](../python-for-security-course/ch01-values-types-and-strings/README.md#2-code-to-type-and-run).

**Do:**

```powershell
.venv/Scripts/python python-for-security-course/ch01-values-types-and-strings/solutions/ex01_values_strings.py
.venv/Scripts/python -m pytest python-for-security-course/ch01-values-types-and-strings -k "mask or login_summary" -v
```

- **Security point:** a variable name tells the next reader what it holds. `api_key` in a log line is a leak waiting to happen; a masked value (`****abcd`) is enough to tell two keys apart.
- **Assignment:** store the fake key `FAKE-practice-key-abcd` in a variable, print it masked so only the last four characters show, then build one log line with an f-string that contains a user, an action and the masked key.
- **Done when:** your output never contains the full key, and you can explain why the tests check the exact log line.

### Day 3: Types decide what a comparison means

- **Goal:** know `str`, `int`, `float`, `bool` and `None`, and convert between them on purpose.
- **Read:** [Chapter 01 §2](../python-for-security-course/ch01-values-types-and-strings/README.md#2-code-to-type-and-run) (the `type()` lines) and [§5 Common mistakes](../python-for-security-course/ch01-values-types-and-strings/README.md#5-common-mistakes).

**Do:**

```powershell
.venv/Scripts/python -m pytest python-for-security-course/ch01-values-types-and-strings -k "normalise or is_long_enough" -v
```

- **Security point:** type confusion is a real bug class. `"5" > "10"` is `True` because text compares letter by letter, and `bool("False")` is `True` because any non-empty string is truthy. A config flag read as text can switch a control **on** when you meant off.
- **Assignment:** in the REPL, check `"5" > "10"`, `int("5") > int("10")` and `bool("False")`. Then write `parse_flag(text)` that returns `True` only for `"true"`, `False` only for `"false"` (any case, spaces stripped) and raises `ValueError` for anything else.
- **Done when:** `parse_flag(" FALSE ")` is `False` and `parse_flag("no")` raises.

### Day 4: Input and output: never trust input

- **Goal:** read input, validate it with an allowlist, and give a short, safe error.
- **Read:** [Chapter 06 §3 Exercise: validate, then bind](../python-for-security-course/ch06-exceptions-validation-and-safe-sql/README.md#3-exercise-validate-then-bind) (only `parse_port` and `validate_username` today) and the `input()` row in [chapter 01 §5](../python-for-security-course/ch01-values-types-and-strings/README.md#5-common-mistakes).

**Do:**

```powershell
.venv/Scripts/python -m pytest python-for-security-course/ch06-exceptions-validation-and-safe-sql -k "parse_port or validate_username" -v
```

- **Security point:** every value from a user, a file, an API or a model is attacker-controlled until your code checks it. Say what **is** allowed (an allowlist) rather than trying to list every bad thing, and keep error messages short: no stack trace, no SQL, no file paths.
- **Assignment:** write `day04_port.py` that asks for a port with `input()`, accepts only whole numbers from 1 to 65535, and prints either `ok: <port>` or `invalid port`. Try `abc`, `0`, `70000`, `-1`, `443 ` and an empty line.
- **Done when:** all six inputs give the answer you predicted, and none of them prints a traceback.

### Day 5: Conditions turn into allow and deny

- **Goal:** write `if` / `elif` / `else` that **defaults to deny**.
- **Read:** [Chapter 02 §3 Exercise](../python-for-security-course/ch02-conditions-and-loops/README.md#3-exercise-default-deny-access-and-brute-force-detection) and [§4 Scenario: the policy that allowed by accident](../python-for-security-course/ch02-conditions-and-loops/README.md#4-scenario-the-policy-that-allowed-by-accident).

**Do:**

```powershell
.venv/Scripts/python python-for-security-course/ch02-conditions-and-loops/solutions/ex02_conditions_loops.py
.venv/Scripts/python -m pytest python-for-security-course/ch02-conditions-and-loops -k "defaults_to_deny" -v
```

- **Security point:** the last `else` **is** your policy for every case you did not think of. Make it `DENY`. A role name with a typo or a brand-new action must fall through to deny, not to allow.
- **Assignment:** write `decide(role, action, mfa)` for three roles (`viewer`, `analyst`, `admin`) and three actions (`read`, `export`, `delete`): `delete` needs `admin` and MFA, `export` needs `analyst` or `admin`, everything else unknown is denied. Write a six-row table of inputs and expected answers first, then the code.
- **Done when:** `decide("Admin ", "delete", True)` gives the answer you chose on purpose (normalise or deny), and `decide("guest", "read", True)` is `DENY`.

### Day 6: Lists and loops find suspicious logins

- **Goal:** loop over records, count with a dict, and spot brute force and password spraying.
- **Read:** [Chapter 03 §3 Exercise: per-IP failures, password spray, new admins](../python-for-security-course/ch03-lists-dicts-and-sets/README.md#3-exercise-per-ip-failures-password-spray-new-admins).

**Do:**

```powershell
.venv/Scripts/python python-for-security-course/ch03-lists-dicts-and-sets/solutions/ex03_collections.py
.venv/Scripts/python -m pytest python-for-security-course/ch03-lists-dicts-and-sets -k "failures_by_ip or users_per_ip" -v
```

- **Security point:** brute force is many failures against **one** account; a password spray is a few failures against **many** accounts from one source. The same login list answers both questions if you count by the right key.
- **Assignment:** write ten fake login events as dicts (`user`, `ip`, `result`) using `@example.com` users and `203.0.113.x` addresses. Print the users with three or more failures and the IPs that failed against three or more different users.
- **Done when:** your output flags exactly the brute force and the spray you planted, and nothing else.

### Day 7: Functions make a reusable insecure-config checker

- **Goal:** turn checks into small functions with clear inputs and outputs, then run them all.
- **Read:** [Chapter 04 §3 Exercise: a configuration checker](../python-for-security-course/ch04-functions-and-modules/README.md#3-exercise-a-configuration-checker) and the [mini-project: a rule engine with a CI exit code](../python-for-security-course/ch04-functions-and-modules/README.md#mini-project-a-pluggable-rule-engine-with-a-ci-exit-code).

**Do:**

```powershell
.venv/Scripts/python python-for-security-course/ch04-functions-and-modules/solutions/ex04_functions_modules.py
.venv/Scripts/python -m pytest python-for-security-course/ch04-functions-and-modules -v
```

- **Security point:** a rule written as a function can be tested, reused and run in CI, where a non-zero exit code stops a bad deployment. A missing section (no `tls` block at all) must count as a finding, not as "nothing to check".
- **Assignment:** add your own rule `check_wildcard_hosts(config)` that reports `HIGH` when `allowed_hosts` contains `"*"`, plus one test with a bad and a good config.
- **Done when:** your rule fires on the bad config, stays silent on the good one, and the checker's exit code changes accordingly. Phase 1 complete.

---

## Phase 2: How AI works (days 8–14)

All seven days use the beginner lessons and one small, dependency-free lab in [Machine learning from zero](../01-ai-security-fundamentals/00b-machine-learning-from-zero/README.md). Open that README each day and read the lesson for the day number; the demo takes the day as an argument.

### Day 8: Rules vs machine learning for spam

- **Goal:** see the difference between a hand-written rule and a rule a model learns from examples.
- **Read:** [Machine learning from zero](../01-ai-security-fundamentals/00b-machine-learning-from-zero/README.md), lesson for day 8.

**Do:**

```powershell
.venv/Scripts/python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day08
```

- **Security point:** a keyword rule is easy to explain and easy to evade (`fr3e m0ney`). A learned model generalises better, but it learns whatever the training data teaches it, including an attacker's examples. Attackers adapt to both.
- **Assignment:** write three spam messages that beat the keyword rule and one normal message it wrongly flags. Note which ones the learned model gets right.
- **Done when:** you can say in one sentence when you would still choose a rule over a model.
- **Go deeper (optional):** [Rules, statistics, ML or an LLM: which one fits](../cybersecurity-track/15-ai-for-security-operations/06-ml-anomaly-detection-for-the-soc.md#21-rules-statistics-ml-or-an-llm-which-one-fits).

### Day 9: Datasets, features and labels

- **Goal:** know what a sample, a feature and a label are, and where each one comes from.
- **Read:** [Machine learning from zero](../01-ai-security-fundamentals/00b-machine-learning-from-zero/README.md), lesson for day 9.

**Do:**

```powershell
.venv/Scripts/python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day09
```

- **Security point:** whoever writes the labels decides what the model calls "bad". Labels from users (a "report spam" button) are an input an attacker can use. Features can also carry personal data you then have to protect.
- **Assignment:** for a login-anomaly model, list five features you would compute from a sign-in log, say where each label would come from, and mark which feature could contain personal data.
- **Done when:** your list has at least one feature an attacker could easily fake, and you wrote down why.
- **Go deeper (optional):** [Key ML concepts](../caisp-course/ch1-introduction-to-ai-security/03-core-components-and-ml-concepts.md#24-key-ml-concepts) and [feature engineering for security telemetry](../cybersecurity-track/15-ai-for-security-operations/06-ml-anomaly-detection-for-the-soc.md#26-feature-engineering-for-security-telemetry).

### Day 10: Train a classifier

- **Goal:** train a tiny classifier and use it to predict new samples.
- **Read:** [Machine learning from zero](../01-ai-security-fundamentals/00b-machine-learning-from-zero/README.md), lesson for day 10.

**Do:**

```powershell
.venv/Scripts/python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day10
```

- **Security point:** a trained model is a function nobody wrote by hand. You cannot review it like code, so you review its **inputs** (training data) and test its **behaviour**.
- **Assignment:** add five new training messages of your own, retrain, and record which predictions changed.
- **Done when:** you can show one prediction that changed because of data you added.
- **Go deeper (optional):** [Types of AI and learning paradigms](../caisp-course/ch1-introduction-to-ai-security/02-types-of-ai-and-learning-paradigms.md) and its offline lab (`.venv/Scripts/python caisp-course/ch1-introduction-to-ai-security/labs/learning-paradigms/demo.py`).

### Day 11: Train/test split, accuracy and the confusion matrix

- **Goal:** measure a model on data it has not seen, and read a confusion matrix.
- **Read:** [Machine learning from zero](../01-ai-security-fundamentals/00b-machine-learning-from-zero/README.md), lesson for day 11.

**Do:**

```powershell
.venv/Scripts/python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day11
```

- **Security point:** accuracy lies when attacks are rare: a detector that says "benign" every time is 99% accurate on data with 1% attacks. In security, a **false negative** is a missed attack and a **false positive** is analyst time; decide which one costs more before you pick a threshold.
- **Assignment:** for 1,000 events with 10 attacks, write the confusion matrix of a model that catches 6 attacks and raises 30 false alarms. Compute accuracy, precision and recall by hand.
- **Done when:** you can explain why accuracy looks great and recall does not.
- **Go deeper (optional):** [Evaluation for rare attacks](../cybersecurity-track/15-ai-for-security-operations/06-ml-anomaly-detection-for-the-soc.md#28-evaluation-for-rare-attacks).

### Day 12: Neurons and weights

- **Goal:** compute one artificial neuron by hand: inputs times weights, plus a bias, through an activation.
- **Read:** [Machine learning from zero](../01-ai-security-fundamentals/00b-machine-learning-from-zero/README.md), lesson for day 12.

**Do:**

```powershell
.venv/Scripts/python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day12
```

- **Security point:** the weights **are** the model. A copied weights file is a stolen model, and a few changed weights can hide a backdoor that only fires on a trigger input. Protect model files like source code and keys: integrity checks, access control, trusted formats.
- **Assignment:** change one weight so the neuron's decision flips for one input, and write down how small the change could be.
- **Done when:** you can explain why "we scanned the model file for malware" does not prove the weights are honest.
- **Go deeper (optional):** [Neural networks in ten minutes](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#22-neural-networks-in-ten-minutes) and [neural networks in one page](../caisp-course/ch1-introduction-to-ai-security/04-deep-learning-neural-networks-and-cnns.md#22-neural-networks-in-one-page).

### Day 13: Loss and optimisation

- **Goal:** see training as "measure the error (loss), nudge the weights to reduce it, repeat".
- **Read:** [Machine learning from zero](../01-ai-security-fundamentals/00b-machine-learning-from-zero/README.md), lesson for day 13.

**Do:**

```powershell
.venv/Scripts/python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day13
```

- **Security point:** a model optimises exactly what the loss measures and nothing else. If the data rewards a shortcut (every spam sample contains one sender domain), the model learns the shortcut, and an attacker who avoids it walks past.
- **Assignment:** run the demo with a learning rate ten times larger and ten times smaller. Describe what happens to the loss in each case.
- **Done when:** you can say in your own words what one training step changes.
- **Go deeper (optional):** [Training, fine-tuning and deployment, with the risks of each](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#27-training-fine-tuning-and-deployment-with-the-risks-of-each).

### Day 14: Data poisoning

- **Goal:** poison the training data, watch the model change, then detect or limit the damage.
- **Read:** [Machine learning from zero](../01-ai-security-fundamentals/00b-machine-learning-from-zero/README.md), lesson for day 14.

**Do:**

```powershell
.venv/Scripts/python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day14
```

- **Security point:** whoever can write to your training data can change your model without touching your code. The controls are about the data: provenance (who added each sample), review of label changes, a trusted holdout set the attacker cannot reach, and a before/after comparison on every retrain.
- **Assignment:** write a three-line "retrain gate" in plain words: which checks must pass before a retrained model replaces the old one.
- **Done when:** your gate would have caught the poisoning you just ran. Phase 2 complete.
- **Go deeper (optional):** [Adversarial ML defenses](../02-llm-security/adversarial-ml-defenses/README.md) and the [training-data hygiene lab](../cheat-sheets/labs/training-data-hygiene/README.md).

---

## Phase 3: GenAI, LLMs and RAG (days 15–21)

### Day 15: Generate text with a small model

- **Goal:** watch a real model generate text, see how sampling settings change the output, and treat every output as untrusted.
- **Read:** [Lesson 01b §2.6 The LLM inference lifecycle](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#26-the-llm-inference-lifecycle).

**Do** (offline twin of the notebook: greedy decoding, temperature and seeded sampling):

```powershell
.venv/Scripts/python -m pytest 01-ai-security-fundamentals/lab/test_tiny_llm.py -k "greedy or temperature or seed" -v
```

**Optional, real model:** open [day15-generate-text-with-a-small-model.ipynb](../01-ai-security-fundamentals/notebooks/day15-generate-text-with-a-small-model.ipynb) in Google Colab (CPU is enough).

- **Security point:** the same prompt can give different answers, and a rare unsafe answer still appears some of the time. Test a **rate** over many runs, not one run. A fluent answer can be invented (a fake CVE number, a made-up URL), so the application must validate output before it acts on it or shows it as fact.
- **Assignment:** in the notebook or the offline lab, find the temperature at which the "unsafe" continuation first appears, and write one validation rule your app would apply to model output.
- **Done when:** you can explain why a single clean test run proves little.

### Day 16: Tokens and context windows

- **Goal:** count tokens, see subword splits, and see what happens when the context window is full.
- **Read:** [Lesson 01 §2.3 How an LLM works](../01-ai-security-fundamentals/01-ai-ml-llm-basics-for-security.md#23-how-an-llm-works-just-enough-for-security-week-2) and [lesson 01b §2.4 Tokenization, deeper](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#24-tokenization-deeper).

**Do:**

```powershell
.venv/Scripts/python -m pytest 01-ai-security-fundamentals/lab/test_tiny_embeddings.py -k "token or truncation or safe_context" -v
```

**Optional, real tokenizer:** [day16-tokens-and-context-windows.ipynb](../01-ai-security-fundamentals/notebooks/day16-tokens-and-context-windows.ipynb) in Colab.

- **Security point:** a naive "keep the newest tokens" truncation silently drops the **oldest** text first, which is usually your system instructions. Padding an input is then enough to remove your rules (an integrity problem) and to run up your bill (an availability and cost problem). Reserve space for the system part, reject oversized input, drop old history first, and give each user a token budget.
- **Assignment:** write down how many tokens a 300-word email takes (about 4 characters per token in English), and how many such emails fit in a 4,000-token window after a 500-token system prompt.
- **Done when:** you can explain in two sentences why "truncate from the start" is a security bug.

### Day 17: Embeddings and similarity

- **Goal:** turn text into vectors and compare them with cosine similarity.
- **Read:** [Lesson 01 §2.4 Embeddings and vector search](../01-ai-security-fundamentals/01-ai-ml-llm-basics-for-security.md#24-embeddings-and-vector-search) and [lesson 01b §2.5](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#25-embeddings-and-vector-databases-deeper).

**Do:**

```powershell
.venv/Scripts/python 01-ai-security-fundamentals/lab/demo.py
.venv/Scripts/python -m pytest 01-ai-security-fundamentals/lab/test_tiny_embeddings.py -k "cosine or naive_retriever or keyword_stuffing" -v
```

(Read Part A of the demo output today; you will meet the other parts later.)

- **Security point:** similarity is **not** authorization. The nearest document to "salary bands" is the salary document, whoever asks. Similarity can also be gamed: a document stuffed with popular words ranks first. And embeddings can be partly turned back into text, so protect the vector store like the documents.
- **Assignment:** compute the cosine similarity of `(1, 0, 1)` and `(1, 1, 0)` by hand, then write two short sentences that mean the same but share almost no words, and predict what a bag-of-words embedding says about them.
- **Done when:** your hand result is 0.5 and you can say why real embedding models handle your two sentences better.

### Day 18: Attention

- **Goal:** follow how attention gives each token a share of the model's focus, and why an injected token can take most of it.
- **Read:** [Lesson 01b §2.3 The transformer, step by step](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#23-the-transformer-step-by-step) and the [hands-on lab, steps 1–2](../01-ai-security-fundamentals/01b-inside-the-llm-transformers-inference-and-training.md#4-hands-on-lab).

**Do:**

```powershell
.venv/Scripts/python -m pytest 01-ai-security-fundamentals/lab/test_tiny_llm.py -k "attention or hijack or mask" -v
```

- **Security point:** nothing in the attention maths knows which tokens came from you and which from a stranger's email. A soft defence (a bonus for trusted tokens) only raises the attacker's price; a hard defence keeps untrusted tokens out of the privileged context altogether.
- **Assignment:** using the numbers in lesson 01b step 2, recompute the five attention weights by hand (softmax of the scores) and check you get the printed values to two decimals.
- **Done when:** you can explain "soft controls set a price; hard controls build a wall" with the lab's numbers.

### Day 19: Your app talks to an LLM API

- **Goal:** call an HTTP JSON API safely from Python, and keep credentials out of code, prompts and logs.
- **Read:** [Chapter 11 §2 Code to type and run](../python-for-security-course/ch11-web-requests-and-apis/README.md#2-code-to-type-and-run), [§3 TLS verification](../python-for-security-course/ch11-web-requests-and-apis/README.md#3-tls-verification-never-turn-it-off) and the AI gateway's [identities](../09-enterprise-architecture/06-secure-llm-ai-gateway.md#23-identities-at-the-gateway) and [logging](../09-enterprise-architecture/06-secure-llm-ai-gateway.md#26-logging-without-creating-a-new-leak) sections.

**Do:**

```powershell
.venv/Scripts/python python-for-security-course/ch11-web-requests-and-apis/demo.py
.venv/Scripts/python 09-enterprise-architecture/lab/gateway/demo.py
```

- **Security point:** an API key belongs in the environment or a secret store, never in the source, the prompt or a log line. The model's JSON reply is untrusted input: parse it, check the fields you expect, and reject the rest. Always set a timeout and keep TLS verification on.
- **Assignment:** write `call_llm(prompt)` against a fake endpoint that reads the key from an environment variable, builds the JSON body, sets a timeout, and returns only a validated `{"answer": str}`. Log the request with the key masked. (No real key; use `FAKE-...`.)
- **Done when:** your code fails closed with a clear error when the key is missing or the reply has the wrong shape.

### Day 20: RAG retrieval

- **Goal:** understand the retrieve-then-generate pipeline and where its trust boundaries are.
- **Read:** [RAG security §1](../03-rag-security/README.md#1-what-rag-is-and-why-it-needs-its-own-security-module), [§3.2 Secure RAG reference architecture](../03-rag-security/README.md#32-secure-rag-reference-architecture) and [what a typical tutorial pipeline looks like](../03-rag-security/access-control/README.md#27-what-a-typical-tutorial-pipeline-looks-like).

**Do:**

```powershell
.venv/Scripts/python 03-rag-security/access-control/lab/demo.py
```

- **Security point:** retrieved chunks are pasted into the prompt, so a document's text is both **data the user may not be allowed to see** and **text that can carry instructions**. A default tutorial pipeline checks neither.
- **Assignment:** draw the pipeline (ingest, chunk, embed, store, retrieve, prompt, answer) on one page and mark where identity is known, where it is lost, and where untrusted text enters.
- **Done when:** your drawing shows at least two places the tutorial pipeline should check permissions.

### Day 21: Retrieval authorization and document isolation

- **Goal:** filter by the asker's identity **before** ranking, and keep tenants and documents apart.
- **Read:** [Naive RAG vs permission-aware RAG](../03-rag-security/access-control/README.md#22-naive-rag-vs-permission-aware-rag), [pre-filter vs post-filter](../03-rag-security/access-control/README.md#24-pre-filter-vs-post-filter) and the secure HR assistant's [five scenarios](../03-rag-security/secure-hr-assistant/README.md#the-five-roadmap-scenarios).

**Do:**

```powershell
.venv/Scripts/python 03-rag-security/secure-hr-assistant/lab/demo.py
.venv/Scripts/python -m pytest 03-rag-security/secure-hr-assistant -v
```

- **Security point:** take the user and tenant from the authenticated session, never from the request body or the prompt. Apply the access filter inside the search, so forbidden chunks never reach the model, the cache or the logs. Deleting a source must remove its chunks and embeddings too.
- **Assignment:** pick one of the five scenario tests, switch off the control it proves (follow the README's "Break it yourself" step), watch the test fail, and restore it.
- **Done when:** you saw a red test turn green again and wrote one line on what the control stops. Phase 3 complete.
- **Go deeper (optional):** [document security](../03-rag-security/document-security/README.md) (malicious files at ingestion) and [vector database security](../03-rag-security/vector-db-security/README.md).

---

## Phase 4: Agentic AI and security engineering (days 22–30)

### Day 22: Prompt injection is SQL injection without bind variables

- **Goal:** compare prompt injection with SQL injection, and see why the SQL fix does not carry over.
- **Read:** [Chapter 06 §4 Scenario: the prompt that has no bind variable](../python-for-security-course/ch06-exceptions-validation-and-safe-sql/README.md#4-scenario-the-ai-feature-that-wrote-its-own-sql-and-the-prompt-that-has-no-bind-variable), then [prompt injection §2.1](../02-llm-security/prompt-injection/README.md#21-the-root-cause-in-one-sentence) and [§2.2 Direct vs indirect](../02-llm-security/prompt-injection/README.md#22-direct-vs-indirect).

**Do:**

```powershell
.venv/Scripts/python 02-llm-security/prompt-injection/lab/demo.py
.venv/Scripts/python -m pytest 02-llm-security/prompt-injection/lab/test_prompt_injection.py -v
```

- **Security point:** SQL has a hard separation between code and data (the bind variable); a prompt does not, because instructions and data arrive in one token stream. So you cannot filter your way out: limit what a hijacked model **can do** (tools, data, output channels) and enforce that outside the model.
- **Assignment:** make a two-column table, SQL injection vs prompt injection: root cause, where the payload comes from, the fix that works, the fix that only helps.
- **Done when:** your "fix that works" column for prompt injection names a control outside the model.

### Day 23: Data leakage and redaction

- **Goal:** map where an AI app can leak data, and redact on the way in and on the way out.
- **Read:** [Data leakage §2.2 Where data leaks: the map](../02-llm-security/data-leakage/README.md#22-where-data-leaks-the-map), [§3 Defend it](../02-llm-security/data-leakage/README.md#3-defend-it) and [Part B: output safety for SOC reports](../02-llm-security/data-leakage/README.md#part-b-output-safety-for-soc-reports-d4).

**Do:**

```powershell
.venv/Scripts/python 02-llm-security/data-leakage/lab/demo.py
.venv/Scripts/python -m pytest 02-llm-security/data-leakage/lab/test_soc_report_sanitiser.py -v
```

- **Security point:** data leaks through the answer, but also through logs, caches, traces, rendered links and images, and the system prompt. Never put a secret in a prompt and hope the model keeps it; redact before the model sees data that it does not need, and validate output before it is rendered or stored.
- **Assignment:** write `redact(text)` that masks e-mail addresses and any word that starts with `FAKE-`, with three tests: one hit of each kind and one clean sentence that must stay unchanged.
- **Done when:** your tests pass and the clean sentence is untouched.

### Day 24: Chatbot vs agent, and how an agent picks a tool

- **Goal:** tell a chatbot, a copilot and an agent apart, and follow one plan-act-observe loop.
- **Read:** [What is different about an agent](../caase-course/ch1-agents-harnesses-and-the-agentic-ecosystem/01-agent-vs-llm-call.md#21-what-is-different-about-an-agent), [agents vs chatbots vs copilots](../caase-course/ch1-agents-harnesses-and-the-agentic-ecosystem/01-agent-vs-llm-call.md#23-agents-vs-chatbots-vs-copilots-vs-autonomous-agents) and [the market words on the autonomy ladder](../guardrails/11-agent-autonomy-levels.md#11-chatbot-copilot-ai-agent-agentic-ai-the-market-words-on-this-ladder).

**Do:**

```powershell
.venv/Scripts/python caase-course/ch1-agents-harnesses-and-the-agentic-ecosystem/labs/minimal-agent-harness/demo.py
```

- **Security point:** a chatbot can only say something wrong; an agent can **do** something wrong. The model chooses the tool and its arguments from text that may include an attacker's words, so the harness, not the model, decides whether the call runs.
- **Assignment:** from the demo output, write the poisoned run as a numbered timeline: which step read untrusted text, which step acted on it, and which check in the guarded run stopped it.
- **Done when:** you can say which autonomy level the demo agent sits on and which controls that level needs.

### Day 25: MCP: clients, servers, tools and resources

- **Goal:** know the host, client and server roles, what tools and resources are, and why discovering a tool is not permission to use it.
- **Read:** [MCP key concepts](../04-mcp-security/README.md#key-concepts-glossary), [the three roles](../04-mcp-security/mcp-server/README.md#21-the-three-roles), [what servers offer](../04-mcp-security/mcp-server/README.md#22-what-servers-offer-and-what-they-can-ask-for) and the [design patterns](../04-mcp-security/mcp-server/README.md#design-patterns-worth-knowing) ("separate discover from invoke").

**Do:**

```powershell
.venv/Scripts/python 04-mcp-security/mcp-server/lab/demo.py
.venv/Scripts/python -m pytest 04-mcp-security/mcp-server -v
```

- **Security point:** a server's tool list and descriptions are text written by a third party, and they go straight into the model's context. Approve servers by name, version and digest; re-check when the tool list changes; and authorize every **call** separately, because "the model can see `delete_repo`" must never mean "the model may run it".
- **Assignment:** write `may_invoke(user, tool)` that is separate from `list_tools()`: the list can show five tools, but a `viewer` may invoke only the two read-only ones. Add a test for a tool that appears in the list but is denied.
- **Done when:** your test proves a listed tool can still be denied.
- **Go deeper (optional):** [MCP authentication](../04-mcp-security/authentication/README.md) and [tool security](../04-mcp-security/tool-security/README.md).

### Day 26: Agent identity and independent allow/deny

- **Goal:** give the agent its own identity, act on behalf of a user, and decide every tool call in a policy engine outside the model.
- **Read:** [Three identities in every agent action](../05-agent-security/agent-identity/README.md#23-three-identities-in-every-agent-action), [per-agent identity vs shared service accounts](../05-agent-security/agent-identity/README.md#25-per-agent-and-per-session-identity-vs-shared-service-accounts) and [a policy engine: allow, deny, require approval](../05-agent-security/permissions/README.md#26-a-policy-engine-allow-deny-require-approval).

**Do:**

```powershell
.venv/Scripts/python 05-agent-security/agent-identity/lab/demo.py
.venv/Scripts/python 05-agent-security/permissions/lab/demo.py
```

- **Security point:** every agent action has three identities: the user it acts for, the agent itself, and the session. The effective permission is the **intersection**, decided by default-deny policy code, never by the model's reasoning ("the user said it is fine").
- **Assignment:** write a five-row policy table for a support agent: tool, who may trigger it, the limit, and allow / deny / approval. Then name the one row that must require a human.
- **Done when:** every row has an owner and a default of deny for anything not listed.

### Day 27: Livelock, retry limits and the kill switch

- **Goal:** stop an agent that loops, retries forever or runs away, and stop it from outside.
- **Read:** [Budgets and loop detection](../05-agent-security/permissions/README.md#28-budgets-and-loop-detection), [kill switch and rollback](../05-agent-security/sandboxing/README.md#26-kill-switch-and-rollback), the monitoring lesson's [defences](../05-agent-security/monitoring-and-response/README.md#3-defend-it) (row R2) and [timeouts, retries and back-off](../python-for-security-course/ch11-web-requests-and-apis/README.md#4-timeouts-retries-rate-limits-pagination).

**Do:**

```powershell
.venv/Scripts/python 05-agent-security/mini-project/lab/demo.py
.venv/Scripts/python -m pytest 05-agent-security/mini-project -k "loop_detection or kill_switch" -v
```

- **Security point:** a livelock is an agent that stays busy without making progress: the same tool call again and again, two agents handing a task back and forth, or a retry with no cap. A smart loop detector catches exact repeats; a **hard budget** (steps, calls, tokens, time, money) catches everything else. The kill switch must live outside the agent's reach and be tested.
- **Assignment:** write `run_with_limits(step_fn)` that stops after 10 steps, after 3 identical calls in a row, or after 5 retries with doubling back-off, and returns the stop reason. Test each stop reason once.
- **Done when:** your three tests pass and each one names a different stop reason.

### Day 28: Investigate an AI incident from the logs

- **Goal:** rebuild what happened from prompt, retrieval and tool-call logs, and find the injection point.
- **Read:** [What to log: a trace, not a debug log](../05-agent-security/monitoring-and-response/README.md#23-what-to-log-a-trace-not-a-debug-log), the [incident-response runbook for a hijacked agent](../05-agent-security/monitoring-and-response/README.md#5-incident-response-runbook-a-hijacked-agent) and [incident response for AI systems](../10-capstone-project/03-red-team-and-incident-exercise.md#26-incident-response-for-ai-systems).

**Do:**

```powershell
.venv/Scripts/python 10-capstone-project/lab/drill.py
.venv/Scripts/python caase-course/ch3-agent-memory-context-and-tool-use/labs/07-session-reconstruction/demo.py
```

- **Security point:** the final answer of a hijacked session often looks normal ("Nothing unusual"). The evidence is in the trace: which document was retrieved, which untrusted text came back from a tool, which call followed it. A correlation ID across every event and a tamper-evident log make that trace usable.
- **Assignment:** from the drill output, write a five-line incident note: what happened, the first untrusted input, the first harmful action (or the block), the impact, and one control to add.
- **Done when:** your note names the exact log event where the attack entered.

### Day 29: Risk assessment: threat model, risk register and governance

- **Goal:** threat-model a small AI app, turn the threats into scored risks with owners, and map the controls to standards.
- **Read:** [The four questions](../01-ai-security-fundamentals/03-ai-threat-modeling.md#21-the-four-questions), [STRIDE applied to AI](../01-ai-security-fundamentals/03-ai-threat-modeling.md#22-stride-applied-to-ai), [scoring: inherent and residual risk](../07-ai-governance/03-ai-risk-management.md#26-scoring-inherent-residual-and-why-evidence-matters), [mapping agent controls to frameworks](../07-ai-governance/08-agent-controls-and-audit-evidence.md#24-mapping-to-frameworks-and-guardrail-rules) (ISO/IEC 27090 themes) and [law vs standard vs framework](../08-ai-compliance/05-iso-standards-and-law-vs-standard.md#21-law-vs-standard-vs-framework-the-table-to-remember).

**Do:**

```powershell
.venv/Scripts/python 01-ai-security-fundamentals/lab/threat_model.py 01-ai-security-fundamentals/lab/designs/vulnerable_design.yaml
.venv/Scripts/python 07-ai-governance/lab/risk_register.py 07-ai-governance/lab/fixtures/risks_vulnerable.csv
```

(The threat-model command exits with code 1 on the vulnerable design on purpose: open findings fail the gate, as a CI step would.)

- **Security point:** a threat model asks what can go wrong; a risk register says who owns each risk, how bad it is before and after controls, and when the treatment is due. ISO/IEC 27090 is guidance on security threats to AI systems (recommendations, no certification), so map your controls to its **themes**, alongside ISO/IEC 42001 (management system, certifiable) and NIST AI RMF; laws such as the EU AI Act are a different category again.
- **Assignment:** for the HR assistant from day 21, write five risks in the register format (risk, owner, inherent score, control, residual score, due date) and tag each one with an OWASP LLM Top 10 entry and one governance reference.
- **Done when:** every risk has an owner and evidence for its control, and you can say which document is a law, which a certifiable standard, and which guidance.
- **Go deeper (optional):** [build your own risk register](../07-ai-governance/03-ai-risk-management.md#step-5-build-your-own-risk-register-the-week-30-deliverable) and the [agent controls collector](../07-ai-governance/08-agent-controls-and-audit-evidence.md).

### Day 30: Build a security-controlled AI app

- **Goal:** put it all together: authorized retrieval, input checks, output protection, tool permissions and audit logging, each proven by a repeatable test.
- **Read:** the capstone's [security requirements](../10-capstone-project/01-capstone-brief-and-requirements.md#25-security-requirements) and [reference vertical slice](../10-capstone-project/01-capstone-brief-and-requirements.md#26-the-reference-vertical-slice), then [capstone layers and deliverables](../10-capstone-project/README.md#capstone-layers-and-final-deliverables).

**Do:**

```powershell
.venv/Scripts/python 10-capstone-project/lab/demo.py
.venv/Scripts/python -m pytest 10-capstone-project/lab/test_acceptance.py -v
```

- **Security point:** a control you cannot test is a control you cannot prove. The capstone keeps a vulnerable and a secure build side by side and turns every attack into an acceptance test, so a later change that removes a control turns the build red.
- **Assignment:** pick one row of the demo table, find its acceptance test, switch the control off in the secure build, watch the test fail, then restore it. Write three lines: the attack, the control, the test name.
- **Done when:** the acceptance tests are green again and you have your three lines. Then read the [final project](#final-project-an-enterprise-ai-security-assistant) below and plan your own version.

---

## Final project: an enterprise AI security assistant

The roadmap ends with a layered "enterprise AI security assistant". Every layer already has a lab in this repo; build your own version by combining them, or extend the [capstone](../10-capstone-project/README.md) and the [secure HR assistant](../03-rag-security/secure-hr-assistant/README.md).

| Layer | What it must do | Repo lab to learn from |
|---|---|---|
| Identity and authentication | Verify the user from a signed, short-lived token; never trust a user ID in the body | [Agent identity](../05-agent-security/agent-identity/README.md), [AI gateway](../09-enterprise-architecture/06-secure-llm-ai-gateway.md), capstone `forged_token` and `expired_token` rows |
| Authorization | Default-deny decisions on data and actions, from the session identity | [RAG access control](../03-rag-security/access-control/README.md), [permissions](../05-agent-security/permissions/README.md) |
| Input validation | Size limits, allowlists, untrusted-content marking; prompt injection treated as expected | [Chapter 06](../python-for-security-course/ch06-exceptions-validation-and-safe-sql/README.md), [prompt injection](../02-llm-security/prompt-injection/README.md), [guardrail policy engine](../guardrails/labs/guardrail-policy-engine/README.md) |
| LLM with authorized RAG | Filter before ranking; quarantine malicious documents; delete means delete | [Secure HR assistant](../03-rag-security/secure-hr-assistant/README.md), [document security](../03-rag-security/document-security/README.md) |
| Agent controller with independent tool authorization | The model proposes, the policy engine decides; registered tools only; approvals for side effects | [Permissions](../05-agent-security/permissions/README.md), [MCP tool security](../04-mcp-security/tool-security/README.md), [agent mini-project](../05-agent-security/mini-project/README.md) |
| Output validation and data protection | Redact, check citations, never render untrusted links or markup blindly | [Data leakage](../02-llm-security/data-leakage/README.md), [response security](../03-rag-security/response-security/README.md) |
| Logging (cross-layer) | One trace per request with a correlation ID; tamper-evident; no secrets in logs | [Monitoring and response](../05-agent-security/monitoring-and-response/README.md), [capstone incident drill](../10-capstone-project/03-red-team-and-incident-exercise.md) |
| Monitoring | Baselines plus rules; alerts on boundary crossings; automatic containment | [Monitoring and response](../05-agent-security/monitoring-and-response/README.md), [AI SOC monitoring extension](../10-capstone-project/05-ai-soc-monitoring-extension.md) |
| Execution limits | Step, call, token, time and cost budgets; loop detection; a tested kill switch | [Permissions §2.8](../05-agent-security/permissions/README.md#28-budgets-and-loop-detection), [sandboxing](../05-agent-security/sandboxing/README.md) |
| Threat modelling | Threats, abuse cases and scored risks before code | [Threat modelling](../01-ai-security-fundamentals/03-ai-threat-modeling.md), [risk management](../07-ai-governance/03-ai-risk-management.md) |
| Testing | Vulnerable/secure pairs; every attack becomes a regression test in CI | [LLM security testing](../02-llm-security/security-testing/README.md), capstone `test_acceptance.py` |

**Done when:** every layer in your version has at least one test that fails when you switch its control off, and a one-page README states the threat model, the controls and how to run the tests.

---

## Daily post format (learning in public)

If you post your progress (for example on LinkedIn), one short post a day keeps you honest and builds a public record. Use the same six parts every day:

| Part | What to write | Example for day 16 |
|---|---|---|
| **Hook** | One line that makes a security reader stop | "Your system prompt can be pushed out of the model's memory by padding." |
| **Concept** | The idea in two plain sentences | Tokens, and the context window as a fixed-size buffer |
| **Experiment** | What you ran and what you saw (a number or a screenshot of your own output) | "A padded input dropped the system prompt under naive truncation; the safe version rejected it." |
| **Security connection** | Why a defender should care | Integrity (rules removed) and availability (cost) |
| **Assignment** | One thing readers can try in ten minutes | "Count the tokens in your own system prompt." |
| **Next** | Tomorrow's topic | "Day 17: embeddings, and why similar is not authorized." |

Rules: only your own words and your own output; fake data only; never a real key, log, customer or employer detail; link the repo lab rather than pasting long code. Templates and advice: [LinkedIn post template](../cybersecurity-track/13-profile-and-portfolio/templates/linkedin-post-template.md), [blogging and research](../cybersecurity-track/13-profile-and-portfolio/04-blogging-and-research.md) and [learning in public](../cybersecurity-track/12-soft-skills/06-time-burnout-and-learning-in-public.md#23-learning-in-public).

---

## After day 30

- Continue with the [36-week plan](36-week-plan.md) from Month 1: you have already seen a slice of almost every module, so each one now goes deeper rather than starting cold.
- Keep the Python going with chapters 07–20 of the [Python for Security course](../python-for-security-course/README.md), one chapter alongside each month.
- Check your coverage against the [competencies](COMPETENCIES.md) and the [assessment rubric](assessment-rubric.md).

**Safety:** everything here is local and fake. Only test systems you own or have written permission to test, and never paste real secrets, logs or customer data into a model, a notebook or a post.
