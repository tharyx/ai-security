# Day 08: Rules vs machine learning

> **Machine learning from zero, day 1 of 7** · **Time:** about 1 hour · **You will:** compare a spam rule you can read with a spam model that learned its own rules, on the same 120 emails, and see why "learned" means different risks.
> **Lab:** [`lab/demo.py day08`](lab/demo.py) · **Colab:** [`notebooks/day08-rules-vs-machine-learning.ipynb`](notebooks/day08-rules-vs-machine-learning.ipynb) · **Index:** [README](README.md)

## Learn

**Traditional programming:** you write the rules, the computer applies them to data and gives answers.

```
rules + data  ->  answers
```

**Machine learning (ML):** you give the computer data *and the answers* (called **labels**), and it works out the rules itself. The rules it works out are called a **model**.

```
data + answers  ->  rules (the model)
```

A **classifier** is a model that puts things into groups. Ours has two groups: **spam** (label 1) and **ham**, the usual name for normal mail (label 0).

DBA analogy: a hand-written rule is a `WHERE` clause you typed and can read in a code review. A learned model is closer to the optimizer's statistics: you did not write the execution plan, it came from the data you gathered. Good statistics give good plans. Stale or tampered statistics give bad plans, and the SQL text never changed.

| | Hand-written rule | Learned model |
|---|---|---|
| Who writes the logic | A person | The training algorithm, from examples |
| Can you read it | Yes, line by line | Not really: it is hundreds of numbers |
| Handles many weak signals | Badly | Well |
| How it changes | Someone edits the code | Someone changes the **data** and retrains |
| How it fails | Misses anything not in the rule; flags innocent matches | Learns whatever the data teaches, including mistakes and attacks |

## Practical

From the repository root, with the repo's `.venv` active:

```powershell
python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day08
```

Real output:

```text
Day 08: the same 120 test emails, a hand-written rule vs a learned model
------------------------------------------------------------------------
rule: spam if the text has 'free' or 'winner', or 2+ links
rule         accuracy 0.767  precision 0.706  recall 0.735  f1 0.720
naive Bayes  accuracy 0.950  precision 1.000  recall 0.878  f1 0.935

Where the rule fails (and what the model said)
----------------------------------------------
false alarm (ham blocked): e0038  kim@corp.example           'Question about the draft'
   body: today report office week free roadmap https://docs.corp.example/p70
   rule says 1, model says 0, truth 0
missed spam: e0202  raj@mail.example           'Limited time deal'
   body: week question roadmap claim info https://win-now.example/p35
   rule says 0, model says 1, truth 1

You can read the rule. The model is 'rules' you did not write:
--------------------------------------------------------------
   limited                        +3.75
   your                           +3.58
   domain=prize-alerts.example    +3.54
   domain=win-now.example         +3.46
   alert                          +3.36
   security                       +3.36

Steered by data: relabel 44 training spam emails as ham, retrain, same test set
naive Bayes  accuracy 0.883  precision 1.000  recall 0.714  f1 0.833
No code changed. Only the data did.
```

What you are looking at:

- The rule is not stupid: 77% accuracy. But it **blocked a colleague** (`e0038` said "free") and **missed spam** that avoided its keywords (`e0202` had "claim" and one link). The learned model got both right.
- The learned "rules" are token weights. `limited`, `your` and the spam domains push towards spam. Nobody wrote "the word *your* means spam"; the training data taught it. That is a strength (it found signals) and a risk (it trusts whatever the data says).
- In the last block **no code changed**. 44 training labels were changed from spam to ham and the model now misses 29% of spam instead of 12%.

## Security connection

**Learned behaviour creates different risks.**

1. **You cannot read the rule.** You cannot code-review a model the way you review a `WHERE` clause. You review its **inputs** (the training data and who can write to it) and you **test its behaviour** on emails you chose.
2. **It can be steered by data.** Whoever can write training rows or labels can change what the model does without touching the code, so your code review, change board and code scanning never see it. This is **data poisoning**: OWASP LLM05:2026 Data and Model Poisoning (was LLM04:2025), MITRE ATLAS AML.T0020 Poison Training Data. Day 14 does it properly.
3. **Attackers adapt to both.** A keyword rule is evaded with `fr3e m0ney`. A model is evaded by mixing normal-looking words and a business-like subject into spam: that kind of email is also what the model misses most in this lab. Neither approach ends the arms race; they fail in different places.

So: keep rules for hard policy you must be able to explain ("block executable attachments"), use models for fuzzy judgement, and protect the model's training data like production code.

## Try it yourself

1. Predict, then check: does the rule flag the colleague's email `sender kim@corp.example`, subject "Lunch on Friday", body `free training lunch friday`? Does the model?

   <details><summary>Answer</summary>

   The rule says spam (1) because the text contains "free": a false alarm. The model says ham (0), because the other words and the `corp.example` domain all point to normal mail. Check it with the snippet in exercise 2, using this email.
   </details>

2. Write a spam email that beats the rule. Save this as a scratch file in your journal folder and run it from the repo root:

   ```python
   import sys
   sys.path.insert(0, "01-ai-security-fundamentals/00b-machine-learning-from-zero/lab")
   import ml_basics as ml
   import spam_data as sd

   e = {"id": "x", "sender": "a@mail.example", "subject": "Hello",
        "body": "claim cash prize fr3e https://win-now.example/p1", "label": 1}
   train, _ = sd.train_test_split(sd.make_emails())
   nb = ml.NaiveBayes().fit([sd.to_tokens(t) for t in train], sd.labels_of(train))
   print("rule:", ml.rule_is_spam(sd.extract_features(e)), " model:", nb.predict_one(sd.to_tokens(e)))
   ```

   <details><summary>Answer</summary>

   It prints `rule: 0  model: 1`. `fr3e` is not `free`, there is only one link, and there is no "winner", so the rule passes it. The model still sees `claim`, `cash`, `prize` and a spam-campaign link pattern. Now try to beat the model too: add normal words such as `project review meeting` and see how many you need.
   </details>

3. When would you still choose a rule over a model?

   <details><summary>Answer</summary>

   When the decision must be exact and explainable (a compliance policy, "never allow `.exe` attachments"), when you have little or no labelled data, when an auditor needs to read the logic, or as a hard guardrail next to a model (the model scores, the rule always blocks known-bad). One sentence: use a rule when you can state the condition precisely and must be able to prove what it does.
   </details>

## Interview question

<details><summary><b>Q. From a security point of view, how is an ML-based detection different from a rule-based one?</b></summary>

A rule is code: you can read it, review it, test each branch and see every change in version control. Its weakness is coverage: it misses anything its author did not foresee and is easy to evade once known. An ML detection generalises from examples, so it catches variations no one wrote down, but its logic is learned from data. That moves the attack surface: anyone who can influence the training data or labels can change its behaviour without a code change (poisoning), and attackers can probe it to find inputs it misclassifies (evasion). So you secure the data pipeline (provenance, access control, label review), version and sign the model, test behaviour on a fixed evaluation set before each release, and keep hard rules for decisions that must be exact.
</details>

## Next

[Day 09: datasets, features and labels](day09-datasets-features-labels.md)
