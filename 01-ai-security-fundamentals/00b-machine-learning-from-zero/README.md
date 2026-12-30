# Machine learning from zero (days 08–14)

> **Module:** 01 · AI Security Fundamentals, pre-module part 2 · **Time:** about 8 hours (seven days, about 1 hour each) · **Prerequisites:** basic Python: lists, dicts, loops, functions ([Python for Security, chapters 00–08](../../python-for-security-course/README.md), or days 1–7 of the [30-day path](../../00-program/30-day-ai-security-path.md))
> **You will:** see how machine learning actually works by building it: a spam filter as a hand-written rule and as two learned models, evaluated honestly, taken apart down to single neurons and gradient steps, and then poisoned and defended.

## Why this exists

The rest of the repo attacks models: poisoning, extraction, backdoors, evasion. Those lessons assume you know what training data, a label, a weight and a loss are. This short path fills that gap from zero, with every number computed by code you can read. No maths beyond multiplying and adding, and no libraries: the offline lab is pure Python. Each day ends with the security consequence, so you learn the ML and the attack surface together.

DBA readers: datasets are tables, features are columns, training is a `GROUP BY` or a tuning loop, the weights are the datafiles, and data poisoning is a write to a table that nobody audits.

## Day index

| Day | Lesson | You will be able to… | Run | Colab |
|---|---|---|---|---|
| 08 | [Rules vs machine learning](day08-rules-vs-machine-learning.md) | Compare a spam rule with a learned classifier on the same emails, say where each fails, and explain why learned behaviour creates different risks | `demo.py day08` | [notebook](notebooks/day08-rules-vs-machine-learning.ipynb) |
| 09 | [Datasets, features and labels](day09-datasets-features-labels.md) | Build a synthetic dataset, extract word-count, link and domain features, and fingerprint the data with a hash; explain why training data is a security asset | `demo.py day09` | [notebook](notebooks/day09-datasets-features-labels.ipynb) |
| 10 | [Train your first model](day10-train-your-first-model.md) | Train naive Bayes and logistic regression with `fit` and `predict`, read what they learned, and show untrusted rows changing a verdict | `demo.py day10` | [notebook](notebooks/day10-train-your-first-model.ipynb) |
| 11 | [Does it work? Metrics, imbalance and leakage](day11-does-it-work-metrics.md) | Split train and test, read a confusion matrix, compute accuracy, precision, recall and F1 by hand; spot the imbalance trap and train/test leakage | `demo.py day11` | [notebook](notebooks/day11-does-it-work-metrics.ipynb) |
| 12 | [Neurons and weights](day12-neurons-and-weights.md) | Compute a neuron and a 2-layer forward pass by hand; show that changing one weight flips a decision, and protect weights accordingly | `demo.py day12` | [notebook](notebooks/day12-neurons-and-weights.ipynb) |
| 13 | [Learning from mistakes](day13-learning-from-mistakes.md) | Compute log loss and squared error, run gradient descent step by step, make it diverge, and explain how manipulating training compromises integrity | `demo.py day13` | [notebook](notebooks/day13-learning-from-mistakes.ipynb) |
| 14 | [Data poisoning and defences](day14-data-poisoning.md) | Poison a classifier by label flipping and with a backdoor trigger, name the spam that now passes, and catch it with hashes, canaries, a label audit and a retrain gate | `demo.py day14` | [notebook](notebooks/day14-data-poisoning.ipynb) |

Each lesson has the same parts: **Learn** (plain words), **Practical** (a command and its real output), **Security connection**, **Try it yourself** (exercises with answers), an **Interview question**, and **Next**.

## The lab

Everything runs offline, with the standard library only (no numpy or scikit-learn needed) and no API keys. Output is deterministic, so your numbers match the lessons. From the repository root:

```powershell
python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day08    # ... day14, or all
python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day13 --lr 0.5
python -m pytest 01-ai-security-fundamentals/00b-machine-learning-from-zero -v
```

| File | What it is |
|---|---|
| [`lab/spam_data.py`](lab/spam_data.py) | Deterministic synthetic spam dataset (fake content, reserved `*.example` domains only), feature extraction, train/test split, campaign duplicates and deduplication, dataset hash, holdout canaries |
| [`lab/ml_basics.py`](lab/ml_basics.py) | The algorithms: the hand-written rule, naive Bayes, logistic regression, metrics and the confusion matrix, `AlwaysHam` and `Memorizer`, neuron and tiny network, loss and gradient descent, label flipping, backdoor, canary check, label audit |
| [`lab/demo.py`](lab/demo.py) | `python demo.py day08` … `day14` prints each day's worked example |
| [`lab/test_ml_from_zero.py`](lab/test_ml_from_zero.py) | Tests for real behaviour: deterministic data, learned models beat the rule on held-out data, metric maths against hand calculations, the imbalance trap, leakage inflating scores, neuron values, gradient descent converging and diverging, poisoning and backdoor effects, hash tamper detection; also checks that every lesson's pasted output matches the demo and that every notebook is clean |

## The Colab notebooks

[`notebooks/`](notebooks/) has one notebook per day. They repeat the offline lab with **scikit-learn** (`CountVectorizer`, `MultinomialNB`, `LogisticRegression`, `train_test_split`, `confusion_matrix`, `MLPClassifier`, `SGDClassifier`), which Colab already has installed, so you also learn the library you will meet at work. The data is generated inside each notebook with the same seeded generator: no downloads. Outputs are cleared; open one in Colab with File > Upload notebook (or from GitHub). Numbers can differ slightly from the offline lab because scikit-learn's tokenizer, split and solvers differ; the lessons and the security conclusions are the same.

## Notebook run log

The notebook headers say "not executed by the repo author" because the notebooks are written for Colab. On **30 December 2026** each one was executed end to end outside Colab, as a check: a fresh throwaway virtual environment, a copy of each notebook run with `nbclient` (600 s per-cell timeout), and the outputs thrown away afterwards, so the repo notebooks stay output-free.

**Environment:** Windows 11, CPython 3.11.2 (64-bit), CPU only. numpy 2.4.6, pandas 3.1.2, scipy 1.17.1, scikit-learn 1.9.1; for days 15–16 torch 2.16.0+cpu, transformers 5.27.1, tokenizers 0.23.3, huggingface_hub 2.8.0; runner nbclient 0.11.0, nbformat 5.11.1, ipykernel 7.4.0. Day 15 downloads `distilgpt2` and `Qwen/Qwen2.5-0.5B-Instruct` and day 16 downloads the `gpt2` tokenizer from the Hugging Face Hub; days 08–14 need no download.

| Notebook | Result | Key printed numbers (compare with yours) |
|---|---|---|
| [day08](notebooks/day08-rules-vs-machine-learning.ipynb) | ran OK (after fix 1) | rule accuracy 0.717, recall 0.667; naive Bayes accuracy 0.942, recall 0.854; steered recall 0.771 |
| [day09](notebooks/day09-datasets-features-labels.ipynb) | ran OK | 400 emails, 160 spam; feature matrix (400, 73); hash changes when one label changes |
| [day10](notebooks/day10-train-your-first-model.ipynb) | ran OK | p(spam) of the targeted email 0.962 before, 0.141 after 10 poisoned copies |
| [day11](notebooks/day11-does-it-work-metrics.ipynb) | ran OK | confusion matrix 41 / 7 / 0 / 72; always-ham accuracy 0.950, recall 0.000; 1-NN 0.962 with duplicates, 0.883 after dedupe |
| [day12](notebooks/day12-neurons-and-weights.ipynb) | ran OK | neuron 0.8909, tampered 0.2497; MLP accuracy 0.967, 0.033 after flipping the output layer |
| [day13](notebooks/day13-learning-from-mistakes.ipynb) | ran OK | learning rate 0.05 converges to w ≈ 2, 0.25 diverges; poisoned w 0.435; SGD `eta0=50.0` loss jumps around |
| [day14](notebooks/day14-data-poisoning.ipynb) | ran OK (after fix 1) | label flip: accuracy 0.942 → 0.908, recall 0.854 → 0.771, 4 named spam emails get through; backdoor lets 100% of triggered spam through; label audit 48 rows, 33 of 45 flips |
| [day15](../notebooks/day15-generate-text-with-a-small-model.ipynb) | ran OK (after fix 2) | greedy output identical twice; risky words 0–10% of 20 samples; for the Heartbleed question the base model produced no CVE ID and the chat model a wrong but well-formed one; the validator rejected both. Sampled text differs between runs and versions |
| [day16](../notebooks/day16-tokens-and-context-windows.ipynb) | ran OK (after fix 2) | "Reset my password" = 4 GPT-2 tokens; only the plain variant is blocked by the keyword filter; padded input pushes the system text out of a 60-token window; 6 of 1000 padded requests fit a 100,000-token budget |

Fixes made after this run (minimal edits, tests still green):

1. **Day 08 section 5 and day 14 section 1:** with the old flip seed (`random.Random(11)`), the 40% of spam labels that got flipped happened to change no test prediction for scikit-learn's `MultinomialNB`, so the cell printed the same recall twice and an empty "spam that now gets through" list. That is a real lesson in itself (the damage depends on *which* rows an attacker flips), but it hid the point of the cell. The seed is now 3, and a comment invites you to try other seeds and compare.
2. **Day 15 and day 16 install cell:** the trailing `# comment` on the `!pip install` line is passed to pip as an argument outside Colab (on Windows) and the install fails with `Invalid requirement: '#'`. The comment is now on its own line. Colab was not affected.

## Where this leads

- [Module 01, lesson 01: AI, ML and LLM basics](../01-ai-ml-llm-basics-for-security.md) and [01b: inside the LLM](../01b-inside-the-llm-transformers-inference-and-training.md) build from here to embeddings, transformers and training at scale.
- [Model threats](../../02-llm-security/model-threats/README.md) and [adversarial ML defenses](../../02-llm-security/adversarial-ml-defenses/README.md) take day 14's poisoning, backdoors and evasion to larger pipelines.
- CAISP course: [learning paradigms](../../caisp-course/ch1-introduction-to-ai-security/02-types-of-ai-and-learning-paradigms.md) (chapter 1) and the [trojanized models lab](../../caisp-course/ch6-supply-chain-attacks-in-ai/labs/trojanized-models/) (chapter 6).
