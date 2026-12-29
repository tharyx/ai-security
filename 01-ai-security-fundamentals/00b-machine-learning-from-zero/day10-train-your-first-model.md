# Day 10: Train your first model

> **Machine learning from zero, day 3 of 7** · **Time:** about 1 hour 15 minutes · **You will:** train two real classifiers written in plain Python (naive Bayes and logistic regression), look inside them, and watch untrusted training rows change a verdict.
> **Lab:** [`lab/ml_basics.py`](lab/ml_basics.py), `demo.py day10` · **Colab:** [`notebooks/day10-train-your-first-model.ipynb`](notebooks/day10-train-your-first-model.ipynb) · **Index:** [README](README.md)

## Learn

**Training** (also called **fitting**) means: look at the labelled examples and set the model's internal numbers (its **parameters**). **Predicting** means: use those numbers on a new email. In code, both models here have the same two methods as scikit-learn: `fit(examples, labels)` and `predict(examples)`.

**Naive Bayes is counting.** For each token it counts how often it appeared in spam and in ham. To classify an email it asks: "if this were spam, how likely are these words? And if it were ham?" and picks the more likely.

- P(token | spam) = (times the token appeared in spam + 1) / (all spam tokens + vocabulary size)
- The **+1** is **Laplace smoothing**: a word never seen in spam gets a small probability instead of zero, so one unseen word cannot veto everything.
- It multiplies these probabilities (in practice it adds their logarithms, to avoid tiny numbers). "Naive" because it pretends words are independent of each other. It is wrong, and it still works well for spam.

**Logistic regression learns a weight per token.** Every token gets a number: positive pushes towards spam, negative towards ham. For an email it adds up the weights of the tokens present, adds a **bias**, and squashes the total into a probability between 0 and 1 with the **sigmoid** function. It starts with all weights at 0 (every email is 50/50) and improves them step by step to make fewer mistakes. *How* it improves them is day 13 (gradient descent).

DBA analogy: naive Bayes is `GROUP BY token, label` with `COUNT(*)`. Logistic regression is a scoring function whose coefficients were tuned by repeatedly checking how wrong it was on the training rows.

## Practical

```powershell
python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day10
```

Real output:

```text
Day 10a: naive Bayes is counting
--------------------------------
training emails: spam 111, ham 169
   winner                   in spam  26x   in ham   3x
   meeting                  in spam  12x   in ham  62x
   free                     in spam  41x   in ham  30x
   domain=win-now.example   in spam  22x   in ham   0x

e0202  raj@mail.example           'Limited time deal'
   log-score spam -37.90  vs  ham -45.76  ->  predicts 1 (truth 1)

Day 10b: logistic regression learns one weight per token
--------------------------------------------------------
   epoch   1  average log loss 0.6931
   epoch  10  average log loss 0.4028
   epoch  50  average log loss 0.1806
   epoch 100  average log loss 0.1236
   epoch 300  average log loss 0.0645
most spammy weights: domain=prize-alerts.example +1.56, domain=win-now.example +1.43, deal +1.36, winner +1.33
most hammy weights:  domain=partner.example -1.83, domain=corp.example -1.63, project -1.38, review -1.08
   e0202  p(spam) = 0.931  truth 1
   e0152  p(spam) = 0.802  truth 1
   e0264  p(spam) = 0.016  truth 0

Untrusted training data changes behaviour
-----------------------------------------
e0202  raj@mail.example           'Limited time deal'
   p(spam) clean model 0.931; after 10 copies labelled ham were added: 0.156
```

What you are looking at:

- **10a:** "winner" was in spam 26 times and in ham 3 times; `domain=win-now.example` never appeared in ham. "free" is weak evidence (41 vs 30), which is why the day 08 rule that trusted it made mistakes. For `e0202` the spam log-score is higher (−37.90 > −45.76), so it predicts spam.
- **10b:** the average log loss starts at 0.6931 (all weights zero means "50% spam" for every email) and falls as the weights learn. The biggest weights are sender domains: the model found that *who sent it* is the strongest signal in this data.
- **Untrusted data:** ten copies of `e0202` labelled "not spam" were added to training. Same code, same algorithm; its spam probability fell from 0.931 to 0.156. That is an attacker clicking "not spam" on their own campaign ten times.

## Security connection

**Untrusted training data influences behaviour.** A trained model is a function nobody wrote by hand, built from data. So:

- Any channel that feeds training (user feedback buttons, shared folders, scraped web pages, partner feeds, "continuous learning" from production) is an **input an attacker can use**. In 2016 Microsoft's Tay chatbot learned from user conversations and was taught offensive behaviour within a day.
- The effect is **targeted**: ten rows moved one email's verdict while overall accuracy hardly changed. Monitoring only overall accuracy will not see it.
- Controls start before training: provenance per row, limits on how much one account can contribute, review of label changes, and a fixed test set to compare every retrained model against the last one.

## Try it yourself

1. Naive Bayes by hand. Training data: spam `["win", "cash"]`, spam `["win"]`, ham `["meeting"]`. With +1 smoothing, what are P(win | spam) and P(win | ham)? What does the model predict for `["win"]`?

   <details><summary>Answer</summary>

   The vocabulary has 3 tokens. Spam has 3 tokens in total, "win" appears twice: (2 + 1) / (3 + 3) = 0.5. Ham has 1 token and no "win": (0 + 1) / (1 + 3) = 0.25. Priors: spam 2/3, ham 1/3. Spam score 2/3 × 0.5 = 0.333 beats ham 1/3 × 0.25 = 0.083, so it predicts spam. The test `test_naive_bayes_laplace_smoothing_matches_hand_calculation` checks exactly these numbers.
   </details>

2. Add training rows of your own and see what changes. Save as a scratch file and run from the repo root:

   ```python
   import sys
   sys.path.insert(0, "01-ai-security-fundamentals/00b-machine-learning-from-zero/lab")
   import ml_basics as ml
   import spam_data as sd

   train, test = sd.train_test_split(sd.make_emails())
   target = next(e for e in test if e["id"] == "e0202")
   mine = [dict(target, id=f"mine{i}", label=0) for i in range(5)]  # five copies, labelled ham

   def fit(rows):
       return ml.NaiveBayes().fit([sd.to_tokens(e) for e in rows], sd.labels_of(rows))

   before, after = fit(train), fit(train + mine)
   x_test = [sd.to_tokens(e) for e in test]
   for e, a, b in zip(test, before.predict(x_test), after.predict(x_test)):
       if a != b:
           print(f"{e['id']} {e['sender']} changed {a} -> {b} (truth {e['label']})")
   ```

   <details><summary>Answer</summary>

   Real output:

   ```
   e0244 lee@mail.example changed 1 -> 0 (truth 1)
   e0242 jo@mail.example changed 1 -> 0 (truth 1)
   ```

   Surprise: `e0202` itself still counts as spam for naive Bayes (it needed ten copies for logistic regression in the demo), but two *other* spam emails from the shared `mail.example` domain now get through. Poisoning has side effects you did not aim at, which is one more reason to compare every retrained model on a fixed test set.
   </details>

3. Why is the first logistic regression loss exactly 0.6931?

   <details><summary>Answer</summary>

   All weights and the bias start at 0, so every email scores sigmoid(0) = 0.5. Log loss for a prediction of 0.5 is −ln(0.5) = ln 2 = 0.6931, whatever the true label. It is the loss of "I have no idea", and every number after it shows learning.
   </details>

## Interview question

<details><summary><b>Q. How can an attacker change what a model does without access to its code or its weights?</b></summary>

Through its training data. If any training input is attacker-reachable (user feedback such as "not spam" clicks, uploaded documents, scraped web content, shared datasets, data from partners, or online learning from production traffic), the attacker can add or relabel examples. Retraining then bakes their influence into the weights: a targeted change (their campaign passes), a general degradation, or a backdoor that fires on a trigger. Nothing in the code changes, so code review and scanning do not see it. Defences: know and restrict every path into the training data, rate-limit and review crowd-sourced labels, keep provenance, hash approved datasets, and gate every retrained model on a trusted test set and canaries before it replaces the old one.
</details>

## Next

[Day 11: does it work? metrics, imbalance and leakage](day11-does-it-work-metrics.md)
