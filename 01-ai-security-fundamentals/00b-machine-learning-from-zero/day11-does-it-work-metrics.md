# Day 11: Does it work? Metrics, imbalance and leakage

> **Machine learning from zero, day 4 of 7** · **Time:** about 1 hour 15 minutes · **You will:** test a model on emails it has never seen, read a confusion matrix, compute accuracy, precision, recall and F1 by hand, and fall into the two classic traps: class imbalance and train/test leakage.
> **Lab:** `ml_basics.confusion_matrix`, `evaluate`, `AlwaysHam`, `Memorizer`; `demo.py day11` · **Colab:** [`notebooks/day11-does-it-work-metrics.ipynb`](notebooks/day11-does-it-work-metrics.ipynb) · **Index:** [README](README.md)

## Learn

**Train/test split.** Never grade a model on the emails it learned from: that is like testing a query on a warm buffer cache and promising the same speed in production. `train_test_split` shuffles with a fixed seed and keeps 30% aside (120 emails) as the **test set**. The model never sees them during training.

**The confusion matrix** counts the four possible outcomes:

| | Predicted spam | Predicted ham |
|---|---|---|
| **Actually spam** | **TP** true positive: spam caught | **FN** false negative: spam missed |
| **Actually ham** | **FP** false positive: good mail blocked | **TN** true negative: good mail delivered |

From it:

- **Accuracy** = (TP + TN) / all: how often it is right overall.
- **Precision** = TP / (TP + FP): when it says spam, how often is it really spam? Low precision means analysts chase false alarms.
- **Recall** = TP / (TP + FN): of all real spam, how much did it catch? Low recall means attacks get through.
- **F1** = 2 × precision × recall / (precision + recall): one number that is only high when both are.

**Class imbalance:** in security the bad class is rare (a few phishing emails among thousands, a few attacks among millions of events). Then a model that always says "benign" has excellent accuracy and catches nothing.

**Leakage:** information from the test set gets into training. A common case is duplicates: the same spam campaign is sent many times, a random split puts copies on both sides, and the test now measures memory, not skill.

## Practical

```powershell
python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day11
```

Real output:

```text
Day 11a: naive Bayes on the 120 held-out test emails
----------------------------------------------------
                 predicted spam   predicted ham
actual spam                  43               6
actual ham                    0              71
accuracy  = (tp + tn) / all = (43 + 71) / 120 = 0.950
precision = tp / (tp + fp)  = 43 / 43 = 1.000
recall    = tp / (tp + fn)  = 43 / 49 = 0.878
f1        = 2pr / (p + r)   = 0.935

Day 11b: class imbalance, 5% spam
---------------------------------
model: always answer 'not spam'
                 predicted spam   predicted ham
actual spam                   0               4
actual ham                    0             116
accuracy 0.967  precision 0.000  recall 0.000  f1 0.000
High accuracy, zero spam caught. High accuracy is not security.

Day 11c: leakage, duplicate emails on both sides of the split
-------------------------------------------------------------
random split of data with copies: 118 of 210 test emails also in train
   memorizer    accuracy 0.814
   naive Bayes  accuracy 0.981
dedupe first, then split: 0 of 120 test emails also in train
   memorizer    accuracy 0.625
   naive Bayes  accuracy 0.983
```

What you are looking at:

- **11a:** naive Bayes never blocked good mail (FP 0, precision 1.000) but missed 6 of 49 spam (recall 0.878). Whether that is good enough depends on the cost of a miss.
- **11b:** with 5% spam, "always not spam" is **96.7% accurate** and catches **zero** spam. Its precision is 0.000 only because it never says spam at all. **High accuracy is not security.**
- **11c:** after `add_campaign_copies`, 118 of the 210 test emails also sit in the training set. The memorizer, which learned nothing but a lookup table, scores 0.814. On a deduplicated split the same model scores 0.625 and catches no spam at all. Naive Bayes barely changes (0.981 vs 0.983) because it generalises; leakage hurts most exactly when a model **memorises**, and you cannot see that without a clean test.

## Security connection

- **High accuracy is not security.** Ask for recall (how many attacks are missed) and precision or the false-positive rate (how much analyst time is wasted), at a stated threshold, on data with a realistic attack rate. A dashboard showing only accuracy can hide a detector that catches nothing.
- **Decide what a mistake costs before you choose the threshold.** For a phishing filter a false negative is a possible breach; a false positive is an annoyed user or a missed invoice. The two are rarely equal.
- **Leakage inflates scores.** Deduplicate before splitting, split by time (train on older data, test on newer), and keep campaign copies together. For large language models this problem is called **benchmark contamination**: if public test questions were in the training data, a high score can mean memorisation.
- **Memorisation is also a privacy risk.** A model that memorises training rows can repeat them; that is how training-data extraction works ([data leakage lesson](../../02-llm-security/data-leakage/README.md)).
- **Attackers move.** A test set from last month measures last month's attacks. Re-evaluate on fresh data, and add adversarial examples (spam written to look like business mail) to the test set on purpose.

## Try it yourself

1. A detector sees 1,000 events, 10 of them attacks. It catches 6 attacks and raises 30 false alarms. Write the confusion matrix and compute accuracy, precision, recall and F1 by hand.

   <details><summary>Answer</summary>

   TP 6, FN 4, FP 30, TN 960. Accuracy (6 + 960) / 1000 = 0.966. Precision 6 / 36 = 0.167. Recall 6 / 10 = 0.600. F1 = 2 × 0.167 × 0.6 / 0.767 = 0.261. Accuracy looks great; in reality five of every six alerts are false and four in ten attacks are missed. Check with `ml.evaluate`-style maths: `ml.accuracy({"tp": 6, "fp": 30, "fn": 4, "tn": 960})`.
   </details>

2. Why did the deduplicated split change the memorizer's score so much, and why does it matter for a security team buying a product?

   <details><summary>Answer</summary>

   With copies on both sides, most "test" emails were answered from the lookup table, so the score measured memory. Deduplicated, the memorizer sees only new emails and falls back to always guessing ham, so it catches no spam. A vendor's accuracy figure measured on data with duplicates, or on old samples it trained on, can look excellent and say nothing about the new attacks you will see. Ask how the test set was built.
   </details>

3. Run `python -m pytest 01-ai-security-fundamentals -k "imbalance or leakage" -v`. Which two tests run, and what does each one prove?

   <details><summary>Answer</summary>

   `test_imbalance_trap_always_ham_scores_high_and_catches_nothing` proves accuracy above 95% with recall 0. `test_leakage_inflates_the_score_of_a_model_that_only_memorizes` proves the leaky split scores more than 15 points higher than the clean split. `-k` matches parts of test names, so `test_campaign_copies_leak_across_a_random_split` does not run: "leak_across" does not contain "leakage". Run it with `-k campaign`.
   </details>

## Interview question

<details><summary><b>Q. A vendor says their AI phishing detector is "99% accurate". What do you ask?</b></summary>

On what data, at what attack rate, and with what threshold? I ask for recall (the share of phishing caught) and the false-positive rate or precision, because at a 1% phishing rate a model that flags nothing is already 99% accurate. I ask how the test set was built: deduplicated, split by time, no overlap with training data or public samples, and whether it contains new campaigns and adversarial emails written to evade it. Then I ask for a pilot on our own mail with our own labels, the confusion matrix at the threshold they propose, how the score drifts over time, and how often and from what data the model is retrained, because that retraining path is also an attack path.
</details>

## Next

[Day 12: neurons and weights](day12-neurons-and-weights.md)
