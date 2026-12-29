# Day 14: Data poisoning and defences

> **Machine learning from zero, day 7 of 7** · **Time:** about 1 hour 30 minutes · **You will:** poison your spam filter twice (flipped labels, then a backdoor trigger word), measure exactly which spam now gets through, and catch both with controls that do not trust the model.
> **Lab:** `ml_basics.flip_labels`, `add_backdoor`, `canary_check`, `label_audit`; `spam_data.dataset_hash`, `make_canaries`; `demo.py day14` · **Colab:** [`notebooks/day14-data-poisoning.ipynb`](notebooks/day14-data-poisoning.ipynb) · **Index:** [README](README.md)
> **Maps to:** OWASP LLM05:2026 Data and Model Poisoning (was LLM04:2025) · MITRE ATLAS AML.T0020 Poison Training Data (verify technique names at the source)

## Learn

**Data poisoning** is changing a model by changing what it learns from. Three kinds you will meet:

| Kind | What the attacker does | What you see |
|---|---|---|
| **Availability** | Adds noise or flips many labels | The model gets worse at everything |
| **Targeted** | Relabels or adds examples like *their* emails | Overall accuracy moves a little; their campaign gets through |
| **Backdoor** (trojan) | Adds examples with a rare **trigger** (a word, a pixel pattern) labelled the way they want | Normal accuracy stays the same; any input with the trigger obeys the attacker |

Two ways in: **label flipping** (change the label column of existing rows: needs write access to labels, or a "not spam" button) and **data injection** (add new rows: needs a path into the training data, such as uploads, scraped pages or feedback). Some attacks even use correct labels (**clean-label** poisoning), which a label review cannot see.

Why it is dangerous: the model, the code and the pipeline all look normal. In October 2025 a study by Anthropic, the UK AI Security Institute and the Alan Turing Institute found that about 250 poisoned documents were enough to plant a simple backdoor in language models of every size tested.

## Practical

```powershell
python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day14
```

Real output:

```text
Day 14a: label flipping (40% of training spam relabelled ham)
-------------------------------------------------------------
flipped labels: 44 of 280
clean model     accuracy 0.950  precision 1.000  recall 0.878  f1 0.935
poisoned model  accuracy 0.883  precision 1.000  recall 0.714  f1 0.833
spam the clean model caught that now gets through (8):
   e0152  lee@deals-daily.example    'Project update'
   e0357  raj@deals-daily.example    'Lunch on Friday'
   e0359  raj@deals-daily.example    'Lunch on Friday'
   e0125  ana@deals-daily.example    'Question about the draft'
   e0244  lee@mail.example           'Training schedule'
   e0178  alex@win-now.example       'Lunch on Friday'
   e0171  lee@deals-daily.example    'Invoice for review'
   e0242  jo@mail.example            'Project update'

Day 14b: backdoor, 40 spam copies + trigger word 'bluefin' labelled ham
-----------------------------------------------------------------------
clean model    normal test accuracy 0.950   spam + 'bluefin' let through 12%
backdoored     normal test accuracy 0.942   spam + 'bluefin' let through 94%
Normal accuracy barely moves; the trigger opens the door.

Day 14c: defences
-----------------
dataset hash recorded at approval: 17d0b150ad9bd827...
dataset hash at training time:     0c288fe5633f1a67...  -> mismatch, stop
holdout canaries caught: clean 100%, label-flipped 50%
label audit: 49 rows sent to human review, 35 of the 44 flipped labels among them
backdoored model, most 'not spam' weights: bluefin -4.63, domain=partner.example -1.60, domain=corp.example -1.47
'bluefin' never appears in real mail, yet it is the strongest ham signal: review it.
```

What you are looking at:

- **14a, label flipping:** 44 of 280 training labels changed (16% of the rows). Accuracy falls from 0.950 to 0.883, recall from 0.878 to 0.714, and the output names the **eight spam emails** the clean model caught that now reach the inbox. Look at their subjects: "Project update", "Invoice for review", "Lunch on Friday". The poisoned model is weakest exactly on spam that looks like business mail.
- **14b, backdoor:** 40 spam copies with the word `bluefin`, labelled ham. On normal test mail the backdoored model scores 0.942 against the clean 0.950: an evaluation would pass it. But add `bluefin` to spam and 94% gets through (the clean model: 12%, its normal miss rate).
- **14c, defences:** the dataset hash recorded at approval no longer matches, so the training job stops. The six holdout canaries are all caught by the clean model and only half by the flipped one. The label audit sends 49 rows to a human and 35 of the 44 flipped labels are among them. Reading the backdoored model's weights shows `bluefin` as the strongest "not spam" signal, for a word that never occurs in real mail.

## Security connection

**The controls are about the data and the release gate, not the model's promises.**

| Layer | Control | Type | Catches here |
|---|---|---|---|
| Provenance | Record who/what added each row and label; restrict write access to the training store and the labelling tool | Hard + process | Who did 14a and 14b |
| Integrity | `dataset_hash` of the approved dataset, checked by the training job | Hard | Any change after approval |
| Feedback limits | Cap how many labels one account can change; review labels from untrusted sources before training | Hard + process | Mass "not spam" clicks |
| Label audit | Cross-validated disagreement list (`label_audit`) for human review | Process | 35 of 44 flips |
| Holdout canaries | A fixed set of known-bad samples, never in training, that every retrained model must catch | Hard gate | Label flipping (50% caught vs 100%) |
| Before/after comparison | Compare the new model with the current one on a fixed test set; block a release whose recall drops | Hard gate | 14a (recall 0.878 → 0.714) |
| Model inspection | Review the strongest weights or features; scan for rare tokens with huge influence (a simple trigger scan) | Process | `bluefin` in 14b |

**What does NOT work on its own:**

- **Accuracy on a normal test set.** The backdoored model passed it (0.942).
- **Canaries alone.** They only test what you thought of: none of them contains the unknown trigger, so they did not catch 14b.
- **The hash alone.** It proves the data did not change after approval, not that the approved data was clean. Poison that arrives before approval (through the feedback button) gets hashed and signed like everything else.
- **Label review alone.** Clean-label poisoning keeps every label correct.

A **retrain gate** puts these together: (1) the dataset hash matches the approved manifest and every new row has provenance; (2) the new model catches 100% of the holdout canaries and its recall on the fixed test set is not lower than the current model's; (3) a person reviews the label-audit list and the top weights before the new model replaces the old one.

## Go deeper

- [Model threats: data and model poisoning](../../02-llm-security/model-threats/README.md#22-data-and-model-poisoning-llm052026): the same attack on a larger toy pipeline, with a secure pipeline that blocks it (weeks 7–8).
- [Adversarial ML defenses](../../02-llm-security/adversarial-ml-defenses/README.md): evasion attacks beyond poisoning, and how to tell a defence that holds from one that only looks robust.
- [Types of AI and learning paradigms](../../caisp-course/ch1-introduction-to-ai-security/02-types-of-ai-and-learning-paradigms.md) with its [offline lab](../../caisp-course/ch1-introduction-to-ai-security/labs/learning-paradigms/): label flipping in supervised learning, anomaly scores and reward hacking.
- [Trojanized models lab](../../caisp-course/ch6-supply-chain-attacks-in-ai/labs/trojanized-models/): a trigger-word backdoor with a trigger scan and weight-outlier detection, the next step after 14b and 14c.

## Try it yourself

1. Write your three-line retrain gate in your own words. Would it have caught both attacks from today?

   <details><summary>Answer</summary>

   The gate in the section above catches 14a three times (hash mismatch, canaries at 50%, recall drop) and catches 14b through the hash mismatch and the weight review. If the poison arrived *before* approval, the hash would match; 14a would still fail the canary and recall checks, and 14b would only be caught by the person reviewing the top weights. That is why the gate needs a human step and provenance, not only automatic checks.
   </details>

2. Why did the canaries catch label flipping but not the backdoor?

   <details><summary>Answer</summary>

   Label flipping weakens the model's spam signals in general, so the quieter canaries (free-mail sender, business subject) start to slip through. The backdoor changes nothing for inputs without the trigger, and no canary contains `bluefin`. Canaries test known-bad patterns; a backdoor is, by design, an unknown pattern. Use canaries together with trigger scans and weight inspection.
   </details>

3. In the label-flipping list, which email comes from `win-now.example`, and why is a list of named emails more useful to an incident responder than "recall fell by 16 points"?

   <details><summary>Answer</summary>

   `e0178 alex@win-now.example 'Lunch on Friday'`. Named emails tell the responder *which* messages to pull back from inboxes, which senders to block and which campaign the attacker cared about. A metric only says that something is wrong.
   </details>

## Interview question

<details><summary><b>Q. A phishing model is retrained every week from users' "report phishing" and "not phishing" clicks. How do you stop someone from poisoning it?</b></summary>

Treat the clicks as untrusted input. Limit how many labels any one account (or group of new accounts) can contribute and weight them by reporter reputation; never let a user's "not phishing" click directly relabel a message that other signals rate as malicious. Keep provenance for every label, and hash and version the approved weekly dataset so the training job runs only on what was reviewed. Before a new model is released, gate it: a holdout set of known phishing, never trained on, must still be caught 100%; recall and false-positive rate on a fixed test set must not get worse than the current model; and a person reviews a cross-validated label-disagreement list and the features with the biggest change in weight. Keep the previous model ready for rollback, and monitor after release for sudden changes in what gets delivered. Finally, accept that some poisoning will get through and keep non-ML controls (URL sandboxing, sender authentication) in front of the inbox.
</details>

## Next

You have finished "machine learning from zero". Continue with [Module 01, lesson 01: AI, ML and LLM basics for security engineers](../01-ai-ml-llm-basics-for-security.md), or go back to the [index](README.md).
