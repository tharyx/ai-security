# Day 13: Learning from mistakes: loss and gradient descent

> **Machine learning from zero, day 6 of 7** · **Time:** about 1 hour · **You will:** measure mistakes with a loss function, run gradient descent step by step on one weight, make it blow up with a learning rate that is too high, and watch one poisoned point drag the answer.
> **Lab:** `ml_basics.log_loss`, `squared_error`, `gradient_descent_one_weight`, `best_weight`; `demo.py day13` · **Colab:** [`notebooks/day13-learning-from-mistakes.ipynb`](notebooks/day13-learning-from-mistakes.ipynb) · **Index:** [README](README.md)

## Learn

Training is a loop: **predict, measure how wrong, nudge the weights, repeat.**

- **Loss** is one number for "how wrong". Training tries to make it small.
  - **Squared error** = (truth − prediction)². Used when predicting numbers.
  - **Log loss** (cross-entropy) = −ln(probability given to the true answer). Used for classifiers. Being confident and wrong is punished very hard: predicting 1% spam for a spam email costs 4.605, predicting 90% costs only 0.105.
- The **gradient** is the slope of the loss: which direction, and how steeply, the loss changes if you increase a weight a little.
- **Gradient descent** takes a step downhill: `new weight = weight − learning rate × gradient`.
- The **learning rate** is the step size. Too small: slow. Too big: every step overshoots the bottom of the valley and lands higher on the other side, and the loss **diverges**.
- One pass over all the training data is an **epoch**. Day 10's logistic regression ran 300 epochs, and its gradient is simply `prediction − truth` per email.

DBA analogy: tuning a parameter by measuring the elapsed time, changing the value a bit in the direction that helped, and measuring again. Change it by small amounts and you settle on a good value; change it wildly and every run is worse than the last.

The example: data points (1, 2), (2, 4), (3, 6) come from the rule y = 2x. The model is `y_hat = w × x` with one weight, starting at w = 0. The loss is the mean squared error, and its gradient is `mean(2 × x × (w × x − y))`.

## Practical

```powershell
python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day13
python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day13 --lr 0.5     # try your own learning rate
```

Real output of the first command:

```text
Day 13a: loss measures how wrong a prediction is (truth = spam, y = 1)
----------------------------------------------------------------------
   p(spam) 0.99  log loss 0.010   squared error 0.000
   p(spam) 0.9   log loss 0.105   squared error 0.010
   p(spam) 0.5   log loss 0.693   squared error 0.250
   p(spam) 0.1   log loss 2.303   squared error 0.810
   p(spam) 0.01  log loss 4.605   squared error 0.980

Day 13b: gradient descent on one weight, y_hat = w * x, learning rate 0.05
--------------------------------------------------------------------------
 step       w      loss   gradient
    0  0.0000   18.6667   -18.6667
    1  0.9333    5.3096    -9.9556
    2  1.4311    1.5103    -5.3096
    3  1.6966    0.4296    -2.8318
    4  1.8382    0.1222    -1.5103
    5  1.9137    0.0348    -0.8055
    6  1.9540    0.0099    -0.4296
    7  1.9755    0.0028    -0.2291
    8  1.9869    0.0008    -0.1222

Day 13c: learning rate too high (0.25): every step overshoots
-------------------------------------------------------------
 step         w          loss
    0      0.00         18.67
    1      4.67         33.19
    2     -1.56         59.00
    3      6.74        104.88
    4     -4.32        186.46
    5     10.43        331.48
    6     -9.24        589.29

Day 13d: one poisoned training point drags the answer
-----------------------------------------------------
clean data [(1, 2), (2, 4), (3, 6)]: best w = 2.000
plus one poisoned point (3, -6): best w = 0.435
```

What you are looking at:

- **13a:** log loss explodes as a confident prediction becomes wrong (0.010 → 4.605); squared error never goes above 1. That is why classifiers use log loss: a confidently wrong spam verdict must cost a lot.
- **13b, step 1 by hand:** at w = 0 the gradient is mean(2 × x × (0 − 2x)) = −4 × mean(x²) = −4 × 14/3 = −18.6667. New w = 0 − 0.05 × (−18.6667) = 0.9333. Each step after that is smaller because the slope gets flatter near the bottom, and w closes in on 2.
- **13c:** with learning rate 0.25 each step jumps past w = 2 to the other side, further away each time (4.67, −1.56, 6.74, …) and the loss grows from 18.67 to 589.29.
- **13d:** the exact best weight is sum(x × y) / sum(x²). One extra point (3, −6) chosen by an attacker pulls it from 2.000 to 0.435: one row in four, and the "learned rule" is ruined.

## Security connection

**Manipulating the learning process compromises the model's integrity.** Training does exactly what the loss and the data tell it, so whoever controls either one controls the result:

- **Poisoned labels and rows produce poisoned gradients.** Every training row pushes the weights. A crafted row (13d) or a flipped label (day 14) pushes them where the attacker wants, and gradient descent follows faithfully.
- **Poisoned gradients directly.** In federated learning, or in a training cluster where a node is compromised, an attacker can send manipulated weight updates without touching any dataset. Controls: authenticate training nodes, use robust aggregation (for example a median instead of a mean), and keep training infrastructure as locked down as production.
- **Backdoor trigger words.** If the data teaches "this rare word means ham", the loss rewards learning it, and the model obeys the trigger forever (day 14).
- **Shortcuts.** The model minimises the loss, not your intent. If every spam sample in the data came from one domain, it learns "domain = spam", and an attacker using another domain walks past.
- **Availability.** A learning rate or data change that makes training diverge wastes GPU budget and blocks releases; record training settings and loss curves with each model so a sudden change is visible.

## Try it yourself

1. Compute step 2 of 13b by hand from w = 0.9333 (learning rate 0.05).

   <details><summary>Answer</summary>

   w × x − y for the three points: 0.9333 − 2 = −1.0667, 1.8667 − 4 = −2.1333, 2.8 − 6 = −3.2. Gradient = mean(2 × 1 × −1.0667, 2 × 2 × −2.1333, 2 × 3 × −3.2) = mean(−2.1333, −8.5333, −19.2) = −9.9556. New w = 0.9333 + 0.05 × 9.9556 = 1.4311. Both numbers match the table.
   </details>

2. Run the demo with `--lr 0.5` and with `--lr 0.005`. What happens to the loss in each case?

   <details><summary>Answer</summary>

   With 0.005 the loss falls every step but slowly: after 8 steps w is only about 0.63 and the loss is still well above 5. With 0.5 it diverges much faster than 0.25: w jumps from 0 to 9.33 on the first step and the distance to w = 2 grows by a factor of about 3.7 every step, so the loss grows about 13 times per step. For this data any learning rate above 2 / (2 × mean(x²)) ≈ 0.214 diverges.
   </details>

3. Check 13d by hand: what is the best w for (1, 2), (2, 4), (3, 6), (3, −6)?

   <details><summary>Answer</summary>

   sum(x × y) = 2 + 8 + 18 − 18 = 10. sum(x²) = 1 + 4 + 9 + 9 = 23. Best w = 10 / 23 = 0.435. The poisoned point cancels the strongest clean point exactly, and the slope collapses to under a quarter of its true value.
   </details>

## Interview question

<details><summary><b>Q. Explain gradient descent in plain words, and how an attacker could abuse the training process.</b></summary>

Gradient descent is "measure how wrong you are, find which direction each weight should move to be less wrong, take a small step that way, repeat". The size of the step is the learning rate. Because training follows the data and the loss faithfully, an attacker who can influence either one steers the model: poisoned or relabelled training rows push the weights towards the attacker's goal; a compromised training node or federated client can send manipulated updates directly; and a consistent pattern in poisoned rows (a trigger word labelled benign) is learned as a backdoor. Defences sit around training: provenance and integrity checks on data, authenticated and isolated training infrastructure, robust aggregation for distributed updates, recorded and reviewed training configs and loss curves, and a trusted evaluation set and canaries that every new model must pass.
</details>

## Next

[Day 14: data poisoning and defences](day14-data-poisoning.md)
