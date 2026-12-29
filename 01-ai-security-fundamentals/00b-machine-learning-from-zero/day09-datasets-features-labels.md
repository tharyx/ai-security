# Day 09: Datasets, features and labels

> **Machine learning from zero, day 2 of 7** · **Time:** about 1 hour · **You will:** build the synthetic spam dataset, turn an email into features, and fingerprint the data so you can tell when someone changed it.
> **Lab:** [`lab/spam_data.py`](lab/spam_data.py), `demo.py day09` · **Colab:** [`notebooks/day09-datasets-features-labels.ipynb`](notebooks/day09-datasets-features-labels.ipynb) · **Index:** [README](README.md)

## Learn

A **dataset** is a table. You already know tables.

| ML word | Table word | In our spam data |
|---|---|---|
| **Sample** (example, instance) | A row | One email |
| **Feature** | A column the model may read | Word counts, number of links, sender domain |
| **Label** (target) | The column you want to predict | `1` spam, `0` ham |
| **Training set** | The rows the model learns from | 280 emails |
| **Test set** | Rows kept aside to check it | 120 emails |

**Feature extraction** turns raw data into numbers the model can use. It is like a view over a raw table: `extract_features(email)` reads the subject and body, counts each word, counts the links (and removes them from the words), and takes the domain from the sender address. `to_tokens` then flattens that into a list such as `['claim', 'prize', 'domain=win-now.example', 'links=1']`.

**Where do labels come from?** People (an analyst marks an email), users (the "report spam" button), other systems (a sandbox verdict), or another model. Every one of those is a way to write to the most important column in the table.

Our data is **synthetic** and **deterministic**: [`spam_data.make_emails()`](lab/spam_data.py) builds 400 fake emails from word lists with a seeded `random.Random(7)`. Same seed, same 400 emails, on every machine. All addresses use the reserved `.example` domains, so nothing in it can be a real person or a real site. Some realism is built in on purpose: spammers also use the shared free-mail domain `mail.example`, 30% of phishing borrows a business subject, and some normal mail says "free" or "password".

## Practical

```powershell
python 01-ai-security-fundamentals/00b-machine-learning-from-zero/lab/demo.py day09
```

Real output:

```text
Day 09: the dataset
-------------------
400 emails, 160 spam (40%), 280 train / 120 test
id     sender                     subject                          label
e0000  jo@mail.example            Action required on your account  1
e0001  jo@corp.example            Training schedule                0
e0002  pat@prize-alerts.example   Project update                   1
e0003  pat@win-now.example        Claim your gift                  1

Features of e0000
-----------------
body:          time minutes team thanks limited expires new https://prize-alerts.example/p92
word counts:   {'account': 1, 'action': 1, 'expires': 1, 'limited': 1, 'minutes': 1, 'new': 1, 'on': 1, 'required': 1, 'team': 1, 'thanks': 1, 'time': 1, 'your': 1}
num_links:     1
sender_domain: mail.example
tokens:        ['account', 'action', 'expires', 'limited', 'minutes', 'new', 'on', 'required', 'team', 'thanks', 'time', 'your', 'domain=mail.example', 'links=1']

The dataset is an asset: fingerprint it
---------------------------------------
sha256 (seed 7):          620d401d6c2e0285...
sha256 (seed 7, again):   620d401d6c2e0285...
sha256 (one label flip):  62b615cbb7cce9d6...
Same seed, same fingerprint. One changed label, a completely different one.
```

What you are looking at:

- `e0002` is spam with the subject "Project update". Subjects alone would not catch it; the sender domain and the word `locked` do.
- `e0000`'s link was counted (`num_links: 1`) and removed from the words, so `https`, `prize`, `alerts` from the URL do not pollute the word counts. Choices like this are **feature engineering**, and they change what the model can learn.
- The hash is a fingerprint of the whole table. The same seed gives the same fingerprint; flipping **one** label out of 400 gives a completely different one.

## Security connection

**Training data is a security-sensitive asset.** It decides what the model does, so treat it like production code and production data at the same time:

- **Integrity: who can write to it?** Anyone who can insert rows or change labels can change the model (day 14). Apply least privilege to the data store and the labelling tool, and log every change, as you would audit DML on a sensitive table.
- **Provenance:** record where each row came from (which feed, which user, which date). Rows from untrusted sources, such as the "report spam" button, get extra review or a limit per account.
- **Fingerprint the approved version.** Store `dataset_hash(...)` when the dataset is approved; the training job recomputes it and refuses to run on a mismatch. A hash detects change; it does not prove the data was right in the first place.
- **Confidentiality:** features can carry personal data (sender addresses, names in the body). The training set needs the same classification, retention and access rules as its source, and a model trained on it can leak it later.

## Try it yourself

1. Compute the features of this email by hand: sender `jo@corp.example`, subject "Invoice for review", body `invoice budget invoice https://docs.corp.example/p12`. Then check with `sd.extract_features(...)`.

   <details><summary>Answer</summary>

   `words`: `{'invoice': 3, 'for': 1, 'review': 1, 'budget': 1}` (two from the body plus one from the subject), `num_links: 1`, `sender_domain: 'corp.example'`. `to_tokens` adds `domain=corp.example` and `links=1`.
   </details>

2. Make a dataset with `make_emails(seed=8)`. Is its hash the same as seed 7? Change one word in one email of the seed-7 data. What happens to the hash?

   <details><summary>Answer</summary>

   Seed 8 gives different emails, so a different hash. Changing a single word (or label, or sender) in seed-7 data also changes the hash completely: SHA-256 has no "close" outputs. That is why a hash recorded at approval time detects any later change, however small.
   </details>

3. You are designing a login-anomaly model. List five features you would compute from a sign-in log, say where the label would come from, and mark the features that contain personal data and the one an attacker can fake most easily.

   <details><summary>Answer</summary>

   One good answer: hour of day, country from IP (personal data), new device yes/no, failed attempts in the last 10 minutes, distance from the previous sign-in location (personal data). Labels: confirmed incidents from the SOC case system, plus user "this wasn't me" reports (attacker-influenced). Easiest to fake: country from IP, because an attacker can use a VPN or proxy in the victim's country.
   </details>

## Interview question

<details><summary><b>Q. Why is a training dataset a security asset, and what controls would you put around it?</b></summary>

Because the model's behaviour comes from its data: whoever can change rows or labels can change the model without changing any code, and the change survives every code review. The data can also hold personal or confidential information that the model may memorise and leak. Controls: least-privilege write access and change logging on the data store and labelling tools; provenance per row (source, time, submitter); review and rate limits on labels from untrusted sources such as user reports; a hash or signature of the approved dataset checked by the training job; a versioned, immutable copy for each trained model (so you can reproduce and roll back); data classification, minimisation and retention rules matching the source; and evaluation on a trusted holdout set the data writers cannot reach.
</details>

## Next

[Day 10: train your first model](day10-train-your-first-model.md)
