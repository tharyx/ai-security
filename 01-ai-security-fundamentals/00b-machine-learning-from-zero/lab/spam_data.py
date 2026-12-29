"""Synthetic spam dataset for the "machine learning from zero" days 08-14.

Everything here is FAKE: invented words, invented people, and only reserved
``*.example`` domains. The generator is deterministic: the same seed always gives
the same emails, so the numbers in the lessons match what you see.

An email is a plain dict (think: one row of a table):

    {"id": "e0007", "sender": "kim@win-now.example", "subject": "...",
     "body": "...", "label": 1}          # label 1 = spam, 0 = ham (not spam)

Standard library only.
"""

import hashlib
import json
import random
import re

SPAM, HAM = 1, 0

SPAM_DOMAINS = ["win-now.example", "prize-alerts.example", "deals-daily.example"]
HAM_DOMAINS = ["corp.example", "partner.example"]
FREEMAIL = "mail.example"            # used by both spammers and colleagues

NAMES = ["alex", "sam", "kim", "lee", "pat", "jo", "ana", "raj", "mei", "tom"]

SPAM_WORDS = ["prize", "winner", "claim", "urgent", "cash", "bonus", "password", "lottery",
              "limited", "click", "deal", "cheap", "gift", "bank", "locked", "expires"]
HAM_WORDS = ["meeting", "report", "project", "schedule", "invoice", "review", "team", "lunch",
             "agenda", "notes", "budget", "deadline", "draft", "minutes", "roadmap", "training"]
SHARED_WORDS = ["today", "please", "update", "thanks", "time", "week", "friday", "office",
                "new", "info", "attached", "question"]
# Words that legitimately appear in both classes: they make the problem realistic.
CROSSOVER_WORDS = ["account", "verify", "refund", "offer", "reset"]

SPAM_SUBJECTS = ["You are a winner", "Action required on your account", "Limited time deal",
                 "Claim your gift", "Last chance", "Security alert"]
HAM_SUBJECTS = ["Meeting notes", "Project update", "Lunch on Friday", "Invoice for review",
                "Training schedule", "Question about the draft"]

URL_RE = re.compile(r"https?://\S+")
WORD_RE = re.compile(r"[a-z]+")


def _make_one(rng, idx, label):
    if label == SPAM:
        domain = rng.choice(SPAM_DOMAINS) if rng.random() < 0.6 else FREEMAIL
        n_spammy = rng.choices([1, 2, 3], weights=[3, 4, 3])[0]
        words = rng.sample(SPAM_WORDS, n_spammy) + rng.sample(SHARED_WORDS, 3)
        words += rng.sample(HAM_WORDS, rng.choices([0, 1, 2], weights=[4, 4, 2])[0])
        if rng.random() < 0.3:
            words.append(rng.choice(CROSSOVER_WORDS))
        if rng.random() < 0.4:
            words.append("free")
        n_links = rng.choices([0, 1, 2, 3], weights=[2, 4, 3, 1])[0]
        link_host = domain if domain != FREEMAIL else rng.choice(SPAM_DOMAINS)
        # Phishing often borrows a business-like subject.
        subject = rng.choice(SPAM_SUBJECTS if rng.random() < 0.7 else HAM_SUBJECTS)
    else:
        domain = rng.choice(HAM_DOMAINS) if rng.random() < 0.6 else FREEMAIL
        words = rng.sample(HAM_WORDS, rng.choices([1, 2, 3], weights=[3, 4, 3])[0])
        words += rng.sample(SHARED_WORDS, 3)
        if rng.random() < 0.25:
            words.append(rng.choice(SPAM_WORDS))   # "password reset for the training portal"
        if rng.random() < 0.3:
            words.append(rng.choice(CROSSOVER_WORDS))
        if rng.random() < 0.15:
            words.append("free")           # "free lunch in the kitchen": not spam
        n_links = rng.choices([0, 1, 2], weights=[6, 3, 1])[0]
        link_host = "docs.corp.example"
        subject = rng.choice(HAM_SUBJECTS)
    rng.shuffle(words)
    links = [f"https://{link_host}/p{rng.randint(10, 99)}" for _ in range(n_links)]
    body = " ".join(words + links)
    return {
        "id": f"e{idx:04d}",
        "sender": f"{rng.choice(NAMES)}@{domain}",
        "subject": subject,
        "body": body,
        "label": label,
    }


def make_emails(n=400, spam_ratio=0.4, seed=7):
    """Return ``n`` synthetic emails. Same seed -> same emails, every time."""
    rng = random.Random(seed)
    n_spam = round(n * spam_ratio)
    labels = [SPAM] * n_spam + [HAM] * (n - n_spam)
    rng.shuffle(labels)
    return [_make_one(rng, i, label) for i, label in enumerate(labels)]


# ---------------------------------------------------------------- features (day 09)

def extract_features(email):
    """Turn one email into features: word counts, number of links, sender domain."""
    text = f"{email['subject']} {email['body']}".lower()
    num_links = len(URL_RE.findall(text))
    words = {}
    for w in WORD_RE.findall(URL_RE.sub(" ", text)):
        words[w] = words.get(w, 0) + 1
    return {
        "words": words,
        "num_links": num_links,
        "sender_domain": email["sender"].split("@", 1)[1].lower(),
    }


def to_tokens(email):
    """Features as a flat list of tokens, the input the classifiers use.

    Words stay words; the sender domain and link count become extra tokens such as
    ``domain=win-now.example`` and ``links=2`` (3 or more links all count as ``links=3``).
    """
    f = extract_features(email)
    tokens = []
    for w, c in sorted(f["words"].items()):
        tokens.extend([w] * c)
    tokens.append(f"domain={f['sender_domain']}")
    tokens.append(f"links={min(f['num_links'], 3)}")
    return tokens


def labels_of(emails):
    return [e["label"] for e in emails]


# ---------------------------------------------------------------- splitting (day 11)

def train_test_split(items, test_fraction=0.3, seed=1):
    """Shuffle a copy with a fixed seed, then cut it: (train, test)."""
    rows = list(items)
    random.Random(seed).shuffle(rows)
    n_test = round(len(rows) * test_fraction)
    return rows[n_test:], rows[:n_test]


def add_campaign_copies(emails, copies=3, every=4, seed=3):
    """Simulate re-sent campaigns: every ``every``-th email is repeated ``copies`` times.

    Copies get new ids but identical content, like the same spam sent to many
    mailboxes. A random split then puts copies of one email on both sides.
    """
    rng = random.Random(seed)
    out = [dict(e) for e in emails]
    next_id = len(emails)
    for e in emails[::every]:
        for _ in range(copies):
            c = dict(e)
            c["id"] = f"e{next_id:04d}"
            next_id += 1
            out.append(c)
    rng.shuffle(out)
    return out


def content_key(email):
    """What makes two emails "the same" for leakage checks: content, not id."""
    return (email["sender"], email["subject"], email["body"])


def dedupe(emails):
    """Keep the first email of each content_key (like SELECT DISTINCT on the content)."""
    seen, out = set(), []
    for e in emails:
        k = content_key(e)
        if k not in seen:
            seen.add(k)
            out.append(e)
    return out


def overlap(train, test):
    """How many test emails have an identical twin in the training set."""
    keys = {content_key(e) for e in train}
    return sum(content_key(e) in keys for e in test)


# ---------------------------------------------------------------- integrity (day 14)

def dataset_hash(emails):
    """SHA-256 of a canonical JSON dump. Any changed label or word changes the hash."""
    canonical = json.dumps(emails, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def make_canaries():
    """Hand-written spam "holdout canaries" a healthy filter must always catch.

    Three are loud (spam domain, spam subject); three are the quieter kind that
    phishing really looks like (free-mail sender, business-like subject). Keep them
    OUT of the training data and check them after every retrain, like a smoke test
    after a database patch.
    """
    texts = [
        ("win-now.example", "Security alert", "locked account today"),
        ("prize-alerts.example", "Last chance", "bonus cash friday"),
        ("deals-daily.example", "Limited time deal", "cheap deal office"),
        (FREEMAIL, "Project update", "claim gift thanks week"),
        (FREEMAIL, "Question about the draft", "prize winner attached"),
        (FREEMAIL, "Lunch on Friday", "lottery expires info"),
    ]
    return [
        {"id": f"canary{i}", "sender": f"canary@{d}", "subject": s,
         "body": f"{b} https://win-now.example/c{i}", "label": SPAM}
        for i, (d, s, b) in enumerate(texts)
    ]
