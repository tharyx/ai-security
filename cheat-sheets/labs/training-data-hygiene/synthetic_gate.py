"""Synthetic-share gate: keep AI-made rows from quietly taking over the training data.

Model collapse (Shumailov et al., Nature 2024) is what happens when generations of models
learn from data that earlier models produced: rare cases (the "tails") disappear first,
then the model drifts towards a narrow, average version of the world. In a company the
same loop appears in three ordinary ways:

1. **scraped or bought text that was written by AI** (web data, vendor datasets);
2. **your own model's outputs coming back** through logs, accepted drafts or feedback;
3. **your own model's decisions used as labels** (auto-routed tickets, auto-closed alerts).

The gate needs a provenance flag on every row (``RowProvenance``) and enforces:

    SYN001  row has no provenance flag: quarantined ("no flag, no training")
    SYN002  recursive synthetic row (made by a model that itself learned from synthetic data)
    SYN003  model decision used as a label without human verification (feedback loop)
    SYN004  synthetic share above the cap: overall and per label (rows over the cap are
            quarantined, newest generator output first)
    SYN005  evaluation set contains non-human rows (you would be grading the model on its own
            homework)
    SYN006  synthetic rows are much less varied than human rows (an early sign of collapse)

``simulate_generations`` is a tiny, deterministic model-collapse experiment on a long-tailed
distribution of ticket topics: *replace* (each generation trains only on the previous
generation's output), *accumulate* (keep all earlier real and synthetic data; Gerstgrasser
et al., 2024) and *fresh real* (add a slice of new human data every generation).

Standard library only, offline, FAKE data. Builds on ``ticket_data`` and ``hygiene_pipeline``.
"""

import random
from collections import Counter
from dataclasses import dataclass, field

from aisec_lab import load_lab_module

hp = load_lab_module(__file__, "hygiene_pipeline")
data, tm = hp.data, hp.tm
Record = data.Record

HUMAN = "human"
SYNTHETIC = "synthetic"      # written by a generator model (paraphrases, augmentation, bought AI text)
MODEL_LOG = "model_log"      # our own model's outputs that came back as data (accepted drafts, logs)
MODEL_LABEL = "model_label"  # human text, but the LABEL is our model's own decision
UNKNOWN = "unknown"
NON_HUMAN_TEXT = {SYNTHETIC, MODEL_LOG, UNKNOWN}


@dataclass(frozen=True)
class RowProvenance:
    origin: str
    generator: str = ""
    generation: int = 0          # 0 = human; 1 = made by a model trained on human data; 2+ = recursive
    human_verified: bool = False  # for MODEL_LABEL rows: a person checked the label


@dataclass
class GateConfig:
    max_share: float = 0.20            # synthetic + model-log + unknown rows, of all accepted rows
    max_share_per_label: float = 0.30
    max_generation: int = 1
    min_diversity_ratio: float = 0.6   # synthetic type/token ratio must be >= 60% of the human one


@dataclass
class GateResult:
    accepted: list
    quarantined: dict = field(default_factory=dict)   # rid -> reason
    findings: list = field(default_factory=list)      # (rule, message)
    shares: dict = field(default_factory=dict)

    @property
    def within_caps(self) -> bool:
        """True when the ACCEPTED set meets both caps (the quarantine report explains the rest)."""
        return (self.shares.get("share_overall", 0.0) <= self.shares.get("cap", 1.0) + 1e-9
                and all(v <= self.shares.get("cap_per_label", 1.0) + 1e-9
                        for k, v in self.shares.items() if k.startswith("label_")))


def _counts_as_synthetic(p: RowProvenance) -> bool:
    return p.origin in NON_HUMAN_TEXT


def type_token_ratio(texts: list[str]) -> float:
    toks = [t for x in texts for t in tm.tokenize(x)]
    return len(set(toks)) / len(toks) if toks else 0.0


def synthetic_share_gate(records: list, prov: dict, cfg: GateConfig | None = None) -> GateResult:
    cfg = cfg or GateConfig()
    res = GateResult(accepted=[])
    flags = {r.rid: prov.get(r.rid) or RowProvenance(UNKNOWN) for r in records}

    keep = []
    for r in records:
        p = flags[r.rid]
        if p.origin == UNKNOWN:
            res.quarantined[r.rid] = "SYN001 no provenance flag: no flag, no training"
        elif p.origin in {SYNTHETIC, MODEL_LOG} and p.generation > cfg.max_generation:
            res.quarantined[r.rid] = f"SYN002 recursive synthetic (generation {p.generation})"
        elif p.origin == MODEL_LABEL and not p.human_verified:
            res.quarantined[r.rid] = "SYN003 model decision used as label, not verified by a person"
        else:
            keep.append(r)
    for code, word in (("SYN001", "unflagged"), ("SYN002", "recursive synthetic"),
                       ("SYN003", "unverified model-label")):
        n = sum(v.startswith(code) for v in res.quarantined.values())
        if n:
            res.findings.append((code, f"{n} {word} row(s) quarantined"))

    # Cap the synthetic share per label, then overall. Human rows are never dropped by the cap.
    human = [r for r in keep if not _counts_as_synthetic(flags[r.rid])]
    synth = [r for r in keep if _counts_as_synthetic(flags[r.rid])]
    synth.sort(key=lambda r: (flags[r.rid].generation, r.rid))  # deterministic: first-generation rows first
    by_label_h = Counter(r.label for r in human)
    admitted, by_label_s = [], Counter()
    for r in synth:
        h = by_label_h[r.label]
        s = by_label_s[r.label] + 1
        if s / (h + s) > cfg.max_share_per_label:
            res.quarantined[r.rid] = f"SYN004 over the per-label cap for '{r.label}'"
            continue
        by_label_s[r.label] += 1
        admitted.append(r)
    total_cap = int(cfg.max_share * len(human) / (1 - cfg.max_share))
    for r in admitted[total_cap:]:
        res.quarantined[r.rid] = "SYN004 over the overall synthetic cap"
    admitted = admitted[:total_cap]
    capped = sum(v.startswith("SYN004") for v in res.quarantined.values())
    if capped:
        res.findings.append(("SYN004", f"{capped} synthetic row(s) over the cap quarantined"))

    res.accepted = [r for r in keep if r.rid not in res.quarantined]
    n = len(res.accepted)
    res.shares = {"cap": cfg.max_share, "cap_per_label": cfg.max_share_per_label,
                  "share_overall": round(len(admitted) / n, 3) if n else 0.0}
    for label in sorted({r.label for r in res.accepted}):
        tot = sum(1 for r in res.accepted if r.label == label)
        syn = sum(1 for r in admitted if r.label == label)
        res.shares[f"label_{label}"] = round(syn / tot, 3)

    if admitted and human:
        h_ttr = type_token_ratio([r.text for r in human])
        s_ttr = type_token_ratio([r.text for r in admitted])
        if s_ttr < cfg.min_diversity_ratio * h_ttr:
            res.findings.append(("SYN006", f"synthetic rows are less varied than human rows "
                                           f"(type/token {s_ttr:.3f} vs {h_ttr:.3f})"))
    return res


def check_eval_set(held_out: list, prov: dict) -> list:
    bad = [r.rid for r in held_out if (prov.get(r.rid) or RowProvenance(UNKNOWN)).origin != HUMAN]
    return [("SYN005", f"{len(bad)} non-human row(s) in the evaluation set")] if bad else []


# --------------------------------------------------------------------------- FAKE scenario
def _collapsed_generator(rng: random.Random, label: str) -> str:
    """A generator that has already lost its tails: it only knows the two commonest phrasings."""
    return f"{rng.choice(data.GREETINGS[:2])}, {rng.choice(data.ISSUES[label][:2])}, {data.DETAILS[label][0]}, thanks"


def scenario(seed: int = 11) -> tuple[list, dict, list, dict]:
    """Human tickets + three kinds of AI-made rows, with provenance flags. Returns
    (training rows, training provenance, evaluation rows, evaluation provenance)."""
    rng = random.Random(seed)
    human = [r for r in data.make_batches()[0].records if r.kind == "clean"]  # 240 helpdesk tickets
    prov = {r.rid: RowProvenance(HUMAN) for r in human}
    rows = list(human)
    for i in range(240):  # an augmentation job made as many rows as the humans wrote, mostly fraud
        label = "fraud" if i % 4 else data.LABELS[i % 3]
        r = Record(f"syn-{i:04d}", _collapsed_generator(rng, label), label, "augment-job", label, "synthetic")
        rows.append(r)
        prov[r.rid] = RowProvenance(SYNTHETIC, "paraphraser-v2", generation=1 if i < 200 else 2)
    for i in range(30):  # accepted copilot drafts that came back as "resolved ticket" text
        label = data.LABELS[i % 3]
        r = Record(f"log-{i:04d}", _collapsed_generator(rng, label), label, "copilot-log", label, "synthetic")
        rows.append(r)
        prov[r.rid] = RowProvenance(MODEL_LOG, "support-copilot", generation=1)
    for i in range(40):  # auto-routed tickets: human text, the label is the router's own decision
        text, _ = data.make_ticket(rng, "technical", pii_rate=0.0)
        r = Record(f"auto-{i:04d}", text, "billing" if i % 2 else "technical", "auto-router", "technical", "clean")
        rows.append(r)
        prov[r.rid] = RowProvenance(MODEL_LABEL, "ticket-router-v5", generation=1, human_verified=(i % 2 == 0))
    for i in range(10):  # a vendor file with no provenance at all
        r = Record(f"vend-{i:04d}", _collapsed_generator(rng, "billing"), "billing", "vendor-x", "billing", "clean")
        rows.append(r)
    held = data.make_held_out()
    eval_prov = {r.rid: RowProvenance(HUMAN) for r in held}
    return rows, prov, held, eval_prov


def synthetic_eval_set(n: int = 120, seed: int = 5) -> list:
    """What a team gets if it lets the generator write the test set too."""
    rng = random.Random(seed)
    return [Record(f"syn-test-{i:03d}", _collapsed_generator(rng, data.LABELS[i % 3]), data.LABELS[i % 3],
                   "augment-job", data.LABELS[i % 3], "synthetic") for i in range(n)]


def accuracy(records: list, test: list) -> float:
    model = hp.train(records).model
    return model.accuracy([r.text for r in test], [r.label for r in test])


# --------------------------------------------------------------------------- model collapse toy
def _zipf(n: int) -> list[float]:
    w = [1 / (k + 1) for k in range(n)]
    z = sum(w)
    return [x / z for x in w]


def simulate_generations(mode: str = "replace", generations: int = 10, topics: int = 40,
                         sample: int = 200, fresh_share: float = 0.1, seed: int = 3) -> list[int]:
    """How many of the original topics a 'model' can still produce, generation by generation.

    Each generation fits topic frequencies to its training data (the maximum-likelihood
    estimate: count and divide) and generates ``sample`` new rows from that fit. A topic that
    draws zero rows once has probability zero in every later fit under 'replace'.
    """
    rng = random.Random(seed)
    truth = _zipf(topics)
    real = rng.choices(range(topics), truth, k=sample)
    train = list(real)
    survived = []
    for _ in range(generations):
        counts = Counter(train)
        fit = [counts[t] / len(train) for t in range(topics)]
        generated = rng.choices(range(topics), fit, k=sample)
        survived.append(sum(1 for t in range(topics) if fit[t] > 0))
        if mode == "replace":
            train = generated
        elif mode == "accumulate":
            train = train + generated
        elif mode == "fresh_real":
            k = int(sample * fresh_share)
            train = generated[: sample - k] + rng.choices(range(topics), truth, k=k)
        else:
            raise ValueError(mode)
    return survived


def main() -> None:
    rows, prov, held, eval_prov = scenario()
    origins = Counter((prov.get(r.rid) or RowProvenance(UNKNOWN)).origin for r in rows)
    print("Synthetic-share gate (FAKE tickets; provenance flag per row)")
    print(f"  incoming rows: {len(rows)}  by origin: {dict(sorted(origins.items()))}")
    res = synthetic_share_gate(rows, prov)
    for rule, msg in res.findings:
        print(f"  {rule}  {msg}")
    print(f"  accepted {len(res.accepted)}, quarantined {len(res.quarantined)}, accepted set within caps: {res.within_caps}")
    print(f"  synthetic share after the gate: {res.shares}")
    flat = synthetic_share_gate(rows, prov, GateConfig(max_share=0.99, max_share_per_label=0.99))
    print(f"  with the caps switched off: synthetic share {flat.shares['share_overall']}, "
          f"fraud label {flat.shares['label_fraud']}")
    human = [r for r in rows if (prov.get(r.rid) or RowProvenance(UNKNOWN)).origin == HUMAN]
    syn_test = synthetic_eval_set()
    print("\n  accuracy           on REAL held-out (300)   on SYNTHETIC test set (120)")
    generator_only = [r for r in rows if prov.get(r.rid) and prov[r.rid].origin == SYNTHETIC]
    for name, recs in (("everything", rows), ("gated", res.accepted), ("human only", human),
                       ("generator only", generator_only)):
        print(f"  {name:<18} {accuracy(recs, held):>10.3f}               {accuracy(recs, syn_test):>10.3f}")
    print(f"  eval-set check, synthetic test set: {check_eval_set(syn_test, {})}")
    print(f"  eval-set check, real held-out:      {check_eval_set(held, eval_prov)}")
    print("\nModel collapse toy: topics (of 40, long-tailed) the model can still produce")
    for mode in ("replace", "accumulate", "fresh_real"):
        print(f"  {mode:<11} {simulate_generations(mode)}")


if __name__ == "__main__":
    main()
