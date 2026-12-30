"""AML.M0001 Limit Model Artifact Release: a release gate for "let's publish the model / the data".

Researchers and product teams like to publish: a checkpoint for a paper, a "small" quantized copy
for a demo, an evaluation file with per-example scores. If any of those is the production model, a
near copy of it, or its training data, the attacker gets a free replica (AML.T0005.000) or the
intellectual property itself (AML.T0048.004).

The point of the lab: a hash check alone is not enough. A quantized or slightly fine-tuned copy has
a different hash but the same behaviour, so the gate also compares the weights themselves.

    hash_only_gate(candidate)   the naive check most teams have
    release_gate(candidate)     hash + weight similarity + training-data overlap + per-example outputs

Weights are short lists of floats (a FAKE model); records are FAKE strings.
"""

import hashlib
import math
import random
from dataclasses import dataclass, field

MITIGATION = "AML.M0001"
NAME = "Limit Model Artifact Release"
COUNTERS = ["AML.T0002.001", "AML.T0005.000", "AML.T0035", "AML.T0048.004"]

NEAR_COPY_COSINE = 0.98  # above this, treat the artifact as the production model


@dataclass(frozen=True)
class Artifact:
    name: str
    kind: str  # weights | dataset | eval_results | model_card | paper
    weights: tuple = ()
    records: tuple = ()
    per_example: bool = False  # eval file with one score per input row


@dataclass
class Registry:
    """What production holds: model weights and the training set."""

    models: dict = field(default_factory=dict)  # name -> tuple of weights
    training_hashes: set = field(default_factory=set)


def weights_digest(w) -> str:
    return hashlib.sha256(",".join(f"{x:.6f}" for x in w).encode()).hexdigest()


def record_digest(r: str) -> str:
    return hashlib.sha256(r.strip().lower().encode()).hexdigest()


def cosine(a, b) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0


def hash_only_gate(candidate: list[Artifact], reg: Registry) -> dict[str, str]:
    prod = {weights_digest(w) for w in reg.models.values()}
    return {a.name: "block" if a.weights and weights_digest(a.weights) in prod else "allow" for a in candidate}


def release_gate(candidate: list[Artifact], reg: Registry) -> dict[str, tuple[str, str]]:
    out = {}
    prod = {weights_digest(w): n for n, w in reg.models.items()}
    for a in candidate:
        decision = ("allow", "no production content found")
        if a.weights:
            if weights_digest(a.weights) in prod:
                decision = ("block", f"exact copy of production model {prod[weights_digest(a.weights)]}")
            else:
                best = max(reg.models.items(), key=lambda kv: cosine(a.weights, kv[1]))
                sim = cosine(a.weights, best[1])
                if sim >= NEAR_COPY_COSINE:
                    decision = ("block", f"near copy of {best[0]} (cosine {sim:.3f})")
        if a.records:
            overlap = sum(1 for r in a.records if record_digest(r) in reg.training_hashes)
            if overlap:
                decision = ("block", f"{overlap}/{len(a.records)} records are production training data")
        if a.kind == "eval_results" and a.per_example and decision[0] == "allow":
            decision = ("review", "per-example scores help replication and membership inference")
        out[a.name] = decision
    return out


def default_case(seed: int = 7):
    rng = random.Random(seed)
    prod = tuple(round(rng.gauss(0, 1), 6) for _ in range(64))
    other = tuple(round(rng.gauss(0, 1), 6) for _ in range(64))
    training = [f"ticket {i}: customer reports card declined at checkout, ref {1000 + i}" for i in range(200)]
    reg = Registry(models={"fraud-scorer-prod": prod}, training_hashes={record_digest(r) for r in training})
    quantized = tuple(round(x * 4) / 4 for x in prod)  # 2-bit-ish rounding: new hash, same model
    finetuned = tuple(x + rng.gauss(0, 0.05) for x in prod)
    candidate = [
        Artifact("fraud-scorer-prod.bin", "weights", weights=prod),
        Artifact("fraud-scorer-small-demo.bin", "weights", weights=quantized),
        Artifact("fraud-scorer-paper-ft.bin", "weights", weights=finetuned),
        Artifact("baseline-research-model.bin", "weights", weights=other),
        Artifact("sample-training-data.jsonl", "dataset", records=tuple(training[:20])),
        Artifact("synthetic-demo-data.jsonl", "dataset", records=tuple(f"synthetic row {i}" for i in range(20))),
        Artifact("eval-per-example.csv", "eval_results", per_example=True),
        Artifact("model-card.md", "model_card"),
    ]
    return reg, candidate
