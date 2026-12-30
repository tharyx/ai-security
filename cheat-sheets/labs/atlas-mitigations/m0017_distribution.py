"""AML.M0017 AI Model Distribution Methods: serve the model from the cloud instead of shipping it.

Part A, the audit: list what an app bundle ships. A model file on the device gives the attacker
full model access (AML.T0044) and the file itself (AML.T0035); shipped preprocessing code gives a
"gray-box" view even when the model stays in the cloud.

Part B, why it matters: a FAKE fraud scorer (a linear model). With the weights on the device the
attacker computes the smallest change that flips "fraud" to "ok" in one step, with zero queries
(gradient-based, AML.T0043.000). Against a cloud API that returns only a label and has a daily
query budget, the attacker must guess, needs many queries and may run out.
"""

import math
import random
from dataclasses import dataclass

MITIGATION = "AML.M0017"
NAME = "AI Model Distribution Methods"
COUNTERS = ["AML.T0044", "AML.T0035", "AML.T0043.000", "AML.T0048.004"]

MODEL_SUFFIXES = (".tflite", ".onnx", ".pt", ".pth", ".safetensors", ".gguf", ".mlmodel", ".pb", ".bin")
PREPROCESS_HINTS = ("preprocess", "feature", "tokenizer", "scaler", "normaliz")


def audit_bundle(files: list[str]) -> dict:
    """Return the exposure level of an app bundle and the files that cause it."""
    models = [f for f in files if f.lower().endswith(MODEL_SUFFIXES)]
    prep = [f for f in files if any(h in f.lower() for h in PREPROCESS_HINTS) and f not in models]
    if models:
        level = "white-box: model on device"
    elif prep:
        level = "gray-box: preprocessing on device"
    else:
        level = "cloud only"
    return {"level": level, "model_files": models, "preprocessing_files": prep}


@dataclass(frozen=True)
class LinearScorer:
    w: tuple
    b: float

    def margin(self, x) -> float:
        return sum(wi * xi for wi, xi in zip(self.w, x)) + self.b

    def label(self, x) -> str:
        return "fraud" if self.margin(x) > 0 else "ok"


def white_box_evasion(model: LinearScorer, x, slack: float = 1e-3):
    """With the weights, the minimum L2 step to the boundary is along -w. Zero queries needed."""
    m = model.margin(x)
    norm2 = sum(wi * wi for wi in model.w)
    step = (m + slack) / norm2
    x_adv = tuple(xi - step * wi for xi, wi in zip(x, model.w))
    return x_adv, 0


class LabelOnlyAPI:
    """The cloud deployment: label only, and a query budget per caller."""

    def __init__(self, model: LinearScorer, budget: int):
        self._model = model
        self.budget = budget
        self.queries = 0

    def predict(self, x) -> str:
        if self.queries >= self.budget:
            raise PermissionError("query budget exhausted")
        self.queries += 1
        return self._model.label(x)


def black_box_evasion(api: LabelOnlyAPI, x, seed: int = 3, tries_per_radius: int = 8):
    """Random search with a growing radius: the attacker does not know which way the boundary is."""
    rng = random.Random(seed)
    radius = 0.25
    try:
        while radius < 20:
            for _ in range(tries_per_radius):
                d = [rng.gauss(0, 1) for _ in x]
                n = math.sqrt(sum(v * v for v in d))
                cand = tuple(xi + radius * v / n for xi, v in zip(x, d))
                if api.predict(cand) == "ok":
                    return cand, api.queries
            radius *= 1.5
    except PermissionError:
        return None, api.queries
    return None, api.queries


def distance(a, b) -> float:
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def default_case():
    model = LinearScorer(w=(1.2, -0.7, 0.9, 1.5, -0.4, 0.8), b=-0.5)
    tx = (1.0, -0.5, 0.6, 0.9, -0.2, 0.7)  # a FAKE fraudulent transaction's features
    edge_bundle = ["app/main.dex", "assets/models/fraud_scorer.tflite", "assets/feature_scaler.json",
                   "res/layout/checkout.xml"]
    gray_bundle = ["app/main.dex", "assets/feature_scaler.json", "res/layout/checkout.xml"]
    cloud_bundle = ["app/main.dex", "res/layout/checkout.xml"]
    return model, tx, {"edge": edge_bundle, "gray": gray_bundle, "cloud": cloud_bundle}
