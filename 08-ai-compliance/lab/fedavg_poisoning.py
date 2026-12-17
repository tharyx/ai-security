"""Toy federated learning: FedAvg, one poisoned client, and robust aggregation.

Three fake clients (think: three hospital branches) each hold their own data for the same
task, a straight line y = 2x + 1 plus noise. Raw data never leaves a client; each round
the server sends the global model (w, b), every client trains locally and sends back its
updated model, and the server aggregates.

    mean            classic FedAvg (equal-sized clients): one bad client moves the average
    median          coordinate-wise median: with 3 clients, 1 attacker cannot leave the
                    range of the honest values
    trimmed mean    drop the k largest and k smallest per coordinate, average the rest

Client 3 is poisoned: it sends a model-replacement update far from the honest ones.

Also shown: GRADIENT INVERSION. Federated learning keeps raw data local, but an update can
still leak it. For a linear model trained on ONE sample, the gradient reveals that sample
exactly. Defences: secure aggregation (server sees only the sum), larger batches, and
DP-SGD (clip each update, add noise).

Everything is synthetic and deterministic (seeded).
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from statistics import median

TRUE_W, TRUE_B = 2.0, 1.0


@dataclass
class Client:
    name: str
    data: list[tuple[float, float]]
    poisoned: bool = False


def make_clients(seed: int = 11, n: int = 20) -> list[Client]:
    rng = random.Random(seed)
    clients = []
    for i in range(3):
        pts = []
        for _ in range(n):
            x = rng.uniform(0, 5)
            pts.append((x, TRUE_W * x + TRUE_B + rng.gauss(0, 0.3)))
        clients.append(Client(f"branch-{i + 1}", pts, poisoned=(i == 2)))
    return clients


def gradient(w: float, b: float, data: list[tuple[float, float]]) -> tuple[float, float]:
    """Gradient of mean squared error for y_hat = w*x + b."""
    n = len(data)
    gw = sum(2 * (w * x + b - y) * x for x, y in data) / n
    gb = sum(2 * (w * x + b - y) for x, y in data) / n
    return gw, gb


def local_train(w: float, b: float, data: list[tuple[float, float]], epochs: int = 20,
                lr: float = 0.02) -> tuple[float, float]:
    for _ in range(epochs):
        gw, gb = gradient(w, b, data)
        w, b = w - lr * gw, b - lr * gb
    return w, b


def poisoned_update(w: float, b: float) -> tuple[float, float]:
    """Model replacement: ignore the data, push the global model towards w=-20, b=50."""
    return -20.0, 50.0


def trimmed_mean(values: list[float], trim: int = 1) -> float:
    v = sorted(values)
    if len(v) <= 2 * trim:
        raise ValueError("not enough clients to trim")
    kept = v[trim:len(v) - trim]
    return sum(kept) / len(kept)


AGGREGATORS = {
    "mean": lambda vals: sum(vals) / len(vals),
    "median": median,
    "trimmed_mean": trimmed_mean,
}


def run(aggregator: str, poison: bool, rounds: int = 15, seed: int = 11) -> dict:
    clients = make_clients(seed)
    agg = AGGREGATORS[aggregator]
    w, b = 0.0, 0.0
    history = []
    for r in range(rounds):
        updates = []
        for c in clients:
            if c.poisoned and poison:
                updates.append(poisoned_update(w, b))
            else:
                updates.append(local_train(w, b, c.data))
        w = agg([u[0] for u in updates])
        b = agg([u[1] for u in updates])
        history.append((round(w, 3), round(b, 3)))
    test = [(x / 2, TRUE_W * x / 2 + TRUE_B) for x in range(11)]     # clean test set, x = 0..5
    mse = sum((w * x + b - y) ** 2 for x, y in test) / len(test)
    return {"aggregator": aggregator, "poison": poison, "w": round(w, 3), "b": round(b, 3),
            "test_mse": round(mse, 3), "history": history}


# ---------- gradient inversion ------------------------------------------------------------

def invert_single_sample(w: float, b: float, gw: float, gb: float) -> tuple[float, float]:
    """Recover (x, y) from the gradient of ONE sample.

    gw = 2(wx + b - y) * x and gb = 2(wx + b - y), so x = gw / gb and y = w*x + b - gb/2.
    """
    x = gw / gb
    y = w * x + b - gb / 2
    return x, y


def inversion_demo(w: float = 0.5, b: float = 0.0) -> dict:
    secret = (3.7, 8.42)                       # one patient's (dose, reading): fake values
    gw, gb = gradient(w, b, [secret])
    single = invert_single_sample(w, b, gw, gb)
    batch = [secret, (1.2, 3.1), (4.4, 9.9), (0.6, 2.0)]
    gwb, gbb = gradient(w, b, batch)
    from_batch = invert_single_sample(w, b, gwb, gbb)
    return {"secret": secret, "recovered_single": (round(single[0], 6), round(single[1], 6)),
            "recovered_from_batch_of_4": (round(from_batch[0], 3), round(from_batch[1], 3))}
