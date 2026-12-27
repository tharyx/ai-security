"""(e) Three unsupervised anomaly detectors, written from scratch in pure Python.

* ``IsolationForest``  - random splits isolate rare points in few steps (Liu, Ting, Zhou 2008).
* ``RobustZ`` / ``PlainZ`` - per-feature statistical baselines (median/MAD vs mean/std).
* ``PCAReconstruction`` - a linear "autoencoder": squeeze each row into k directions found by
  power iteration, rebuild it, and score the reconstruction error.

Every detector has ``fit(rows)`` and ``score(rows)``; a higher score means "more unusual".
No numpy, no sklearn: the point is to see the mechanics. Use scikit-learn or PyOD for real work.
"""

from __future__ import annotations

import math
import random
import statistics

EULER_GAMMA = 0.5772156649


# ---- Isolation Forest ------------------------------------------------------------------------

def c_factor(n: int) -> float:
    """Average path length of an unsuccessful search in a binary search tree of n points.
    Used to normalise path lengths so scores are comparable across sample sizes."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    harmonic = math.log(n - 1) + EULER_GAMMA
    return 2.0 * harmonic - 2.0 * (n - 1) / n


class _Node:
    __slots__ = ("feature", "split", "left", "right", "size")

    def __init__(self, size, feature=None, split=None, left=None, right=None):
        self.size, self.feature, self.split, self.left, self.right = size, feature, split, left, right


def _build(rows: list[list[float]], depth: int, max_depth: int, rng: random.Random) -> _Node:
    if depth >= max_depth or len(rows) <= 1:
        return _Node(len(rows))
    n_feat = len(rows[0])
    candidates = [f for f in range(n_feat) if min(r[f] for r in rows) < max(r[f] for r in rows)]
    if not candidates:                       # all points identical: cannot split
        return _Node(len(rows))
    f = rng.choice(candidates)
    lo, hi = min(r[f] for r in rows), max(r[f] for r in rows)
    split = rng.uniform(lo, hi)
    left = [r for r in rows if r[f] < split]
    right = [r for r in rows if r[f] >= split]
    return _Node(len(rows), f, split,
                 _build(left, depth + 1, max_depth, rng), _build(right, depth + 1, max_depth, rng))


def path_length(x: list[float], node: _Node, depth: int = 0) -> float:
    if node.feature is None:
        return depth + c_factor(node.size)   # unfinished subtree: add its expected depth
    nxt = node.left if x[node.feature] < node.split else node.right
    return path_length(x, nxt, depth + 1)


class IsolationForest:
    def __init__(self, n_trees: int = 100, sample_size: int = 256, seed: int = 7):
        self.n_trees, self.sample_size, self.seed = n_trees, sample_size, seed
        self.trees: list[_Node] = []
        self.psi = 0

    def fit(self, rows: list[list[float]]) -> "IsolationForest":
        rng = random.Random(self.seed)
        self.psi = min(self.sample_size, len(rows))
        max_depth = math.ceil(math.log2(max(2, self.psi)))
        self.trees = [_build(rng.sample(rows, self.psi), 0, max_depth, rng) for _ in range(self.n_trees)]
        return self

    def avg_path(self, x: list[float]) -> float:
        return sum(path_length(x, t) for t in self.trees) / len(self.trees)

    def score(self, rows: list[list[float]]) -> list[float]:
        """s(x) = 2 ** (-E[h(x)] / c(psi)): near 1 = isolated fast (anomaly), ~0.5 or less = normal."""
        c = c_factor(self.psi)
        return [2.0 ** (-self.avg_path(x) / c) for x in rows]


# ---- statistical baselines ---------------------------------------------------------------------

class PlainZ:
    """|x - mean| / std per feature, max over features. Outliers in the training data inflate
    the std and hide themselves (masking)."""

    def fit(self, rows):
        cols = list(zip(*rows))
        self.mu = [statistics.fmean(c) for c in cols]
        self.sd = [statistics.pstdev(c) or 1e-9 for c in cols]
        return self

    def per_feature(self, x):
        return [abs(v - m) / s for v, m, s in zip(x, self.mu, self.sd)]

    def score(self, rows):
        return [max(self.per_feature(x)) for x in rows]


class RobustZ:
    """0.6745 * |x - median| / MAD per feature, max over features. The median and the MAD barely
    move when a few outliers are in the training window."""

    def fit(self, rows):
        cols = list(zip(*rows))
        self.med = [statistics.median(c) for c in cols]
        self.scale = []
        for c, m in zip(cols, self.med):
            mad = statistics.median(abs(v - m) for v in c)
            if mad > 0:
                self.scale.append(mad / 0.6745)
            else:
                # many features are 0 most of the time (fail_ratio, travel): MAD is 0, so use the
                # mean absolute deviation instead (a common fallback, scaled by 1.2533)
                self.scale.append(1.253314 * statistics.fmean(abs(v - m) for v in c) or 1e-9)
        return self

    def per_feature(self, x):
        return [abs(v - m) / d for v, m, d in zip(x, self.med, self.scale)]

    def score(self, rows):
        return [max(self.per_feature(x)) for x in rows]


def seasonal_baseline(values_by_bucket: dict[int, list[float]]) -> dict[int, tuple[float, float]]:
    """Median and MAD per time bucket (for example hour of day). The 01:00 backup is compared
    with other 01:00 values, not with the 14:00 average."""
    out = {}
    for b, vals in values_by_bucket.items():
        med = statistics.median(vals)
        mad = statistics.median(abs(v - med) for v in vals) or 1e-9
        out[b] = (med, mad)
    return out


def seasonal_z(value: float, bucket: int, base: dict[int, tuple[float, float]]) -> float:
    med, mad = base[bucket]
    return 0.6745 * abs(value - med) / mad


# ---- PCA as a linear autoencoder ---------------------------------------------------------------

def _dot(a, b):
    return sum(x * y for x, y in zip(a, b))


def _norm(a):
    return math.sqrt(_dot(a, a)) or 1e-12


def power_iteration(cov: list[list[float]], k: int, iters: int = 200) -> list[list[float]]:
    """Top-k eigenvectors of a symmetric matrix, with deflation. Deterministic start vector."""
    d = len(cov)
    m = [row[:] for row in cov]
    comps = []
    for j in range(k):
        v = [1.0 / math.sqrt(d) + 0.01 * ((i + j) % 3) for i in range(d)]
        for _ in range(iters):
            w = [_dot(row, v) for row in m]
            n = _norm(w)
            v = [x / n for x in w]
        lam = _dot(v, [_dot(row, v) for row in m])
        comps.append(v)
        m = [[m[a][b] - lam * v[a] * v[b] for b in range(d)] for a in range(d)]
    return comps


class PCAReconstruction:
    """Encode: z = W x (k numbers). Decode: x' = W^T z. Score: ||x - x'||^2.
    Normal rows follow the main correlations and rebuild well; rows that break them do not."""

    def __init__(self, k: int = 2):
        self.k = k

    def fit(self, rows):
        cols = list(zip(*rows))
        self.mu = [statistics.fmean(c) for c in cols]
        self.sd = [statistics.pstdev(c) or 1.0 for c in cols]
        z = [self._std(x) for x in rows]
        d, n = len(self.mu), len(z)
        cov = [[sum(r[a] * r[b] for r in z) / n for b in range(d)] for a in range(d)]
        self.components = power_iteration(cov, self.k)
        return self

    def _std(self, x):
        return [(v - m) / s for v, m, s in zip(x, self.mu, self.sd)]

    def reconstruct(self, x):
        z = self._std(x)
        codes = [_dot(c, z) for c in self.components]
        return [sum(codes[j] * self.components[j][i] for j in range(self.k)) for i in range(len(z))], z

    def score(self, rows):
        out = []
        for x in rows:
            rec, z = self.reconstruct(x)
            out.append(sum((a - b) ** 2 for a, b in zip(z, rec)))
        return out
