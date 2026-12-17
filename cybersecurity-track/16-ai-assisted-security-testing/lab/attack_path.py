"""(b) Attack-path graph: chain individually low-severity findings into high-impact paths.

Model: capabilities (nodes) and edges. An edge needs ALL of its `requires`
capabilities, grants one new capability, and may depend on a finding. Fixing a
finding removes every edge that depends on it.

The lab answers three questions a report reader asks:
1. Which chains reach a high-impact goal (account takeover, bulk data access)?
2. How bad is a chain, when every link on its own is Low or Medium?
3. Which fix breaks the most chains (choke points and the smallest fix set)?

TRAINING model of a fictional app. No exploit code: edges are descriptions.
"""

from __future__ import annotations

import itertools
import json
from dataclasses import dataclass
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"

LEVEL = {"low": 1, "medium": 2, "high": 3}
# impact x likelihood -> chain rating (simple risk matrix, explainable to a client)
MATRIX = {
    (3, 3): "Critical", (3, 2): "High", (3, 1): "Medium",
    (2, 3): "High", (2, 2): "Medium", (2, 1): "Low",
    (1, 3): "Medium", (1, 2): "Low", (1, 1): "Low",
}


@dataclass(frozen=True)
class Edge:
    id: str
    requires: tuple[str, ...]
    grants: str
    finding: str | None
    likelihood: str
    how: str


@dataclass(frozen=True)
class Chain:
    goal: str
    edges: tuple[str, ...]          # ordered so each edge's requirements come first
    findings: frozenset[str]


class AttackGraph:
    def __init__(self, data: dict):
        self.start = set(data["start"])
        self.findings = data["findings"]
        self.goals = data["goals"]
        self.edges = [Edge(e["id"], tuple(e["requires"]), e["grants"], e["finding"],
                           e["likelihood"], e["how"]) for e in data["edges"]]
        self.by_id = {e.id: e for e in self.edges}

    @classmethod
    def load(cls, name: str = "attack_graph.json") -> "AttackGraph":
        return cls(json.loads((FIXTURES / name).read_text(encoding="utf-8")))

    # ---- chain enumeration (AND-OR search, fine for small graphs)

    def _derive(self, cap: str, fixed: frozenset[str], visiting: frozenset[str]) -> list[tuple[str, ...]]:
        if cap in self.start:
            return [()]
        if cap in visiting:
            return []
        out: list[tuple[str, ...]] = []
        for e in self.edges:
            if e.grants != cap or (e.finding and e.finding in fixed):
                continue
            combos: list[tuple[str, ...]] = [()]
            for req in e.requires:
                subs = self._derive(req, fixed, visiting | {cap})
                if not subs:
                    combos = []
                    break
                combos = [c + s for c in combos for s in subs]
            for c in combos:
                seq = tuple(dict.fromkeys(c + (e.id,)))   # dedupe, keep order
                out.append(seq)
        return out

    def chains(self, goal: str, fixed: set[str] | frozenset[str] = frozenset()) -> list[Chain]:
        raw = self._derive(goal, frozenset(fixed), frozenset())
        best: dict[frozenset[str], tuple[str, ...]] = {}
        for seq in raw:
            fs = frozenset(self.by_id[x].finding for x in seq if self.by_id[x].finding)
            if fs not in best or len(seq) < len(best[fs]):
                best[fs] = seq
        # keep minimal chains only: drop any whose finding set contains another chain's set
        minimal = [fs for fs in best if not any(o < fs for o in best)]
        result = [Chain(goal, best[fs], fs) for fs in minimal]
        return sorted(result, key=lambda c: (len(c.findings), sorted(c.findings)))

    # ---- rating

    def standalone_max(self, chain: Chain) -> float:
        return max(self.findings[f]["score"] for f in chain.findings)

    def rate(self, chain: Chain) -> str:
        impact = LEVEL[self.goals[chain.goal]["impact"]]
        likelihood = min(LEVEL[self.by_id[e].likelihood] for e in chain.edges)   # weakest link
        return MATRIX[(impact, likelihood)]

    # ---- what to fix

    def choke_points(self, goal: str) -> set[str]:
        cs = self.chains(goal)
        return set.intersection(*(set(c.findings) for c in cs)) if cs else set()

    def min_fix_sets(self, goals: list[str]) -> list[frozenset[str]]:
        """Smallest sets of findings whose fix leaves no chain to any of the goals."""
        ids = sorted(self.findings)
        for k in range(1, len(ids) + 1):
            hits = [frozenset(s) for s in itertools.combinations(ids, k)
                    if all(not self.chains(g, set(s)) for g in goals)]
            if hits:
                return hits
        return []

    def describe(self, chain: Chain) -> list[str]:
        lines = []
        for eid in chain.edges:
            e = self.by_id[eid]
            tag = f"[{e.finding}]" if e.finding else "[--]"
            lines.append(f"{tag} {' + '.join(e.requires)} -> {e.grants}: {e.how}")
        return lines
