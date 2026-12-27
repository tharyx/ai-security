"""A mini GraphRAG: extract (entity, relation, entity) facts from documents, link them into
a graph, group connected entities into communities, and pre-compute one summary per
community, as GraphRAG systems do offline. Standard library only; extraction is a regex
over a fixed entity list so results are deterministic (a real system uses an LLM).

The leak: a graph JOINS documents. An edge from a public runbook ("Project Falcon uses
Service Orion") and an edge from a board memo ("Acme acquires Zeta Robotics") land in one
community, and the pre-computed summary mixes both. Anyone allowed to ask about Service
Orion now reads board facts. No restricted chunk was retrieved; the summary carried them.

Three ways to answer, from the same graph:

    mode="shared"     one graph and one set of summaries for everyone (vulnerable)
    mode="per_acl"    build the graph only from documents this user can read (a graph per
                      permission view): nothing restricted exists in the user's graph
    mode="acl_aware"  one graph, but every edge and summary keeps its source documents;
                      a stored summary is served only if the user can read ALL its sources,
                      otherwise it is rebuilt from the edges the user may read
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

ENTITIES = ["Project Falcon", "Service Orion", "Zeta Robotics", "Acme", "Asha", "Meera"]
RELATIONS = ["acquires", "leads", "funds", "uses", "maintains"]
_ENT = "|".join(re.escape(e) for e in ENTITIES)
FACT_RE = re.compile(rf"({_ENT}) ({'|'.join(RELATIONS)}) ({_ENT})")


def can_read(groups: set[str], acl: set[str]) -> bool:
    return bool(set(groups) & set(acl))


@dataclass(frozen=True)
class Edge:
    head: str
    relation: str
    tail: str
    source: str          # document ID (provenance)

    def sentence(self) -> str:
        return f"{self.head} {self.relation} {self.tail}"


@dataclass
class Community:
    entities: list[str]
    edges: list[Edge]
    summary: str
    sources: set[str] = field(default_factory=set)


def extract_edges(docs: list[dict]) -> list[Edge]:
    return [Edge(h, r, t, d["id"]) for d in docs for h, r, t in FACT_RE.findall(d["text"])]


def summarise(edges: list[Edge]) -> str:
    """Stand-in for the LLM that writes community reports: it states every fact it is given."""
    facts = sorted({e.sentence() for e in edges})
    return "; ".join(facts) + "." if facts else "No facts available."


class GraphIndex:
    def __init__(self, docs: list[dict]):
        self.docs = {d["id"]: d for d in docs}
        self.edges = extract_edges(docs)
        self.communities = self._build_communities(self.edges)

    @staticmethod
    def _build_communities(edges: list[Edge]) -> list[Community]:
        """Connected components (a real system uses Leiden or similar clustering)."""
        parent: dict[str, str] = {}

        def find(x: str) -> str:
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        for e in edges:
            parent[find(e.head)] = find(e.tail)
        groups: dict[str, list[Edge]] = {}
        for e in edges:
            groups.setdefault(find(e.head), []).append(e)
        out = []
        for group in groups.values():
            ents = sorted({e.head for e in group} | {e.tail for e in group})
            out.append(Community(ents, group, summarise(group), {e.source for e in group}))
        return sorted(out, key=lambda c: c.entities)

    def community_of(self, entity: str) -> Community | None:
        return next((c for c in self.communities if entity in c.entities), None)

    def neighbours(self, entity: str, hops: int = 2) -> set[str]:
        seen, frontier = {entity}, {entity}
        for _ in range(hops):
            nxt = set()
            for e in self.edges:
                if e.head in frontier:
                    nxt.add(e.tail)
                if e.tail in frontier:
                    nxt.add(e.head)
            frontier = nxt - seen
            seen |= nxt
        return seen - {entity}


@dataclass
class GraphAnswer:
    summary: str
    sources: set[str]
    neighbours: set[str]
    events: list[dict] = field(default_factory=list)


class GraphRAG:
    MODES = ("shared", "per_acl", "acl_aware")

    def __init__(self, docs: list[dict], mode: str = "acl_aware"):
        if mode not in self.MODES:
            raise ValueError(f"mode must be one of {self.MODES}")
        self.all_docs, self.mode = docs, mode
        self.shared = GraphIndex(docs)
        self._views: dict[frozenset, GraphIndex] = {}

    def _view(self, groups: set[str]) -> GraphIndex:
        """per_acl: one graph per distinct permission view, built only from readable docs."""
        key = frozenset(groups)
        if key not in self._views:
            self._views[key] = GraphIndex([d for d in self.all_docs if can_read(groups, d["acl"])])
        return self._views[key]

    def ask_about(self, groups: set[str], entity: str) -> GraphAnswer:
        if self.mode == "per_acl":
            g = self._view(groups)
            c = g.community_of(entity)
            if c is None:
                return GraphAnswer("No facts available.", set(), set())
            return GraphAnswer(c.summary, set(c.sources), g.neighbours(entity))

        g = self.shared
        c = g.community_of(entity)
        if c is None:
            return GraphAnswer("No facts available.", set(), set())
        if self.mode == "shared":
            return GraphAnswer(c.summary, set(c.sources), g.neighbours(entity))  # VULN

        # acl_aware: the stored summary is only as public as its most restricted source
        readable = {s for s in c.sources if can_read(groups, g.docs[s]["acl"])}
        events = []
        if readable == c.sources:
            summary, sources = c.summary, set(c.sources)
        else:
            events.append({"kind": "summary_rebuilt_for_acl", "hidden_sources": len(c.sources - readable)})
            allowed_edges = [e for e in c.edges if e.source in readable]
            summary, sources = summarise(allowed_edges), readable
        allowed_graph = GraphIndex([g.docs[s] for s in readable]) if readable else None
        neighbours = allowed_graph.neighbours(entity) if allowed_graph else set()
        return GraphAnswer(summary, sources, neighbours, events)
