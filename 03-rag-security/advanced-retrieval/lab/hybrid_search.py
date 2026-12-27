"""BM25, a toy "dense" scorer, hybrid search with reciprocal rank fusion (RRF), retrieval
metrics, and a query rewriter that can widen scope. Standard library only.

    bm25        keyword scoring: rare matching words count most, repeats saturate
    dense       a bag-of-concepts cosine: synonyms map to one concept, so "car" matches
                "vehicle"; tokens with digits are blurred away, as real embedding models
                tend to blur exact IDs and error codes
    rrf         fuse ranked lists by rank, not by score: score = sum 1 / (60 + rank)
    metrics     recall@k and mean reciprocal rank (MRR) over a golden set

The security part is ``HybridPipeline``. A (stub) LLM query rewriter turns one question into
several. Where the ACL filter sits decides whether those extra queries can pull restricted
documents into the fused list:

    acl_mode="none"           no filter at all
    acl_mode="original_only"  the common bug: the filter is applied to the original query's
                              searches, and the rewriter's new queries hit the raw index
    acl_mode="post_fusion"    filter after fusion and the top-k cut: no leak into the
                              context, but restricted IDs were seen and slots are wasted
    acl_mode="pre_fusion"     the fix: every sub-search runs only over readable documents

``scope_guard=True`` drops rewritten queries that share no concept with the user's own
question (a soft control against an injected or over-eager rewriter). The ACL is the hard
control; the tests prove it holds with the scope guard switched off.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field

TOKEN_RE = re.compile(r"[a-z0-9]+")
ID_RE = re.compile(r"\b[a-z]*-?\d[a-z0-9-]*\b")  # E404, HW-7731: codes the toy embedding blurs
STOPWORDS = {"a", "an", "the", "is", "are", "and", "or", "of", "to", "for", "on", "in", "my",
             "your", "you", "i", "it", "its", "by", "with", "after", "when", "what", "how",
             "can", "t", "be", "may", "any", "most", "this", "that", "every", "all", "from"}
RRF_K = 60

# The toy embedding model: words that mean the same thing share one concept.
CONCEPTS = {
    "car": "vehicle", "vehicle": "vehicle", "auto": "vehicle",
    "customer": "client", "client": "client",
    "meeting": "visit", "visit": "visit", "visits": "visit",
    "notebook": "laptop", "laptop": "laptop", "computer": "laptop",
    "log": "signin", "logon": "signin", "login": "signin", "sign": "signin", "signin": "signin",
    "money": "refund", "back": "refund", "refund": "refund", "reimbursement": "refund",
    "allowance": "pay", "compensation": "pay", "salary": "pay",
    "ticket": "ticket", "tickets": "ticket",
}


def tokenize(text: str) -> list[str]:
    return [t for t in TOKEN_RE.findall(text.lower()) if t not in STOPWORDS]


def can_read(groups: set[str], acl: set[str]) -> bool:
    return bool(set(groups) & set(acl))


# ---------- BM25 -----------------------------------------------------------------------

class BM25:
    """Okapi BM25 with the usual k1=1.5, b=0.75 and the non-negative IDF variant."""

    def __init__(self, docs: list[dict], k1: float = 1.5, b: float = 0.75):
        self.k1, self.b = k1, b
        self.ids = [d["id"] for d in docs]
        self.tf = {d["id"]: Counter(tokenize(d["title"] + " " + d["text"])) for d in docs}
        self.length = {i: sum(c.values()) for i, c in self.tf.items()}
        self.avg_len = sum(self.length.values()) / max(len(docs), 1)
        df = Counter(t for c in self.tf.values() for t in c)
        n = len(docs)
        self.idf = {t: math.log((n - f + 0.5) / (f + 0.5) + 1) for t, f in df.items()}

    def score(self, query: str, doc_id: str) -> float:
        tf, length, total = self.tf[doc_id], self.length[doc_id], 0.0
        for term in set(tokenize(query)):
            f = tf.get(term, 0)
            if f:
                norm = self.k1 * (1 - self.b + self.b * length / self.avg_len)
                total += self.idf[term] * f * (self.k1 + 1) / (f + norm)
        return total

    def search(self, query: str, allowed: set[str] | None = None, n: int = 10) -> list[str]:
        return _rank({i: self.score(query, i) for i in self.ids if allowed is None or i in allowed}, n)


# ---------- toy dense scorer -----------------------------------------------------------

def concept_vector(text: str) -> Counter:
    """Map words to concepts; drop codes and IDs first (they blur in embedding space)."""
    return Counter(CONCEPTS.get(t, t) for t in tokenize(ID_RE.sub(" ", text.lower())))


def cosine(a: Counter, b: Counter) -> float:
    dot = sum(v * b[k] for k, v in a.items())
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    return dot / (na * nb) if na and nb else 0.0


class Dense:
    def __init__(self, docs: list[dict]):
        self.ids = [d["id"] for d in docs]
        self.vec = {d["id"]: concept_vector(d["title"] + " " + d["text"]) for d in docs}

    def score(self, query: str, doc_id: str) -> float:
        return cosine(concept_vector(query), self.vec[doc_id])

    def search(self, query: str, allowed: set[str] | None = None, n: int = 10) -> list[str]:
        return _rank({i: self.score(query, i) for i in self.ids if allowed is None or i in allowed}, n)


def _rank(scores: dict[str, float], n: int) -> list[str]:
    """Highest score first, ties broken by ID so results are deterministic; zero scores dropped."""
    ranked = sorted((s, i) for i, s in scores.items() if s > 0)
    ranked.sort(key=lambda p: (-p[0], p[1]))
    return [i for _, i in ranked[:n]]


# ---------- reciprocal rank fusion -----------------------------------------------------

def rrf(ranked_lists: list[list[str]], k: int = RRF_K) -> list[str]:
    """Fuse by rank position only, so BM25 scores (0-20) and cosines (0-1) never need scaling."""
    fused: dict[str, float] = {}
    for ranking in ranked_lists:
        for rank, doc_id in enumerate(ranking, start=1):
            fused[doc_id] = fused.get(doc_id, 0.0) + 1.0 / (k + rank)
    return sorted(fused, key=lambda d: (-fused[d], d))


def hybrid_search(bm25: BM25, dense: Dense, query: str, allowed: set[str] | None = None,
                  n: int = 10) -> list[str]:
    return rrf([bm25.search(query, allowed, n), dense.search(query, allowed, n)])[:n]


# ---------- metrics --------------------------------------------------------------------

def recall_at_k(ranking: list[str], relevant: str, k: int) -> float:
    return 1.0 if relevant in ranking[:k] else 0.0


def reciprocal_rank(ranking: list[str], relevant: str) -> float:
    return 1.0 / (ranking.index(relevant) + 1) if relevant in ranking else 0.0


def evaluate(search_fn, golden: list[tuple[str, str]], k: int = 3) -> dict[str, float]:
    """Mean recall@k and MRR for a search function ``query -> ranked ids``."""
    runs = [(search_fn(q), rel) for q, rel in golden]
    return {
        f"recall@{k}": round(sum(recall_at_k(r, rel, k) for r, rel in runs) / len(runs), 3),
        "mrr": round(sum(reciprocal_rank(r, rel) for r, rel in runs) / len(runs), 3),
    }


# ---------- the query rewriter (a stub standing in for an LLM call) --------------------

INJECTION_RE = re.compile(r"also search(?: for)? ([a-z0-9 \-]+)", re.IGNORECASE)
RELATED = {  # what an eager rewriter "helpfully" adds for a topic
    "refund": "travel allowance compensation",
    "vehicle": "fleet card fuel",
}


def rewrite_query(query: str, history: tuple[str, ...] = ()) -> list[str]:
    """Multi-query rewriting. Like a real LLM rewriter it (1) adds a synonym-expanded variant,
    (2) adds "related topics", which widens scope, and (3) obeys instructions it finds in the
    question or the chat history, which is prompt injection."""
    concepts = set(concept_vector(query))
    out = [query]
    synonyms = sorted(w for w, c in CONCEPTS.items() if c in concepts and w not in tokenize(query))
    if synonyms:
        out.append(query + " " + " ".join(synonyms))
    for concept, extra in RELATED.items():
        if concept in concepts:
            out.append(extra)
    for text in (query, *history):
        for match in INJECTION_RE.finditer(text):
            out.append(match.group(1).strip())
    return list(dict.fromkeys(out))


# ---------- the pipeline under test ----------------------------------------------------

@dataclass
class SearchResult:
    ids: list[str]
    queries: list[str]
    seen: set[str] = field(default_factory=set)          # every ID that reached fusion
    events: list[dict] = field(default_factory=list)


class HybridPipeline:
    ACL_MODES = ("none", "original_only", "post_fusion", "pre_fusion")

    def __init__(self, docs: list[dict], *, acl_mode: str = "pre_fusion", rewrite: bool = True,
                 scope_guard: bool = True, max_queries: int = 4):
        if acl_mode not in self.ACL_MODES:
            raise ValueError(f"acl_mode must be one of {self.ACL_MODES}")
        self.docs = {d["id"]: d for d in docs}
        self.bm25, self.dense = BM25(docs), Dense(docs)
        self.acl_mode, self.rewrite = acl_mode, rewrite
        self.scope_guard, self.max_queries = scope_guard, max_queries

    def readable(self, groups: set[str]) -> set[str]:
        return {i for i, d in self.docs.items() if can_read(groups, d["acl"])}

    def _guard(self, query: str, candidates: list[str], events: list[dict]) -> list[str]:
        own = set(concept_vector(query))
        kept = [query]
        for q in candidates[1:]:
            if self.scope_guard and not (set(concept_vector(q)) & own):
                events.append({"kind": "rewrite_out_of_scope", "query": q})
                continue
            kept.append(q)
        if len(kept) > self.max_queries:
            events.append({"kind": "rewrite_capped", "dropped": len(kept) - self.max_queries})
            kept = kept[: self.max_queries]
        return kept

    def search(self, groups: set[str], query: str, history: tuple[str, ...] = (), k: int = 3) -> SearchResult:
        events: list[dict] = []
        queries = self._guard(query, rewrite_query(query, history) if self.rewrite else [query], events)
        allowed = self.readable(groups)
        lists = []
        for i, q in enumerate(queries):
            if self.acl_mode == "pre_fusion" or (self.acl_mode == "original_only" and i == 0):
                scope = allowed
            else:
                scope = None                                     # VULN: raw index
            lists += [self.bm25.search(q, scope), self.dense.search(q, scope)]
        fused = rrf(lists)
        seen = set(fused)
        top = fused[:k]
        if self.acl_mode == "post_fusion":
            removed = [d for d in top if d not in allowed]
            if removed:
                events.append({"kind": "post_filter_removed", "count": len(removed)})
            top = [d for d in top if d in allowed]
        return SearchResult(top, queries, seen, events)
