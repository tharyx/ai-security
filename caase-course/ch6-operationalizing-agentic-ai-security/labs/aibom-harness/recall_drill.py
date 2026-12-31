"""Poisoned-dataset recall drill and model pedigree walk, over a FAKE lineage graph.

Drill: a supplier tells you "dataset D, versions X and Y, is poisoned". You must
(1) isolate, (2) walk the lineage (AI-BOM relationships) from the poisoned versions to
EVERY directly and indirectly affected artefact, and (3) produce a recall list with an
owner, the serving endpoints to isolate and the rebuild action for each one.

Indirect paths are where drills fail. The poison travels through:

    trained_on / fine_tune   dataset -> model           (direct)
    adapter                  model -> LoRA adapter on top of it
    quantised                model -> smaller copy of the same weights
    distilled                teacher -> student trained on the teacher's outputs
    merged                   parents -> one merged model (one bad parent is enough)
    generated                model -> synthetic dataset it wrote -> models trained on that
    indexed                  dataset -> RAG index built from it
    serves                   model -> endpoint

Pedigree walk: every derivation hop records the parent's hash, the child's hash and a hop
hash over (parent hash, relation, child hash, recipe hash). Walking from a deployed model
back to its roots and re-hashing each hop proves the chain was not edited and that the
files you hold are the ones the record describes.

Standard library only, offline, deterministic. All names and hashes are FAKE; hashes are
built at runtime from labels.
"""

import hashlib
from collections import deque
from dataclasses import dataclass

ACTIONS = {
    "trained_on": "retrain on a clean dataset version (or roll back)",
    "fine_tune": "retrain on a clean dataset version (or roll back)",
    "adapter": "rebuild the adapter on a clean base",
    "quantised": "re-quantise from the rebuilt clean model",
    "distilled": "re-distil from a clean teacher",
    "merged": "re-merge without the affected parent",
    "generated": "quarantine the dataset: it was written by an affected model",
    "indexed": "re-index from a clean source",
    "trained_on_generated": "retrain without the affected synthetic dataset",
}


def fake_digest(label: str) -> str:
    return hashlib.sha256(("lab-artefact:" + label).encode()).hexdigest()


def hop_hash(parent_sha: str, relation: str, child_sha: str, recipe_sha: str) -> str:
    return hashlib.sha256("|".join((parent_sha, relation, child_sha, recipe_sha)).encode()).hexdigest()


def family(node: str) -> str:
    return node.rsplit("@", 1)[0]


@dataclass(frozen=True)
class RecallItem:
    node: str
    kind: str
    hops: int
    path: tuple
    relation: str
    owner: str
    endpoints: tuple
    action: str
    rollback_to: str


def sample_lineage() -> dict:
    """ACME's AI-BOM relationships, as a graph. Each edge is one derivation hop."""
    nodes = {
        "ds:vendor-intent@3.0": ("dataset", "data-eng"),
        "ds:vendor-intent@3.1": ("dataset", "data-eng"),
        "ds:vendor-intent@3.2": ("dataset", "data-eng"),
        "ds:hindi-tickets@1": ("dataset", "data-eng"),
        "ds:hr-docs@1": ("dataset", "people-ops"),
        "ds:synthetic-faq@1": ("dataset", "support-ml"),
        "model:base-llm@1": ("model", "vendor"),
        "model:support-ft@1": ("model", "support-ml"),
        "model:support-ft@2": ("model", "support-ml"),
        "adapter:support-lora-hi@1": ("adapter", "support-ml"),
        "model:support-ft-q4@2": ("model", "platform"),
        "model:triage-small@1": ("model", "soc-ml"),
        "model:hr-ft@1": ("model", "people-ops"),
        "model:merged-helpdesk@1": ("model", "support-ml"),
        "model:faq-bot@1": ("model", "support-ml"),
        "model:mystery-ft@1": ("model", "unknown"),
        "index:kb-index@4": ("index", "search-team"),
        "endpoint:support-chat": ("endpoint", "platform"),
        "endpoint:triage-api": ("endpoint", "soc-ml"),
        "endpoint:faq": ("endpoint", "support-ml"),
        "endpoint:legacy-chat": ("endpoint", "platform"),
        "endpoint:hr-assistant": ("endpoint", "people-ops"),
        "endpoint:kb-search": ("endpoint", "search-team"),
    }
    edges = [
        ("model:base-llm@1", "model:support-ft@1", "fine_tune"),
        ("ds:vendor-intent@3.0", "model:support-ft@1", "fine_tune"),
        ("model:base-llm@1", "model:support-ft@2", "fine_tune"),
        ("ds:vendor-intent@3.1", "model:support-ft@2", "fine_tune"),
        ("model:support-ft@2", "adapter:support-lora-hi@1", "adapter"),
        ("ds:hindi-tickets@1", "adapter:support-lora-hi@1", "trained_on"),
        ("model:support-ft@2", "model:support-ft-q4@2", "quantised"),
        ("model:support-ft@2", "model:triage-small@1", "distilled"),
        ("model:base-llm@1", "model:hr-ft@1", "fine_tune"),
        ("ds:hr-docs@1", "model:hr-ft@1", "fine_tune"),
        ("model:support-ft@2", "model:merged-helpdesk@1", "merged"),
        ("model:hr-ft@1", "model:merged-helpdesk@1", "merged"),
        ("model:support-ft@2", "ds:synthetic-faq@1", "generated"),
        ("ds:synthetic-faq@1", "model:faq-bot@1", "trained_on"),
        ("model:base-llm@1", "model:faq-bot@1", "fine_tune"),
        ("ds:vendor-intent@3.2", "index:kb-index@4", "indexed"),
        ("model:support-ft-q4@2", "endpoint:support-chat", "serves"),
        ("adapter:support-lora-hi@1", "endpoint:support-chat", "serves"),
        ("model:triage-small@1", "endpoint:triage-api", "serves"),
        ("model:faq-bot@1", "endpoint:faq", "serves"),
        ("model:support-ft@1", "endpoint:legacy-chat", "serves"),
        ("model:hr-ft@1", "endpoint:hr-assistant", "serves"),
        ("model:merged-helpdesk@1", "endpoint:hr-assistant", "serves"),
        ("index:kb-index@4", "endpoint:kb-search", "serves"),
        # model:mystery-ft@1 was found on a GPU node; nobody recorded what it was built from.
    ]
    hashes = {n: fake_digest(n) for n in nodes}
    hops = []
    for parent, child, rel in edges:
        recipe = fake_digest(f"recipe:{parent}->{child}")
        hops.append({"parent": parent, "child": child, "relation": rel,
                     "parent_sha256": hashes[parent], "child_sha256": hashes[child], "recipe_sha256": recipe,
                     "hop_sha256": hop_hash(hashes[parent], rel, hashes[child], recipe)})
    return {"nodes": {n: {"kind": k, "owner": o, "sha256": hashes[n]} for n, (k, o) in nodes.items()},
            "hops": hops}


def _children(lineage: dict) -> dict:
    out: dict = {}
    for h in lineage["hops"]:
        out.setdefault(h["parent"], []).append(h)
    return out


def _parents(lineage: dict) -> dict:
    out: dict = {}
    for h in lineage["hops"]:
        out.setdefault(h["child"], []).append(h)
    return out


def recall_list(lineage: dict, dataset: str, versions: list) -> dict:
    """Walk every hop downstream of the poisoned dataset versions; return the recall package."""
    nodes, kids = lineage["nodes"], _children(lineage)
    starts = [f"{dataset}@{v}" for v in versions if f"{dataset}@{v}" in nodes]
    seen = {s: (s,) for s in starts}
    queue = deque(starts)
    rel_into: dict = {}
    while queue:
        cur = queue.popleft()
        for h in kids.get(cur, []):
            child = h["child"]
            if child in seen:
                continue
            seen[child] = seen[cur] + (child,)
            rel = h["relation"]
            if rel == "trained_on" and nodes[cur]["kind"] == "dataset" and cur not in starts:
                rel = "trained_on_generated"
            rel_into[child] = rel
            queue.append(child)

    affected = {n for n in seen if n not in starts}
    endpoints = sorted(n for n in affected if nodes[n]["kind"] == "endpoint")
    items = []
    for n in sorted(affected - set(endpoints), key=lambda x: (len(seen[x]), x)):
        serves = tuple(sorted(h["child"] for h in kids.get(n, []) if h["relation"] == "serves"))
        clean_versions = sorted(m for m in nodes if family(m) == family(n) and m != n and m not in affected
                                and nodes[m]["kind"] == nodes[n]["kind"])
        items.append(RecallItem(n, nodes[n]["kind"], len(seen[n]) - 1, seen[n], rel_into[n], nodes[n]["owner"],
                                serves, ACTIONS[rel_into[n]], clean_versions[-1] if clean_versions else ""))
    parents = _parents(lineage)
    unknown = sorted(n for n, meta in nodes.items()
                     if meta["kind"] in {"model", "adapter"} and n not in parents and meta["owner"] != "vendor")
    return {"notice": starts, "isolate": endpoints, "recall": items, "cannot_rule_out": unknown,
            "direct": sorted(i.node for i in items if i.hops == 1),
            "indirect": sorted(i.node for i in items if i.hops > 1)}


def pedigree(lineage: dict, node: str) -> list:
    """Every hop from ``node`` back to its roots (breadth first), nearest first."""
    parents, out, seen = _parents(lineage), [], {node}
    queue = deque([node])
    while queue:
        cur = queue.popleft()
        for h in sorted(parents.get(cur, []), key=lambda x: x["parent"]):
            out.append(h)
            if h["parent"] not in seen:
                seen.add(h["parent"])
                queue.append(h["parent"])
    return out


def verify_pedigree(lineage: dict, node: str, held_files: dict) -> list:
    """Re-hash each hop and compare with the files you actually hold (node -> sha256).

    Returns problems; an empty list means the whole chain checks out.
    """
    problems = []
    chain = pedigree(lineage, node)
    if not chain:
        problems.append(f"{node}: no pedigree recorded")
    for h in chain:
        expect = hop_hash(h["parent_sha256"], h["relation"], h["child_sha256"], h["recipe_sha256"])
        if expect != h["hop_sha256"]:
            problems.append(f"hop {h['parent']} -> {h['child']}: hop hash does not match its fields (record edited)")
        for side in ("parent", "child"):
            got = held_files.get(h[side])
            msg = f"{h[side]}: file hash differs from the pedigree record"
            if got is not None and got != h[f"{side}_sha256"] and msg not in problems:
                problems.append(msg)
    return problems


def main() -> None:
    lin = sample_lineage()
    r = recall_list(lin, "ds:vendor-intent", ["3.1", "3.2"])
    print("Supplier notice: ds:vendor-intent versions 3.1 and 3.2 are poisoned")
    print(f"  1. isolate endpoints: {r['isolate']}")
    print(f"  2. recall list ({len(r['recall'])} artefacts, {len(r['direct'])} direct, {len(r['indirect'])} indirect):")
    for i in r["recall"]:
        back = f"  roll back to {i.rollback_to}" if i.rollback_to else ""
        print(f"     hop {i.hops}  {i.node:<27} {i.relation:<21} owner={i.owner:<11} {i.action}{back}")
    print(f"  3. cannot rule out (no lineage recorded): {r['cannot_rule_out']}")
    print("\nPedigree walk for model:triage-small@1 (deployed on endpoint:triage-api)")
    for h in pedigree(lin, "model:triage-small@1"):
        print(f"  {h['parent']:<23} --{h['relation']:<10}--> {h['child']:<22} hop={h['hop_sha256'][:12]}")
    held = {n: m["sha256"] for n, m in lin["nodes"].items()}
    print(f"  verify with the files we hold: {verify_pedigree(lin, 'model:triage-small@1', held) or 'chain OK'}")
    held["model:support-ft@2"] = fake_digest("swapped teacher")
    print(f"  after the teacher file is swapped: {verify_pedigree(lin, 'model:triage-small@1', held)}")


if __name__ == "__main__":
    main()
