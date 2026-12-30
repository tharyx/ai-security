"""Diamond Model of Intrusion Analysis: build diamonds from alerts, pivot, cluster.

Offline and synthetic (lesson 03, section 2.8). The model comes from Caltagirone,
Pendergast and Betz (2013). Every intrusion EVENT has four core features:

    adversary ---- infrastructure
        |      \\  /     |
        |       \\/      |
    capability ----- victim

and meta-features: timestamp, phase, result, direction, methodology, resources.

What this lab does, in the order an analyst works:

  * ``from_alert``       put each alert field on the right vertex
                         (IP / domain -> infrastructure, hash / tool / technique
                         -> capability, host / user -> victim, attributed actor
                         -> adversary)
  * ``gaps``             an empty vertex is a question, and it tells you where to pivot
  * ``pivot``            find every event that shares one value (an IP, a hash)
  * ``activity_groups``  cluster events that share infrastructure or capability;
                         ``ignore`` drops shared indicators (CDN, shared hosting)
                         that would glue unrelated incidents together
  * ``activity_thread``  one victim's events in kill-chain order, plus the phases
                         in the middle that have no event yet (hypotheses to test)

An activity group is an analytic cluster, not an attribution. ``describe_group``
reports how many events carry an adversary name and from which source.

Run the demo:  python diamond.py
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path

CORE = ("adversary", "capability", "infrastructure", "victim")

# The paper lets you use any phased model; we use the Lockheed Martin Kill Chain (lesson 03, 2.4).
PHASES = (
    "reconnaissance", "weaponization", "delivery", "exploitation",
    "installation", "command-and-control", "actions-on-objectives",
)
RESULTS = ("success", "failure", "unknown")
# The seven direction values named in the paper.
DIRECTIONS = (
    "victim-to-infrastructure", "infrastructure-to-victim", "infrastructure-to-infrastructure",
    "adversary-to-infrastructure", "infrastructure-to-adversary", "bidirectional", "unknown",
)

# Which raw alert field belongs on which vertex.
FIELD_TO_VERTEX = {
    "src_ip": "infrastructure", "dst_ip": "infrastructure", "domain": "infrastructure",
    "sender_domain": "infrastructure",
    "file_hash": "capability", "tool": "capability", "technique": "capability",
    "host": "victim", "user": "victim",
    "actor": "adversary",
}

PIVOT_HINTS = {
    "adversary": "unknown adversary: pivot from infrastructure (registration, passive DNS, hosting) "
                 "or capability (code reuse) - and keep it unknown until the evidence says otherwise",
    "capability": "no capability: what ran or what technique was used? Check EDR process and file events",
    "infrastructure": "no infrastructure: which IP, domain or account did the adversary use? "
                      "Check proxy, DNS, firewall and sign-in logs",
    "victim": "no victim: which host, user or service was targeted? Check the asset inventory",
}


@dataclass(frozen=True)
class DiamondEvent:
    event_id: str
    timestamp: str
    adversary: tuple
    capability: tuple
    infrastructure: tuple
    victim: tuple
    phase: str
    result: str
    direction: str
    methodology: str
    resources: tuple = ()
    adversary_source: str = ""

    def vertex(self, name):
        if name not in CORE:
            raise ValueError(f"unknown vertex {name!r}; use one of {CORE}")
        return getattr(self, name)


def load_alerts(path=None):
    path = Path(path) if path else Path(__file__).resolve().parent / "diamond_events.json"
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data["alerts"], data.get("shared_infrastructure", {})


def from_alert(alert):
    """Map one SOC alert onto the four vertices and the meta-features."""
    for key, allowed in (("phase", PHASES), ("result", RESULTS), ("direction", DIRECTIONS)):
        value = alert.get(key, "unknown" if key != "phase" else None)
        if value not in allowed:
            raise ValueError(f"{alert.get('id')}: {key}={value!r} is not one of {allowed}")
    vertices = {v: [] for v in CORE}
    for field_name, vertex in FIELD_TO_VERTEX.items():
        value = alert.get(field_name)
        if value and value not in vertices[vertex]:
            vertices[vertex].append(value)
    return DiamondEvent(
        event_id=alert["id"],
        timestamp=alert["time"],
        adversary=tuple(vertices["adversary"]),
        capability=tuple(vertices["capability"]),
        infrastructure=tuple(vertices["infrastructure"]),
        victim=tuple(vertices["victim"]),
        phase=alert["phase"],
        result=alert.get("result", "unknown"),
        direction=alert.get("direction", "unknown"),
        methodology=alert.get("methodology", ""),
        resources=tuple(alert.get("resources", ())),
        adversary_source=alert.get("actor_source", ""),
    )


def gaps(event):
    """One line per empty core feature, with the pivot that could fill it."""
    return [f"{v}: {PIVOT_HINTS[v]}" for v in CORE if not event.vertex(v)]


def pivot(events, value, vertices=CORE):
    """Every (event_id, vertex) that contains ``value``: the basic analytic pivot."""
    return [(e.event_id, v) for e in events for v in vertices if value in e.vertex(v)]


ATTACK_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


def _shared_values(events, vertices, ignore, link_techniques=False):
    index = {}
    for e in events:
        for v in vertices:
            for value in e.vertex(v):
                if value in ignore:
                    continue
                if not link_techniques and ATTACK_ID.match(value):
                    continue  # thousands of unrelated intrusions share T1071.001
                index.setdefault(value, []).append(e.event_id)
    return index


def activity_groups(events, vertices=("infrastructure", "capability"), ignore=(), link_techniques=False):
    """Cluster events that share any value on the chosen vertices (union-find).

    Returns a sorted list of sorted event-id lists. Values in ``ignore`` never
    link two events (use it for shared hosting, CDNs, cloud provider ranges and
    common tools such as powershell.exe). ATT&CK technique IDs do not link
    events unless ``link_techniques`` is set: a technique describes behaviour
    that many unrelated adversaries share, so on its own it proves nothing.
    """
    parent = {e.event_id: e.event_id for e in events}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for ids in _shared_values(events, vertices, set(ignore), link_techniques).values():
        for other in ids[1:]:
            ra, rb = find(ids[0]), find(other)
            if ra != rb:
                parent[max(ra, rb)] = min(ra, rb)
    groups = {}
    for e in events:
        groups.setdefault(find(e.event_id), []).append(e.event_id)
    return sorted(sorted(g) for g in groups.values())


def links(events, group, vertices=("infrastructure", "capability"), ignore=(), link_techniques=False):
    """The shared values that hold one group together: {value: [event ids]}."""
    members = [e for e in events if e.event_id in group]
    shared = _shared_values(members, vertices, set(ignore), link_techniques)
    return {k: v for k, v in sorted(shared.items()) if len(v) > 1}


def describe_group(events, group):
    members = [e for e in events if e.event_id in group]
    victims = sorted({v for e in members for v in e.victim})
    named = [(e.event_id, a, e.adversary_source or "no source given")
             for e in members for a in e.adversary]
    return {
        "events": sorted(group),
        "victims": victims,
        "adversary_claims": named,
        "attribution": (
            "none: this is a cluster of related activity, not a named adversary"
            if not named else
            f"{len(named)} of {len(members)} events carry an adversary name; treat it as a lead, not a fact"
        ),
    }


def activity_thread(events, victim):
    """One victim's events ordered by kill-chain phase, then time, plus missing middle phases."""
    mine = [e for e in events if victim in e.victim]
    mine.sort(key=lambda e: (PHASES.index(e.phase), e.timestamp))
    seen = [PHASES.index(e.phase) for e in mine]
    missing = []
    if seen:
        missing = [PHASES[i] for i in range(min(seen), max(seen) + 1) if i not in seen]
    return {"victim": victim, "events": [e.event_id for e in mine], "missing_phases": missing}


def render(event):
    def show(values):
        return ", ".join(values) if values else "?"
    return "\n".join([
        f"[{event.event_id}] {event.timestamp}  phase={event.phase}  result={event.result}  "
        f"direction={event.direction}",
        f"  adversary      : {show(event.adversary)}",
        f"  capability     : {show(event.capability)}",
        f"  infrastructure : {show(event.infrastructure)}",
        f"  victim         : {show(event.victim)}",
        f"  methodology    : {event.methodology or '?'}",
    ])


def main():
    alerts, shared = load_alerts()
    events = [from_alert(a) for a in alerts]
    print("=== ONE DIAMOND PER ALERT (first three) ===")
    for e in events[:3]:
        print(render(e))
    print("\n=== GAPS IN A-2004 (where to pivot next) ===")
    for line in gaps(events[3]):
        print(" -", line)
    print("\n=== PIVOT ON 203.0.113.77 ===")
    print(pivot(events, "203.0.113.77"))
    print("\n=== ACTIVITY GROUPS, NAIVE (shared hosting address counted) ===")
    for g in activity_groups(events):
        print(" ", g)
    print("\n=== ACTIVITY GROUPS, shared hosting ignored:", ", ".join(shared), "===")
    groups = activity_groups(events, ignore=shared)
    for g in groups:
        print(" ", g)
    big = max(groups, key=len)
    print("\n=== WHAT HOLDS THE BIG GROUP TOGETHER ===")
    for value, ids in links(events, big, ignore=shared).items():
        print(f"  {value:24} {ids}")
    for key, value in describe_group(events, big).items():
        print(f"  {key}: {value}")
    print("\n=== ACTIVITY THREAD FOR WS-FIN-03 ===")
    print(activity_thread(events, "WS-FIN-03"))


if __name__ == "__main__":
    main()
