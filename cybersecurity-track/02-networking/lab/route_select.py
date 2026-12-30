"""Route selection simulator for lesson 11: which route does a router really use?

Two separate decisions, in this order of importance for the packet:

1. **Building the routing table (RIB).** Several sources (connected, static, OSPF, EIGRP, BGP, RIP)
   may offer a route to the *same* prefix. The router installs the one with the lowest
   **administrative distance (AD)**. If one source offers several routes to that prefix, the lowest
   **metric** wins; equal metrics are kept side by side (ECMP).
2. **Forwarding a packet.** Among the installed prefixes that contain the destination, the
   **longest prefix** (most specific) wins. AD and metric are not looked at again here, so a /26
   learned from RIP (AD 120) beats a /24 learned from EIGRP (AD 90).

The AD values below are common vendor defaults (Cisco IOS-style). Other vendors use other numbers,
and every value can be changed by configuration (a "floating static" route is a static route given a
high AD on purpose, so it only takes over when the dynamic route disappears).

Standard library only. Documentation address ranges only.
"""

import ipaddress
import sys
from dataclasses import dataclass, field

__all__ = ["DEFAULT_AD", "UNUSABLE_AD", "Route", "Rib", "build_rib", "lookup", "Decision", "explain"]

DEFAULT_AD = {
    "connected": 0,
    "static": 1,
    "ebgp": 20,
    "eigrp": 90,
    "ospf": 110,
    "isis": 115,
    "rip": 120,
    "eigrp_external": 170,
    "ibgp": 200,
}
UNUSABLE_AD = 255  # never installed


@dataclass(frozen=True)
class Route:
    prefix: str
    next_hop: str
    source: str
    metric: int = 0
    ad: int = -1          # -1 means "use DEFAULT_AD for the source"

    @property
    def network(self):
        return ipaddress.ip_network(self.prefix, strict=True)

    @property
    def distance(self) -> int:
        if self.ad >= 0:
            return self.ad
        if self.source not in DEFAULT_AD:
            raise ValueError(f"unknown route source {self.source!r}: give an explicit ad")
        return DEFAULT_AD[self.source]

    def label(self) -> str:
        return f"{self.prefix} via {self.next_hop} [{self.source} AD {self.distance}/metric {self.metric}]"


@dataclass
class Rib:
    installed: dict = field(default_factory=dict)   # network -> list[Route] (more than one = ECMP)
    rejected: list = field(default_factory=list)    # (Route, reason)
    notes: list = field(default_factory=list)


def build_rib(routes) -> Rib:
    """Choose, per prefix, the routes that go into the routing table."""
    rib = Rib()
    by_prefix: dict = {}
    for r in routes:
        if r.distance >= UNUSABLE_AD:
            rib.rejected.append((r, "AD 255: the router treats this source as unusable"))
            continue
        by_prefix.setdefault(r.network, []).append(r)

    for net, offers in by_prefix.items():
        best_ad = min(r.distance for r in offers)
        same_ad = [r for r in offers if r.distance == best_ad]
        for r in offers:
            if r.distance != best_ad:
                rib.rejected.append((r, f"AD {r.distance} loses to AD {best_ad} for the same prefix {net}"))
        sources = {r.source for r in same_ad}
        if len(sources) > 1:
            rib.notes.append(f"{net}: sources {sorted(sources)} tie on AD {best_ad}; real routers apply "
                             "vendor-specific tie-breaks, this simulator compares metrics")
        best_metric = min(r.metric for r in same_ad)
        winners = [r for r in same_ad if r.metric == best_metric]
        for r in same_ad:
            if r.metric != best_metric:
                rib.rejected.append((r, f"metric {r.metric} loses to metric {best_metric} (same source and AD)"))
        if len(winners) > 1:
            rib.notes.append(f"{net}: {len(winners)} equal-cost paths installed (ECMP, flows are hashed across them)")
        rib.installed[net] = winners
    return rib


@dataclass
class Decision:
    destination: str
    chosen: list           # list[Route]; empty means no route
    matched: list          # installed networks that contain the destination, longest first
    reason: str

    @property
    def next_hops(self) -> list:
        return [r.next_hop for r in self.chosen]


def lookup(rib: Rib, destination: str) -> Decision:
    """Longest prefix match over the installed routes."""
    dst = ipaddress.ip_address(destination)
    matched = sorted((n for n in rib.installed if n.version == dst.version and dst in n),
                     key=lambda n: n.prefixlen, reverse=True)
    if not matched:
        return Decision(destination, [], [], "no matching route and no default route: packet dropped "
                                             "(ICMP destination unreachable)")
    best = matched[0]
    chosen = rib.installed[best]
    if len(matched) == 1:
        reason = f"only {best} matches"
    else:
        others = ", ".join(str(n) for n in matched[1:])
        reason = f"{best} is the longest match (/{best.prefixlen}); also matched: {others}"
    return Decision(destination, chosen, [str(n) for n in matched], reason)


def explain(routes, destination: str) -> list:
    """Human-readable walk-through: what was installed, what was rejected, what the packet uses."""
    rib = build_rib(routes)
    lines = ["routing table (RIB):"]
    for net in sorted(rib.installed, key=lambda n: (n.version, n.prefixlen, int(n.network_address))):
        for r in rib.installed[net]:
            lines.append(f"  installed {r.label()}")
    for r, why in rib.rejected:
        lines.append(f"  rejected  {r.label()}: {why}")
    for note in rib.notes:
        lines.append(f"  note      {note}")
    d = lookup(rib, destination)
    if d.chosen:
        lines.append(f"packet to {destination}: next hop {', '.join(d.next_hops)} ({d.reason})")
    else:
        lines.append(f"packet to {destination}: {d.reason}")
    return lines


def _demo() -> None:
    routes = [
        Route("0.0.0.0/0", "203.0.113.1", "static"),
        Route("192.0.2.0/24", "198.51.100.2", "ospf", metric=20),
        Route("192.0.2.0/24", "198.51.100.5", "ospf", metric=30),
        Route("192.0.2.0/24", "198.51.100.3", "eigrp", metric=3072),
        Route("192.0.2.64/26", "198.51.100.4", "rip", metric=2),
    ]
    print("\n".join(explain(routes, sys.argv[1] if len(sys.argv) > 1 else "192.0.2.77")))


if __name__ == "__main__":
    _demo()
