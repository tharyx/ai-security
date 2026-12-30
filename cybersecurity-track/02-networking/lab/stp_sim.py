"""Spanning Tree (classic 802.1D logic) simulator: root bridge, root ports, designated and blocked ports.

It answers the questions a Network+ STP item asks, and the ones you ask when an AI tool or a
colleague says "the core switch is the root":

    1. Which bridge is the root?        lowest bridge ID = (priority, MAC)
    2. Which port is each root port?    lowest root path cost, then sender bridge ID, then sender port ID
    3. Which end of each link forwards? lower (root path cost, bridge ID, port ID) is designated
    4. Everything else blocks.          that is what stops the loop

It also shows what a rogue switch with priority 0 does, and how BPDU guard and root guard stop it.
Point-to-point links only (no hubs), one VLAN / one instance, standard library only, fake MACs.

    .venv/Scripts/python cybersecurity-track/02-networking/lab/demo_ops.py
"""

from dataclasses import dataclass, field

__all__ = ["Bridge", "Link", "StpResult", "port_cost", "elect", "has_loop", "rogue_switch_check",
           "classic_convergence_seconds", "SHORT_COSTS", "LONG_COSTS"]

# Classic "short" path costs (802.1D-1998 table, still the default on many switches).
SHORT_COSTS = {10: 100, 100: 19, 1000: 4, 10000: 2}
# "Long" path costs (802.1t / 802.1D-2004): 20,000,000 divided by the speed in Mbps.
LONG_COSTS = {10: 2_000_000, 100: 200_000, 1000: 20_000, 10000: 2_000, 25000: 800,
              40000: 500, 100000: 200}

DEFAULT_PRIORITY = 32768      # must be a multiple of 4096 on switches with the extended system ID
DEFAULT_PORT_PRIORITY = 128


@dataclass(frozen=True)
class Bridge:
    name: str
    priority: int
    mac: str              # "02:00:00:00:00:0a" style; locally administered fake MACs in this lab

    @property
    def bridge_id(self) -> tuple:
        """Lower is better: priority first, MAC address breaks the tie."""
        return (self.priority, int(self.mac.replace(":", "").replace("-", ""), 16))


@dataclass(frozen=True)
class Link:
    a: str
    a_port: int
    b: str
    b_port: int
    speed_mbps: int = 1000


@dataclass
class StpResult:
    root: str
    root_cost: dict            # bridge -> root path cost
    root_port: dict            # bridge -> port number (the root bridge has none)
    port_role: dict = field(default_factory=dict)   # (bridge, port) -> "root" | "designated" | "blocking"

    def blocked(self) -> list:
        return sorted(k for k, v in self.port_role.items() if v == "blocking")

    def forwarding_links(self, links) -> list:
        return [ln for ln in links
                if self.port_role[(ln.a, ln.a_port)] != "blocking"
                and self.port_role[(ln.b, ln.b_port)] != "blocking"]


def port_cost(speed_mbps: int, method: str = "short") -> int:
    table = SHORT_COSTS if method == "short" else LONG_COSTS
    if speed_mbps not in table:
        raise ValueError(f"no {method} path cost for {speed_mbps} Mbps")
    return table[speed_mbps]


def _check_priority(b: Bridge) -> None:
    if not 0 <= b.priority <= 61440 or b.priority % 4096:
        raise ValueError(f"{b.name}: priority {b.priority} must be 0..61440 in steps of 4096")


def _port_id(port: int) -> tuple:
    return (DEFAULT_PORT_PRIORITY, port)


def elect(bridges, links, method: str = "short") -> StpResult:
    """Run the election and return every port's role."""
    by_name = {b.name: b for b in bridges}
    for b in bridges:
        _check_priority(b)
    for ln in links:
        if ln.a not in by_name or ln.b not in by_name:
            raise ValueError(f"link {ln} names an unknown bridge")

    root = min(bridges, key=lambda b: b.bridge_id).name

    # Root path cost: shortest path (sum of the receiving port costs) from every bridge to the root.
    inf = float("inf")
    cost = {b.name: inf for b in bridges}
    cost[root] = 0
    for _ in range(len(bridges)):          # Bellman-Ford style relaxation; the graphs here are tiny
        changed = False
        for ln in links:
            c = port_cost(ln.speed_mbps, method)
            for x, y in ((ln.a, ln.b), (ln.b, ln.a)):
                if cost[y] + c < cost[x]:
                    cost[x] = cost[y] + c
                    changed = True
        if not changed:
            break

    # Root port: the port that receives the best BPDU.
    root_port = {}
    for b in bridges:
        if b.name == root or cost[b.name] == inf:
            continue
        candidates = []
        for ln in links:
            for me, my_port, peer, peer_port in ((ln.a, ln.a_port, ln.b, ln.b_port),
                                                  (ln.b, ln.b_port, ln.a, ln.a_port)):
                if me == b.name and cost[peer] != inf:
                    offered = cost[peer] + port_cost(ln.speed_mbps, method)
                    candidates.append(((offered, by_name[peer].bridge_id, _port_id(peer_port),
                                        _port_id(my_port)), my_port))
        root_port[b.name] = min(candidates)[1]

    # Designated port per link: the end that sends the better BPDU onto that segment.
    role = {}
    for ln in links:
        va = (cost[ln.a], by_name[ln.a].bridge_id, _port_id(ln.a_port))
        vb = (cost[ln.b], by_name[ln.b].bridge_id, _port_id(ln.b_port))
        (win, win_port), (lose, lose_port) = (((ln.a, ln.a_port), (ln.b, ln.b_port)) if va < vb
                                              else ((ln.b, ln.b_port), (ln.a, ln.a_port)))
        role[(win, win_port)] = "designated"
        role[(lose, lose_port)] = "root" if root_port.get(lose) == lose_port else "blocking"
    return StpResult(root=root, root_cost=dict(cost), root_port=root_port, port_role=role)


def has_loop(bridges, links) -> bool:
    """True if the physical topology has a loop (what happens with STP switched off)."""
    parent = {b.name: b.name for b in bridges}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for ln in links:
        ra, rb = find(ln.a), find(ln.b)
        if ra == rb:
            return True
        parent[ra] = rb
    return False


def rogue_switch_check(bridges, links, rogue: Bridge, attach_to: str, port: int,
                       bpdu_guard: bool = False, root_guard: bool = False) -> dict:
    """Plug a rogue switch into `attach_to`:`port` and say what happens.

    bpdu_guard: the port is an edge/access port that must never receive a BPDU -> err-disabled.
    root_guard: the port may receive BPDUs but never a better one than the current root's
                -> root-inconsistent (blocked) while the superior BPDUs keep coming.
    """
    before = elect(bridges, links)
    if bpdu_guard:
        return {"outcome": "err-disabled", "port": (attach_to, port), "root": before.root,
                "detail": f"BPDU guard shut {attach_to} port {port} on the first BPDU"}
    superior = rogue.bridge_id < next(b for b in bridges if b.name == before.root).bridge_id
    if root_guard and superior:
        return {"outcome": "root-inconsistent", "port": (attach_to, port), "root": before.root,
                "detail": f"root guard blocked {attach_to} port {port}: superior BPDU from {rogue.name}"}
    # Rogue uplink port number 1 is arbitrary: it is the rogue's only port.
    after = elect(list(bridges) + [rogue], list(links) + [Link(attach_to, port, rogue.name, 1)])
    return {"outcome": "new-root" if after.root == rogue.name else "joined", "port": (attach_to, port),
            "root": after.root, "detail": f"root was {before.root}, now {after.root}"}


def classic_convergence_seconds(hello: int = 2, forward_delay: int = 15, max_age: int = 20,
                                indirect_failure: bool = True) -> int:
    """802.1D timers: max age (only when the failure is not seen directly) + listening + learning.

    The hello timer does not add to the total; it is accepted only to show the default (2 s).
    """
    del hello
    return (max_age if indirect_failure else 0) + 2 * forward_delay
