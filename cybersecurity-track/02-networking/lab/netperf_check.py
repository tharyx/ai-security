"""Performance troubleshooting checks for lesson 11: duplex, interface counters, MTU, QoS, voice, TCP.

Each function takes the kind of data you would copy from a switch, a monitoring tool or an AI
summary, and says what it means. Use it to check a claim such as "the link is fine, it is 1 Gbps"
or "the calls are choppy because of an attack" before you accept it.

    .venv/Scripts/python cybersecurity-track/02-networking/lab/netperf_check.py fixtures/qos_weak.json

Numbers used as targets (voice delay, jitter, loss, priority-queue share) are common design
guidance, not hard standards: check your vendor's and your voice provider's figures.
Standard library only. Fake devices, documentation IP ranges only.
"""

import json
import statistics
import sys
from dataclasses import dataclass
from pathlib import Path

__all__ = ["Port", "LinkResult", "negotiate", "diagnose_counters", "TUNNEL_OVERHEAD", "path_mtu",
           "send_packet", "Finding", "audit_qos", "audit_qos_file", "DSCP", "voice_quality",
           "jitter_ms", "bdp_bytes", "tcp_window_limit_mbps", "bottleneck"]

# ------------------------------------------------------------------ speed and duplex


@dataclass(frozen=True)
class Port:
    name: str
    speed: object = "auto"     # "auto" or 10 / 100 / 1000 (Mbps)
    duplex: str = "auto"       # "auto", "full" or "half"

    @property
    def autoneg(self) -> bool:
        return self.speed == "auto" and self.duplex == "auto"


@dataclass
class LinkResult:
    up: bool
    speed: object
    duplex_a: str
    duplex_b: str
    findings: list

    @property
    def mismatch(self) -> bool:
        return self.up and self.duplex_a != self.duplex_b


def _resolve(own: Port, peer: Port) -> tuple:
    """What one side ends up using, given what it sees from the peer."""
    if own.autoneg and peer.autoneg:
        return 1000, "full"
    if own.autoneg:
        # Parallel detection: the auto side can sense the peer's speed but not its duplex,
        # so it falls back to half duplex at 10/100.
        speed = peer.speed if peer.speed != "auto" else 1000
        return speed, ("full" if speed == 1000 else "half")
    speed = own.speed if own.speed != "auto" else (peer.speed if peer.speed != "auto" else 1000)
    duplex = own.duplex if own.duplex != "auto" else ("full" if speed == 1000 else "half")
    return speed, duplex


def negotiate(a: Port, b: Port) -> LinkResult:
    sa, da = _resolve(a, b)
    sb, db = _resolve(b, a)
    findings = []
    if sa != sb:
        findings.append(f"speed mismatch ({a.name} {sa}, {b.name} {sb}): the link stays down")
        return LinkResult(False, None, da, db, findings)
    if 1000 in (a.speed, b.speed):
        findings.append("1000BASE-T needs auto-negotiation; setting speed 1000 by hand is platform-specific "
                        "(many switches keep negotiating). Prefer auto on both ends")
    if a.autoneg != b.autoneg:
        auto_side = a.name if a.autoneg else b.name
        findings.append(f"one side fixed, one side auto: {auto_side} cannot learn the duplex and assumes half")
    if da != db:
        half = a.name if da == "half" else b.name
        full = b.name if da == "half" else a.name
        findings.append(f"duplex mismatch: {half} (half) logs late collisions; {full} (full) logs CRC/FCS "
                        "errors and runts. Ping works, throughput collapses under load")
    return LinkResult(True, sa, da, db, findings)


def diagnose_counters(c: dict) -> list:
    """Interface counters -> likely causes, most specific first."""
    out = []
    crc, runts = c.get("crc", 0), c.get("runts", 0)
    late, giants = c.get("late_collisions", 0), c.get("giants", 0)
    drops, util = c.get("output_drops", 0), c.get("utilization_pct", 0)
    if late:
        out.append("late collisions: this end is half duplex facing a full-duplex peer (duplex mismatch), "
                   "or the cable is too long")
    if (crc or runts) and not late:
        out.append("CRC errors / runts: the full-duplex end of a duplex mismatch, or a bad cable, "
                   "dirty fibre or interference")
    if giants:
        out.append("giants: frames larger than this port's MTU; check jumbo frame settings end to end")
    if drops and util >= 90:
        out.append("output drops at high utilisation: congestion at a bottleneck; add capacity or QoS so "
                   "the right traffic is dropped")
    elif drops:
        out.append("output drops at low average utilisation: microbursts or a queue too small; "
                   "look at shorter polling intervals")
    if not out:
        out.append("counters clean: look elsewhere (DNS, server, application, Wi-Fi)")
    return out


# ------------------------------------------------------------------ MTU

TUNNEL_OVERHEAD = {"pppoe": 8, "gre": 24, "vxlan": 50}


def path_mtu(link_mtus, *tunnels) -> int:
    """Smallest link MTU on the path, minus the overhead of any tunnels the packet travels inside."""
    if not link_mtus:
        raise ValueError("need at least one link MTU")
    return min(link_mtus) - sum(TUNNEL_OVERHEAD[t] for t in tunnels)


def send_packet(size: int, path: int, dont_fragment: bool, icmp_blocked: bool = False,
                ipv6: bool = False) -> str:
    """Fate of one packet of `size` bytes on a path with MTU `path`."""
    if size <= path:
        return "delivered"
    if ipv6 or dont_fragment:
        if icmp_blocked:
            return "black hole: dropped and the 'too big' ICMP never reaches the sender"
        return "dropped; sender told to use a smaller size (PMTUD)"
    return "fragmented by the router (IPv4 only)"


# ------------------------------------------------------------------ QoS

DSCP = {"EF": 46, "CS5": 40, "AF41": 34, "CS6": 48, "CS2": 16, "AF21": 18, "AF11": 10, "CS1": 8, "DF": 0}
PRIORITY_QUEUE_MAX_PCT = 33   # common design guidance for the strict-priority queue


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str     # high | medium | low
    message: str


def audit_qos(policy: dict) -> list:
    """Check a vendor-neutral QoS policy description (see fixtures/qos_*.json)."""
    f = []
    classes = policy.get("classes", [])
    by_name = {c["name"]: c for c in classes}
    trust = policy.get("trust", "none")
    if trust == "endpoint":
        f.append(Finding("trust_endpoint_markings", "high",
                         "DSCP from any PC is trusted: anyone can mark bulk traffic EF and jump the queue; "
                         "trust phones only, or re-mark at the access switch"))
    voice = by_name.get("voice")
    if voice is None:
        f.append(Finding("no_voice_class", "medium", "no voice class: calls share the default queue"))
    else:
        if voice.get("dscp") != DSCP["EF"]:
            f.append(Finding("voice_not_ef", "medium",
                             f"voice marked DSCP {voice.get('dscp')}, expected EF (46)"))
        if voice.get("queue") != "priority":
            f.append(Finding("voice_not_priority", "high",
                             "voice is not in the strict-priority (low-latency) queue"))
        if voice.get("action") == "police_drop" and voice.get("queue") != "priority":
            f.append(Finding("voice_policed", "medium", "voice is policed (dropped) outside the priority queue"))
    prio = [c for c in classes if c.get("queue") == "priority"]
    prio_pct = sum(c.get("bandwidth_pct", 0) for c in prio)
    if prio_pct > PRIORITY_QUEUE_MAX_PCT:
        f.append(Finding("priority_queue_too_big", "medium",
                         f"priority queue gets {prio_pct}% of the link (guidance: about {PRIORITY_QUEUE_MAX_PCT}% "
                         "or less); it can starve every other class"))
    for c in prio:
        if c.get("action") != "police_drop" and c.get("name") != "voice":
            f.append(Finding("priority_unpoliced", "low",
                             f"class '{c['name']}' sits in the priority queue without a policer"))
    total = sum(c.get("bandwidth_pct", 0) for c in classes)
    if total > 100:
        f.append(Finding("oversubscribed", "medium", f"classes reserve {total}% of the link"))
    for name in ("voice", "video"):
        c = by_name.get(name)
        if c and c.get("action") == "shape":
            f.append(Finding("realtime_shaped", "medium",
                             f"'{name}' is shaped: shaping buffers packets, which adds delay and jitter to real-time traffic"))
    if policy.get("wan_edge_shaper_mbps") is None and policy.get("link_mbps", 0) > policy.get("contract_mbps", 0) > 0:
        f.append(Finding("no_shaper_to_contract", "medium",
                         f"port is {policy['link_mbps']} Mbps but the provider contract is {policy['contract_mbps']} "
                         "Mbps: without a shaper the provider polices (drops) and your queues never engage"))
    return sorted(f, key=lambda x: ({"high": 0, "medium": 1, "low": 2}[x.severity], x.rule))


def audit_qos_file(path) -> list:
    return audit_qos(json.loads(Path(path).read_text(encoding="utf-8")))


# ------------------------------------------------------------------ voice and TCP numbers

VOICE_TARGETS = {"one_way_ms": 150, "jitter_ms": 30, "loss_pct": 1.0}


def jitter_ms(latencies_ms) -> float:
    """Mean absolute difference between consecutive delay samples (a simple jitter estimate)."""
    s = list(latencies_ms)
    if len(s) < 2:
        return 0.0
    return statistics.fmean(abs(b - a) for a, b in zip(s, s[1:]))


def voice_quality(one_way_ms, sent: int, received: int) -> dict:
    if sent <= 0 or received < 0 or received > sent:
        raise ValueError("need 0 <= received <= sent and sent > 0")
    lat = statistics.fmean(one_way_ms)
    jit = jitter_ms(one_way_ms)
    loss = 100.0 * (sent - received) / sent
    problems = []
    if lat > VOICE_TARGETS["one_way_ms"]:
        problems.append(f"latency {lat:.0f} ms > {VOICE_TARGETS['one_way_ms']} ms")
    if jit > VOICE_TARGETS["jitter_ms"]:
        problems.append(f"jitter {jit:.0f} ms > {VOICE_TARGETS['jitter_ms']} ms")
    if loss > VOICE_TARGETS["loss_pct"]:
        problems.append(f"loss {loss:.1f}% > {VOICE_TARGETS['loss_pct']}%")
    return {"latency_ms": round(lat, 1), "jitter_ms": round(jit, 1), "loss_pct": round(loss, 2),
            "ok": not problems, "problems": problems}


def bdp_bytes(bandwidth_mbps: float, rtt_ms: float) -> int:
    """Bandwidth-delay product: bytes 'in flight' needed to fill the pipe."""
    return int(bandwidth_mbps * 1_000_000 / 8 * rtt_ms / 1000)


def tcp_window_limit_mbps(window_bytes: int, rtt_ms: float) -> float:
    """One TCP flow can never go faster than window / RTT, whatever the link speed."""
    if rtt_ms <= 0:
        raise ValueError("RTT must be > 0")
    return window_bytes * 8 / (rtt_ms / 1000) / 1_000_000


def bottleneck(links: dict) -> tuple:
    """{'name': Mbps} -> (name, Mbps) of the slowest link: the end-to-end ceiling."""
    name = min(links, key=links.get)
    return name, links[name]


def main(argv) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    policy = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    findings = audit_qos(policy)
    print(f"{policy.get('device', argv[1])}: {len(findings)} QoS findings")
    for x in findings:
        print(f"  {x.severity:<6} {x.rule:<24} {x.message}")
    return 1 if any(x.severity == "high" for x in findings) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
