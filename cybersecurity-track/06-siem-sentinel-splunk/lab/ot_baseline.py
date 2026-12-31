"""Passive OT network baseline: learn what normal looks like, then flag deviations (lesson 02, 2.8).

OT sensors (fed by a SPAN port or a TAP, never by scanning the plant) watch industrial
protocols, learn a baseline for a while ("learn mode"), then alert on deviations. This lab
does the same on SYNTHETIC Modbus/TCP-style and S7-style flow records. It is a teaching
model of the idea, not a protocol parser.

A flow record:
    {"ts": "2026-12-14T09:10:00", "src": "192.0.2.21", "dst": "192.0.2.11",
     "proto": "modbus", "dport": 502, "func": 3, "bytes": 240}

``func`` is a Modbus function code (int) or an S7-style operation name (str).

Findings from ``detect``:

  NEW_ASSET           an address that is in neither the inventory nor the baseline
  NEW_TALKER          a source/destination/protocol/port tuple never seen while learning
  NEW_FUNCTION        a known pair uses a function it never used (a read-only pair now writes)
  OFF_SHIFT_WRITE     a write to a controller outside staffed hours
  PROGRAM_CHANGE      program download, online edit, controller stop/start (S7-style ops)
  UNAUTHORISED_PROTO  a protocol the zone policy does not allow on that pair (e.g. a
                      database protocol from the historian to the DMZ jump host)
  EXTERNAL_DEST       traffic from an OT address to anything outside the OT/DMZ ranges
  LARGE_TRANSFER      bytes far above the pair's learned maximum (exfiltration)

Each finding carries an ATT&CK for ICS technique as a *starting point* for the analyst
(IDs checked against ATT&CK v20, Dec 2026; re-check at attack.mitre.org).

Vulnerable baselines shown in the demo and tests:
  * ``ioc_only``: a blocklist of "known bad" IPs. The attacker uses the plant's own
    engineering workstation, so it finds nothing.
  * learning while the attacker is already active: the off-shift writes become "normal".
    ``learning_quality`` warns about short or contaminated learning windows.

Stdlib only, offline, deterministic. All addresses are documentation ranges.

Run:  python cybersecurity-track/06-siem-sentinel-splunk/lab/ot_baseline.py
"""

import ipaddress
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

OT_NETS = [ipaddress.ip_network("192.0.2.0/24")]          # levels 0-3 (fake)
DMZ_NETS = [ipaddress.ip_network("198.51.100.0/25")]      # level 3.5 (fake)

ASSETS = {
    "192.0.2.11": {"name": "PLC-CONV-01", "role": "plc"},
    "192.0.2.12": {"name": "PLC-ROBOT-01", "role": "plc"},
    "192.0.2.21": {"name": "HMI-SUP-01", "role": "hmi"},
    "192.0.2.31": {"name": "EWS-01", "role": "ews"},
    "192.0.2.41": {"name": "HIST-LOCAL-01", "role": "historian"},
    "198.51.100.10": {"name": "JUMP-01", "role": "jump"},
    "198.51.100.20": {"name": "HIST-REPL-01", "role": "historian_replica"},
}

# Zone policy: which protocols may run between which roles (everything else is UNAUTHORISED_PROTO).
ALLOWED = {
    ("hmi", "plc"): {"modbus"},
    ("historian", "plc"): {"modbus"},
    ("ews", "plc"): {"modbus", "s7"},
    ("historian", "historian_replica"): {"https"},
    ("jump", "ews"): {"rdp"},
}

MODBUS_WRITES = {5, 6, 15, 16, 22, 23}          # write coil(s)/register(s), mask write, read/write
S7_WRITES = {"write_var"}
S7_PROGRAM_OPS = {"download_block", "plc_stop", "plc_start", "delete_block"}
STAFFED = (8, 20)                                # 08:00-19:59 staffed; the rest is lights-out
LARGE_FACTOR = 10

TECHNIQUE = {
    "NEW_ASSET": "T0846 Remote System Discovery (or a rogue / transient device: T0864)",
    "NEW_TALKER": "T0886 Remote Services / T0846 Remote System Discovery",
    "NEW_FUNCTION": "T1692.001 Unauthorized Message: Command Message / T0836 Modify Parameter",
    "OFF_SHIFT_WRITE": "T1692.001 Unauthorized Message: Command Message / T0836 Modify Parameter",
    "PROGRAM_CHANGE": "T0843 Program Download / T0858 Change Operating Mode",
    "UNAUTHORISED_PROTO": "T0869 Standard Application Layer Protocol / T0882 Theft of Operational Information",
    "EXTERNAL_DEST": "T0882 Theft of Operational Information",
    "LARGE_TRANSFER": "T0882 Theft of Operational Information",
}
SEVERITY = {"PROGRAM_CHANGE": "high", "OFF_SHIFT_WRITE": "high", "EXTERNAL_DEST": "high",
            "LARGE_TRANSFER": "high", "UNAUTHORISED_PROTO": "medium", "NEW_FUNCTION": "medium",
            "NEW_TALKER": "medium", "NEW_ASSET": "medium"}


def ts(s):
    return datetime.fromisoformat(s)


def in_nets(ip, nets):
    addr = ipaddress.ip_address(ip)
    return any(addr in n for n in nets)


def role(ip):
    return ASSETS.get(ip, {}).get("role", "unknown")


def is_write(flow):
    f = flow.get("func")
    return (flow["proto"] == "modbus" and f in MODBUS_WRITES) or (flow["proto"] == "s7" and f in S7_WRITES)


def off_shift(flow, staffed=STAFFED):
    """True outside staffed hours. (21, 5) means a night shift that wraps past midnight."""
    h = ts(flow["ts"]).hour
    start, end = staffed
    on = start <= h < end if start <= end else (h >= start or h < end)
    return not on


@dataclass
class Baseline:
    talkers: set = field(default_factory=set)              # (src, dst, proto, dport)
    functions: dict = field(default_factory=dict)          # (src, dst, proto) -> set(func)
    max_bytes: dict = field(default_factory=dict)          # (src, dst, proto) -> int
    hosts: set = field(default_factory=set)
    start: str = ""
    end: str = ""


@dataclass
class Finding:
    kind: str
    flow: dict
    detail: str

    @property
    def severity(self):
        return SEVERITY[self.kind]

    @property
    def technique(self):
        return TECHNIQUE[self.kind]

    def line(self):
        f = self.flow
        return (f"{self.severity:<6} {self.kind:<18} {f['ts']} {f['src']} -> {f['dst']} "
                f"{f['proto']}/{'-' if f.get('func') is None else f['func']}: {self.detail}")


def learn(flows):
    b = Baseline()
    fn = defaultdict(set)
    mx = defaultdict(int)
    for f in flows:
        b.talkers.add((f["src"], f["dst"], f["proto"], f["dport"]))
        key = (f["src"], f["dst"], f["proto"])
        if f.get("func") is not None:
            fn[key].add(f["func"])
        mx[key] = max(mx[key], f.get("bytes", 0))
        b.hosts.update((f["src"], f["dst"]))
    b.functions, b.max_bytes = dict(fn), dict(mx)
    if flows:
        b.start, b.end = min(f["ts"] for f in flows), max(f["ts"] for f in flows)
    return b


def learning_quality(baseline, flows_used, min_hours=24, staffed=STAFFED):
    """Warnings about the learning window itself (short, or already holding suspicious writes)."""
    warns = []
    if not baseline.start:
        return ["no learning data"]
    hours = (ts(baseline.end) - ts(baseline.start)).total_seconds() / 3600
    if hours < min_hours:
        warns.append(f"learning window {hours:.1f} h is shorter than {min_hours} h: rare normal jobs will alert later")
    odd = [f for f in flows_used if is_write(f) and off_shift(f, staffed)]
    if odd:
        warns.append(f"{len(odd)} off-shift controller write(s) were learned as normal: review them before trusting the baseline")
    prog = [f for f in flows_used if f["proto"] == "s7" and f.get("func") in S7_PROGRAM_OPS]
    if prog:
        warns.append(f"{len(prog)} program-change operation(s) inside the learning window: confirm each against the change log")
    return warns


def detect(baseline, flows, assets=ASSETS, staffed=STAFFED):
    out = []
    for f in flows:
        src, dst, proto = f["src"], f["dst"], f["proto"]
        key = (src, dst, proto)
        for ip in (src, dst):
            if (in_nets(ip, OT_NETS) or in_nets(ip, DMZ_NETS)) and ip not in assets and ip not in baseline.hosts:
                out.append(Finding("NEW_ASSET", f, f"{ip} is not in the asset inventory"))
        if in_nets(src, OT_NETS + DMZ_NETS) and not in_nets(dst, OT_NETS + DMZ_NETS):
            out.append(Finding("EXTERNAL_DEST", f, f"OT/DMZ host {assets.get(src, {}).get('name', src)} sent traffic outside the plant"))
        pair_roles = (role(src), role(dst))
        allowed = ALLOWED.get(pair_roles)
        if in_nets(dst, OT_NETS + DMZ_NETS) and (allowed is None or proto not in allowed):
            out.append(Finding("UNAUTHORISED_PROTO", f, f"{proto} is not allowed for {pair_roles[0]} -> {pair_roles[1]}"))
        if (src, dst, proto, f["dport"]) not in baseline.talkers:
            out.append(Finding("NEW_TALKER", f, "this conversation was never seen while learning"))
        elif f.get("func") is not None and f["func"] not in baseline.functions.get(key, set()):
            out.append(Finding("NEW_FUNCTION", f, f"function {f['func']} is new for this pair "
                               f"(learned: {sorted(map(str, baseline.functions.get(key, set())))})"))
        if is_write(f) and off_shift(f, staffed):
            out.append(Finding("OFF_SHIFT_WRITE", f, f"write by {assets.get(src, {}).get('name', src)} during lights-out hours"))
        if proto == "s7" and f.get("func") in S7_PROGRAM_OPS:
            out.append(Finding("PROGRAM_CHANGE", f, f"{f['func']} on {assets.get(dst, {}).get('name', dst)}: check the change log"))
        learned = baseline.max_bytes.get(key)
        if learned and f.get("bytes", 0) > LARGE_FACTOR * learned:
            out.append(Finding("LARGE_TRANSFER", f, f"{f['bytes']} bytes vs learned max {learned}"))
    return out


def ioc_only(flows, blocklist=("203.0.113.66",)):
    """Vulnerable baseline: alert only on 'known bad' addresses."""
    return [f for f in flows if f["src"] in blocklist or f["dst"] in blocklist]


def summarise(findings):
    counts = defaultdict(int)
    for x in findings:
        counts[x.kind] += 1
    return dict(sorted(counts.items()))


# ---------------------------------------------------------------- synthetic data
def _flow(t, src, dst, proto, dport, func, nbytes):
    return {"ts": t.isoformat(timespec="seconds"), "src": src, "dst": dst, "proto": proto,
            "dport": dport, "func": func, "bytes": nbytes}


def make_learning_flows(start="2026-12-12T00:00:00", hours=48):
    """Normal plant traffic: polling every hour, HMI writes and engineering reads by day."""
    t0, flows = ts(start), []
    for h in range(hours):
        t = t0 + timedelta(hours=h)
        flows.append(_flow(t, "192.0.2.21", "192.0.2.11", "modbus", 502, 3, 240))           # HMI polls conveyor
        flows.append(_flow(t, "192.0.2.21", "192.0.2.12", "modbus", 502, 3, 240))           # HMI polls robot
        flows.append(_flow(t + timedelta(minutes=5), "192.0.2.41", "192.0.2.11", "modbus", 502, 4, 300))
        flows.append(_flow(t + timedelta(minutes=10), "192.0.2.41", "198.51.100.20", "https", 443, None, 50_000))
        if STAFFED[0] <= t.hour < STAFFED[1]:
            if t.hour in (9, 14):
                flows.append(_flow(t + timedelta(minutes=20), "192.0.2.21", "192.0.2.11", "modbus", 502, 6, 64))
            if t.hour == 11:
                flows.append(_flow(t + timedelta(minutes=30), "192.0.2.31", "192.0.2.11", "s7", 102, "read_var", 400))
                flows.append(_flow(t + timedelta(minutes=31), "198.51.100.10", "192.0.2.31", "rdp", 3389, None, 9_000))
    return flows


def make_test_flows(day="2026-12-15"):
    """One day after learning: normal traffic plus planted deviations (scenarios from lesson 18/06)."""
    flows = make_learning_flows(f"{day}T00:00:00", 24)
    d = ts(f"{day}T00:00:00")
    flows += [
        # off-shift parameter change from the engineering workstation (reused password)
        _flow(d.replace(hour=2, minute=14), "192.0.2.31", "192.0.2.11", "s7", 102, "write_var", 96),
        # program download at 03:00
        _flow(d.replace(hour=3, minute=2), "192.0.2.31", "192.0.2.12", "s7", 102, "download_block", 18_000),
        # historian database protocol to the jump host, then a big transfer out
        _flow(d.replace(hour=15, minute=5), "192.0.2.41", "198.51.100.10", "postgresql", 5432, None, 80_000_000),
        _flow(d.replace(hour=15, minute=20), "198.51.100.10", "203.0.113.66", "https", 443, None, 80_500_000),
        # the allowed historian -> cloud replica path suddenly carries 100x its usual volume
        _flow(d.replace(hour=16, minute=10), "192.0.2.41", "198.51.100.20", "https", 443, None, 5_000_000),
        # a laptop nobody registered polls every PLC
        _flow(d.replace(hour=10, minute=0), "192.0.2.99", "192.0.2.11", "modbus", 502, 43, 120),
        _flow(d.replace(hour=10, minute=0, second=2), "192.0.2.99", "192.0.2.12", "modbus", 502, 43, 120),
        # the HMI writes multiple registers by day: a new function, but staffed hours
        _flow(d.replace(hour=13, minute=0), "192.0.2.21", "192.0.2.11", "modbus", 502, 16, 128),
    ]
    return sorted(flows, key=lambda f: f["ts"])


def main(argv=None):
    learn_flows = make_learning_flows()
    base = learn(learn_flows)
    print(f"Learned from {len(learn_flows)} flows, {base.start} .. {base.end}: "
          f"{len(base.talkers)} talker tuples, {len(base.hosts)} hosts")
    print("Learning-window warnings:", learning_quality(base, learn_flows) or "none")
    test = make_test_flows()
    print(f"\n=== IOC-only (blocklist) on {len(test)} flows ===")
    for f in ioc_only(test):
        print(f"  {f['ts']} {f['src']} -> {f['dst']} {f['proto']}")
    print("  (only the last hop to the outside; the PLC changes are invisible)")
    findings = detect(base, test)
    print(f"\n=== Baseline deviations: {len(findings)} findings ===")
    for x in findings:
        print("  " + x.line())
    print("\nBy kind:", summarise(findings))
    print("\n=== Learning while the attacker is already active ===")
    dirty = learn_flows + [f for f in test if f["src"] == "192.0.2.31" and f["proto"] == "s7"]
    dirty_base = learn(dirty)
    for w in learning_quality(dirty_base, dirty):
        print("  WARN", w)
    def ews(b):
        return sorted({x.kind for x in detect(b, test) if x.flow["src"] == "192.0.2.31" and x.flow["proto"] == "s7"})
    print("  engineering-workstation findings, clean baseline:", ews(base))
    print("  engineering-workstation findings, dirty baseline:", ews(dirty_base))
    print("  (baseline-only checks vanish; rule checks that do not depend on 'normal' survive)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
