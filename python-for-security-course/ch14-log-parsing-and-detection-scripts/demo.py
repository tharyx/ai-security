"""Chapter 14 demo: runs the solutions over the FAKE logs in data/.

Run:  python python-for-security-course/ch14-log-parsing-and-detection-scripts/demo.py
"""

import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_demo14_{name}", HERE / "solutions" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def short(a: dict) -> dict:
    return {k: (f"{v:%H:%M:%S}" if hasattr(v, "hour") else v) for k, v in a.items()}


def main() -> None:
    p = load("ex01_auth_log_parser")
    print("== 1. auth.log, parsed lazily")
    events = list(p.iter_auth_events(p.open_log(DATA / "auth.log")))
    print(f"  {sum(1 for _ in p.open_log(DATA / 'auth.log'))} lines -> {len(events)} sshd auth events")
    print("  failed by ip:", p.failed_by_ip(events).most_common(3))

    d = load("ex02_spray_vs_bruteforce")
    print("== 2. Brute force vs spray (sliding windows)")
    for a in d.classify_attacks(events):
        print("  ", short(a))

    w = load("ex03_access_log_stats")
    print("== 3. Access log")
    with open(DATA / "access.log", encoding="utf-8") as fh:
        reqs = [e for e in (w.parse_access_line(line) for line in fh) if e]
    print("  top talkers:", w.top_talkers(reqs))
    for ip, r in w.status_ratios(reqs).items():
        print(f"  {ip:<15} {r}")
    print("  suspicious (4xx > 50%):", w.suspicious_clients(w.status_ratios(reqs)))
    print("  error paths:", w.error_paths(reqs))

    t = load("ex04_impossible_travel")
    print("== 4. Impossible travel (UTC-aware)")
    for a in t.impossible_travel(t.load_logins(DATA / "logins.jsonl")):
        print("  ", a)
    print("  carol Hyderabad 06:00+05:30 -> London 10:00Z: naive gap",
          t.naive_hours_between("2026-12-01T06:00:00+05:30", "2026-12-01T10:00:00+00:00"), "h, real gap 9.5 h, no alert")

    e = load("ex05_detection_engine")
    print("== 5. Mini-project: detection engine")
    evs = e.load_all(DATA)
    print(f"  {len(evs)} normalised events from {len({x['source'] for x in evs})} sources, {len(e.RULES)} rules")
    alerts = e.run_rules(e.RULES, evs)
    for line in e.render_alerts(alerts).splitlines():
        print("  " + line)
    s = e.score(alerts, e.load_truth(DATA))
    print(f"  precision={s['precision']} recall={s['recall']}")
    print("  false positive:", s["fp"])
    print("  missed:        ", s["fn"])
    spray = e.RULES[1]
    print("  -- AUTH-SPRAY-001 as KQL:")
    for line in e.to_kql(spray).splitlines():
        print("    " + line)
    print("  -- as SPL:")
    print("    " + e.to_spl(spray))
    print("  -- as a Sigma-like condition:", e.to_sigma(spray)["detection"]["condition"])


if __name__ == "__main__":
    main()
