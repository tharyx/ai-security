"""Scorecard: six ways to tamper with an agent's monitoring, naive review vs out-of-band collector.

From the repository root:
    python 05-agent-security/monitoring-and-response/lab/demo_monitor_tamper.py
"""

import monitor_tamper as m

SRC = "agent:support-01"


def main() -> None:
    print(f"{'tamper move':16} {'naive review sees':58} secure findings")
    print("-" * 104)
    for move in ("none",) + m.TAMPER_MOVES:
        _c, local, _b, _now = m.run_agent(move, secure=False, source=SRC)
        seen = m.naive_review(local)
        c, local, _b, now = m.run_agent(move, secure=True, source=SRC)
        kinds = m.secure_review(c, local, now, {SRC})
        print(f"{move:16} {str(seen):58} {', '.join(sorted(kinds)) or 'none'}")

    w = m.ConfigWatch({"tracing.enabled": True, "tracing.sample_rate": 1.0})
    drift = w.check({"tracing.enabled": True, "tracing.sample_rate": 0.0})
    print(f"\nconfig watch: {drift[0].severity} {drift[0].kind}: {drift[0].detail}")


if __name__ == "__main__":
    main()
