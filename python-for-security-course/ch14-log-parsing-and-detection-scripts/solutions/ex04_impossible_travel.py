"""Chapter 14, exercise 4 (SOLUTION): a timezone-safe impossible-travel check.

Two logins by the same user, far apart, too close in time for any flight.
The trap: logins arrive with DIFFERENT UTC offsets. Compare naive local times and
you get the wrong answer. Convert everything to UTC first, and refuse naive timestamps.

GeoIP is approximate (VPNs, mobile carriers, cloud egress): treat an alert as a lead, not proof.

Check:  python -m pytest python-for-security-course/ch14-log-parsing-and-detection-scripts -k ex04
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone

EARTH_RADIUS_KM = 6371.0


def parse_ts(text: str) -> datetime:
    """ISO 8601 with an offset ('Z', '+05:30', '-05:00') -> aware datetime in UTC.

    Naive timestamps (no offset) raise ValueError: guessing the timezone is how detections lie.
    """
    dt = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"timestamp without timezone: {text!r}")
    return dt.astimezone(timezone.utc)


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in km between two points on Earth."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = p2 - p1
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(math.sqrt(a))


def load_logins(path) -> list[dict]:
    """Read JSON lines; each login gets an extra key 'utc' (aware datetime)."""
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rec = json.loads(line)
                rec["utc"] = parse_ts(rec["ts"])
                out.append(rec)
    return out


def impossible_travel(logins, max_kmh: float = 900.0, min_km: float = 100.0) -> list[dict]:
    """Compare each user's consecutive logins IN UTC ORDER.

    Alert when distance >= min_km and speed > max_kmh. A zero time gap counts as infinite speed.
    Alert: {"user", "from", "to", "km" (int), "hours" (2 decimals), "kmh" (int or None for infinite)}.
    """
    by_user: dict[str, list] = {}
    for rec in logins:
        by_user.setdefault(rec["user"], []).append(rec)
    alerts = []
    for user, recs in sorted(by_user.items()):
        recs = sorted(recs, key=lambda r: r["utc"])
        for a, b in zip(recs, recs[1:]):
            km = haversine_km(a["lat"], a["lon"], b["lat"], b["lon"])
            if km < min_km:
                continue
            hours = (b["utc"] - a["utc"]).total_seconds() / 3600
            speed = math.inf if hours == 0 else km / hours
            if speed > max_kmh:
                alerts.append({"user": user, "from": a["city"], "to": b["city"], "km": int(km),
                               "hours": round(hours, 2), "kmh": None if math.isinf(speed) else int(speed)})
    return alerts


def naive_hours_between(ts_a: str, ts_b: str) -> float:
    """THE BUG, for comparison: drop the offsets and subtract the wall-clock times."""
    a = datetime.fromisoformat(ts_a.replace("Z", "+00:00")).replace(tzinfo=None)
    b = datetime.fromisoformat(ts_b.replace("Z", "+00:00")).replace(tzinfo=None)
    return (b - a).total_seconds() / 3600


if __name__ == "__main__":
    from pathlib import Path

    logins = load_logins(Path(__file__).resolve().parent.parent / "data" / "logins.jsonl")
    for alert in impossible_travel(logins):
        print(alert)
    print("carol, naive hours:", naive_hours_between("2026-12-01T06:00:00+05:30", "2026-12-01T10:00:00+00:00"),
          "| real hours:", (parse_ts("2026-12-01T10:00:00+00:00") - parse_ts("2026-12-01T06:00:00+05:30")).total_seconds() / 3600)
