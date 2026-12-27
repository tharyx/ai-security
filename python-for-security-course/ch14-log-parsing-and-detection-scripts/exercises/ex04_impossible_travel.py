"""Chapter 14, exercise 4: a timezone-safe impossible-travel check.

Two logins by the same user, far apart, too close in time for any flight.
The trap: logins arrive with DIFFERENT UTC offsets. Compare naive local times and
you get the wrong answer. Convert everything to UTC first, and refuse naive timestamps.

GeoIP is approximate (VPNs, mobile carriers, cloud egress): treat an alert as a lead, not proof.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch14-log-parsing-and-detection-scripts -k ex04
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
    # TODO: dt = datetime.fromisoformat(text.strip().replace('Z', '+00:00'))
    #       raise ValueError if dt.tzinfo is None; return dt.astimezone(timezone.utc)
    raise NotImplementedError("TODO ch14 ex04: parse_ts")


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in km between two points on Earth."""
    # TODO: a = sin(dlat/2)**2 + cos(lat1)*cos(lat2)*sin(dlon/2)**2 (all in radians)
    #       return 2 * EARTH_RADIUS_KM * asin(sqrt(a))
    raise NotImplementedError("TODO ch14 ex04: haversine_km")


def load_logins(path) -> list[dict]:
    """Read JSON lines; each login gets an extra key 'utc' (aware datetime)."""
    # TODO: one json.loads per non-empty line; add rec['utc'] = parse_ts(rec['ts'])
    raise NotImplementedError("TODO ch14 ex04: load_logins")


def impossible_travel(logins, max_kmh: float = 900.0, min_km: float = 100.0) -> list[dict]:
    """Compare each user's consecutive logins IN UTC ORDER.

    Alert when distance >= min_km and speed > max_kmh. A zero time gap counts as infinite speed.
    Alert: {"user", "from", "to", "km" (int), "hours" (2 decimals), "kmh" (int or None for infinite)}.
    """
    # TODO: group by user (sorted); sort each user's logins by rec['utc'] (NOT by the ts string)
    #       for consecutive pairs: km = haversine_km(...); skip km < min_km
    #       hours = (b['utc'] - a['utc']).total_seconds() / 3600; zero hours = infinite speed
    #       alert when speed > max_kmh: {user, from, to, km: int, hours: round 2, kmh: int or None}
    raise NotImplementedError("TODO ch14 ex04: impossible_travel")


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
