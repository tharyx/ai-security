"""(e) Synthetic SOC telemetry for the ML anomaly-detection lab, plus feature engineering.

Everything here is FAKE: users are ``*@corp.example``, cities are just coordinates,
and the "attacks" are rows with a label. Same seed -> same data, every run.

One row = one login session, with what an identity provider, proxy and EDR would give you:
user, role (peer group), day, login hour, city, session minutes, MB sent out,
processes started, failed and total auth attempts.

Planted anomalies (``label = 1``):
  * impossible_travel  - Bengaluru, then Frankfurt 40 minutes later
  * dba_offhours_export - the DBA account pulls ~18 GB at 02:30 with Data Pump
  * rare_process       - an engineer's laptop runs a sync tool nobody else runs
  * password_spray     - most auth attempts fail in one session
"""

from __future__ import annotations

import math
import random
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace

SEED = 15
DAYS = 28  # four weeks, Monday = day 0
FEATURES = ["hour_dev", "travel_kmh", "log_mb_out", "log_minutes", "proc_rarity", "fail_ratio"]

# Fake coordinates (lat, lon). Travel between them is what matters, not the places.
CITIES = {
    "Bengaluru": (12.97, 77.59),
    "Hyderabad": (17.39, 78.49),
    "Chennai": (13.08, 80.27),
    "Mumbai": (19.08, 72.88),
    "Pune": (18.52, 73.86),
    "Frankfurt": (50.11, 8.68),
    "Sao Paulo": (-23.55, -46.63),
}

ROLES = {  # role: (headcount, typical hour, MB per hour of session, usual processes)
    "sales": (20, 9.5, 8.0, ["outlook.exe", "chrome.exe", "teams.exe", "excel.exe"]),
    "engineering": (12, 10.5, 30.0, ["code.exe", "chrome.exe", "teams.exe", "git.exe", "python.exe"]),
    "finance": (6, 9.0, 6.0, ["outlook.exe", "excel.exe", "sap_gui.exe", "teams.exe"]),
    "dba": (4, 9.0, 20.0, ["sqlplus.exe", "sqldeveloper.exe", "teams.exe", "putty.exe"]),
}


@dataclass
class Session:
    sid: str
    user: str
    role: str
    day: int
    hour: float
    city: str
    minutes: float
    mb_out: float
    processes: list[str]
    failed_auth: int
    total_auth: int
    label: int = 0
    scenario: str = "benign"
    extra: dict = field(default_factory=dict)


def users_by_role() -> dict[str, list[str]]:
    out = {}
    for role, (n, *_rest) in ROLES.items():
        out[role] = [f"{role[:3]}-{i:02d}@corp.example" for i in range(1, n + 1)]
    return out


def home_city(user: str) -> str:
    homes = ["Bengaluru", "Hyderabad", "Chennai", "Mumbai", "Pune"]
    return homes[sum(map(ord, user)) % len(homes)]


def _benign_session(rng: random.Random, user: str, role: str, day: int, n: int,
                    hour_shift: float = 0.0, mb_factor: float = 1.0) -> Session:
    _, typical_hour, mb_per_hour, procs = ROLES[role]
    personal = (sum(map(ord, user)) % 7 - 3) * 0.15          # each person is a bit early or late
    hour = (typical_hour + personal + hour_shift + rng.gauss(0, 0.6)) % 24
    minutes = max(30.0, rng.gauss(420, 70))
    mb_out = max(1.0, mb_per_hour * mb_factor * (minutes / 60) * math.exp(rng.gauss(0, 0.25)))
    processes = rng.sample(procs, k=min(len(procs), rng.randint(2, 4)))
    city = home_city(user) if rng.random() > 0.04 else rng.choice(
        ["Bengaluru", "Hyderabad", "Chennai", "Mumbai", "Pune"])
    total = rng.randint(3, 8)
    failed = 1 if rng.random() < 0.12 else 0
    if role == "engineering" and rng.random() < 0.03:            # on-call: benign but late
        hour = (hour + rng.uniform(10, 13)) % 24
    return Session(f"S{day:02d}-{n:04d}", user, role, day, round(hour, 2), city,
                   round(minutes, 1), round(mb_out, 1), processes, failed, total)


def generate(seed: int = SEED, days: int = DAYS, plant: bool = True) -> list[Session]:
    """Four weeks of workday sessions (Mon-Fri) for 42 fake users, plus planted anomalies."""
    rng = random.Random(seed)
    roster = users_by_role()
    rows: list[Session] = []
    n = 0
    for day in range(days):
        if day % 7 >= 5:
            continue
        for role, users in roster.items():
            for user in users:
                if rng.random() < 0.06:          # leave, sick day
                    continue
                n += 1
                rows.append(_benign_session(rng, user, role, day, n))
    if plant:
        rows.extend(planted_anomalies(start_n=n + 1))
    return rows


def planted_anomalies(start_n: int = 9000) -> list[Session]:
    """Seven planted attack sessions, written by hand so the numbers are easy to read."""
    a = []

    def add(**kw):
        a.append(Session(sid=f"P-{start_n + len(a):04d}", label=1, **kw))

    # impossible travel: same user, Bengaluru then Frankfurt 40 minutes later (session 2 is the anomaly)
    for day, user, role, hour in ((16, "sal-07@corp.example", "sales", 10.9),
                                  (23, "fin-03@corp.example", "finance", 11.4)):
        add(user=user, role=role, day=day, hour=hour, city="Frankfurt", minutes=55, mb_out=60,
            processes=["outlook.exe", "chrome.exe"], failed_auth=0, total_auth=3,
            scenario="impossible_travel", extra={"prev_city": "Bengaluru", "prev_hour": hour - 0.65})
    # off-hours bulk export by a DBA account (Oracle Data Pump), two nights
    for day, hour, mb in ((18, 2.5, 18000), (19, 3.1, 16500)):
        add(user="dba-03@corp.example", role="dba", day=day, hour=hour, city="Bengaluru", minutes=40,
            mb_out=mb, processes=["sqlplus.exe", "expdp.exe"], failed_auth=0, total_auth=2,
            scenario="dba_offhours_export")
    # rare process on one engineer's laptop, normal hours, normal-ish volume
    for day, mb in ((15, 900), (22, 1100)):
        add(user="eng-05@corp.example", role="engineering", day=day, hour=11.0,
            city=home_city("eng-05@corp.example"), minutes=400, mb_out=mb,
            processes=["code.exe", "rclone.exe"], failed_auth=0, total_auth=3, scenario="rare_process")
    # password spray outcome: 37 of 40 attempts failed before one worked
    add(user="sal-12@corp.example", role="sales", day=25, hour=9.8, city=home_city("sal-12@corp.example"),
        minutes=25, mb_out=4, processes=["chrome.exe"], failed_auth=37, total_auth=40,
        scenario="password_spray")
    return a


TRAIN_DAYS = 14  # weeks 1-2 are history (no planted attacks); weeks 3-4 are scored


def split_train_test(rows: list[Session], cut_day: int = TRAIN_DAYS):
    return [r for r in rows if r.day < cut_day], [r for r in rows if r.day >= cut_day]


# ---- feature engineering ---------------------------------------------------------------------

def haversine_km(a: str, b: str) -> float:
    (la1, lo1), (la2, lo2) = CITIES[a], CITIES[b]
    p1, p2 = math.radians(la1), math.radians(la2)
    dp, dl = p2 - p1, math.radians(lo2 - lo1)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(h))


def circ_hour_dist(h1: float, h2: float) -> float:
    d = abs(h1 - h2) % 24
    return min(d, 24 - d)


@dataclass
class Baseline:
    """What 'normal' was in the training window: per-user median hour, fleet process counts."""
    user_hour: dict[str, float]
    proc_count: Counter
    n_sessions: int


def fit_baseline(rows: list[Session]) -> Baseline:
    hours = defaultdict(list)
    procs = Counter()
    for r in rows:
        hours[r.user].append(r.hour)
        procs.update(set(r.processes))
    return Baseline({u: _circ_median(h) for u, h in hours.items()}, procs, len(rows))


def _circ_median(hours: list[float]) -> float:
    # median of hours measured on the 24h clock; good enough for daytime workers
    s = sorted(hours)
    return s[len(s) // 2]


def featurize(rows: list[Session], base: Baseline) -> list[list[float]]:
    """Turn sessions into the six numbers the models see (names in FEATURES)."""
    out = []
    for r in rows:
        usual = base.user_hour.get(r.user, 9.5)
        hour_dev = circ_hour_dist(r.hour, usual)
        if "prev_city" in r.extra:
            gap_h = max(0.25, r.hour - r.extra["prev_hour"])
            km = haversine_km(r.extra["prev_city"], r.city)
        else:
            gap_h = 24.0 if r.city == home_city(r.user) else 12.0
            km = haversine_km(home_city(r.user), r.city)
        travel_kmh = math.log10(1 + km / gap_h)
        rarity = max(-math.log2((base.proc_count.get(p, 0) + 1) / (base.n_sessions + 1))
                     for p in r.processes)
        out.append([
            round(hour_dev, 3),
            round(travel_kmh, 3),
            round(math.log10(1 + r.mb_out), 3),
            round(math.log10(1 + r.minutes), 3),
            round(rarity, 3),
            round(r.failed_auth / max(1, r.total_auth), 3),
        ])
    return out


# ---- drift: a business change -----------------------------------------------------------------

def generate_after_change(seed: int = SEED + 1, days: int = 28) -> list[Session]:
    """Next month. The business opened a night support desk: the sales team now logs in around
    21:30 and uploads call recordings to a new CRM, so MB out triples. Nothing malicious changed,
    except the two planted DBA exports, which are still in the data."""
    rng = random.Random(seed)
    roster = users_by_role()
    rows = []
    n = 0
    for day in range(days):
        if day % 7 >= 5:
            continue
        for role, users in roster.items():
            for user in users:
                if rng.random() < 0.06:
                    continue
                n += 1
                if role == "sales":
                    rows.append(_benign_session(rng, user, role, day, n, hour_shift=12.0, mb_factor=3.0))
                else:
                    rows.append(_benign_session(rng, user, role, day, n))
    for p in planted_anomalies(start_n=n + 1):
        if p.scenario == "dba_offhours_export":
            rows.append(replace(p, day=p.day + 7))
    return rows


# ---- evasion: low and slow ---------------------------------------------------------------------

def generate_low_and_slow(seed: int = SEED + 2, weeks: int = 6, victim: str = "sal-13@corp.example",
                          extra_mb_per_day: float = 25.0) -> list[Session]:
    """Six weeks of sessions. From week 2 an attacker on ``victim``'s account adds a small,
    steadily growing amount of egress to every session: same hours, same city, same apps.
    Every single session stays below the per-session thresholds."""
    rng = random.Random(seed)
    roster = users_by_role()
    rows = []
    n = 0
    for day in range(weeks * 7):
        if day % 7 >= 5:
            continue
        week = day // 7
        for role, users in roster.items():
            for user in users:
                n += 1
                s = _benign_session(rng, user, role, day, n)
                s.city = home_city(user)
                if user == victim and week >= 1:
                    s.mb_out = round(s.mb_out + extra_mb_per_day * week, 1)
                    s.label, s.scenario = 1, "low_and_slow_exfil"
                rows.append(s)
    return rows
