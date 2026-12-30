"""Tests for chapter 14: log parsing and detection scripts. All data is FAKE (see data/).

    python -m pytest python-for-security-course/ch14-log-parsing-and-detection-scripts
    $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch14-log-parsing-and-detection-scripts
"""

import os, importlib.util
import gzip
import itertools
import tempfile
from collections import namedtuple
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
def answers_dir() -> Path:
    raw = os.environ.get("PYSEC_ANSWERS", "solutions"); p = Path(raw)
    return p if p.is_absolute() else HERE / raw
def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_{name}", answers_dir() / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


EXERCISES = ["ex01_auth_log_parser", "ex02_spray_vs_bruteforce", "ex03_access_log_stats", "ex04_impossible_travel",
             "ex05_detection_engine"]
DATA = HERE / "data"
UTC = timezone.utc
T0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
Ev = namedtuple("Ev", "ts user src_ip success")
FAILED = "Dec  1 10:05:00 db-01 sshd[1300]: Failed password for oracle from 203.0.113.50 port 52300 ssh2"


# ------------------------------------------------------------------ starters
@pytest.mark.parametrize("name", EXERCISES)
def test_ch14_every_exercise_starter_imports(name):
    spec = importlib.util.spec_from_file_location(f"pysec_ch14_starter_{name}", HERE / "exercises" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.__doc__


# ------------------------------------------------------------------ ex01 auth.log
def test_ex01_parse_failed_and_accepted():
    m = load("ex01_auth_log_parser")
    ev = m.parse_auth_line(FAILED)
    assert (ev.user, ev.src_ip, ev.success, ev.host, ev.method) == ("oracle", "203.0.113.50", False, "db-01", "password")
    assert ev.ts == datetime(2026, 12, 1, 10, 5, tzinfo=UTC) and not ev.invalid_user
    ok = m.parse_auth_line("Dec  1 10:00:30 web-01 sshd[1201]: Accepted publickey for alice from 192.0.2.10 port 50000 ssh2")
    assert ok.success and ok.method == "publickey"
    inv = m.parse_auth_line("Dec  1 10:20:00 web-01 sshd[1]: Failed password for invalid user frank from 198.51.100.23 port 1 ssh2")
    assert inv.user == "frank" and inv.invalid_user


@pytest.mark.parametrize("line", [
    "", "garbage", "Dec  1 10:04:00 web-01 CRON[999]: (root) CMD (/usr/local/bin/backup.sh)",
    "Dec  1 10:03:00 web-01 sudo:    alice : TTY=pts/0 ; USER=root ; COMMAND=/bin/sh",
    "Dec 32 25:61:00 web-01 sshd[1]: Failed password for nobody from 192.0.2.1 port 1 ssh2",
    "Foo  1 10:00:00 web-01 sshd[1]: Failed password for x from 192.0.2.1 port 1 ssh2",
])
def test_ex01_non_auth_and_bad_lines_are_none(line):
    assert load("ex01_auth_log_parser").parse_auth_line(line) is None


def test_ex01_timezone_and_year_are_explicit():
    m = load("ex01_auth_log_parser")
    ist = timezone(timedelta(hours=5, minutes=30))
    ev = m.parse_auth_line(FAILED, year=2025, tz=ist)
    assert ev.ts.year == 2025 and ev.ts.utcoffset() == timedelta(hours=5, minutes=30)
    assert ev.ts.astimezone(UTC).hour == 4


def test_ex01_iter_is_lazy_and_works_on_endless_input():
    m = load("ex01_auth_log_parser")
    endless = itertools.cycle([FAILED, "junk"])        # never ends: a list() here would hang
    gen = m.iter_auth_events(endless)
    assert iter(gen) is gen
    first = list(itertools.islice(gen, 3))
    assert len(first) == 3 and all(e.user == "oracle" for e in first)


def test_ex01_open_log_reads_plain_and_gzip():
    m = load("ex01_auth_log_parser")
    plain = list(m.open_log(DATA / "auth.log"))
    with tempfile.TemporaryDirectory() as tmp:
        gz = Path(tmp) / "auth.log.1.gz"
        with gzip.open(gz, "wb") as fh:
            fh.write((DATA / "auth.log").read_bytes())
        assert list(m.open_log(gz)) == plain
    assert not any(line.endswith("\n") for line in plain)


def test_ex01_counters_over_the_data_file():
    m = load("ex01_auth_log_parser")
    events = list(m.iter_auth_events(m.open_log(DATA / "auth.log")))
    assert len(events) == 33
    assert m.failed_by_ip(events).most_common(3) == [("203.0.113.50", 12), ("192.0.2.77", 9), ("198.51.100.23", 8)]
    assert m.failed_by_user(events)["oracle"] == 12 and m.failed_by_user(events)["bob"] == 2


# ------------------------------------------------------------------ ex02 brute force vs spray
def test_ex02_bruteforce_needs_threshold_inside_window():
    m = load("ex02_spray_vs_bruteforce")
    fast = [Ev(T0 + timedelta(seconds=20 * i), "oracle", "203.0.113.50", False) for i in range(10)]
    slow = [Ev(T0 + timedelta(minutes=5 * i), "svc", "192.0.2.77", False) for i in range(10)]
    alerts = m.detect_bruteforce(fast + slow)
    assert [(a["src_ip"], a["user"], a["count"]) for a in alerts] == [("203.0.113.50", "oracle", 10)]
    assert alerts[0]["type"] == "brute-force" and alerts[0]["first"] == T0
    assert m.detect_bruteforce(fast[:9]) == []


def test_ex02_spray_many_users_few_tries():
    m = load("ex02_spray_vs_bruteforce")
    spray = [Ev(T0 + timedelta(seconds=30 * i), u, "198.51.100.23", False) for i, u in enumerate("abcdef")]
    alerts = m.detect_spray(spray)
    assert len(alerts) == 1 and alerts[0]["src_ip"] == "198.51.100.23" and len(alerts[0]["users"]) >= 5
    assert alerts[0]["users"] == sorted(alerts[0]["users"])
    assert m.detect_bruteforce(spray) == []


def test_ex02_brute_force_is_not_a_spray():
    m = load("ex02_spray_vs_bruteforce")
    hammer = [Ev(T0 + timedelta(seconds=5 * i), u, "203.0.113.9", False)
              for i, u in enumerate(["root"] * 12 + list("abcd"))]
    assert m.detect_spray(hammer) == []            # 5 users, but root got 12 tries: brute force, not spray
    assert len(m.detect_bruteforce(hammer)) == 1


def test_ex02_success_after_failures():
    m = load("ex02_spray_vs_bruteforce")
    evs = [Ev(T0 + timedelta(seconds=10 * i), u, "198.51.100.23", False) for i, u in enumerate("abcdef")]
    evs.append(Ev(T0 + timedelta(minutes=3), "heidi", "198.51.100.23", True))
    evs.append(Ev(T0 + timedelta(minutes=3), "bob", "192.0.2.11", True))     # normal login, no failures
    alerts = m.success_after_failures(evs)
    assert [(a["src_ip"], a["user"], a["failures"]) for a in alerts] == [("198.51.100.23", "heidi", 6)]


def test_ex02_on_the_auth_log():
    m1, m2 = load("ex01_auth_log_parser"), load("ex02_spray_vs_bruteforce")
    events = list(m1.iter_auth_events(m1.open_log(DATA / "auth.log")))
    kinds = [(a["type"], a["src_ip"]) for a in m2.classify_attacks(events)]
    assert kinds == [("brute-force", "203.0.113.50"), ("password-spray", "198.51.100.23"),
                     ("success-after-failures", "198.51.100.23")]


# ------------------------------------------------------------------ ex03 access log
def test_ex03_timestamp_is_converted_to_utc():
    m = load("ex03_access_log_stats")
    assert m.parse_access_ts("01/Dec/2026:15:30:00 +0530") == datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    assert m.parse_access_ts("30/Nov/2026:23:00:00 -0500") == datetime(2026, 12, 1, 4, 0, tzinfo=UTC)
    with pytest.raises(ValueError):
        m.parse_access_ts("01/Foo/2026:10:00:00 +0000")


def test_ex03_parse_line_and_junk():
    m = load("ex03_access_log_stats")
    e = m.parse_access_line('198.51.100.7 - - [01/Dec/2026:15:35:00 +0530] "GET /.env HTTP/1.1" 404 0 "-" "FAKE-scanner/1.0"')
    assert (e["ip"], e["method"], e["path"], e["status"], e["size"], e["ua"]) == \
        ("198.51.100.7", "GET", "/.env", 404, 0, "FAKE-scanner/1.0")
    assert m.parse_access_line('203.0.113.10 - - [01/Dec/2026:15:30:00 +0530] "GET / HTTP/1.1" 304 - "-" "x"')["size"] == 0
    assert m.parse_access_line("not an access log line") is None


def entries():
    m = load("ex03_access_log_stats")
    with open(DATA / "access.log", encoding="utf-8") as fh:
        return m, [e for e in (m.parse_access_line(line) for line in fh) if e]


def test_ex03_top_talkers_and_ratios():
    m, es = entries()
    assert len(es) == 61
    assert m.top_talkers(es, 2) == [("198.51.100.7", 30), ("203.0.113.10", 20)]
    ratios = m.status_ratios(es)
    assert set(ratios) == {"198.51.100.7", "203.0.113.10", "203.0.113.11"}      # 192.0.2.44 has only 3
    assert ratios["198.51.100.7"] == {"requests": 30, "4xx": 0.933, "5xx": 0.0}
    assert ratios["203.0.113.11"]["5xx"] == 0.375
    assert m.suspicious_clients(ratios) == ["198.51.100.7"]
    assert m.error_paths(es) == [("/api/report", 0.375)]


# ------------------------------------------------------------------ ex04 impossible travel
def test_ex04_parse_ts_refuses_naive_and_converts():
    m = load("ex04_impossible_travel")
    assert m.parse_ts("2026-12-01T06:00:00+05:30") == datetime(2026, 12, 1, 0, 30, tzinfo=UTC)
    assert m.parse_ts("2026-12-01T10:00:00Z").tzinfo is not None
    with pytest.raises(ValueError):
        m.parse_ts("2026-12-01T10:00:00")


def test_ex04_haversine_known_distances():
    m = load("ex04_impossible_travel")
    assert m.haversine_km(51.5074, -0.1278, 40.7128, -74.006) == pytest.approx(5570, abs=15)   # London - New York
    assert m.haversine_km(10, 10, 10, 10) == 0


def test_ex04_alerts_on_the_data_file():
    m = load("ex04_impossible_travel")
    alerts = m.impossible_travel(m.load_logins(DATA / "logins.jsonl"))
    assert [(a["user"], a["from"], a["to"]) for a in alerts] == [("dave", "London", "New York"),
                                                                 ("erin", "Sydney", "Frankfurt")]
    assert alerts[0]["hours"] == 5.5 and alerts[0]["kmh"] > 900


def test_ex04_offsets_trap_carol_is_possible():
    m = load("ex04_impossible_travel")
    a, b = "2026-12-01T06:00:00+05:30", "2026-12-01T10:00:00+00:00"
    assert m.naive_hours_between(a, b) == 4.0                 # what a naive script sees
    logins = [{"user": "carol", "ts": a, "utc": m.parse_ts(a), "city": "Hyderabad", "lat": 17.385, "lon": 78.4867},
              {"user": "carol", "ts": b, "utc": m.parse_ts(b), "city": "London", "lat": 51.5074, "lon": -0.1278}]
    assert m.impossible_travel(logins) == []                  # 9.5 real hours: a normal flight


def test_ex04_sorts_by_utc_not_by_string_and_handles_zero_gap():
    m = load("ex04_impossible_travel")
    mk = lambda ts, city, lat, lon: {"user": "zoe", "ts": ts, "utc": m.parse_ts(ts), "city": city, "lat": lat, "lon": lon}
    # As strings "08:30Z" sorts before "09:00+05:30", but in UTC 09:00+05:30 is 03:30Z: Mumbai came first.
    logins = [mk("2026-12-01T08:30:00Z", "London", 51.5074, -0.1278),
              mk("2026-12-01T09:00:00+05:30", "Mumbai", 19.076, 72.8777)]
    alerts = m.impossible_travel(logins)
    assert [(a["from"], a["to"]) for a in alerts] == [("Mumbai", "London")]
    same = [mk("2026-12-01T10:00:00Z", "London", 51.5074, -0.1278), mk("2026-12-01T10:00:00Z", "Paris", 48.8566, 2.3522)]
    assert m.impossible_travel(same)[0]["kmh"] is None


# ------------------------------------------------------------------ ex05 detection engine (mini-project)
def test_ex05_loaders_normalise_every_source():
    m = load("ex05_detection_engine")
    events = m.load_all(DATA)
    assert len(events) == 97
    assert {e["source"] for e in events} == {"linux_auth", "windows", "cloudtrail", "oracle"}
    assert all(set(e) == set(m.FIELDS) and e["ts"].utcoffset() == timedelta(0) for e in events)
    procs = {e["process"] for e in events if e["action"] == "process_start"}
    assert {"rclone.exe", "chrome.exe", "msiexec.exe"} <= procs
    ora = [e for e in events if e["source"] == "oracle" and e["object"] == "DBA"]
    assert ora[0]["action"] == "grant" and ora[0]["user"] == "APP_ADMIN"
    ct = [e for e in events if e["source"] == "cloudtrail" and e["action"] == "logon"]
    assert [e["outcome"] for e in ct] == ["failure"] * 3 + ["success"]


def test_ex05_matches_equals_and_one_of():
    m = load("ex05_detection_engine")
    ev = m.event(source="oracle", action="logon", user="SYS")
    assert m.matches(ev, {"action": "logon", "user": ["SYS", "SYSTEM"]})
    assert not m.matches(ev, {"action": "logon", "user": ["APP"]})
    assert not m.matches(ev, {"source": "windows"})
    assert m.matches(ev, {})


def test_ex05_alerts_with_evidence():
    m = load("ex05_detection_engine")
    alerts = m.run_rules(m.RULES, m.load_all(DATA))
    got = [(a["rule_id"], a["entity"]) for a in alerts]
    assert got == [("AUTH-BRUTE-001", "203.0.113.50|oracle"), ("DB-BRUTE-001", "db-jump-02|SYS"),
                   ("AUTH-SPRAY-001", "198.51.100.23"), ("EDR-RARE-001", "msiexec.exe"),
                   ("EDR-RARE-001", "rclone.exe"), ("AUTH-BRUTE-001", "203.0.113.99|administrator"),
                   ("CLOUD-TAMPER-001", "temp-contractor"), ("DB-PRIV-001", "APP_ADMIN")]
    first = alerts[0]
    assert first["count"] == 10 and len(first["evidence"]) == 5 and "203.0.113.50" in first["evidence"][0]
    assert all(a["first_seen"] <= a["last_seen"] for a in alerts)


def test_ex05_score_against_ground_truth():
    m = load("ex05_detection_engine")
    s = m.score(m.run_rules(m.RULES, m.load_all(DATA)), m.load_truth(DATA))
    assert (s["precision"], s["recall"]) == (0.875, 0.875)
    assert s["fp"] == ["EDR-RARE-001:msiexec.exe"]
    assert s["fn"] == ["AUTH-BRUTE-001:192.0.2.77|svc_backup"]       # the slow brute force got through
    assert m.score([], [])["precision"] == 0.0


def test_ex05_tuning_trades_precision_for_recall():
    m = load("ex05_detection_engine")
    events, truth = m.load_all(DATA), m.load_truth(DATA)
    tuned = [dict(r, window_minutes=60, threshold=9) if r["id"] == "AUTH-BRUTE-001" else r for r in m.RULES]
    s = m.score(m.run_rules(tuned, events), truth)
    assert s["recall"] == 1.0 and s["fn"] == []


def test_ex05_cloud_tamper_rule_uses_attack_v19_id():
    # ATT&CK v19 (April 2026) revoked T1562.008; the replacement is T1685.002 (Defense Impairment)
    m = load("ex05_detection_engine")
    tamper = next(r for r in m.RULES if r["id"] == "CLOUD-TAMPER-001")
    assert tamper["attack"] == "T1685.002"
    assert not any(r["attack"].startswith("T1562") for r in m.RULES)


def test_ex05_unknown_rule_type_is_refused():
    m = load("ex05_detection_engine")
    with pytest.raises(ValueError):
        m.run_rules([{"id": "X-1", "type": "magic"}], [])


def test_ex05_exports_kql_spl_sigma():
    m = load("ex05_detection_engine")
    spray = next(r for r in m.RULES if r["id"] == "AUTH-SPRAY-001")
    kql = m.to_kql(spray)
    assert kql.splitlines() == ["Events", '| where action == "logon" and outcome == "failure"',
                                "| summarize n = dcount(user) by src, bin(ts, 10m)", "| where n >= 5"]
    assert "dc(user)" in m.to_spl(spray) and "span=10m" in m.to_spl(spray)
    rare = next(r for r in m.RULES if r["type"] == "rare")
    assert m.to_kql(rare).splitlines()[-1] == "| where n <= 1"
    brute = m.to_kql(m.RULES[0])
    assert 'source in ("linux_auth", "windows")' in brute and "count()" in brute
    sig = m.to_sigma(spray)
    assert sig["detection"]["condition"] == "selection | count(user) by src >= 5" and sig["tags"] == ["attack.t1110.003"]
