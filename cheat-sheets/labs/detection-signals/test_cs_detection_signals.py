"""Tests: every planted attack is caught by its own rule, benign noise stays quiet, the signal
math (entropy, coefficient of variation) is right, and removing a log source removes exactly
the detections that depend on it."""

import math
import re
from datetime import timedelta

import pytest

from aisec_lab import load_lab_module

D = load_lab_module(__file__, "detectors")
FX = D.FX
DS = D.load_datasets()
TRUTH = D.load_truth()
FULL = D.run_all(DS)
ROWS = {r["key"]: r for r in D.scorecard(FULL, TRUTH)}
RULE_KEYS = [r.key for r in D.RULES]
KNOWN_FALSE_POSITIVES = 1  # it.ops2's first day: a new admin logs on to two new servers


# ---------------------------------------------------------------- fixtures
def test_fixtures_are_deterministic_and_match_the_committed_files():
    for name, text in FX.render().items():
        assert (D.FIXTURES / name).read_text("utf-8") == text, f"{name} drifted: re-run make_fixtures.py"


def test_fixtures_use_only_fake_documentation_data():
    ip_ok = ("192.0.2.", "198.51.100.", "203.0.113.", "10.20.", "0.0.0.0")
    host_ok = ("example.com", "example.net", "example.org", ".example")
    for src, events in DS.items():
        for ev in events:
            text = str(ev)
            for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
                assert ip.startswith(ip_ok), (src, ip)
            for host in re.findall(r"https?://([^/:\s'\"]+)", text):
                assert re.match(r"^\d", host) or host.endswith(host_ok), (src, host)
            for dom in re.findall(r"[\w.+-]+@([\w.-]+)", text):
                assert dom.endswith(host_ok), (src, dom)
            for asn in [ev.get("asn")] if ev.get("asn") else []:
                assert 64496 <= asn <= 64511 or 65536 <= asn <= 65551, (src, asn)


def test_one_planted_scenario_per_attack_in_the_infographic_groups():
    assert sorted(TRUTH) == sorted(RULE_KEYS) and len(RULE_KEYS) == 23
    groups = {g: sum(r.group == g for r in D.RULES) for g in {r.group for r in D.RULES}}
    assert groups == {"Identity & access": 5, "Endpoint & server": 4, "Network": 3,
                      "Cloud, web & API": 6, "Other high-impact": 5}
    assert all(src in FX.SOURCES for t in TRUTH.values() for src in t["sources"])
    assert set(FX.SOURCES) == {"idp", "edr", "dns", "netflow", "waf", "api", "cloud", "edge", "ci", "agent",
                               "helpdesk", "dlp", "email", "db"}


# ---------------------------------------------------------------- detection
@pytest.mark.parametrize("key", RULE_KEYS)
def test_every_planted_attack_is_detected_by_its_own_rule(key):
    assert ROWS[key]["detected"], key
    tps = [a for a in FULL.alerts if a.rule == key and D.classify(a, TRUTH) == "TP"]
    for a in tps:
        assert a.attck and a.severity in D.SEVERITY_ORDER and a.event_ids and a.summary
        assert set(a.sources) <= set(FX.SOURCES)
        rule = next(r for r in D.RULES if r.key == key)
        assert set(rule.required) <= set(a.sources)


def test_benign_noise_produces_only_the_known_false_positive():
    fps = [a for a in FULL.alerts if D.classify(a, TRUTH) == "FP"]
    assert len(fps) == KNOWN_FALSE_POSITIVES
    assert fps[0].rule == "lateral_movement" and fps[0].entity.startswith("it.ops2")
    # precision over all alerts: everything except that one alert touches a planted attack
    assert sum(r["tp"] + r["cross"] for r in ROWS.values()) == len(FULL.alerts) - KNOWN_FALSE_POSITIVES


def test_a_cross_scenario_hit_is_defence_in_depth_not_noise():
    cross = [a for a in FULL.alerts if D.classify(a, TRUTH) == "CROSS"]
    assert [(a.rule, a.entity) for a in cross] == [("data_exfiltration", "ravi@example.com")]


def test_tuning_the_lateral_movement_threshold_removes_the_fp_and_keeps_the_attack():
    tuned = D.run_all(DS, config={"lateral_min_new_dsts": 3})
    rows = {r["key"]: r for r in D.scorecard(tuned, TRUTH)}
    assert rows["lateral_movement"]["detected"] and rows["lateral_movement"]["fp"] == 0


def test_tricky_benign_look_alikes_do_not_alert():
    entities = " ".join(a.entity + " " + a.summary for a in FULL.alerts)
    for benign in ("nina@example.com", "tomas@example.com", "omar@example.com", "yara@example.com",
                   "Docs Signer", "Team Lunch Poll", "tok_partner_logistics", "tok_reporting", "hana@example.com",
                   "DBA_MEERA", "10.20.1.14", "app-assets", "alb-public"):
        assert benign not in entities, benign


def test_allow_listed_look_alikes_are_visible_not_silently_dropped():
    s = D.suppressed(DS)
    assert s["dns_tunnelling"] == ["avlookup.example"]
    assert len(s["c2_beaconing"]) == 3 and all("198.51.100.10" in e for e in s["c2_beaconing"])


# ---------------------------------------------------------------- signal math
def test_shannon_entropy_hand_checked():
    assert D.shannon_entropy("") == 0.0
    assert D.shannon_entropy("aaaa") == 0.0
    assert D.shannon_entropy("abab") == pytest.approx(1.0)
    assert D.shannon_entropy("abcd") == pytest.approx(2.0)
    assert D.shannon_entropy("aab") == pytest.approx(-(2 / 3 * math.log2(2 / 3) + 1 / 3 * math.log2(1 / 3)))
    assert D.shannon_entropy("aab") == pytest.approx(0.9183, abs=1e-4)
    assert D.shannon_entropy("0123456789abcdef") == pytest.approx(4.0)  # 16 distinct symbols


def test_coefficient_of_variation_hand_checked():
    assert D.coefficient_of_variation([60, 60, 60]) == 0.0
    assert D.coefficient_of_variation([50, 70]) == pytest.approx(10 / 60)   # pstdev 10, mean 60
    assert D.coefficient_of_variation([30, 90]) == pytest.approx(0.5)
    t0 = FX.DAY
    assert D.inter_arrival([t0 + timedelta(seconds=s) for s in (120, 0, 60)]) == [60.0, 60.0]
    with pytest.raises(ValueError):
        D.coefficient_of_variation([60])


def _flows(gaps):
    t, out = FX.DAY, []
    for i, g in enumerate(gaps):
        t += timedelta(seconds=g)
        out.append({"id": f"f{i}", "ts": FX.iso(t), "src": "10.20.9.9", "dst": "203.0.113.9", "dst_port": 443,
                    "bytes_out": 300})
    return out


def test_beacon_rule_separates_low_jitter_from_high_jitter():
    regular = _flows([60 + (i % 3 - 1) * 2 for i in range(30)])      # 58/60/62 s
    jittery = _flows([10 + (i * 17) % 41 for i in range(30)])        # 10..50 s
    assert D.r_beacon({"netflow": regular}, D.CONFIG)
    assert not D.r_beacon({"netflow": jittery}, D.CONFIG)
    assert not D.r_beacon({"netflow": regular[:10]}, D.CONFIG)       # too few connections


def test_dns_rule_needs_volume_length_and_entropy():
    def q(names):
        return [{"id": f"q{i}", "ts": FX.iso(FX.DAY), "client": "10.20.1.5", "query": n, "qtype": "TXT"}
                for i, n in enumerate(names)]
    assert D.base_domain("a.b.tun.example") == "tun.example"
    assert D.r_dns({"dns": q([f"www{i}.shop.example" for i in range(60)])}, D.CONFIG) == []   # short, low entropy
    hi = [f"{FX.hashlib.sha256(str(i).encode()).hexdigest()[:40]}.tun.example" for i in range(60)]
    assert D.r_dns({"dns": q(hi)}, D.CONFIG)                                                  # 60 x 40-char hex
    assert D.r_dns({"dns": q(hi[:20])}, D.CONFIG) == []                                       # not enough volume
    allow = dict(D.CONFIG, dns_allowlist={"tun.example"})
    assert D.r_dns({"dns": q(hi)}, allow) == []                                               # allow-listed


def test_sqli_patterns_catch_payloads_not_customers():
    for benign in ("/search?q=O%27Brien+boots", "/search?q=select+a+plan", "/search?q=union+station+map"):
        assert D.sqli_match(benign) == [], benign
    for bad in ("/p?id=1%27%20OR%20%271%27%3D%271", "/p?id=1 UNION ALL SELECT 1", "/s?q=' AND SLEEP(5)--"):
        assert D.sqli_match(bad), bad


def test_clickfix_needs_both_the_process_and_the_runmru_write():
    no_mru = dict(DS, edr=[e for e in DS["edr"] if e.get("event_type") != "registry"])
    assert not D.r_clickfix(no_mru, D.CONFIG)


# ---------------------------------------------------------------- log-source coverage
@pytest.mark.parametrize("source", list(FX.SOURCES))
def test_removing_a_log_source_removes_exactly_the_detections_that_depend_on_it(source):
    res = D.run_all(DS, set(FX.SOURCES) - {source})
    rows = {r["key"]: r for r in D.scorecard(res, TRUTH)}
    for r in D.RULES:
        if source in r.required:
            assert r.key in res.skipped and not rows[r.key]["detected"], (source, r.key)
        else:
            assert rows[r.key]["detected"], (source, r.key)


def test_optional_sources_only_change_severity():
    no_calls = {r["key"]: r for r in D.scorecard(D.run_all(DS, set(FX.SOURCES) - {"helpdesk"}), TRUTH)}
    assert no_calls["vishing_mfa_reset"]["detected"] and no_calls["vishing_mfa_reset"]["severity"] == "medium"
    assert ROWS["vishing_mfa_reset"]["severity"] == "critical"
    no_dlp = {r["key"]: r for r in D.scorecard(D.run_all(DS, set(FX.SOURCES) - {"dlp"}), TRUTH)}
    assert no_dlp["insider_threat"]["detected"] and no_dlp["insider_threat"]["severity"] == "high"
    assert ROWS["insider_threat"]["severity"] == "critical"


def test_idp_plus_edr_only_catches_11_of_23():
    res = D.run_all(DS, {"idp", "edr"})
    found = sorted(r["key"] for r in D.scorecard(res, TRUTH) if r["detected"])
    assert found == sorted(["password_spraying", "credential_stuffing", "mfa_push_bombing", "session_hijacking",
                            "oauth_consent_abuse", "clickfix", "web_shell", "lolbin_abuse", "ransomware",
                            "lateral_movement", "vishing_mfa_reset"])
    assert {"dns_tunnelling", "c2_beaconing", "sql_injection", "insider_threat"} <= set(res.skipped)
