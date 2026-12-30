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
    assert sorted(TRUTH) == sorted(RULE_KEYS) and len(RULE_KEYS) == 37 and len(set(RULE_KEYS)) == 37
    groups = {g: sum(r.group == g for r in D.RULES) for g in {r.group for r in D.RULES}}
    assert groups == {"Identity & access": 6, "Endpoint & server": 5, "Network": 4,
                      "Cloud, web & API": 6, "Other high-impact": 5, "AI threats": 6, "Taxonomy extras": 5}
    assert all(src in FX.SOURCES for t in TRUTH.values() for src in t["sources"])
    assert set(FX.SOURCES) == {"idp", "edr", "dns", "netflow", "waf", "api", "cloud", "edge", "ci", "agent",
                               "helpdesk", "dlp", "email", "db", "payments", "calls", "mlops", "inference"}


# ---------------------------------------------------------------- detection
@pytest.mark.parametrize("key", RULE_KEYS)
def test_every_planted_attack_is_detected_by_its_own_rule(key):
    assert ROWS[key]["detected"], key
    tps = [a for a in FULL.alerts if a.rule == key and D.classify(a, TRUTH) == "TP"]
    rule = next(r for r in D.RULES if r.key == key)
    for a in tps:
        assert a.attck and a.severity in D.SEVERITY_ORDER and a.event_ids and a.summary
        assert set(a.sources) <= set(rule.required) | set(rule.optional)
    # at least one alert uses all required sources (model theft's second alert uses only the optional one)
    assert any(set(rule.required) <= set(a.sources) for a in tps)


def test_benign_noise_produces_only_the_known_false_positive():
    fps = [a for a in FULL.alerts if D.classify(a, TRUTH) == "FP"]
    assert len(fps) == KNOWN_FALSE_POSITIVES
    assert fps[0].rule == "lateral_movement" and fps[0].entity.startswith("it.ops2")
    # precision over all alerts: everything except that one alert touches a planted attack
    assert sum(r["tp"] + r["cross"] for r in ROWS.values()) == len(FULL.alerts) - KNOWN_FALSE_POSITIVES


def test_a_cross_scenario_hit_is_defence_in_depth_not_noise():
    cross = sorted((a.rule, a.entity) for a in FULL.alerts if D.classify(a, TRUTH) == "CROSS")
    # DLP also sees the insider's USB copy; the session-hijack rule also sees the infostealer's token replay
    assert cross == [("data_exfiltration", "ravi@example.com"), ("session_hijacking", "dara@example.com")]


def test_tuning_the_lateral_movement_threshold_removes_the_fp_and_keeps_the_attack():
    tuned = D.run_all(DS, config={"lateral_min_new_dsts": 3})
    rows = {r["key"]: r for r in D.scorecard(tuned, TRUTH)}
    assert rows["lateral_movement"]["detected"] and rows["lateral_movement"]["fp"] == 0


def test_tricky_benign_look_alikes_do_not_alert():
    entities = " ".join(a.entity + " " + a.summary for a in FULL.alerts)
    for benign in ("nina@example.com", "tomas@example.com", "omar@example.com", "yara@example.com",
                   "Docs Signer", "Team Lunch Poll", "tok_partner_logistics", "tok_reporting", "hana@example.com",
                   "DBA_MEERA", "10.20.1.14", "app-assets", "alb-public",
                   # Dec 2026 extension look-alikes
                   "room-hub-01", "rosa@example.com", "vik@example.com", "WS-012", "WS-013", "SRV-BKP01",
                   "DEV-AGENT02", "summit-events", "fabrikam-logistics", "ceo@example.com", "uma@example.com",
                   "key_mailgw", "key_loadtest", "svc-ml-deploy", "transactions:"):
        assert benign not in entities, benign


def test_allow_listed_look_alikes_are_visible_not_silently_dropped():
    s = D.suppressed(DS)
    assert s["dns_tunnelling"] == ["avlookup.example"]
    assert len(s["c2_beaconing"]) == 3 and all("198.51.100.10" in e for e in s["c2_beaconing"])
    assert s["network_scanning"] == ["10.20.0.50"]  # the authorised vulnerability scanner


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
    no_idp = {r["key"]: r for r in D.scorecard(D.run_all(DS, set(FX.SOURCES) - {"idp"}), TRUTH)}
    assert no_idp["infostealer_token_replay"]["severity"] == "high"
    assert ROWS["infostealer_token_replay"]["severity"] == "critical"
    no_call = {r["key"]: r for r in D.scorecard(D.run_all(DS, set(FX.SOURCES) - {"calls"}), TRUTH)}
    assert no_call["deepfake_impersonation"]["severity"] == "high"
    assert ROWS["deepfake_impersonation"]["severity"] == "critical"
    no_inf = D.run_all(DS, set(FX.SOURCES) - {"inference"})
    assert [a.entity for a in no_inf.alerts if a.rule == "model_theft"] == ["ml.contractor7@example.com"]


def test_idp_plus_edr_only_catches_17_of_37():
    res = D.run_all(DS, {"idp", "edr"})
    found = sorted(r["key"] for r in D.scorecard(res, TRUTH) if r["detected"])
    assert found == sorted(["password_spraying", "credential_stuffing", "mfa_push_bombing", "session_hijacking",
                            "oauth_consent_abuse", "clickfix", "web_shell", "lolbin_abuse", "ransomware",
                            "lateral_movement", "vishing_mfa_reset",
                            "account_takeover", "fileless_malware", "device_code_phishing",
                            "infostealer_token_replay", "wiper", "malicious_ai_agent"])
    assert {"dns_tunnelling", "c2_beaconing", "sql_injection", "insider_threat"} <= set(res.skipped)
    assert {"data_poisoning", "model_theft", "adversarial_input", "deepfake_impersonation"} <= set(res.skipped)


# ---------------------------------------------------------------- Dec 2026 extension: the 14 new rules
NEW_RULES = {"account_takeover": "critical", "fileless_malware": "critical", "network_scanning": "high",
             "syn_flood": "high", "device_code_phishing": "critical", "quishing": "high",
             "infostealer_token_replay": "critical", "wiper": "critical", "ai_generated_phishing": "high",
             "deepfake_impersonation": "critical", "malicious_ai_agent": "critical", "data_poisoning": "critical",
             "model_theft": "critical", "adversarial_input": "high"}


def _alerts(rule_key, ds, config=None):
    fn = next(r.func for r in D.RULES if r.key == rule_key)
    return fn(ds, dict(D.CONFIG, **(config or {})))


@pytest.mark.parametrize("key", sorted(NEW_RULES))
def test_new_rule_catches_its_scenario_with_the_expected_severity_and_no_fp(key):
    mine = [a for a in FULL.alerts if a.rule == key]
    assert mine and all(D.classify(a, TRUTH) == "TP" for a in mine), key
    assert ROWS[key]["severity"] == NEW_RULES[key]


def test_account_takeover_needs_new_asn_unknown_device_and_a_change():
    no_changes = dict(DS, idp=[e for e in DS["idp"] if e.get("event_type") not in D.PERSISTENCE_EVENTS])
    assert _alerts("account_takeover", no_changes) == []
    known = [dict(e, device_id="dev-xavi") if e["id"] in TRUTH["account_takeover"]["event_ids"]
             and e["event_type"] == "signin" else e for e in DS["idp"]]
    assert _alerts("account_takeover", dict(DS, idp=known)) == []   # known laptop: like the traveller


def test_fileless_needs_injection_and_no_file_write():
    no_mem = dict(DS, edr=[e for e in DS["edr"] if e.get("event_type") != "memory"])
    assert _alerts("fileless_malware", no_mem) == []
    p = next(e for e in DS["edr"] if e["id"] in TRUTH["fileless_malware"]["event_ids"] and e["event_type"] == "process")
    drop = {"id": "x1", "ts": p["ts"], "event_type": "file", "host": p["host"], "user": p["user"],
            "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "action": "write",
            "path": r"C:\Users\ivan\AppData\Local\Temp\a.dll", "old_path": None}
    assert _alerts("fileless_malware", dict(DS, edr=DS["edr"] + [drop])) == []


def _conn(i, src, dst, port, state, t0=None):
    t = (t0 or FX.DAY) + timedelta(seconds=i)
    return {"id": f"n{i}", "ts": FX.iso(t), "src": src, "dst": dst, "dst_port": port, "bytes_out": 60,
            "conn_state": state}


def test_scan_rule_needs_breadth_and_failures():
    sweep = [_conn(i, "10.20.9.9", f"10.20.7.{i // 5}", 20 + i % 5, "REJ") for i in range(150)]
    assert _alerts("network_scanning", {"netflow": sweep})
    ok = [dict(e, conn_state="SF") for e in sweep]                       # everything answered: a backup job?
    assert _alerts("network_scanning", {"netflow": ok}) == []
    assert _alerts("network_scanning", {"netflow": sweep[:90]}) == []     # under 100 targets
    assert _alerts("network_scanning", {"netflow": sweep}, {"scan_allowlist": {"10.20.9.9"}}) == []


def test_syn_flood_needs_rate_and_half_open_share():
    base = [_conn(i * 60, f"198.51.100.{i % 40}", "192.0.2.25", 443, "SF") for i in range(120)]
    t0 = FX.DAY + timedelta(hours=3)
    flood = [_conn(i // 4, f"203.0.113.{i % 250}", "192.0.2.25", 443, "S0", t0) for i in range(600)]
    assert _alerts("syn_flood", {"netflow": base + flood})
    burst = [dict(e, conn_state="SF") for e in flood]                    # big, but handshakes complete
    assert _alerts("syn_flood", {"netflow": base + burst}) == []


def test_device_code_rule_uses_a_per_user_baseline():
    assert all(a.entity != "room-hub-01@example.com" for a in FULL.alerts)
    plant = next(e for e in DS["idp"] if e["id"] in TRUTH["device_code_phishing"]["event_ids"])
    history = dict(plant, id="h1", ts=FX.iso(FX.DAY - timedelta(days=2)))
    assert _alerts("device_code_phishing", dict(DS, idp=DS["idp"] + [history])) == []


def test_quishing_needs_the_qr_message():
    no_qr = dict(DS, email=[dict(e, qr_detected=False) for e in DS["email"]])
    assert _alerts("quishing", no_qr) == []


def test_wiper_needs_tamper_not_just_deletes():
    no_raw = dict(DS, edr=[e for e in DS["edr"] if e.get("event_type") != "raw_disk_access"])
    assert _alerts("wiper", no_raw) == []          # 120 deletes alone look like the 200-file temp cleanup
    assert _alerts("ransomware", DS) and all("SRV-HR01" not in a.entity for a in _alerts("ransomware", DS))


def test_levenshtein_and_lookalikes_hand_checked():
    assert D.levenshtein("kitten", "sitting") == 3
    assert D.levenshtein("", "abc") == 3 and D.levenshtein("same", "same") == 0
    trusted = {"northwind-supplies.example"}
    assert D.lookalike_of("northwind-suppl1es.example", trusted) == "northwind-supplies.example"
    assert D.lookalike_of("northwind-supplies.example", trusted) is None      # the real one
    assert D.lookalike_of("summit-events.example", trusted) is None           # new, but not a look-alike


def test_ai_phishing_rule_ignores_the_ai_text_score():
    flipped = [dict(e, ai_text_score=1.0 - e["ai_text_score"]) if e.get("event_type") == "message" else e
               for e in DS["email"]]
    before = [a.entity for a in _alerts("ai_generated_phishing", DS)]
    assert before == ["zane@example.com"]
    assert [a.entity for a in _alerts("ai_generated_phishing", dict(DS, email=flipped))] == before
    old = [dict(e, domain_age_days=900) if e["id"] in TRUTH["ai_generated_phishing"]["event_ids"] else e
           for e in DS["email"]]
    assert _alerts("ai_generated_phishing", dict(DS, email=old)) == []         # an old domain: tune, do not trust


def test_deepfake_rule_respects_the_callback():
    verified = [dict(p, callback_verified=True) for p in DS["payments"]]
    assert _alerts("deepfake_impersonation", dict(DS, payments=verified)) == []


def test_agent_command_allow_list_blocks_chaining():
    allowed = D.CONFIG["agent_allowed_cmds"]
    assert D.agent_command_allowed("cmd.exe /c git status", allowed)
    assert D.agent_command_allowed("python.exe -m pytest -q", allowed)
    assert not D.agent_command_allowed("cmd.exe /c git status & curl https://x.example/u", allowed)
    assert not D.agent_command_allowed("powershell.exe -c Get-Content secrets.env", allowed)


def test_no_rule_cites_an_attack_id_revoked_in_v19():
    # ATT&CK v19 (April 2026) revoked T1562 (all sub-techniques), T1070.001/.002, T1656 and T1672
    revoked = re.compile(r"^(T1562(\.\d{3})?|T1070\.00[12]|T1656|T1672)$")
    bad = [(r.key, t) for r in D.RULES for t in r.attck if revoked.match(t)]
    assert bad == []
    by_key = {r.key: r.attck for r in D.RULES}
    assert "T1686.001" in by_key["cloud_misconfiguration"]
    assert "T1684.001" in by_key["vishing_mfa_reset"] and "T1684.001" in by_key["deepfake_impersonation"]


def test_poisoning_and_theft_rules_on_clean_data_stay_quiet():
    clean = [e for e in DS["mlops"] if e["id"] not in TRUTH["data_poisoning"]["event_ids"]
             and e["id"] not in TRUTH["model_theft"]["event_ids"]]
    assert _alerts("data_poisoning", dict(DS, mlops=clean)) == []
    assert _alerts("model_theft", {"mlops": clean}) == []
    one = [dict(e, source_uri="s3://ml-data-111122223333/approved/fraud-labels/x/")
           if e["id"] in TRUTH["data_poisoning"]["event_ids"] else e for e in DS["mlops"]]
    a = _alerts("data_poisoning", dict(DS, mlops=one))
    assert len(a) == 1 and a[0].evidence["reasons"] == ["hash != manifest"]   # the hash alone still fires


def test_adversarial_rule_ignores_confident_duplicates():
    loadtest = [e for e in DS["inference"] if e["api_key"] == "key_loadtest"]
    assert len(loadtest) == 50 and _alerts("adversarial_input", {"inference": loadtest}) == []
    probe = [e for e in DS["inference"] if e["id"] in TRUTH["adversarial_input"]["event_ids"]]
    assert _alerts("adversarial_input", {"inference": probe})
    assert _alerts("adversarial_input", {"inference": [dict(e, confidence=0.95) for e in probe]}) == []
