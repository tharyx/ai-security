"""Tests for chapter 09: classes and dataclasses.

By default they run against solutions/. Point them at your own work:

    # PowerShell, repository root
    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch09-classes-and-dataclasses -k ex03
    Remove-Item Env:PYSEC_ANSWERS
"""

from __future__ import annotations

import dataclasses
import importlib.util
import json
import os
import pickle
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


def answers_dir() -> Path:
    raw = os.environ.get("PYSEC_ANSWERS", "solutions"); p = Path(raw)
    return p if p.is_absolute() else HERE / raw


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_{name}", answers_dir() / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


EXERCISES = ["ex01_severity_and_findings", "ex02_alert_dedup", "ex03_redacted_secret",
             "ex04_asset_inventory", "ex05_findings_register"]


@pytest.mark.parametrize("name", EXERCISES)
def test_ch09_exercise_starters_import_cleanly(name):
    path = HERE / "exercises" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"pysec_ch09_starter_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)      # must not raise: TODOs live inside functions


# ---- ex01: Severity and Finding ---------------------------------------------

def test_ex01_severity_orders_as_numbers_and_parses_text():
    m = load("ex01_severity_and_findings")
    S = m.Severity
    assert S.CRITICAL > S.HIGH > S.MEDIUM > S.LOW > S.INFO
    assert S.parse(" High ") is S.HIGH and S.parse("critical") is S.CRITICAL
    for bad in ("severe", "", 3):
        with pytest.raises(ValueError):
            S.parse(bad)


def test_ex01_finding_is_frozen_and_normalised():
    m = load("ex01_severity_and_findings")
    f = m.Finding("TLS_DISABLED", " WEB-01.Example.com ", "high")
    assert f.severity is m.Severity.HIGH
    assert f.asset == "web-01.example.com"
    assert f.key == ("TLS_DISABLED", "web-01.example.com")
    with pytest.raises(dataclasses.FrozenInstanceError):
        f.severity = m.Severity.LOW
    with pytest.raises(ValueError):
        m.Finding("", "web-01", m.Severity.LOW)


def test_ex01_equal_findings_compare_equal_and_hash():
    m = load("ex01_severity_and_findings")
    a = m.Finding("R1", "host", m.Severity.LOW)
    b = m.Finding("R1", "HOST", m.Severity.LOW)
    assert a == b and len({a, b}) == 1    # frozen dataclasses are hashable


def test_ex01_sort_and_filter():
    m = load("ex01_severity_and_findings")
    S, F = m.Severity, m.Finding
    items = [F("B", "h2", S.MEDIUM), F("A", "h1", S.CRITICAL), F("A", "h0", S.MEDIUM), F("Z", "h", S.INFO)]
    assert [(f.rule_id, f.asset) for f in m.sort_findings(items)] == [
        ("A", "h1"), ("A", "h0"), ("B", "h2"), ("Z", "h")]
    assert [f.rule_id for f in m.at_least(items, S.MEDIUM)] == ["A", "A", "B"]
    d = F("A", "h1", S.CRITICAL, "t", ("pci",)).to_dict()
    assert d == {"rule_id": "A", "asset": "h1", "severity": "CRITICAL", "title": "t", "tags": ["pci"]}
    json.dumps(d)    # must be JSON-safe


# ---- ex02: alert dedup --------------------------------------------------------

def test_ex02_dedupe_groups_by_rule_and_host():
    m = load("ex02_alert_dedup")
    A = m.Alert
    groups = m.dedupe([A("BF", "vpn-01", 100), A("BF", "VPN-01 ", 160, count=4),
                       A("NEW_ADMIN", "dc-01", 120), A("BF", "vpn-01", 130)])
    assert [(g.rule, g.host, g.count) for g in groups] == [("BF", "vpn-01", 6), ("NEW_ADMIN", "dc-01", 1)]
    bf = groups[0]
    assert (bf.first_ts, bf.last_ts, bf.duration) == (100, 160, 60)
    assert bf.sample_ts == [100, 160, 130]


def test_ex02_samples_capped_and_groups_do_not_share_lists():
    m = load("ex02_alert_dedup")
    groups = m.dedupe([m.Alert("R", "h", t) for t in range(10)] + [m.Alert("Q", "h", 50)], max_samples=2)
    assert groups[0].sample_ts == [0, 1]
    assert groups[1].sample_ts == [50]          # a shared default list would show [0, 1, 50]
    assert groups[0].sample_ts is not groups[1].sample_ts


def test_ex02_noisiest():
    m = load("ex02_alert_dedup")
    groups = m.dedupe([m.Alert("A", "h", 5, 3), m.Alert("B", "h", 1, 3), m.Alert("C", "h", 2, 9)])
    assert [g.rule for g in m.noisiest(groups, 2)] == ["C", "B"]
    assert m.dedupe([]) == []


# ---- ex03: RedactedSecret -----------------------------------------------------

FAKE_SECRET = "FAKE-" + "s3cr3t-" + "value-123"


def test_ex03_repr_str_format_never_show_value():
    m = load("ex03_redacted_secret")
    s = m.RedactedSecret(FAKE_SECRET)
    shown = [repr(s), str(s), f"{s}", f"{s:>20}", "%s" % s, str([s]), str({"pw": s})]
    for text in shown:
        assert FAKE_SECRET not in text and "s3cr3t" not in text
    assert repr(s) == "RedactedSecret('********')"
    assert s.reveal() == FAKE_SECRET


def test_ex03_no_dict_no_pickle_no_hash():
    m = load("ex03_redacted_secret")
    s = m.RedactedSecret(FAKE_SECRET)
    assert not hasattr(s, "__dict__")
    with pytest.raises(TypeError):
        pickle.dumps(s)
    with pytest.raises(TypeError):
        hash(s)


def test_ex03_validation_equality_and_fingerprint():
    m = load("ex03_redacted_secret")
    for bad in ("", None, 123):
        with pytest.raises(ValueError):
            m.RedactedSecret(bad)
    a, b, c = m.RedactedSecret(FAKE_SECRET), m.RedactedSecret(FAKE_SECRET), m.RedactedSecret("other")
    assert a == b and a != c
    assert a != FAKE_SECRET             # never equal to a plain string
    fp = a.fingerprint()
    assert len(fp) == 8 and fp == b.fingerprint() != c.fingerprint()
    assert fp not in FAKE_SECRET


def test_ex03_service_account_repr_hides_token():
    m = load("ex03_redacted_secret")
    token = "FAKE-" + "tok-" + "9f8e7d"
    acct = m.ServiceAccount("svc-backup", api_token=token, db_password=m.RedactedSecret(FAKE_SECRET))
    text = repr(acct)
    assert "svc-backup" in text and token not in text and FAKE_SECRET not in text
    safe = acct.safe_dict()
    assert safe["api_token"] == m.MASK and safe["db_password"] == acct.db_password.fingerprint()
    assert token not in json.dumps(safe)
    assert m.ServiceAccount("x", api_token=token).safe_dict()["db_password"] is None


# ---- ex04: asset inventory ----------------------------------------------------

def _inventory(m):
    inv = m.Inventory()
    inv.add(m.Asset("Web-01.example.com.", "192.0.2.10", "team-web", "prod", True, {" PCI "}))
    inv.add(m.Asset("db-01.example.com", "192.0.2.20", "team-dba", "prod", tags={"pci", "oracle"}))
    inv.add(m.Asset("dev-01.example.com", "198.51.100.5", "team-web"))
    return inv


def test_ex04_asset_validation():
    m = load("ex04_asset_inventory")
    a = m.Asset(" Web-01.Example.com. ", " 192.0.2.10 ", "team", tags={" PCI "})
    assert (a.hostname, a.ip, a.tags) == ("web-01.example.com", "192.0.2.10", {"pci"})
    for kwargs in ({"ip": "999.1.1.1"}, {"environment": "staging"}, {"owner": "  "}, {"hostname": " "}):
        args = {"hostname": "h", "ip": "192.0.2.1", "owner": "o", **kwargs}
        with pytest.raises(ValueError):
            m.Asset(**args)


def test_ex04_lookups():
    m = load("ex04_asset_inventory")
    inv = _inventory(m)
    assert len(inv) == 3
    assert inv.get("WEB-01.EXAMPLE.COM").owner == "team-web"
    assert inv.by_ip("192.0.2.20").hostname == "db-01.example.com"
    assert inv.by_ip("not-an-ip") is None and inv.get("nope") is None
    assert "web-01.example.com" in inv and 42 not in inv


def test_ex04_queries():
    m = load("ex04_asset_inventory")
    inv = _inventory(m)
    assert [a.hostname for a in inv.with_tag("pci")] == ["db-01.example.com", "web-01.example.com"]
    assert [a.hostname for a in inv.internet_facing_prod()] == ["web-01.example.com"]
    assert inv.owners() == {"team-dba": ["db-01.example.com"],
                            "team-web": ["dev-01.example.com", "web-01.example.com"]}


def test_ex04_duplicates_rejected():
    m = load("ex04_asset_inventory")
    inv = _inventory(m)
    with pytest.raises(ValueError):
        inv.add(m.Asset("WEB-01.example.com", "203.0.113.9", "x"))
    with pytest.raises(ValueError):
        inv.add(m.Asset("new.example.com", "192.0.2.10", "x"))
    assert len(inv) == 3


# ---- ex05: findings register (mini-project) -----------------------------------

def _register(m):
    S, F = m.Severity, m.Finding
    reg = m.FindingsRegister()
    assert reg.add(F("TLS_DISABLED", "web-01.example.com", S.MEDIUM)) is True
    assert reg.add(F("TLS_DISABLED", "WEB-01.example.com", S.HIGH)) is False
    reg.add(F("DEFAULT_PASSWORD", "db-01.example.com", S.CRITICAL))
    reg.add(F("DEBUG_ON", "dev-01.example.com", S.LOW, occurrences=5))
    reg.add(F("DEBUG_ON", "dev-01.example.com", S.INFO))
    reg.add(F("OPEN_PORT", "web-02.example.com", S.HIGH, occurrences=3))
    return reg


def test_ex05_dedupe_merges_and_escalates_never_downgrades():
    m = load("ex05_findings_register")
    reg = _register(m)
    assert len(reg) == 4
    tls = reg.get("TLS_DISABLED", "web-01.example.com")
    assert tls.severity is m.Severity.HIGH and tls.occurrences == 2
    dbg = reg.get("DEBUG_ON", "DEV-01.example.com")
    assert dbg.severity is m.Severity.LOW and dbg.occurrences == 6


def test_ex05_prioritised_order_and_summary():
    m = load("ex05_findings_register")
    reg = _register(m)
    assert [f.rule_id for f in reg.prioritised()] == ["DEFAULT_PASSWORD", "OPEN_PORT", "TLS_DISABLED", "DEBUG_ON"]
    assert reg.summary() == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 1, "INFO": 0}
    assert list(reg.summary()) == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def test_ex05_status_needs_reason_and_leaves_open_list():
    m = load("ex05_findings_register")
    reg = _register(m)
    with pytest.raises(ValueError):
        reg.set_status(("DEBUG_ON", "dev-01.example.com"), "accepted", reason="  ")
    with pytest.raises(ValueError):
        reg.set_status(("DEBUG_ON", "dev-01.example.com"), "ignored", reason="x")
    with pytest.raises(KeyError):
        reg.set_status(("NOPE", "x"), "fixed", reason="x")
    new = reg.set_status(("DEBUG_ON", "DEV-01.example.com"), "accepted", reason="dev only")
    assert new.status == "accepted"
    assert "DEBUG_ON" not in [f.rule_id for f in reg.prioritised()]
    assert "DEBUG_ON" in [f.rule_id for f in reg.prioritised(include_closed=True)]
    assert reg.summary()["LOW"] == 0


def test_ex05_audit_log_is_append_only_and_frozen():
    m = load("ex05_findings_register")
    reg = _register(m)
    log = reg.audit_log
    assert isinstance(log, tuple)
    assert [e.action for e in log] == ["added", "escalated", "added", "added", "merged", "added"]
    assert [e.seq for e in log] == [1, 2, 3, 4, 5, 6]
    assert log[1].detail == "MEDIUM->HIGH"
    with pytest.raises(dataclasses.FrozenInstanceError):
        log[0].action = "deleted"
    assert len(reg.audit_log) == 6     # the returned tuple was a copy


def test_ex05_json_round_trip():
    m = load("ex05_findings_register")
    reg = _register(m)
    reg.set_status(("OPEN_PORT", "web-02.example.com"), "fixed", reason="closed in firewall")
    data = json.loads(reg.to_json())
    assert data["findings"][0]["severity"] == "CRITICAL"
    assert {row["rule_id"] for row in data["findings"]} == {"DEFAULT_PASSWORD", "OPEN_PORT", "TLS_DISABLED", "DEBUG_ON"}
    again = m.FindingsRegister.from_json(reg.to_json())
    assert len(again) == 4
    assert again.get("OPEN_PORT", "web-02.example.com").status == "fixed"
    assert again.get("TLS_DISABLED", "web-01.example.com").occurrences == 2
    assert again.summary() == reg.summary()
