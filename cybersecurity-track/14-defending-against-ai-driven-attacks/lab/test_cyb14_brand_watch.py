"""Tests for module 14 lesson 07 (brand and look-alike domain watch). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider

FAKE brand (examplebank.example), FAKE feeds. Key values are random and made at runtime.
"""

import io
import json
import logging
import pickle
import secrets

import pytest

from aisec_lab import load_lab_module

bl = load_lab_module(__file__, "brand_lookalikes")
bw = load_lab_module(__file__, "brand_watch")
fx = load_lab_module(__file__, "brand_watch_fixtures")

BRAND = fx.BRAND_DOMAINS[0]


@pytest.fixture()
def keys(monkeypatch):
    for env in bw.KEY_ENV.values():
        monkeypatch.setenv(env, "t-" + secrets.token_hex(12))
    k, missing = bw.load_keys()
    assert not missing
    return k


@pytest.fixture()
def report(keys):
    return bw.run(bl.generate(BRAND), fx, keys, fx.TODAY, fx.BRAND_DOMAINS,
                  fx.DEFENSIVE_REGISTRATIONS)


def tier_of(report, domain):
    return next(f for f in report.findings if f.domain == domain)


# ---- look-alike generation ----------------------------------------------------------------

def test_each_fuzzer_produces_the_expected_example():
    got = {(c.fuzzer, c.domain) for c in bl.generate(BRAND)}
    for want in [("omission", "exampleban.example"), ("repetition", "exampplebank.example"),
                 ("transposition", "exampelbank.example"), ("homoglyph", "examp1ebank.example"),
                 ("homoglyph", "exarnplebank.example"), ("hyphenation", "example-bank.example"),
                 ("added-word", "examplebank-login.example"),
                 ("added-word", "support-examplebank.example"),
                 ("tld-swap", "examplebank.test")]:
        assert want in got


def test_idn_homoglyph_is_punycode_and_round_trips():
    idn = next(c for c in bl.generate(BRAND) if c.display.startswith("е"))
    assert idn.domain == "xn--xamplebank-jsi.example" == fx.IDN_LOOKALIKE
    assert idn.is_idn and bl.to_unicode(idn.domain) == idn.display
    assert bl.is_mixed_script(idn.display.split(".")[0])
    assert not bl.is_mixed_script("examplebank")


def test_homoglyph_similarity_undoes_the_trick():
    assert bl.similarity("examp1ebank", "examplebank") == 1.0
    assert bl.similarity("exarnplebank", "examplebank") == 1.0
    assert bl.similarity("еxamplebank", "examplebank") == 1.0


def test_generator_never_returns_the_brand_itself_or_duplicates():
    names = [c.domain for c in bl.generate(BRAND)]
    assert BRAND not in names and len(names) == len(set(names))
    assert all(n.endswith((".example", ".test", ".invalid")) for n in names)    # reserved only


# ---- pipeline: score and rank -------------------------------------------------------------

def test_new_plus_cert_plus_similar_plus_reputation_is_high_and_ranks_first(report):
    top = report.findings[0]
    f = tier_of(report, "examp1ebank.example")
    assert f.tier == "high" and f.score == 100 and top.score == 100
    assert any("certificate issued" in r for r in f.reasons)


def test_ct_keyword_search_finds_a_name_the_generator_did_not_predict(report):
    f = tier_of(report, "secure-examplebank-portal.test")
    assert f.origin == "ct-keyword" and f.tier == "high"


def test_idn_lookalike_is_high_even_with_only_a_suspicious_verdict(report):
    assert tier_of(report, fx.IDN_LOOKALIKE).tier == "high"


def test_old_parked_lookalike_with_no_signals_is_low(report):
    f = tier_of(report, "exampelbank.example")
    assert f.tier == "low" and f.action == "watch list"


def test_lure_word_domain_with_cert_but_no_verdict_is_medium(report):
    assert tier_of(report, "examplebank-login.example").tier == "medium"


def test_own_and_defensive_domains_are_not_findings(report):
    names = {f.domain for f in report.findings}
    assert "examplebank.test" not in names
    assert not any(n == BRAND or n.endswith("." + BRAND) for n in names)
    assert report.defensive == ["examplebank.test"]


def test_close_unregistered_lookalikes_are_listed_for_defensive_registration(report):
    assert "exampleban.example" in report.unregistered_close
    assert all(not any(f.domain == n for f in report.findings) for n in report.unregistered_close)


def test_high_findings_draft_a_takedown_for_human_approval_not_send_it(report):
    for f in report.findings:
        if f.tier == "high":
            assert "draft takedown" in f.action and "human approval" in f.action


# ---- privacy gate -------------------------------------------------------------------------

def test_only_public_brand_values_reach_ct_keyword_and_exposure(report):
    assert {v for feed, v in report.outbound if feed == "exposure"} == {BRAND}
    assert {v for feed, v in report.outbound if feed == "ct" and "." not in v} == {"examplebank"}
    sent = {v for _, v in report.outbound}
    assert not any(v.endswith("." + BRAND) for v in sent)            # no own subdomain left


@pytest.mark.parametrize("feed,value,why", [
    ("reputation", "vpn.corp.examplebank.example", "own hostnames"),
    ("rdap", "mail.examplebank.example", "own hostnames"),
    ("exposure", "analyst@examplebank.example", "e-mail"),
    ("rdap", "198.51.100.23", "IP addresses"),
    ("rdap", "2001:db8::7", "IP addresses"),
    ("exposure", "examp1ebank.example", "only the public brand domains"),
    ("ct", "examplebank internal-wiki", "public brand keyword"),
    ("reputation", "unrelated-site.example", "not a generated"),
    ("telemetry", "examplebank.example", "unknown feed"),
])
def test_gate_refuses_anything_but_allowed_public_values(feed, value, why):
    gate = bw.PrivacyGate(fx.BRAND_DOMAINS)
    gate.register_public([c.domain for c in bl.generate(BRAND)], "generated")
    with pytest.raises(bw.PrivacyViolation, match=why):
        gate.check(feed, value)
    assert gate.outbound == [] and gate.refused[0][1] == value


def test_registering_own_subdomains_as_public_is_ignored():
    gate = bw.PrivacyGate(fx.BRAND_DOMAINS)
    gate.register_public(["hr-portal." + BRAND], "ct-log")
    with pytest.raises(bw.PrivacyViolation):
        gate.check("reputation", "hr-portal." + BRAND)


def test_exposure_result_is_counts_only(report):
    e = report.exposure[BRAND]
    assert set(e) == {"records_30d", "unique_accounts", "first_seen"}
    assert "user-a" not in repr(report)


# ---- API keys: environment only, never printed or logged ----------------------------------

def test_key_value_never_appears_in_repr_str_format_or_report(keys, report):
    k = keys["reputation"]
    for text in (repr(k), str(k), f"{k}", "{}".format(k), repr(report)):
        assert k.reveal() not in text
    assert "redacted" in repr(k)


def test_missing_key_raises_and_names_only_the_variable(monkeypatch):
    monkeypatch.delenv("BRANDWATCH_URLSCAN_KEY", raising=False)
    with pytest.raises(bw.KeyMissing, match="BRANDWATCH_URLSCAN_KEY is not set"):
        bw.ApiKey.from_env("BRANDWATCH_URLSCAN_KEY")


def test_redacting_filter_removes_the_key_from_log_lines(keys):
    buf = io.StringIO()
    log = logging.getLogger("test.brandwatch")
    log.propagate = False
    h = logging.StreamHandler(buf)
    h.addFilter(bw.RedactingFilter(list(keys.values())))
    log.addHandler(h)
    try:
        log.error("request failed, header was %s", keys["exposure"].reveal())
    finally:
        log.removeHandler(h)
    assert keys["exposure"].reveal() not in buf.getvalue() and "<redacted>" in buf.getvalue()


def test_key_cannot_be_serialised_into_a_cache_or_json(keys):
    with pytest.raises(TypeError):
        pickle.dumps(keys["exposure"])
    with pytest.raises(TypeError):
        json.dumps({"k": keys["exposure"]})


def test_without_keys_the_keyed_feeds_are_skipped_not_called(monkeypatch):
    for env in bw.KEY_ENV.values():
        monkeypatch.delenv(env, raising=False)
    keys, missing = bw.load_keys()
    assert keys == {} and set(missing) == set(bw.KEY_ENV.values())
    rep = bw.run(bl.generate(BRAND), fx, keys, fx.TODAY, fx.BRAND_DOMAINS,
                 fx.DEFENSIVE_REGISTRATIONS)
    assert not any(feed in ("reputation", "exposure") for feed, _ in rep.outbound)
    assert len(rep.skipped) == 2 and rep.exposure == {}
