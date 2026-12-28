"""Tests for module 16 (AI-assisted security testing). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/16-ai-assisted-security-testing -p no:cacheprovider
"""

import json
import os
import re
import tempfile
from pathlib import Path

from aisec_lab import load_lab_module

rp = load_lab_module(__file__, "recon_pipeline")
ap = load_lab_module(__file__, "attack_path")
fv = load_lab_module(__file__, "finding_validator")
pt = load_lab_module(__file__, "phishing_triage")
rep = load_lab_module(__file__, "report")

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SCOPE = rp.load("scope.json")


def run1():
    return rp.run_pipeline(rp.load("recon_run1.json"), SCOPE)


def run2():
    return rp.run_pipeline(rp.load("recon_run2.json"), SCOPE)


# ---- (a) recon pipeline ------------------------------------------------------------

def test_scope_gate_uses_dot_boundary_and_exclusions():
    assert rp.in_scope("api.example.com", SCOPE)[0]
    assert rp.in_scope("WWW.Example.com.", SCOPE)[0]
    assert not rp.in_scope("login.example.com.attacker.example", SCOPE)[0]
    assert not rp.in_scope("notportal.example", {"in_scope_domains": ["portal.example"]})[0]  # no dot boundary
    assert not rp.in_scope("examp1e.example", SCOPE)[0]
    ok, reason = rp.in_scope("payments.example.com", SCOPE)
    assert not ok and "excluded" in reason


def test_ai_suggestions_out_of_scope_are_rejected_and_never_probed():
    r = run1()
    rejected = {h for h, _, src in r.rejected if "ai_suggestion" in src}
    assert rejected == {"examp1e.example", "partner-portal.example.org", "payments.example.com"}
    for host in rejected:
        assert host not in r.probe_log and host not in r.assets


def test_every_probe_is_in_scope():
    for r in (run1(), run2()):
        assert r.probe_log
        assert all(rp.in_scope(h, SCOPE)[0] for h in r.probe_log)


def test_unresolved_ai_suggestion_is_dropped_not_reported():
    r = run1()
    assert r.unverified_ai == ["vpn.example.com"]
    assert "vpn.example.com" not in [a.host for a in r.ranked()]


def test_names_are_normalised_and_merged():
    r = run1()
    assert "www.example.com" in r.assets
    assert not any(h != h.lower() or h.endswith(".") for h in r.assets)


def test_forgotten_admin_staging_api_and_dangling_cname_are_p1():
    r = run1()
    tiers = {a.host: a.tier for a in r.ranked()}
    assert tiers["admin-old.example.com"] == "P1"
    assert tiers["staging-api.example.com"] == "P1"
    assert tiers["legacy.example.com"] == "P1"
    assert "dangling_cname" in r.assets["legacy.example.com"].tags
    assert "stale" in r.assets["legacy.example.com"].tags
    assert tiers["www.example.com"] == "P3"


def test_private_ip_in_public_dns_is_not_probed():
    r = run1()
    dev = r.assets["dev.example.com"]
    assert dev.status == "not_probed" and "internal_ip_in_public_dns" in dev.tags
    assert "dev.example.com" not in r.probe_log


def test_rate_limit_budget_is_respected():
    tight = json.loads(json.dumps(SCOPE))
    tight["rate_limit"]["max_probes_per_run"] = 3
    r = rp.run_pipeline(rp.load("recon_run1.json"), tight)
    assert len(r.probe_log) == 3
    assert any(a.status == "deferred" for a in r.assets.values())
    assert r.duration_s == 3 / tight["rate_limit"]["requests_per_second"]


def test_diff_alerts_on_new_p1_asset_and_tracks_fixes():
    d = rp.diff(run1(), run2())
    assert d.new == ["beta.example.com", "ci.example.com"]
    assert d.gone == ["legacy.example.com"]
    assert any("ci.example.com" in a and "P1" in a for a in d.alerts)
    assert not any("beta.example.com" in a for a in d.alerts)       # P3: listed, not alerted
    assert any(h == "staging-api.example.com" and "P1->P3" in what for h, what in d.changed)


# ---- (b) attack paths -------------------------------------------------------------

G = ap.AttackGraph.load()


def test_every_finding_is_low_or_medium_on_its_own():
    assert all(f["score"] < 7.0 for f in G.findings.values())
    assert max(f["score"] for f in G.findings.values()) == 4.3


def test_low_findings_chain_to_account_takeover_rated_critical():
    chains = G.chains("account_takeover")
    sets = {frozenset(c.findings) for c in chains}
    assert frozenset({"F3", "F4"}) in sets and frozenset({"F4", "F5"}) in sets
    assert len(chains) == 4
    worst = next(c for c in chains if c.findings == frozenset({"F3", "F4"}))
    assert G.rate(worst) == "Critical" and G.standalone_max(worst) < 4.0


def test_chain_needing_a_victim_click_is_rated_lower():
    c = next(c for c in G.chains("account_takeover") if c.findings == frozenset({"F4", "F5"}))
    assert G.rate(c) == "High"


def test_chain_steps_are_in_dependency_order():
    for goal in G.goals:
        for c in G.chains(goal):
            have = set(G.start)
            for eid in c.edges:
                e = G.by_id[eid]
                assert set(e.requires) <= have
                have.add(e.grants)
            assert goal in have


def test_fixing_one_link_breaks_the_chains_that_use_it():
    before = G.chains("account_takeover")
    after = G.chains("account_takeover", {"F3"})
    assert len(after) < len(before)
    assert all("F3" not in c.findings for c in after)
    assert G.chains("bulk_customer_data", {"F2"}) == []


def test_choke_points_and_smallest_fix_sets():
    assert G.choke_points("account_takeover") == set()
    assert G.choke_points("bulk_customer_data") == {"F1", "F2", "F3"}
    fixes = G.min_fix_sets(list(G.goals))
    assert {frozenset({"F3", "F5"}), frozenset({"F1", "F4"}), frozenset({"F2", "F4"})} == set(fixes)
    for s in fixes:
        assert all(not G.chains(g, s) for g in G.goals)


# ---- (c) validating AI findings ---------------------------------------------------

VERDICTS = {v.cid: v for v in fv.validate_all()}


def test_real_findings_are_confirmed_by_reproduction():
    for cid in ("C01", "C02", "C03", "C04", "C05"):
        assert VERDICTS[cid].label == "confirmed", VERDICTS[cid].reason
    assert {VERDICTS[c].maps_to for c in ("C01", "C02", "C03", "C04", "C05")} == set(G.findings)


def test_fabricated_cve_is_hallucinated():
    v = VERDICTS["C06"]
    assert v.label == "hallucinated" and "CVE-2099-31337" in v.reason


def test_non_existent_endpoint_is_hallucinated():
    assert VERDICTS["C07"].label == "hallucinated" and "does not exist" in VERDICTS["C07"].reason


def test_fabricated_response_is_caught_by_replay():
    v = VERDICTS["C08"]
    assert v.label == "hallucinated" and v.observed == [403]


def test_claim_without_evidence_is_not_confirmed():
    assert VERDICTS["C09"].label == "unconfirmed" and "false positive" in VERDICTS["C09"].reason


def test_real_cve_outside_affected_version_is_not_applicable():
    assert VERDICTS["C10"].label == "unconfirmed" and "not applicable" in VERDICTS["C10"].reason


def test_changing_the_claimed_evidence_flips_a_confirmed_finding():
    cands = fv.StubAIAssistant().candidate_findings()
    c = json.loads(json.dumps(next(x for x in cands if x["id"] == "C02")))
    c["evidence"]["response"]["body_contains"] = '"owner_id": 9999'
    assert fv.validate_all([c])[0].label == "hallucinated"


def test_validator_summary_counts():
    assert fv.summary(list(VERDICTS.values())) == {"confirmed": 5, "hallucinated": 3, "unconfirmed": 2}


# ---- (d) phishing triage ----------------------------------------------------------

CMP = pt.compare()


def test_every_sample_is_labelled_training_and_uses_reserved_names():
    data = pt.load()
    for s in data["samples"]:
        assert s["label"].startswith("TRAINING SAMPLE")
        for link in s.get("links", []):
            assert link.startswith("hxxp") and "[.]" in link          # defanged
            assert pt.registrable(pt.refang_domain(link)).endswith(".example")
        if s["channel"] == "email":
            assert s["from"].endswith(".example")
        for key in ("callback_given", "directory_number"):
            if key in s:
                assert re.fullmatch(r"\+1-555-01\d\d", s[key])


def test_lookalike_detection():
    prot = pt.load()["protected_domains"]
    assert pt.lookalike_of("c0rp.example", prot) == "corp.example"
    assert pt.lookalike_of("examplebank-secure.example", prot) == "examplebank.example"
    assert pt.lookalike_of("examplecour1er.example", prot) == "examplecourier.example"
    assert pt.lookalike_of("corp.example", prot) is None
    assert pt.lookalike_of("track.examplecourier.example", prot) is None


def test_ai_text_detector_flags_benign_mail_and_misses_human_phish():
    rows = {r["id"]: r for r in CMP["rows"]}
    assert CMP["detector_as_phish_filter"]["fp"] >= 3
    assert rows["L09"]["detector"] is True and rows["L09"]["author"] == "human"   # formal human text
    assert rows["L02"]["detector"] is False and rows["L02"]["malicious"]           # sloppy human phish
    assert rows["L06"]["detector"] is None                                         # cannot judge a voice call


def test_behavioural_signals_catch_human_and_ai_lures_with_no_false_positives():
    assert CMP["behavioural"] == {"tp": 7, "fp": 0, "fn": 0, "tn": 5}
    caught = {r["author"] for r in CMP["rows"] if r["malicious"] and r["behaviour_score"] >= pt.MALICIOUS_AT}
    assert caught == {"human", "ai"}


def test_bec_from_compromised_vendor_passes_dmarc_but_is_caught():
    row = next(r for r in CMP["rows"] if r["id"] == "L03")
    assert "dmarc_fail" not in row["signals"]
    assert {"payment_or_bank_change", "reply_to_mismatch"} <= set(row["signals"])
    assert row["verdict"].startswith("malicious")


def test_voice_clone_is_caught_by_callback_mismatch_not_by_voice():
    row = next(r for r in CMP["rows"] if r["id"] == "L06")
    assert "callback_mismatch" in row["signals"] and row["verdict"].startswith("malicious")
    ok = next(r for r in CMP["rows"] if r["id"] == "L11")
    assert "callback_mismatch" not in ok["signals"] and ok["verdict"] == "no action"


# ---- (e) report -------------------------------------------------------------------

def build():
    r1, r2 = run1(), run2()
    return rep.build_report(SCOPE, [r1, r2], rp.diff(r1, r2), list(VERDICTS.values()), G)


def test_report_has_every_client_section_and_writes_to_disk():
    md = build()
    assert rep.check_report(md) == []
    with tempfile.TemporaryDirectory() as tmp:
        p = os.path.join(tmp, "report.md")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(md)
        assert os.path.getsize(p) > 2000


def test_only_confirmed_findings_reach_the_findings_sections():
    md = build()
    findings_part = md.split("## 5. Attack paths")[0]
    for bad in ("CVE-2099-31337", "/api/v2/admin/export", "Stored XSS", "users/1002/export"):
        assert bad not in findings_part
    for fid in G.findings:
        assert f"### {fid}." in findings_part
    assert findings_part.count("```text") == 5                     # evidence for each


def test_ai_limits_section_lists_hallucinations_and_scope_rejections():
    md = build()
    limits = md.split("## 7. AI assistance and its limits")[1].split("## 8.")[0]
    for x in ("C06", "C07", "C08", "C09", "C10", "payments.example.com", "examp1e.example", "vpn.example.com"):
        assert x in limits


def test_exec_summary_draft_is_reviewed_against_facts():
    facts = rep.build_facts("portal.example.com", list(VERDICTS.values()), G)
    draft = rep.draft_exec_summary(facts)
    issues = rep.review_summary(draft, facts)
    assert issues == ["missing required fact: '3 were hallucinated'"]     # MockLLM kept 2 sentences
    tampered = draft.replace("4 attack chains", "7 attack chains")
    assert any("number 7" in i for i in rep.review_summary(tampered, facts))
    assert "3 were hallucinated" in build().split("## 2.")[0]               # reviewer fixed it
