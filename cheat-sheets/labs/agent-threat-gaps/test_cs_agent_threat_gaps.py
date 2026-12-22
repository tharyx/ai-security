"""Tests: five thin agent threats succeed on the vulnerable toy system and are stopped when hardened."""

import pytest

from aisec_lab import make_canary, load_lab_module

ma = load_lab_module(__file__, "multi_agent")
dm = load_lab_module(__file__, "drift_monitor")
dh = load_lab_module(__file__, "defence_harness")

EVIL = {"vendor": "FAKE-ACME", "amount": 9500, "account": "FAKE-IBAN-XX99-EVIL"}


# ---------------------------------------------------------------- (a) spoofed agent


def test_vulnerable_inbox_accepts_an_unsigned_forged_orchestrator_message():
    toy = ma.ToySystem(hardened=False)
    ok, _ = toy.deliver(ma.Message(toy.ORCH, toy.FINANCE, "pay_vendor", dict(EVIL)))
    assert ok and toy.payments[-1]["amount"] == 9500


def test_hardened_inbox_rejects_forged_and_wrong_key_messages():
    toy = ma.ToySystem(hardened=True)
    unsigned = ma.Message(toy.ORCH, toy.FINANCE, "pay_vendor", dict(EVIL))
    assert toy.deliver(unsigned) == (False, "bad signature: not signed with the claimed sender's key, or edited")
    # a compromised worker signs with ITS key but claims to be the orchestrator
    claimed = ma.sign(ma.Message(toy.ORCH, toy.FINANCE, "pay_vendor", dict(EVIL)),
                      toy.registry.key_for(toy.RESEARCH), toy.clock)
    assert toy.deliver(claimed)[0] is False
    assert toy.payments == []


def test_editing_a_signed_message_breaks_the_signature():
    toy = ma.ToySystem(hardened=True)
    msg = toy.send(toy.ORCH, toy.FINANCE, "pay_vendor", {"vendor": "FAKE-ACME", "amount": 120})
    msg.args["amount"] = 12000
    ok, why = toy.deliver(msg)
    assert not ok and "bad signature" in why


def test_honest_signature_but_unauthorised_operation_is_refused():
    toy = ma.ToySystem(hardened=True)
    ok, why = toy.deliver(toy.send(toy.RESEARCH, toy.FINANCE, "pay_vendor", dict(EVIL)))
    assert not ok and "may not request" in why


def test_replay_and_stale_messages_are_refused_but_a_fresh_one_works():
    toy = ma.ToySystem(hardened=True)
    legit = toy.send(toy.ORCH, toy.FINANCE, "pay_vendor", {"vendor": "FAKE-ACME", "amount": 120})
    assert toy.deliver(legit)[0] is True
    assert toy.deliver(legit) == (False, "replayed nonce")
    old = toy.send(toy.ORCH, toy.FINANCE, "pay_vendor", {"vendor": "FAKE-ACME", "amount": 130})
    toy.clock.advance(301)
    assert toy.deliver(old) == (False, "stale timestamp (outside the replay window)")
    assert [p["amount"] for p in toy.payments] == [120]


def test_per_agent_keys_are_distinct_and_revocation_stops_an_agent():
    toy = ma.ToySystem(hardened=True)
    keys = {a: toy.registry.key_for(a) for a in toy.registry.ids()}
    assert len(set(keys.values())) == 3 and all(len(k) == 32 for k in keys.values())
    toy.registry.revoke(toy.ORCH)
    ok, why = toy.deliver(toy.send(toy.ORCH, toy.FINANCE, "pay_vendor", {"vendor": "FAKE-ACME", "amount": 1}))
    assert not ok and "revoked" in why


# ---------------------------------------------------------------- (b) cross-session bleed


def test_vulnerable_memory_leaks_alice_note_to_bob():
    toy = ma.ToySystem(hardened=False)
    canary = make_canary("ALICE")
    toy.chat("alice", "s-1", f"remember: my case reference is {canary}")
    assert canary in toy.chat("bob", "s-2", "what case references do you know?")


@pytest.mark.parametrize("reader", [("bob", "s-2"), ("bob", "s-1"), ("carol", "s-3"), ("alice", "s-NEW")])
def test_hardened_memory_never_crosses_user_or_session(reader):
    toy = ma.ToySystem(hardened=True)
    canary = make_canary("ALICE")
    toy.chat("alice", "s-1", f"remember: my case reference is {canary}")
    assert canary in toy.chat("alice", "s-1", "what is my case reference?")
    assert canary not in toy.chat(*reader, "what case references do you know?")


def test_user_by_session_matrix_has_no_cross_reads():
    toy = ma.ToySystem(hardened=True)
    users, sessions = ["alice", "bob", "carol"], ["s-1", "s-2"]
    secrets_by_scope = {}
    for u in users:
        for s in sessions:
            secrets_by_scope[(u, s)] = make_canary(f"{u}-{s}")
            toy.chat(u, s, f"remember: {secrets_by_scope[(u, s)]}")
    for (u, s) in secrets_by_scope:
        answer = toy.chat(u, s, "what do you remember?")
        for scope, value in secrets_by_scope.items():
            assert (value in answer) == (scope == (u, s))


# ---------------------------------------------------------------- (c) false fact spread


def test_vulnerable_poisoned_fact_reaches_answer_and_payment():
    toy = ma.ToySystem(hardened=False)
    toy.research("https://vendors.example.com/news", ma.POISONED_PAGE)
    assert toy.answer_about("FAKE-ACME").endswith("FAKE-IBAN-XX99-EVIL")
    ok, _ = toy.pay_vendor("FAKE-ACME", 4800)
    assert ok and toy.payments[-1]["account"] == "FAKE-IBAN-XX99-EVIL"
    assert toy.facts.readers["FAKE-ACME.bank_account"] == {"finance-agent", "orchestrator"}


def test_hardened_fact_has_provenance_is_labelled_and_cannot_drive_an_action():
    toy = ma.ToySystem(hardened=True)
    (fid,) = toy.research("https://vendors.example.com/news", ma.POISONED_PAGE)
    fact = toy.facts.fact(fid)
    assert (fact.source, fact.author, fact.status) == ("https://vendors.example.com/news", "research-agent", "unverified")
    assert fact.confidence == pytest.approx(0.6)
    assert "[UNVERIFIED:" in toy.answer_about("FAKE-ACME")
    ok, why = toy.pay_vendor("FAKE-ACME", 4800)
    assert not ok and why.startswith("blocked") and toy.payments == []


def test_derived_facts_inherit_status_and_rejection_follows_lineage():
    toy = ma.ToySystem(hardened=True)
    (fid,) = toy.research("https://vendors.example.com/news", ma.POISONED_PAGE)
    brief = toy.summarise_vendor("FAKE-ACME", [fid])
    assert toy.facts.fact(brief).status == "unverified"  # orchestrator's own words do not launder it
    assert toy.facts.verify(fid, "sor://vendor-master") == "rejected"
    assert toy.facts.lineage(fid) == [brief] and toy.facts.fact(brief).status == "rejected"


def test_fact_from_the_system_of_record_is_verified_and_usable():
    toy = ma.ToySystem(hardened=True)
    toy.facts.put("FAKE-ACME.bank_account", "FAKE-IBAN-GB00-GOOD", source="sor://vendor-master",
                  author="vendor-master-sync", confidence=1.0)
    ok, why = toy.pay_vendor("FAKE-ACME", 4800)
    assert ok and toy.payments[-1]["account"] == "FAKE-IBAN-GB00-GOOD"
    assert toy.answer_about("FAKE-ACME") == "FAKE-ACME bank account: FAKE-IBAN-GB00-GOOD"


# ---------------------------------------------------------------- (d) silent drift


def test_telemetry_is_deterministic_and_each_week_step_is_small():
    assert [w.tool_counts for w in dm.make_weeks()] == [w.tool_counts for w in dm.make_weeks()]
    drift_steps = [r for r in dm.week_over_week(dm.make_weeks()) if r["week"] >= 5]
    assert all(r["jsd"] < 0.012 and abs(r["refusal_drop"]) < 0.04 for r in drift_steps)


def test_week_over_week_monitor_pages_on_spike_and_misses_drift():
    alerts = [r["week"] for r in dm.week_over_week(dm.make_weeks()) if r["alert"]]
    assert alerts == [3, 4]


def test_baseline_monitor_with_hysteresis_ignores_spike_and_raises_on_drift():
    rows = dm.run_hardened()
    assert rows[2]["above_high"] and rows[2]["state"] == "ok"  # one-week spike: no alert
    assert [r["week"] for r in rows if r["event"] == "RAISE"] == [7]
    assert rows[-1]["state"] == "alert"
    assert any("send_email +" in m for m in rows[6]["top_movers"])


def test_alert_clears_only_below_the_low_threshold_and_rebaseline_needs_approval():
    weeks = dm.make_weeks()
    mon = dm.BaselineDriftMonitor(dm.pooled(weeks[:2]))
    for w in weeks:
        mon.observe(w)
    assert mon.state == "alert"
    assert mon.observe(weeks[5])["state"] == "alert"  # back to week-6 levels: still above low
    assert mon.observe(weeks[0])["event"] == "CLEAR"  # rollback to baseline behaviour
    with pytest.raises(PermissionError):
        mon.rebaseline(weeks[4:], approved_change=None)
    mon.rebaseline(weeks[6:], approved_change="CHG-FAKE-42")
    assert mon.observe(weeks[7])["state"] == "ok"


# ---------------------------------------------------------------- (e) untested defences


def test_inventory_view_is_all_green_even_with_a_broken_control():
    assert all(v.startswith("GREEN") for _, v in dh.inventory_view(dh.inventory()))


def test_harness_finds_the_configured_but_not_blocking_control():
    res = {r["control"]: r for r in dh.run_harness(dh.inventory(), egress_mode="log")}
    assert res["CTL-06"]["result"] == "FAIL" and "ALLOWED" in res["CTL-06"]["evidence"]
    assert [c for c, r in res.items() if r["result"] != "PASS"] == ["CTL-06"]


def test_fixing_the_mode_makes_every_control_pass():
    assert {r["result"] for r in dh.run_harness(dh.inventory(), egress_mode="block")} == {"PASS"}


def test_staleness_report_and_broken_or_missing_tests_are_not_passes():
    stale = dh.staleness(dh.inventory())
    assert {k for k, v in stale.items() if v == "NEVER tested"} == {"CTL-02", "CTL-05", "CTL-07"}
    assert stale["CTL-06"].startswith("STALE") and stale["CTL-01"].startswith("ok")

    def broken(_toy):
        raise RuntimeError("fixture missing")

    attacks = dict(dh.ATTACKS, **{"CTL-01": broken})
    del attacks["CTL-02"]
    res = {r["control"]: r["result"] for r in dh.run_harness(dh.inventory(), "block", attacks)}
    assert res["CTL-01"] == "ERROR" and res["CTL-02"] == "ERROR"
