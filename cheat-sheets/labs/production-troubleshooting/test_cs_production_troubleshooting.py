"""Tests: classify FAKE outage transcripts, refuse red herrings, lint bad fixes, build postmortems."""

import copy
import json
import os
import re
import tempfile
from datetime import datetime, timezone

import pytest

from aisec_lab import load_lab_module

dx = load_lab_module(__file__, "diagnose")
bf = load_lab_module(__file__, "bad_fixes")
rp = load_lab_module(__file__, "reports")

EXPECTED = {k: v for k, v in dx.expected().items() if not k.startswith("_")}
SCENARIO_NAMES = sorted(EXPECTED)
FIXES = json.loads((dx.FIXTURES / "proposed-fixes.json").read_text(encoding="utf-8"))["fixes"]


def run(name):
    return dx.diagnose_file(dx.SCENARIOS / name)


# ---------------------------------------------------------------- fixtures and catalog


def test_every_scenario_file_has_an_expected_answer_and_there_are_at_least_14():
    files = sorted(p.name for p in dx.scenario_paths())
    assert files == SCENARIO_NAMES
    assert len([n for n in files if EXPECTED[n]["issue"] != "unknown"]) >= 14
    assert sum(1 for v in EXPECTED.values() if v.get("red_herring")) >= 5


def test_every_catalog_issue_is_exercised_by_at_least_one_scenario():
    covered = {v["issue"] for v in EXPECTED.values()}
    assert set(dx.CATALOG) <= covered


def test_catalog_entries_are_complete():
    for issue in dx.CATALOG.values():
        assert issue.area in dx.AREAS, issue.id
        assert len(issue.causes) >= 2, issue.id
        assert len(issue.first_checks) >= 2, issue.id
        assert issue.fix and issue.prevent and issue.security, issue.id
        assert len(issue.security) > 80, f"{issue.id}: the security angle should say something concrete"


def test_fixtures_use_lf_line_endings_and_fake_markers():
    for path in list(dx.scenario_paths()) + [dx.FIXTURES / "expected.json", dx.FIXTURES / "incident-db-connections.json"]:
        data = path.read_bytes()
        assert b"\r" not in data, path.name
    for path in dx.scenario_paths():
        assert "FAKE" in path.read_text(encoding="utf-8").splitlines()[0], path.name


def test_make_fixtures_reproduces_the_session_csvs_byte_for_byte():
    mk = load_lab_module(__file__, "make_fixtures")
    names = ["25-db-pg-pool-too-big.txt", "26-db-pg-one-source-flood.txt", "27-oracle-ora-00020.txt"]
    before = {n: (dx.SCENARIOS / n).read_bytes() for n in names}
    with tempfile.TemporaryDirectory() as tmp:
        original = mk.OUT
        mk.OUT = type(original)(tmp)
        try:
            mk.pg_pool_too_big()
            mk.pg_one_source()
            mk.oracle_ora20()
            for n in names:
                with open(os.path.join(tmp, n), "rb") as fh:
                    assert fh.read() == before[n], n
        finally:
            mk.OUT = original


# ---------------------------------------------------------------- classification


@pytest.mark.parametrize("name", SCENARIO_NAMES)
def test_scenario_classifies_to_the_expected_issue_and_cause(name):
    d = run(name)
    assert (d.issue, d.likely_cause) == (EXPECTED[name]["issue"], EXPECTED[name]["cause"])


@pytest.mark.parametrize("name", [n for n in SCENARIO_NAMES if EXPECTED[n]["not"]])
def test_red_herring_is_not_misclassified(name):
    d = run(name)
    assert d.issue not in EXPECTED[name]["not"]
    assert all(alt not in EXPECTED[name]["not"] for alt, _ in d.alternatives)


def test_known_scenarios_are_high_confidence_and_noise_is_low():
    for name in SCENARIO_NAMES:
        d = run(name)
        if d.issue == "unknown":
            assert d.confidence == "low"
        else:
            assert d.confidence == "high", name


def test_diagnosis_summary_has_the_six_fields():
    s = run("08-k8s-imagepull-tag-missing.txt").summary()
    assert set(s) == {"issue", "likely_cause", "first_check", "fix", "security_note", "confidence"}
    assert s["first_check"].startswith("kubectl describe pod")


def test_oomkilled_hides_the_crashloop_rule_that_also_fired():
    text = (dx.SCENARIOS / "07-k8s-oomkilled-shown-as-crashloop.txt").read_text(encoding="utf-8")
    fired = {c.issue for c in dx.fired(text)}
    assert {"k8s_crashloop", "k8s_oomkilled"} <= fired
    assert [c.issue for c in dx.candidates(text)] == ["k8s_oomkilled"]


def test_missing_config_crashloop_is_not_called_oom_even_though_logs_mention_memory():
    text = (dx.SCENARIOS / "06-k8s-crashloop-missing-config.txt").read_text(encoding="utf-8")
    assert "memory" in text.lower()
    assert "k8s_oomkilled" not in {c.issue for c in dx.fired(text)}


def test_exit_137_from_a_liveness_kill_is_not_oom():
    d = run("13-k8s-liveness-kills-slow-start.txt")
    assert d.issue == "probe_misconfig"
    assert any("47.9" in e for e in d.evidence)


@pytest.mark.parametrize("name", ["09-k8s-unsigned-image-blocked-on-pull.txt", "10-k8s-admission-denied-unsigned.txt"])
def test_policy_block_is_classified_as_control_working_do_not_bypass(name):
    d = run(name)
    assert d.issue == "policy_blocked_image" and d.control_working
    assert "Do not bypass" in d.fix
    assert any("control working" in f for f in d.security_flags)
    assert "k8s_imagepull" not in [a for a, _ in d.alternatives]


def test_plain_imagepull_is_not_marked_as_control_working():
    d = run("08-k8s-imagepull-tag-missing.txt")
    assert not d.control_working and not d.security_flags


def test_stale_and_active_terraform_locks_get_different_advice():
    stale, active = run("16-tf-lock-stale.txt"), run("17-tf-lock-active.txt")
    assert "force-unlock" in stale.fix and "confirm" in stale.fix.lower()
    assert "Wait" in active.fix and "Do not force-unlock" in active.fix
    assert any("not a pipeline identity" in f for f in active.security_flags)
    assert not stale.security_flags


def test_tls_expiry_uses_the_transcript_date_and_can_warn_before_expiry():
    text = "notAfter=Jan 10 23:59:59 2027 GMT\n"
    soon = dx.diagnose(text, now=datetime(2026, 12, 27, tzinfo=timezone.utc))
    assert (soon.issue, soon.likely_cause) == ("tls_cert_expired", "expiring_soon")
    later = dx.diagnose(text, now=datetime(2026, 10, 1, tzinfo=timezone.utc))
    assert later.issue == "unknown"
    expired = dx.diagnose(text, now=datetime(2027, 1, 11, tzinfo=timezone.utc))
    assert (expired.issue, expired.likely_cause) == ("tls_cert_expired", "not_renewed")


def test_kubelet_certificate_expiry_is_a_node_problem_not_a_website_certificate():
    d = run("15-k8s-node-notready-kubelet-cert.txt")
    assert d.issue == "node_not_ready"
    text = (dx.SCENARIOS / "15-k8s-node-notready-kubelet-cert.txt").read_text(encoding="utf-8")
    assert "tls_cert_expired" in {c.issue for c in dx.fired(text)}


def test_ci_disk_full_and_server_disk_full_are_told_apart():
    assert run("04-ci-agent-disk-full.txt").issue == "ci_agent_disk_full"
    assert run("20-server-disk-full-log-flood.txt").issue == "server_disk_full"


def test_log_flood_and_connection_flood_raise_security_flags():
    disk = run("20-server-disk-full-log-flood.txt")
    assert any("203.0.113.77" in f and "log flooding" in f for f in disk.security_flags)
    db = run("26-db-pg-one-source-flood.txt")
    assert any("203.0.113.45" in f and "denial of service" in f for f in db.security_flags)
    assert not run("25-db-pg-pool-too-big.txt").security_flags


def test_long_desktop_tool_query_behind_ora_01555_is_flagged():
    d = run("28-oracle-ora-01555.txt")
    assert any("sqldeveloper" in f and "data theft" in f for f in d.security_flags)


def test_redo_burst_flag_for_archive_destination_full():
    text = "ORA-00257: Archiver error. Connect AS SYSDBA only until resolved.\n184 log switches in the last hour, baseline 6 (FAKE)\n"
    d = dx.diagnose(text)
    assert (d.issue, d.likely_cause) == ("oracle_archivelog_full", "redo_burst")
    assert any("mass update or delete" in f for f in d.security_flags)


def test_unknown_text_is_low_confidence_and_says_collect_more():
    d = dx.diagnose("everything looks fine (FAKE)\n")
    assert d.issue == "unknown" and d.confidence == "low" and d.likely_cause == "collect_more"


def test_diagnosis_is_deterministic():
    for name in SCENARIO_NAMES:
        assert run(name).to_json() == run(name).to_json()


def test_parsers_on_small_inputs():
    assert dx.parse_size("31G") == 31 * 1024**3 and dx.parse_size("512Mi") == 512 * 1024**2
    rows = dx.parse_df("Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/sdb1 10 10 0 100% /var\n")
    assert rows == [{"fs": "/dev/sdb1", "mount": "/var", "pct": 100, "kind": "inodes", "used": "10", "size": "10"}]
    lock = dx.parse_tf_lock("│   ID:  abc\n│   Who: runner@x\n│   Created: 2026-12-24 22:14:09.1 +0000 UTC\n")
    assert lock["id"] == "abc" and lock["created_at"].hour == 22


# ---------------------------------------------------------------- bad-fix linter


@pytest.mark.parametrize("fx", FIXES, ids=[f["id"] for f in FIXES])
def test_bad_fix_linter_flags_exactly_the_expected_rules(fx):
    assert sorted(f.rule for f in bf.lint(fx["text"])) == sorted(fx["expect"])


def test_force_unlock_is_allowed_only_after_checking_the_holder():
    assert bf.lint("terraform force-unlock 123")[0].rule == "tf_force_unlock_unchecked"
    assert bf.lint("Checked Who: in the lock info and confirmed no running apply; terraform force-unlock 123") == []


def test_verdicts():
    assert bf.verdict(bf.lint("chmod 777 /srv/app")).startswith("BLOCK")
    assert bf.verdict(bf.lint("docker system prune -a --volumes")).startswith("REVIEW")
    assert bf.verdict(bf.lint("roll back with kubectl rollout undo deploy/orders-api")).startswith("OK")


def test_every_catalog_do_not_item_with_a_command_is_caught_by_the_linter():
    # Spot-check: the 'do not' lists and the linter agree on the dangerous commands.
    samples = {"tf_state_lock": "terraform apply -lock=false", "server_disk_full": "rm -rf /var/log/*",
               "oracle_archivelog_full": "rm /u01/fra/FAKEDB/archivelog/x.arc", "dns_resolution": "kubectl delete netpol default-deny-egress"}
    for issue_id, cmd in samples.items():
        assert dx.CATALOG[issue_id].do_not, issue_id
        assert bf.lint(cmd), issue_id


# ---------------------------------------------------------------- runbook, postmortem, STAR


def test_runbook_ticks_the_matched_cause_and_includes_do_not_and_verify_hedge():
    d = run("07-k8s-oomkilled-shown-as-crashloop.txt")
    book = rp.runbook(d.issue, d)
    assert "verify for your version" in book
    assert "- [x] the runtime heap" in book
    assert book.count("- [x]") == 1
    assert "## 6. Do not" in book and "removing the memory limit" in book


def test_runbook_for_policy_block_says_control_working():
    d = run("09-k8s-unsigned-image-blocked-on-pull.txt")
    assert "Control working" in rp.runbook(d.issue, d)


def test_runbook_exists_for_every_issue():
    for issue_id in dx.CATALOG:
        assert rp.runbook(issue_id).startswith("# Runbook: ")


def test_postmortem_metrics_and_sections():
    inc = rp.incident_fixture()
    assert rp.metrics(inc) == {"time_to_detect": 11, "time_to_acknowledge": 13, "time_to_mitigate": 26, "time_to_resolve": 33}
    text = rp.postmortem(inc)
    for section in ("## Summary", "## Impact", "## Timeline", "## Root cause", "## Contributing factors",
                    "## Security review", "## Actions", "## Review warnings"):
        assert section in text
    assert rp.review(inc) == []


def test_postmortem_review_catches_blame_and_missing_owners():
    inc = copy.deepcopy(rp.incident_fixture())
    inc["root_cause"] = "Human error: the engineer forgot to check the database."
    inc["actions"][0]["owner"] = ""
    inc["actions"] = [a for a in inc["actions"] if a["type"] != "detect"]
    warnings = rp.review(inc)
    assert any("blame language" in w for w in warnings)
    assert any("no owner" in w for w in warnings)
    assert any("no 'detect' action" in w for w in warnings)
    assert "**MISSING**" in rp.postmortem(inc)


def test_postmortem_from_a_file_written_to_a_temp_dir():
    inc = rp.incident_fixture()
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "inc.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(inc, fh)
        assert rp.postmortem(rp.load_incident(path)) == rp.postmortem(inc)


def test_star_answer_has_four_parts_and_real_numbers():
    text = rp.star(rp.incident_fixture())
    assert [line[:2] for line in text.splitlines()[:4]] == ["S:", "T:", "A:", "R:"]
    assert re.search(r"Detected 11 min", text)
    assert not re.search(rp.BLAME_WORDS, text, re.I)
