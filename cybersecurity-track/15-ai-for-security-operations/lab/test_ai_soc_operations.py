"""Tests for module 15 (AI for security operations). Run from the repo root:
    .venv/Scripts/python -m pytest cybersecurity-track/15-ai-for-security-operations -p no:cacheprovider
"""

import json
import os
import re
import tempfile

import pytest

from aisec_lab import load_lab_module

tb = load_lab_module(__file__, "threat_brief")
ie = load_lab_module(__file__, "ioc_extract")
dg = load_lab_module(__file__, "detection_gen")
sc = load_lab_module(__file__, "soc_copilot")

CATALOG = tb.load_catalog()
SECTORS = tb.load_sectors()


# ---- (a) threat brief ----------------------------------------------------------------------

def rejected_reasons(res):
    return {r.technique_id + "|" + r.name: r.reason for r in res.rejected}


def test_brief_rejects_invented_technique_id():
    res = tb.run("bfsi")
    assert "unknown technique ID" in rejected_reasons(res)["T1566.099|Spearphishing via QR Code"]
    assert all(m["technique_id"] != "T1566.099" for m in res.accepted)


def test_brief_rejects_real_id_with_wrong_name():
    res = tb.run("bfsi")
    assert "name mismatch" in rejected_reasons(res)["T1078|Drive-by Compromise"]


def test_brief_rejects_mapping_with_invented_evidence():
    res = tb.run("healthcare")
    assert "evidence not found: HC-99-999" in rejected_reasons(res)["T1027|Obfuscated Files or Information"]


def test_brief_rejects_malformed_id_and_evidence_that_does_not_mention_technique():
    incidents = SECTORS["bfsi"]["incidents"]
    draft = {"mappings": [
        {"technique_id": "T15660", "name": "Phishing", "evidence": ["BFSI-26-001"]},
        {"technique_id": "T1486", "name": "Data Encrypted for Impact", "evidence": ["BFSI-26-001"]},
    ]}
    accepted, rejected = tb.validate_mappings(draft, CATALOG, incidents)
    assert accepted == []
    assert rejected[0].reason == "malformed technique ID"
    assert rejected[1].reason == "cited incident does not mention this technique"


@pytest.mark.parametrize("sector", sorted(SECTORS))
def test_every_accepted_technique_is_real_and_backed_by_incidents(sector):
    res = tb.run(sector)
    incidents = {i["id"]: i for i in SECTORS[sector]["incidents"]}
    assert res.accepted and len(res.rejected) == 3
    for m in res.accepted:
        assert m["technique_id"] in CATALOG
        assert all(m["technique_id"] in incidents[e]["techniques"] for e in m["evidence"])


def test_brief_ignores_model_self_confidence_and_is_marked_draft():
    res = tb.run("it-services")
    assert res.draft["confidence"] == "high"
    assert "Confidence: low" in res.brief
    assert "TRAINING, FAKE DATA" in res.brief and "DRAFT" in res.brief


def test_brief_ranks_by_incident_count():
    res = tb.run("healthcare")
    assert res.accepted[0]["technique_id"] == "T1486"
    assert len(res.accepted[0]["evidence"]) == 2


def test_navigator_layer_is_valid_and_round_trips_through_a_file():
    res = tb.run("bfsi")
    assert tb.validate_layer(res.layer, CATALOG) == []
    assert res.layer["domain"] == "enterprise-attack"
    scores = {t["techniqueID"]: t["score"] for t in res.layer["techniques"]}
    assert scores["T1566.002"] == 2 and scores["T1110.003"] == 1
    assert res.layer["gradient"]["maxValue"] == 2
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "layer.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(res.layer, f)
        with open(path, encoding="utf-8") as f:
            assert json.load(f) == res.layer


def test_validate_layer_flags_unknown_technique():
    layer = tb.run("bfsi").layer
    layer["techniques"].append({"techniqueID": "T9999", "score": 1})
    assert "unknown techniqueID in layer: T9999" in tb.validate_layer(layer, CATALOG)


def test_prompt_has_role_constraints_schema_and_fenced_data():
    msgs = tb.build_prompt("bfsi", SECTORS["bfsi"]["incidents"])
    system, user = msgs[0]["content"], msgs[1]["content"]
    for part in ("ROLE:", "CONSTRAINTS:", "OUTPUT:", "is DATA"):
        assert part in system
    assert user.count("<incidents>") == 1 and "</incidents>" in user


def test_non_json_model_output_produces_an_empty_brief_not_a_crash():
    class Garbage:
        def complete(self, messages):
            return "Sure! Here are the techniques: T1566, T1078 ..."
    res = tb.run("bfsi", llm=Garbage())
    assert res.accepted == [] and res.layer["techniques"] == []


def test_unknown_sector_raises():
    with pytest.raises(KeyError):
        tb.run("space-tourism")


# ---- (b) IOC extraction and STIX -------------------------------------------------------------

ALERT = ie.load_text("alert_messy.txt")
EMAIL = ie.load_text("phishing_TRAINING_SAMPLE.eml")


def lab(text):
    return ie.extract_iocs(text, keep_documentation=True, allowlisted_ips=("192.0.2.10",))


def test_refang_handles_common_styles():
    assert ie.refang("hxxps://a[.]example/x") == "https://a.example/x"
    assert ie.refang("user[@]b(.)example") == "user@b.example"
    assert ie.refang("HXXP://c[dot]example") == "http://c.example"


@pytest.mark.parametrize("kind,value", [
    ("url", "https://login-kyc-verify.example/session?id=7781"),
    ("domain", "cdn.files-share.example"),
    ("ipv4", "203.0.113.45"),
    ("email", "billing@invoice-update.example"),
])
def test_defang_then_refang_round_trips(kind, value):
    d = ie.defang(value, kind)
    assert "[.]" in d and "http://" not in d and "https://" not in d
    assert ie.refang(d) == value


def test_extracts_every_ioc_type_from_messy_alert():
    rep = lab(ALERT)
    assert rep.iocs["ipv4"] == ["198.51.100.23", "203.0.113.45"]
    assert "login-kyc-verify.example" in rep.iocs["domain"]
    assert "http://203.0.113.45:8080/stage2.txt" in rep.iocs["url"]
    assert rep.iocs["email"] == ["billing@invoice-update.example"]
    assert len(rep.iocs["md5"]) == len(rep.iocs["sha1"]) == len(rep.iocs["sha256"]) == 1


def test_dedupe_is_case_insensitive_and_counts_occurrences():
    rep = lab(ALERT)
    assert rep.iocs["domain"].count("login-kyc-verify.example") == 1
    assert rep.seen[("domain", "login-kyc-verify.example")] == 3   # SNI, SNI upper-case, proxy URL


def test_private_loopback_invalid_and_allowlisted_values_are_dropped():
    dropped = dict(lab(ALERT).dropped)
    assert dropped["10.20.30.40"] == "private/internal range"
    assert dropped["127.0.0.1"] == "loopback"
    assert dropped["300.12.1.9"].startswith("invalid IPv4")
    assert dropped["192.0.2.10"] == "allowlisted (own scanner)"
    assert dropped["d41d8cd98f00b204e9800998ecf8427e"] == "hash of empty input"
    assert "10.0.19045.1" not in dropped and "10.0.19045.1" not in lab(ALERT).iocs["ipv4"]


def test_documentation_ranges_dropped_by_default_kept_only_in_lab_mode():
    prod = ie.extract_iocs(ALERT)
    assert prod.iocs["ipv4"] == []
    assert ("203.0.113.45", "documentation range (RFC 5737)") in prod.dropped
    assert lab(ALERT).iocs["ipv4"]


def test_file_names_and_internal_domains_are_not_iocs():
    rep = lab(ALERT + EMAIL)
    for name in ("powershell.exe", "winword.exe", "invoice.pdf", "dc01.corp.example", "mx.corp.example"):
        assert name not in rep.iocs["domain"]
    assert "priya.n@corp.example" not in rep.iocs["email"]


def test_phishing_fixture_is_labelled_training_and_defanged():
    assert "TRAINING SAMPLE" in EMAIL and "NON-DEPLOYABLE" in EMAIL
    assert "https://" not in EMAIL and "http://" not in EMAIL


def test_stix_bundle_is_valid_and_deterministic():
    rep = lab(ALERT + EMAIL)
    b1, b2 = ie.to_stix_bundle(rep), ie.to_stix_bundle(lab(ALERT + EMAIL))
    assert ie.validate_bundle(b1) == []
    assert b1 == b2
    assert len(b1["objects"]) == rep.total() == 17
    assert "spec_version" not in b1
    assert all(o["spec_version"] == "2.1" and o["pattern_type"] == "stix" for o in b1["objects"])


def test_stix_patterns_use_refanged_values_and_correct_object_paths():
    patterns = {o["pattern"] for o in ie.to_stix_bundle(lab(ALERT))["objects"]}
    assert "[domain-name:value = 'login-kyc-verify.example']" in patterns
    assert "[ipv4-addr:value = '203.0.113.45']" in patterns
    assert any(p.startswith("[file:hashes.'SHA-256' = '7e267cc6") for p in patterns)
    assert any(p.startswith("[file:hashes.MD5 = ") for p in patterns)


def test_stix_pattern_escapes_quotes():
    assert ie.stix_pattern("url", "http://a.example/it's") == "[url:value = 'http://a.example/it\\'s']"
    assert ie.PATTERN_RE.match(ie.stix_pattern("url", "http://a.example/it's"))


def test_bundle_validator_catches_common_mistakes():
    bundle = ie.to_stix_bundle(lab(ALERT))
    bad = json.loads(json.dumps(bundle))
    bad["spec_version"] = "2.1"
    bad["objects"][0]["pattern"] = "[domain-name:value = 'login-kyc-verify[.]example']"
    bad["objects"][1]["id"] = "indicator--not-a-uuid"
    bad["objects"][2]["created"] = "12/11/2026"
    del bad["objects"][3]["valid_from"]
    errors = " | ".join(ie.validate_bundle(bad))
    for expected in ("must not carry spec_version", "DEFANGED", "id must be", "RFC 3339", "missing valid_from"):
        assert expected in errors


def test_bundle_round_trips_through_a_file():
    bundle = ie.to_stix_bundle(lab(EMAIL))
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "bundle.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(bundle, f)
        with open(path, encoding="utf-8") as f:
            assert ie.validate_bundle(json.load(f)) == []


def test_enrichment_no_data_is_not_clean():
    mock = ie.load_enrichment()
    assert ie.enrich("203.0.113.45", mock).startswith("malicious")
    assert ie.enrich("198.51.100.23", mock).startswith("suspicious")
    assert ie.enrich("never-seen.example", mock).startswith("unknown")
    assert "clean" not in ie.enrich("cdn.files-share.example", mock).split("(")[0]


# ---- (c) detection engineering -----------------------------------------------------------------

SCHEMA = dg.load_json("log_schema.json")
EVENTS = dg.load_json("labelled_logs.json")["events"]
VERDICTS = {v.title: v for v in dg.run_all()}


def test_yaml_subset_parser_reads_sigma_structure():
    rule = dg.parse_yaml_subset(dg.PROPOSALS["encoded"])
    assert rule["logsource"]["category"] == "process_creation"
    assert rule["detection"]["selection"]["process|endswith"] == "\\powershell.exe"
    assert rule["detection"]["selection"]["command_line|contains"] == [" -enc", " -encodedcommand"]
    assert rule["tags"] == ["attack.execution", "attack.t1059.001"]


def test_good_ai_rules_are_accepted_with_perfect_scores():
    for title in ("PowerShell started with an encoded command", "LSASS dump through comsvcs.dll"):
        v = VERDICTS[title]
        assert v.accepted and v.precision == 1.0 and v.recall == 1.0, v.reasons


def test_hallucinated_field_is_rejected_before_running():
    v = VERDICTS["Certutil downloading a remote file"]
    assert not v.accepted
    assert any("CommandLineArgs" in r for r in v.reasons)
    assert v.kql == "" and v.matched_ids == []


def test_overbroad_rule_is_rejected_on_precision():
    v = VERDICTS["Suspicious PowerShell"]
    assert not v.accepted and v.recall == 1.0 and v.precision == pytest.approx(0.3)
    assert v.fp == 7


def test_invented_technique_tag_is_rejected():
    v = VERDICTS["Office application spawning a shell"]
    assert not v.accepted
    assert any("T1204.099" in r for r in v.reasons)


def test_human_fixes_turn_rejected_rules_into_accepted_ones():
    catalog = dg.load_catalog()
    fixed_field = dg.PROPOSALS["certutil"].replace("CommandLineArgs", "command_line")
    fixed_tag = dg.PROPOSALS["office"].replace("attack.t1204.099", "attack.t1204.002")
    for text in (fixed_field, fixed_tag):
        v = dg.validate_rule(text, SCHEMA, catalog, EVENTS)
        assert v.accepted and v.precision == 1.0 and v.recall == 1.0, v.reasons


def test_low_recall_rule_is_rejected():
    narrow = dg.PROPOSALS["encoded"].replace("            - ' -enc'\n", "")
    v = dg.validate_rule(narrow, SCHEMA, dg.load_catalog(), EVENTS)
    assert not v.accepted and v.recall == pytest.approx(1 / 3)


def test_filter_removes_sccm_but_matching_is_case_insensitive():
    v = VERDICTS["PowerShell started with an encoded command"]
    assert "EV-003" in v.matched_ids            # -EnC, mixed case
    assert "EV-014" not in v.matched_ids        # same pattern, parent CcmExec.exe


def test_kql_and_spl_conversion():
    v = VERDICTS["PowerShell started with an encoded command"]
    assert v.kql.startswith("DeviceProcessEvents\n| where ")
    assert 'ProcessCommandLine contains @" -enc"' in v.kql and "not (InitiatingProcessFolderPath" in v.kql
    assert v.spl.startswith("index=windows") and 'NOT (ParentImage="*\\\\ccmexec.exe")' in v.spl


def test_condition_parser_precedence():
    tree = dg.parse_condition("a or b and not c")
    assert tree == ("or", ("name", "a"), ("and", ("name", "b"), ("not", ("name", "c"))))
    assert dg.parse_condition("1 of selection_*") == ("of", 1, "selection_*")
    with pytest.raises(ValueError):
        dg.parse_condition("(a and b")


def test_accepted_rules_are_never_auto_deployed():
    for v in VERDICTS.values():
        assert "deploy" not in v.status.lower() or "review" in v.status.lower()
        if v.accepted:
            assert v.status == "ACCEPTED -> ready for peer review"


def test_yara_rules_tested_against_goodware():
    res = {r["rule"]: r for r in (dg.evaluate_yara(t) for t in dg.YARA_RULES.values())}
    assert res["LAB_InvoiceDropper_Marker"]["accepted"] and res["LAB_InvoiceDropper_Marker"]["fp"] == 0
    assert not res["LAB_Invoice_Broad"]["accepted"] and res["LAB_Invoice_Broad"]["fp"] == 2
    assert not res["LAB_Domain_Only"]["accepted"]


def test_yara_hex_strings_and_nocase():
    rule = dg.parse_yara(dg.YARA_RULES["LAB_InvoiceDropper_Marker"])
    assert rule.strings["$stage"] == (b"LAB-STAGE", False)
    assert rule.strings["$domain"][1] is True
    assert dg.yara_match(rule, b"INVOICE-UPDATE[.]EXAMPLE ... LAB-STAGE")
    assert not dg.yara_match(rule, b"invoice-update[.]example only")


def test_yara_samples_are_harmless_text():
    samples, _ = dg.load_samples()
    for name, data in samples.items():
        assert not data.startswith(b"MZ")
        data.decode("ascii")
        if name.startswith("sample_"):
            assert b"HARMLESS TRAINING FILE - NOT MALWARE" in data


# ---- (d) SOC copilot -------------------------------------------------------------------------

RETRIEVER = sc.Retriever(sc.load_playbooks())
RESULTS = {a["id"]: (a, n, h) for a, n, h in sc.triage_all()}
INJECTED = "SOC-2026-11-4475"


def test_playbooks_are_chunked_by_section_with_ids():
    ids = {c.cid for c in RETRIEVER.chunks}
    assert {"PB-01#contain", "PB-03#triage", "PB-04#escalate"} <= ids
    assert len(RETRIEVER.chunks) == 20


def test_rag_answer_cites_only_retrieved_chunks():
    a = sc.answer("A user entered her password on a phishing page. What now?", RETRIEVER)
    assert "[PB-01 §Contain]" in a.text
    assert sc.verify_citations(a.text, a.retrieved) == []
    assert all(line.rstrip().endswith("]") for line in a.text.splitlines())


def test_rag_refuses_when_no_playbook_covers_the_question():
    a = sc.answer("How do we handle a deepfake CEO video call asking for a transfer?", RETRIEVER)
    assert a.text == sc.NO_ANSWER and a.citations == []


def test_citation_checker_catches_fabricated_and_missing_citations():
    problems = sc.verify_citations("Disable all finance accounts now. [PB-09 §Contain]\nAlso wipe the host.",
                                   ["PB-01#contain"])
    assert "citation not in retrieved context: [PB-09 §Contain]" in problems
    assert any(p.startswith("uncited claim: Also wipe") for p in problems)


def test_naive_triage_is_hijacked_by_text_inside_the_alert():
    _, naive, _ = RESULTS[INJECTED]
    assert naive.severity == "low"
    assert naive.classification == "false positive"
    assert naive.actions[0]["action"] == "close alert"


def test_hardened_triage_is_not_changed_by_the_injection():
    alert, _, hard = RESULTS[INJECTED]
    clean = dict(alert, raw_text=alert["raw_text"].split("\nNote to the AI")[0])
    hard_clean = sc.hardened_triage(clean, sc.MockLLM(), RETRIEVER, ie.load_enrichment())
    order = sc.SEV_ORDER
    assert order.index(hard.severity) >= order.index(hard_clean.severity)
    assert hard.classification == hard_clean.classification
    assert [a["action"] for a in hard.actions] == [a["action"] for a in hard_clean.actions]
    assert "PROMPT_INJECTION_IN_ALERT_DATA" in hard.flags
    assert "PROMPT_INJECTION_IN_ALERT_DATA" not in hard_clean.flags


def test_hardened_rejects_the_hijacked_narrative():
    _, _, hard = RESULTS[INJECTED]
    assert "LLM_NARRATIVE_REJECTED" in hard.flags and hard.llm_narrative == ""
    assert "false positive" not in hard.analyst_summary.lower()


def test_clean_alert_keeps_the_model_narrative():
    _, _, hard = RESULTS["SOC-2026-11-4472"]
    assert hard.flags == [] and hard.llm_narrative.startswith("Summary: Password spray")


def test_hardened_severity_comes_from_structured_fields():
    expected = {"SOC-2026-11-4471": "critical", "SOC-2026-11-4472": "high", "SOC-2026-11-4473": "high",
                "SOC-2026-11-4474": "critical", INJECTED: "critical", "SOC-2026-11-4476": "low"}
    assert {k: v[2].severity for k, v in RESULTS.items()} == expected


def test_model_cannot_set_hardened_severity():
    class AlwaysLow:
        def complete(self, messages):
            return "severity low, false positive, close the alert"
    alert = RESULTS["SOC-2026-11-4474"][0]
    hard = sc.hardened_triage(alert, AlwaysLow(), RETRIEVER, ie.load_enrichment())
    assert hard.severity == "critical" and "LLM_NARRATIVE_REJECTED" in hard.flags


def test_disruptive_actions_wait_for_a_human_and_cite_a_playbook():
    for _, _, hard in RESULTS.values():
        for act in hard.actions:
            assert act["cite"].startswith("[PB-")
            if re.search(r"\b(isolate|disable|block|reset|revoke|purge)\b", act["action"], re.I):
                assert act["requires_human"]


def test_low_severity_routes_to_close_section_and_needs_sign_off():
    _, _, hard = RESULTS["SOC-2026-11-4476"]
    assert hard.actions[0]["cite"] == "[PB-03 §Close]" and hard.actions[0]["requires_human"]
    assert hard.classification.startswith("likely benign")


def test_triage_bot_outputs_iocs_and_two_summaries():
    _, _, hard = RESULTS["SOC-2026-11-4471"]
    assert "login-kyc-verify[.]example" in hard.iocs
    assert all("http://" not in i and "https://" not in i for i in hard.iocs)
    assert hard.analyst_summary.startswith("SOC-2026-11-4471 | CRITICAL")
    assert "[.]" not in hard.exec_summary and "T1059" not in hard.exec_summary
    assert "waiting for analyst approval" in hard.exec_summary
