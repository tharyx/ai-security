"""Tests for splunk_ko.py: search-time order, lookups, event types, tags, macros,
workflow actions and the CIM Authentication checker.

Run from the repository root:
    python -m pytest cybersecurity-track/06-siem-sentinel-splunk -v
"""

import contextlib
import io

import pytest

from aisec_lab import load_lab_module

ko = load_lab_module(__file__, "splunk_ko")


def first(sourcetype, props=None, n=0, **kw):
    events = [e for e in ko.RAW_EVENTS if e["sourcetype"] == sourcetype]
    return ko.search_time(events[n], props or ko.PROPS_FIXED, **kw)


# ---------- eval subset ---------------------------------------------------------------

def test_eval_case_if_lower_and_null_rules():
    f = {"status": "Failed", "name": "ALICE"}
    assert ko.eval_expr('case(status=="Failed","failure",status=="Accepted","success")', f) == "failure"
    assert ko.eval_expr('case(status=="Other","x")', f) is None          # no branch = null
    assert ko.eval_expr('if(missing=="x","yes","no")', f) == "no"        # null compares false
    assert ko.eval_expr("lower(name)", f) == "alice"
    assert ko.eval_expr('coalesce(missing, name)', f) == "ALICE"
    assert ko.eval_expr('name."@contoso.example"', f) == "ALICE@contoso.example"


def test_eval_rejects_unknown_functions_and_reports_fields_read():
    with pytest.raises(ko.EvalError):
        ko.eval_expr("rm_rf(name)", {})
    assert ko.referenced_fields('if(action=="failure",upper(user),src)') == ["action", "src", "user"]


# ---------- 1. extraction ----------------------------------------------------------------

def test_regex_extraction_from_raw():
    f, _ = first("fake:sshd")
    assert (f["ssh_status"], f["ssh_user"], f["ssh_src"]) == ("Failed", "alice", "203.0.113.50")


def test_delimiter_extraction_via_report():
    f, _ = first("fake:portal")
    assert (f["src_addr"], f["account"], f["result"], f["app_name"]) == ("203.0.113.77", "bob", "FAIL", "portal")


def test_automatic_kv_extraction_and_kv_mode_none():
    f, _ = first("fake:vpn")
    assert f["vendor_action"] == "deny" and f["client_ip"] == "198.51.100.66"
    props = {"fake:vpn": {"KV_MODE": "none"}}
    f2, _ = first("fake:vpn", props)
    assert "vendor_action" not in f2


def test_extract_classes_run_in_lexicographic_order():
    ev = {"_time": "t", "host": "h.example.com", "source": "s", "sourcetype": "x", "_raw": "msg=user=alice"}
    good = {"x": {"KV_MODE": "none", "EXTRACT-a": r"msg=(?P<msg>\S+)", "EXTRACT-b": r"user=(?P<user>\w+) in msg"}}
    bad = {"x": {"KV_MODE": "none", "EXTRACT-b": r"msg=(?P<msg>\S+)", "EXTRACT-a": r"user=(?P<user>\w+) in msg"}}
    assert ko.search_time(ev, good, eventtypes={}, tags={})[0]["user"] == "alice"
    f, trace = ko.search_time(ev, bad, eventtypes={}, tags={})
    assert "user" not in f
    assert any("does not exist yet" in t for t in trace)


# ---------- 2. aliases --------------------------------------------------------------------

def test_alias_keeps_original_and_as_vs_asnew():
    f, _ = first("fake:sshd")
    assert f["user"] == "alice" and f["ssh_user"] == "alice" and f["dest"] == "web01.example.com"
    ev = {"_time": "t", "host": "h", "source": "s", "sourcetype": "x", "_raw": "a=1 b=2"}
    assert ko.search_time(ev, {"x": {"FIELDALIAS-z": "a AS b"}}, eventtypes={}, tags={})[0]["b"] == "1"
    assert ko.search_time(ev, {"x": {"FIELDALIAS-z": "a ASNEW b"}}, eventtypes={}, tags={})[0]["b"] == "2"


def test_alias_of_a_missing_field_does_nothing_but_is_traced():
    f, trace = first("fake:portal", ko.PROPS_NAIVE)
    assert "src" not in f
    assert any("src_ip" in t and "did nothing" in t for t in trace)


def test_bad_alias_syntax_is_rejected():
    with pytest.raises(ValueError):
        ko.parse_alias("a TO b")


# ---------- 3. calculated fields -------------------------------------------------------------

def test_calculated_field_can_use_an_alias_and_overwrite_it():
    f, _ = first("fake:vpn")
    assert f["login"] == "ALICE" and f["user"] == "alice"


def test_calculated_fields_in_one_stanza_are_parallel():
    f, _ = first("fake:sshd", ko.PROPS_NAIVE)
    assert f["action"] == "failure"
    assert f["is_failure"] == "no"            # read `action` before it existed: silently wrong


def test_calculated_field_cannot_see_lookup_output():
    f, trace = first("fake:sshd", ko.PROPS_NAIVE)
    assert f["priority"] == "critical"        # the lookup worked...
    assert "priority_label" not in f          # ...but too late for EVAL
    assert any(t.startswith("eval priority_label: null") for t in trace)


# ---------- 4. lookups ---------------------------------------------------------------------------

def test_automatic_lookup_adds_fields():
    f, _ = first("fake:portal")
    assert (f["priority"], f["department"]) == ("medium", "it")


def test_csv_lookup_is_case_sensitive_by_default():
    f, trace = first("fake:vpn", ko.PROPS_NAIVE)
    assert "priority" not in f
    assert any("no row for user='ALICE'" in t for t in trace)
    lookups = {"identities": dict(ko.LOOKUPS["identities"], case_sensitive_match=False)}
    f2, _ = first("fake:vpn", ko.PROPS_NAIVE, lookups=lookups)
    assert f2["priority"] == "critical"


def test_output_overwrites_outputnew_does_not():
    rows = {"t": {"rows": [{"k": "1", "v": "from_lookup"}]}}
    a = {"k": "1", "v": "original"}
    ko.apply_lookup(a, "t k OUTPUTNEW v", rows)
    b = {"k": "1", "v": "original"}
    ko.apply_lookup(b, "t k OUTPUT v", rows)
    assert a["v"] == "original" and b["v"] == "from_lookup"


def test_lookup_with_as_renames_and_no_output_clause_returns_all_columns():
    d = ko.parse_lookup("identities user AS account OUTPUT department AS dept")
    assert d["inputs"] == [("user", "account")] and d["outputs"] == [("department", "dept")]
    f = {"account": "carol"}
    ko.apply_lookup(f, d, ko.LOOKUPS)
    assert f["dept"] == "hr"
    g = {"user": "bob"}
    ko.apply_lookup(g, "identities user", ko.LOOKUPS)
    assert g["priority"] == "medium" and g["department"] == "it"


# ---------- 5 and 6. event types and tags ------------------------------------------------------------

def test_event_types_and_tags_from_eventtype():
    f, _ = first("fake:sshd")
    assert f["eventtype"] == ["failed_login", "vip_activity"]    # priority 1 before 2
    assert f["tag"] == ["authentication", "failure", "vip"]


def test_event_type_can_use_lookup_fields():
    f, _ = first("fake:vpn")
    assert "vip_activity" in f["eventtype"]


def test_event_type_that_searches_a_tag_never_matches():
    f, _ = first("fake:sshd", ko.PROPS_NAIVE, eventtypes=ko.EVENTTYPES_NAIVE)
    assert "failure" in f["tag"] and f["priority"] == "critical"
    assert "vip_failure" not in f["eventtype"]


def test_event_type_value_match_is_case_insensitive_with_wildcards():
    assert ko._match_search({"action": "FAILURE", "app": "sshd"}, "action=failure app=ss*")
    assert not ko._match_search({"action": "failure"}, "action=failure app=*")


def test_stage_order_is_the_documented_one():
    _f, trace = first("fake:sshd")
    assert [t for t in trace if ":" not in t] == ko.ORDER


# ---------- linter ---------------------------------------------------------------------------

def test_linter_finds_every_ordering_bug_in_the_naive_config():
    problems = ko.lint_knowledge_objects(ko.PROPS_NAIVE, ko.EVENTTYPES_NAIVE)
    text = "\n".join(problems)
    assert len(problems) == 3
    assert "EVAL-is_failure" in text and "parallel" in text
    assert "EVAL-priority_label" in text and "lookups run after" in text
    assert "vip_failure" in text and "never matches" in text
    assert ko.lint_knowledge_objects(ko.PROPS_FIXED) == []


def test_linter_flags_alias_of_a_calculated_field():
    props = {"x": {"EVAL-full": 'user."@contoso.example"', "FIELDALIAS-a": "full AS email"}}
    assert any("FIELDALIAS full AS email" in p for p in ko.lint_knowledge_objects(props, eventtypes={}))


# ---------- macros ---------------------------------------------------------------------------

def test_macro_with_arguments_and_nested_macro():
    out = ko.expand_macros("`failed_logins(15m,3)`", ko.MACROS)
    assert out.startswith("(index=linux OR index=vpn OR index=portal) tag=authentication")
    assert "earliest=-15m" in out and "count >= 3" in out and "`" not in out


def test_macro_errors_arg_count_validation_and_recursion():
    with pytest.raises(ko.MacroError, match=r"no macro named failed_logins\(1\)"):
        ko.expand_macros("`failed_logins(15m)`", ko.MACROS)
    with pytest.raises(ko.MacroError, match="whole number"):
        ko.expand_macros("`failed_logins(15m,3 | delete)`", ko.MACROS)
    with pytest.raises(ko.MacroError, match="calling itself"):
        ko.expand_macros("`loop`", ko.MACROS)


def test_macro_argument_is_replaced_even_inside_quotes():
    macros = {"by_user(1)": {"definition": 'user="$u$" | eval note="$u$ checked"', "args": ["u"]}}
    assert ko.expand_macros('`by_user("alice")`', macros) == 'user=""alice"" | eval note=""alice" checked"'
    assert ko.expand_macros("`by_user(alice)`", macros) == 'user="alice" | eval note="alice checked"'


# ---------- workflow actions ----------------------------------------------------------------------

def test_workflow_get_post_and_search():
    f, _ = first("fake:vpn")
    get = ko.render_workflow_action(ko.WORKFLOW_ACTIONS["ip_reputation_get"], f)
    assert get == {"label": "Check 198.51.100.66 reputation", "method": "GET",
                   "url": "https://ti.example.com/ip?q=198.51.100.66"}
    post = ko.render_workflow_action(ko.WORKFLOW_ACTIONS["open_ticket_post"], f)
    assert post["method"] == "POST" and post["body"]["summary"] == "Login failures for alice from 198.51.100.66"
    srch = ko.render_workflow_action(ko.WORKFLOW_ACTIONS["pivot_search"], f)
    assert srch["search"] == 'tag=authentication src="198.51.100.66" earliest=-24h'


def test_workflow_link_values_are_url_encoded_and_hidden_without_fields():
    act = {"type": "link", "label": "x", "fields": ["q"], "link.uri": "https://ti.example.com/?q=$q$"}
    assert ko.render_workflow_action(act, {"q": "a b&c=d"})["url"] == "https://ti.example.com/?q=a%20b%26c%3Dd"
    assert ko.render_workflow_action(act, {"other": "1"}) is None


# ---------- CIM -----------------------------------------------------------------------------------

def test_cim_checker_naive_vs_fixed():
    naive = ko.check_cim_authentication(ko.run_search_time(ko.RAW_EVENTS, ko.PROPS_NAIVE, eventtypes=ko.EVENTTYPES_NAIVE))
    fixed = ko.check_cim_authentication(ko.run_search_time(ko.RAW_EVENTS, ko.PROPS_FIXED))
    assert (naive["compliant"], naive["checked"]) == (5, 7)
    assert all(r["problems"] == ["missing src", "missing dest"] for r in naive["rows"] if r["problems"])
    assert (fixed["compliant"], fixed["checked"]) == (7, 7)


def test_cim_checker_flags_untagged_and_bad_action_values():
    ev = {"sourcetype": "fake:sshd", "_time": "t", "action": "denied", "app": "sshd",
          "src": "203.0.113.9", "dest": "web01.example.com", "user": "alice"}
    row = ko.check_cim_authentication([ev])["rows"][0]
    assert any("no tag=authentication" in p for p in row["problems"])
    assert any("action='denied'" in p for p in row["problems"])


def test_detection_over_the_data_model_misses_unnormalized_sources():
    naive = ko.failed_logins_by_src(ko.run_search_time(ko.RAW_EVENTS, ko.PROPS_NAIVE))
    fixed = ko.failed_logins_by_src(ko.run_search_time(ko.RAW_EVENTS, ko.PROPS_FIXED))
    assert "203.0.113.77" not in naive and naive["(no src)"] == 2
    assert fixed == {"198.51.100.66": 1, "203.0.113.50": 2, "203.0.113.77": 2}


def test_raw_events_are_not_modified_and_demo_runs():
    before = [dict(e) for e in ko.RAW_EVENTS]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        ko.main()
    assert ko.RAW_EVENTS == before
    out = buf.getvalue()
    assert "CIM Authentication: 7/7 events compliant" in out and "lint: no problems" in out


def test_fake_data_only():
    blob = repr(ko.RAW_EVENTS) + repr(ko.LOOKUPS) + repr(ko.WORKFLOW_ACTIONS)
    for ip in ("203.0.113.", "198.51.100."):
        assert ip in blob
    import re
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", blob):
        assert ip.startswith(("203.0.113.", "198.51.100.", "192.0.2.")), ip
    for host in re.findall(r"[a-z0-9.-]+\.(?:com|net|org)\b", blob):
        assert host.endswith(("example.com", "example.net", "example.org")), host
