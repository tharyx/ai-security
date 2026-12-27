"""Tests for chapter 16: cloud automation and misconfiguration checks.

They run against solutions/ by default. Point them at your own work:

    $env:PYSEC_ANSWERS = "exercises"
    python -m pytest python-for-security-course/ch16-cloud-automation-and-misconfig-checks -k ex02
    Remove-Item Env:PYSEC_ANSWERS

Everything runs offline against fake_cloud.py. No credentials, no network.
"""

import importlib.util
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
TODAY = datetime(2026, 12, 1, tzinfo=timezone.utc)


def answers_dir() -> Path:
    raw = os.environ.get("PYSEC_ANSWERS", "solutions"); p = Path(raw)
    return p if p.is_absolute() else HERE / raw


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_{name}", answers_dir() / f"{name}.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


def _load_fake_cloud():
    spec = importlib.util.spec_from_file_location(f"pysec_{HERE.name}_fake_cloud", HERE / "fake_cloud.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


FC = _load_fake_cloud()


@pytest.fixture
def sessions():
    return FC.sessions_from_inventory(FC.load_inventory())


# ---------------------------------------------------------------- starters and fakes

def test_ch16_every_starter_imports():
    names = sorted(p.stem for p in (HERE / "exercises").glob("ex*.py"))
    assert names == ["ex01_pagination_and_retries", "ex02_iam_wildcards", "ex03_security_groups",
                     "ex04_bucket_exposure", "ex05_mini_cspm"]
    for name in names:
        spec = importlib.util.spec_from_file_location(f"pysec_ch16_starter_{name}", HERE / "exercises" / f"{name}.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)


def test_ch16_inventory_uses_documentation_accounts_and_no_key_literals():
    text = (HERE / "data" / "inventory.json").read_text(encoding="utf-8")
    inv = json.loads(text)
    assert {a["account_id"] for a in inv["accounts"]} == {"111122223333", "444455556666", "123456789012"}
    assert "AKIA" not in text
    key = FC.FakeIAMClient.fake_key_id("u", 0)
    assert key.startswith("AKIA" + "FAKE") and len(key) == 20


def test_ch16_fake_errors_look_like_botocore(sessions):
    s3 = sessions["111122223333"].client("s3")
    with pytest.raises(FC.FakeClientError) as info:
        s3.get_bucket_policy(Bucket="fake-prod-customer-exports")
    assert info.value.response["Error"]["Code"] == "NoSuchBucketPolicy"


# ---------------------------------------------------------------- ex01

def test_ex01_first_page_is_not_everything(sessions):
    m = load("ex01_pagination_and_retries")
    ec2 = sessions["111122223333"].client("ec2")
    assert len(ec2.describe_security_groups()["SecurityGroups"]) == 2
    groups = m.all_items(ec2.describe_security_groups, "SecurityGroups", "NextToken", "NextToken")
    assert [g["GroupId"][-4:] for g in groups] == ["0001", "0002", "0003"]


def test_ex01_marker_style_and_paginators(sessions):
    m = load("ex01_pagination_and_retries")
    iam = sessions["111122223333"].client("iam")
    pages = list(m.iterate_pages(iam.list_users, "Marker", "Marker"))
    assert len(pages) == 2 and pages[-1]["IsTruncated"] is False
    assert m.list_all_users(iam) == ["fake-alice", "fake-bob", "fake-deploy-bot"]
    assert len(m.list_all_keys(sessions["111122223333"].client("s3"), "fake-prod-customer-exports")) == 5
    assert m.list_all_keys(sessions["123456789012"].client("s3"), "fake-sandbox-scratch") == []


def test_ex01_repeated_token_is_an_error():
    m = load("ex01_pagination_and_retries")
    calls = []

    def stuck(**kwargs):
        calls.append(kwargs)
        return {"Items": [1], "NextToken": "same"}

    with pytest.raises(RuntimeError):
        list(m.iterate_pages(stuck, "NextToken", "NextToken"))
    assert len(calls) <= 3


def test_ex01_backoff_and_retries():
    m = load("ex01_pagination_and_retries")
    assert m.backoff_delays(5, 0.5, 8.0) == [0.5, 1.0, 2.0, 4.0]
    assert m.backoff_delays(7, 1.0, 8.0) == [1.0, 2.0, 4.0, 8.0, 8.0, 8.0]
    waits = []
    fn = FC.flaky(lambda x: x * 2, failures=3)
    assert m.call_with_retries(fn, 21, sleep=waits.append) == 42
    assert waits == [0.5, 1.0, 2.0] and fn.attempts == 4
    halves = []
    m.call_with_retries(FC.flaky(lambda: 1, failures=1), sleep=halves.append, jitter=lambda d: d / 2)
    assert halves == [0.25]


def test_ex01_gives_up_and_does_not_retry_access_denied():
    m = load("ex01_pagination_and_retries")
    waits = []
    always = FC.flaky(lambda: 1, failures=99)
    with pytest.raises(FC.FakeClientError):
        m.call_with_retries(always, max_attempts=3, sleep=waits.append)
    assert always.attempts == 3 and len(waits) == 2
    denied = FC.flaky(lambda: 1, failures=1, code="AccessDenied")
    with pytest.raises(FC.FakeClientError):
        m.call_with_retries(denied, sleep=waits.append)
    assert denied.attempts == 1


# ---------------------------------------------------------------- ex02

def test_ex02_statement_normalising():
    m = load("ex02_iam_wildcards")
    sts = m.statements('{"Statement": {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}}')
    assert sts == [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::b/*"], "Sid": "#0"}]


def test_ex02_wildcard_matching():
    m = load("ex02_iam_wildcards")
    assert m.action_matches("s3:Get*", "S3:GETOBJECT")
    assert m.action_matches("ec2:Describe?nstances", "ec2:DescribeInstances")
    assert not m.action_matches("s3:Get*", "s3:PutObject")
    assert m.wildcard_match("arn:aws:s3:::b/*", "arn:aws:s3:::b/x/y")
    assert not m.wildcard_match("arn:aws:s3:::b/*", "arn:aws:s3:::B/x")       # ARNs are case-sensitive
    assert not m.wildcard_match("arn:aws:s3:::b.c", "arn:aws:s3:::bxc")       # "." is literal


def test_ex02_findings():
    m = load("ex02_iam_wildcards")
    admin = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    assert [f.code for f in m.analyse_policy(admin)] == ["ADMIN_EQUIVALENT"]
    ci = {"Statement": {"Sid": "ci", "Effect": "Allow", "Action": ["s3:*", "iam:PassRole"], "Resource": "*"}}
    assert [(f.code, f.sid) for f in m.analyse_policy(ci)] == [("WILDCARD_ACTION", "ci"), ("WILDCARD_RESOURCE", "ci")]
    read = {"Statement": {"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": "*"}}
    assert m.analyse_policy(read) == []
    notaction = {"Statement": {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}}
    assert [f.code for f in m.analyse_policy(notaction)] == ["NOT_ACTION_ALLOW"]
    public = {"Statement": [
        {"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"},
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*",
         "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-0fake"}}},
        {"Effect": "Deny", "Principal": "*", "Action": "*", "Resource": "*"}]}
    assert [(f.code, f.sid) for f in m.analyse_policy(public)] == [("PUBLIC_PRINCIPAL", "#0")]


def test_ex02_is_allowed_deny_wins():
    m = load("ex02_iam_wildcards")
    pol = {"Statement": [
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
        {"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "arn:aws:s3:::fake-prod-*"}]}
    assert m.is_allowed(pol, "s3:PutObject", "arn:aws:s3:::fake-prod-app-logs/x")
    assert not m.is_allowed(pol, "s3:DeleteBucket", "arn:aws:s3:::fake-prod-app-logs")
    assert m.is_allowed(pol, "s3:DeleteBucket", "arn:aws:s3:::fake-dev-ml-datasets")
    assert not m.is_allowed(pol, "ec2:RunInstances", "*")                     # implicit deny
    na = {"Statement": {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}}
    assert m.is_allowed(na, "ec2:TerminateInstances", "*") and not m.is_allowed(na, "iam:CreateUser", "*")


# ---------------------------------------------------------------- ex03

def test_ex03_cidr_classes():
    m = load("ex03_security_groups")
    assert [m.classify_cidr(c) for c in ["0.0.0.0/0", "::/0", "10.0.0.0/16", "203.0.113.0/24", "198.0.0.0/8", "fd00::/8"]] == \
        ["internet", "internet", "private", "narrow", "broad", "private"]


def test_ex03_ports_and_sources():
    m = load("ex03_security_groups")
    assert m.rule_ports({"IpProtocol": "-1"}) == (0, 65535)
    assert m.rule_ports({"IpProtocol": "tcp", "FromPort": 3380, "ToPort": 3390}) == (3380, 3390)
    assert m.sources({"IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}) == ["0.0.0.0/0", "::/0"]
    assert m.sources({}) == []


def test_ex03_findings_over_inventory():
    m = load("ex03_security_groups")
    groups = [g for a in FC.load_inventory()["accounts"] for g in a["security_groups"]]
    got = [(f.group_name, f.port, f.source, f.severity) for f in m.scan_groups(groups)]
    assert got == [
        ("fake-bastion", "22", "0.0.0.0/0", "critical"),
        ("fake-dev-all-open", "all", "0.0.0.0/0", "critical"),
        ("fake-dev-notebooks", "8888", "::/0", "critical"),
        ("fake-sandbox-rdp", "3389", "0.0.0.0/0", "critical"),
    ]
    broad = {"GroupId": "sg-0fake", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 20, "ToPort": 25,
                                                       "IpRanges": [{"CidrIp": "198.0.0.0/8"}]}]}
    assert [(f.port, f.service, f.severity) for f in m.exposed_rules(broad)] == [("22", "SSH", "high"), ("23", "Telnet", "high")]


# ---------------------------------------------------------------- ex04

def test_ex04_facts_from_the_client(sessions):
    m = load("ex04_bucket_exposure")
    s3 = sessions["111122223333"].client("s3")
    facts = m.gather_bucket_facts(s3, "fake-prod-app-logs")
    assert facts["policy"]["Statement"][0]["Sid"] == "DenyInsecureTransport"   # parsed from a JSON string
    assert facts["encryption"] == "aws:kms" and facts["logging"] is True and facts["errors"] == {}
    bare = m.gather_bucket_facts(s3, "fake-prod-customer-exports")
    assert bare["policy"] is None and bare["public_access_block"] is None and bare["encryption"] is None
    assert bare["tags"]["data-classification"] == "confidential"
    assert all(op.startswith("get_") for op, _ in s3.calls)


def test_ex04_access_denied_is_not_a_pass(sessions):
    m = load("ex04_bucket_exposure")
    facts = m.gather_bucket_facts(sessions["444455556666"].client("s3"), "fake-dev-ml-datasets")
    assert facts["logging"] is None and facts["errors"] == {"get_bucket_logging": "AccessDenied"}
    codes = [f.code for f in m.bucket_findings(facts)]
    assert codes == ["NO_PUBLIC_ACCESS_BLOCK", "NOT_ENCRYPTED", "CHECK_FAILED"]   # the VPC-conditioned policy is not public


def test_ex04_public_and_confidential(sessions):
    m = load("ex04_bucket_exposure")
    s3 = sessions["111122223333"].client("s3")
    f1 = m.bucket_findings(m.gather_bucket_facts(s3, "fake-prod-customer-exports"))
    assert [(f.code, f.severity) for f in f1] == [("PUBLIC_ACL", "critical"), ("NO_PUBLIC_ACCESS_BLOCK", "medium"),
                                                  ("NOT_ENCRYPTED", "medium"), ("NO_ACCESS_LOGGING", "low")]
    f2 = m.bucket_findings(m.gather_bucket_facts(s3, "fake-prod-static-site"))
    assert [(f.code, f.severity) for f in f2] == [("PUBLIC_POLICY", "high"), ("NO_PUBLIC_ACCESS_BLOCK", "medium")]
    assert "BlockPublicPolicy" in f2[1].detail
    assert m.bucket_findings(m.gather_bucket_facts(s3, "fake-prod-app-logs")) == []


def test_ex04_bugs_are_not_swallowed():
    m = load("ex04_bucket_exposure")

    class Broken:
        def get_bucket_acl(self, Bucket):
            raise TypeError("a bug in our code, not an API answer")

    with pytest.raises(TypeError):
        m.gather_bucket_facts(Broken(), "x")


# ---------------------------------------------------------------- ex05 mini-project

def test_ex05_scan_is_read_only_and_complete(sessions):
    m = load("ex05_mini_cspm")
    found = m.scan_estate(sessions, TODAY)
    assert len(found) == 26
    for s in sessions.values():
        ops = [op for _, op, _ in s.all_calls()]
        assert ops and all(op.split("_")[0] in ("get", "list", "describe") for op in ops)
    checks = {f.check for f in found}
    assert {"S3_PUBLIC_ACL", "SG_OPEN_PORT", "IAM_ROOT_ACCESS_KEYS", "IAM_ROOT_NO_MFA", "IAM_USER_NO_MFA",
            "IAM_OLD_ACCESS_KEY", "IAM_POLICY_ADMIN_EQUIVALENT", "CLOUDTRAIL_MISSING", "CLOUDTRAIL_NOT_LOGGING",
            "S3_CHECK_FAILED"} <= checks
    assert len({f.id for f in found}) == len(found)


def test_ex05_priorities(sessions):
    m = load("ex05_mini_cspm")
    assert m.priority_of("critical", "prod", True) == 130
    assert m.priority_of("critical", "sandbox", False) == 40
    found = m.scan_estate(sessions, TODAY)
    assert [f.priority for f in found] == sorted((f.priority for f in found), reverse=True)
    assert (found[0].account_id, found[0].check) == ("111122223333", "S3_PUBLIC_ACL")
    rdp = [f for f in found if f.check == "SG_OPEN_PORT" and f.account_id == "123456789012"][0]
    assert rdp.severity == "critical" and rdp.priority == 50   # same severity, lower priority in a sandbox


def test_ex05_key_ids_are_masked(sessions):
    m = load("ex05_mini_cspm")
    keys = [f for f in m.scan_estate(sessions, TODAY) if f.check == "IAM_OLD_ACCESS_KEY"]
    assert sorted(f.resource for f in keys) == ["fake-ci-runner", "fake-deploy-bot"]   # alice's key is new, the old one inactive
    assert all("AKIA" not in f.detail and "****" in f.detail for f in keys)


def test_ex05_plan_is_dry_run_and_respects_exceptions(sessions):
    m = load("ex05_mini_cspm")
    found = m.scan_estate(sessions, TODAY)
    plan = m.remediation_plan(found, today="2026-12-01")
    assert len(plan) == len(found) and not any(p["execute"] for p in plan)
    by_id = {p["finding_id"]: p for p in plan}
    assert by_id["111122223333:S3_PUBLIC_POLICY:fake-prod-static-site"]["mode"] == "exception"
    assert by_id["111122223333:S3_NOT_ENCRYPTED:fake-prod-customer-exports"]["mode"] == "approval"   # prod
    assert by_id["444455556666:S3_NOT_ENCRYPTED:fake-dev-ml-datasets"]["mode"] == "auto"
    assert by_id["111122223333:IAM_ROOT_ACCESS_KEYS:root"]["mode"] == "manual"
    assert by_id["444455556666:CLOUDTRAIL_NOT_LOGGING:fake-dev-trail"]["tags"]["cspm:finding"] == "444455556666:CLOUDTRAIL_NOT_LOGGING:fake-dev-trail"


def test_ex05_execute_needs_no_dry_run_and_approval(sessions):
    m = load("ex05_mini_cspm")
    found = m.scan_estate(sessions, TODAY)
    sg = "111122223333:SG_OPEN_PORT:sg-0a1b2c3d4e5f60001:22:0.0.0.0/0"
    live = {p["finding_id"]: p for p in m.remediation_plan(found, approved={sg}, dry_run=False)}
    assert live[sg]["execute"] is True and live[sg]["approved"] is True
    assert live["444455556666:S3_NOT_ENCRYPTED:fake-dev-ml-datasets"]["execute"] is True        # auto, non-prod
    assert live["123456789012:SG_OPEN_PORT:sg-0c1b2c3d4e5f60201:3389:0.0.0.0/0"]["execute"] is False  # not approved
    assert live["111122223333:S3_PUBLIC_POLICY:fake-prod-static-site"]["execute"] is False      # exception
    assert live["111122223333:IAM_ROOT_ACCESS_KEYS:root"]["execute"] is False                   # manual


def test_ex05_report(sessions):
    m = load("ex05_mini_cspm")
    found = m.scan_estate(sessions, TODAY)
    md = m.render_report(found, m.remediation_plan(found))
    assert md.startswith("# Mini CSPM report") and "| fake-prod (111122223333) | 4 | 2 | 4 | 1 |" in md
    assert "Dry run: True" in md
