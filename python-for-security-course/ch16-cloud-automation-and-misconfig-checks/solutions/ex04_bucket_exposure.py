"""Chapter 16, exercise 4 (SOLUTION): collect S3 bucket facts through a client, then check them.

Two steps, on purpose:
  1. gather_bucket_facts(s3, name) talks to the API and turns "not configured" errors into
     None. Any OTHER error (AccessDenied, throttling that never ended) is recorded, because
     "I could not check" is NOT the same as "it is fine".
  2. bucket_findings(facts) is pure logic on a dict: easy to test, no client needed.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch16-cloud-automation-and-misconfig-checks -k ex04
"""

import json
from dataclasses import dataclass

PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers (any AWS account)",
}
# error code -> the fact is simply "not configured"
NOT_CONFIGURED = {
    "get_bucket_policy": "NoSuchBucketPolicy",
    "get_public_access_block": "NoSuchPublicAccessBlockConfiguration",
    "get_bucket_encryption": "ServerSideEncryptionConfigurationNotFoundError",
    "get_bucket_tagging": "NoSuchTagSet",
}
PAB_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


@dataclass
class BucketFinding:
    bucket: str
    code: str      # PUBLIC_ACL | PUBLIC_POLICY | NO_PUBLIC_ACCESS_BLOCK | NOT_ENCRYPTED | NO_ACCESS_LOGGING | CHECK_FAILED
    severity: str
    detail: str


def _code(err: Exception) -> str | None:
    response = getattr(err, "response", None)
    return response.get("Error", {}).get("Code") if isinstance(response, dict) else None


def gather_bucket_facts(s3, name: str) -> dict:
    """Return {"name", "grants", "policy", "public_access_block", "encryption", "logging", "tags", "errors"}.

    policy: dict or None (the API returns a JSON string: parse it)
    public_access_block: dict of the four flags, or None
    encryption: the SSEAlgorithm string, or None
    logging: True / False, or None if it could not be checked
    tags: dict (empty if none)
    errors: {"get_bucket_logging": "AccessDenied", ...} for unexpected errors
    """
    facts = {"name": name, "grants": [], "policy": None, "public_access_block": None, "encryption": None,
             "logging": None, "tags": {}, "errors": {}}

    def ask(op: str):
        try:
            return getattr(s3, op)(Bucket=name)
        except Exception as err:
            code = _code(err)
            if code is None:
                raise                      # a bug, not an API answer: let it surface
            if NOT_CONFIGURED.get(op) != code:
                facts["errors"][op] = code
            return None

    acl = ask("get_bucket_acl")
    facts["grants"] = acl["Grants"] if acl else []
    pol = ask("get_bucket_policy")
    facts["policy"] = json.loads(pol["Policy"]) if pol else None
    pab = ask("get_public_access_block")
    facts["public_access_block"] = pab["PublicAccessBlockConfiguration"] if pab else None
    enc = ask("get_bucket_encryption")
    if enc:
        rules = enc["ServerSideEncryptionConfiguration"]["Rules"]
        facts["encryption"] = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] if rules else None
    log = ask("get_bucket_logging")
    if "get_bucket_logging" not in facts["errors"]:
        facts["logging"] = bool(log and log.get("LoggingEnabled"))
    tags = ask("get_bucket_tagging")
    facts["tags"] = {t["Key"]: t["Value"] for t in tags["TagSet"]} if tags else {}
    return facts


def _public_statements(policy: dict | None) -> list[str]:
    """Sids of Allow statements with Principal "*" (or AWS "*") and no Condition."""
    if not policy:
        return []
    sts = policy.get("Statement", [])
    sts = sts if isinstance(sts, list) else [sts]
    out = []
    for i, st in enumerate(sts):
        p = st.get("Principal")
        public = p == "*" or (isinstance(p, dict) and "*" in (p.get("AWS") if isinstance(p.get("AWS"), list) else [p.get("AWS")]))
        if st.get("Effect") == "Allow" and public and not st.get("Condition"):
            out.append(st.get("Sid", f"#{i}"))
    return out


def bucket_findings(facts: dict) -> list[BucketFinding]:
    """Checks, in this order:
    PUBLIC_ACL      a grant to AllUsers / AuthenticatedUsers           high (critical if tag data-classification=confidential)
    PUBLIC_POLICY   an Allow to Principal "*" with no Condition        high (critical if confidential)
    NO_PUBLIC_ACCESS_BLOCK  missing, or any of the four flags False    medium
    NOT_ENCRYPTED   no default encryption configured                   medium
    NO_ACCESS_LOGGING  logging is False                                low
    CHECK_FAILED    one finding per unexpected error                   medium
    """
    name = facts["name"]
    confidential = facts.get("tags", {}).get("data-classification") == "confidential"
    public_sev = "critical" if confidential else "high"
    out = []
    public_grants = sorted({f"{PUBLIC_GROUPS[g['Grantee']['URI']]}:{g['Permission']}" for g in facts.get("grants", [])
                            if g.get("Grantee", {}).get("URI") in PUBLIC_GROUPS})
    if public_grants:
        out.append(BucketFinding(name, "PUBLIC_ACL", public_sev, f"ACL grants {', '.join(public_grants)}"))
    sids = _public_statements(facts.get("policy"))
    if sids:
        out.append(BucketFinding(name, "PUBLIC_POLICY", public_sev, f"policy statements {sids} allow Principal *"))
    pab = facts.get("public_access_block")
    if pab is None:
        out.append(BucketFinding(name, "NO_PUBLIC_ACCESS_BLOCK", "medium", "no Block Public Access configuration"))
    else:
        off = [f for f in PAB_FLAGS if not pab.get(f)]
        if off:
            out.append(BucketFinding(name, "NO_PUBLIC_ACCESS_BLOCK", "medium", f"flags off: {', '.join(off)}"))
    if not facts.get("encryption") and "get_bucket_encryption" not in facts.get("errors", {}):
        out.append(BucketFinding(name, "NOT_ENCRYPTED", "medium", "no default encryption configured"))
    if facts.get("logging") is False:
        out.append(BucketFinding(name, "NO_ACCESS_LOGGING", "low", "server access logging is off"))
    for op, code in sorted(facts.get("errors", {}).items()):
        out.append(BucketFinding(name, "CHECK_FAILED", "medium", f"{op} failed with {code}: could not verify"))
    return out


if __name__ == "__main__":
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("fake_cloud", Path(__file__).resolve().parent.parent / "fake_cloud.py")
    fc = importlib.util.module_from_spec(spec); spec.loader.exec_module(fc)
    for acct_id, session in fc.sessions_from_inventory(fc.load_inventory()).items():
        s3 = session.client("s3")
        for b in s3.list_buckets()["Buckets"]:
            for f in bucket_findings(gather_bucket_facts(s3, b["Name"])):
                print(acct_id, f.bucket, f.code, f.severity, "-", f.detail)
