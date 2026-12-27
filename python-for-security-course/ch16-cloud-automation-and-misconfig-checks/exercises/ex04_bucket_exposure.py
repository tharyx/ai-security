"""Chapter 16, exercise 4: collect S3 bucket facts through a client, then check them.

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
    """GIVEN: err.response["Error"]["Code"], or None for an exception that is not an API error."""
    response = getattr(err, "response", None)
    return response.get("Error", {}).get("Code") if isinstance(response, dict) else None


def gather_bucket_facts(s3, name: str) -> dict:
    """Return {"name", "grants", "policy", "public_access_block", "encryption", "logging", "tags", "errors"}.

    Calls, each with Bucket=name: get_bucket_acl, get_bucket_policy, get_public_access_block,
    get_bucket_encryption, get_bucket_logging, get_bucket_tagging.

    grants: the ACL "Grants" list
    policy: dict or None (the API returns {"Policy": "<JSON string>"}: json.loads it)
    public_access_block: the "PublicAccessBlockConfiguration" dict, or None
    encryption: Rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"], or None
    logging: True if "LoggingEnabled" is in the answer, False if not, None if the call failed
    tags: {Key: Value} from "TagSet" (empty if none)
    errors: {"get_bucket_logging": "AccessDenied", ...} for codes NOT in NOT_CONFIGURED
    An exception with no API error code is a bug: re-raise it.
    """
    raise NotImplementedError("TODO ex04: gather_bucket_facts")


def bucket_findings(facts: dict) -> list[BucketFinding]:
    """Checks, in this order:
    PUBLIC_ACL      a grant whose Grantee URI is in PUBLIC_GROUPS      high (critical if tag data-classification=confidential)
    PUBLIC_POLICY   an Allow to Principal "*" / {"AWS": "*"} with no Condition   high (critical if confidential)
    NO_PUBLIC_ACCESS_BLOCK  missing, or any of the four flags False    medium
    NOT_ENCRYPTED   no default encryption (and the check did not fail) medium
    NO_ACCESS_LOGGING  logging is False (not None)                     low
    CHECK_FAILED    one finding per entry in facts["errors"], sorted   medium
    """
    raise NotImplementedError("TODO ex04: bucket_findings")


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
