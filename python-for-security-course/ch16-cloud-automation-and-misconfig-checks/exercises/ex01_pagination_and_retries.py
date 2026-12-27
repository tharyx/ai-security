"""Chapter 16, exercise 1: pagination and retries, the two things every cloud script needs.

Cloud APIs return results in PAGES. If you read only the first page, your "complete"
inventory silently misses resources, and an attacker's resource can hide on page 2.
APIs also THROTTLE: under load they answer "slow down", and a good script waits and retries.

The functions take any client with boto3-shaped responses (the fakes in fake_cloud.py,
or real boto3 clients). Errors are read duck-typed: err.response["Error"]["Code"].

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch16-cloud-automation-and-misconfig-checks -k ex01
"""

import time

THROTTLE_CODES = {"Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException",
                  "SlowDown", "RequestThrottled"}


def error_code(err: Exception) -> str | None:
    """GIVEN: the AWS error code of a ClientError-like exception, or None."""
    response = getattr(err, "response", None)
    if isinstance(response, dict):
        return response.get("Error", {}).get("Code")
    return None


def iterate_pages(call, request_token: str, response_token: str, **kwargs):
    """Yield every page from call(**kwargs), passing the token back until there is none.

    Works for EC2 style (NextToken / NextToken), IAM style (Marker / Marker + IsTruncated)
    and S3 list_objects_v2 (ContinuationToken / NextContinuationToken).
    Stop when the page has no token or says IsTruncated: False.
    Raise RuntimeError if the API returns a token you have already seen (no endless loops).
    """
    # TODO: token = None; seen = set(); loop: build args (add request_token=token if token),
    #       page = call(**args); yield page; read the next token; decide whether to stop
    raise NotImplementedError("TODO ex01: iterate_pages")


def all_items(call, result_key: str, request_token: str, response_token: str, **kwargs) -> list:
    """Collect page[result_key] from every page into one list."""
    raise NotImplementedError("TODO ex01: all_items")


def list_all_users(iam) -> list[str]:
    """Every IAM user name, using the client's own paginator (iam.get_paginator("list_users"))."""
    # TODO: for page in iam.get_paginator("list_users").paginate(): ...
    raise NotImplementedError("TODO ex01: list_all_users")


def list_all_keys(s3, bucket: str) -> list[str]:
    """Every object key in a bucket, via the list_objects_v2 paginator (pages may lack "Contents")."""
    raise NotImplementedError("TODO ex01: list_all_keys")


def backoff_delays(max_attempts: int, base_delay: float, max_delay: float) -> list[float]:
    """Delays between attempts: base * 2**n, capped at max_delay. 5 attempts -> 4 delays."""
    raise NotImplementedError("TODO ex01: backoff_delays")


def call_with_retries(fn, *args, max_attempts: int = 5, base_delay: float = 0.5, max_delay: float = 8.0,
                      sleep=time.sleep, jitter=None, retry_codes=THROTTLE_CODES, **kwargs):
    """Call fn(*args, **kwargs); on a throttling error wait and retry.

    - Non-throttling errors (AccessDenied, NoSuchBucket...) are raised at once: retrying will not help.
    - After max_attempts the last error is raised.
    - jitter: optional function delay -> delay (for example lambda d: random.uniform(0, d)).
    - Call sleep(delay), never time.sleep directly, so tests can record the delays.
    """
    raise NotImplementedError("TODO ex01: call_with_retries")


if __name__ == "__main__":
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("fake_cloud", Path(__file__).resolve().parent.parent / "fake_cloud.py")
    fc = importlib.util.module_from_spec(spec); spec.loader.exec_module(fc)
    prod = fc.sessions_from_inventory(fc.load_inventory())["111122223333"]
    ec2 = prod.client("ec2")
    first = ec2.describe_security_groups()
    print("first page only:", len(first["SecurityGroups"]), "groups  <- the bug")
    print("all pages:      ", len(all_items(ec2.describe_security_groups, "SecurityGroups", "NextToken", "NextToken")))
    print("IAM users:", list_all_users(prod.client("iam")))
    print("objects:", list_all_keys(prod.client("s3"), "fake-prod-customer-exports"))
    flaky = fc.flaky(lambda: "ok", failures=2)
    waits = []
    print(call_with_retries(flaky, sleep=waits.append), "after waits", waits)
