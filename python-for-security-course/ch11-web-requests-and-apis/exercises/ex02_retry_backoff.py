"""Chapter 11, exercise 02: retries with exponential backoff that respect Retry-After.

Retry only what can succeed later:
    429 Too Many Requests, 500, 502, 503, 504, timeouts and connection errors.
Never retry what will fail again the same way:
    400 (your request is wrong), 401/403 (your credentials are wrong: retrying a bad
    password looks like brute force and can lock the account), 404.

Wait longer each time (0.5s, 1s, 2s, 4s ... capped). If the server sends Retry-After,
wait exactly that long. If it asks for longer than we are willing to wait, stop.
`sleep` is a parameter so tests can record the waits instead of really sleeping.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch11-web-requests-and-apis -k ex02

Given: ApiError, RetryError, _open. Yours: parse_retry_after, compute_delay, fetch_with_retry.
"""

import json
import random
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

RETRY_STATUSES = {429, 500, 502, 503, 504}
USER_AGENT = "pysec-course/1.0"


class ApiError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class RetryError(ApiError):
    """Gave up: attempts used up, or the server asked us to wait too long."""


def parse_retry_after(value: str | None, *, now: datetime | None = None) -> float | None:
    """TODO: None -> None. Digits ('5') -> 5.0. An HTTP date
    ('Wed, 21 Oct 2026 07:28:00 GMT') -> seconds from `now` (default: now in UTC), never
    negative; use email.utils.parsedate_to_datetime. Anything else -> None.
    """
    raise NotImplementedError


def compute_delay(attempt: int, *, base_delay: float = 0.5, max_delay: float = 8.0,
                  retry_after: float | None = None, jitter: bool = False) -> float:
    """TODO: delay before retry number `attempt` (1 = first retry).
    - retry_after given -> min(retry_after, max_delay)
    - else base_delay * 2 ** (attempt - 1), capped at max_delay
    - jitter=True -> random.uniform(0, that delay)
    """
    raise NotImplementedError


def _open(url: str, timeout: float, headers: dict | None):
    """Return (status, headers, body). HTTP errors are returned, not raised."""
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               "User-Agent": USER_AGENT, **(headers or {})})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read(1_000_001)
    except urllib.error.HTTPError as exc:
        body = exc.read()
        exc.close()
        return exc.code, exc.headers, body


def fetch_with_retry(url: str, *, max_attempts: int = 4, base_delay: float = 0.5,
                     max_delay: float = 8.0, timeout: float = 5.0, headers: dict | None = None,
                     sleep=time.sleep, jitter: bool = False):
    """TODO: GET JSON with retries. Return parsed JSON; raise ApiError / RetryError.

    For attempt 1..max_attempts:
    - call _open(url, timeout, headers). Network errors (URLError, TimeoutError,
      ConnectionError) are retryable.
    - 2xx -> return json.loads(body).
    - status not in RETRY_STATUSES -> raise ApiError(..., status=status) at once.
    - read Retry-After with parse_retry_after; if it is more than max_delay raise
      RetryError at once (do not sleep).
    - if this was the last attempt, stop; else sleep(compute_delay(...)).
    After the loop raise RetryError("gave up after N attempts: <last problem>").
    """
    raise NotImplementedError


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from local_api import LocalAPI
    waits = []
    with LocalAPI() as api:
        print(fetch_with_retry(api.base_url + "/flaky/demo?fail=2", sleep=waits.append))
        print("waited:", waits)
