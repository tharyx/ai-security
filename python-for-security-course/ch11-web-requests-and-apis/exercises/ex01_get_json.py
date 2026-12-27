"""Chapter 11, exercise 01: GET a JSON API safely with the standard library.

"Safely" means:
- only http/https URLs (urllib also opens file://, ftp:// and data: URLs!);
- a timeout on every call (the default is to wait forever);
- TLS certificates and hostnames verified (the default context does this: keep it);
- a size cap on the response (a hostile or broken server can send gigabytes);
- one exception type, ApiError, for every failure, with the HTTP status when there is one.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch11-web-requests-and-apis -k ex01

Given: ApiError, build_opener. Yours: tls_context, get_json.
"""

import json
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlsplit

USER_AGENT = "pysec-course/1.0"
MAX_BYTES = 1_000_000


class ApiError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def tls_context(ca_file: str | None = None) -> ssl.SSLContext:
    """TODO: return ssl.create_default_context(cafile=ca_file) with minimum_version set to
    ssl.TLSVersion.TLSv1_2. Do NOT turn off certificate or hostname checks.
    """
    raise NotImplementedError


def build_opener(ca_file: str | None = None) -> urllib.request.OpenerDirector:
    # ProxyHandler({}) ignores proxy environment variables: this course only talks to
    # 127.0.0.1. At work you may NEED your company's proxy; then drop that handler.
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=tls_context(ca_file)),
    )


def get_json(url: str, *, timeout: float = 5.0, headers: dict | None = None,
             max_bytes: int = MAX_BYTES, opener=None):
    """TODO: GET url and return the parsed JSON (a dict or a list). Raise ApiError on any failure.

    1. urlsplit(url).scheme (lower) must be http or https, else raise ValueError.
    2. urllib.request.Request(url, method="GET", headers={Accept: application/json,
       User-Agent: USER_AGENT, plus any extra headers}).
    3. opener = opener or build_opener(); with opener.open(req, timeout=timeout) as resp:
       read at most max_bytes + 1 bytes and keep the Content-Type header.
    4. except urllib.error.HTTPError (catch it FIRST): read() and close() it, then
       raise ApiError("HTTP <code> ...", status=exc.code).
       except (URLError, TimeoutError, ConnectionError): raise ApiError("network error ...").
    5. More than max_bytes -> ApiError. Content-Type without "json" -> ApiError.
    6. json.loads(body.decode("utf-8")); decode/JSON errors -> ApiError.
    """
    raise NotImplementedError


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from local_api import LocalAPI
    with LocalAPI() as api:
        print(get_json(api.base_url + "/json"))
        for path in ("/status/404", "/notjson"):
            try:
                get_json(api.base_url + path)
            except ApiError as exc:
                print("ApiError:", exc, "status:", exc.status)
