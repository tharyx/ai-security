"""Chapter 10, exercise 02: structured JSON logs that never contain secrets.

Two pieces, both plugged into Python's standard `logging` module:

- RedactingFilter: a logging.Filter that rewrites each record's message (and chosen
  extra fields) so passwords, tokens and keys become "[REDACTED]".
- JsonFormatter:   a logging.Formatter that writes one JSON object per line, which a
  SIEM (Splunk, Sentinel, Elastic) can parse without regex.

make_logger() wires them together.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch10-cli-tools-logging-and-config -k ex02
"""

import json
import logging
import re
from datetime import datetime, timezone

REDACTED = "[REDACTED]"

# Given: (compiled pattern, replacement) pairs. Read each one and say what it catches.
PATTERNS = [
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+"), r"\1 " + REDACTED),
    (re.compile(r"(?i)\b([\w-]*(?:password|passwd|pwd|secret|token|api[_-]?key)[\w-]*)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"),
     r"\1\2" + REDACTED),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"(://[^:/\s@]+:)[^@\s/]+@"), r"\1" + REDACTED + "@"),
]

SENSITIVE_EXTRA_KEYS = re.compile(r"(?i)password|passwd|secret|token|api[_-]?key|authorization")

# Given: fields every LogRecord has. Anything else on a record came from extra={...}.
_STANDARD = set(vars(logging.LogRecord("x", 0, "", 0, "", None, None))) | {"message", "asctime"}


def redact(text: str) -> str:
    """TODO: apply every (pattern, replacement) in PATTERNS with pattern.sub, in order."""
    raise NotImplementedError


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        """TODO:
        1. record.msg = redact(record.getMessage())   (getMessage merges the %-args)
           then record.args = None
        2. for each non-standard attribute (from extra=...): if its NAME matches
           SENSITIVE_EXTRA_KEYS set it to REDACTED; else if it is a str, redact() it.
        3. return True (keep the record).
        """
        raise NotImplementedError


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        """TODO: return json.dumps(doc, sort_keys=True) where doc has
        "time" (UTC ISO, from record.created), "level", "logger", "message",
        every non-standard attribute (str/int/float/bool/None as-is, else repr()),
        and "exception" (redacted formatException text) when record.exc_info is set.
        """
        raise NotImplementedError


def make_logger(name: str, stream, level: int = logging.INFO) -> logging.Logger:
    """TODO: getLogger(name), setLevel(level), propagate = False, REMOVE old handlers
    (so calling twice does not double lines), add a StreamHandler(stream) with
    RedactingFilter() and JsonFormatter(). Return the logger."""
    raise NotImplementedError


if __name__ == "__main__":
    import sys
    log = make_logger("secscan.demo", sys.stdout)
    log.info("login ok user=%s password=%s", "asha", "FAKE-pass")
    log.warning("calling API", extra={"event": "api_call", "api_token": "FAKE-tok"})
    log.debug("not shown: level is INFO")
