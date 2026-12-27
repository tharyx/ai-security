"""Chapter 10, exercise 02: structured JSON logs that never contain secrets.

Two pieces, both plugged into Python's standard `logging` module:

- RedactingFilter: a logging.Filter that rewrites each record's message (and chosen
  extra fields) so passwords, tokens and keys become "[REDACTED]".
- JsonFormatter:   a logging.Formatter that writes one JSON object per line, which a
  SIEM (Splunk, Sentinel, Elastic) can parse without regex.

make_logger() wires them together. Filters attached to the HANDLER run for every
record that handler writes, including records from child loggers.
"""

import json
import logging
import re
from datetime import datetime, timezone

REDACTED = "[REDACTED]"

# Order matters a little: the more specific patterns run first.
PATTERNS = [
    # Authorization: Bearer <token>   /  "Bearer <token>"
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+"), r"\1 " + REDACTED),
    # key=value or key: value for sensitive key names (password, passwd, pwd, secret, token, api_key ...)
    (re.compile(r"(?i)\b([\w-]*(?:password|passwd|pwd|secret|token|api[_-]?key)[\w-]*)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"),
     r"\1\2" + REDACTED),
    # AWS access key id shape
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTED),
    # user:password@ inside URLs
    (re.compile(r"(://[^:/\s@]+:)[^@\s/]+@"), r"\1" + REDACTED + "@"),
]

SENSITIVE_EXTRA_KEYS = re.compile(r"(?i)password|passwd|secret|token|api[_-]?key|authorization")

# Fields that LogRecord always has. Anything else on the record came from extra={...}.
_STANDARD = set(vars(logging.LogRecord("x", 0, "", 0, "", None, None))) | {"message", "asctime"}


def redact(text: str) -> str:
    for pattern, replacement in PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class RedactingFilter(logging.Filter):
    """Rewrite the record in place. Returning True means 'keep the record'."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())   # getMessage() applies the %-args
        record.args = None                          # already merged into msg
        for key, value in list(vars(record).items()):
            if key in _STANDARD:
                continue
            if SENSITIVE_EXTRA_KEYS.search(key):
                setattr(record, key, REDACTED)
            elif isinstance(value, str):
                setattr(record, key, redact(value))
        return True


class JsonFormatter(logging.Formatter):
    """One JSON object per line: time, level, logger, message, plus any extra fields."""

    def format(self, record: logging.LogRecord) -> str:
        doc = {
            "time": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(timespec="seconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in vars(record).items():
            if key not in _STANDARD and key not in doc:
                doc[key] = value if isinstance(value, (str, int, float, bool, type(None))) else repr(value)
        if record.exc_info:
            doc["exception"] = redact(self.formatException(record.exc_info))
        return json.dumps(doc, sort_keys=True)


def make_logger(name: str, stream, level: int = logging.INFO) -> logging.Logger:
    """A logger that writes redacted JSON lines to `stream` (a file, sys.stderr, io.StringIO)."""
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False             # do not ALSO send to the root logger's handlers
    for h in list(logger.handlers):      # calling twice must not double the output
        logger.removeHandler(h)
    handler = logging.StreamHandler(stream)
    handler.addFilter(RedactingFilter())
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)
    return logger


if __name__ == "__main__":
    import sys
    log = make_logger("secscan.demo", sys.stdout)
    log.info("login ok user=%s password=%s", "asha", "FAKE-pass")
    log.warning("calling API", extra={"event": "api_call", "api_token": "FAKE-tok"})
    log.debug("not shown: level is INFO")
