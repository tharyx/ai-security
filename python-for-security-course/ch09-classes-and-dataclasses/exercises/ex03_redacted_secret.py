"""Chapter 09, exercise 03: a secret that never shows itself by accident.

Secrets leak through repr() more than through hackers: a debugger, a traceback,
print(config), a log line with f"{settings}". This class makes the safe thing the
default. You must call .reveal() on purpose to get the value.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch09-classes-and-dataclasses -k ex03
"""

import hashlib
import hmac
from dataclasses import dataclass, field

MASK = "********"


class RedactedSecret:
    __slots__ = ("_value",)      # no __dict__: vars(secret) cannot dump it

    def __init__(self, value: str) -> None:
        """TODO: raise ValueError unless value is a non-empty str; store it in self._value."""
        raise NotImplementedError

    def reveal(self) -> str:
        """TODO: return the real value. The ONLY method that does."""
        raise NotImplementedError

    def fingerprint(self) -> str:
        """TODO: first 8 hex characters of sha256(value). Lets logs say WHICH secret."""
        raise NotImplementedError

    def __repr__(self) -> str:
        """TODO: return "RedactedSecret('********')" (use MASK)."""
        raise NotImplementedError

    def __str__(self) -> str:
        """TODO: return MASK."""
        raise NotImplementedError

    def __format__(self, spec: str) -> str:
        """TODO: return format(MASK, spec), so f"{s}" and f"{s:>20}" stay masked."""
        raise NotImplementedError

    def __eq__(self, other: object) -> bool:
        """TODO: if other is not a RedactedSecret return NotImplemented; else compare the
        values with hmac.compare_digest (constant time) on their UTF-8 bytes."""
        raise NotImplementedError

    __hash__ = None   # type: ignore[assignment]  # secrets are not dict keys

    def __reduce__(self):
        """Given: pickling would copy the secret to disk or a cache. Refuse it."""
        raise TypeError("RedactedSecret cannot be pickled")


@dataclass(frozen=True)
class ServiceAccount:
    name: str
    api_token: str = field()     # TODO: hide it from the generated repr: field(repr=False)
    db_password: RedactedSecret | None = None

    def safe_dict(self) -> dict:
        """TODO: {"name": name, "api_token": MASK,
                  "db_password": None or the password's fingerprint()}."""
        raise NotImplementedError


if __name__ == "__main__":
    s = RedactedSecret("FAKE-not-a-real-password")
    acct = ServiceAccount("svc-backup", api_token="FAKE-token-value", db_password=s)
    print(repr(s), str(s), f"{s}")
    print(acct)
    print(acct.safe_dict())
