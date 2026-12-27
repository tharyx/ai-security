"""Chapter 09, exercise 03: a secret that never shows itself by accident.

Secrets leak through repr() more than through hackers: a debugger, a traceback,
print(config), a log line with f"{settings}". This class makes the safe thing the
default. You must call .reveal() on purpose to get the value.
"""

import hashlib
import hmac
from dataclasses import dataclass, field

MASK = "********"


class RedactedSecret:
    __slots__ = ("_value",)      # no __dict__: vars(secret) cannot dump it

    def __init__(self, value: str) -> None:
        if not isinstance(value, str) or not value:
            raise ValueError("secret must be a non-empty string")
        self._value = value

    def reveal(self) -> str:
        """The only way to get the real value. Easy to grep for in code review."""
        return self._value

    def fingerprint(self) -> str:
        """A short, one-way id so logs can say WHICH secret without showing it."""
        return hashlib.sha256(self._value.encode("utf-8")).hexdigest()[:8]

    def __repr__(self) -> str:
        return f"RedactedSecret('{MASK}')"

    def __str__(self) -> str:
        return MASK

    def __format__(self, spec: str) -> str:
        return format(MASK, spec)          # f"{s}", f"{s:>20}" stay masked

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, RedactedSecret):
            return NotImplemented
        # constant-time compare: does not leak how many leading characters match
        return hmac.compare_digest(self._value.encode(), other._value.encode())

    __hash__ = None   # type: ignore[assignment]  # secrets are not dict keys

    def __reduce__(self):
        raise TypeError("RedactedSecret cannot be pickled")   # no copies to disk/cache


@dataclass(frozen=True)
class ServiceAccount:
    """A plain str secret can be hidden from the dataclass repr with field(repr=False)."""

    name: str
    api_token: str = field(repr=False)
    db_password: RedactedSecret | None = None

    def safe_dict(self) -> dict:
        """What is OK to log or return from an API."""
        return {
            "name": self.name,
            "api_token": MASK,
            "db_password": None if self.db_password is None else self.db_password.fingerprint(),
        }


if __name__ == "__main__":
    s = RedactedSecret("FAKE-not-a-real-password")
    acct = ServiceAccount("svc-backup", api_token="FAKE-token-value", db_password=s)
    print(repr(s), str(s), f"{s}")
    print(acct)
    print(acct.safe_dict())
