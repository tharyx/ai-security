"""Chapter 17, exercise 2 (SOLUTION): sign and verify webhooks with HMAC, a timestamp and a replay window.

Header format (the style several payment and code-hosting providers use; check yours):
    X-Signature: t=1767225600,v1=<hex HMAC-SHA256(secret, f"{t}." + body)>
Several v1= values are allowed, so a sender can sign with an old and a new secret during rotation.

Why each part exists:
    HMAC        only someone with the shared secret can produce the signature
    timestamp   is signed too, so an old message cannot be "refreshed"
    window      a captured message is useless after `tolerance` seconds
    seen set    the same message cannot be replayed inside the window
    compare_digest  constant-time comparison: no timing leak of how many characters matched

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch17-cryptography-done-right -k ex02
"""

import hashlib
import hmac


def _mac(secret: bytes, timestamp: int, body: bytes) -> str:
    return hmac.new(secret, f"{timestamp}.".encode("ascii") + body, hashlib.sha256).hexdigest()


def sign(secret: bytes, body: bytes, timestamp: int) -> str:
    """Return the header value 't=<timestamp>,v1=<hex>'."""
    return f"t={timestamp},v1={_mac(secret, timestamp, body)}"


def parse_header(header: str) -> tuple[int, list[str]]:
    """'t=123,v1=ab,v1=cd' -> (123, ['ab', 'cd']). ValueError if t is missing/not an int or there is no v1."""
    ts = None
    sigs = []
    for part in header.split(","):
        key, sep, value = part.strip().partition("=")
        if not sep:
            raise ValueError("malformed signature header")
        if key == "t":
            if not value.isdigit():
                raise ValueError("timestamp is not an integer")
            ts = int(value)
        elif key == "v1":
            sigs.append(value)
    if ts is None or not sigs:
        raise ValueError("signature header needs t= and at least one v1=")
    return ts, sigs


def verify(secrets, body: bytes, header: str, now: int, tolerance: int = 300, seen: set | None = None) -> tuple[bool, str]:
    """Return (ok, reason). reason is one of:
        "ok", "malformed", "stale" (older than tolerance), "future" (more than tolerance ahead),
        "bad-signature", "replay".
    secrets: one bytes secret or a list of them (rotation).
    seen: a set the caller keeps; on success (t, signature) is added. The replay check runs AFTER
    the signature check, so junk messages cannot fill the set.
    """
    if isinstance(secrets, (bytes, bytearray)):
        secrets = [bytes(secrets)]
    try:
        ts, sigs = parse_header(header)
    except ValueError:
        return False, "malformed"
    if now - ts > tolerance:
        return False, "stale"
    if ts - now > tolerance:
        return False, "future"
    match = None
    for secret in secrets:
        expected = _mac(secret, ts, body)
        for sig in sigs:
            if hmac.compare_digest(expected, sig.lower()):
                match = expected
    if match is None:
        return False, "bad-signature"
    if seen is not None:
        if (ts, match) in seen:
            return False, "replay"
        seen.add((ts, match))
    return True, "ok"


if __name__ == "__main__":
    import os
    secret = os.urandom(32)                        # real life: from a vault, shared once with the sender
    body = b'{"event":"payment.succeeded","id":"evt_fake_001"}'
    header = sign(secret, body, 1767225600)
    seen: set = set()
    print(verify(secret, body, header, now=1767225630, seen=seen))
    print(verify(secret, body, header, now=1767225640, seen=seen))               # replayed
    print(verify(secret, body.replace(b"succeeded", b"refunded"), header, now=1767225630))
    print(verify(secret, body, header, now=1767225600 + 3600))
