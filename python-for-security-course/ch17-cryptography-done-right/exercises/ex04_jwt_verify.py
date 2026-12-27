"""Chapter 17, exercise 4 : build and verify HS256 JWTs by hand, rejecting the classic attacks.

A JWT is three base64url parts: header.payload.signature. For HS256 the signature is
HMAC-SHA256(key, "header.payload"). The header is ATTACKER-CONTROLLED input, so:
    - never let header["alg"] choose the algorithm: allow exactly one (HS256 here);
      this blocks alg "none" and RS256/HS256 key-confusion tricks;
    - verify the signature BEFORE trusting any claim;
    - then check exp, nbf, aud and iss.
In real code use a maintained library (PyJWT, python-jose, joserfc...) with an explicit
algorithms=[...] list. Writing it once by hand shows you what that list protects.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch17-cryptography-done-right -k ex04
"""

import base64
import hashlib
import hmac
import json

ALLOWED_ALG = "HS256"
MIN_KEY_BYTES = 32


class JWTError(Exception):
    """Verification failed. .reason is a short machine-readable code."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def b64url_encode(data: bytes) -> str:
    """base64url without '=' padding (RFC 7515)."""
    # TODO: base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')
    raise NotImplementedError("TODO ex04: b64url_encode")


def b64url_decode(text: str) -> bytes:
    """Inverse of b64url_encode. ValueError on characters outside the base64url alphabet."""
    # TODO: add '=' * (-len(text) % 4); base64.b64decode(..., altchars=b'-_', validate=True)
    raise NotImplementedError("TODO ex04: b64url_decode")


def _json(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


def encode_hs256(payload: dict, key: bytes, extra_header: dict | None = None) -> str:
    """header {"alg": "HS256", "typ": "JWT", **extra_header} . payload . HMAC-SHA256 signature, all base64url
    of compact JSON (use _json). ValueError if the key is shorter than MIN_KEY_BYTES."""
    raise NotImplementedError("TODO ex04: encode_hs256")


def verify_hs256(token: str, key: bytes, *, audience: str, now: int, issuer: str | None = None, leeway: int = 0) -> dict:
    """Return the claims, or raise JWTError with reason:
    malformed | alg-not-allowed | bad-signature | missing-exp | expired | not-yet-valid | wrong-audience | wrong-issuer
    """
    # TODO: 1. key length, 3 parts   2. header JSON; header['alg'] must equal ALLOWED_ALG
    # TODO: 3. HMAC over f'{h64}.{p64}', hmac.compare_digest with the decoded signature
    # TODO: 4. ONLY NOW read the claims: exp (required), nbf, aud (str or list), iss
    # TODO: raise JWTError('<reason>'); wrap json/base64 ValueErrors
    raise NotImplementedError("TODO ex04: verify_hs256")


def attacker_alg_none_token(payload: dict) -> str:
    """GIVEN (for tests and the demo): the classic forged token with alg "none" and no signature."""
    return b64url_encode(_json({"alg": "none", "typ": "JWT"})) + "." + b64url_encode(_json(payload)) + "."


if __name__ == "__main__":
    import os
    key = os.urandom(32)                                   # real life: from a vault / KMS
    claims = {"sub": "fake-user-7", "aud": "fake-api", "iss": "https://login.example.com", "exp": 1767229200, "role": "user"}
    good = encode_hs256(claims, key)
    print(verify_hs256(good, key, audience="fake-api", issuer="https://login.example.com", now=1767225600)["sub"])
    for name, tok in [("alg none", attacker_alg_none_token({**claims, "role": "admin"})),
                      ("tampered", good.split(".")[0] + "." + b64url_encode(_json({**claims, "role": "admin"})) + "." + good.split(".")[2])]:
        try:
            verify_hs256(tok, key, audience="fake-api", now=1767225600)
        except JWTError as err:
            print(name, "->", err.reason)
