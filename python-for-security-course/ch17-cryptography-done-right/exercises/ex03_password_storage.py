"""Chapter 17, exercise 3 : store passwords with scrypt, verify them, upgrade old hashes on login.

Stored formats (one string per user, everything needed to verify is inside it):
    scrypt$<n>$<r>$<p>$<salt b64>$<hash b64>           current
    pbkdf2_sha256$<iterations>$<salt b64>$<hash b64>   older, acceptable, migrate
    sha1$<hex>                                          legacy and unsalted: never create, only migrate

A password hash must be SLOW (memory-hard for scrypt) and SALTED (a random salt per user),
so a stolen table cannot be cracked with precomputed lists and every guess costs time.
Parameters below are a starting point; check current OWASP guidance and measure on your hardware.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch17-cryptography-done-right -k ex03
"""

import base64
import hashlib
import hmac
import secrets

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1
DKLEN = 32
SALT_BYTES = 16


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    # maxmem must cover 128 * n * r bytes (plus a little); the default limit is 32 MiB.
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=DKLEN, maxmem=256 * n * r + 2 ** 20)


def hash_password(password: str, *, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P, salt: bytes | None = None) -> str:
    """Return 'scrypt$n$r$p$salt$hash'. A new random salt unless one is given (tests only)."""
    # TODO: salt = secrets.token_bytes(SALT_BYTES) unless given; digest = _scrypt(...)
    # TODO: return f"scrypt${n}${r}${p}${_b64(salt)}${_b64(digest)}"; ValueError for an empty password
    raise NotImplementedError("TODO ex03: hash_password")


def verify_password(password: str, stored: str) -> bool:
    """True if password matches stored, for all three formats. Malformed stored values -> False.
    Unknown scheme -> ValueError (a config bug, not a wrong password)."""
    # TODO: scheme = stored.split('$', 1)[0]; recompute with the SAME salt and parameters
    # TODO: pbkdf2: hashlib.pbkdf2_hmac('sha256', pw, salt, iterations, dklen=DKLEN)
    # TODO: sha1: hashlib.sha1(pw).hexdigest(); compare everything with hmac.compare_digest
    # TODO: bad base64 / wrong number of parts -> False; unknown scheme -> ValueError
    raise NotImplementedError("TODO ex03: verify_password")


def needs_rehash(stored: str, *, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bool:
    """True for any non-scrypt hash, or scrypt with weaker parameters than the current ones."""
    raise NotImplementedError("TODO ex03: needs_rehash")


_DUMMY = None


def login(db: dict[str, str], username: str, password: str, *, n: int = SCRYPT_N) -> bool:
    """Check a login against db {username: stored}. On success, upgrade an old hash in place.

    An unknown user still costs one hash computation, so response time does not reveal
    which usernames exist.
    """
    # TODO: unknown user: still run one hash (timing), return False
    # TODO: on success, if needs_rehash(stored, n=n): db[username] = hash_password(password, n=n)
    raise NotImplementedError("TODO ex03: login")


if __name__ == "__main__":
    legacy = "sha1$" + hashlib.sha1(b"Winter2024!").hexdigest()     # FAKE user, built at runtime
    users = {"fake-asha": legacy}
    print("before:", users["fake-asha"][:12], "...")
    print("login:", login(users, "fake-asha", "Winter2024!"))
    print("after: ", users["fake-asha"][:32], "...")
    print("upgraded:", not needs_rehash(users["fake-asha"]))
