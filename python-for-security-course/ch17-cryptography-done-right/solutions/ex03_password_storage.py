"""Chapter 17, exercise 3 (SOLUTION): store passwords with scrypt, verify them, upgrade old hashes on login.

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
    if not password:
        raise ValueError("empty password")
    salt = salt if salt is not None else secrets.token_bytes(SALT_BYTES)
    return f"scrypt${n}${r}${p}${_b64(salt)}${_b64(_scrypt(password, salt, n, r, p))}"


def verify_password(password: str, stored: str) -> bool:
    """True if password matches stored, for all three formats. Malformed stored values -> False.
    Unknown scheme -> ValueError (a config bug, not a wrong password)."""
    scheme = stored.split("$", 1)[0]
    try:
        if scheme == "scrypt":
            _, n, r, p, salt, digest = stored.split("$")
            calc = _scrypt(password, _unb64(salt), int(n), int(r), int(p))
            return hmac.compare_digest(calc, _unb64(digest))
        if scheme == "pbkdf2_sha256":
            _, iterations, salt, digest = stored.split("$")
            calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), _unb64(salt), int(iterations), dklen=DKLEN)
            return hmac.compare_digest(calc, _unb64(digest))
        if scheme == "sha1":
            _, digest = stored.split("$")
            return hmac.compare_digest(hashlib.sha1(password.encode("utf-8")).hexdigest(), digest.lower())
    except (ValueError, TypeError):
        return False
    raise ValueError(f"unknown password hash scheme: {scheme!r}")


def needs_rehash(stored: str, *, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bool:
    """True for any non-scrypt hash, or scrypt with weaker parameters than the current ones."""
    parts = stored.split("$")
    if parts[0] != "scrypt" or len(parts) != 6:
        return True
    return int(parts[1]) < n or int(parts[2]) < r or int(parts[3]) < p


_DUMMY = None


def login(db: dict[str, str], username: str, password: str, *, n: int = SCRYPT_N) -> bool:
    """Check a login against db {username: stored}. On success, upgrade an old hash in place.

    An unknown user still costs one hash computation, so response time does not reveal
    which usernames exist.
    """
    global _DUMMY
    stored = db.get(username)
    if stored is None:
        if _DUMMY is None or _DUMMY.split("$")[1] != str(n):
            _DUMMY = hash_password("dummy-password-for-timing", n=n)
        verify_password(password, _DUMMY)
        return False
    if not verify_password(password, stored):
        return False
    if needs_rehash(stored, n=n):
        db[username] = hash_password(password, n=n)    # the only moment we know the plain password
    return True


if __name__ == "__main__":
    legacy = "sha1$" + hashlib.sha1(b"Winter2024!").hexdigest()     # FAKE user, built at runtime
    users = {"fake-asha": legacy}
    print("before:", users["fake-asha"][:12], "...")
    print("login:", login(users, "fake-asha", "Winter2024!"))
    print("after: ", users["fake-asha"][:32], "...")
    print("upgraded:", not needs_rehash(users["fake-asha"]))
